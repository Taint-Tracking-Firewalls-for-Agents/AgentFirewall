"""Hybrid dense vector retrieval backends for AgentFirewall's advisory RAG store.

Design goals:
- Strictly advisory: retrieval outputs can never grant tool permissions or override
  deterministic ALLOW / ASK / BLOCK verdicts.
- Genuine local neural semantic embeddings (`FastEmbedNeuralBackend`) using
  quantized ONNX transformer models (`BAAI/bge-small-en-v1.5`, 384-dim) running
  100% locally offline (zero private document egress to third-party APIs).
- Lightweight offline fallback (`LocalSubwordVectorBackend`): deterministic hashed
  subword character n-grams + TF-weighted tokens (clearly flagged `is_neural=False`).
- Optional explicit external provider (`OpenAIEmbeddingsBackend`) — NEVER invoked
  unless explicitly configured by the operator.
- Honest telemetry: `embedding_metadata()` exposes exact backend, model_name,
  model_version, dim, is_neural, local_only, and config_sha256 so incompatible
  embedding spaces are never silently mixed.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import struct
import threading
from typing import Any, Protocol

import requests

_WORD_RE = re.compile(r"[a-z0-9][a-z0-9._\-]{1,}")
_DEFAULT_LOCAL_DIM = 256
DEFAULT_NEURAL_MODEL = "BAAI/bge-small-en-v1.5"
DEFAULT_NEURAL_MODEL_VERSION = "onnx-q-v1.5"


class VectorEmbeddingBackend(Protocol):
    name: str
    model_name: str
    model_version: str
    dim: int
    is_neural: bool
    local_only: bool

    def embed(self, text: str) -> list[float]: ...

    def embedding_metadata(self) -> dict[str, Any]: ...


def compute_embedding_config_sha256(
    *,
    name: str,
    model_name: str,
    model_version: str,
    dim: int,
    is_neural: bool,
    local_only: bool,
) -> str:
    payload = json.dumps(
        {
            "name": name,
            "model_name": model_name,
            "model_version": model_version,
            "dim": int(dim),
            "is_neural": bool(is_neural),
            "local_only": bool(local_only),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _signed_bucket(token: str, dim: int) -> tuple[int, float]:
    digest = hashlib.blake2b(token.encode("utf-8", errors="ignore"), digest_size=8).digest()
    val = int.from_bytes(digest, "little", signed=False)
    idx = val % dim
    sign = 1.0 if ((val >> 63) & 1) == 0 else -1.0
    return idx, sign


def _normalize(vec: list[float]) -> list[float]:
    norm_sq = sum(x * x for x in vec)
    if norm_sq <= 0.0 or not math.isfinite(norm_sq):
        return []
    inv = 1.0 / math.sqrt(norm_sq)
    out = [x * inv for x in vec]
    if any(not math.isfinite(x) for x in out):
        return []
    return out


def pack_vector(vec: list[float]) -> bytes:
    return struct.pack(f"<{len(vec)}f", *vec)


def unpack_vector(blob: bytes, *, expected_dim: int | None = None) -> list[float]:
    if not blob or not isinstance(blob, (bytes, bytearray)) or (len(blob) % 4) != 0:
        return []
    count = len(blob) // 4
    if expected_dim is not None and expected_dim > 0 and count != expected_dim:
        return []
    vec = list(struct.unpack(f"<{count}f", blob))
    if any(not math.isfinite(x) for x in vec):
        return []
    return vec


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(x * y for x, y in zip(a, b))


class LocalSubwordVectorBackend:
    """Offline, dependency-free dense hashed subword + token n-gram vector projector (NON-neural)."""

    def __init__(self, dim: int = _DEFAULT_LOCAL_DIM) -> None:
        self.dim = max(64, min(1024, int(dim)))
        self.name = "local_subword_ngram_dense"
        self.model_name = f"hashed-subword-{self.dim}d"
        self.model_version = "1.0"
        self.is_neural = False
        self.local_only = True

    def embedding_metadata(self) -> dict[str, Any]:
        return {
            "backend": self.name,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "dim": self.dim,
            "is_neural": False,
            "local_only": True,
            "config_sha256": compute_embedding_config_sha256(
                name=self.name,
                model_name=self.model_name,
                model_version=self.model_version,
                dim=self.dim,
                is_neural=False,
                local_only=True,
            ),
        }

    def embed(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        low = (text or "").lower().strip()
        if not low:
            return []
        tokens = _WORD_RE.findall(low)
        if not tokens:
            return []

        counts: dict[str, int] = {}
        for tok in tokens:
            counts[tok] = counts.get(tok, 0) + 1
        for tok, cnt in counts.items():
            w = 1.0 + math.log(cnt)
            idx, sgn = _signed_bucket(f"w:{tok}", self.dim)
            vec[idx] += sgn * w * 1.4
            if len(tok) >= 5:
                s_idx, s_sgn = _signed_bucket(f"st:{tok[:5]}", self.dim)
                vec[s_idx] += s_sgn * w * 0.9

        for i in range(len(tokens) - 1):
            bg = f"{tokens[i]}_{tokens[i + 1]}"
            idx, sgn = _signed_bucket(f"bg:{bg}", self.dim)
            vec[idx] += sgn * 0.7

        compact = " ".join(tokens)[:2000]
        for n in (3, 4):
            for i in range(max(0, len(compact) - n + 1)):
                ng = compact[i : i + n]
                if ng.strip() == "":
                    continue
                idx, sgn = _signed_bucket(f"c{n}:{ng}", self.dim)
                vec[idx] += sgn * 0.25

        return _normalize(vec)


class FastEmbedNeuralBackend:
    """Genuine local/offline neural transformer embeddings via FastEmbed + ONNX Runtime.

    Default model: `BAAI/bge-small-en-v1.5` (384-dim quantized ONNX).
    Zero private documents ever leave the local host.
    """

    def __init__(
        self,
        *,
        model_name: str = DEFAULT_NEURAL_MODEL,
        model_version: str = DEFAULT_NEURAL_MODEL_VERSION,
        cache_dir: str | Path | None = None,
        local_files_only: bool = False,
        expected_model_sha256: str | None = None,
        dim: int = 384,
    ) -> None:
        self.model_name = model_name
        self.model_version = model_version
        self.name = f"fastembed_onnx:{model_name}"
        self.dim = int(dim)
        self.is_neural = True
        self.local_only = True
        self.cache_dir = str(cache_dir) if cache_dir is not None else os.environ.get("AGENTFIREWALL_EMBED_CACHE_DIR")
        self.local_files_only = bool(local_files_only)
        raw_pin = expected_model_sha256 if expected_model_sha256 is not None else os.environ.get("AGENTFIREWALL_EMBED_MODEL_SHA256")
        self.expected_model_sha256 = raw_pin.strip().lower() if isinstance(raw_pin, str) and raw_pin.strip() else None
        self.verified_model_sha256: str | None = None
        self._model: Any = None
        self._lock = threading.Lock()
        self.load_error: str | None = None

    def _verify_cached_onnx_sha256(self) -> None:
        """If expected_model_sha256 is configured, verify cached ONNX weights fail-closed."""
        if not self.expected_model_sha256:
            return
        if len(self.expected_model_sha256) != 64 or not all(
            c in "0123456789abcdef" for c in self.expected_model_sha256
        ):
            raise RuntimeError("model_sha256_invalid_format: expected 64-character lowercase hex digest")
        roots: list[Path] = []
        if self.cache_dir:
            roots.append(Path(self.cache_dir))
        else:
            env_cache = os.environ.get("FASTEMBED_CACHE_PATH")
            if env_cache:
                roots.append(Path(env_cache))
            roots.append(Path(os.environ.get("TEMP", os.environ.get("TMPDIR", "/tmp"))) / "fastembed_cache")
        slug = self.model_name.split("/")[-1].lower()
        onnx_files: list[Path] = []
        for root in roots:
            if root.is_dir():
                for candidate in root.rglob("*.onnx"):
                    if any(slug in part.lower() for part in candidate.parent.parts):
                        onnx_files.append(candidate)
        if not onnx_files:
            raise RuntimeError("model_sha256_unverified: no matching cached ONNX weights found")
        target = sorted(onnx_files, key=lambda p: p.stat().st_size, reverse=True)[0]
        digest = hashlib.sha256()
        with target.open("rb") as fh:
            for block in iter(lambda: fh.read(65536), b""):
                digest.update(block)
        actual = digest.hexdigest().lower()
        import hmac as _hmac

        if not _hmac.compare_digest(actual, self.expected_model_sha256):
            raise RuntimeError(
                f"model_sha256_mismatch: expected {self.expected_model_sha256[:12]}..., got {actual[:12]}..."
            )
        self.verified_model_sha256 = actual

    def _ensure_loaded(self) -> Any:
        if self._model is not None:
            return self._model
        with self._lock:
            if self._model is not None:
                return self._model
            try:
                from fastembed import TextEmbedding

                kwargs: dict[str, Any] = {"model_name": self.model_name}
                if self.cache_dir:
                    kwargs["cache_dir"] = self.cache_dir
                if self.local_files_only:
                    kwargs["local_files_only"] = True
                if self.expected_model_sha256:
                    # Verify BEFORE loading weights into ONNX Runtime (fail-closed when cache missing or mismatched).
                    self._verify_cached_onnx_sha256()
                self._model = TextEmbedding(**kwargs)
                self.load_error = None
                return self._model
            except Exception as exc:
                self.load_error = f"{type(exc).__name__}: {exc}"
                raise

    def is_available(self) -> bool:
        try:
            self._ensure_loaded()
            return True
        except Exception:
            return False

    def embedding_metadata(self) -> dict[str, Any]:
        return {
            "backend": self.name,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "dim": self.dim,
            "is_neural": True,
            "local_only": True,
            "config_sha256": compute_embedding_config_sha256(
                name=self.name,
                model_name=self.model_name,
                model_version=self.model_version,
                dim=self.dim,
                is_neural=True,
                local_only=True,
            ),
        }

    def embed(self, text: str) -> list[float]:
        cleaned = (text or "").strip()
        if not cleaned:
            return []
        model = self._ensure_loaded()
        vec_arr = next(iter(model.embed([cleaned[:4000]])))
        raw = [float(x) for x in vec_arr]
        normed = _normalize(raw)
        if normed and self.dim != len(normed):
            self.dim = len(normed)
        return normed


class OpenAIEmbeddingsBackend:
    """Explicit opt-in neural dense embedding backend for OpenAI-compatible /embeddings endpoints.

    Privacy invariant: NEVER instantiated automatically; caller must explicitly opt in
    with `allow_external_egress=True` and a valid endpoint + API key.
    """

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str = "text-embedding-3-small",
        model_version: str = "v1",
        dim: int = 1536,
        timeout: float = 10.0,
        allow_external_egress: bool = False,
    ) -> None:
        if not allow_external_egress:
            raise ValueError(
                "External embedding provider requires explicit allow_external_egress=True "
                "(prevents silent transmission of private documents)."
            )
        if not base_url or not api_key:
            raise ValueError("base_url and api_key are required for OpenAIEmbeddingsBackend")
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model_name = model
        self.model_version = model_version
        self.timeout = max(2.0, float(timeout))
        self.name = f"openai_embeddings:{model}"
        self.is_neural = True
        self.local_only = False
        self.dim = int(dim)

    def embedding_metadata(self) -> dict[str, Any]:
        return {
            "backend": self.name,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "dim": self.dim,
            "is_neural": True,
            "local_only": False,
            "config_sha256": compute_embedding_config_sha256(
                name=self.name,
                model_name=self.model_name,
                model_version=self.model_version,
                dim=self.dim,
                is_neural=True,
                local_only=False,
            ),
        }

    def embed(self, text: str) -> list[float]:
        resp = requests.post(
            f"{self.base_url}/embeddings",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json={"model": self.model_name, "input": (text or "")[:8000]},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        data: Any = resp.json()
        raw_vec = data["data"][0]["embedding"]
        vec = _normalize([float(x) for x in raw_vec])
        if vec:
            self.dim = len(vec)
        return vec


def build_default_vector_backend(
    mode: str = "auto",
    *,
    local_files_only: bool = False,
) -> tuple[VectorEmbeddingBackend, str | None]:
    """Select the strongest available local embedding backend cleanly and honestly.

    Modes:
      - `"auto"`: prefer local neural `FastEmbedNeuralBackend`; fall back to
        `LocalSubwordVectorBackend` with explicit `fallback_reason` if unavailable.
      - `"neural"`: require `FastEmbedNeuralBackend` (raises RuntimeError if unavailable).
      - `"local"`: force lightweight offline `LocalSubwordVectorBackend` (non-neural).
    """
    norm = (mode or "auto").strip().lower()
    if norm == "local":
        return LocalSubwordVectorBackend(), None
    if norm == "neural":
        be = FastEmbedNeuralBackend(local_files_only=local_files_only)
        if not be.is_available():
            raise RuntimeError(f"Local neural embedding backend unavailable: {be.load_error}")
        return be, None
    # auto
    be = FastEmbedNeuralBackend(local_files_only=local_files_only)
    if be.is_available():
        return be, None
    return LocalSubwordVectorBackend(), be.load_error or "fastembed_unavailable"


def reciprocal_rank_fusion(
    ranked_lists: list[list[str]],
    *,
    k: int = 60,
) -> list[tuple[str, float]]:
    """Fuse multiple ranked doc_id lists using Reciprocal Rank Fusion (RRF)."""
    scores: dict[str, float] = {}
    for ranking in ranked_lists:
        for rank_idx, doc_id in enumerate(ranking, start=1):
            scores[doc_id] = scores.get(doc_id, 0.0) + (1.0 / (k + rank_idx))
    return sorted(scores.items(), key=lambda item: item[1], reverse=True)
