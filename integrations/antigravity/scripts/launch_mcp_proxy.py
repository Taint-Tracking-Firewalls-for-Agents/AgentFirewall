"""Portable fail-closed launcher for `agentfirewall proxy-stdio`.

Resolves the AgentFirewall CLI without hardcoding any developer-specific path
or depending on the current working directory:
  1. `agentfirewall` executable on PATH (standard install / active venv).
  2. `AGENTFIREWALL_PYTHON` environment variable running `-m proxy.cli`.
  3. Repo-relative `.venv` + `src/` (when launched from inside the repository
     checkout at `integrations/antigravity/scripts/launch_mcp_proxy.py`) or
     `AGENTFIREWALL_REPO_ROOT` environment variable.
  4. Current Python interpreter (`sys.executable`) if `proxy.cli` is importable
     (safely catching `ModuleNotFoundError` when parent package `proxy` is absent).

If AgentFirewall cannot be resolved, this launcher prints a clear error to stderr
and exits non-zero. It NEVER falls back to running the unwrapped upstream MCP
server directly.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Sequence


def _safe_has_proxy_cli() -> bool:
    """Return True if `proxy.cli` is importable without raising on missing `proxy`."""
    try:
        return importlib.util.find_spec("proxy.cli") is not None
    except ModuleNotFoundError:
        return False


def _load_local_config(env: dict[str, str] | os._Environ[str] | None = None) -> dict[str, str]:
    """Read key=value pairs from AGENTFIREWALL_HOME/config.env without printing values."""
    src_env = os.environ if env is None else env
    home_env = src_env.get("AGENTFIREWALL_HOME", "").strip()
    cfg_path = (Path(home_env).expanduser() if home_env else Path.home() / ".agentfirewall") / "config.env"
    if not cfg_path.is_file():
        return {}
    out: dict[str, str] = {}
    try:
        for raw_line in cfg_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            key = k.strip()
            val = v.strip().strip('"').strip("'")
            if key and val:
                out[key] = val
    except OSError:
        return {}
    return out


def _candidate_repo_roots(env: dict[str, str] | os._Environ[str] | None = None) -> list[Path]:
    src_env = os.environ if env is None else env
    roots: list[Path] = []
    env_root = src_env.get("AGENTFIREWALL_REPO_ROOT", "").strip()
    if env_root:
        roots.append(Path(env_root).expanduser())
    # When running directly from <repo>/integrations/antigravity/scripts/launch_mcp_proxy.py
    here = Path(__file__).resolve()
    if len(here.parents) >= 4:
        roots.append(here.parents[3])
    return roots


def _resolve_repo_launcher(
    common_args: list[str],
    env: dict[str, str] | os._Environ[str] | None = None,
) -> tuple[list[str], dict[str, str]] | None:
    src_env = os.environ if env is None else env
    try:
        roots = _candidate_repo_roots(src_env)
    except TypeError:
        roots = _candidate_repo_roots()
    for root in roots:
        src_dir = root / "src"
        if not (src_dir / "proxy" / "cli.py").is_file():
            continue
        extra_env: dict[str, str] = {}
        existing_pp = src_env.get("PYTHONPATH", "").strip()
        extra_env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else str(src_dir)
        for venv_py in (
            root / ".venv" / "Scripts" / "python.exe",
            root / ".venv" / "bin" / "python",
        ):
            if venv_py.is_file():
                return [str(venv_py), "-m", "proxy.cli", *common_args], extra_env
        return [sys.executable, "-m", "proxy.cli", *common_args], extra_env
    return None


def resolve_proxy_command_with_env(
    server_id: str,
    url: str,
    upstream_cmd: Sequence[str],
    *,
    token_env: str = "AGENTFIREWALL_TOKEN",
    env: dict[str, str] | os._Environ[str] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Build (command, extra_env) for `agentfirewall proxy-stdio`."""
    if not server_id.strip():
        raise ValueError("server_id must be non-empty")
    if not url.strip():
        raise ValueError("url must be non-empty")
    if not upstream_cmd:
        raise ValueError("upstream_cmd must be non-empty")

    src_env = os.environ if env is None else env
    common_args = [
        "proxy-stdio",
        "--server-id",
        server_id,
        "--url",
        url,
        "--token-env",
        token_env,
        "--",
        *upstream_cmd,
    ]

    exe = shutil.which("agentfirewall")
    if exe:
        return [exe, *common_args], {}

    env_py = src_env.get("AGENTFIREWALL_PYTHON", "").strip()
    if env_py:
        if not os.path.isfile(env_py):
            raise FileNotFoundError("AGENTFIREWALL_PYTHON does not point to an existing executable.")
        extra_env: dict[str, str] = {}
        env_root = src_env.get("AGENTFIREWALL_REPO_ROOT", "").strip()
        if env_root:
            src_dir = Path(env_root).expanduser() / "src"
            if (src_dir / "proxy" / "cli.py").is_file():
                existing_pp = src_env.get("PYTHONPATH", "").strip()
                extra_env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else str(src_dir)
        return [env_py, "-m", "proxy.cli", *common_args], extra_env

    repo_match = _resolve_repo_launcher(common_args, src_env)
    if repo_match is not None:
        return repo_match

    if _safe_has_proxy_cli():
        return [sys.executable, "-m", "proxy.cli", *common_args], {}

    raise RuntimeError(
        "AgentFirewall CLI not found (package `proxy.cli` is not importable by this Python interpreter). "
        "Fix by installing AgentFirewall into the Python on PATH (`pip install -e .`), "
        "or setting AGENTFIREWALL_PYTHON / AGENTFIREWALL_REPO_ROOT."
    )


def resolve_proxy_command(
    server_id: str,
    url: str,
    upstream_cmd: Sequence[str],
    *,
    token_env: str = "AGENTFIREWALL_TOKEN",
) -> list[str]:
    """Build the command line for `agentfirewall proxy-stdio`."""
    cmd, _extra_env = resolve_proxy_command_with_env(
        server_id,
        url,
        upstream_cmd,
        token_env=token_env,
    )
    return cmd


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--" not in args:
        sys.stderr.write("AgentFirewall launcher error: expected '--' before upstream MCP command.\n")
        return 2
    sep = args.index("--")
    launcher_args = args[:sep]
    upstream_cmd = args[sep + 1 :]
    if not upstream_cmd:
        sys.stderr.write("AgentFirewall launcher error: missing upstream MCP command after '--'.\n")
        return 2

    env = dict(os.environ)
    local_cfg = _load_local_config(env)
    for key in ("AGENTFIREWALL_REPO_ROOT", "AGENTFIREWALL_PYTHON", "AGENTFIREWALL_ENGINE_URL"):
        if not env.get(key, "").strip() and local_cfg.get(key, "").strip():
            env[key] = local_cfg[key].strip()

    server_id = "antigravity-fs"
    explicit_url = False
    url = env.get("AGENTFIREWALL_ENGINE_URL", "").strip()
    if not url:
        host = local_cfg.get("AGENTFIREWALL_HOST", "127.0.0.1").strip() or "127.0.0.1"
        port = local_cfg.get("AGENTFIREWALL_PORT", "8080").strip() or "8080"
        url = f"http://{host}:{port}"
    token_env = "AGENTFIREWALL_TOKEN"

    i = 0
    while i < len(launcher_args):
        flag = launcher_args[i]
        if flag == "--server-id" and i + 1 < len(launcher_args):
            server_id = launcher_args[i + 1]
            i += 2
        elif flag == "--url" and i + 1 < len(launcher_args):
            url = launcher_args[i + 1]
            explicit_url = True
            i += 2
        elif flag == "--token-env" and i + 1 < len(launcher_args):
            token_env = launcher_args[i + 1]
            i += 2
        else:
            sys.stderr.write(f"AgentFirewall launcher error: unrecognized option '{flag}'.\n")
            return 2

    if not explicit_url:
        env.setdefault("AGENTFIREWALL_ENGINE_URL", url)

    try:
        cmd, extra_env = resolve_proxy_command_with_env(
            server_id,
            url,
            upstream_cmd,
            token_env=token_env,
            env=env,
        )
    except Exception as exc:
        sys.stderr.write(f"AgentFirewall launcher fail-closed: {exc}\n")
        return 1

    env.update(extra_env)
    # Load runtime token from ~/.agentfirewall/config.env only if absent from env (never printed).
    if not env.get(token_env, "").strip() and local_cfg.get(token_env, "").strip():
        env[token_env] = local_cfg[token_env].strip()
    proc = subprocess.run(cmd, env=env, check=False)
    return int(proc.returncode)


if __name__ == "__main__":
    raise SystemExit(main())
