# Third-Party Notices — AgentFirewall v2.0.0

AgentFirewall is licensed under the MIT License (see `LICENSE`).
This file summarizes declared license metadata extracted from installed
Python runtime packages and `dashboard/package-lock.json`.
Licenses marked `UNKNOWN` were not declared in local package metadata and
should be checked directly in the upstream package before redistribution.

Generated: 2026-12-26T19:33:43+00:00

## Python Runtime Dependencies

| Package | Version | Declared License |
|---|---|---|
| `agentfirewall` | `2.0.0` | MIT |
| `annotated-types` | `0.8.0` | MIT |
| `anyio` | `4.16.0` | MIT |
| `attrs` | `26.1.0` | MIT |
| `certifi` | `2026.11.20` | OSI Approved :: Mozilla Public License 2.0 (MPL 2.0) |
| `charset-normalizer` | `3.5.3` | MIT |
| `click` | `8.5.1` | BSD-3-Clause |
| `h11` | `0.16.0` | OSI Approved :: MIT License |
| `httpcore2` | `2.18.2` | BSD-3-Clause |
| `httpx2` | `2.18.2` | BSD-3-Clause |
| `idna` | `3.22` | BSD-3-Clause |
| `jiter` | `0.21.0` | MIT |
| `jsonschema` | `4.26.0` | MIT |
| `jsonschema-specifications` | `2025.9.1` | MIT |
| `openai` | `3.76.1` | Apache-2.0 |
| `pydantic` | `2.14.4` | MIT |
| `pydantic_core` | `2.50.5` | MIT |
| `python-dotenv` | `1.2.5` | BSD-3-Clause |
| `PyYAML` | `6.0.5` | OSI Approved :: MIT License |
| `referencing` | `0.37.0` | MIT |
| `requests` | `2.34.2` | OSI Approved :: Apache Software License |
| `rpds-py` | `2026.12.2` | MIT |
| `sniffio` | `1.3.1` | OSI Approved :: MIT License; OSI Approved :: Apache Software License |
| `starlette` | `1.11.2` | BSD-3-Clause |
| `truststore` | `0.10.5` | MIT |
| `typing-inspection` | `0.4.5` | MIT |
| `typing_extensions` | `4.16.0` | PSF-2.0 |
| `urllib3` | `2.8.1` | MIT |
| `uvicorn` | `0.58.0` | BSD-3-Clause |

## Optional Runtime & Interop Dependencies (`signing`, `rag`, verification)

| Package | Version | Scope | Declared License |
|---|---|---|---|
| `cryptography` | `51.0.1` | optional (`signing` / PQC) | Apache-2.0 OR BSD-3-Clause |
| `fastembed` | `0.10.0` | optional (`rag` / local ONNX) | Apache-2.0 |
| `onnxruntime` | `1.32.0` | optional transitive (`rag`) | MIT |
| `tokenizers` | `0.23.3` | optional transitive (`rag`) | Apache-2.0 (PyPI Classifier + upstream `huggingface/tokenizers/blob/main/LICENSE`) |
| `pqcrypto` | `1.0.0` | dev/interop verification only | Apache-2.0 |

## Dashboard Runtime & Dev Dependencies (direct + transitive summary)

Full machine-readable inventory (160 packages): `docs/release/SBOM_dashboard_cyclonedx.json`.

| Package | Version | Scope | Declared License |
|---|---|---|---|
| `@tailwindcss/postcss` | `4.3.5` | dev | MIT |
| `@types/node` | `22.20.8` | dev | MIT |
| `@types/react` | `19.3.4` | dev | MIT |
| `@types/react-dom` | `19.3.0` | dev | MIT |
| `lucide-react` | `0.511.0` | runtime | ISC |
| `next` | `16.5.3` | runtime | MIT |
| `react` | `19.3.1` | runtime | MIT |
| `react-dom` | `19.3.1` | runtime | MIT |
| `tailwindcss` | `4.3.5` | dev | MIT |
| `typescript` | `5.9.3` | dev | Apache-2.0 |
| `vitest` | `5.1.2` | dev | MIT |
