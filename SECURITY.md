# Security Policy

## Supported Versions
| Version | Supported |
| :--- | :--- |
| 0.2.x | Yes |
| 0.1.x | Security fixes only |

## Reporting a Vulnerability
Do **not** open public GitHub issues for security vulnerabilities.

1. Send an encrypted or private report to the repository maintainer with:
   - Affected component (`vault_gatekeeper.py`, `hardened_validator.rs`, `vault_guardian.cpp`, `llvm_multi_module_bridge.h`, or `tandem_orchestrator.py`).
   - Reproduction steps or proof-of-concept.
   - Impact assessment (auth bypass, chain tampering, memory/swap leak, or DoS).
2. We acknowledge receipt within 48 hours and provide a remediation timeline within 7 business days.
3. Verified vulnerabilities are patched with signed release manifests (`build_and_attest.py`) and documented in release notes.
