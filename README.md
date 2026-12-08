# eve_vllm-vault-blackbox
Zero-dependency SHA-384/512 cryptographic audit ledger for local vLLM inference.(eve)
# Unified vLLM Vault Blackbox

A self-contained, zero-dependency cryptographic audit ledger for local
OpenAI-compatible vLLM inference endpoints.

Every inference exchange is serialized into canonical sorted-key UTF-8 JSON,
hashed simultaneously with SHA-384 and SHA-512, linked backward to the
preceding block from an all-zero genesis state, persisted with POSIX
`fsync()` durability to an append-only `.dat` ledger, and checkpointed to an
external `.anchor` file.

## Requirements

- Python 3.8+ (standard library only; no pip packages required)
- A local OpenAI-compatible inference endpoint at `http://127.0.0.1:8000`
  (vLLM, llama.cpp server, etc.)

## Quickstart

```bash
# Run full self-contained simulation & verification test
python3 complete_vllm_vault_system.py --batch-simulate

# Run a single simulated CLI probe & verify chain
python3 complete_vllm_vault_system.py --cli --simulate

# Run a live probe against local vLLM (127.0.0.1:8000)
python3 complete_vllm_vault_system.py --cli --live

# Verify an existing ledger (no new writes)
python3 complete_vllm_vault_system.py --verify-only

# Re-verify chain and export a byte-identical copy
python3 complete_vllm_vault_system.py --reverify --replay-output ./copy.dat

# Start the local loopback Web UI & JSON bridge (127.0.0.1:8090)
python3 complete_vllm_vault_system.py --serve

# Generate standalone README, LICENSE, and manifest
python3 complete_vllm_vault_system.py --unpack-repo
