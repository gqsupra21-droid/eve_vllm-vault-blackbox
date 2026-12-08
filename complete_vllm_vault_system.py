#!/usr/bin/env python3
"""
complete_vllm_vault_system.py

Unified vLLM Vault Blackbox v0.1.0

A self-contained, zero-dependency cryptographic audit ledger and control
plane for local OpenAI-compatible vLLM endpoints.

Components:
  1. CryptographicVault: Dual SHA-384 + SHA-512 chained ledger (.dat),
     external tip checkpoint (.anchor), and verification report
     (*_verify.json) with POSIX flush() + os.fsync() durability.
  2. IsolationSanitizer: Strips cross-session contamination markers and
     assigns per-session cryptographic salts.
  3. Dual-Brain Forensic & Remediation Pipeline: Bonsai forensic
     reasoning -> Llama-3 remediation script generation.
  4. Telemetry & Hex Stream Server: Streams paced telemetry packets
     and records executed hex blocks into the chained vault ledger.
  5. Local Vault Bridge & CLI: --cli, --simulate, --live, --verify-only,
     --reverify, --stream-cli, --stream-serve, --serve, --unpack-repo.

No hardcoded secrets, API keys, or credentials are embedded in this file.
Pass tokens at runtime via --api-key or the VLLM_API_KEY environment variable.

License: MIT
"""

import argparse
import hashlib
import http.server
import json
import os
import random
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse


VERSION = "0.1.0"
DEFAULT_ENDPOINT = "http://127.0.0.1:8000/v1/chat/completions"
DEFAULT_BRIDGE_HOST = "127.0.0.1"
DEFAULT_BRIDGE_PORT = 8090
DEFAULT_STREAM_PORT = 9000
DEFAULT_MODEL = "default"
DEFAULT_VAULT_DIR = "./vault_ledger"
DEFAULT_PACING_SEC = 0.15
GENESIS_HASH_384 = "0" * 96
GENESIS_HASH_512 = "0" * 128
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
BG_COLOR = "0x000000"
TXT_COLOR = "0xFF007F"


MIT_LICENSE_TEXT = """MIT License

Copyright (c) 2026 Unified vLLM Vault Blackbox Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


README_TEXT = """# Unified vLLM Vault Blackbox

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

    # Run full self-contained simulation & verification test
    python3 complete_vllm_vault_system.py --batch-simulate

    # Run a single simulated CLI probe & verify chain
    python3 complete_vllm_vault_system.py --cli --simulate

    # Run a live probe against local vLLM (127.0.0.1:8000)
    python3 complete_vllm_vault_system.py --cli --live

    # Verify & re-check an existing ledger
    python3 complete_vllm_vault_system.py --verify-only

    # Re-verify and export chain to a new file
    python3 complete_vllm_vault_system.py --reverify --replay-output ./copy.dat

    # Start the local loopback Web UI & JSON bridge (127.0.0.1:8090)
    python3 complete_vllm_vault_system.py --serve

    # Generate standalone README, LICENSE, and manifest
    python3 complete_vllm_vault_system.py --unpack-repo

## Air-Gapped Loopback Policy

By default the bridge and stream server bind only to `127.0.0.1`, and the
target endpoint must resolve to `127.0.0.1`, `localhost`, or `::1`. Any
non-loopback host or endpoint is rejected with a `ValueError` unless
`--allow-non-loopback` is passed.

## Cryptographic Chain

For each record with sequence `n >= 1`, the canonical payload is:

    {
      "endpoint": ..., "latency_ms": round(..., 3), "metadata": ...,
      "mode": ..., "model": ..., "prev_sha384": ..., "prev_sha512": ...,
      "prompt": ..., "response_text": ..., "seq": ...,
      "timestamp_utc": ...
    }

Serialized with `json.dumps(payload, sort_keys=True, separators=(",", ":"))`
and UTF-8 encoded. Then:

    entry_sha384 = SHA384(payload)
    entry_sha512 = SHA512(payload)

The first record chains from 96 ASCII zeros (SHA-384 genesis) and 128 zeros
(SHA-512 genesis). Any modification, reordering, or deletion breaks the
chain and is detected by `verify_chain()`.

## Verification

`verify_chain()` performs:
- Sequence continuity check (`seq == expected_seq`)
- Backward linkage check (`prev_sha384`, `prev_sha512` match previous tip)
- Forward content digest recomputation
- Anchor tip comparison (external `.anchor` file)

It emits a `*_verify.json` report and returns exit code `0` on success, `1`
on any discrepancy.

## License

MIT. See `LICENSE`.
"""


def is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower().strip("[]")
    return cleaned in LOOPBACK_HOSTS or cleaned.startswith("127.")


def enforce_loopback(
    endpoint: str,
    bridge_host: str = DEFAULT_BRIDGE_HOST,
    allow_non_loopback: bool = False,
) -> None:
    if allow_non_loopback:
        return
    if not is_loopback_host(bridge_host):
        raise ValueError(
            f"Loopback policy blocked non-loopback bind host '{bridge_host}'. "
            "Use 127.0.0.1 or pass --allow-non-loopback."
        )
    parsed = urlparse(endpoint)
    ep_host = parsed.hostname or ""
    if not is_loopback_host(ep_host):
        raise ValueError(
            f"Loopback policy blocked non-loopback endpoint '{endpoint}'. "
            "Use http://127.0.0.1:... or pass --allow-non-loopback."
        )


@dataclass
class VaultRecord:
    seq: int
    timestamp_utc: str
    mode: str
    prompt: str
    response_text: str
    endpoint: str
    model: str
    latency_ms: float
    prev_sha384: str
    prev_sha512: str
    entry_sha384: str = ""
    entry_sha512: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def canonical_payload(self) -> bytes:
        payload = {
            "seq": self.seq,
            "timestamp_utc": self.timestamp_utc,
            "mode": self.mode,
            "prompt": self.prompt,
            "response_text": self.response_text,
            "endpoint": self.endpoint,
            "model": self.model,
            "latency_ms": round(self.latency_ms, 3),
            "prev_sha384": self.prev_sha384,
            "prev_sha512": self.prev_sha512,
            "metadata": self.metadata,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def compute_hashes(self) -> Tuple[str, str]:
        raw = self.canonical_payload()
        return hashlib.sha384(raw).hexdigest(), hashlib.sha512(raw).hexdigest()


class CryptographicVault:
    def __init__(self, vault_dir: Path, ledger_name: str = "blackbox_vault"):
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.dat_path = self.vault_dir / f"{ledger_name}.dat"
        self.anchor_path = self.vault_dir / f"{ledger_name}.anchor"
        self.verify_path = self.vault_dir / f"{ledger_name}_verify.json"

    def load_records(self) -> List[VaultRecord]:
        records: List[VaultRecord] = []
        if not self.dat_path.exists():
            return records
        with self.dat_path.open("r", encoding="utf-8") as handle:
            for line_num, line in enumerate(handle, start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    data = json.loads(stripped)
                    records.append(VaultRecord(**data))
                except Exception as exc:
                    raise ValueError(
                        f"Corrupted record at line {line_num} in {self.dat_path}: {exc}"
                    ) from exc
        return records

    def get_chain_tip(self) -> Tuple[int, str, str]:
        records = self.load_records()
        if not records:
            return 1, GENESIS_HASH_384, GENESIS_HASH_512
        last = records[-1]
        return last.seq + 1, last.entry_sha384, last.entry_sha512

    def append_record(self, record: VaultRecord) -> VaultRecord:
        h384, h512 = record.compute_hashes()
        record.entry_sha384 = h384
        record.entry_sha512 = h512
        with self.dat_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(asdict(record), sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        self.write_anchor(record)
        return record

    def write_anchor(self, latest_record: VaultRecord) -> Dict[str, Any]:
        anchor_data = {
            "anchored_at_utc": datetime.now(timezone.utc).isoformat(),
            "seq": latest_record.seq,
            "tip_sha384": latest_record.entry_sha384,
            "tip_sha512": latest_record.entry_sha512,
            "dat_file": str(self.dat_path.name),
            "dat_size_bytes": self.dat_path.stat().st_size if self.dat_path.exists() else 0,
        }
        with self.anchor_path.open("w", encoding="utf-8") as handle:
            json.dump(anchor_data, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        return anchor_data

    def verify_chain(self) -> Dict[str, Any]:
        errors: List[str] = []
        records: List[VaultRecord] = []
        try:
            records = self.load_records()
        except Exception as exc:
            errors.append(str(exc))

        expected_prev_384 = GENESIS_HASH_384
        expected_prev_512 = GENESIS_HASH_512
        expected_seq = 1

        for rec in records:
            if rec.seq != expected_seq:
                errors.append(f"Sequence mismatch at seq={rec.seq}, expected {expected_seq}")
            if rec.prev_sha384 != expected_prev_384:
                errors.append(f"SHA-384 link break at seq={rec.seq}")
            if rec.prev_sha512 != expected_prev_512:
                errors.append(f"SHA-512 link break at seq={rec.seq}")
            calc_384, calc_512 = rec.compute_hashes()
            if calc_384 != rec.entry_sha384:
                errors.append(f"SHA-384 content digest mismatch at seq={rec.seq}")
            if calc_512 != rec.entry_sha512:
                errors.append(f"SHA-512 content digest mismatch at seq={rec.seq}")
            expected_prev_384 = rec.entry_sha384
            expected_prev_512 = rec.entry_sha512
            expected_seq += 1

        anchor_match = True
        if self.anchor_path.exists():
            try:
                anchor_payload = json.loads(self.anchor_path.read_text(encoding="utf-8"))
                if records:
                    tip = records[-1]
                    if (
                        anchor_payload.get("tip_sha384") != tip.entry_sha384
                        or anchor_payload.get("tip_sha512") != tip.entry_sha512
                        or anchor_payload.get("seq") != tip.seq
                    ):
                        anchor_match = False
                        errors.append("Anchor file tip does not match ledger tip.")
            except Exception as exc:
                anchor_match = False
                errors.append(f"Failed to parse anchor file: {exc}")
        elif records:
            anchor_match = False
            errors.append("Missing .anchor file for non-empty ledger.")

        report = {
            "verified_at_utc": datetime.now(timezone.utc).isoformat(),
            "vault_dir": str(self.vault_dir.resolve()),
            "record_count": len(records),
            "anchor_present": self.anchor_path.exists(),
            "anchor_matches_tip": anchor_match,
            "tip_sha384": records[-1].entry_sha384 if records else GENESIS_HASH_384,
            "tip_sha512": records[-1].entry_sha512 if records else GENESIS_HASH_512,
            "chain_verification": {
                "valid": len(errors) == 0,
                "error_count": len(errors),
                "errors": errors,
            },
            "recent_records": [asdict(r) for r in records[-10:]][::-1],
        }
        self.verify_path.write_text(
            json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
        )
        return report


class IsolationSanitizer:
    FORBIDDEN_MARKERS = (
        "background_profile:",
        "cross_session_id:",
        "stored_identity:",
        "previous_chat_context:",
    )

    def __init__(self) -> None:
        self.session_salt = hashlib.sha256(os.urandom(32)).hexdigest()[:16]

    def sanitize(self, text: str) -> Tuple[str, bool]:
        contaminated = False
        cleaned = text
        for marker in self.FORBIDDEN_MARKERS:
            idx = cleaned.lower().find(marker)
            if idx != -1:
                contaminated = True
                cleaned = cleaned[:idx].strip()
        return cleaned, contaminated


def check_endpoint_reachable(endpoint: str, timeout_sec: float = 1.0) -> bool:
    parsed = urlparse(endpoint)
    base_url = f"{parsed.scheme}://{parsed.netloc}/v1/models"
    req = urllib.request.Request(base_url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            return 200 <= getattr(resp, "status", 200) < 500
    except Exception:
        return False


def query_vllm_endpoint(
    endpoint: str,
    model: str,
    prompt: str,
    system_prompt: Optional[str] = None,
    api_key: Optional[str] = None,
    timeout_sec: Optional[float] = None,
    simulate: bool = False,
    max_tokens: Optional[int] = None,
    temperature: float = 0.0,
) -> Tuple[str, float, Dict[str, Any]]:
    start = time.perf_counter()

    if simulate:
        digest_preview = hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]
        response_text = f"[SIMULATED_VLLM_OK] prompt_sig={digest_preview} :: ACK"
        latency_ms = (time.perf_counter() - start) * 1000.0
        return response_text, latency_ms, {"simulated": True, "http_status": 200}

    messages: List[Dict[str, str]] = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": prompt})

    request_payload: Dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
    }
    if max_tokens is not None:
        request_payload["max_tokens"] = max_tokens

    headers = {"Content-Type": "application/json"}
    token = api_key or os.environ.get("VLLM_API_KEY", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(request_payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    try:
        urlopen_kwargs: Dict[str, Any] = {}
        if timeout_sec is not None:
            urlopen_kwargs["timeout"] = timeout_sec
        with urllib.request.urlopen(req, **urlopen_kwargs) as resp:
            raw = resp.read().decode("utf-8")
            parsed = json.loads(raw)
            choices = parsed.get("choices", [])
            content = ""
            if choices:
                msg = choices[0].get("message") or {}
                content = msg.get("content") or choices[0].get("text") or ""
            latency_ms = (time.perf_counter() - start) * 1000.0
            return content.strip(), latency_ms, {
                "simulated": False,
                "http_status": getattr(resp, "status", 200),
                "usage": parsed.get("usage", {}),
            }
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Endpoint request failed ({endpoint}): {exc}") from exc


def run_probe_cycle(
    vault: CryptographicVault,
    endpoint: str,
    model: str,
    prompts: List[str],
    simulate: bool = False,
    api_key: Optional[str] = None,
    timeout_sec: Optional[float] = None,
    max_tokens: Optional[int] = None,
    temperature: float = 0.0,
) -> Dict[str, Any]:
    sanitizer = IsolationSanitizer()
    for raw_prompt in prompts:
        clean_prompt, contaminated = sanitizer.sanitize(raw_prompt)
        next_seq, prev_384, prev_512 = vault.get_chain_tip()
        response_text, latency_ms, meta = query_vllm_endpoint(
            endpoint=endpoint,
            model=model,
            prompt=clean_prompt,
            api_key=api_key,
            timeout_sec=timeout_sec,
            simulate=simulate,
            max_tokens=max_tokens,
            temperature=temperature,
        )
        meta["session_salt"] = sanitizer.session_salt
        meta["contamination_scrubbed"] = contaminated
        record = VaultRecord(
            seq=next_seq,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            mode="simulate" if simulate else "live",
            prompt=clean_prompt,
            response_text=response_text,
            endpoint=endpoint,
            model=model,
            latency_ms=latency_ms,
            prev_sha384=prev_384,
            prev_sha512=prev_512,
            metadata=meta,
        )
        vault.append_record(record)
    return vault.verify_chain()


def run_dual_brain_pipeline(
    vault: CryptographicVault,
    log_file_path: str,
    endpoint: str,
    model: str,
    output_script: str,
    api_key: Optional[str] = None,
    simulate: bool = False,
) -> Dict[str, Any]:
    sanitizer = IsolationSanitizer()

    if simulate and not os.path.exists(log_file_path):
        raw_logs = "[SIM_SYSDIAGNOSE] kernel: proc 4182 (unsigned_agent) attempted mount rw on /System"
    else:
        if not os.path.exists(log_file_path):
            raise FileNotFoundError(f"Log file not found at {log_file_path}")
        with open(log_file_path, "r", errors="ignore") as f:
            raw_logs = f.read(10000)

    log_sha256 = hashlib.sha256(raw_logs.encode("utf-8")).hexdigest()
    clean_logs, contaminated = sanitizer.sanitize(raw_logs)

    bonsai_prompt = (
        f"[LOG_SHA256:{log_sha256}]\nSystem logs:\n\n{clean_logs}\n\n"
        "Identify the threat, list involved PIDs, and explain the objective."
    )
    t0 = time.perf_counter()
    if simulate:
        sig = hashlib.sha256(bonsai_prompt.encode("utf-8")).hexdigest()[:16]
        bonsai_findings = (
            f"[SIMULATED_BONSAI_FORENSICS sig={sig}]\n"
            "- Threat: Unsigned helper attempting privileged mount.\n"
            "- PIDs: 4182\n"
            "- Objective: Modify protected system path."
        )
        bonsai_lat = (time.perf_counter() - t0) * 1000.0
        bonsai_meta: Dict[str, Any] = {"simulated": True, "stage": "bonsai_analysis"}
    else:
        bonsai_findings, bonsai_lat, bonsai_meta = query_vllm_endpoint(
            endpoint=endpoint,
            model=model,
            prompt=bonsai_prompt,
            system_prompt="You are a forensic analyst identifying rogue processes and anomalies.",
            api_key=api_key,
            simulate=False,
            max_tokens=1500,
            temperature=0.1,
        )
        bonsai_meta["stage"] = "bonsai_analysis"

    bonsai_meta["session_salt"] = sanitizer.session_salt
    bonsai_meta["contamination_scrubbed"] = contaminated
    bonsai_meta["log_sha256"] = log_sha256

    seq1, p384_1, p512_1 = vault.get_chain_tip()
    vault.append_record(
        VaultRecord(
            seq=seq1,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            mode="simulate" if simulate else "live",
            prompt=bonsai_prompt,
            response_text=bonsai_findings,
            endpoint=endpoint,
            model=model,
            latency_ms=bonsai_lat,
            prev_sha384=p384_1,
            prev_sha512=p512_1,
            metadata=bonsai_meta,
        )
    )

    remediation_prompt = (
        f"Based on this forensic analysis:\n\n{bonsai_findings}\n\n"
        "Provide defensive remediation commands and checks. Output ONLY code."
    )
    t1 = time.perf_counter()
    if simulate:
        sig2 = hashlib.sha256(remediation_prompt.encode("utf-8")).hexdigest()[:16]
        remediation_code = (
            f"#!/usr/bin/env bash\n# [SIMULATED_REMEDIATION sig={sig2}]\n"
            "echo '[*] Auditing suspicious process 4182 (read-only check)'\n"
            "ps -p 4182 -o pid,ppid,comm || true\n"
        )
        rem_lat = (time.perf_counter() - t1) * 1000.0
        rem_meta: Dict[str, Any] = {"simulated": True, "stage": "remediation_script"}
    else:
        remediation_code, rem_lat, rem_meta = query_vllm_endpoint(
            endpoint=endpoint,
            model=model,
            prompt=remediation_prompt,
            system_prompt="You are a systems engineer generating defensive remediation scripts.",
            api_key=api_key,
            simulate=False,
            max_tokens=1500,
            temperature=0.1,
        )
        rem_meta["stage"] = "remediation_script"

    rem_meta["session_salt"] = sanitizer.session_salt
    seq2, p384_2, p512_2 = vault.get_chain_tip()
    vault.append_record(
        VaultRecord(
            seq=seq2,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            mode="simulate" if simulate else "live",
            prompt=remediation_prompt,
            response_text=remediation_code,
            endpoint=endpoint,
            model=model,
            latency_ms=rem_lat,
            prev_sha384=p384_2,
            prev_sha512=p512_2,
            metadata=rem_meta,
        )
    )

    out_path = Path(output_script)
    out_path.write_text(remediation_code, encoding="utf-8")

    report = vault.verify_chain()
    report["session_salt"] = sanitizer.session_salt
    report["log_sha256"] = log_sha256
    report["output_script"] = str(out_path.resolve())
    return report


def generate_stream_packet() -> str:
    mem_addr = f"0x{random.randint(0x0010, 0x00FF):04X}"
    raw_bytes = " ".join(f"{random.randint(0x00, 0xFF):02X}" for _ in range(6))
    core_load = f"CORE_{random.randint(1, 2)}: {random.randint(30, 95)}%"
    return f"{mem_addr} // {core_load} // RAW: {raw_bytes}"


def run_stream_cli(pacing_sec: float = DEFAULT_PACING_SEC) -> None:
    print(f"[SERVER INITIALIZED] CLI Stream Mode | Pacing: {pacing_sec}s")
    print(f"[THEME ENFORCED] BG: {BG_COLOR} | TEXT: {TXT_COLOR}\n")
    try:
        while True:
            print(generate_stream_packet(), flush=True)
            time.sleep(pacing_sec)
    except KeyboardInterrupt:
        print("\n[SERVER OFFLINE] Stream cut safely.")


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_stream_server(
    vault: CryptographicVault,
    host: str = DEFAULT_BRIDGE_HOST,
    port: int = DEFAULT_STREAM_PORT,
    pacing_sec: float = DEFAULT_PACING_SEC,
    allow_non_loopback: bool = False,
) -> None:
    enforce_loopback(f"http://{host}:{port}", bridge_host=host, allow_non_loopback=allow_non_loopback)

    class StreamHandler(http.server.BaseHTTPRequestHandler):
        def _cors(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self._cors()
            self.end_headers()

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/raw_stream":
                self.send_response(200)
                self._cors()
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                try:
                    while True:
                        msg = f"data: {generate_stream_packet()}\n\n".encode("utf-8")
                        self.wfile.write(msg)
                        self.wfile.flush()
                        time.sleep(pacing_sec)
                except (BrokenPipeError, ConnectionResetError):
                    return
            elif parsed.path == "/packet":
                body = json.dumps({"packet": generate_stream_packet(), "theme": TXT_COLOR}).encode("utf-8")
                self.send_response(200)
                self._cors()
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self._cors()
                self.end_headers()

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/execute":
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
                data = json.loads(raw or "{}")
                hex_payload = str(data.get("hex", "00"))
                seq, p384, p512 = vault.get_chain_tip()
                rec = vault.append_record(
                    VaultRecord(
                        seq=seq,
                        timestamp_utc=datetime.now(timezone.utc).isoformat(),
                        mode="hex_stream",
                        prompt=f"HEX_BLOCK:{hex_payload}",
                        response_text="EXECUTION COMPLETE",
                        endpoint=f"http://{host}:{port}/execute",
                        model="hex-stream",
                        latency_ms=0.0,
                        prev_sha384=p384,
                        prev_sha512=p512,
                        metadata={"hex": hex_payload},
                    )
                )
                body = json.dumps({"status": "EXECUTION COMPLETE", "record": asdict(rec)}).encode("utf-8")
                self.send_response(200)
                self._cors()
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self._cors()
                self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            sys.stdout.write(f"[STREAM] {self.address_string()} - {format % args}\n")

    with _ThreadedHTTPServer((host, port), StreamHandler) as server:
        print(f"[SERVER INITIALIZED] Listening on http://{host}:{port} (pacing={pacing_sec}s)")
        print(f"[THEME ENFORCED] BG: {BG_COLOR} | TEXT: {TXT_COLOR}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n[SERVER OFFLINE] Stream cut safely.")


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>vLLM Vault Blackbox Bridge</title>
  <style>
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #0b0f17; color: #e6edf7; padding: 16px; }
    .box { max-width: 780px; margin: 0 auto; background: #131a26; border: 1px solid #243044; border-radius: 12px; padding: 16px; }
    .row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
    button { background: #2563eb; color: #fff; border: none; border-radius: 8px; padding: 10px 14px; font-weight: 600; cursor: pointer; }
    input { flex: 1; min-width: 220px; background: #090d14; color: #e6edf7; border: 1px solid #243044; border-radius: 8px; padding: 10px; }
    pre { background: #090d14; border: 1px solid #243044; border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 12px; color: #93c5fd; margin-top: 12px; }
  </style>
</head>
<body>
  <div class="box">
    <h2 style="margin:0;">vLLM Vault Blackbox Bridge</h2>
    <div class="row">
      <input id="promptInput" type="text" value="SYSTEM_INTEGRITY_PROBE_01" />
      <button onclick="runRoute('/run/auto')">Run Auto</button>
      <button onclick="runRoute('/run/simulate')">Simulate</button>
      <button onclick="runRoute('/run/live')">Live vLLM</button>
      <button onclick="runRoute('/status')">Verify</button>
    </div>
    <pre id="out">{}</pre>
  </div>
  <script>
    async function runRoute(route) {
      const p = encodeURIComponent(document.getElementById('promptInput').value || 'SYSTEM_INTEGRITY_PROBE_01');
      const url = route.startsWith('/run/') ? `${route}?prompt=${p}` : route;
      const res = await fetch(url);
      document.getElementById('out').textContent = JSON.stringify(await res.json(), null, 2);
    }
    runRoute('/status');
  </script>
</body>
</html>
"""


def start_local_bridge(
    vault: CryptographicVault,
    endpoint: str,
    model: str,
    host: str = DEFAULT_BRIDGE_HOST,
    port: int = DEFAULT_BRIDGE_PORT,
    api_key: Optional[str] = None,
    timeout_sec: Optional[float] = None,
    max_tokens: Optional[int] = None,
    temperature: float = 0.0,
    allow_non_loopback: bool = False,
) -> None:
    enforce_loopback(endpoint=endpoint, bridge_host=host, allow_non_loopback=allow_non_loopback)

    class VaultBridgeHandler(http.server.BaseHTTPRequestHandler):
        def _send_cors_headers(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self._send_cors_headers()
            self.end_headers()

        def _send_html(self, status_code: int, html: str) -> None:
            encoded = html.encode("utf-8")
            self.send_response(status_code)
            self._send_cors_headers()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
            encoded = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
            self.send_response(status_code)
            self._send_cors_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def _build_status_report(self) -> Dict[str, Any]:
            report = vault.verify_chain()
            report["endpoint"] = endpoint
            report["bridge_host"] = host
            report["endpoint_reachable"] = check_endpoint_reachable(endpoint)
            return report

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            route = parsed.path
            qs = parse_qs(parsed.query)
            prompt = qs.get("prompt", ["SYSTEM_INTEGRITY_PROBE_01"])[0]

            if route == "/":
                self._send_html(200, DASHBOARD_HTML)
            elif route in ("/status", "/verify"):
                self._send_json(200, self._build_status_report())
            elif route == "/run/auto":
                try:
                    use_sim = not check_endpoint_reachable(endpoint)
                    run_probe_cycle(
                        vault=vault, endpoint=endpoint, model=model, prompts=[prompt],
                        simulate=use_sim, api_key=api_key, timeout_sec=timeout_sec,
                        max_tokens=max_tokens, temperature=temperature,
                    )
                    self._send_json(200, self._build_status_report())
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
            elif route == "/run/simulate":
                try:
                    run_probe_cycle(
                        vault=vault, endpoint=endpoint, model=model, prompts=[prompt],
                        simulate=True, api_key=api_key, timeout_sec=timeout_sec,
                        max_tokens=max_tokens, temperature=temperature,
                    )
                    self._send_json(200, self._build_status_report())
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
            elif route == "/run/live":
                try:
                    run_probe_cycle(
                        vault=vault, endpoint=endpoint, model=model, prompts=[prompt],
                        simulate=False, api_key=api_key, timeout_sec=timeout_sec,
                        max_tokens=max_tokens, temperature=temperature,
                    )
                    self._send_json(200, self._build_status_report())
                except Exception as exc:
                    self._send_json(502, {"error": str(exc)})
            else:
                self._send_json(404, {"error": "Not found"})

        def log_message(self, format: str, *args: Any) -> None:
            sys.stdout.write(f"[BRIDGE] {self.address_string()} - {format % args}\n")

    with _ThreadedHTTPServer((host, port), VaultBridgeHandler) as httpd:
        print(f"Vault Web UI & Bridge running at http://{host}:{port}")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down Vault Web UI & Bridge.")


def _start_mock_vllm(model_id: str) -> Tuple[_ThreadedHTTPServer, str]:
    class SimHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, body: Dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path.rstrip("/") == "/v1/models":
                self._send_json(200, {"object": "list", "data": [{"id": model_id, "object": "model"}]})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path.rstrip("/") != "/v1/chat/completions":
                self._send_json(404, {"error": "not_found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            body = json.loads(raw_body or "{}")
            messages = body.get("messages") or []
            user_text = str(messages[-1].get("content", "")) if messages else ""
            port = self.server.server_address[1]
            self._send_json(
                200,
                {
                    "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": model_id,
                    "choices": [{
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": f"[MOCK_VLLM_LOOPBACK:{port}] Verified ({len(user_text)} chars).",
                        },
                        "finish_reason": "stop",
                    }],
                },
            )

    server = _ThreadedHTTPServer(("127.0.0.1", 0), SimHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{port}/v1/chat/completions"


def run_batch_simulation(base_dir: str = "./vault_artifacts/sim_batch") -> Dict[str, Any]:
    server, endpoint = _start_mock_vllm("sim-local-vllm")
    root = Path(base_dir)
    root.mkdir(parents=True, exist_ok=True)
    subjects = ["sim_local_loopback_primary", "sim_local_loopback_secondary"]
    results: List[Dict[str, Any]] = []
    try:
        for subj in subjects:
            vault = CryptographicVault(root, ledger_name=subj)
            report = run_probe_cycle(
                vault=vault,
                endpoint=endpoint,
                model="sim-local-vllm",
                prompts=[f"BATCH_INTEGRITY_PROBE::{subj}"],
                simulate=False,
            )
            replay_report = vault.verify_chain()
            results.append({
                "subject": subj,
                "chain_valid": report["chain_verification"]["valid"],
                "replay_ok": replay_report["chain_verification"]["valid"],
                "record_count": replay_report["record_count"],
                "tip_sha384": replay_report["tip_sha384"],
            })
        return {
            "simulation": True,
            "mock_endpoint": endpoint,
            "results": results,
        }
    finally:
        server.shutdown()
        server.server_close()


def unpack_repo(target_dir: str = "./vllm_vault_release") -> Dict[str, Any]:
    """Write README, LICENSE, and manifest to disk for standalone publishing."""
    repo = Path(target_dir).expanduser()
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "LICENSE").write_text(MIT_LICENSE_TEXT, encoding="utf-8")
    (repo / "README.md").write_text(README_TEXT, encoding="utf-8")
    manifest = {
        "name": "Unified vLLM Vault Blackbox",
        "version": VERSION,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "files": ["complete_vllm_vault_system.py", "LICENSE", "README.md"],
    }
    (repo / "release_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8"
    )
    return {
        "ok": True,
        "directory": str(repo.resolve()),
        "files_written": ["LICENSE", "README.md", "release_manifest.json"],
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Complete Credential-Free vLLM Vault System")
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT, help="OpenAI-compatible endpoint URL")
    parser.add_argument("--base-url", default=None, help="Base URL alias (e.g. http://127.0.0.1:8000/v1)")
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Model identifier")
    parser.add_argument("--api-key", default=None, help="Optional bearer token (or set VLLM_API_KEY)")
    parser.add_argument("--vault-dir", default=DEFAULT_VAULT_DIR, help="Directory for .dat, .anchor, and *_verify.json")
    parser.add_argument("--ledger-name", default="blackbox_vault", help="Base filename for vault artifacts")
    parser.add_argument("--target-file", default=None, help="Explicit .dat ledger file path")
    parser.add_argument("--anchor-file", default=None, help="Explicit .anchor checkpoint file path")
    parser.add_argument("--report-file", default=None, help="Explicit verification/report output path")
    parser.add_argument("--replay-output", default=None, help="Output .dat path written during --reverify")
    parser.add_argument("--prompt", action="append", default=[], help="Probe prompt (can be repeated)")
    parser.add_argument("--log-file", default=None, help="Log file path for dual-brain forensic pipeline")
    parser.add_argument("--output-script", default="counter_measures.sh", help="Remediation script output path")
    parser.add_argument("--cli", action="store_true", help="Run a single CLI probe cycle")
    parser.add_argument("--simulate", action="store_true", help="Use deterministic simulated responses")
    parser.add_argument("--live", action="store_true", help="Require live endpoint call in CLI mode")
    parser.add_argument("--verify-only", action="store_true", help="Verify ledger & anchor without new writes")
    parser.add_argument("--reverify", action="store_true", help="Re-verify chain and optionally export copy")
    parser.add_argument("--dry-run", action="store_true", help="Do not re-execute live calls during reverify")
    parser.add_argument("--batch-simulate", action="store_true", help="Run self-contained mock server batch test")
    parser.add_argument("--stream-cli", action="store_true", help="Stream paced telemetry packets to stdout")
    parser.add_argument("--stream-serve", action="store_true", help="Start HTTP stream & /execute vault server")
    parser.add_argument("--stream-port", type=int, default=DEFAULT_STREAM_PORT, help="Stream server port")
    parser.add_argument("--pacing", type=float, default=DEFAULT_PACING_SEC, help="Stream pacing interval in seconds")
    parser.add_argument("--serve", action="store_true", help="Start local Vault Web UI & JSON bridge")
    parser.add_argument("--bridge-host", default=DEFAULT_BRIDGE_HOST, help="Bind host for local bridge")
    parser.add_argument("--bridge-port", type=int, default=DEFAULT_BRIDGE_PORT, help="Bind port for local bridge")
    parser.add_argument("--max-tokens", type=int, default=None, help="Optional max_tokens override")
    parser.add_argument("--timeout", type=float, default=None, help="Optional HTTP timeout in seconds")
    parser.add_argument("--temperature", type=float, default=0.0, help="Sampling temperature")
    parser.add_argument("--allow-non-loopback", action="store_true", help="Allow non-loopback hosts/endpoints")
    parser.add_argument("--unpack-repo", action="store_true", help="Write README, LICENSE, and manifest to ./vllm_vault_release/")
    parser.add_argument("--unpack-dir", default="./vllm_vault_release", help="Target directory for --unpack-repo")
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    if args.unpack_repo:
        print(json.dumps(unpack_repo(args.unpack_dir), indent=2))
        return 0

    if args.stream_cli:
        run_stream_cli(pacing_sec=args.pacing)
        return 0

    if args.batch_simulate:
        sim = run_batch_simulation()
        print(json.dumps(sim, indent=2))
        return 0 if all(r["chain_valid"] and r["replay_ok"] for r in sim["results"]) else 1

    if args.base_url and args.endpoint == DEFAULT_ENDPOINT:
        url = args.base_url.rstrip("/")
        args.endpoint = f"{url}/chat/completions" if not url.endswith("/chat/completions") else url

    if args.target_file and args.vault_dir == DEFAULT_VAULT_DIR:
        tf = Path(args.target_file).expanduser()
        args.vault_dir = str(tf.parent) if str(tf.parent) else "."
        args.ledger_name = tf.stem

    try:
        enforce_loopback(
            endpoint=args.endpoint,
            bridge_host=args.bridge_host,
            allow_non_loopback=args.allow_non_loopback,
        )
        vault = CryptographicVault(Path(args.vault_dir), ledger_name=args.ledger_name)
        if args.anchor_file:
            vault.anchor_path = Path(args.anchor_file).expanduser()
            vault.anchor_path.parent.mkdir(parents=True, exist_ok=True)

        if args.stream_serve:
            start_stream_server(
                vault=vault,
                host=args.bridge_host,
                port=args.stream_port,
                pacing_sec=args.pacing,
                allow_non_loopback=args.allow_non_loopback,
            )
            return 0

        if args.verify_only or args.reverify:
            report = vault.verify_chain()
            if args.reverify:
                records = vault.load_records()
                report["ok"] = report["chain_verification"]["valid"]
                report["dry_run"] = bool(args.dry_run)
                report["reverified_count"] = len(records)
                report["reverify_semantics"] = (
                    "Re-hash and re-verify all records; export a byte-identical copy "
                    "of the ledger to --replay-output if provided. This does not "
                    "re-execute the original tool calls."
                )
                if args.replay_output:
                    out_p = Path(args.replay_output).expanduser()
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    with out_p.open("w", encoding="utf-8") as handle:
                        for rec in records:
                            handle.write(json.dumps(asdict(rec), sort_keys=True) + "\n")
                    report["replay_output"] = str(out_p.resolve())
            if args.report_file:
                rep_p = Path(args.report_file).expanduser()
                rep_p.parent.mkdir(parents=True, exist_ok=True)
                rep_p.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
            print(json.dumps(report, indent=2))
            return 0 if report["chain_verification"]["valid"] else 1

        if args.log_file:
            report = run_dual_brain_pipeline(
                vault=vault,
                log_file_path=args.log_file,
                endpoint=args.endpoint,
                model=args.model,
                output_script=args.output_script,
                api_key=args.api_key,
                simulate=args.simulate,
            )
            if args.report_file:
                rep_p = Path(args.report_file).expanduser()
                rep_p.parent.mkdir(parents=True, exist_ok=True)
                rep_p.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
            print(json.dumps(report, indent=2))
            return 0 if report["chain_verification"]["valid"] else 1

        if args.cli or args.prompt:
            prompts = args.prompt if args.prompt else ["SYSTEM_INTEGRITY_PROBE_01"]
            use_sim = args.simulate or (not args.live and not check_endpoint_reachable(args.endpoint))
            report = run_probe_cycle(
                vault=vault,
                endpoint=args.endpoint,
                model=args.model,
                prompts=prompts,
                simulate=use_sim,
                api_key=args.api_key,
                timeout_sec=args.timeout,
                max_tokens=args.max_tokens,
                temperature=args.temperature,
            )
            if args.report_file:
                rep_p = Path(args.report_file).expanduser()
                rep_p.parent.mkdir(parents=True, exist_ok=True)
                rep_p.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
            print(json.dumps(report, indent=2))
            return 0 if report["chain_verification"]["valid"] else 1

        start_local_bridge(
            vault=vault,
            endpoint=args.endpoint,
            model=args.model,
            host=args.bridge_host,
            port=args.bridge_port,
            api_key=args.api_key,
            timeout_sec=args.timeout,
            max_tokens=args.max_tokens,
            temperature=args.temperature,
            allow_non_loopback=args.allow_non_loopback,
        )
        return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main()) 
