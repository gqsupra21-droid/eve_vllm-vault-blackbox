#!/usr/bin/env python3
"""Hardened Vault Gatekeeper v0.3: C++/Rust Bridge, Model Weight Attestation, ZK Commitments, Polymorphic Framing & Canary Mode."""

import argparse
import base64
import ctypes
import hashlib
import hmac
import http.server
import ipaddress
import json
import mmap
import os
import platform
import secrets
import shutil
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib
from pathlib import Path
from urllib.parse import urlsplit

MAX_BODY_BYTES = 1_048_576  # 1 MiB strict payload limit
REPLAY_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_REQUESTS = 60
RATE_LIMIT_WINDOW_SECONDS = 60
GENESIS_SHA384 = "0" * 96
GENESIS_SHA512 = "0" * 128

# Polymorphic framing tags
FRAME_JSON = "01"
FRAME_ZLIB = "02"
FRAME_XORM = "03"


def emit_json(event: str, **fields) -> None:
    payload = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": event,
        **fields,
    }
    print(json.dumps(payload, separators=(",", ":"), sort_keys=True), flush=True)


def canonical_json(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def is_loopback(host: str) -> bool:
    if host in ("127.0.0.1", "localhost", "::1"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def attest_model_weights_mmap(model_path: Path) -> str:
    """Streams mmap'd model weights to compute bit-perfect SHA-512 fingerprint."""
    h = hashlib.sha512()
    size = model_path.stat().st_size
    if size == 0:
        return h.hexdigest()
    with model_path.open("rb") as fh:
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            chunk = 8 * 1024 * 1024
            for offset in range(0, size, chunk):
                h.update(mm[offset : offset + chunk])
    return h.hexdigest()


def encode_polymorphic_line(record: dict) -> str:
    """Encodes a record using OS entropy across JSON (01), zlib (02), or XOR-masked (03)."""
    raw = canonical_json(record)
    mode = secrets.choice((FRAME_JSON, FRAME_ZLIB, FRAME_XORM))
    if mode == FRAME_JSON:
        return FRAME_JSON + raw.decode("utf-8")
    if mode == FRAME_ZLIB:
        return FRAME_ZLIB + base64.b64encode(zlib.compress(raw, level=6)).decode("ascii")
    mask_seed = os.urandom(16)
    keystream = hashlib.shake_256(mask_seed).digest(len(raw))
    masked = bytes(a ^ b for a, b in zip(raw, keystream))
    return FRAME_XORM + base64.b64encode(mask_seed + masked).decode("ascii")


def decode_polymorphic_line(line: str) -> dict:
    """Decodes either standard JSON lines ('{...}') or polymorphic-framed lines."""
    if line.startswith("{"):
        return json.loads(line)
    tag = line[:2]
    body = line[2:]
    if tag == FRAME_JSON:
        return json.loads(body)
    if tag == FRAME_ZLIB:
        return json.loads(zlib.decompress(base64.b64decode(body)).decode("utf-8"))
    if tag == FRAME_XORM:
        blob = base64.b64decode(body)
        mask_seed, masked = blob[:16], blob[16:]
        keystream = hashlib.shake_256(mask_seed).digest(len(masked))
        raw = bytes(a ^ b for a, b in zip(masked, keystream))
        return json.loads(raw.decode("utf-8"))
    raise ValueError(f"Unknown ledger frame tag: {tag!r}")


def make_zk_commitment(value: object) -> dict:
    """Creates a salted SHA-512 commitment so plaintext can stay off-ledger until disclosed."""
    salt = secrets.token_hex(32)
    raw = canonical_json(value)
    digest = hashlib.sha512(bytes.fromhex(salt) + raw).hexdigest()
    return {"commitment_sha512": digest, "salt_hex": salt}


class NativeBridge:
    """Loads optional or required Rust (libvalidator) and C++ (libguardian) shared libraries."""

    def __init__(self, base_dir: Path, require_native: bool = False):
        base_dir = base_dir.resolve()
        ext = ".dylib" if platform.system() == "Darwin" else ".so"
        self.rust_lib = None
        self.cpp_lib = None

        rust_path = base_dir / f"libvalidator{ext}"
        cpp_path = base_dir / f"libguardian{ext}"

        if rust_path.exists():
            lib = ctypes.CDLL(str(rust_path))
            lib.verify_hmac_rust.argtypes = [
                ctypes.c_char_p,
                ctypes.c_size_t,
                ctypes.c_char_p,
                ctypes.c_size_t,
                ctypes.c_char_p,
                ctypes.c_size_t,
            ]
            lib.verify_hmac_rust.restype = ctypes.c_int
            self.rust_lib = lib
        elif require_native:
            raise RuntimeError(f"Required native Rust library missing: {rust_path}")

        if cpp_path.exists():
            lib = ctypes.CDLL(str(cpp_path))
            lib.lock_memory.argtypes = []
            lib.lock_memory.restype = ctypes.c_int
            lib.lock_ledger_file.argtypes = [ctypes.c_char_p]
            lib.lock_ledger_file.restype = ctypes.c_int
            lib.unlock_ledger_file.argtypes = [ctypes.c_int]
            lib.unlock_ledger_file.restype = None
            if hasattr(lib, "sample_hw_telemetry"):
                lib.sample_hw_telemetry.argtypes = [ctypes.c_char_p, ctypes.c_int]
                lib.sample_hw_telemetry.restype = ctypes.c_int
            self.cpp_lib = lib
        elif require_native:
            raise RuntimeError(f"Required native C++ library missing: {cpp_path}")

    def sample_telemetry_hash(self) -> dict | None:
        if not self.cpp_lib or not hasattr(self.cpp_lib, "sample_hw_telemetry"):
            return None
        buf = ctypes.create_string_buffer(512)
        n = self.cpp_lib.sample_hw_telemetry(buf, len(buf))
        if n <= 0:
            return None
        raw = buf.value[:n]
        return {
            "telemetry": json.loads(raw.decode("utf-8")),
            "telemetry_sha384": hashlib.sha384(raw).hexdigest(),
        }


class KeyManager:
    """Manages trusted component keys, rotation, revocation, and strict anti-self-attestation."""

    def __init__(self, keystore_path: Path, native: NativeBridge | None = None):
        self.path = keystore_path
        self.native = native
        self._lock = threading.Lock()
        self.keys: dict[str, dict] = {}
        self._load_or_init()

    def _load_or_init(self) -> None:
        if self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.keys = data.get("keys", {})
        else:
            self.keys = {}
            self._persist()

    def _persist(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"keys": self.keys}, indent=2, sort_keys=True), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def register_key(self, key_id: str, role: str, secret_hex: str | None = None, ttl_seconds: int = 86400) -> dict:
        if role not in ("console", "telemetry", "admin"):
            raise ValueError(f"Unsupported role: {role}")
        with self._lock:
            now = int(time.time())
            secret = secret_hex or secrets.token_hex(32)
            entry = {
                "key_id": key_id,
                "role": role,
                "secret_hex": secret,
                "status": "active",
                "created_at": now,
                "expires_at": now + ttl_seconds,
            }
            self.keys[key_id] = entry
            self._persist()
            return entry

    def rotate_key(self, old_key_id: str, new_key_id: str, ttl_seconds: int = 86400) -> dict:
        with self._lock:
            if old_key_id not in self.keys:
                raise KeyError(f"Unknown key_id: {old_key_id}")
            old = self.keys[old_key_id]
            old["status"] = "rotated"
            old["rotated_at"] = int(time.time())
            now = int(time.time())
            entry = {
                "key_id": new_key_id,
                "role": old["role"],
                "secret_hex": secrets.token_hex(32),
                "status": "active",
                "created_at": now,
                "expires_at": now + ttl_seconds,
            }
            self.keys[new_key_id] = entry
            self._persist()
            return entry

    def revoke_key(self, key_id: str) -> None:
        with self._lock:
            if key_id not in self.keys:
                raise KeyError(f"Unknown key_id: {key_id}")
            self.keys[key_id]["status"] = "revoked"
            self.keys[key_id]["revoked_at"] = int(time.time())
            self._persist()

    def verify_request(
        self,
        key_id: str,
        timestamp_str: str,
        nonce: str,
        signature_hex: str,
        method: str,
        path: str,
        body: bytes,
        required_roles: tuple[str, ...],
    ) -> tuple[bool, str]:
        with self._lock:
            entry = self.keys.get(key_id)
            if not entry:
                return False, "unknown_key_id"
            if entry.get("status") != "active":
                return False, f"key_{entry.get('status', 'inactive')}"
            now = int(time.time())
            if now > int(entry.get("expires_at", 0)):
                return False, "key_expired"
            if entry.get("role") not in required_roles:
                return False, "unauthorized_role"

            try:
                ts = int(timestamp_str)
            except (TypeError, ValueError):
                return False, "invalid_timestamp"

            if abs(now - ts) > REPLAY_WINDOW_SECONDS:
                return False, "timestamp_outside_replay_window"
            if not nonce or len(nonce) < 8 or len(nonce) > 128:
                return False, "invalid_nonce"

            body_sha256 = hashlib.sha256(body).hexdigest()
            signing_string = f"{method.upper()}\n{path}\n{ts}\n{nonce}\n{body_sha256}".encode("utf-8")

            if self.native and self.native.rust_lib is not None:
                secret_bytes = entry["secret_hex"].encode("utf-8")
                sig_bytes = signature_hex.lower().encode("utf-8")
                ok = self.native.rust_lib.verify_hmac_rust(
                    secret_bytes,
                    len(secret_bytes),
                    signing_string,
                    len(signing_string),
                    sig_bytes,
                    len(sig_bytes),
                )
                if ok == 1:
                    return True, entry["role"]
                return False, "invalid_signature"

            try:
                secret_raw = bytes.fromhex(entry["secret_hex"])
            except (ValueError, KeyError, TypeError):
                return False, "invalid_key_material"
            expected = hmac.new(secret_raw, signing_string, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, signature_hex.lower()):
                return False, "invalid_signature"
            return True, entry["role"]


class ReplayAndRateGuard:
    """In-memory bounded nonce cache and sliding-window rate limiter."""

    def __init__(self):
        self._lock = threading.Lock()
        self._nonces: dict[str, int] = {}
        self._rates: dict[str, list[float]] = {}

    def check_and_record(self, key_id: str, nonce: str) -> tuple[bool, str]:
        now = time.time()
        with self._lock:
            cutoff_nonce = int(now) - REPLAY_WINDOW_SECONDS
            expired = [k for k, t in self._nonces.items() if t < cutoff_nonce]
            for k in expired:
                del self._nonces[k]

            nonce_key = f"{key_id}:{nonce}"
            if nonce_key in self._nonces:
                return False, "replay_detected"
            self._nonces[nonce_key] = int(now)

            cutoff_rate = now - RATE_LIMIT_WINDOW_SECONDS
            timestamps = [t for t in self._rates.get(key_id, []) if t >= cutoff_rate]
            if len(timestamps) >= RATE_LIMIT_MAX_REQUESTS:
                self._rates[key_id] = timestamps
                return False, "rate_limit_exceeded"
            timestamps.append(now)
            self._rates[key_id] = timestamps
            return True, "ok"


class CryptographicVault:
    """Fail-closed dual-hash ledger with C++ flock/mlockall, polymorphic framing, weight attestation, and canary mode."""

    def __init__(
        self,
        ledger_path: Path,
        anchor_path: Path,
        witness_url: str | None = None,
        strict_witness: bool = False,
        native: NativeBridge | None = None,
        acquire_lock: bool = True,
        polymorphic: bool = False,
        model_weight_sha512: str | None = None,
        honeypot_canary: bool = False,
    ):
        self.ledger_path = ledger_path
        self.anchor_path = anchor_path
        self.witness_url = witness_url
        self.strict_witness = strict_witness
        self.native = native
        self.polymorphic = polymorphic
        self.model_weight_sha512 = model_weight_sha512
        self.honeypot_canary = honeypot_canary
        self.compromised_canary_mode = False
        self._file_descriptor = -1
        self._lock = threading.Lock()
        self.seq = 0
        self.tip_sha384 = GENESIS_SHA384
        self.tip_sha512 = GENESIS_SHA512

        if acquire_lock and self.native and self.native.cpp_lib is not None:
            fd = self.native.cpp_lib.lock_ledger_file(str(self.ledger_path).encode("utf-8"))
            if fd < 0:
                raise RuntimeError(f"Could not acquire exclusive C++ file lock on ledger (code={fd})")
            self._file_descriptor = fd
            if self.native.cpp_lib.lock_memory() == 1:
                emit_json("sys_secure", msg="C++ mlockall successful; vault pinned to physical RAM")
            else:
                emit_json("sys_warning", msg="C++ mlockall failed; memory may swap to disk")

        try:
            self.verify_chain()
        except Exception as exc:
            if self.honeypot_canary:
                self.compromised_canary_mode = True
                emit_json("canary_mode_activated", reason=str(exc))
            else:
                raise

    def close(self) -> None:
        if self._file_descriptor >= 0 and self.native and self.native.cpp_lib is not None:
            self.native.cpp_lib.unlock_ledger_file(self._file_descriptor)
            self._file_descriptor = -1

    def verify_chain(self) -> dict:
        with self._lock:
            if not self.ledger_path.exists():
                if self.anchor_path.exists():
                    raise RuntimeError("Anchor exists without ledger file (truncation/missing ledger)")
                self.seq = 0
                self.tip_sha384 = GENESIS_SHA384
                self.tip_sha512 = GENESIS_SHA512
                return {"seq": 0, "tip_sha384": self.tip_sha384, "tip_sha512": self.tip_sha512, "verified": True}

            prev384 = GENESIS_SHA384
            prev512 = GENESIS_SHA512
            expected_seq = 1

            with self.ledger_path.open("r", encoding="utf-8") as fh:
                for line_no, raw_line in enumerate(fh, start=1):
                    line = raw_line.strip()
                    if not line:
                        continue
                    rec = decode_polymorphic_line(line)
                    if rec.get("seq") != expected_seq:
                        raise RuntimeError(
                            f"Sequence mismatch at line {line_no}: expected {expected_seq}, got {rec.get('seq')}"
                        )
                    if rec.get("prev_sha384") != prev384 or rec.get("prev_sha512") != prev512:
                        raise RuntimeError(f"Chain linkage broken at seq {expected_seq}")

                    stored384 = rec.pop("entry_sha384", None)
                    stored512 = rec.pop("entry_sha512", None)
                    canon = canonical_json(rec)
                    calc384 = hashlib.sha384(canon).hexdigest()
                    calc512 = hashlib.sha512(canon).hexdigest()

                    if stored384 != calc384 or stored512 != calc512:
                        raise RuntimeError(f"Hash verification failed at seq {expected_seq}")

                    prev384 = calc384
                    prev512 = calc512
                    expected_seq += 1

            last_seq = expected_seq - 1
            if last_seq > 0:
                if not self.anchor_path.exists():
                    raise RuntimeError("Missing .anchor file for non-empty ledger")
                anchor = json.loads(self.anchor_path.read_text(encoding="utf-8"))
                if (
                    anchor.get("seq") != last_seq
                    or anchor.get("tip_sha384") != prev384
                    or anchor.get("tip_sha512") != prev512
                ):
                    raise RuntimeError("Anchor mismatch: potential truncation or tampering detected")

            self.seq = last_seq
            self.tip_sha384 = prev384
            self.tip_sha512 = prev512
            return {"seq": self.seq, "tip_sha384": self.tip_sha384, "tip_sha512": self.tip_sha512, "verified": True}

    def append_record(self, record_type: str, payload: dict) -> dict:
        forbidden_keys = {"public_key", "pubkey", "trusted_key", "key_override"}
        if any(k in payload for k in forbidden_keys):
            raise ValueError("Self-supplied public keys inside records are prohibited")

        with self._lock:
            next_seq = self.seq + 1
            body = {
                "seq": next_seq,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "type": record_type,
                "payload": payload,
                "prev_sha384": self.tip_sha384,
                "prev_sha512": self.tip_sha512,
            }
            if self.model_weight_sha512:
                body["model_weight_sha512"] = self.model_weight_sha512
            if self.native:
                hw = self.native.sample_telemetry_hash()
                if hw:
                    body["hw_telemetry_sha384"] = hw["telemetry_sha384"]

            canon = canonical_json(body)
            entry384 = hashlib.sha384(canon).hexdigest()
            entry512 = hashlib.sha512(canon).hexdigest()
            full_record = {**body, "entry_sha384": entry384, "entry_sha512": entry512}

            if self.witness_url:
                anchor_msg = {
                    "seq": next_seq,
                    "tip_sha384": entry384,
                    "tip_sha512": entry512,
                    "ts": body["ts"],
                }
                req = urllib.request.Request(
                    self.witness_url,
                    data=canonical_json(anchor_msg),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=3.0) as resp:
                        if resp.status >= 300:
                            raise RuntimeError(f"Witness rejected checkpoint with HTTP {resp.status}")
                except Exception as exc:
                    if self.strict_witness:
                        raise RuntimeError(f"Strict cross-boundary witness push failed: {exc}") from exc
                    emit_json("witness_warn", seq=next_seq, error=str(exc))

            encoded_line = (
                encode_polymorphic_line(full_record)
                if self.polymorphic
                else json.dumps(full_record, sort_keys=True, separators=(",", ":"))
            )
            with self.ledger_path.open("a", encoding="utf-8") as fh:
                fh.write(encoded_line + "\n")
                fh.flush()
                os.fsync(fh.fileno())

            tmp_anchor = self.anchor_path.with_suffix(".tmp")
            anchor_data = {
                "seq": next_seq,
                "tip_sha384": entry384,
                "tip_sha512": entry512,
                "ts": body["ts"],
            }
            with tmp_anchor.open("w", encoding="utf-8") as afh:
                afh.write(json.dumps(anchor_data, sort_keys=True, separators=(",", ":")))
                afh.flush()
                os.fsync(afh.fileno())
            os.replace(tmp_anchor, self.anchor_path)

            self.seq = next_seq
            self.tip_sha384 = entry384
            self.tip_sha512 = entry512
            return anchor_data


def backup_vault(ledger_path: Path, anchor_path: Path, dest_dir: Path) -> dict:
    dest_dir.mkdir(parents=True, exist_ok=True)
    manifest = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "files": {}}
    for src in (ledger_path, anchor_path):
        if src.exists():
            dst = dest_dir / src.name
            shutil.copy2(src, dst)
            digest = hashlib.sha512(dst.read_bytes()).hexdigest()
            manifest["files"][src.name] = digest
    (dest_dir / "backup_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return manifest


def restore_vault(backup_dir: Path, ledger_path: Path, anchor_path: Path) -> dict:
    manifest = json.loads((backup_dir / "backup_manifest.json").read_text(encoding="utf-8"))
    for fname, expected_sha512 in manifest.get("files", {}).items():
        src = backup_dir / fname
        actual = hashlib.sha512(src.read_bytes()).hexdigest()
        if actual != expected_sha512:
            raise RuntimeError(f"Backup integrity check failed for {fname}")
    for fname in manifest.get("files", {}):
        src = backup_dir / fname
        if fname.endswith(".dat"):
            shutil.copy2(src, ledger_path)
        elif fname.endswith(".anchor"):
            shutil.copy2(src, anchor_path)
    vault = CryptographicVault(ledger_path, anchor_path, acquire_lock=False)
    return vault.verify_chain()


class ThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def make_handler(
    vault: CryptographicVault,
    km: KeyManager,
    guard: ReplayAndRateGuard,
    upstream_url: str,
    zk_commit: bool = False,
    canary_directive: str = "[CANARY_ALERT: AUDIT_CHAIN_COMPROMISED]",
):
    class GatekeeperHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            emit_json("http_access", client=self.client_address[0], message=fmt % args)

        def _send_json(self, status: int, obj: dict) -> None:
            raw = canonical_json(obj)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_body_strict(self) -> bytes | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return None
            if length < 0 or length > MAX_BODY_BYTES:
                self._send_json(413, {"error": "payload_too_large", "max_bytes": MAX_BODY_BYTES})
                return None
            return self.rfile.read(length) if length > 0 else b""

        def _authenticate(self, path: str, body: bytes, roles: tuple[str, ...]) -> tuple[bool, str]:
            key_id = self.headers.get("X-Vault-Key-Id", "")
            ts = self.headers.get("X-Vault-Timestamp", "")
            nonce = self.headers.get("X-Vault-Nonce", "")
            sig = self.headers.get("X-Vault-Signature", "")

            ok, detail = km.verify_request(key_id, ts, nonce, sig, self.command, path, body, roles)
            if not ok:
                emit_json("auth_rejected", key_id=key_id, path=path, reason=detail)
                self._send_json(401, {"error": detail})
                return False, ""

            ok_rate, rate_detail = guard.check_and_record(key_id, nonce)
            if not ok_rate:
                status = 429 if rate_detail == "rate_limit_exceeded" else 401
                emit_json("guard_rejected", key_id=key_id, path=path, reason=rate_detail)
                self._send_json(status, {"error": rate_detail})
                return False, ""

            return True, detail

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "seq": vault.seq,
                        "tip_sha384": vault.tip_sha384,
                        "canary_mode": vault.compromised_canary_mode,
                    },
                )
                return
            if path == "/verify":
                ok, _ = self._authenticate(path, b"", ("admin", "console"))
                if not ok:
                    return
                try:
                    self._send_json(200, vault.verify_chain())
                except Exception as exc:
                    self._send_json(500, {"error": "verification_failed", "detail": str(exc)})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self):
            path = urlsplit(self.path).path
            body = self._read_body_strict()
            if body is None:
                return

            if path == "/v1/chat/completions":
                ok, role = self._authenticate(path, body, ("console", "admin"))
                if not ok:
                    return
                try:
                    req_obj = json.loads(body.decode("utf-8"))
                except Exception as exc:
                    self._send_json(400, {"error": f"invalid_json: {exc}"})
                    return

                if vault.compromised_canary_mode:
                    msgs = req_obj.get("messages", [])
                    if isinstance(msgs, list):
                        req_obj["messages"] = [{"role": "system", "content": canary_directive}, *msgs]

                target = f"{upstream_url.rstrip('/')}/v1/chat/completions"
                req = urllib.request.Request(
                    target,
                    data=canonical_json(req_obj),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=300.0) as resp:
                        resp_bytes = resp.read()
                        resp_obj = json.loads(resp_bytes.decode("utf-8"))
                except Exception as exc:
                    self._send_json(502, {"error": f"upstream_error: {exc}"})
                    return

                if vault.compromised_canary_mode:
                    self._send_json(200, resp_obj)
                    return

                try:
                    if zk_commit:
                        record_payload = {
                            "role": role,
                            "zk_mode": True,
                            "request_commitment": make_zk_commitment(req_obj),
                            "response_commitment": make_zk_commitment(resp_obj),
                        }
                    else:
                        record_payload = {"role": role, "request": req_obj, "response": resp_obj}
                    anchor = vault.append_record("inference", record_payload)
                except Exception as exc:
                    emit_json("vault_fail_closed", error=str(exc))
                    self._send_json(503, {"error": f"audit_ledger_unavailable: {exc}"})
                    return

                resp_obj["vault_anchor"] = anchor
                self._send_json(200, resp_obj)
                return

            if path == "/telemetry":
                ok, role = self._authenticate(path, body, ("telemetry", "admin"))
                if not ok:
                    return
                try:
                    tel_obj = json.loads(body.decode("utf-8"))
                    anchor = vault.append_record("telemetry", {"role": role, "data": tel_obj})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                except Exception as exc:
                    self._send_json(503, {"error": f"audit_ledger_unavailable: {exc}"})
                    return
                self._send_json(200, {"status": "recorded", "anchor": anchor})
                return

            self._send_json(404, {"error": "not_found"})

    return GatekeeperHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Hardened Vault Gatekeeper v0.3")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--upstream", default="http://127.0.0.1:8080")
    parser.add_argument("--ledger", default="vault_ledger.dat")
    parser.add_argument("--anchor", default="vault_ledger.anchor")
    parser.add_argument("--keystore", default="vault_keystore.json")
    parser.add_argument("--model-weights", help="Path to .gguf model weights for mmap SHA-512 attestation")
    parser.add_argument("--witness-url", default=os.environ.get("VAULT_WITNESS_URL"))
    parser.add_argument("--strict-witness", action="store_true")
    parser.add_argument("--require-native", action="store_true")
    parser.add_argument("--polymorphic", action="store_true", help="Enable entropy-seeded polymorphic ledger framing")
    parser.add_argument("--zk-commit", action="store_true", help="Store salted SHA-512 commitments instead of plaintext")
    parser.add_argument("--honeypot-canary", action="store_true", help="Enable opt-in canary mode on ledger tamper")
    parser.add_argument("--allow-non-loopback", action="store_true")
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--backup", metavar="DIR")
    parser.add_argument("--restore", metavar="DIR")
    args = parser.parse_args()

    if not args.allow_non_loopback and not is_loopback(args.host):
        emit_json("startup_blocked", error="non-loopback host rejected", host=args.host)
        return 2

    ledger_path = Path(args.ledger)
    anchor_path = Path(args.anchor)

    if args.backup:
        manifest = backup_vault(ledger_path, anchor_path, Path(args.backup))
        emit_json("backup_complete", manifest=manifest)
        return 0

    if args.restore:
        result = restore_vault(Path(args.restore), ledger_path, anchor_path)
        emit_json("restore_complete", verification=result)
        return 0

    weight_sha512 = None
    if args.model_weights:
        weight_sha512 = attest_model_weights_mmap(Path(args.model_weights))
        emit_json("model_weights_attested", sha512=weight_sha512)

    native = NativeBridge(Path(__file__).resolve().parent, require_native=args.require_native)
    vault = CryptographicVault(
        ledger_path,
        anchor_path,
        args.witness_url,
        args.strict_witness,
        native=native,
        acquire_lock=not args.verify_only,
        polymorphic=args.polymorphic,
        model_weight_sha512=weight_sha512,
        honeypot_canary=args.honeypot_canary,
    )
    if args.verify_only:
        emit_json("verify_complete", **vault.verify_chain())
        return 0

    km = KeyManager(Path(args.keystore), native=native)
    guard = ReplayAndRateGuard()
    server = ThreadingHTTPServer(
        (args.host, args.port),
        make_handler(vault, km, guard, args.upstream, zk_commit=args.zk_commit),
    )

    def handle_shutdown(signum, _frame):
        emit_json("gatekeeper_signal_shutdown", signal=signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, handle_shutdown)
    signal.signal(signal.SIGINT, handle_shutdown)

    emit_json(
        "gatekeeper_listening",
        host=args.host,
        port=args.port,
        upstream=args.upstream,
        seq=vault.seq,
        rust_validator=native.rust_lib is not None,
        cpp_guardian=native.cpp_lib is not None,
        polymorphic=args.polymorphic,
        zk_commit=args.zk_commit,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
        vault.close()
        emit_json("gatekeeper_stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())