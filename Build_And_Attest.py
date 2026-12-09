#!/usr/bin/env python3
"""NIST SSDF Reproducible Build, Native Compiler, Static Scan, CycloneDX SBOM & Release Manifest Signer."""

import argparse
import ast
import hashlib
import hmac
import json
import os
import platform
import py_compile
import shutil
import subprocess
import sys
import time
from pathlib import Path

LIB_EXT = ".dylib" if platform.system() == "Darwin" else ".so"

TRACKED_ARTIFACTS = [
    "tandem_orchestrator.py",
    "swarm_gossip.py",
    "tandem_config.json",
    "vault_gatekeeper.py",
    "llvm_multi_module_bridge.h",
    "hardened_validator.rs",
    "Cargo.toml",
    "vault_guardian.cpp",
    "DEFENSE_BASELINE_SPEC.md",
    "Dockerfile",
    "SECURITY.md",
    ".gitignore",
    "Makefile",
    "ci.yml",
    f"libguardian{LIB_EXT}",
    f"libvalidator{LIB_EXT}",
]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha512_file(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def compile_native_modules(root_dir: Path) -> dict:
    results = {"cpp_compiled": False, "rust_compiled": False}

    cpp_src = root_dir / "vault_guardian.cpp"
    cpp_out = root_dir / f"libguardian{LIB_EXT}"
    cxx = shutil.which("clang++") or shutil.which("g++")
    if cpp_src.exists() and cxx:
        subprocess.run([cxx, "-O3", "-shared", "-fPIC", "-o", str(cpp_out), str(cpp_src)], check=True)
        results["cpp_compiled"] = True

    cargo_toml = root_dir / "Cargo.toml"
    rust_out = root_dir / f"libvalidator{LIB_EXT}"
    if cargo_toml.exists() and shutil.which("cargo"):
        subprocess.run(["cargo", "build", "--release"], cwd=str(root_dir), check=True)
        built = root_dir / "target" / "release" / f"libvalidator{LIB_EXT}"
        if built.exists():
            shutil.copy2(built, rust_out)
            results["rust_compiled"] = True

    return results


def scan_python_ast(path: Path) -> list[dict]:
    """Static check for syntax validity and dangerous dynamic execution patterns."""
    findings = []
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in ("eval", "exec"):
                findings.append({"file": path.name, "line": node.lineno, "issue": f"disallowed_call:{node.func.id}"})
    return findings


def generate_sbom(root_dir: Path, artifacts: list[str]) -> dict:
    components = []
    for rel in artifacts:
        p = root_dir / rel
        if not p.exists():
            continue
        components.append({
            "type": "file",
            "name": rel,
            "hashes": [
                {"alg": "SHA-256", "content": sha256_file(p)},
                {"alg": "SHA-512", "content": sha512_file(p)},
            ],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "component": {
                "type": "application",
                "name": "unified-vllm-vault-blackbox",
                "version": "0.2.0-baseline",
            },
            "tools": [{"name": "python-stdlib", "version": platform.python_version()}],
        },
        "components": components,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="NIST SSDF Build, SBOM & Release Verification")
    parser.add_argument("--root", default=".", help="Directory containing release artifacts")
    parser.add_argument("--sign-key-env", default="VAULT_RELEASE_SIGNING_KEY", help="Env var holding hex signing key")
    parser.add_argument("--compile-native", action="store_true", help="Compile C++ and Rust native libraries before attesting")
    parser.add_argument("--verify", action="store_true", help="Verify existing release_manifest.json")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    manifest_path = root / "release_manifest.json"
    sbom_path = root / "sbom.cdx.json"

    if args.verify:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for rel, hashes in manifest["artifacts"].items():
            p = root / rel
            if not p.exists():
                print(json.dumps({"event": "verify_failed", "file": rel, "error": "missing"}))
                return 1
            if sha256_file(p) != hashes["sha256"] or sha512_file(p) != hashes["sha512"]:
                print(json.dumps({"event": "verify_failed", "file": rel, "error": "hash_mismatch"}))
                return 1
        print(json.dumps({"event": "verify_passed", "artifact_count": len(manifest["artifacts"])}))
        return 0

    native_status = compile_native_modules(root) if args.compile_native else {}

    scan_findings = []
    artifact_hashes = {}
    for rel in TRACKED_ARTIFACTS:
        p = root / rel
        if not p.exists():
            continue
        if p.suffix == ".py":
            py_compile.compile(str(p), doraise=True)
            scan_findings.extend(scan_python_ast(p))
        elif p.suffix == ".json":
            json.loads(p.read_text(encoding="utf-8"))
        artifact_hashes[rel] = {"sha256": sha256_file(p), "sha512": sha512_file(p)}

    if scan_findings:
        print(json.dumps({"event": "static_scan_failed", "findings": scan_findings}))
        return 1

    sbom = generate_sbom(root, TRACKED_ARTIFACTS)
    sbom_path.write_text(json.dumps(sbom, indent=2, sort_keys=True), encoding="utf-8")

    manifest = {
        "schema_version": "1.0.0",
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "native_build": native_status,
        "artifacts": artifact_hashes,
        "sbom_sha256": sha256_file(sbom_path),
    }

    key_hex = os.environ.get(args.sign_key_env)
    if key_hex:
        canon = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        manifest["hmac_sha256"] = hmac.new(bytes.fromhex(key_hex), canon, hashlib.sha256).hexdigest()

    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps({
        "event": "build_attested",
        "artifacts": len(artifact_hashes),
        "signed": bool(key_hex),
        **native_status,
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())