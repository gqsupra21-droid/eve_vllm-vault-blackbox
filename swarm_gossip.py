#!/usr/bin/env python3
"""Air-Gapped Peer-to-Peer Ledger Swarm Gossip Witness (UDP Multicast / Unicast)."""

import argparse
import hashlib
import hmac
import json
import os
import socket
import struct
import threading
import time
from pathlib import Path


def canonical_json(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class SwarmWitness:
    """Broadcasts and verifies HMAC-signed ledger tip checkpoints across LAN/loopback peers."""

    def __init__(
        self,
        node_id: str,
        secret_hex: str,
        listen_host: str = "127.0.0.1",
        listen_port: int = 9100,
        multicast_group: str | None = None,
        peers: list[tuple[str, int]] | None = None,
    ):
        self.node_id = node_id
        self.secret = bytes.fromhex(secret_hex)
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.multicast_group = multicast_group
        self.peers = peers or []
        self.peer_tips: dict[str, dict] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((listen_host, listen_port))
        self._sock.settimeout(0.5)

        if multicast_group:
            mreq = struct.pack("4s4s", socket.inet_aton(multicast_group), socket.inet_aton(listen_host))
            self._sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)

    def sign_tip(self, seq: int, tip_sha384: str, tip_sha512: str) -> dict:
        body = {
            "node_id": self.node_id,
            "seq": seq,
            "tip_sha384": tip_sha384,
            "tip_sha512": tip_sha512,
            "ts": int(time.time()),
        }
        sig = hmac.new(self.secret, canonical_json(body), hashlib.sha256).hexdigest()
        return {**body, "sig": sig}

    def verify_packet(self, packet: dict) -> bool:
        sig = packet.get("sig", "")
        body = {k: v for k, v in packet.items() if k != "sig"}
        expected = hmac.new(self.secret, canonical_json(body), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, str(sig).lower())

    def broadcast_tip(self, seq: int, tip_sha384: str, tip_sha512: str) -> dict:
        pkt = self.sign_tip(seq, tip_sha384, tip_sha512)
        raw = canonical_json(pkt)
        if self.multicast_group:
            self._sock.sendto(raw, (self.multicast_group, self.listen_port))
        for host, port in self.peers:
            self._sock.sendto(raw, (host, port))
        return pkt

    def listen_loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                pkt = json.loads(data.decode("utf-8"))
                if self.verify_packet(pkt):
                    with self._lock:
                        self.peer_tips[pkt["node_id"]] = {**pkt, "addr": f"{addr[0]}:{addr[1]}"}
            except Exception:
                continue

    def start(self) -> threading.Thread:
        t = threading.Thread(target=self.listen_loop, daemon=True)
        t.start()
        return t

    def close(self) -> None:
        self._stop.set()
        self._sock.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Air-Gapped Swarm Gossip Witness")
    parser.add_argument("--node-id", default="node-1")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9100)
    parser.add_argument("--secret-env", default="VAULT_SWARM_SECRET_HEX")
    parser.add_argument("--anchor", default="vault_ledger.anchor")
    args = parser.parse_args()

    secret_hex = os.environ.get(args.secret_env, "00" * 32)
    witness = SwarmWitness(args.node_id, secret_hex, args.host, args.port)
    witness.start()
    print(json.dumps({"event": "swarm_listening", "node_id": args.node_id, "port": args.port}), flush=True)
    try:
        while True:
            anchor_path = Path(args.anchor)
            if anchor_path.exists():
                anc = json.loads(anchor_path.read_text(encoding="utf-8"))
                witness.broadcast_tip(anc["seq"], anc["tip_sha384"], anc["tip_sha512"])
            time.sleep(5.0)
    except KeyboardInterrupt:
        pass
    finally:
        witness.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())