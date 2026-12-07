#!/usr/bin/env python3
"""Standalone Tenant-Side NATS JWT Auto-Updater Agent (Python 3 stdlib only)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("tenant-jwt-agent")

TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")
GEN_ID_RE = re.compile(r"^v[1-9][0-9]{0,5}$")
PUBKEY_RE = re.compile(r"^U[A-Z2-7]{55}$")
ACCOUNT_ID_RE = re.compile(r"^A[A-Z2-7]{55}$")
DEFAULT_ACCOUNT = "AAOZCDFHHZFCBAT5QBBO3XEXCVO4PY4GXXH2V6KRQ7SULXKOKDC62BO6"

ALLOWED_RELOAD_BINS = frozenset({
    "docker",
    "/usr/bin/docker",
    "systemctl",
    "/usr/bin/systemctl",
    "pkill",
    "/usr/bin/pkill",
    "kill",
    "/bin/kill",
    "/usr/bin/kill",
})

JWT_BEGIN = "-----BEGIN NATS USER JWT-----"
JWT_END = "------END NATS USER JWT------"
SEED_BEGIN = "-----BEGIN USER NKEY SEED-----"
SEED_END = "------END USER NKEY SEED------"


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + ("=" * (-len(data) % 4)))


def parse_creds_text(text: str) -> dict:
    """Validate .creds structure and decode JWT claims (without external libs)."""
    if "\r" in text:
        raise ValueError("CRLF line endings detected in .creds")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if lines.count(JWT_BEGIN) != 1 or lines.count(JWT_END) != 1:
        raise ValueError("Missing or duplicate NATS USER JWT markers")
    if lines.count(SEED_BEGIN) != 1 or lines.count(SEED_END) != 1:
        raise ValueError("Missing or duplicate USER NKEY SEED markers")

    jwt_idx = lines.index(JWT_BEGIN)
    jwt_end_idx = lines.index(JWT_END)
    seed_idx = lines.index(SEED_BEGIN)
    seed_end_idx = lines.index(SEED_END)
    if jwt_end_idx != jwt_idx + 2 or seed_end_idx != seed_idx + 2:
        raise ValueError("Invalid .creds marker layout")

    token = lines[jwt_idx + 1]
    seed = lines[seed_idx + 1]
    if not seed.startswith("SU") or len(seed) < 50:
        raise ValueError("Invalid USER NKEY SEED format")

    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT")
    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    if header.get("alg") != "ed25519-nkey" or header.get("typ") != "JWT":
        raise ValueError(f"Invalid JWT header: {header}")
    payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    nats_sec = payload.get("nats") or {}
    if nats_sec.get("type") != "user":
        raise ValueError("JWT is not a user token")

    return {
        "sub": payload.get("sub", ""),
        "iss": payload.get("iss", ""),
        "jti": payload.get("jti", ""),
        "name": payload.get("name", ""),
        "nats": nats_sec,
    }


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def atomic_write_creds(path: str, content: str) -> None:
    """Atomically write .creds file with mode 0600 and fsync."""
    real = os.path.realpath(path)
    parent = os.path.dirname(real)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-creds-", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, real)
    except Exception:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass
        raise


class LocalNatsClient:
    """Minimal pure-stdlib NATS client for connecting to local nats-leaf."""

    def __init__(self, address: str, name: str = "tenant-jwt-agent", timeout: float = 5.0) -> None:
        clean = address.strip()
        if clean.startswith("nats://"):
            clean = clean[7:]
        host, port_s = clean.rsplit(":", 1)
        self.host = host
        self.port = int(port_s)
        self.name = name
        self.timeout = timeout

        self._sock: Optional[socket.socket] = None
        self._buf = bytearray()
        self._write_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._sub_seq = 0
        self._subs: Dict[int, Tuple[str, Callable[[str, Optional[str], bytes], None]]] = {}
        self._pending: Dict[str, Tuple[threading.Event, List[bytes]]] = {}
        self._inbox_prefix = f"_INBOX.{secrets.token_hex(12)}"
        self._inbox_sid: Optional[int] = None
        self._connected = False
        self._stop = threading.Event()

    @property
    def is_connected(self) -> bool:
        return self._connected and self._sock is not None

    def _send_raw(self, data: bytes) -> None:
        with self._write_lock:
            if not self._sock:
                raise ConnectionError("Not connected")
            self._sock.sendall(data)

    def _readline(self) -> bytes:
        assert self._sock is not None
        while True:
            idx = self._buf.find(b"\r\n")
            if idx != -1:
                line = bytes(self._buf[:idx])
                del self._buf[: idx + 2]
                return line
            chunk = self._sock.recv(65536)
            if not chunk:
                raise ConnectionError("EOF from local NATS")
            self._buf.extend(chunk)

    def _readbytes(self, n: int) -> bytes:
        assert self._sock is not None
        while len(self._buf) < n:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise ConnectionError("EOF reading NATS payload")
            self._buf.extend(chunk)
        data = bytes(self._buf[:n])
        del self._buf[:n]
        return data

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        self._sock = sock
        self._buf.clear()

        info_line = self._readline().decode("utf-8", errors="replace")
        if not info_line.startswith("INFO "):
            raise RuntimeError(f"Expected INFO, got {info_line[:64]}")
        opts = {
            "verbose": False,
            "pedantic": False,
            "name": self.name,
            "lang": "python3",
            "version": "1.0.0",
            "protocol": 1,
            "headers": True,
            "echo": False,
        }
        self._send_raw(f"CONNECT {json.dumps(opts, separators=(',', ':'))}\r\nPING\r\n".encode("utf-8"))
        while True:
            ln = self._readline().decode("utf-8", errors="replace")
            if ln == "PONG":
                break
            if ln.startswith("-ERR "):
                raise RuntimeError(ln[5:].strip("'"))
            if ln == "PING":
                self._send_raw(b"PONG\r\n")

        sock.settimeout(None)
        self._connected = True
        self._restore_subs()
        self._stop.clear()
        threading.Thread(target=self._reader_loop, daemon=True).start()

    def _restore_subs(self) -> None:
        with self._state_lock:
            self._inbox_sid = None
            items = list(self._subs.items())
        for sid, (subj, _) in items:
            self._send_raw(f"SUB {subj} {sid}\r\n".encode("utf-8"))
        self._ensure_inbox()

    def _ensure_inbox(self) -> None:
        with self._state_lock:
            if self._inbox_sid is not None:
                return
            self._sub_seq += 1
            sid = self._sub_seq
            self._inbox_sid = sid
            wild = f"{self._inbox_prefix}.*"
            self._subs[sid] = (wild, self._on_inbox)
        self._send_raw(f"SUB {wild} {sid}\r\n".encode("utf-8"))

    def _on_inbox(self, subject: str, _reply: Optional[str], payload: bytes) -> None:
        with self._state_lock:
            entry = self._pending.pop(subject, None)
        if entry:
            ev, holder = entry
            holder.append(payload)
            ev.set()

    def _reader_loop(self) -> None:
        try:
            while not self._stop.is_set() and self._sock is not None:
                line = self._readline().decode("utf-8", errors="replace")
                if line == "PING":
                    self._send_raw(b"PONG\r\n")
                elif line in ("PONG", "+OK"):
                    continue
                elif line.startswith("-ERR "):
                    err_msg = line[5:].strip("'")
                    log.warning("Local NATS -ERR: %s", err_msg)
                    if "Authorization" in line or "Revoked" in line or "Authentication" in line:
                        raise RuntimeError(err_msg)
                elif line.startswith("MSG "):
                    parts = line.split()
                    if len(parts) == 4:
                        _, subj, sid_s, sz_s = parts
                        reply = None
                    elif len(parts) == 5:
                        _, subj, sid_s, reply, sz_s = parts
                    else:
                        continue
                    payload = self._readbytes(int(sz_s))
                    self._readbytes(2)
                    self._dispatch(int(sid_s), subj, reply, payload)
                elif line.startswith("HMSG "):
                    parts = line.split()
                    if len(parts) == 5:
                        _, subj, sid_s, hdr_s, tot_s = parts
                        reply = None
                    elif len(parts) == 6:
                        _, subj, sid_s, reply, hdr_s, tot_s = parts
                    else:
                        continue
                    raw = self._readbytes(int(tot_s))
                    self._readbytes(2)
                    self._dispatch(int(sid_s), subj, reply, raw[int(hdr_s) :])
        except Exception:
            pass
        finally:
            self._connected = False

    def _dispatch(self, sid: int, subj: str, reply: Optional[str], payload: bytes) -> None:
        with self._state_lock:
            entry = self._subs.get(sid)
        if entry:
            threading.Thread(target=entry[1], args=(subj, reply, payload), daemon=True).start()

    def subscribe(self, subject: str, cb: Callable[[str, Optional[str], bytes], None]) -> int:
        with self._state_lock:
            self._sub_seq += 1
            sid = self._sub_seq
            self._subs[sid] = (subject, cb)
        if self.is_connected:
            self._send_raw(f"SUB {subject} {sid}\r\n".encode("utf-8"))
        return sid

    def request(self, subject: str, payload: bytes, timeout: float = 8.0) -> bytes:
        if not self.is_connected:
            raise ConnectionError("Not connected")
        self._ensure_inbox()
        inbox = f"{self._inbox_prefix}.{secrets.token_hex(8)}"
        ev = threading.Event()
        holder: List[bytes] = []
        with self._state_lock:
            self._pending[inbox] = (ev, holder)
        try:
            cmd = f"PUB {subject} {inbox} {len(payload)}\r\n".encode("utf-8") + payload + b"\r\n"
            self._send_raw(cmd)
            if not ev.wait(timeout):
                raise TimeoutError(f"Timeout waiting for reply on {subject}")
            return holder[0]
        finally:
            with self._state_lock:
                self._pending.pop(inbox, None)

    def close(self) -> None:
        self._stop.set()
        self._connected = False
        if self._sock:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None


def parse_reload_cmd(cmd_str: str) -> List[str]:
    """Parse reload command safely without shell=True and validate executable allowlist."""
    parts = shlex.split(cmd_str)
    if not parts:
        raise ValueError("Empty reload command")
    if parts[0] not in ALLOWED_RELOAD_BINS:
        raise ValueError(f"Disallowed reload executable: {parts[0]!r}")
    return parts


def run_reload(cmd_parts: List[str]) -> None:
    proc = subprocess.run(cmd_parts, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Reload command failed (rc={proc.returncode}): {proc.stderr.strip()}")


class TenantJwtAgent:
    """Watches Hub rotation flags, swaps creds atomically, reloads leafnode, and sends ACK."""

    def __init__(
        self,
        tenant: str,
        nats_url: str,
        creds_file: str,
        expected_account: str,
        reload_cmd: List[str],
        poll_interval: float,
        ack_timeout: float,
    ) -> None:
        self.tenant = tenant
        self.nats_url = nats_url
        self.creds_file = os.path.realpath(creds_file)
        self.expected_account = expected_account
        self.reload_cmd = reload_cmd
        self.poll_interval = poll_interval
        self.ack_timeout = ack_timeout
        self.swap_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.notify_event = threading.Event()

    def _current_pubkey(self) -> Optional[str]:
        if not os.path.exists(self.creds_file):
            return None
        try:
            with open(self.creds_file, "r", encoding="utf-8") as fh:
                return parse_creds_text(fh.read()).get("sub")
        except Exception:
            return None

    def _validate_fetched_creds(self, creds_text: str, gen_id: str, expected_pub: str, expected_sha: str) -> None:
        if sha256_text(creds_text) != expected_sha:
            raise ValueError("Fetched creds SHA-256 mismatch")
        parsed = parse_creds_text(creds_text)
        if self.expected_account and parsed["iss"] != self.expected_account:
            raise ValueError("Fetched JWT account issuer mismatch")
        if parsed["sub"] != expected_pub:
            raise ValueError("Fetched JWT subject pubkey mismatch")
        allow_pub = (parsed["nats"].get("pub") or {}).get("allow") or []
        ack_subj = f"tenant.jwt.{self.tenant}.ack.{gen_id}"
        if ack_subj not in allow_pub:
            raise ValueError(f"Fetched JWT missing expected ack permission {ack_subj}")

    def _rollback(self, bak_path: str) -> None:
        if os.path.exists(bak_path):
            with open(bak_path, "r", encoding="utf-8") as fh:
                old_text = fh.read()
            atomic_write_creds(self.creds_file, old_text)
            log.warning("Rolled back %s from backup; reloading leafnode...", self.creds_file)
            run_reload(self.reload_cmd)

    def _send_ack_direct(self, client: LocalNatsClient, target_gen: str, target_pub: str, challenge: str) -> bool:
        ack_subj = f"tenant.jwt.{self.tenant}.ack.{target_gen}"
        ack_body = json.dumps({"pubkey": target_pub, "challenge": challenge}, separators=(",", ":")).encode("utf-8")
        ack_resp_raw = client.request(ack_subj, ack_body, timeout=5.0)
        ack_resp = json.loads(ack_resp_raw.decode("utf-8"))
        if ack_resp.get("status") == "already_changed":
            log.info(
                "Recovered stuck ACK! tenant=%s active_gen=%s old_gen=%s old_status=%s",
                self.tenant,
                ack_resp.get("active_gen"),
                ack_resp.get("old_gen"),
                ack_resp.get("old_status"),
            )
            return True
        raise RuntimeError(f"Unexpected ACK response during recovery: {ack_resp}")

    def check_and_rotate(self, client: LocalNatsClient) -> bool:
        """Check Hub for pending rotation and perform atomic swap + ACK if needed."""
        with self.swap_lock:
            resp_raw = client.request(f"tenant.jwt.{self.tenant}.check", b"{}", timeout=8.0)
            info = json.loads(resp_raw.decode("utf-8"))
            if not info.get("rotation_pending"):
                log.info(
                    "Check OK: tenant=%s flag=%s active_gen=%s (no rotation pending)",
                    self.tenant,
                    info.get("flag"),
                    info.get("current_gen"),
                )
                return False

            target_gen = str(info.get("target_gen", ""))
            target_pub = str(info.get("target_pubkey", ""))
            if not GEN_ID_RE.match(target_gen) or not PUBKEY_RE.match(target_pub):
                raise ValueError("Invalid target_gen or target_pubkey in check response")

            already_swapped = self._current_pubkey() == target_pub

            log.info(
                "Pending rotation detected: tenant=%s -> target_gen=%s; %s",
                self.tenant,
                target_gen,
                "local creds already match target_pub, completing ACK..." if already_swapped else "fetching new creds...",
            )
            fetch_raw = client.request(f"tenant.jwt.{self.tenant}.fetch", b"{}", timeout=10.0)
            fetched = json.loads(fetch_raw.decode("utf-8"))
            if fetched.get("status") != "ok":
                raise RuntimeError(f"Fetch failed: {fetched}")

            creds_text = fetched["creds"]
            challenge = str(fetched["challenge"])
            self._validate_fetched_creds(
                creds_text=creds_text,
                gen_id=target_gen,
                expected_pub=target_pub,
                expected_sha=str(fetched["sha256"]),
            )

            if already_swapped:
                self._send_ack_direct(client, target_gen, target_pub, challenge)
                bak_path = self.creds_file + ".bak"
                if os.path.exists(bak_path):
                    try:
                        os.unlink(bak_path)
                    except Exception:
                        pass
                return False

            bak_path = self.creds_file + ".bak"
            if os.path.exists(self.creds_file):
                with open(self.creds_file, "r", encoding="utf-8") as fh:
                    atomic_write_creds(bak_path, fh.read())

            # Close old client before restarting leafnode
            client.close()

            try:
                atomic_write_creds(self.creds_file, creds_text)
                log.info("Swapped %s atomically; reloading leafnode...", self.creds_file)
                run_reload(self.reload_cmd)

                deadline = time.monotonic() + self.ack_timeout
                ack_subj = f"tenant.jwt.{self.tenant}.ack.{target_gen}"
                ack_body = json.dumps({"pubkey": target_pub, "challenge": challenge}, separators=(",", ":")).encode("utf-8")
                ack_ok = False
                last_err: Optional[Exception] = None

                while time.monotonic() < deadline:
                    ack_client = LocalNatsClient(self.nats_url, name=f"tenant-ack-{self.tenant}", timeout=5.0)
                    try:
                        ack_client.connect()
                        ack_resp_raw = ack_client.request(ack_subj, ack_body, timeout=5.0)
                        ack_resp = json.loads(ack_resp_raw.decode("utf-8"))
                        if ack_resp.get("status") == "already_changed":
                            ack_ok = True
                            log.info(
                                "Rotation verified & ACKed! tenant=%s active_gen=%s old_gen=%s old_status=%s",
                                self.tenant,
                                ack_resp.get("active_gen"),
                                ack_resp.get("old_gen"),
                                ack_resp.get("old_status"),
                            )
                            break
                        last_err = RuntimeError(f"Unexpected ACK response: {ack_resp}")
                    except Exception as exc:
                        last_err = exc
                    finally:
                        ack_client.close()
                    time.sleep(2.0)

                if not ack_ok:
                    raise RuntimeError(f"Failed to verify new JWT within {self.ack_timeout}s: {last_err}")

                if os.path.exists(bak_path):
                    try:
                        os.unlink(bak_path)
                    except Exception:
                        pass
                return True
            except Exception:
                self._rollback(bak_path)
                raise

    def run_once(self) -> int:
        client = LocalNatsClient(self.nats_url, name=f"tenant-agent-{self.tenant}")
        try:
            client.connect()
            self.check_and_rotate(client)
            return 0
        finally:
            client.close()

    def run_forever(self) -> int:
        def _on_notify(_subj: str, _reply: Optional[str], _payload: bytes) -> None:
            log.info("Received push rotation notification on tenant.jwt.%s.notify", self.tenant)
            self.notify_event.set()

        while not self.stop_event.is_set():
            client = LocalNatsClient(self.nats_url, name=f"tenant-agent-{self.tenant}")
            try:
                client.connect()
                client.subscribe(f"tenant.jwt.{self.tenant}.notify", _on_notify)
                log.info("Connected to local NATS %s; watching tenant=%s", self.nats_url, self.tenant)
                while not self.stop_event.is_set() and client.is_connected:
                    self.notify_event.clear()
                    try:
                        rotated = self.check_and_rotate(client)
                        if rotated:
                            # Reconnect after leafnode reload
                            break
                    except Exception as exc:
                        log.warning("Rotation check cycle error: %s", exc)
                    self.notify_event.wait(timeout=self.poll_interval)
            except Exception as exc:
                log.warning("Local NATS connection error: %s; retrying in 5s...", exc)
            finally:
                client.close()
            if not self.stop_event.is_set():
                self.stop_event.wait(timeout=5.0)
        return 0


def _infer_tenant_from_creds(creds_file: str) -> Optional[str]:
    if not os.path.exists(creds_file):
        return None
    try:
        with open(creds_file, "r", encoding="utf-8") as fh:
            name = parse_creds_text(fh.read()).get("name", "")
        if name.startswith("leafnode-"):
            raw = name[len("leafnode-") :]
            if "-v" in raw:
                base, ver = raw.rsplit("-v", 1)
                if ver.isdigit() and int(ver) >= 2:
                    raw = base
            if TENANT_RE.match(raw):
                return raw
    except Exception:
        return None
    return None


def _infer_account_from_creds(creds_file: str) -> Optional[str]:
    if not os.path.exists(creds_file):
        return None
    try:
        with open(creds_file, "r", encoding="utf-8") as fh:
            iss = parse_creds_text(fh.read()).get("iss", "")
        if ACCOUNT_ID_RE.match(iss):
            return iss
    except Exception:
        return None
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Tenant-side NATS JWT Auto-Updater Agent")
    parser.add_argument("--tenant", default=os.getenv("NATS_TENANT", ""), help="Tenant name (e.g. kominfo)")
    parser.add_argument("--nats-url", default=os.getenv("NATS_LOCAL_URL", "127.0.0.1:4222"))
    parser.add_argument("--creds-file", default=os.getenv("NATS_CREDS_FILE", "/opt/nats-leaf/creds/leafnode.creds"))
    parser.add_argument("--expected-account", default=os.getenv("NATS_EXPECTED_ACCOUNT", ""))
    parser.add_argument("--reload-cmd", default=os.getenv("NATS_RELOAD_CMD", "docker restart nats-leaf"))
    parser.add_argument("--poll-interval", type=float, default=float(os.getenv("NATS_POLL_INTERVAL", "60")))
    parser.add_argument("--ack-timeout", type=float, default=float(os.getenv("NATS_ACK_TIMEOUT", "30")))
    parser.add_argument("--once", action="store_true", help="Run a single check/rotate cycle and exit")
    args = parser.parse_args()

    tenant = args.tenant.strip().lower() or (_infer_tenant_from_creds(args.creds_file) or "")
    if not TENANT_RE.match(tenant):
        print(f"[-] Invalid or missing --tenant: {tenant!r}", file=sys.stderr)
        return 2

    expected_account = (
        args.expected_account.strip()
        or _infer_account_from_creds(args.creds_file)
        or DEFAULT_ACCOUNT
    )

    reload_parts = parse_reload_cmd(args.reload_cmd)
    agent = TenantJwtAgent(
        tenant=tenant,
        nats_url=args.nats_url,
        creds_file=args.creds_file,
        expected_account=expected_account,
        reload_cmd=reload_parts,
        poll_interval=args.poll_interval,
        ack_timeout=args.ack_timeout,
    )

    def _on_sig(_signum, _frame):
        agent.stop_event.set()
        agent.notify_event.set()

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    if args.once:
        return agent.run_once()
    return agent.run_forever()


if __name__ == "__main__":
    sys.exit(main())
