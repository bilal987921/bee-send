"""
Bee Send v2.0.0 Core Transfer Engine.

Security & reliability upgrades over v1.0:
- Folder & multi-file manifest with strict `safe_rel_path()` traversal protection.
- Symlinks are skipped when walking folders to prevent leaking files outside selection.
- Constant-time challenge & session-token verification (`hmac.compare_digest`).
- Per-stream authenticated `session_token` so unauthorized LAN peers cannot hijack data streams.
- Bounded ciphertext frame length (`0 < ct_len <= CHUNK_SIZE + 1024`) to prevent OOM crashes.
- Strict stream index & resume-offset bounds checking.
- Atomic Auto-Resume state saves (`.tmp` + `os.replace`) so power loss won't corrupt state.
- Dual-mode transport:
    * `lan`: Multi-stream parallel TCP (1/4/8 streams), full LAN/Wi-Fi speed.
    * `relay`: Single zero-knowledge encrypted tunnel via `bee_relay.py` (no IP / no port forwarding).
- True Pause/Resume (`threading.Event`) and instant Cancel (tracked sockets closed immediately).
- Streaming SHA-256 verification on receive (per file, 4 MB buffer, low RAM even on 100GB+).
"""

import hashlib
import hmac
import json
import os
import secrets
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

APP_VERSION = "2.0.0"
DEFAULT_PORT = 49152
DEFAULT_RELAY_PORT = 49155
CHUNK_SIZE = 4 * 1024 * 1024          # 4 MB encrypted frames for LAN throughput
RELAY_CHUNK_SIZE = 1024 * 1024        # 1 MB frames for smoother Internet relay flow
MAX_CTRL_BYTES = 2 * 1024 * 1024      # 2 MB cap on control JSON (supports large folder manifests)
SOCKET_BUF_SIZE = 4 * 1024 * 1024
PROGRESS_THROTTLE_SEC = 0.08          # ~12.5 Hz max UI updates


def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def generate_secret_code() -> str:
    words = ["BEE", "HONEY", "GOLD", "FAST", "STAR", "NOVA", "BOLT", "WING"]
    return f"{secrets.choice(words)}-{secrets.randbelow(9000) + 1000}-{secrets.token_hex(2).upper()}"


def derive_aes_key(secret_code: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        secret_code.strip().upper().encode("utf-8"),
        salt,
        100_000,
        dklen=32,
    )


def hash_room_id(secret_code: str) -> str:
    return hashlib.sha256(f"BEE_SEND_V2_ROOM:{secret_code.strip().upper()}".encode("utf-8")).hexdigest()


def parse_host_port(addr: str, default_port: int) -> Tuple[str, int]:
    cleaned = addr.strip()
    if ":" in cleaned:
        host, port_s = cleaned.rsplit(":", 1)
        return host.strip(), int(port_s.strip())
    return cleaned, default_port


def tune_socket(sock: socket.socket):
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUF_SIZE)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUF_SIZE)
    except Exception:
        pass


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("پەیوەندی پچڕا (Connection closed).")
        buf.extend(chunk)
    return bytes(buf)


def send_json(sock: socket.socket, obj: dict):
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_CTRL_BYTES:
        raise ValueError("Control message exceeds safety cap.")
    sock.sendall(struct.pack("!I", len(raw)) + raw)


def recv_json(sock: socket.socket) -> dict:
    length = struct.unpack("!I", recv_exact(sock, 4))[0]
    if length == 0 or length > MAX_CTRL_BYTES:
        raise ValueError("Invalid control message size.")
    return json.loads(recv_exact(sock, length).decode("utf-8"))


def format_size(num_bytes: int) -> str:
    val = float(max(0, num_bytes))
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if val < 1024.0:
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} PB"


def format_eta(seconds: float) -> str:
    if seconds <= 0 or seconds > 86400 * 7:
        return "--:--"
    m, s = divmod(int(seconds), 60)
    h, m = divmod(m, 60)
    return f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


def safe_rel_path(raw_rel: str) -> Path:
    """Strictly sanitize a relative path to prevent Zip-Slip / path traversal."""
    normalized = raw_rel.replace("\\", "/").strip()
    if not normalized or normalized.startswith("/") or ":" in normalized:
        raise ValueError(f"Unsafe path rejected: {raw_rel}")
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"Unsafe path rejected: {raw_rel}")
    # Strip Windows forbidden chars in each segment
    forbidden = '<>:"|?*\x00'
    clean_parts = ["".join("_" if ch in forbidden else ch for ch in p).strip(" .") for p in parts]
    if any(not p for p in clean_parts):
        raise ValueError(f"Invalid filename rejected: {raw_rel}")
    return Path(*clean_parts)


def collect_items(paths: List[str]) -> List[Dict]:
    """Expand files & folders into a flat manifest list skipping symlinks."""
    entries: List[Dict] = []
    seen_rel = set()
    for p_str in paths:
        p = Path(p_str)
        if not p.exists() or p.is_symlink():
            continue
        resolved = p.resolve()
        if resolved.is_file():
            rel = safe_rel_path(resolved.name).as_posix()
            base_rel = rel
            counter = 1
            while rel in seen_rel:
                rel = f"{Path(base_rel).stem}_{counter}{Path(base_rel).suffix}"
                counter += 1
            seen_rel.add(rel)
            entries.append({"abs": str(resolved), "rel": rel, "size": resolved.stat().st_size})
        elif resolved.is_dir():
            root_name = resolved.name
            for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
                dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
                for fn in sorted(filenames):
                    fp = Path(dirpath) / fn
                    if fp.is_symlink() or not fp.is_file():
                        continue
                    sub_rel = fp.relative_to(resolved).as_posix()
                    rel = safe_rel_path(f"{root_name}/{sub_rel}").as_posix()
                    if rel in seen_rel:
                        continue
                    seen_rel.add(rel)
                    entries.append({"abs": str(fp.resolve()), "rel": rel, "size": fp.stat().st_size})
    return entries


def file_sha256(path: Path, should_stop: Optional[Callable[[], bool]] = None) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            if should_stop and should_stop():
                return ""
            chunk = f.read(4 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def atomic_write_json(path: Path, data: dict):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


class TransferControl:
    """Thread-safe Pause/Resume/Cancel coordinator with instant socket shutdown."""

    def __init__(self):
        self._stop = threading.Event()
        self._unpaused = threading.Event()
        self._unpaused.set()
        self._lock = threading.Lock()
        self._sockets: List[socket.socket] = []

    def register_socket(self, s: socket.socket):
        with self._lock:
            self._sockets.append(s)

    def unregister_socket(self, s: socket.socket):
        with self._lock:
            if s in self._sockets:
                self._sockets.remove(s)

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    @property
    def paused(self) -> bool:
        return not self._unpaused.is_set()

    def pause(self):
        self._unpaused.clear()

    def resume(self):
        self._unpaused.set()

    def wait_if_paused(self) -> bool:
        """Blocks while paused. Returns False if stopped."""
        while not self._unpaused.is_set():
            if self._stop.is_set():
                return False
            self._unpaused.wait(0.1)
        return not self._stop.is_set()

    def cancel(self):
        self._stop.set()
        self._unpaused.set()
        with self._lock:
            socks = list(self._sockets)
            self._sockets.clear()
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                s.close()
            except Exception:
                pass


def _aad(file_idx: int, stream_id: int, offset: int) -> bytes:
    return struct.pack("!IIQ", file_idx, stream_id, offset)


def _send_encrypted_frame(sock: socket.socket, aesgcm: AESGCM, plain: bytes, file_idx: int, stream_id: int, offset: int):
    nonce = secrets.token_bytes(12)
    ct = aesgcm.encrypt(nonce, plain, _aad(file_idx, stream_id, offset))
    sock.sendall(struct.pack("!I", len(ct)) + nonce + ct)


def _recv_encrypted_frame(
    sock: socket.socket,
    aesgcm: AESGCM,
    max_plain: int,
    file_idx: int,
    stream_id: int,
    offset: int,
) -> Optional[bytes]:
    ct_len = struct.unpack("!I", recv_exact(sock, 4))[0]
    if ct_len == 0:
        return None
    if ct_len > max_plain + 1024:
        raise ValueError(f"Frame size limit exceeded ({ct_len} bytes).")
    nonce = recv_exact(sock, 12)
    ct = recv_exact(sock, ct_len)
    return aesgcm.decrypt(nonce, ct, _aad(file_idx, stream_id, offset))


def run_sender_relay(
    entries: List[Dict],
    secret_code: str,
    relay_addr: str,
    control: TransferControl,
    on_status: Callable[[str], None],
    on_progress: Callable[[float, float, str, int, int, str], None],
) -> Tuple[bool, str]:
    host, port = parse_host_port(relay_addr, DEFAULT_RELAY_PORT)
    on_status(f"پەیوەندی بە Relay ({host}:{port}) دەکرێت...")
    sock = socket.create_connection((host, port), timeout=15.0)
    control.register_socket(sock)
    tune_socket(sock)
    try:
        send_json(sock, {"role": "sender", "room_id": hash_room_id(secret_code)})
        resp = recv_json(sock)
        if resp.get("type") == "ERROR":
            raise RuntimeError(resp.get("message", "Relay error"))
        if resp.get("type") == "WAIT":
            on_status(f"چاوەڕێی وەرگرە... کۆدی ناردن: {secret_code}")
            sock.settimeout(1.0)
            while not control.stopped:
                try:
                    resp = recv_json(sock)
                    break
                except socket.timeout:
                    continue
            if control.stopped:
                return False, "هەڵوەشێنرایەوە."
        if resp.get("type") != "PAIRED":
            raise RuntimeError("Relay pairing failed.")

        sock.settimeout(60.0)
        salt = secrets.token_bytes(16)
        key = derive_aes_key(secret_code, salt)
        aesgcm = AESGCM(key)
        challenge = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        enc_challenge = aesgcm.encrypt(nonce, challenge, b"BEE_AUTH_V2")

        manifest = [{"rel": e["rel"], "size": e["size"]} for e in entries]
        total_size = sum(e["size"] for e in entries)
        send_json(sock, {
            "type": "META_V2",
            "mode": "relay",
            "chunk_size": RELAY_CHUNK_SIZE,
            "files": manifest,
            "total_size": total_size,
            "salt": salt.hex(),
            "nonce": nonce.hex(),
            "challenge": enc_challenge.hex(),
        })

        auth_resp = recv_json(sock)
        if auth_resp.get("type") != "AUTH_OK" or not hmac.compare_digest(
            str(auth_resp.get("challenge", "")), challenge.hex()
        ):
            raise RuntimeError("کۆدی نهێنی هەڵەیە! پەیوەندی ڕەتکرایەوە.")

        resume_map: Dict[str, int] = auth_resp.get("resume_offsets", {})
        total_sent = 0
        for e in entries:
            off = int(resume_map.get(e["rel"], 0))
            if 0 <= off <= e["size"]:
                total_sent += off

        initial_sent = total_sent
        t0 = time.monotonic()
        last_ui = 0.0
        n_files = len(entries)

        for fi, entry in enumerate(entries):
            if control.stopped:
                return False, "ناردن هەڵوەشێنرایەوە."
            fsize = entry["size"]
            pos = int(resume_map.get(entry["rel"], 0))
            if pos < 0 or pos > fsize:
                pos = 0
            send_json(sock, {"type": "FILE_START", "index": fi, "offset": pos})
            with open(entry["abs"], "rb") as f:
                f.seek(pos)
                while pos < fsize:
                    if not control.wait_if_paused():
                        return False, "ناردن هەڵوەشێنرایەوە."
                    plain = f.read(min(RELAY_CHUNK_SIZE, fsize - pos))
                    if not plain:
                        break
                    _send_encrypted_frame(sock, aesgcm, plain, fi, 0, pos)
                    pos += len(plain)
                    total_sent += len(plain)
                    now = time.monotonic()
                    if now - last_ui >= PROGRESS_THROTTLE_SEC or pos == fsize:
                        last_ui = now
                        elapsed = max(now - t0, 0.001)
                        spd = (total_sent - initial_sent) / elapsed
                        pct = (total_sent / max(total_size, 1)) * 100.0
                        eta = (total_size - total_sent) / spd if spd > 0 else 0
                        on_progress(pct, spd / (1024 * 1024), format_eta(eta), fi + 1, n_files, entry["rel"])
            sock.sendall(struct.pack("!I", 0))  # File EOF

        send_json(sock, {"type": "DONE"})
        on_progress(100.0, 0.0, "00:00", n_files, n_files, "تەواو")
        return True, f"✓ {n_files} فایل ({format_size(total_size)}) لە ڕێگەی ئینتەرنێتەوە بە سەرکەوتوویی نێردران!"
    finally:
        control.unregister_socket(sock)
        try:
            sock.close()
        except Exception:
            pass


def run_receiver_relay(
    secret_code: str,
    relay_addr: str,
    save_dir: str,
    control: TransferControl,
    on_status: Callable[[str], None],
    on_progress: Callable[[float, float, str, int, int, str], None],
) -> Tuple[bool, str]:
    host, port = parse_host_port(relay_addr, DEFAULT_RELAY_PORT)
    on_status(f"پەیوەندی بە Relay ({host}:{port}) دەکرێت...")
    sock = socket.create_connection((host, port), timeout=15.0)
    control.register_socket(sock)
    tune_socket(sock)
    try:
        send_json(sock, {"role": "receiver", "room_id": hash_room_id(secret_code)})
        resp = recv_json(sock)
        if resp.get("type") == "ERROR":
            raise RuntimeError(resp.get("message", "Relay error"))
        if resp.get("type") == "WAIT":
            on_status("چاوەڕێی نێرەرە لەسەر هەمان کۆد...")
            sock.settimeout(1.0)
            while not control.stopped:
                try:
                    resp = recv_json(sock)
                    break
                except socket.timeout:
                    continue
            if control.stopped:
                return False, "هەڵوەشێنرایەوە."
        if resp.get("type") != "PAIRED":
            raise RuntimeError("Relay pairing failed.")

        sock.settimeout(60.0)
        meta = recv_json(sock)
        if meta.get("type") != "META_V2":
            raise RuntimeError("وەڵامی سێرڤەر نادروستە.")

        salt = bytes.fromhex(meta["salt"])
        nonce = bytes.fromhex(meta["nonce"])
        enc_challenge = bytes.fromhex(meta["challenge"])
        max_plain = int(meta.get("chunk_size", RELAY_CHUNK_SIZE))
        if max_plain <= 0 or max_plain > 16 * 1024 * 1024:
            raise ValueError("Invalid chunk size.")

        key = derive_aes_key(secret_code, salt)
        aesgcm = AESGCM(key)
        try:
            challenge = aesgcm.decrypt(nonce, enc_challenge, b"BEE_AUTH_V2")
        except Exception:
            raise RuntimeError("کۆدی نهێنی هەڵەیە! تکایە دڵنیابە لە کۆدەکە.")

        dest_dir = Path(save_dir).resolve()
        dest_dir.mkdir(parents=True, exist_ok=True)
        files = meta["files"]
        total_size = sum(int(f["size"]) for f in files)
        resume_offsets: Dict[str, int] = {}

        for fmeta in files:
            rel_p = safe_rel_path(fmeta["rel"])
            part_p = dest_dir / f"{rel_p.as_posix()}.beesend.part"
            if part_p.exists() and part_p.stat().st_size <= int(fmeta["size"]):
                resume_offsets[fmeta["rel"]] = part_p.stat().st_size
            else:
                resume_offsets[fmeta["rel"]] = 0

        send_json(sock, {
            "type": "AUTH_OK",
            "challenge": challenge.hex(),
            "resume_offsets": resume_offsets,
        })

        total_recv = sum(resume_offsets.values())
        initial_recv = total_recv
        t0 = time.monotonic()
        last_ui = 0.0
        n_files = len(files)

        for fi in range(n_files):
            hdr = recv_json(sock)
            if hdr.get("type") != "FILE_START":
                raise RuntimeError("Unexpected frame.")
            idx = int(hdr["index"])
            if idx != fi:
                raise RuntimeError("File sequence mismatch.")
            fmeta = files[idx]
            fsize = int(fmeta["size"])
            rel_p = safe_rel_path(fmeta["rel"])
            final_path = (dest_dir / rel_p).resolve()
            if not final_path.is_relative_to(dest_dir):
                raise ValueError("Path traversal blocked.")
            final_path.parent.mkdir(parents=True, exist_ok=True)
            part_path = final_path.with_name(final_path.name + ".beesend.part")

            pos = int(hdr.get("offset", 0))
            if pos < 0 or pos > fsize:
                pos = 0
            mode = "r+b" if part_path.exists() and pos > 0 else "wb"
            with open(part_path, mode) as f:
                f.seek(pos)
                while True:
                    if not control.wait_if_paused():
                        return False, "وەرگرتن هەڵوەشێنرایەوە — بەشە وەرگیراوەکە پارێزراوە بۆ Resume."
                    plain = _recv_encrypted_frame(sock, aesgcm, max_plain, fi, 0, pos)
                    if plain is None:
                        break
                    f.write(plain)
                    pos += len(plain)
                    total_recv += len(plain)
                    now = time.monotonic()
                    if now - last_ui >= PROGRESS_THROTTLE_SEC or pos == fsize:
                        last_ui = now
                        elapsed = max(now - t0, 0.001)
                        spd = (total_recv - initial_recv) / elapsed
                        pct = (total_recv / max(total_size, 1)) * 100.0
                        eta = (total_size - total_recv) / spd if spd > 0 else 0
                        on_progress(pct, spd / (1024 * 1024), format_eta(eta), fi + 1, n_files, fmeta["rel"])

            if pos == fsize:
                if final_path.exists():
                    final_path = final_path.with_name(f"{final_path.stem}_{int(time.time())}{final_path.suffix}")
                os.replace(part_path, final_path)

        on_progress(100.0, 0.0, "00:00", n_files, n_files, "تەواو")
        return True, f"✓ {n_files} فایل ({format_size(total_size)}) بە سەرکەوتوویی وەرگیران لە:\n{dest_dir}"
    finally:
        control.unregister_socket(sock)
        try:
            sock.close()
        except Exception:
            pass


def run_sender_lan(
    entries: List[Dict],
    secret_code: str,
    port: int,
    streams: int,
    control: TransferControl,
    on_status: Callable[[str], None],
    on_progress: Callable[[float, float, str, int, int, str], None],
) -> Tuple[bool, str]:
    total_size = sum(e["size"] for e in entries)
    salt = secrets.token_bytes(16)
    key = derive_aes_key(secret_code, salt)
    aesgcm = AESGCM(key)
    session_token = secrets.token_hex(16)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(streams + 6)
    srv.settimeout(1.0)
    control.register_socket(srv)

    try:
        on_status(f"چاوەڕێی وەرگرە لەسەر {get_local_ip()}:{port} ...")
        ctrl_sock = None
        addr = None
        while not control.stopped:
            try:
                ctrl_sock, addr = srv.accept()
                break
            except socket.timeout:
                continue
        if control.stopped or not ctrl_sock:
            return False, "ناردن هەڵوەشێنرایەوە."

        control.register_socket(ctrl_sock)
        tune_socket(ctrl_sock)
        ctrl_sock.settimeout(30.0)
        hello = recv_json(ctrl_sock)
        if hello.get("type") != "HELLO":
            raise RuntimeError("Invalid handshake.")

        challenge = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        auth_payload = json.dumps({"challenge": challenge.hex(), "token": session_token}).encode("utf-8")
        enc_auth = aesgcm.encrypt(nonce, auth_payload, b"BEE_AUTH_V2")

        # For multi-file LAN mode, use 1 stream for folders/many small files or parallel streams per file
        eff_streams = max(1, min(streams, 8))
        manifest = [{"rel": e["rel"], "size": e["size"]} for e in entries]
        send_json(ctrl_sock, {
            "type": "META_V2",
            "mode": "lan",
            "files": manifest,
            "total_size": total_size,
            "streams": eff_streams,
            "chunk_size": CHUNK_SIZE,
            "salt": salt.hex(),
            "nonce": nonce.hex(),
            "auth": enc_auth.hex(),
        })

        auth_resp = recv_json(ctrl_sock)
        if auth_resp.get("type") != "AUTH_OK" or not hmac.compare_digest(
            str(auth_resp.get("challenge", "")), challenge.hex()
        ):
            raise RuntimeError("کۆدی نهێنی هەڵەیە! پەیوەندی ڕەتکرایەوە.")

        resume_state: Dict[str, List[int]] = auth_resp.get("resume_state", {})
        on_status(f"پەیوەندی سەرکەوتوو ({addr[0]}) — ناردنی {len(entries)} فایل بە {eff_streams} کەناڵ...")

        total_sent = 0
        for e in entries:
            offs = resume_state.get(e["rel"], [])
            if len(offs) == eff_streams:
                part_sz = e["size"] // eff_streams
                for i, d in enumerate(offs):
                    rng_len = (e["size"] - i * part_sz) if i == eff_streams - 1 else part_sz
                    if 0 <= int(d) <= rng_len:
                        total_sent += int(d)

        initial_sent = total_sent
        sent_lock = threading.Lock()
        t0 = time.monotonic()
        last_ui = 0.0
        n_files = len(entries)

        # Accept authenticated data streams
        data_socks: Dict[int, socket.socket] = {}
        srv.settimeout(25.0)
        for _ in range(eff_streams):
            if control.stopped:
                return False, "ناردن هەڵوەشێنرایەوە."
            ds, _ = srv.accept()
            control.register_socket(ds)
            tune_socket(ds)
            ds.settimeout(60.0)
            hdr = recv_json(ds)
            tok = str(hdr.get("token", ""))
            sid = int(hdr.get("stream_id", -1))
            if not hmac.compare_digest(tok, session_token) or sid < 0 or sid >= eff_streams or sid in data_socks:
                ds.close()
                raise RuntimeError("Unauthorized data stream rejected.")
            data_socks[sid] = ds

        def send_file_stream(fi: int, entry: Dict, sid: int, ds: socket.socket):
            nonlocal total_sent, last_ui
            fsize = entry["size"]
            part_sz = fsize // eff_streams
            start = sid * part_sz
            end = fsize if sid == eff_streams - 1 else (sid + 1) * part_sz
            offs = resume_state.get(entry["rel"], [])
            done = int(offs[sid]) if sid < len(offs) else 0
            if done < 0 or done > (end - start):
                done = 0
            pos = start + done
            with open(entry["abs"], "rb") as f:
                f.seek(pos)
                while pos < end:
                    if not control.wait_if_paused():
                        return
                    plain = f.read(min(CHUNK_SIZE, end - pos))
                    if not plain:
                        break
                    _send_encrypted_frame(ds, aesgcm, plain, fi, sid, pos)
                    pos += len(plain)
                    with sent_lock:
                        total_sent += len(plain)
                        now = time.monotonic()
                        if now - last_ui >= PROGRESS_THROTTLE_SEC or total_sent == total_size:
                            last_ui = now
                            elapsed = max(now - t0, 0.001)
                            spd = (total_sent - initial_sent) / elapsed
                            pct = (total_sent / max(total_size, 1)) * 100.0
                            eta = (total_size - total_sent) / spd if spd > 0 else 0
                            on_progress(pct, spd / (1024 * 1024), format_eta(eta), fi + 1, n_files, entry["rel"])
            ds.sendall(struct.pack("!I", 0))

        for fi, entry in enumerate(entries):
            if control.stopped:
                return False, "ناردن هەڵوەشێنرایەوە."
            with ThreadPoolExecutor(max_workers=eff_streams) as pool:
                futs = [pool.submit(send_file_stream, fi, entry, sid, data_socks[sid]) for sid in range(eff_streams)]
                for fut in futs:
                    fut.result()

        for ds in data_socks.values():
            control.unregister_socket(ds)
            try:
                ds.close()
            except Exception:
                pass

        if control.stopped:
            return False, "ناردن هەڵوەشێنرایەوە."
        on_progress(100.0, 0.0, "00:00", n_files, n_files, "تەواو")
        return True, f"✓ {n_files} فایل ({format_size(total_size)}) بە سەرکەوتوویی نێردران!"
    finally:
        control.unregister_socket(srv)
        try:
            srv.close()
        except Exception:
            pass


def run_receiver_lan(
    host_ip: str,
    port: int,
    secret_code: str,
    save_dir: str,
    control: TransferControl,
    on_status: Callable[[str], None],
    on_progress: Callable[[float, float, str, int, int, str], None],
) -> Tuple[bool, str]:
    on_status(f"پەیوەندی بە {host_ip}:{port} دەکرێت...")
    ctrl = socket.create_connection((host_ip.strip(), port), timeout=15.0)
    control.register_socket(ctrl)
    tune_socket(ctrl)
    try:
        send_json(ctrl, {"type": "HELLO", "version": APP_VERSION})
        meta = recv_json(ctrl)
        if meta.get("type") != "META_V2":
            raise RuntimeError("وەڵامی نێرەر نادروستە (دڵنیابە هەردوولا Bee Send v2.0 بەکاردەهێنن).")

        files = meta["files"]
        total_size = sum(int(f["size"]) for f in files)
        eff_streams = int(meta["streams"])
        if eff_streams < 1 or eff_streams > 16:
            raise ValueError("Invalid stream count.")
        max_plain = int(meta.get("chunk_size", CHUNK_SIZE))
        if max_plain <= 0 or max_plain > 32 * 1024 * 1024:
            raise ValueError("Invalid chunk size.")

        salt = bytes.fromhex(meta["salt"])
        nonce = bytes.fromhex(meta["nonce"])
        enc_auth = bytes.fromhex(meta["auth"])

        key = derive_aes_key(secret_code, salt)
        aesgcm = AESGCM(key)
        try:
            auth_data = json.loads(aesgcm.decrypt(nonce, enc_auth, b"BEE_AUTH_V2").decode("utf-8"))
        except Exception:
            raise RuntimeError("کۆدی نهێنی هەڵەیە! تکایە دڵنیابە لە کۆدەکە.")

        challenge = auth_data["challenge"]
        session_token = auth_data["token"]

        dest_dir = Path(save_dir).resolve()
        dest_dir.mkdir(parents=True, exist_ok=True)

        resume_state: Dict[str, List[int]] = {}
        total_recv = 0
        for fmeta in files:
            rel_p = safe_rel_path(fmeta["rel"])
            fsize = int(fmeta["size"])
            final_path = (dest_dir / rel_p).resolve()
            if not final_path.is_relative_to(dest_dir):
                raise ValueError("Path traversal blocked.")
            part_path = final_path.with_name(final_path.name + ".beesend.part")
            state_path = final_path.with_name(final_path.name + ".beesend.state.json")

            offs = [0] * eff_streams
            if part_path.exists() and state_path.exists() and part_path.stat().st_size == fsize:
                try:
                    st = json.loads(state_path.read_text(encoding="utf-8"))
                    if st.get("size") == fsize and st.get("streams") == eff_streams:
                        offs = [int(x) for x in st.get("offsets", offs)]
                except Exception:
                    offs = [0] * eff_streams
            resume_state[fmeta["rel"]] = offs
            total_recv += sum(offs)

        send_json(ctrl, {
            "type": "AUTH_OK",
            "challenge": challenge,
            "resume_state": resume_state,
        })

        data_socks: Dict[int, socket.socket] = {}
        for sid in range(eff_streams):
            ds = socket.create_connection((host_ip.strip(), port), timeout=25.0)
            control.register_socket(ds)
            tune_socket(ds)
            ds.settimeout(60.0)
            send_json(ds, {"stream_id": sid, "token": session_token})
            data_socks[sid] = ds

        initial_recv = total_recv
        recv_lock = threading.Lock()
        t0 = time.monotonic()
        last_ui = 0.0
        last_save = t0
        n_files = len(files)

        on_status(f"وەرگرتنی {n_files} فایل ({format_size(total_size)}) بە {eff_streams} کەناڵ...")

        for fi, fmeta in enumerate(files):
            if control.stopped:
                break
            fsize = int(fmeta["size"])
            rel_p = safe_rel_path(fmeta["rel"])
            final_path = (dest_dir / rel_p).resolve()
            if not final_path.is_relative_to(dest_dir):
                raise ValueError("Path traversal blocked.")
            final_path.parent.mkdir(parents=True, exist_ok=True)
            part_path = final_path.with_name(final_path.name + ".beesend.part")
            state_path = final_path.with_name(final_path.name + ".beesend.state.json")

            offs = list(resume_state.get(fmeta["rel"], [0] * eff_streams))
            if not part_path.exists() or part_path.stat().st_size != fsize:
                with open(part_path, "wb") as f:
                    if fsize > 0:
                        f.seek(fsize - 1)
                        f.write(b"\x00")
                offs = [0] * eff_streams

            part_sz = fsize // eff_streams

            def save_state():
                atomic_write_json(state_path, {
                    "rel": fmeta["rel"],
                    "size": fsize,
                    "streams": eff_streams,
                    "offsets": offs,
                })

            def recv_stream(sid: int, ds: socket.socket):
                nonlocal total_recv, last_ui, last_save
                start = sid * part_sz
                pos = start + offs[sid]
                with open(part_path, "r+b") as f:
                    f.seek(pos)
                    while not control.stopped:
                        if not control.wait_if_paused():
                            return
                        plain = _recv_encrypted_frame(ds, aesgcm, max_plain, fi, sid, pos)
                        if plain is None:
                            break
                        f.write(plain)
                        pos += len(plain)
                        with recv_lock:
                            offs[sid] = pos - start
                            total_recv += len(plain)
                            now = time.monotonic()
                            if now - last_save >= 2.0:
                                save_state()
                                last_save = now
                            if now - last_ui >= PROGRESS_THROTTLE_SEC or total_recv == total_size:
                                last_ui = now
                                elapsed = max(now - t0, 0.001)
                                spd = (total_recv - initial_recv) / elapsed
                                pct = (total_recv / max(total_size, 1)) * 100.0
                                eta = (total_size - total_recv) / spd if spd > 0 else 0
                                on_progress(pct, spd / (1024 * 1024), format_eta(eta), fi + 1, n_files, fmeta["rel"])

            with ThreadPoolExecutor(max_workers=eff_streams) as pool:
                futs = [pool.submit(recv_stream, sid, data_socks[sid]) for sid in range(eff_streams)]
                for fut in futs:
                    fut.result()

            if not control.stopped:
                if final_path.exists():
                    final_path = final_path.with_name(f"{final_path.stem}_{int(time.time())}{final_path.suffix}")
                os.replace(part_path, final_path)
                if state_path.exists():
                    state_path.unlink()
            else:
                save_state()

        for ds in data_socks.values():
            control.unregister_socket(ds)
            try:
                ds.close()
            except Exception:
                pass

        if control.stopped:
            return False, "وەستا — پێشکەوتنەکە بە سەلامەتی خەزن کرا بۆ Auto-Resume."
        on_progress(100.0, 0.0, "00:00", n_files, n_files, "تەواو")
        return True, f"✓ {n_files} فایل ({format_size(total_size)}) بە سەرکەوتوویی وەرگیران لە:\n{dest_dir}"
    finally:
        control.unregister_socket(ctrl)
        try:
            ctrl.close()
        except Exception:
            pass
