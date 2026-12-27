#!/usr/bin/env python3
"""
Bee Send Relay Server (v2.0.0) — Zero-Dependency, Zero-Knowledge Encrypted Relay.

Allows two Bee Send clients behind NAT / CGNAT / Starlink / firewalls to send
files & folders over the Internet using only a short secret code (no IP, no port forwarding).

Security guarantees:
- Zero disk storage: encrypted bytes are streamed strictly in memory.
- Zero knowledge: clients only send SHA-256(secret_code) as room_id; payload is
  end-to-end AES-256-GCM encrypted by the sender before leaving the device.
- Resource limits: per-room idle timeout, bounded control JSON, max active rooms.

Run anywhere:
    python3 bee_relay.py --host 0.0.0.0 --port 49155
"""

import argparse
import hashlib
import json
import socket
import struct
import threading
import time
from typing import Dict, Optional

MAX_CTRL_BYTES = 16 * 1024
MAX_ROOMS = 500
ROOM_TTL_SECONDS = 300
PIPE_BUF = 256 * 1024
SOCKET_TIMEOUT = 120.0


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf.extend(chunk)
    return bytes(buf)


def send_json(sock: socket.socket, obj: dict):
    raw = json.dumps(obj).encode("utf-8")
    sock.sendall(struct.pack("!I", len(raw)) + raw)


def recv_json(sock: socket.socket) -> dict:
    length = struct.unpack("!I", recv_exact(sock, 4))[0]
    if length == 0 or length > MAX_CTRL_BYTES:
        raise ValueError("Invalid control message size.")
    return json.loads(recv_exact(sock, length).decode("utf-8"))


class Room:
    def __init__(self, room_id: str):
        self.room_id = room_id
        self.created_at = time.monotonic()
        self.sender: Optional[socket.socket] = None
        self.receiver: Optional[socket.socket] = None


class BeeRelayServer:
    def __init__(self, host: str = "0.0.0.0", port: int = 49155):
        self.host = host
        self.port = port
        self._lock = threading.Lock()
        self._rooms: Dict[str, Room] = {}
        self._stop = threading.Event()
        self._srv: Optional[socket.socket] = None

    def _cleanup_expired(self):
        now = time.monotonic()
        expired = []
        with self._lock:
            for rid, room in list(self._rooms.items()):
                if (room.sender is None or room.receiver is None) and (now - room.created_at > ROOM_TTL_SECONDS):
                    expired.append(self._rooms.pop(rid))
        for room in expired:
            for s in (room.sender, room.receiver):
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass

    def _pipe(self, src: socket.socket, dst: socket.socket):
        try:
            src.settimeout(SOCKET_TIMEOUT)
            dst.settimeout(SOCKET_TIMEOUT)
            while not self._stop.is_set():
                data = src.recv(PIPE_BUF)
                if not data:
                    break
                dst.sendall(data)
        except Exception:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                try:
                    s.close()
                except Exception:
                    pass

    def _handle_client(self, conn: socket.socket, addr):
        try:
            conn.settimeout(20.0)
            hello = recv_json(conn)
            role = hello.get("role")
            room_id = str(hello.get("room_id", "")).strip().lower()

            if role not in ("sender", "receiver"):
                send_json(conn, {"type": "ERROR", "message": "Invalid role."})
                conn.close()
                return
            if len(room_id) != 64 or any(c not in "0123456789abcdef" for c in room_id):
                send_json(conn, {"type": "ERROR", "message": "Invalid room hash."})
                conn.close()
                return

            self._cleanup_expired()
            paired = None
            with self._lock:
                room = self._rooms.get(room_id)
                if room is None:
                    if len(self._rooms) >= MAX_ROOMS:
                        send_json(conn, {"type": "ERROR", "message": "Relay busy. Try again."})
                        conn.close()
                        return
                    room = Room(room_id)
                    self._rooms[room_id] = room

                if role == "sender":
                    if room.sender is not None:
                        send_json(conn, {"type": "ERROR", "message": "Room already has a sender."})
                        conn.close()
                        return
                    room.sender = conn
                else:
                    if room.receiver is not None:
                        send_json(conn, {"type": "ERROR", "message": "Room already has a receiver."})
                        conn.close()
                        return
                    room.receiver = conn

                if room.sender is not None and room.receiver is not None:
                    paired = self._rooms.pop(room_id)

            if paired is None:
                send_json(conn, {"type": "WAIT"})
                return

            # Both peers connected — notify and bridge encrypted byte streams
            send_json(paired.sender, {"type": "PAIRED"})
            send_json(paired.receiver, {"type": "PAIRED"})
            print(f"[BeeRelay] Paired room {room_id[:10]}...")

            t1 = threading.Thread(target=self._pipe, args=(paired.sender, paired.receiver), daemon=True)
            t2 = threading.Thread(target=self._pipe, args=(paired.receiver, paired.sender), daemon=True)
            t1.start()
            t2.start()
        except Exception:
            try:
                conn.close()
            except Exception:
                pass

    def serve_forever(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(128)
        srv.settimeout(1.0)
        self._srv = srv
        print(f"[BeeRelay v2.0] Listening on {self.host}:{self.port} (zero-knowledge encrypted relay)")
        try:
            while not self._stop.is_set():
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True).start()
        finally:
            try:
                srv.close()
            except Exception:
                pass

    def stop(self):
        self._stop.set()
        if self._srv:
            try:
                self._srv.close()
            except Exception:
                pass


def hash_room_id(secret_code: str) -> str:
    return hashlib.sha256(f"BEE_SEND_V2_ROOM:{secret_code.strip().upper()}".encode("utf-8")).hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Bee Send v2.0 Zero-Knowledge Relay Server")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=49155, help="Bind port (default: 49155)")
    args = parser.parse_args()
    server = BeeRelayServer(args.host, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[BeeRelay] Shutting down...")
        server.stop()
