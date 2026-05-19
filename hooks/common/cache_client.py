"""L2: thin client speaking line-delimited JSON over a unix socket to cc-cached."""
from __future__ import annotations

import json
import socket
from typing import Optional


class CacheClientError(Exception):
    pass


class CacheClient:
    def __init__(self, socket_path: str, timeout: float = 3.0) -> None:
        self._path = socket_path
        self._timeout = timeout

    def lookup(self, kind: str, target_id: str) -> dict:
        return self._request({"op": "lookup", "kind": kind, "id": target_id})

    def invalidate(self, kind: str, target_id: str) -> dict:
        return self._request({"op": "invalidate", "kind": kind, "id": target_id})

    def stats(self) -> dict:
        return self._request({"op": "stats"})

    def _request(self, payload: dict) -> dict:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(self._timeout)
            s.connect(self._path)
        except (FileNotFoundError, ConnectionRefusedError, PermissionError, OSError) as e:
            raise CacheClientError(f"daemon unreachable: {e}") from e
        try:
            s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            chunks: list[bytes] = []
            while True:
                buf = s.recv(65536)
                if not buf:
                    break
                chunks.append(buf)
                if b"\n" in buf:
                    break
            line = b"".join(chunks).split(b"\n", 1)[0]
            if not line:
                raise CacheClientError("empty response")
            return json.loads(line.decode("utf-8"))
        except (OSError, ValueError) as e:
            raise CacheClientError(f"daemon error: {e}") from e
        finally:
            try:
                s.close()
            except OSError:
                pass
