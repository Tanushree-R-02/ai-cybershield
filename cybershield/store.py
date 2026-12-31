"""SQLite storage, encryption keys and encrypted file blobs."""
import ctypes
import hashlib
import json
import os
import sqlite3
import sys
import threading
import time
from pathlib import Path

from cryptography.fernet import Fernet


def _dpapi(data: bytes, protect: bool) -> bytes:
    """Windows Data Protection: only the same Windows user can decrypt."""
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    src, out = Blob(len(data), buf), Blob()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(out)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.data, out.size)
    finally:
        ctypes.windll.kernel32.LocalFree(out.data)


class Store:
    def __init__(self, root):
        self.root = Path(root)
        self.blobs = self.root / "blobs"
        self.blobs.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.root / "shield.db", check_same_thread=False)
        self.db.executescript(
            "CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);"
            "CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, action TEXT, detail TEXT);")
        self.fernet = Fernet(self._key())

    def _key(self):
        path = self.root / "key.bin"
        if path.exists():
            raw = path.read_bytes()
            return _dpapi(raw, False) if sys.platform == "win32" else raw
        key = Fernet.generate_key()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(_dpapi(key, True) if sys.platform == "win32" else key)
        return key

    def get(self, key, default=None):
        with self.lock:
            row = self.db.execute("SELECT v FROM kv WHERE k=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set(self, key, value):
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO kv VALUES(?,?)", (key, json.dumps(value)))

    def log(self, action, detail=""):
        with self.lock, self.db:
            self.db.execute("INSERT INTO audit(ts,action,detail) VALUES(?,?,?)", (time.time(), action, detail))

    def audit(self, limit=200):
        with self.lock:
            rows = self.db.execute("SELECT ts,action,detail FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [{"ts": t, "action": a, "detail": d} for t, a, d in rows]

    def put_blob(self, data: bytes) -> str:
        """Store bytes encrypted; the name is the SHA-256 of the plain content."""
        digest = hashlib.sha256(data).hexdigest()
        path = self.blobs / digest
        if not path.exists():
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(self.fernet.encrypt(data))
            tmp.replace(path)
        return digest

    def get_blob(self, digest: str) -> bytes:
        data = self.fernet.decrypt((self.blobs / digest).read_bytes())
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("Backup failed its integrity check")
        return data
