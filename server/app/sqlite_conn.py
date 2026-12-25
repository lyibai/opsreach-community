"""SQLite connections that close when their ``with`` block ends.

``with sqlite3.connect(...) as c:`` only commits or rolls back; it does not
close the connection. A connection also holds a reference cycle (its statement
cache), so dropping the last reference does not free it either: only the
cyclic garbage collector does, and on a quiet long-running worker that can lag
for hours. Each such connection keeps its file descriptors (db + WAL) and its
page cache, so code that opens one per request slowly fills the process.

Use :func:`connect` wherever a connection is opened for a single ``with`` block,
:func:`thread_conn` for a connection kept per thread, and :class:`Memo` with
:class:`DataVersion` to reuse a result until the database actually changes.
"""
from __future__ import annotations

import os
import sqlite3
import threading
import time


class ClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc, tb):
        try:
            return super().__exit__(exc_type, exc, tb)
        finally:
            self.close()


def connect(path, **kwargs) -> sqlite3.Connection:
    return sqlite3.connect(str(path), factory=ClosingConnection, **kwargs)


# --------------------------------------------------------------------------- #
# Per-thread connections that close when their thread ends
# --------------------------------------------------------------------------- #
class _ThreadConn:
    """Owns one thread's connection. It has no reference cycle, so it is freed
    (and closes the connection) as soon as its thread's local storage is
    dropped, instead of waiting for the cyclic garbage collector."""
    __slots__ = ("conn",)

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def __del__(self):
        try:
            self.conn.close()
        except Exception:  # noqa: BLE001
            pass


def thread_conn(local: threading.local, path, *, row_factory=None, **kwargs) -> sqlite3.Connection:
    """This thread's connection to ``path``, opened on first use."""
    h = getattr(local, "sqlite", None)
    if h is None:
        c = sqlite3.connect(str(path), **kwargs)
        if row_factory is not None:
            c.row_factory = row_factory
        h = _ThreadConn(c)
        local.sqlite = h
    return h.conn


# --------------------------------------------------------------------------- #
# "Has this database changed?" without reading it
# --------------------------------------------------------------------------- #
class DataVersion:
    """``PRAGMA data_version`` on one long-lived connection per process.

    The value changes whenever any other connection (any thread or process)
    commits to the database, including WAL commits, so it is an exact and very
    cheap change marker. The connection is reopened if the file is replaced.
    """

    def __init__(self, path):
        self._path = path          # path or zero-argument callable
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._key: tuple | None = None

    def _close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:  # noqa: BLE001
                pass
        self._conn = self._key = None

    def get(self):
        """A value that changes whenever the database changes; None if unknown."""
        try:
            path = str(self._path() if callable(self._path) else self._path)
        except Exception:  # noqa: BLE001
            return None
        with self._lock:
            try:
                st = os.stat(path)
            except OSError:
                self._close()
                return None
            key = (path, st.st_dev, st.st_ino)
            try:
                if self._conn is None or key != self._key:
                    self._close()
                    self._conn = sqlite3.connect(path, timeout=5, check_same_thread=False)
                    self._key = key
                return key + (self._conn.execute("PRAGMA data_version").fetchone()[0],)
            except sqlite3.Error:
                self._close()
                return None


class Memo:
    """Keep a value built from some databases until one of them changes.

    ``max_age`` bounds how long a value is trusted even without a detected
    change (a safety net, e.g. for a database restored from a backup).
    """

    def __init__(self, *watches: DataVersion, max_age: float = 60.0):
        self._watches = watches
        self._max_age = max_age
        self._lock = threading.Lock()
        self._key = None
        self._val = None
        self._at = 0.0

    def get(self, build):
        key = tuple(w.get() for w in self._watches)   # read before building
        now = time.monotonic()
        with self._lock:
            if (self._val is not None and key == self._key and None not in key
                    and now - self._at < self._max_age):
                return self._val
        val = build()
        with self._lock:
            self._key, self._val, self._at = key, val, now
        return val

    def clear(self) -> None:
        with self._lock:
            self._key = self._val = None
