"""Bounded workload management for the decentralized desktop application.

No central load balancer is used or needed. These components keep resource use
predictable on each computer: coordinated SQLite writes, bounded connection and
transfer concurrency, resource monitoring and retry policies.
"""
from __future__ import annotations

import datetime as _dt
import heapq
import itertools
import os
import random
import sqlite3
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor

try:  # psutil is optional at runtime; metrics degrade to process-local counters.
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None


def _now_str(offset_seconds: float = 0) -> str:
    return (_dt.datetime.now() + _dt.timedelta(seconds=offset_seconds)).strftime("%Y-%m-%d %H:%M:%S")


def _parse(value: str) -> _dt.datetime:
    try:
        return _dt.datetime.strptime(value or "", "%Y-%m-%d %H:%M:%S")
    except Exception:
        return _dt.datetime.now()


class RetryPolicy:
    """Bounded exponential backoff with jitter."""

    def __init__(self, max_attempts: int = 5, base_delay: float = 1.0, max_delay: float = 60.0):
        self.max_attempts = max_attempts
        self.base_delay = base_delay
        self.max_delay = max_delay

    def delay(self, attempt: int) -> float:
        raw = min(self.max_delay, self.base_delay * (2 ** max(0, attempt)))
        return round(raw * (0.75 + random.random() * 0.5), 3)

    def next_attempt_at(self, attempt: int) -> str:
        return _now_str(self.delay(attempt))

    def can_retry(self, attempt: int) -> bool:
        return attempt < self.max_attempts

    @staticmethod
    def due(next_retry_at: str) -> bool:
        if not next_retry_at:
            return True
        return _parse(next_retry_at) <= _dt.datetime.now()


class DatabaseWriteManager:
    """Serialize SQLite writes with short transactions and retry on transient lock errors."""

    def __init__(self, retries: int = 6, base_delay: float = 0.03):
        self._lock = threading.RLock()
        self._retries = retries
        self._base_delay = base_delay
        self._latencies: deque[float] = deque(maxlen=200)
        self._errors = 0
        self._writes = 0

    def run(self, fn):
        last_exc: Exception | None = None
        with self._lock:
            started = time.perf_counter()
            for attempt in range(self._retries):
                try:
                    value = fn()
                    self._writes += 1
                    self._latencies.append((time.perf_counter() - started) * 1000.0)
                    return value
                except Exception as exc:
                    low = str(exc).lower()
                    if isinstance(exc, sqlite3.OperationalError) or "database is locked" in low or "database table is locked" in low:
                        last_exc = exc
                        time.sleep(self._base_delay * (2 ** attempt) + random.random() * 0.02)
                        continue
                    self._errors += 1
                    raise
            self._errors += 1
            if last_exc:
                raise last_exc
            raise sqlite3.OperationalError("database is locked")

    def locked(self):
        """Expose the writer lock for a short coordinated multi-statement transaction."""
        return self._lock

    def stats(self) -> dict:
        lat = list(self._latencies)
        return {
            "writes": self._writes,
            "errors": self._errors,
            "avg_ms": round(sum(lat) / len(lat), 3) if lat else 0.0,
            "max_ms": round(max(lat), 3) if lat else 0.0,
        }


class ResourceManager:
    """Monitors process/computer load and exposes bounded-capacity decisions."""

    def __init__(self):
        self.process = psutil.Process(os.getpid()) if psutil else None
        self.max_memory_percent = float(os.environ.get("FILESHARE_MAX_MEMORY_PERCENT", "92"))
        self.started = time.time()

    def snapshot(self) -> dict:
        data = {
            "cpu_percent": None,
            "memory_percent": None,
            "process_rss_mb": None,
            "threads": threading.active_count(),
            "uptime_seconds": int(time.time() - self.started),
        }
        if psutil:
            try:
                data["cpu_percent"] = psutil.cpu_percent(interval=None)
                data["memory_percent"] = psutil.virtual_memory().percent
                data["process_rss_mb"] = round(self.process.memory_info().rss / (1024 * 1024), 1) if self.process else None
            except Exception:
                pass
        return data

    def memory_ok(self) -> bool:
        snap = self.snapshot()
        mem = snap.get("memory_percent")
        return mem is None or mem < self.max_memory_percent


class TaskManager:
    """Bounded background task pool with graceful cancellation."""

    def __init__(self, max_workers: int = 6):
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="FileShare-Task")
        self._active = 0
        self._lock = threading.Lock()
        self._closed = False

    def submit(self, name: str, fn, *args, **kwargs):
        if self._closed:
            raise RuntimeError("Task manager is shut down.")

        def runner():
            with self._lock:
                self._active += 1
            try:
                return fn(*args, **kwargs)
            except Exception:
                import traceback
                traceback.print_exc()
                return None
            finally:
                with self._lock:
                    self._active -= 1

        future = self._pool.submit(runner)
        return future

    def active(self) -> int:
        with self._lock:
            return self._active

    def shutdown(self, wait: bool = False) -> None:
        self._closed = True
        try:
            self._pool.shutdown(wait=wait, cancel_futures=True)
        except Exception:
            pass


class ConnectionManager:
    """Limits concurrent peer connections and rate-limits new connection attempts."""

    def __init__(self, max_connections: int | None = None, attempts_per_peer_per_minute: int | None = None):
        self.max_connections = int(max_connections or os.environ.get("FILESHARE_MAX_CONNECTIONS", "8"))
        self.attempts_per_peer = int(attempts_per_peer_per_minute or os.environ.get("FILESHARE_PEER_RATE_LIMIT", "60"))
        self._lock = threading.Lock()
        self._active: dict[str, dict] = {}
        self._attempts: dict[str, deque[float]] = {}
        self._counter = itertools.count(1)
        self.rejected_overload = 0
        self.rejected_rate = 0

    def try_acquire(self, peer: str) -> tuple[bool, str, str]:
        now = time.time()
        peer_key = (peer or "unknown").upper()
        with self._lock:
            attempts = self._attempts.setdefault(peer_key, deque())
            while attempts and now - attempts[0] > 60.0:
                attempts.popleft()
            if len(attempts) >= self.attempts_per_peer:
                self.rejected_rate += 1
                return False, "", "Too many connection attempts; temporarily rate-limited."
            attempts.append(now)
            if len(self._active) >= self.max_connections:
                self.rejected_overload += 1
                return False, "", "Connection limit reached; try again shortly."
            cid = f"C-{next(self._counter):04d}"
            self._active[cid] = {"peer": peer_key, "opened": time.time()}
            return True, cid, ""

    def release(self, cid: str) -> None:
        with self._lock:
            self._active.pop(cid, None)

    def active(self) -> int:
        with self._lock:
            return len(self._active)

    def stats(self) -> dict:
        with self._lock:
            return {
                "active": len(self._active),
                "limit": self.max_connections,
                "rejected_overload": self.rejected_overload,
                "rejected_rate": self.rejected_rate,
            }


class TransferQueueManager:
    """Priority transfer queue with fixed worker concurrency and bounded queue depth."""

    def __init__(self, max_concurrent: int | None = None, max_queue: int | None = None):
        self.max_concurrent = max(1, int(max_concurrent or os.environ.get("FILESHARE_MAX_TRANSFERS", "2")))
        self.max_queue = int(max_queue or os.environ.get("FILESHARE_MAX_TRANSFER_QUEUE", "50"))
        self._heap: list[tuple[int, int, int, object]] = []
        self._seq = itertools.count()
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._active: set[int] = set()
        self._pending_ids: set[int] = set()
        self._started = False
        self._closed = False
        self.rejected = 0

    def _ensure_workers(self) -> None:
        if self._started:
            return
        self._started = True
        for i in range(self.max_concurrent):
            threading.Thread(target=self._worker, name=f"FileShare-Transfer-{i + 1}", daemon=True).start()

    def submit(self, tid: int, fn, priority: int = 5) -> tuple[bool, str]:
        with self._cond:
            if self._closed:
                return False, "Transfer queue is shut down."
            if tid in self._pending_ids or tid in self._active:
                return False, "This transfer is already queued or running."
            if len(self._heap) >= self.max_queue:
                self.rejected += 1
                return False, "Transfer queue is full; wait for current transfers to finish."
            self._ensure_workers()
            self._pending_ids.add(tid)
            heapq.heappush(self._heap, (int(priority), next(self._seq), int(tid), fn))
            self._cond.notify()
            return True, ""

    def _worker(self) -> None:
        while True:
            with self._cond:
                while not self._heap and not self._closed:
                    self._cond.wait(timeout=0.5)
                if self._closed and not self._heap:
                    return
                prio, _seq, tid, fn = heapq.heappop(self._heap)
                self._pending_ids.discard(tid)
                self._active.add(tid)
            try:
                fn()
            except Exception:
                import traceback
                traceback.print_exc()
            finally:
                with self._lock:
                    self._active.discard(tid)

    def cancel_pending(self, tid: int) -> bool:
        with self._lock:
            if tid not in self._pending_ids:
                return False
            self._heap = [item for item in self._heap if item[2] != tid]
            heapq.heapify(self._heap)
            self._pending_ids.discard(tid)
            return True

    def is_pending(self, tid: int) -> bool:
        with self._lock:
            return tid in self._pending_ids

    def is_active(self, tid: int) -> bool:
        with self._lock:
            return tid in self._active

    def stats(self) -> dict:
        with self._lock:
            return {
                "active": len(self._active),
                "pending": len(self._heap),
                "limit": self.max_concurrent,
                "queue_limit": self.max_queue,
                "rejected": self.rejected,
            }

    def shutdown(self) -> None:
        with self._cond:
            self._closed = True
            self._heap.clear()
            self._pending_ids.clear()
            self._cond.notify_all()
