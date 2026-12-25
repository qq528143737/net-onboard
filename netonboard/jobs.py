"""极简后台任务管理器：线程 + 日志环形缓冲，供 Web 前端轮询进度。"""
from __future__ import annotations

import threading
import time
import traceback
import uuid
from collections import deque
from typing import Callable, Dict, List, Optional


class Job:
    def __init__(self, kind: str, total: int = 0):
        self.id = uuid.uuid4().hex[:12]
        self.kind = kind
        self.state = "running"          # running | done | error
        self.total = total
        self.done = 0
        self.error = ""
        self.result: Dict = {}
        self.logs: deque = deque(maxlen=800)
        self.started = time.time()
        self.finished: Optional[float] = None
        self._lock = threading.Lock()

    def log(self, msg: str) -> None:
        with self._lock:
            self.logs.append(f"[{time.strftime('%H:%M:%S')}] {msg}")

    def tick(self, n: int = 1) -> None:
        with self._lock:
            self.done += n

    def finish(self, state: str = "done", error: str = "") -> None:
        with self._lock:
            self.state = state
            self.error = error
            self.finished = time.time()

    def snapshot(self) -> Dict:
        with self._lock:
            return {
                "id": self.id,
                "kind": self.kind,
                "state": self.state,
                "total": self.total,
                "done": self.done,
                "error": self.error,
                "logs": list(self.logs),
                "result": self.result,
                "elapsed": round((self.finished or time.time()) - self.started, 1),
            }


class JobManager:
    def __init__(self, keep: int = 30):
        self._jobs: Dict[str, Job] = {}
        self._order: List[str] = []
        self._keep = keep
        self._lock = threading.Lock()

    def create(self, kind: str, total: int = 0) -> Job:
        job = Job(kind, total)
        with self._lock:
            self._jobs[job.id] = job
            self._order.append(job.id)
            while len(self._order) > self._keep:
                self._jobs.pop(self._order.pop(0), None)
        return job

    def get(self, job_id: str) -> Optional[Job]:
        return self._jobs.get(job_id)

    def submit(self, job: Job, fn: Callable[[Job], None]) -> Job:
        def _wrap() -> None:
            try:
                fn(job)
                job.finish("done")
            except Exception as exc:  # noqa: BLE001
                job.log(f"任务异常: {type(exc).__name__}: {exc}")
                job.log(traceback.format_exc(limit=3))
                job.finish("error", f"{type(exc).__name__}: {exc}")

        threading.Thread(target=_wrap, daemon=True).start()
        return job


MANAGER = JobManager()
