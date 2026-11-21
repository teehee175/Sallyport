"""Background jobs (certificate issuance, geo updates) with output recorded in the `jobs` table."""
from __future__ import annotations

import logging
import queue
import threading
import time
import traceback
from typing import Callable, Optional

from .. import db
from ..db.models import Job, utcnow

log = logging.getLogger("sallyport.agent.jobs")

JobFn = Callable[[Callable[[str], None]], Optional[bool]]


class JobRunner:
    """Single worker: certbot / downloads never run concurrently."""

    def __init__(self) -> None:
        self.q: "queue.Queue[tuple]" = queue.Queue()
        self.thread = threading.Thread(target=self._loop, name="sp-jobs", daemon=True)
        self.thread.start()

    def submit(self, kind: str, fn: JobFn, user: str, ref_id: Optional[int] = None) -> int:
        with db.scope() as s:
            job = Job(kind=kind, status="queued", requested_by=user, ref_id=ref_id, output="")
            s.add(job)
            s.flush()
            job_id = job.id
        self.q.put((job_id, fn))
        return job_id

    def _loop(self) -> None:
        while True:
            job_id, fn = self.q.get()
            lines = []
            last_flush = [0.0]

            def flush(force: bool = False) -> None:
                if not force and time.time() - last_flush[0] < 1.0:
                    return
                last_flush[0] = time.time()
                try:
                    with db.scope() as s:
                        j = s.get(Job, job_id)
                        if j is not None:
                            j.output = "\n".join(lines)[-200000:]
                except Exception:
                    log.exception("could not update job %s", job_id)

            def say(msg: str) -> None:
                lines.append(str(msg))
                log.info("[job %s] %s", job_id, msg)
                flush()

            try:
                with db.scope() as s:
                    j = s.get(Job, job_id)
                    j.status = "running"
                    j.started_at = utcnow()
                ok = fn(say)
                status = "failed" if ok is False else "success"
            except Exception as exc:
                lines.append(f"ERROR: {exc}")
                lines.append(traceback.format_exc(limit=5))
                status = "failed"
            flush(force=True)
            try:
                with db.scope() as s:
                    j = s.get(Job, job_id)
                    j.status = status
                    j.finished_at = utcnow()
            except Exception:
                log.exception("could not finish job %s", job_id)
