"""In-process batching of attempt finalization.

When an image release goes out, several verification attempts become ready at
roughly the same instant.  Without batching each ready attempt would open its
own ``BEGIN IMMEDIATE`` transaction and its own ``COMMIT`` — one fsync per
attempt.  The :class:`FinalizeBatcher` funnels every ready attempt in *this
service process* into one shared worker:

* a batch holds at most ``max_batch`` (default 8) attempts;
* the gathering window opens at the first ready attempt and waits at most
  ``wait_ms`` (default 30 ms) of *quiet* time: each newly arriving attempt
  slides the window forward, so a release wave whose snapshot transactions
  serialize still coalesces, while a lone attempt still flushes after one
  30 ms wait and a full batch flushes immediately;
* a healthy batch is written with **a single transaction and a single
  COMMIT**, regardless of how many attempts it contains.

Two failure modes are kept distinct:

* **One attempt violates a constraint** (an ``sqlite3.IntegrityError``): only
  that attempt is rolled back — via a SAVEPOINT — marked ``aborted`` and its
  release is never written, while the rest of the batch still commits in the
  same transaction.  The caller receives a :class:`FinalizationError` with the
  database's reason.
* **The whole batch fails** (any other error, or the COMMIT itself failing):
  the entire transaction is rolled back and every attempt keeps its pre-finalize
  ``running`` state; every caller receives the error and may retry.

Each attempt still carries the snapshots captured at its own start, so the
verdict and the drift recorded at finalization remain per-attempt.
"""

from __future__ import annotations

import json
import logging
import queue
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

logger = logging.getLogger("app.batcher")

# Callable signature of ``Service._finalize_attempts``.
FinalizeFn = Callable[[list[tuple[str, int, str]], sqlite3.Connection], list[dict[str, Any]]]

# Queue sentinel: worker shutdown after everything already queued is flushed.
_SHUTDOWN = object()
# Internal marker returned when the gathering window elapses with no new job.
_TIMED_OUT = object()


@dataclass
class _Job:
    request_id: str
    attempt_no: int
    actor: str
    # Filled exactly once, after the shared COMMIT has succeeded (or with an
    # error when this job alone was aborted / the whole batch failed).
    event: threading.Event = field(default_factory=threading.Event)
    result: dict[str, Any] | None = None
    error: BaseException | None = None


class FinalizationError(Exception):
    """Raised to a caller whose attempt could not be finalized.

    For a per-attempt constraint violation the attempt has been marked
    ``aborted`` inside an otherwise successful batch; for a whole-batch
    failure the attempt still has its pre-finalize ``running`` state.
    """


class FinalizeBatcher:
    """Collects ready attempts and flushes them in shared transactions."""

    def __init__(
        self,
        finalize_fn: FinalizeFn,
        db_path: Any,
        *,
        max_batch: int = 8,
        wait_ms: int = 30,
        commit_fault: Callable[[], BaseException | None] | None = None,
        on_window_armed: Callable[[], None] | None = None,
    ) -> None:
        self._finalize_fn = finalize_fn
        self._db_path = db_path
        self._max_batch = max(1, int(max_batch))
        self._wait = max(0.0, float(wait_ms) / 1000.0)
        self._time = time.monotonic
        self._commit_fault = commit_fault
        self._on_window_armed = on_window_armed
        self._queue: queue.Queue[Any] = queue.Queue()
        self._closed = False
        # Instrumentation (process-local, for tests and operational checks).
        self.batches_flushed = 0
        self.attempts_finalized = 0
        self.commits = 0
        self.single_item_failures = 0
        self.batch_failures = 0
        self._worker = threading.Thread(
            target=self._run, name="finalize-batcher", daemon=True
        )
        self._worker.start()

    # ------------------------------------------------------------------ public
    def submit(self, request_id: str, attempt_no: int, actor: str) -> dict[str, Any]:
        if self._closed:
            raise FinalizationError("结案批处理器已关闭，请稍后重试")
        job = _Job(request_id=request_id, attempt_no=attempt_no, actor=actor)
        self._queue.put(job)
        job.event.wait()
        if job.error is not None:
            raise job.error
        assert job.result is not None
        return job.result

    def close(self, timeout: float = 5.0) -> None:
        """Stop the worker. Pending jobs are flushed before the sentinel is
        honoured, so no submitted attempt is silently dropped."""
        if self._closed:
            return
        self._closed = True
        self._queue.put(_SHUTDOWN)
        self._worker.join(timeout)

    # ----------------------------------------------------------------- worker
    def _run(self) -> None:
        # Sliding gathering window.  The window opens when the first attempt
        # is ready and is extended by ``wait`` each time another attempt
        # arrives while the batch is active; a quiet period of ``wait`` with
        # no new readiness (or a full batch of ``max_batch``) ends it.  This
        # coalesces a release wave whose snapshot transactions serialize even
        # when the wall-clock spread exceeds a single 30 ms slice, while the
        # idle latency for a lone attempt stays at exactly one wait window.
        pending: list[_Job] = []
        deadline: float | None = None
        while True:
            if pending:
                remaining = max(0.0, (deadline or 0.0) - self._time())
                item = self._get_with_timeout(remaining)
            else:
                # Idle: block without busy waiting.
                item = self._queue.get()
            if item is _SHUTDOWN:
                if pending:
                    self._flush(pending)
                return
            if item is _TIMED_OUT:
                # No new readiness for a full wait window: flush what we have.
                self._flush(pending)
                pending = []
                deadline = None
                continue
            pending.append(item)  # type: ignore[arg-type]
            if deadline is None:
                # The gathering window starts at the first ready attempt.
                deadline = self._time() + self._wait
                if self._on_window_armed is not None:
                    self._on_window_armed()
            else:
                # Another attempt joined an active batch: slide the window so
                # a steady arrival stream keeps coalescing up to max_batch.
                deadline = self._time() + self._wait
            if len(pending) >= self._max_batch or self._time() >= deadline:
                self._flush(pending)
                pending = []
                deadline = None

    def _get_with_timeout(self, timeout: float) -> Any:
        try:
            return self._queue.get(block=True, timeout=max(0.0005, timeout))
        except queue.Empty:
            return _TIMED_OUT

    def _flush(self, jobs: list[_Job]) -> None:
        batch = [(j.request_id, j.attempt_no, j.actor) for j in jobs]
        self.batches_flushed += 1
        conn: sqlite3.Connection | None = None
        try:
            from .db import connect  # local import keeps module import side-effect free

            conn = connect(self._db_path)
            conn.execute("BEGIN IMMEDIATE")
            # Per-attempt isolation: an integrity violation on one attempt is
            # contained to its savepoint; everything else still commits.
            outcomes = self._finalize_with_savepoints(conn, batch)
            if self._commit_fault is not None:
                fault = self._commit_fault()
                if fault is not None:
                    raise fault
            conn.execute("COMMIT")
            self.commits += 1
            self.attempts_finalized += sum(
                1 for outcome in outcomes if not isinstance(outcome, BaseException)
            )
            for job, outcome in zip(jobs, outcomes):
                if isinstance(outcome, BaseException):
                    job.error = outcome
                else:
                    job.result = outcome
        except BaseException as exc:  # whole-batch failure: nothing is finalized
            self.batch_failures += 1
            if conn is not None:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            logger.error("整批结案失败（%d 笔保留结案前状态）：%s", len(jobs), exc)
            error = (
                exc
                if isinstance(exc, FinalizationError)
                else FinalizationError(f"整批结案提交失败，已回滚：{exc}")
            )
            for job in jobs:
                job.error = error
        finally:
            if conn is not None:
                conn.close()
            for job in jobs:
                job.event.set()

    def _finalize_with_savepoints(
        self,
        conn: sqlite3.Connection,
        batch: list[tuple[str, int, str]],
    ) -> list[dict[str, Any] | BaseException]:
        outcomes: list[dict[str, Any] | BaseException] = []
        for index, (request_id, attempt_no, actor) in enumerate(batch):
            sp = f"sp_{index}"
            conn.execute(f"SAVEPOINT {sp}")
            try:
                rows = self._finalize_fn([(request_id, attempt_no, actor)], conn)
            except sqlite3.IntegrityError as exc:
                # Undo only this attempt's finalization and release; the rest
                # of the batch is untouched.
                conn.execute(f"ROLLBACK TO SAVEPOINT {sp}")
                reason = self._abort_attempt(conn, request_id, attempt_no, exc)
                conn.execute(f"RELEASE SAVEPOINT {sp}")
                self.single_item_failures += 1
                logger.warning(
                    "单笔结案违反约束，已撤销该笔结案与放行（%s #%s）：%s",
                    request_id, attempt_no, reason,
                )
                outcomes.append(FinalizationError(reason))
                continue
            conn.execute(f"RELEASE SAVEPOINT {sp}")
            outcomes.append(rows[0])
        return outcomes

    @staticmethod
    def _abort_attempt(
        conn: sqlite3.Connection,
        request_id: str,
        attempt_no: int,
        exc: sqlite3.IntegrityError,
    ) -> str:
        """Mark the offending attempt aborted rather than leaving it stuck."""
        reason = f"结案写入违反约束（{exc}），已撤销本次结案与放行"
        conn.execute(
            """
            UPDATE attempts
               SET status = 'aborted',
                   reasons = ?,
                   finished_at = CURRENT_TIMESTAMP
             WHERE request_id = ? AND attempt_no = ? AND status = 'running'
            """,
            (
                json.dumps(
                    [{"key": "finalize_constraint", "label": "结案写入失败", "detail": reason}],
                    ensure_ascii=False,
                ),
                request_id,
                attempt_no,
            ),
        )
        return reason
