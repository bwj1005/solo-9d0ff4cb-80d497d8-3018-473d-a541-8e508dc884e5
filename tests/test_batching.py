"""Tests for in-process batching of attempt finalization.

Covers the release-window requirement:

* ready attempts in one process share a batch (max 8) and a healthy batch
  performs exactly one COMMIT;
* the worker waits at most 30 ms from the first ready attempt (a dedicated
  test uses the production 30 ms window; coalescing tests use a wider window
  so they are not flaky under thread scheduling);
* each attempt is still judged on its own start snapshot and records drift;
* a per-attempt constraint violation is rolled back (attempt ``aborted``, no
  release) while the rest of the batch commits;
* a whole-batch COMMIT failure rolls everything back, leaving every attempt
  in its pre-finalize ``running`` state;
* the web surface only shows a verdict after a successful commit and renders
  the failure reason otherwise.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.batcher import FinalizationError
from app.config import Settings
from app.db import connect, init_db
from app.service import Service

from tests.test_admission import register, wait_until


FAULT_MARKER = "FAULT-INJECT"
# Coalescing tests use a wide, real-clock window so OS thread scheduling can
# never split a batch; the production default (30 ms) is covered separately.
COALESCE_WAIT_MS = 250
PRODUCTION_WAIT_MS = 30


def make_settings(tmp_path: Path, *, wait_ms: int = COALESCE_WAIT_MS) -> Settings:
    db = tmp_path / "batch.db"
    init_db(db)
    return Settings(
        db_path=db,
        verify_delay_ms=0,
        finalize_batch_max=8,
        finalize_wait_ms=wait_ms,
        fault_marker=FAULT_MARKER,
    )


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return make_settings(tmp_path)


@pytest.fixture()
def service(settings: Settings):
    svc = Service(settings)
    yield svc
    svc.close()


def make_requests(service: Service, n: int, *, fault_indexes: set[int] | None = None) -> list[str]:
    """Create n distinct requests (own repo/tag so they can verify together)."""
    fault_indexes = fault_indexes or set()
    ids: list[str] = []
    for i in range(n):
        rec = register(service, repo=f"rg.test/app{i}", seed=f"a{i}")
        service.set_tag(
            repository=f"rg.test/app{i}", tag="prod", digest=rec["digest"], actor="ops"
        )
        note = f"note {i} {FAULT_MARKER}" if i in fault_indexes else f"note {i}"
        req = service.create_request(
            repository=f"rg.test/app{i}",
            tag="prod",
            expected_digest=None,
            environment="prod",
            requested_by="ops",
            note=note,
        )
        ids.append(req["id"])
    return ids


def verify_concurrently(service: Service, request_ids: list[str]) -> list[dict]:
    results: list = []
    errors: list = []
    barrier = threading.Barrier(len(request_ids))

    def worker(rid: str) -> None:
        barrier.wait()
        try:
            results.append(service.verify(rid, actor="ops"))
        except BaseException as exc:  # captured for assertions, not swallowed
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(rid,)) for rid in request_ids]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert not any(t.is_alive() for t in threads), "校验线程未在超时内结束"
    return [{"ok": r} for r in results] + [{"error": e} for e in errors]


# ----------------------------------------------------------- batching basics
def test_eight_ready_attempts_share_one_batch_and_one_commit(service: Service):
    ids = make_requests(service, 8)
    outcomes = verify_concurrently(service, ids)

    assert all("ok" in o for o in outcomes)
    assert len(service.list_releases()) == 8
    stats = service.batcher_stats()
    assert stats["batches_flushed"] == 1
    assert stats["attempts_finalized"] == 8
    assert stats["commits"] == 1, "正常一批只应提交一次"


def test_nine_attempts_split_into_two_batches(service: Service):
    ids = make_requests(service, 9)
    outcomes = verify_concurrently(service, ids)

    assert all("ok" in o for o in outcomes)
    assert len(service.list_releases()) == 9
    stats = service.batcher_stats()
    assert stats["batches_flushed"] == 2
    assert stats["commits"] == 2
    assert stats["attempts_finalized"] == 9
    # Capacity is 8: the first full batch has 8, the remainder 1.
    assert service.batcher_stats()["batches_flushed"] == 2


def test_attempts_arriving_within_window_coalesce(service: Service):
    ids = make_requests(service, 3)
    release_gate = threading.Event()

    # Hold the worker inside the "window armed" callback (before it starts
    # waiting on the queue) until both late jobs have been queued, making the
    # coalescing deterministic regardless of thread scheduling.
    def gate() -> None:
        release_gate.wait(5)

    service.on_window_armed = gate
    queued = threading.Barrier(3)

    def verify(rid: str) -> dict:
        queued.wait()
        return service.verify(rid, actor="ops")

    threads = [threading.Thread(target=verify, args=(rid,)) for rid in ids]
    for t in threads:
        t.start()
    # All three threads have released the barrier and are enqueuing jobs; the
    # worker is parked in the gate. Let it proceed once the jobs are in flight.
    time.sleep(0.1)
    release_gate.set()
    for t in threads:
        t.join(15)

    stats = service.batcher_stats()
    assert stats["batches_flushed"] == 1
    assert stats["attempts_finalized"] == 3
    assert stats["commits"] == 1
    assert len(service.list_releases()) == 3


def test_window_expiry_flushes_partial_batch(service: Service):
    ids = make_requests(service, 2)
    done = threading.Event()

    def first_verify() -> None:
        service.verify(ids[0], actor="ops")
        done.set()

    t = threading.Thread(target=first_verify)
    t.start()
    done.wait(5)  # first attempt flushes alone once its window elapses
    t.join(5)

    assert service.batcher_stats()["batches_flushed"] == 1
    service.verify(ids[1], actor="ops")
    stats = service.batcher_stats()
    assert stats["batches_flushed"] == 2
    assert stats["commits"] == 2


def test_sliding_window_keeps_coalescing_while_attempts_keep_arriving(tmp_path: Path):
    # A 40 ms quiet window: jobs arrive 25 ms apart, so every arrival resets
    # the deadline and all four land in one batch even though the total span
    # (75 ms) exceeds a single fixed window.
    settings = make_settings(tmp_path, wait_ms=40)
    svc = Service(settings)
    try:
        ids = make_requests(svc, 4)
        outcomes: list = []
        errors: list = []

        def submit(rid: str) -> None:
            try:
                outcomes.append(svc.verify(rid, actor="ops"))
            except BaseException as exc:  # captured for assertions
                errors.append(exc)

        # The first attempt blocks on the batch; a producer feeds the rest at
        # 25 ms intervals so the window keeps sliding instead of expiring.
        first = threading.Thread(target=submit, args=(ids[0],))
        first.start()
        time.sleep(0.02)  # let the first job arm the window
        for rid in ids[1:]:
            threading.Thread(target=submit, args=(rid,)).start()
            time.sleep(0.025)
        first.join(10)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and len(outcomes) + len(errors) < 4:
            time.sleep(0.01)

        assert errors == []
        assert len(outcomes) == 4
        assert all(a["status"] == "allowed" for a in outcomes)
        stats = svc.batcher_stats()
        assert stats["batches_flushed"] == 1
        assert stats["attempts_finalized"] == 4
        assert stats["commits"] == 1
    finally:
        svc.close()


def test_quiet_gap_larger_than_window_splits_batches(tmp_path: Path):
    settings = make_settings(tmp_path, wait_ms=30)
    svc = Service(settings)
    try:
        ids = make_requests(svc, 2)
        first = svc.verify(ids[0], actor="ops")
        assert first["status"] == "allowed"
        # A gap longer than the quiet window means the first batch already
        # flushed; the second attempt forms a new batch.
        time.sleep(0.08)
        second = svc.verify(ids[1], actor="ops")
        assert second["status"] == "allowed"
        stats = svc.batcher_stats()
        assert stats["batches_flushed"] == 2
        assert stats["commits"] == 2
    finally:
        svc.close()


def test_production_window_is_30ms_and_lone_attempt_commits_once(
    tmp_path: Path,
):
    settings = make_settings(tmp_path, wait_ms=PRODUCTION_WAIT_MS)
    svc = Service(settings)
    try:
        ids = make_requests(svc, 1)
        start = time.monotonic()
        attempt = svc.verify(ids[0], actor="ops")
        elapsed = time.monotonic() - start

        assert attempt["status"] == "allowed"
        # From first readiness the worker waits at most ~30 ms (plus scheduling).
        assert 0.025 <= elapsed < 0.5
        stats = svc.batcher_stats()
        assert stats["batches_flushed"] == 1
        assert stats["commits"] == 1
    finally:
        svc.close()


# --------------------------------------------------------- per-attempt failure
def test_single_attempt_constraint_violation_aborts_only_that_one(service: Service):
    ids = make_requests(service, 5, fault_indexes={2})
    outcomes = verify_concurrently(service, ids)

    errors = [o["error"] for o in outcomes if "error" in o]
    oks = [o["ok"] for o in outcomes if "ok" in o]
    assert len(errors) == 1
    assert isinstance(errors[0], FinalizationError)
    assert "违反约束" in str(errors[0])
    assert len(oks) == 4

    stats = service.batcher_stats()
    assert stats["batches_flushed"] == 1
    assert stats["commits"] == 1, "其他笔照常提交，整批仍只有一次 COMMIT"
    assert stats["single_item_failures"] == 1
    assert stats["batch_failures"] == 0

    released = {r["request_id"] for r in service.list_releases()}
    assert ids[2] not in released
    assert {ids[i] for i in range(5) if i != 2} <= released

    detail = service.get_request(ids[2])
    last = detail["attempts"][-1]
    assert last["status"] == "aborted"
    assert detail["release"] is None
    assert any(r["key"] == "finalize_constraint" for r in last["reasons_obj"])


def test_aborted_attempt_can_be_reverified(service: Service):
    ids = make_requests(service, 1, fault_indexes={0})
    with pytest.raises(FinalizationError):
        service.verify(ids[0], actor="ops")

    # Clear the fault condition by editing the note, then re-verify.
    with connect(service.db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("UPDATE requests SET note = ? WHERE id = ?", ("clean", ids[0]))
        conn.execute("COMMIT")

    attempt = service.verify(ids[0], actor="ops")
    assert attempt["status"] == "allowed"
    assert attempt["attempt_no"] == 2
    assert len(service.list_releases()) == 1
    detail = service.get_request(ids[0])
    assert [a["status"] for a in detail["attempts"]] == ["aborted", "allowed"]


# ---------------------------------------------------------- whole-batch failure
def test_whole_batch_commit_failure_keeps_every_attempt_running(service: Service):
    ids = make_requests(service, 4)
    service.commit_fault = RuntimeError("simulated disk full at COMMIT")
    outcomes = verify_concurrently(service, ids)

    errors = [o["error"] for o in outcomes if "error" in o]
    assert len(errors) == 4
    assert all(isinstance(e, FinalizationError) for e in errors)
    assert service.list_releases() == []
    stats = service.batcher_stats()
    assert stats["batch_failures"] == 1
    assert stats["commits"] == 0
    assert stats["single_item_failures"] == 0

    # Every attempt retains its pre-finalize state ('running'): no verdict,
    # no finished_at, no persisted checks.
    for rid in ids:
        attempt = service.get_request(rid)["attempts"][-1]
        assert attempt["status"] == "running"
        assert attempt["finished_at"] is None
        assert attempt["checks_obj"] == []

    # After the fault clears, the *same* still-running attempts are retried
    # concurrently through the batcher (the web layer's retry path) and
    # commit together in one batch.
    service.commit_fault = None
    batcher = service._get_batcher()  # noqa: SLF001
    retry_barrier = threading.Barrier(4)
    retry_outcomes: list = []
    retry_errors: list = []

    def retry(rid: str) -> None:
        attempt_no = service.get_request(rid)["attempts"][-1]["attempt_no"]
        retry_barrier.wait()
        try:
            retry_outcomes.append(batcher.submit(rid, attempt_no, "ops"))
        except BaseException as exc:  # captured for the assertions below
            retry_errors.append(exc)

    threads = [threading.Thread(target=retry, args=(rid,)) for rid in ids]
    for t in threads:
        t.start()
    for t in threads:
        t.join(15)

    assert retry_errors == []
    assert len(retry_outcomes) == 4
    assert all(a["status"] in ("allowed", "rejected") for a in retry_outcomes)
    assert len(service.list_releases()) == 4
    assert service.batcher_stats()["commits"] == 1


# ------------------------------------------------------- snapshot isolation
def test_each_attempt_in_batch_uses_its_own_start_snapshot(service: Service):
    old = register(service, repo="rg.test/batch", seed="old")
    service.set_tag(repository="rg.test/batch", tag="prod", digest=old["digest"], actor="ops")
    req_pinned = service.create_request(
        repository="rg.test/batch", tag="prod", expected_digest=None,
        environment="prod", requested_by="ops", note=None,
    )
    pinned_id = req_pinned["id"]
    other_id = make_requests(service, 1)[0]

    # Start the pinned attempt under a delay, re-point the tag, then let both
    # finalize around the same time.
    slow = Service(Settings(
        db_path=service.db_path, verify_delay_ms=400,
        finalize_batch_max=8, finalize_wait_ms=COALESCE_WAIT_MS,
    ))
    holder: dict = {}
    done = threading.Event()

    def run_slow() -> None:
        holder["attempt"] = slow.verify(pinned_id, actor="ops")
        done.set()

    t = threading.Thread(target=run_slow)
    t.start()

    def running_visible() -> bool:
        conn = connect(service.db_path)
        try:
            return conn.execute(
                "SELECT 1 FROM attempts WHERE request_id = ? AND status='running'",
                (pinned_id,),
            ).fetchone() is not None
        finally:
            conn.close()

    assert wait_until(running_visible)
    new = register(service, repo="rg.test/batch", seed="new", signature="missing")
    service.set_tag(repository="rg.test/batch", tag="prod", digest=new["digest"], actor="ops")

    other_attempt = service.verify(other_id, actor="ops")
    done.wait(5)
    t.join(5)
    slow.close()

    pinned = holder["attempt"]
    assert pinned["status"] == "allowed"
    assert pinned["tag_snapshot_obj"]["digest"] == old["digest"]
    assert any(d["key"] == "tag" for d in pinned["drift_obj"])
    assert any(
        r["digest"] == old["digest"] and r["request_id"] == pinned_id
        for r in service.list_releases()
    )
    assert other_attempt["status"] == "allowed"


# ---------------------------------------------------------------- web surface
@pytest.fixture()
def client(settings: Settings):
    from app.web import create_app

    app = create_app(settings)
    with TestClient(app) as c:
        yield c


def test_web_concurrent_finalization_and_single_failure(client: TestClient):
    svc: Service = client.app.state.service
    ids = make_requests(svc, 8, fault_indexes={3})

    barrier = threading.Barrier(8)
    responses: list = []
    lock = threading.Lock()

    def post_verify(rid: str) -> None:
        barrier.wait()
        r = client.post(f"/requests/{rid}/verify", data={"actor": "ops"}, follow_redirects=True)
        with lock:
            responses.append((rid, r))

    threads = [threading.Thread(target=post_verify, args=(rid,)) for rid in ids]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)

    assert len(responses) == 8
    assert all(r.status_code == 200 for _, r in responses)
    stats = svc.batcher_stats()
    assert stats["batches_flushed"] == 1
    assert stats["commits"] == 1
    assert stats["single_item_failures"] == 1

    faulty = ids[3]
    faulty_page = client.get(f"/requests/{faulty}")
    assert faulty_page.status_code == 200
    assert "违反约束" in faulty_page.text
    assert "中止" in faulty_page.text
    assert svc.get_request(faulty)["release"] is None

    healthy_ok = 0
    for j, rid in enumerate(ids):
        if j == 3:
            continue
        if "已放行" in client.get(f"/requests/{rid}").text:
            healthy_ok += 1
    assert healthy_ok == 7

    # The debug endpoint exposes the real commit count for self-verification.
    debug = client.get("/debug/batcher").json()
    assert debug["commits"] == 1
    assert debug["attempts_finalized"] == 7
