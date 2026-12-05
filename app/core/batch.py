"""The parallel per-box runner every menu uses: one worker per box, output held per box, Ctrl+C-safe stop.

Split out of core/utils.py so the threading and console-routing code sits in
one place, apart from the input and report helpers.
"""
import sys
import threading
import time
from concurrent.futures import CancelledError, ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, Optional

from config import DEBUG


# Per-thread buffer for the box a batch worker is running. None on the main thread.
_BOX_TLS = threading.local()


class _BoxBuffer(list):
    """One box's held output. closed=True sends later writes straight to the real stream."""

    closed = False


class _ThreadRoutedStream:
    """Stand-in for sys.stdout/sys.stderr while a batch runs.

    A worker's writes go to its box's buffer; the main thread's writes (progress
    counter, prompts) pass straight through. The buffer is printed as one block
    when that box finishes, so lines from parallel boxes no longer interleave.
    """

    def __init__(self, real, name: str) -> None:
        """Wrap one real stream; name says which one a buffered chunk returns to."""
        self._real = real
        self._name = name

    def write(self, text: str) -> int:
        """Buffer in a batch worker, write through elsewhere."""
        buf = getattr(_BOX_TLS, "buf", None)
        if buf is None or buf.closed:
            return self._real.write(text)
        buf.append((self._name, text))
        return len(text)

    def flush(self) -> None:
        """A worker's flush waits for its block; the main thread flushes for real."""
        buf = getattr(_BOX_TLS, "buf", None)
        if buf is None or buf.closed:
            self._real.flush()

    def __getattr__(self, name: str):
        """isatty, encoding and the rest come from the real stream (colors check isatty)."""
        return getattr(self._real, name)


def _flush_box(chunks: list, out, err) -> None:
    """Print one finished box's lines together, after clearing a progress counter line."""
    if not chunks:
        return
    out.flush()
    try:
        tty = err.isatty()
    except (AttributeError, ValueError):
        tty = False
    if tty:
        # Wipe a progress counter line ("SSH 2/5") first; a log file or pipe gets no padding.
        err.write("\r" + " " * 40 + "\r")
    for name, text in chunks:
        stream = out if name == "out" else err
        stream.write(text)
        # Flush each piece so stdout and stderr lines keep their order in a pipe or log.
        stream.flush()


def stop_pool_early(pool: ThreadPoolExecutor, futures: Dict[Any, Any], *, wait_running: bool) -> list:
    """Stop a pool that ended early (Ctrl+C, or an error while feeding it): the one rule for every pool.

    Queued work is cancelled. Work already running either finishes before this
    returns (wait_running=True: SSH changes, so their results reach the report)
    or is left to end on its own timeout (False: host-key reads, which change
    nothing and send no password). Returns the keys of the work that had
    started. A second Ctrl+C while waiting stops the wait.
    """
    running = [key for fut, key in futures.items() if fut.running()]
    pool.shutdown(wait=False, cancel_futures=True)
    if wait_running:
        for fut in list(futures):
            if not fut.cancelled():
                try:
                    fut.exception()  # waits for this one
                except CancelledError:
                    pass
    # print(f"DEBUG pool: early stop, running={len(running)} wait={wait_running}")
    return running


def run_target_batch(
    targets: list,
    worker: Callable,
    concurrency: int,
    on_fail: Callable,
    progress: Callable = None,
) -> None:
    """Run one worker per target in a pool. One failure does not stop the rest.

    targets may be a list, or an iterator that yields boxes as they become
    ready (ssh.prime.iter_primed_targets): each box's worker starts as soon as
    the box is yielded, not after the last one. If the batch ends early (Ctrl+C,
    including at a later box's host-key prompt, or an error while settling a
    box), queued boxes are cancelled, the boxes already being worked on are
    named and finish before this returns, and their failures still go to
    on_fail, so the report shows what was really changed. If a second Ctrl+C
    ends that wait, a box still running is failed as "state unknown" (E26) and
    left for the menu to wait on (take_background); a queued box that an
    earlier step already changed is failed as not reached by this step.

    Each worker's console output is held per box and printed as one block when
    that box finishes (main thread), so parallel boxes do not interleave; the
    real stdout/stderr are put back when the batch ends. on_fail and progress
    run on the main thread, after the box's block.
    """
    sized = hasattr(targets, "__len__")
    if sized and not targets:
        return
    workers = max(1, min(concurrency, len(targets)) if sized else concurrency)
    done = 0
    n = len(targets) if sized else 0
    real_out, real_err = sys.stdout, sys.stderr
    # A nested batch keeps the outer stand-in, so the block still prints once.
    install = not isinstance(real_err, _ThreadRoutedStream)
    if install:
        sys.stdout = _ThreadRoutedStream(real_out, "out")
        sys.stderr = _ThreadRoutedStream(real_err, "err")
    out_w = real_out._real if isinstance(real_out, _ThreadRoutedStream) else real_out
    err_w = real_err._real if isinstance(real_err, _ThreadRoutedStream) else real_err
    buffers: Dict[int, list] = {}
    # Boxes still running, so their held lines can be shown if the batch ends early.
    live: Dict[int, "_BoxBuffer"] = {}
    # Workers add and remove entries while the main thread may read both maps
    # on an early stop. One lock keeps that safe on any Python build, including
    # one without the global interpreter lock.
    maps_lock = threading.Lock()

    def _run(target):
        """Worker wrapper: collect this box's output; keep it even when the worker raises.

        With DEBUG, the box's time in this step is added to its block, so a box
        that waited on a timeout stands out.
        """
        buf = _BoxBuffer()
        _BOX_TLS.buf = buf
        with maps_lock:
            live[id(target)] = buf
        started = time.monotonic()
        try:
            return worker(target)
        finally:
            if DEBUG:
                label = target.label() if hasattr(target, "label") else str(target)
                _BOX_TLS.buf.append(("err", f"      DEBUG {label}: {time.monotonic() - started:.1f} s in this step\n"))
            with maps_lock:
                buffers[id(target)] = buf
                live.pop(id(target), None)
            _BOX_TLS.buf = None

    pool = ThreadPoolExecutor(max_workers=workers)
    futures = {}
    handled = set()
    finished = False
    try:
        # Submitting inside the try: an iterator can prompt or be interrupted
        # while it yields, and the streams must still be restored.
        for t in targets:
            futures[pool.submit(_run, t)] = t
        n = len(futures)
        for future in as_completed(futures):
            target = futures[future]
            handled.add(future)
            try:
                future.result()
                with maps_lock:
                    chunks = buffers.pop(id(target), [])
                _flush_box(chunks, out_w, err_w)
            except Exception as exc:
                with maps_lock:
                    chunks = buffers.pop(id(target), [])
                _flush_box(chunks, out_w, err_w)
                on_fail(target, exc)
            done += 1
            if progress:
                progress(done, n)
        finished = True
    finally:
        try:
            if finished:
                pool.shutdown(wait=True, cancel_futures=True)
            else:
                # Ended early: name the boxes already being worked on and let
                # them finish, so nothing keeps changing after this returns.
                running = [futures[f] for f in futures if f.running()]
                if running:
                    names = ", ".join(t.label() if hasattr(t, "label") else str(t) for t in running)
                    err_w.write(f"\n      Stopping: waiting for {len(running)} box(es) already started to finish: {names}\n")
                    err_w.flush()
                stop_pool_early(pool, futures, wait_running=True)
                for fut, target in futures.items():
                    if fut in handled or fut.cancelled() or not fut.done():
                        continue
                    handled.add(fut)
                    exc = fut.exception()
                    if exc is not None:
                        on_fail(target, exc)
        finally:
            # Finished boxes not printed yet, then any box still running (a
            # second Ctrl+C stopped the wait): its lines so far are shown now,
            # and what it writes later stays held in its buffer. The menu prints
            # it under "Background box finished:" (drain_background_output).
            # Writing it straight to the console put it into the menu prompt.
            # print(f"DEBUG batch: flushing {len(buffers)} finished and {len(live)} running box(es)")
            running_bufs: Dict[int, "_BoxBuffer"] = {}
            try:
                with maps_lock:
                    done_chunks = list(buffers.values())
                    running_bufs = dict(live)
                for chunks in done_chunks:
                    _flush_box(chunks, out_w, err_w)
                for buf in running_bufs.values():
                    # Only the lines taken here are removed; a line the worker adds
                    # meanwhile stays for the later block.
                    shown = buf[:]
                    del buf[:len(shown)]
                    _flush_box(shown, out_w, err_w)
            finally:
                # Always put the real streams back, even if printing a held block fails,
                # unless a box is still running: its worker would then write straight
                # into the next menu prompt (the buffer only catches writes made through
                # the stand-in). The stand-in stays until drain_background_output has
                # printed the last background box; main-thread writes pass through it.
                if install:
                    if running_bufs and not finished:
                        _keep_streams_for_background(real_out, real_err)
                    else:
                        sys.stdout, sys.stderr = real_out, real_err
            if not finished:
                _mark_unfinished(futures, handled, on_fail, running_bufs)


# Reasons for boxes a stopped batch did not finish. Kept free of the words the
# tools' failure wording looks for ("walk", "auth", "chronyc"), so they print as written.
STILL_RUNNING_TEXT = (
    "stopped while this box was still being changed; its state is unknown. Check it before the next run"
)
NOT_REACHED_TEXT = "stopped before this step reached this box; earlier steps already changed it"
# Error code for a box the operator's stop left unfinished (README error table).
STOPPED_CODE = "E26"

# Boxes whose worker was still running when a stopped batch returned (a second
# Ctrl+C ended the wait). The menu waits for them before it is shown again.
_BACKGROUND: list = []
_BACKGROUND_LOCK = threading.Lock()
# The real (stdout, stderr) while a stopped batch's stand-in streams stay
# installed for its background boxes; None when the real streams are in place.
_SAVED_STREAMS: Optional[tuple] = None


def _keep_streams_for_background(real_out, real_err) -> None:
    """Leave the stand-in streams installed and remember the real ones for drain_background_output."""
    global _SAVED_STREAMS
    if _SAVED_STREAMS is None:
        _SAVED_STREAMS = (real_out, real_err)
    # print("DEBUG batch: stand-in streams kept for background boxes")


def _restore_streams_if_idle() -> None:
    """Put the real streams back once no background box is left (called with _BACKGROUND_LOCK held)."""
    global _SAVED_STREAMS
    if _SAVED_STREAMS is not None and not _BACKGROUND:
        sys.stdout, sys.stderr = _SAVED_STREAMS
        _SAVED_STREAMS = None


def _mark_unfinished(futures: Dict[Any, Any], handled: set, on_fail: Callable,
                     running_bufs: Optional[Dict[int, "_BoxBuffer"]] = None) -> None:
    """After a batch ended early: no box may keep a status its unfinished work does not support.

    Before, a box still running when a second Ctrl+C ended the wait kept the
    OK of its last finished step, so the table, the counts and the report said
    OK while the box was mid-change. A box still running is failed as
    "state unknown" and remembered so the menu can wait for it. A box this step
    never started is failed only if an earlier step already changed it (status
    OK); a box nothing changed stays "not reached". A box that finished with an
    error the wait did not record gets on_fail like any other failure.
    """
    from core.inventory import STATUS_OK
    from core.run import fail_box

    for fut, target in futures.items():
        if fut in handled:
            continue
        has_status = hasattr(target, "status")
        if not fut.done():
            with _BACKGROUND_LOCK:
                _BACKGROUND.append((target, fut, (running_bufs or {}).get(id(target))))
            if has_status:
                fail_box(target, STILL_RUNNING_TEXT, STILL_RUNNING_TEXT, STOPPED_CODE)
            # print(f"DEBUG batch: {getattr(target, 'label', lambda: target)()} still running after the stop")
        elif fut.cancelled():
            if has_status and target.status == STATUS_OK:
                fail_box(target, NOT_REACHED_TEXT, NOT_REACHED_TEXT, STOPPED_CODE)
        else:
            exc = fut.exception()
            if exc is not None:
                on_fail(target, exc)


def take_background() -> list:
    """The (box, future) pairs a stopped batch left running. The menu waits on these; they stay listed until drained."""
    with _BACKGROUND_LOCK:
        return [(t, f) for t, f, _b in _BACKGROUND if not f.done()]


def drain_background_output(out=None, err=None) -> list:
    """Print each background box that has finished, under a header, and forget it. Returns their labels.

    Called before the menu is shown and after the menu's wait. A box still
    running stays listed and keeps its lines held, so nothing lands in a prompt.
    """
    with _BACKGROUND_LOCK:
        done = [item for item in _BACKGROUND if item[1].done()]
        _BACKGROUND[:] = [item for item in _BACKGROUND if not item[1].done()]
        _restore_streams_if_idle()
    out = out or sys.stdout
    err = err or sys.stderr
    labels = []
    for target, fut, buf in done:
        label = target.label() if hasattr(target, "label") else str(target)
        labels.append(label)
        outcome = "finished" if fut.exception() is None else f"ended with an error ({fut.exception()})"
        err.write(f"\n      Background box {outcome}: {label}\n")
        err.flush()
        if buf is not None:
            buf.closed = True
            _flush_box(buf[:], out, err)
    # print(f"DEBUG batch: drained {len(labels)} background box(es)")
    return labels
