"""
run_signals.py — how a run ends on a signal: SIGTERM (stop) and SIGUSR1 (interrupt).

Moved out of agent_runtime.py unchanged. The state is process-global on purpose
(`_STOP`, `_interrupt_requested`): there is one run per process. agent_runtime
re-exports the public names, so agents keep calling `agent_runtime.run_agent(...)`.
Stdlib only (the SDK's child registry is imported lazily, best effort).
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
from pathlib import Path


# ---------------------------------------------------------------------------
# SIGTERM -> KeyboardInterrupt
# ---------------------------------------------------------------------------
_STOP = {"signal": None, "report": False}


def mark_stop_report_written() -> None:
    """The run loop calls this once the partial report of a stopped run is on
    disk; run_agent() then lets the stop end as a stop."""
    _STOP["report"] = True


def run_agent(main) -> int:
    """asyncio.run for an agent's main coroutine. A stop that lands while a
    tool is running raises KeyboardInterrupt inside the SDK's tool task, and
    asyncio raises it again after the run loop has already handled it and
    written the partial report: the process then exited 130 and systemd marked
    a normal operator stop "failed" (audit run 1). Once the stop's
    report is written, that second raise is the same stop, so it exits 0."""
    # Text a provider or a target chose must never end a run by failing to print
    # (half a character in a finish reason did: no report, no history row; run 4).
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    try:
        return asyncio.run(main)
    except KeyboardInterrupt:
        if _STOP["signal"] and _STOP["report"]:
            print("[STOPPED] stopped by the operator; the partial report is written.")
            return 0
        raise


def install_sigterm_handler() -> None:
    """Turn SIGTERM into KeyboardInterrupt so `systemctl stop` runs the
    agent's own cleanup path (a partial report) instead of a bare kill.

    Python's default SIGTERM handling kills the process outright — no finally
    blocks, no report. Since `stop` is the normal way an operator halts a
    run, a stopped run would otherwise leave NO record that it ever touched
    a client network (or, for a passive agent, that it captured anything).
    """
    # Once only: a second stop signal (seen live during audit run 1, fix 6)
    # must not land in the cleanup the first one started.
    def _term(signum, frame):
        if _STOP["signal"]:
            return
        _STOP["signal"] = signum
        raise KeyboardInterrupt(f"received signal {signum}")

    # An operator interrupt before the model exists (trafficmon's capture
    # window) has no step to abort, so it ends the run the way a stop does:
    # the program in flight is ended, a partial report is written, and the run
    # is recorded as interrupted. Python's default for SIGUSR1 killed the
    # process with no report and no history row (audit run 3, F17).
    # install_interrupt_handler replaces this once the model client is live.
    def _early_usr1(signum, frame):
        global _interrupt_requested
        if _interrupt_requested or _STOP["signal"]:
            return
        _interrupt_requested = True
        terminate_tool_children()
        _STOP["signal"] = signum
        raise KeyboardInterrupt(f"operator interrupt (signal {signum}) before the model started")
    try:
        signal.signal(signal.SIGTERM, _term)
        signal.signal(signal.SIGUSR1, _early_usr1)
    except (ValueError, OSError):
        pass          # not on the main thread; nothing we can do


# ---------------------------------------------------------------------------
# Operator interrupt — SIGUSR1
#
# `agenti <agent> interrupt` is a FASTER STOP, not a redirect. Today's
# `stop` (SIGTERM → KeyboardInterrupt, above) lets an in-flight tool call run
# to completion first — an nmap that will take four more minutes takes four
# more minutes — because it only fires at the next Python bytecode boundary
# once the subprocess returns. `interrupt` aborts the in-flight tool call
# NOW, then ends the run through the exact same partial-report path.
#
# Why a plain signal.signal handler and not loop.add_signal_handler: a tool
# may be blocked in a program or a worker thread (sandboxed analysis and
# captures run in asyncio.to_thread; a hand-written agent may still call
# subprocess.run). An asyncio-level signal callback would wait for that to
# finish — no faster than stop. A plain handler runs the moment
# the signal lands (PEP 475: the blocking wait returns EINTR, the handler
# runs, the wait is retried), which is exactly how the SIGTERM handler above
# already reaches a mid-scan process.
#
# What the handler does, in order:
#   1. Sets a flag the pump loop (and the tool allow-list hook) checks — no
#      further tool call will run once this is set, so the model cannot start
#      a fresh scan in the gap between steps 2 and 3.
#   2. SIGTERMs the in-flight TOOL subprocesses — every direct child of this
#      process EXCEPT the SDK's own CLI child. Killing that one would tear
#      down the transport and land the run in the "unexpected error" path
#      rather than a clean interrupt. It is excluded two ways: by pid, from
#      the SDK's own registry of the children it spawned, and by a cmdline
#      heuristic as a backstop in case that private registry ever moves.
#   3. Schedules client.interrupt() on the event loop — the SDK primitive
#      already used on the wall-clock-timeout path — so the CLI ends the
#      current turn instead of the model taking more turns on a dead scan.
#   4. Arms a fallback timer: if the turn has not wound down within
#      INTERRUPT_FALLBACK_S, SIGALRM raises KeyboardInterrupt and the run
#      ends through the proven `stop` path instead. The pump loop cancels
#      this the moment it observes the flag, so it only ever fires if the
#      SDK-level interrupt did not do its job.
#
# Deliberately NOT built: aborting the tool call and then continuing the
# conversation with the operator's follow-up. That leaves the model holding a
# tool call with no result, and today's tools are not written to be
# canceled mid-flight and resumed — see the GUI plan's decision #4. To
# redirect after an interrupt, `resume` with a `say` — same session,
# nothing lost that wasn't already lost by the abort.
# ---------------------------------------------------------------------------
INTERRUPT_FALLBACK_S = 20.0
_interrupt_requested = False


def interrupt_requested() -> bool:
    """True once SIGUSR1 has been received this process. Checked by every
    agent's pump loop between turns and by the tool allow-list hook."""
    return _interrupt_requested


def ending() -> bool:
    """A stop or an interrupt has come: whatever waits for something may give up."""
    return _interrupt_requested or bool(_STOP["signal"])


def _sdk_child_pids() -> set[int]:
    """The SDK's own CLI subprocess(es), which must NOT be signalled. The
    registry is private to the SDK; treated as best-effort with the cmdline
    heuristic in terminate_tool_children() as the backstop."""
    try:
        from claude_agent_sdk._internal.transport.subprocess_cli import _ACTIVE_CHILDREN
        return {int(p.pid) for p in list(_ACTIVE_CHILDREN) if getattr(p, "pid", None)}
    except Exception:
        return set()


def _direct_children() -> list[tuple[int, str]]:
    """(pid, cmdline) for every direct child of this process, from /proc —
    no psutil dependency, and this platform is Linux/systemd by design."""
    me = os.getpid()
    out: list[tuple[int, str]] = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            st = (Path("/proc") / entry / "stat").read_text()
            # comm (field 2) may itself contain spaces or ')' — ppid is the
            # second field AFTER the last ')' , which is the only safe parse.
            ppid = int(st.rsplit(")", 1)[1].split()[1])
            if ppid != me:
                continue
            raw = (Path("/proc") / entry / "cmdline").read_bytes()
            cmd = raw.replace(b"\0", b" ").decode("utf-8", "replace").strip()
            out.append((int(entry), cmd))
        except (OSError, ValueError, IndexError):
            continue
    return out


def terminate_tool_children() -> list[int]:
    """SIGTERM every in-flight tool subprocess. Returns the pids signalled.
    Safe to call when there are none (returns [])."""
    skip = _sdk_child_pids()
    signalled: list[int] = []
    for pid, cmd in _direct_children():
        if pid in skip or "claude" in cmd.lower():
            continue
        try:
            if os.getpgid(pid) == pid:        # run_scan's programs lead a group: what they started goes too
                os.killpg(pid, signal.SIGTERM)
            else:
                os.kill(pid, signal.SIGTERM)
            signalled.append(pid)
        except OSError:
            continue
    return signalled


def _schedule_sdk_interrupt(loop, client) -> None:
    async def _go():
        try:
            await client.interrupt()
        except Exception as e:  # the fallback timer covers this case
            print(f"[warn] client.interrupt() failed: {e}")
    try:
        loop.create_task(_go())
    except RuntimeError as e:
        print(f"[warn] could not schedule client.interrupt(): {e}")


def install_interrupt_handler(loop, client, logger: logging.Logger | None = None) -> None:
    """Install the SIGUSR1 handler. Call once `client` is connected (inside
    the `async with ClaudeSDKClient(...)` block) — client.interrupt() needs a
    live connection, and there is nothing to interrupt before one exists."""
    def _fallback(signum, frame):
        raise KeyboardInterrupt(
            f"interrupt fallback: the SDK did not end the turn within "
            f"{INTERRUPT_FALLBACK_S:.0f}s of SIGUSR1; stopping the proven way")

    def _usr1(signum, frame):
        global _interrupt_requested
        if _interrupt_requested:
            return                      # idempotent: a second interrupt changes nothing
        _interrupt_requested = True
        signalled = terminate_tool_children()
        msg = (f"OPERATOR_INTERRUPT | signal={signum} | tool subprocesses "
               f"terminated={signalled or 'none in flight'}")
        if logger is not None:
            logger.warning(msg)
        print(f"\n[INTERRUPT] operator interrupt received; aborting the in-flight "
              f"step ({len(signalled)} subprocess(es) terminated) and ending the run.")
        try:
            loop.call_soon_threadsafe(_schedule_sdk_interrupt, loop, client)
        except RuntimeError as e:
            print(f"[warn] event loop unavailable for client.interrupt(): {e}")
        try:
            signal.signal(signal.SIGALRM, _fallback)
            signal.setitimer(signal.ITIMER_REAL, INTERRUPT_FALLBACK_S)
        except (ValueError, OSError):
            pass

    try:
        signal.signal(signal.SIGUSR1, _usr1)
    except (ValueError, OSError):
        pass          # not on the main thread; `stop` still works


def clear_interrupt_fallback() -> None:
    """The pump loop calls this the moment it acts on interrupt_requested():
    the SDK-level interrupt worked, so the fallback must not also fire."""
    try:
        signal.setitimer(signal.ITIMER_REAL, 0)
    except (ValueError, OSError):
        pass


def _reset_interrupt_for_tests() -> None:
    """Test hook only — the flag is process-global on purpose."""
    global _interrupt_requested
    _interrupt_requested = False
    clear_interrupt_fallback()
