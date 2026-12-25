"""
sandbox.py — run ONE external program on an untrusted file, contained.

Any program that parses a file an operator attached (tshark, capinfos,
suricata, john, hashcat) runs through here and nowhere else.

WHY IT EXISTS — the threat is the FILE, not the program
-------------------------------------------------------
Packet-capture, image, video and document parsers have a long, well-documented
history of remote code execution triggered by a *malformed input file*
(Wireshark's dissectors alone ship dozens of such CVEs a year). Vetting the
list of programs an agent may run protects against the agent reaching for
something dangerous; it does nothing about a perfectly legitimate program
being handed a hostile file.

The file is a capture someone else produced. If its parser is exploited, what
that attacker would reach on this box is the agent's API key, the encrypted
vault's contents, and every other user's runs. This module is what makes
"the file can only hurt itself" true.

WHAT IS ENFORCED, AND IT IS ALL PROVEN LIVE (shared/test_sandbox.py)
-------------------------------------------------------------------
Every property below is verified by ATTEMPTING it, not by reading config:

  * no network at all (default) — only loopback exists inside; an outbound
    connect fails with ENETUNREACH while the identical call succeeds on the
    host, which is the control that makes the result mean something;
  * the filesystem the program sees is a throwaway tmpfs root plus exactly:
    /usr /bin /lib (read-only, the program itself), the run's input
    directory (read-only), and its output directory (read-write).
    Agenti's data (/var/lib/agenti), the vault and /etc/shadow do not exist inside;
  * no capabilities at all (CapEff 0000000000000000) and NoNewPrivs=1, both
    set by bubblewrap's user namespace. The agent's own service unit cannot
    say that, because it must be able to sudo;
  * a private PID namespace, so the program sees only itself — and killing
    the sandbox reaps every process inside it, proven with a tree of
    children that all died;
  * a cleared environment. This matters more than it looks: the agent
    process holds ANTHROPIC_API_KEY, and without --clearenv every sandboxed
    program would inherit it;
  * CPU-seconds, address space and output-file-size ceilings via rlimits,
    plus a wall-clock deadline enforced here;
  * a seccomp syscall filter (sandbox_seccomp.py) that refuses the calls a
    parser has no use for, proven by attempting each class of them.

WHAT IS NOT ENFORCED, STATED PLAINLY
------------------------------------
  * **The syscall filter is a deny-list, not an allow-list.** It removes the
    calls a parser has no use for and that open kernel attack surface (modules,
    bpf, io_uring, perf, userfaultfd, mount, ptrace, new namespaces, netlink
    and the exotic socket families) — see shared/sandbox_seccomp.py for the
    list and for why it is not an allow-list. A program can still make any call
    not named there; the namespaces, the empty capability set and the missing
    filesystem are what limit those. Without libseccomp the sandbox refuses to
    run rather than run unfiltered.
  * **RLIMIT_CPU is per-process, not per-tree.** A program that forks gets a
    fresh CPU budget per child. The wall-clock deadline is the real backstop
    for a forking runaway, and `TasksMax` on the agent's own unit is the
    cgroup-level guard against a fork bomb (RLIMIT_NPROC is deliberately NOT
    used — it counts processes per-UID across the whole host, so a sensible
    value stops bubblewrap from even starting).
  * **A failed run's output is suspect.** Hitting the file-size ceiling
    leaves a truncated file behind, so the caller must treat output from a
    non-ok result as discardable rather than partial-but-usable.

Nothing here needs root: bubblewrap uses unprivileged user namespaces, which
is exactly right because the agent runs as an unprivileged service account
and could not create a systemd transient unit even if we wanted one. What it
DOES need from the agent's unit is a bounding-set CAP_SYS_ADMIN and two
relaxed hardening booleans (capability-dropin.sh, SANDBOX_CAP).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Sequence

import sandbox_seccomp

__all__ = ["SandboxProfile", "SandboxResult", "SandboxUnavailable", "run",
           "available", "build_argv", "PROFILES", "IN_DIR", "OUT_DIR", "MB"]

BWRAP = os.environ.get("AGENTI_BWRAP", "/usr/bin/bwrap")
PRLIMIT = os.environ.get("AGENTI_PRLIMIT", "/usr/bin/prlimit")

SETPRIV = "/usr/bin/setpriv"
NSENTER = "/usr/bin/nsenter"
# No "nameserver" line: nmap then switches reverse lookups off and carries on.
# A refusing server (nameserver 127.0.0.1) made it spin at 100% CPU forever
# (found live, 2026-12-17: `nmap -sS -sV -p-` without -n).
_NO_DNS = b"# A run's private network has no name service: use IP addresses.\n"


def _holds_ambient_caps(status: str | None = None) -> bool:
    """Does this process hold AMBIENT capabilities? trafficmon's run unit
    grants CAP_NET_RAW/CAP_NET_ADMIN that way so tcpdump can capture; they
    pass to every child, and bubblewrap, which is not setuid, refuses to
    start holding any ("Unexpected capabilities but not setuid")."""
    try:
        status = status if status is not None else Path("/proc/self/status").read_text()
    except OSError:
        return False
    for line in status.splitlines():
        if line.startswith("CapAmb:"):
            return int(line.split(":", 1)[1].strip() or "0", 16) != 0
    return False


def cap_drop_prefix() -> list[str]:
    """What goes before prlimit so the sandbox's child holds no capability:
    nothing for a process without ambient ones, else setpriv (util-linux),
    never a preexec_fn in a threaded agent. Nothing a parser does needs a
    capability, and bubblewrap will not start with one (found live on the
    VM, 2026-12-11: trafficmon's parsers could not run in its unit).
    Raises SandboxUnavailable rather than run holding them."""
    if not _holds_ambient_caps():
        return []
    if not Path(SETPRIV).exists():
        raise SandboxUnavailable(
            f"{SETPRIV} not found. This process holds capabilities the sandbox must "
            f"not inherit, and setpriv drops them — install util-linux (apt install util-linux).")
    return [SETPRIV, "--ambient-caps=-all", "--inh-caps=-all", "--"]


MB = 1024 * 1024
_STDERR_BYTES = 64 * 1024     # how much of a program's stderr (its tail) comes back in the result

# Where the run's files appear INSIDE the sandbox. The tool layer rewrites an
# attached file's name to IN_DIR/<name> before the program sees it.
IN_DIR = "/in"
OUT_DIR = "/out"

# Mounted read-only so the program itself (and its shared libraries) exist.
# Deliberately NOT /etc: binding the host's /etc would put /etc/shadow inside
# a sandbox built to run hostile input. A minimal passwd/group is synthesized
# instead, because some libraries call getpwuid() and handle its failure
# badly.
_SYSTEM_ROS = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32")

_PASSWD = "root:x:0:0:root:/:/usr/sbin/nologin\n{name}:x:{uid}:{gid}::/tmp:/usr/sbin/nologin\n"
_GROUP = "root:x:0:\n{name}:x:{gid}:\n"


class SandboxUnavailable(RuntimeError):
    """bubblewrap is missing or unusable. Raised rather than silently falling
    back to an unsandboxed run — a sandbox that quietly isn't one is worse
    than a clear failure."""


@dataclass(frozen=True)
class SandboxProfile:
    """The ceiling for one program invocation. The caps move up when the
    hardware does."""

    name: str
    wall_clock_s: int = 120
    cpu_seconds: int = 60
    memory_bytes: int = 512 * MB
    output_bytes: int = 256 * MB
    network: bool = False
    # Extra host paths this profile needs read-only.
    extra_ro: tuple[str, ...] = ()
    # Paths inside those that are covered by an empty tmpfs (Agenti's own settings).
    hide: tuple[str, ...] = ()
    # The syscall filter (sandbox_seccomp.py). On for every profile; a profile
    # exists to set limits, not to opt out of containment. The field is here so
    # the test suite can run the same program with and without it as a control.
    seccomp: bool = True


# Starting points sized for the Raspberry Pi. They are parameters, not
# assumptions — raising them is how this moves to bigger hardware.
PROFILES: dict[str, SandboxProfile] = {
    # Quick, small work (and the test suite).
    "light": SandboxProfile("light", wall_clock_s=60, cpu_seconds=30,
                            memory_bytes=256 * MB, output_bytes=64 * MB),
    # Packet-capture analysis: tshark decoding up to a 100 MB capture (the
    # upload limit). Memory is address space, not resident size, and tshark
    # maps its plugins and dissectors, hence the headroom.
    "analysis": SandboxProfile("analysis", wall_clock_s=300, cpu_seconds=240,
                               memory_bytes=1536 * MB, output_bytes=128 * MB),
    # Suricata over a capture: loading a rule set (tens of thousands of rules
    # for the Emerging Threats set) dominates, and its event log can run to
    # several times the capture's size. Address space is generous because
    # Suricata maps large hash tables up front; resident use is far lower.
    "suricata": SandboxProfile("suricata", wall_clock_s=600, cpu_seconds=540,
                               memory_bytes=4096 * MB, output_bytes=512 * MB),
    # Hash cracking (john/hashcat): CPU-bound work over a wordlist. No network,
    # no GPU (the Pi has none accessible to an unprivileged process). Memory
    # usage is low (a wordlist is read line by line); wall clock is generous
    # because rockyou at CPU speed takes 5–30 min depending on the hash type.
    # The agent run's own timeout is the real ceiling; this is a per-invocation
    # safety backstop. output_bytes is small — cracked passwords fit in KiB.
    # Address space: hashcat's CPU OpenCL runtime (pocl) reserves a large
    # thread stack per core and failed at 1 GiB on the 4-core Pi ("Insufficient
    # memory available"); 2 GiB worked, 3 GiB leaves room for rockyou.
    # extra_ro: john's config (/etc/john/john.conf), the OpenCL driver list
    # hashcat loads, and the CPU topology pocl reads — all read-only, none
    # writable, nothing else from /etc or /sys.
    # CPU seconds are counted across every thread of a process, and john and
    # hashcat crack on every core: at 1800 a 4-thread john was killed after
    # ~8 of its 30 wall-clock minutes (run 78473136, 2026-10-18). One wall
    # clock's worth per core; the wall clock is the real ceiling.
    "cracker": SandboxProfile("cracker", wall_clock_s=1800, cpu_seconds=1800 * (os.cpu_count() or 1),
                              memory_bytes=3072 * MB, output_bytes=16 * MB,
                              extra_ro=("/etc/john", "/etc/OpenCL", "/sys/devices/system/cpu")),
    # A built recon agent's program whose options are NOT checked (user's
    # decision, 2026-12-17: "unlock nmap"), run on the run's private network
    # (run(private_net=)). /etc read-only for certificates and the programs'
    # own settings, Agenti's hidden. What the sandbox adds over running it in
    # the unit: its own PID namespace and /proc (the run's processes, which
    # hold the provider key, are invisible), a throwaway root, no /run, no
    # Agenti data, the syscall filter and the limits below.
    "recon": SandboxProfile("recon", wall_clock_s=900, cpu_seconds=900,
                            memory_bytes=2048 * MB, output_bytes=8 * MB, network=True,
                            extra_ro=("/etc",), hide=("/etc/agenti",)),
}


@dataclass
class SandboxResult:
    ok: bool
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    # Which ceiling ended it, if any: wall_clock | cpu | memory | output_size.
    # None means the program simply exited (ok tells you whether it succeeded).
    limit_hit: str | None = None
    argv: list[str] = field(default_factory=list)

    def summary(self) -> str:
        """One line for the run ledger / an operator-facing error."""
        if self.limit_hit == "wall_clock":
            return f"stopped: exceeded the {self.duration_s:.0f}s time limit"
        if self.limit_hit == "cpu":
            return "stopped: exceeded its CPU limit"
        if self.limit_hit == "memory":
            return "stopped: exceeded its memory limit"
        if self.limit_hit == "output_size":
            return "stopped: produced more output than its size limit allows"
        if self.ok:
            return f"completed in {self.duration_s:.1f}s"
        return f"failed (exit {self.exit_code})"


def available() -> bool:
    return bool(shutil.which(BWRAP) or Path(BWRAP).exists())


def _ro_binds() -> list[str]:
    args: list[str] = []
    for p in _SYSTEM_ROS:
        if Path(p).exists() and not Path(p).is_symlink():
            args += ["--ro-bind", p, p]
        elif Path(p).is_symlink():
            # /lib -> usr/lib on merged-/usr systems: recreate the symlink
            # rather than bind, or the target shadows it.
            args += ["--symlink", os.readlink(p), p]
    return args


def _bind_args(binds: Sequence[tuple[str, str]]) -> list[str]:
    """Read-only binds, where one may sit INSIDE another (the cracker's
    /wordlists with /wordlists/hashcat-rules in it).

    bwrap cannot create a mount point inside a read-only bind — that failed
    every john/hashcat run with "Can't create file /wordlists/hashcat-rules:
    Read-only file system" (run 183c7543fd9d, 2026-10-16). So a bind that has
    another inside it becomes a tmpfs holding its host directory's entries
    (each bound read-only, symlinks recreated as symlinks so they resolve
    inside the sandbox, never on the host), the inner binds are mounted on
    that tmpfs, and the whole thing is remounted read-only afterwards."""
    pairs = []
    for src, dest in binds:
        if not (os.path.isabs(src) and os.path.isabs(dest)):
            raise ValueError(f"sandbox bind needs absolute paths, got {src!r} -> {dest!r}")
        if not Path(src).exists():
            raise FileNotFoundError(f"cannot bind {src!r} into the sandbox: it does not exist")
        pairs.append((src, dest.rstrip("/") or "/"))
    # Outer before inner, so a parent's tmpfs exists before a child mounts on it.
    pairs.sort(key=lambda p: p[1].count("/"))
    args: list[str] = []
    remount: list[str] = []
    for src, dest in pairs:
        inner = {d[len(dest) + 1:].split("/", 1)[0] for _, d in pairs if d.startswith(dest + "/")}
        if not inner:
            args += ["--ro-bind", str(Path(src).resolve()), dest]
            continue
        if not Path(src).is_dir():
            raise ValueError(f"sandbox bind {src!r} -> {dest!r} has binds inside it, so it must be a directory")
        args += ["--tmpfs", dest]
        for entry in sorted(os.listdir(src)):
            if entry in inner:
                continue                       # the inner bind wins
            host = os.path.join(src, entry)
            if os.path.islink(host):
                args += ["--symlink", os.readlink(host), f"{dest}/{entry}"]
            else:
                args += ["--ro-bind", str(Path(host).resolve()), f"{dest}/{entry}"]
        remount.append(dest)
    # Innermost first: a remount-ro on the outer tmpfs does not touch inner mounts.
    for dest in reversed(remount):
        args += ["--remount-ro", dest]
    return args


def build_argv(command: list[str], profile: SandboxProfile, *,
               input_dir: Path | None = None,
               output_dir: Path | None = None,
               binds: Sequence[tuple[str, str]] = (),
               private_net: bool = False) -> tuple[list[str], list[tuple[int, bytes]]]:
    """The full argv, plus the (fd-placeholder, data) pairs to inject.

    Separated from run() so the tests can assert on the exact flags without
    executing anything — the flags ARE the boundary, so they are worth
    asserting directly."""
    if not command:
        raise ValueError("sandbox.run needs a command to run")
    command = list(command)

    # Every namespace. --share-net is the ONLY way this machine's network comes
    # back, and only when the profile asks for it.
    isolation = ["--unshare-all"]
    if private_net:
        # The run's private network (private_net.py): run() has already put
        # bubblewrap into the run's own user and network namespaces, so no new
        # user or network namespace here (in a new one the program would hold
        # nothing over the private network). Every capability goes but
        # CAP_NET_RAW, which counts only in that network: raw packets, whose
        # one way out is root's filtered cable.
        isolation = ["--unshare-ipc", "--unshare-pid", "--unshare-uts", "--unshare-cgroup-try",
                     "--cap-drop", "ALL", "--cap-add", "CAP_NET_RAW"]

    uid, gid = os.getuid(), os.getgid()
    name = "agent"
    argv: list[str] = [
        BWRAP,
        # A throwaway tmpfs root: anything the program writes outside the
        # bound directories lands here and is discarded with the sandbox.
        "--tmpfs", "/",
        *_ro_binds(),
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        *isolation,
        # Die with the parent, and detach from the controlling terminal so
        # the program cannot reach the operator's tty.
        "--die-with-parent",
        "--new-session",
        # No inherited environment: the agent holds API keys.
        "--clearenv",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "TMPDIR", "/tmp",
        "--setenv", "LC_ALL", "C.UTF-8",
        "--hostname", "sandbox",
    ]
    if profile.network and not private_net:
        argv.append("--share-net")

    files: list[tuple[int, bytes]] = [
        (0, _PASSWD.format(name=name, uid=uid, gid=gid).encode()),
        (1, _GROUP.format(name=name, gid=gid).encode()),
    ]

    for host, dest, writable in ((input_dir, IN_DIR, False), (output_dir, OUT_DIR, True)):
        if host is None:
            continue
        argv += (["--bind"] if writable else ["--ro-bind"]) + [str(Path(host).resolve()), dest]

    for extra in profile.extra_ro:
        if Path(extra).exists():
            argv += ["--ro-bind", extra, extra]
    for hidden in profile.hide:
        if Path(hidden).is_dir():
            argv += ["--tmpfs", hidden]

    # Host files a program needs at a FIXED path of its own (Suricata's config
    # and rules), read-only. Chosen by code, never by the model. A missing
    # source is an error here rather than a silent omission: running the
    # program without its config would fail in a confusing way, or worse,
    # fall back to a different config.
    argv += _bind_args(binds)

    argv += ["--chdir", OUT_DIR if output_dir else "/tmp"]
    argv += ["--"] + list(command)
    return argv, files


def _data_fd(data: bytes, pass_fds: list[int]) -> str:
    """Write `data` into a fresh pipe and hand bubblewrap its read end (added
    to `pass_fds`); the fd number, as bwrap's argument wants it."""
    r, w = os.pipe()
    os.set_inheritable(r, True)
    with os.fdopen(w, "wb") as fh:
        fh.write(data)
    pass_fds.append(r)
    return str(r)


def private_net_prefix(pnet: Path) -> list[str]:
    """What goes before prlimit to enter a run's private network (its folder,
    from AGENTI_PRIVATE_NET): its user namespace first, which the run account
    owns, so the entering process may then join its network namespace. Raises
    SandboxUnavailable rather than run on this machine's network instead."""
    if not all((pnet / f).exists() for f in ("user", "net")):
        raise SandboxUnavailable(
            f"this run's private network ({pnet}) is missing, so a program whose options are not checked "
            f"cannot run. Start the run again (the start makes the network); `sudo agenti verify` checks "
            f"that this machine can make one.")
    if not Path(NSENTER).exists():
        raise SandboxUnavailable(f"{NSENTER} not found: install util-linux (apt install util-linux).")
    return [NSENTER, "--preserve-credentials", f"--user={pnet / 'user'}", f"--net={pnet / 'net'}", "--"]


class Halt:
    """Ends the program of a sandbox.run that works in another thread. Killing
    bubblewrap tears down its PID namespace, and everything in it."""

    def __init__(self):
        self._lock, self._halted, self._proc = threading.Lock(), False, None

    def now(self) -> None:
        with self._lock:
            self._halted = True
            if self._proc is not None:
                self._proc.kill()

    def watch(self, proc) -> None:
        with self._lock:
            self._proc = proc
            if self._halted:                 # asked before it had started
                proc.kill()


def run(command: list[str], profile: SandboxProfile | str = "light", *,
        input_dir: Path | None = None,
        output_dir: Path | None = None,
        binds: Sequence[tuple[str, str]] = (),
        stdin_data: bytes | None = None,
        stdout_to: IO[bytes] | None = None,
        private_net: Path | None = None,
        halt: Halt | None = None) -> SandboxResult:
    """Run `command` inside the sandbox. Never raises for a program that
    merely failed or hit a ceiling — that is reported in the result, because
    a tool refusing a hostile file is a normal outcome, not an exception.

    Output never passes through a pipe. RLIMIT_FSIZE bounds what a program
    writes to a FILE (an inherited descriptor included) but not to a pipe, so
    a program that prints without end would fill this process's memory until
    the wall clock stopped it. Both streams therefore go to files: stderr to
    a private temp file (the last 64 KB come back in the result), stdout to
    `stdout_to` if given — an open binary file the caller keeps, in which case
    the result's stdout is empty — or else to a temp file read back into the
    result. Either way the profile's size ceiling applies.

    `private_net`: the run's private network folder (private_net.py), for a
    program whose options are not checked; the program then runs on that
    network with CAP_NET_RAW there, and nowhere else."""
    if isinstance(profile, str):
        profile = PROFILES[profile]
    if not available():
        raise SandboxUnavailable(
            f"{BWRAP} not found. The sandbox is a prerequisite for any program "
            f"that opens an attached file — install bubblewrap (apt install "
            f"bubblewrap) rather than running such a program unconfined.")
    if not Path(PRLIMIT).exists():
        raise SandboxUnavailable(
            f"{PRLIMIT} not found. It sets the sandbox's CPU, memory and file-size "
            f"limits, and the sandbox refuses to run without them, as it does "
            f"without bubblewrap or seccomp — install util-linux (apt install util-linux).")

    entry = private_net_prefix(Path(private_net)) if private_net is not None else []
    argv, files = build_argv(command, profile, input_dir=input_dir, output_dir=output_dir,
                              binds=binds, private_net=private_net is not None)

    # Inject the synthetic passwd/group over pipes, so the host's /etc is
    # never bound into a sandbox built to run hostile input.
    pass_fds: list[int] = []
    # They go AFTER the tmpfs root: bwrap applies mounts in order, so placed
    # before it the root tmpfs hides them and the sandbox has no /etc/passwd
    # (hashcat's OpenCL runtime, pocl, then dies of SIGSEGV looking its user up).
    root_at = next(i for i in range(len(argv) - 1) if argv[i:i + 2] == ["--tmpfs", "/"]) + 2
    final: list[str] = argv[:root_at]
    for data, dest in ((files[0][1], "/etc/passwd"), (files[1][1], "/etc/group")):
        final += ["--ro-bind-data", _data_fd(data, pass_fds), dest]
    final += argv[root_at:]
    if private_net is not None and Path("/etc/resolv.conf").is_file() and not Path("/etc/resolv.conf").is_symlink():
        # No name service on a private network (only the scope is reachable):
        # a resolver file naming no server, so a lookup fails at once instead
        # of waiting on a server the rules drop.
        at = final.index("--chdir")
        final[at:at] = ["--ro-bind-data", _data_fd(_NO_DNS, pass_fds), "/etc/resolv.conf"]
    if profile.seccomp:
        # The filter, also over a pipe (a few KB, well under the pipe buffer).
        # Refuse to run without it rather than run a weaker sandbox than the
        # one every caller and every test believes in.
        try:
            prog = sandbox_seccomp.build(raw_net=private_net is not None)
        except sandbox_seccomp.SeccompUnavailable as e:
            for fd in pass_fds:
                os.close(fd)
            raise SandboxUnavailable(str(e)) from e
        final[1:1] = ["--seccomp", _data_fd(prog, pass_fds)]

    # rlimits are applied by prlimit on the OUTSIDE and inherited through
    # bubblewrap into the program. Lowering a limit never needs privilege.
    limited = [PRLIMIT,
               # Soft below hard: the kernel sends SIGXCPU (exit 152, which
               # only ever means this) at the ceiling, and SIGKILL only if the
               # program ignores it. With the two equal the only sign was a
               # bare SIGKILL — and the CPU used is invisible from out here
               # (bubblewrap's PID namespace does not pass the rusage back).
               f"--cpu={profile.cpu_seconds}:{profile.cpu_seconds + 5}",
               f"--as={profile.memory_bytes}",
               f"--fsize={profile.output_bytes}",
               "--"] + final

    try:
        limited = cap_drop_prefix() + entry + limited
    except SandboxUnavailable:
        for fd in pass_fds:
            os.close(fd)
        raise

    started = time.monotonic()
    limit_hit: str | None = None
    own_out = stdout_to is None
    out_f = tempfile.TemporaryFile() if own_out else stdout_to
    err_f = tempfile.TemporaryFile()
    try:
        try:
            # An EMPTY environment for prlimit and bubblewrap themselves.
            # --clearenv cleans only the program's environment; bubblewrap's
            # own process stays the sandbox's pid 1 and kept a copy of this
            # process's, provider keys included, readable from inside as
            # /proc/1/environ (audit run 3, F09). Only the descriptors the
            # sandbox needs are passed, and stdin is empty unless data is given.
            proc = subprocess.Popen(limited, env={}, close_fds=True, pass_fds=tuple(pass_fds),
                                    stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
                                    stdout=out_f, stderr=err_f)
            try:
                if halt is not None:
                    halt.watch(proc)
                proc.communicate(stdin_data, timeout=profile.wall_clock_s)
                code = proc.returncode
            except subprocess.TimeoutExpired:
                # Killing bubblewrap tears down the PID namespace, which reaps
                # every process inside it — verified live, not assumed.
                code, limit_hit = -1, "wall_clock"
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
        finally:
            for fd in pass_fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
        duration = time.monotonic() - started
        # Which file filled up. A program whose stderr is full cannot print
        # "File too large", so the size, not the message, is the reliable sign.
        filled = any(os.fstat(f.fileno()).st_size >= profile.output_bytes for f in (out_f, err_f))
        out = b""
        if own_out:
            out_f.seek(0)
            out = out_f.read(profile.output_bytes)
        # The TAIL: a program's last words are its error, and a flood of
        # earlier output must not hide the "File too large" that ended it.
        err_f.seek(0, os.SEEK_END)
        err_f.seek(max(0, err_f.tell() - _STDERR_BYTES))
        err = err_f.read()
    finally:
        if own_out:
            out_f.close()
        err_f.close()

    text_err = err.decode("utf-8", "replace")
    if limit_hit is None and code != 0:
        # Map the usual signals/messages onto which ceiling was hit, so the
        # operator gets "it ran out of memory", not "exit -9".
        if filled:
            limit_hit = "output_size"
        elif code in (-9, 137) and duration * (os.cpu_count() or 1) >= profile.cpu_seconds * 0.9:
            # A program that ignored SIGXCPU and ran on to the hard limit. A
            # multithreaded one gets there in a fraction of cpu_seconds of
            # wall time, so the floor is per core, not per program.
            limit_hit = "cpu"
        elif code in (-24, 152):            # SIGXCPU
            limit_hit = "cpu"
        elif code in (-25, 153):            # SIGXFSZ
            limit_hit = "output_size"
        elif "MemoryError" in text_err or "Cannot allocate memory" in text_err \
                or "std::bad_alloc" in text_err:
            limit_hit = "memory"
        elif "File size limit exceeded" in text_err or "File too large" in text_err:
            # SIGXFSZ kills a default-handling program (tshark: code 153); a
            # runtime that ignores the signal (Python) gets EFBIG instead.
            limit_hit = "output_size"

    return SandboxResult(
        ok=(code == 0 and limit_hit is None),
        exit_code=code,
        stdout=out.decode("utf-8", "replace"),
        stderr=text_err,
        duration_s=duration,
        limit_hit=limit_hit,
        argv=limited,
    )
