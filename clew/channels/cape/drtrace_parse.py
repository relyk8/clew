"""Pure parser for the DynamoRIO `drtrace` client's logs.

Channel 3's client emits four record types into per-thread text logs: module
loads, API calls, API returns, and comparisons. The client's own repository
holds the frozen v1 format; this repository has no copy of it. This module does
only the parse, stdlib only, so its test runs offline with no network and no
monkeypatch.

The comparison record is identical to `cmplog`'s, so it is parsed by
`cmplog_parse.parse_comparison_line` rather than reimplemented here.

Two properties of the format shape this parser:

- **Strings arrive hex-encoded** (`A:` ascii, `W:` utf-16le). The client encodes
  them because the bytes come from memory the sample controls; decoding is
  therefore the one place where attacker-chosen content enters the host, and it
  is bounded and error-tolerant here rather than trusted.
- **Every record carries a global `seq`**, so call, return and comparison records
  can be ordered against each other across threads. That ordering is what lets
  the correlator bind a comparison to the API return that produced its operand.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Iterable

from .cmplog_parse import (
    MAX_LINE_LEN,
    MAX_NOTICES,
    MAX_RECORDS,
    CmpRecord,
    _bounded_lines,
    parse_comparison_line,
)

logger = logging.getLogger(__name__)

# Caps. Same reasoning as cmplog_parse: the logs are attacker-influenced, so
# bound what a hostile sample can make the host allocate.
MAX_HEX_CHARS = 4096

_M_RE = re.compile(
    r"^M\s+seq=(\d+)\s+base=(0x[0-9a-fA-F]+)\s+end=(0x[0-9a-fA-F]+)\s+name=([0-9a-fA-F]*)\s*$"
)
_C_RE = re.compile(r"^C\s+seq=(\d+)\s+T(\d+)\s+api=(\w{1,64})\s+site=(0x[0-9a-fA-F]+)(.*)$")
_R_RE = re.compile(
    r"^R\s+seq=(\d+)\s+T(\d+)\s+api=(\w{1,64})\s+site=(0x[0-9a-fA-F]+)"
    r"\s+rv=(0x[0-9a-fA-F]+)(.*)$"
)
# A basic-block cover record (client v2). The client writes one the first time
# control enters a block in a scoped module, so the stream carries distinct
# blocks, not hits. v1 logs have none and parse unchanged.
_B_RE = re.compile(r"^B\s+seq=(\d+)\s+T(\d+)\s+pc=(0x[0-9a-fA-F]+)\s*$")

# A region the sample allocated at run time. `site` is the pc that called the
# allocator, which sits at a fixed offset in the binary, and `parent` is the
# region that pc itself fell in, which is what lets a multi-stage unpacker
# compose into one stable name.
_A_RE = re.compile(
    r"^A\s+seq=(\d+)\s+T(\d+)\s+rgn=(\d+)\s+base=(0x[0-9a-fA-F]+)"
    r"\s+size=(0x[0-9a-fA-F]+)\s+site=(0x[0-9a-fA-F]+)\s+parent=(-|\d+)"
    r"\s+name=([0-9a-fA-F]*)\s*$"
)

# `rgn=<idx>+0x<off>` on a C record: the client's own answer for which region
# this call site is in, resolved with the table as it stood at the call.
_RGN_RE = re.compile(r"\brgn=(\d+)\+(0x[0-9a-fA-F]+)\b")

# Crash/exception record (client X): the sample faulted. Observe-only -- the
# client logs every exception and the host decides which one is terminal. `code`
# is the exception code, `pc` the fault address, `hooksite` the return address of
# the most recent hooked call on the thread (the crash_offset anchor, 0 if none),
# and `depth` the inflight depth at the fault (0 = after the hooked call
# returned, the common forced-value case; >0 = still inside a hooked call).
_X_RE = re.compile(
    r"^X\s+seq=(\d+)\s+T(\d+)\s+code=(0x[0-9a-fA-F]+)\s+pc=(0x[0-9a-fA-F]+)"
    r"\s+hooksite=(0x[0-9a-fA-F]+)\s+depth=(\d+)\s*$"
)

# The region table saturated; every later region is untracked.
# Every decimal capture that reaches `int()` is digit-bounded.
#
# `MAX_LINE_LEN` is 8192 while CPython refuses to convert a decimal string over
# 4300 digits, so a line that passes the length gate could raise ValueError out
# of the parse, and `parse_drtrace_files` catches only OSError. Ten digits
# covers every value the client can emit: a pid, a thread id, a region index
# bounded by RGN_SLOTS, and a 32-bit counter all fit.
_DEC = r"(\d{1,10})"

_RGNCAPPED_RE = re.compile(r"^#\s*rgncapped\s+after\s+" + _DEC + r"\s+regions\s*$")
_RGNAMBIG_RE = re.compile(r"^#\s*rgnambig\s+rgn=" + _DEC + r"\s*$")

# A region claiming more than this is not credible and would make contains()
# swallow every anonymous site in the trace. The sample chooses the size
# argument, and the tracer's log path is one the sample shares, so a planted or
# stale record reaches the parser like any other. Mirrors MAX_MODULE_EXTENT.
MAX_REGION_EXTENT = 0x4000_0000
# Every log file opens with `# drtrace v1 pid=<n> tid=<n>`, or `... modules` for
# the module table. The pid is the only thing that distinguishes one process's
# records from another's after the merge, because `seq` restarts per process and
# a thread id can be recycled by a later process in the same analysis.
# The lookahead matters: without it a longer run of digits matches its first
# ten and the pid parses to a truncated value, where refusing the header leaves
# pid None, which every consumer already handles as "cannot be read".
_HEADER_RE = re.compile(r"^#\s*drtrace\s+v\d+\s+pid=" + _DEC + r"(?!\d)")
# `build=<id>` trails the header's other fields, so the prefix match above is
# unaffected and a log written before the field existed still parses.
_BUILD_RE = re.compile(r"\bbuild=([0-9a-f]+)")

# Largest module extent accepted. Measured over 2,101 real module records: min
# 24 KiB, median 496 KiB, p99 2.5 MiB, max 6.1 MiB. 512 MiB is about 80x the observed maximum, so it rejects nothing
# real while refusing a record whose extent spans most of the address space --
# which resolve_module_base would otherwise accept as the sample's own module
# and use as the rebase delta for every pc in the trace. The tracer writes to a
# fixed path in the guest and the sample shares the process, so a planted or
# stale file in that directory reaches the parser like any other.
MAX_MODULE_EXTENT = 512 * 1024 * 1024

_CAPPED_RE = re.compile(r"^#\s*capped\s+api=(\w{1,64})\s+site=(0x[0-9a-fA-F]+)\s+after\s+(\d{1,10})")
# The comparison bound's two markers. `vcapped` is written when a site first
# saturates and is flushed immediately, so it survives a timeout-kill;
# `cmphits` is the per-site summary written at thread exit and carries the final
# counts. Both are needed: a site sitting at its limit is otherwise
# indistinguishable from one that genuinely only ever compared against that many
# values, and the hit count is what separates a timing loop from a flag check.
_VCAPPED_RE = re.compile(
    r"^#\s*vcapped\s+pc=(0x[0-9a-fA-F]+)\s+after\s+(\d{1,10})\s+hits\s+(\d{1,10})\s+distinct"
)
_CMPHITS_RE = re.compile(
    r"^#\s*cmphits\s+pc=(0x[0-9a-fA-F]+)\s+hits=(\d{1,10})\s+distinct=(\d{1,10})"
)

# a<i>=0x<hex>  -- one raw argument slot.
_ARG_RE = re.compile(r"\ba(\d+)=(0x[0-9a-fA-F]+)")
# s<i>=A:<hex> (argument at call time) / o<i>=A:<hex> (re-read after return).
_STR_RE = re.compile(r"\b([so])(\d+)=([AW]):([0-9a-fA-F]*)")
# `obN=<hex>`: a non-text out-parameter buffer's raw bytes, distinct from the
# `oN=A:<hex>` string form (no `A|W:` kind prefix). Bounded like the strings.
_OBYTES_RE = re.compile(r"\bob(\d+)=([0-9a-fA-F]*)")
# A captured string comparison (client SCMP record). `op` is the predicate,
# `enc` the operand encoding (a = ANSI, w = UTF-16), and a/b the operand bytes
# as hex. For a `contains` predicate a is the haystack and b the needle.
_SCMP_RE = re.compile(
    r"^SCMP\s+seq=(\d+)\s+T(\d+)\s+pc=(0x[0-9a-fA-F]+)\s+op=(equality|contains)"
    r"\s+enc=([aw])\s+a=([0-9a-fA-F]*)\s+b=([0-9a-fA-F]*)\s*$"
)


def decode_hex_string(kind: str, hexdigits: str) -> str | None:
    """Decode one hex-encoded logged string. None if it is unusable.

    Decoding is deliberately lossy-tolerant (`errors="replace"`): these bytes
    came from the sample's memory via a heuristic that only claimed they *look*
    like text, so a partial or mis-classified read should degrade to a visibly
    odd string rather than raise.
    """
    if not hexdigits or len(hexdigits) > MAX_HEX_CHARS or len(hexdigits) % 2:
        return None
    try:
        raw = bytes.fromhex(hexdigits)
    except ValueError:
        return None
    text = raw.decode("utf-16-le" if kind == "W" else "ascii", errors="replace")
    # The client logs up to the terminator but a truncated read can leave one.
    return text.rstrip("\x00") or None


@dataclass(frozen=True)
class ModuleRecord:
    """One module load, with the runtime extent used to rebase PCs."""

    seq: int
    base: int
    end: int
    name: str | None
    # Which process logged this. `seq` restarts at 1 per process, so without it
    # records from different processes are indistinguishable after the merge.
    pid: int | None = None

    def contains(self, pc: int) -> bool:
        return self.base <= pc < self.end


@dataclass(frozen=True)
class ApiCall:
    """One observed API call, pairing its `C` record with its matching `R`.

    `args` holds the raw argument values; `arg_strings` and `out_strings` hold
    the dereferenced text keyed by argument index, from call time and after the
    return respectively. `out_strings` is where out-parameters land -- values the
    environment supplied that exist nowhere in the binary.

    `site` is the return address in the caller, which is a few bytes ABOVE the
    static candidate's `call_site_va`. The two do NOT join on equality -- see
    `match_call_site` in correlate.py, which searches for the nearest call site
    within one call instruction below it. A naive equality match yields zero
    hits on every sample while looking like a sample that simply was not
    observed.

    `tid` is not unique on its own. Windows recycles a thread id once the thread
    exits, and this happens inside a single analysis: one run can hold several
    tids each used by two processes, with overlapping `seq` ranges. Key on
    `(pid, tid)`.
    """

    seq: int
    tid: int
    api: str
    site: int
    args: dict[int, int] = field(default_factory=dict)
    arg_strings: dict[int, str] = field(default_factory=dict)
    return_seq: int | None = None
    retval: int | None = None
    out_strings: dict[int, str] = field(default_factory=dict)
    # Raw bytes of a non-text out-parameter buffer, by argument index (`obN=`),
    # a bounded window the client dumps so a numeric field a check compares can
    # be located by offset and sized. Empty for a v1 log or a text out-param.
    out_bytes: dict[int, bytes] = field(default_factory=dict)
    pid: int | None = None
    # The client's own region answer for this call site: (index, offset), or
    # None when the site was in a module or in no tracked region. Resolving
    # against this rather than re-deriving by address on the host matters once
    # a region has been freed and another allocated over it, because only the
    # client saw the table in the state it had at the call.
    region_tag: tuple[int, int] | None = None

    @property
    def returned(self) -> bool:
        """Whether a matching return was seen. A call without one was still in
        flight when the process died -- common under CAPE's timeout-kill."""
        return self.return_seq is not None


# The tracer's own modules, which are never the sample. DynamoRIO loads itself
# and the client into the target, so both appear in the module table beside the
# sample's real modules.
_INSTRUMENTATION_MODULES = frozenset({"drtrace.dll", "cmplog.dll", "dynamorio.dll"})


def _is_instrumentation(name: str | None) -> bool:
    return name is not None and name.lower() in _INSTRUMENTATION_MODULES


@dataclass(frozen=True)
class CmpCapNotice:
    """A comparison site whose records were bounded by the client.

    `hits` is the true execution count at `pc`, which the record stream no
    longer carries because repetition past the bound is not written. `final` is
    True for the thread-exit summary and False for the first-saturation marker,
    which is the one that survives a timeout-kill.
    """

    pc: int
    hits: int
    distinct: int
    final: bool


@dataclass(frozen=True)
class RegionRecord:
    """One region the sample allocated at run time, as the client saw it.

    Code in such a region belongs to no module, so its only address-based
    identity is the raw runtime address the OS picks afresh each run. `site` is
    the pc that called the allocator, which DOES sit at a fixed offset in the
    binary, and `parent` is the region that pc itself fell in, or None when the
    allocator ran from a loaded module.

    `index` is the client's per-PROCESS index, so it is unique only within a
    pid. Every lookup must match on both, which is why `pid` is carried here.

    `name` is the region's stable identity, composed BY THE CLIENT and read
    here verbatim. The host does not build it, because the client is the side
    that must recognise it: a directive names a call site, and only code
    running at the moment of the call can map an address to a region. A name
    invented here could never be matched there, so every directive on unpacked
    code would be written and then silently never applied. None means the
    client found nothing stable to build on, and the site falls back to its
    unstable address identity.
    """

    seq: int
    tid: int
    index: int
    base: int
    size: int
    site: int
    parent: int | None = None
    name: str | None = None
    pid: int | None = None

    def contains(self, address: int) -> bool:
        return self.base <= address < self.base + self.size


@dataclass(frozen=True)
class BlockRecord:
    """One basic block the sample executed, logged once on first entry.

    The client emits a `B` record the first time control enters a block in a
    scoped module, so the stream carries DISTINCT blocks rather than every hit:
    the internal-coverage cue keys on identity, and a hit count would only
    reintroduce the counting D32 forbids. `pc` is the block's runtime start
    address, which the host rebases against the module extent into a stable
    module-relative offset. Logged on first entry and flushed immediately, so a
    block that executed survives CAPE's timeout-kill, the same reason the cap
    notices are flushed early.
    """

    seq: int
    tid: int
    pc: int
    # Which process logged this; stamped in one pass at parse end like the
    # other records, because `seq` restarts per process.
    pid: int | None = None


@dataclass(frozen=True)
class CappedNotice:
    """A (API, call site) pair that hit the client's per-site logging cap.

    Surfaced rather than swallowed: a capped pair means the trace under-counts
    that site, and a consumer that silently treated the count as complete would
    be wrong."""

    api: str
    site: int
    after: int


@dataclass(frozen=True)
class StringComparison:
    """One captured string comparison (client SCMP record).

    The sample ran a library string check (strcmp/StrStrIW/...) on two operands.
    `operator` is `equality` (strcmp family) or `contains` (strstr family), and
    for `contains` `operand_a` is the haystack and `operand_b` the needle. `site`
    is the call site, used to bind the comparison to the out-parameter candidate
    recovered there.
    """

    seq: int
    tid: int
    site: int
    operator: str
    operand_a: str
    operand_b: str
    # Stamped from the log header like the other record types. A merged
    # multi-process trace holds every process's SCMP records; scoping needs the
    # owning process to drop a child's string checks before recovery binds them.
    pid: int | None = None


@dataclass(frozen=True)
class CrashRecord:
    """One application exception the client logged (record X). Observe-only.

    `code` is the Win32 exception code, `pc` the fault address, `hooksite` the
    return address of the most recent hooked call on the thread (the anchor the
    host measures crash_offset from, 0 when none was seen), and `depth` the
    inflight depth at the fault: 0 means the fault happened after the hooked call
    returned (the common forced-return case), >0 means a hooked call was still
    open. The client cannot tell a terminal fault from one the sample's SEH
    handles, so it logs every exception and the host decides terminality.
    """

    seq: int
    tid: int
    code: int
    pc: int
    hooksite: int
    depth: int
    # Stamped from the log header like every other record (the end-of-parse
    # loop). A fault in a merged multi-process trace must be attributable to the
    # process that took it, or a child's crash reads as the sample's.
    pid: int | None = None


# The Win32 process-creation routes the drtrace client wraps, confirmed against
# the corpus: CreateProcess[W|A], ShellExecute[Ex][W|A], WinExec. The Nt/Rtl
# layer is not wrapped. The match anchors at the start of the name rather than
# as a substring, so it still catches future CreateProcess*/ShellExecute* suffix
# variants but excludes a lookalike like RtlCreateProcessParameters, which does
# NOT create a process and as a substring match would mark a non-parent a
# spawner. A genuine route not covered here goes unrecognised, which main_module
# handles by falling back to the lowest pid.
_SPAWN_API_PREFIXES = ("createprocess", "shellexecute", "winexec")


def _is_spawn_call(api: str) -> bool:
    """Whether an API name creates a process, so its caller is a parent."""
    low = api.lower()
    return any(low.startswith(prefix) for prefix in _SPAWN_API_PREFIXES)


@dataclass
class Trace:
    """Everything one drtrace run produced."""

    modules: list[ModuleRecord] = field(default_factory=list)
    calls: list[ApiCall] = field(default_factory=list)
    comparisons: list[CmpRecord] = field(default_factory=list)
    # Application exceptions the client logged (record X). Observe-only: every
    # exception is recorded and the host decides which is a terminal crash.
    exceptions: list[CrashRecord] = field(default_factory=list)
    # Captured string comparisons (client SCMP records), bound to out-parameter
    # candidates by call site in correlate_trace and consumed by string recovery.
    string_comparisons: list[StringComparison] = field(default_factory=list)
    # Distinct basic blocks the sample executed (client v2). Empty for a v1 log.
    blocks: list[BlockRecord] = field(default_factory=list)
    regions: list[RegionRecord] = field(default_factory=list)
    # Regions the client stopped tracking because its table filled. Past that
    # point every allocated region is untagged, so its call sites fall back to
    # the unstable address identity and read as new coverage each run. A
    # consumer that treated a quiet log as "the sample allocated nothing"
    # would be wrong, which is why the notice is surfaced rather than skipped.
    rgn_capped: int | None = None
    # Regions whose NAME the client reports as order-dependent, as (pid, index).
    #
    # The name is composed from the instruction that entered the region, and
    # two cases make which instruction that is a property of the host's
    # scheduling rather than of the sample: two threads entering their own
    # buffers from one instruction get an ordinal in arrival order, and one
    # allocation entered from two instructions is named after whichever block
    # DR built first. The coverage is real and its offsets are stable, so
    # these are reported rather than dropped, but a key on such a name cannot
    # be compared across detonations.
    rgn_ambiguous: set[tuple[int | None, int]] = field(default_factory=set)
    # Whether a notice list hit its own bound, so its contents are a sample
    # rather than the whole set. Comment lines are deliberately not charged to
    # the record budget, which left them unbounded: a sample that writes them
    # in a loop made the host allocate without limit while `truncated` stayed
    # False. `rgn_ambiguous` needs no bound, being a set keyed on
    # (pid, index) and so bounded by the client's own region ceiling.
    notices_capped: bool = False
    # Which client build wrote these records, from the `build=` header field.
    #
    # A set, because a merged trace can in principle span files from different
    # builds and more than one entry means exactly that, which should never
    # happen and is worth seeing rather than averaging away. Empty for a log
    # written before the field existed, which is itself the useful answer: that
    # client was too old to say.
    build_ids: set[str] = field(default_factory=set)
    capped: list[CappedNotice] = field(default_factory=list)
    cmp_capped: list[CmpCapNotice] = field(default_factory=list)
    # Whether the record cap stopped the parse. Without it a budget-truncated
    # trace is indistinguishable from a complete one: the counts look like
    # facts, correlate_trace never asks, and the CLI prints them as totals. A
    # hostile sample chooses its thread count and record volume, so it chooses
    # whether this fires.
    truncated: bool = False
    # Lines that looked like a record and failed to parse, or parsed into
    # something impossible. Counted rather than silently dropped, so a format
    # drift reads as a format drift instead of as a quiet sample.
    dropped: int = 0
    # Lines the cap was actually charged for. `total` counts both the C and the
    # R of a call while a matched pair yields one ApiCall, and a
    # forwarder-collapsed C yields none, so re-deriving the spend from the
    # survivors undercounts it and lets the real spend run past the declared
    # bound -- measured at 2x on a call-heavy trace.
    records_consumed: int = 0

    def main_module(self, sample_name: str | None = None) -> ModuleRecord | None:
        """The sample's own module, whose base is what PCs rebase against.

        Prefers an exact name match on the submitted sample, then the sole `.exe`
        module. Returns None when neither applies, because "DR reports the main
        executable first" holds within one process and does not survive the
        merge across them.

        The instrumentation's own modules are never candidates. A truncated
        module table can hold no `.exe` record at all, and a positional fallback
        to `modules[0]` then returns the tracer's own DLL, scoping and rebasing
        every pc against the client's extent. None is the correct answer there: it already means "nothing to
        scope by", every caller handles it, and a wrong module silently
        mis-attributes the whole trace where None merely yields nothing.
        """
        if not self.modules:
            return None
        own = [m for m in self.modules if not _is_instrumentation(m.name)]
        if sample_name:
            wanted = sample_name.lower()
            matches = [m for m in own if m.name and m.name.lower() == wanted]
            if not matches:
                # A named sample absent from the table is not an invitation to
                # guess. A positional pick returns a child process's executable
                # instead, and resolve_module_base then rebases every pc in the
                # trace by that delta.
                return None
            if len(matches) == 1:
                return matches[0]
            # Several processes share the submitted name: a self-spawn runs the
            # same binary under a new pid, so one of these is the submitted target
            # and the rest are copies it launched. The target is the parent, and a
            # parent is a process that calls a process-creation API; a copy does
            # not spawn the process above it. Pid order does NOT identify the
            # parent: Windows reuses pids, so a copy can hold a lower pid than the
            # target, which measurement found to be the common case rather than
            # the exception. Prefer a same-named process seen to spawn; fall back
            # to the lowest pid only when none is, since the target may spawn
            # through an API not wrapped here or before instrumentation attaches.
            spawners = {
                c.pid for c in self.calls if c.pid is not None and _is_spawn_call(c.api)
            }
            pool = [m for m in matches if m.pid in spawners] or matches
            return min(pool, key=lambda m: m.pid if m.pid is not None else float("inf"))
        exes = [m for m in own if m.name and m.name.lower().endswith(".exe")]
        # Exactly one, or nothing. "DR reports the main executable first" holds
        # within a process and does not survive the merge across processes: a
        # multi-process analysis merges a hundred or more module tables, each
        # with its own seq==1 record and its own .exe, so a positional pick is
        # whichever file the glob read first rather than the sample.
        return exes[0] if len(exes) == 1 else None


def _parse_strings(tail: str) -> tuple[dict[int, str], dict[int, str]]:
    """Split the `s<i>=` / `o<i>=` tokens in a record tail into (call, return)."""
    at_call: dict[int, str] = {}
    at_return: dict[int, str] = {}
    for tag, idx, kind, hexdigits in _STR_RE.findall(tail):
        text = decode_hex_string(kind, hexdigits)
        if text is None:
            continue
        (at_call if tag == "s" else at_return)[int(idx)] = text
    return at_call, at_return


def _parse_out_bytes(tail: str) -> dict[int, bytes]:
    """The `ob<i>=<hex>` raw out-parameter buffers in a record tail, by index."""
    out: dict[int, bytes] = {}
    for idx, hexdigits in _OBYTES_RE.findall(tail):
        if hexdigits and len(hexdigits) % 2 == 0 and len(hexdigits) <= MAX_HEX_CHARS:
            out[int(idx)] = bytes.fromhex(hexdigits)
    return out


def parse_drtrace_lines(
    lines: Iterable[str],
    max_records: int | None = None,
    max_notices: int | None = None,
) -> Trace:
    """Parse drtrace log lines into a `Trace`.

    Calls and returns are paired per thread with a stack, so a wrapped API that
    re-enters (or one wrapped API calling another) pairs correctly rather than by
    nearest-match. A call left unpaired keeps `returned == False`.

    `max_notices` is the REMAINING notice budget, so `parse_drtrace_files` can
    thread it across files the way it already threads `max_records`. A per-file
    bound is no bound at all here: the client's own ceilings are 4096 notices
    per thread and 8192 per process, both below the default, so a per-file
    check can never fire on a well-behaved log while the merged list grows with
    the thread count the sample chooses. Measured that way: 300 thread logs,
    every one inside the client's ceilings, produced 2.4 million notices and
    335 MB, which is twice the figure the bound was introduced to fix.
    """
    cap = MAX_RECORDS if max_records is None else max_records
    ncap = MAX_NOTICES if max_notices is None else max_notices
    # <= 0, not == 0: a negative cap is a limit already exceeded, so it
    # discarded every record before the first was read. `-1` is the common
    # spelling of "no limit", and failing open is the safe direction for a
    # value whose only job is to bound memory.
    unlimited = cap <= 0
    trace = Trace()
    pid: int | None = None
    # Per-thread stack of in-flight calls, so nesting pairs correctly.
    pending: dict[int, list[dict]] = {}
    total = 0
    forwarder_hops = 0

    for line in lines:
        if len(line) > MAX_LINE_LEN:
            continue
        stripped = line.strip()
        if not stripped:
            continue
        # The comment dispatch runs BEFORE the cap check, so the cap notices
        # survive a budget-truncated trace. They are the records that tell a
        # consumer the counts are lower bounds, and dropping them turns a known
        # truncation into an unknown one.
        #
        # "They are few" was an assumption about the client, not a property of
        # the input. `# applied` is written on EVERY matching call by design,
        # and `# vcapped`/`# cmphits` are bounded only per thread while the
        # sample chooses its thread count. Measured: 1.2 million notice lines
        # charged one record and built 174 MB of objects with `truncated`
        # still False. So the lists are bounded here too, and the bound being
        # hit is itself reported.
        if stripped.startswith("#"):
            m = _HEADER_RE.match(stripped)
            if m:
                pid = int(m.group(1))
                b = _BUILD_RE.search(stripped)
                if b and len(trace.build_ids) < ncap:
                    trace.build_ids.add(b.group(1))
                elif b:
                    trace.notices_capped = True
                continue
            m = _RGNCAPPED_RE.match(stripped)
            if m:
                trace.rgn_capped = int(m.group(1))
                continue
            m = _RGNAMBIG_RE.match(stripped)
            if m:
                if len(trace.rgn_ambiguous) >= ncap:
                    trace.notices_capped = True
                    continue
                trace.rgn_ambiguous.add((pid, int(m.group(1))))
                continue
            m = _CAPPED_RE.match(stripped)
            if m:
                if len(trace.capped) >= ncap:
                    trace.notices_capped = True
                    continue
                trace.capped.append(
                    CappedNotice(api=m.group(1), site=int(m.group(2), 16), after=int(m.group(3)))
                )
                continue
            m = _VCAPPED_RE.match(stripped)
            if m:
                if len(trace.cmp_capped) >= ncap:
                    trace.notices_capped = True
                    continue
                trace.cmp_capped.append(
                    CmpCapNotice(
                        pc=int(m.group(1), 16),
                        hits=int(m.group(2)),
                        distinct=int(m.group(3)),
                        final=False,
                    )
                )
                continue
            m = _CMPHITS_RE.match(stripped)
            if m:
                if len(trace.cmp_capped) >= ncap:
                    trace.notices_capped = True
                    continue
                trace.cmp_capped.append(
                    CmpCapNotice(
                        pc=int(m.group(1), 16),
                        hits=int(m.group(2)),
                        distinct=int(m.group(3)),
                        final=True,
                    )
                )
            continue

        # Record lines only from here, so the cap never costs a notice it has
        # already reached. Notices BEYOND the break are still unread, because
        # the loop stops rather than scanning on -- `# cmphits` is written at
        # thread exit and so is always past a cap that fired. Reading the rest
        # of a multi-hundred-MB log to collect a handful of comments would trade the
        # bound this cap exists to provide; `truncated` is what tells a
        # consumer the notices are incomplete too.
        if not unlimited and total >= cap:
            logger.warning(
                "drtrace record cap (%d) reached after %d charged lines; truncating "
                "-- Trace.truncated is set and the counts are lower bounds",
                cap,
                total,
            )
            trace.truncated = True
            break

        head = stripped[0]
        if head == "M":
            m = _M_RE.match(stripped)
            if m:
                base, end = int(m.group(2), 16), int(m.group(3), 16)
                # An inverted extent makes contains() reject every site, and an
                # implausible one makes it accept every site. Neither is a
                # module, and both would be taken as the sample's own.
                if base < end <= base + MAX_MODULE_EXTENT:
                    trace.modules.append(
                        ModuleRecord(
                            seq=int(m.group(1)),
                            base=base,
                            end=end,
                            name=decode_hex_string("A", m.group(4)),
                        )
                    )
                    total += 1
                else:
                    trace.dropped += 1
                    logger.warning(
                        "drtrace: rejecting module record with an implausible extent "
                        "0x%x-0x%x (%d bytes); not a module the sample could be in",
                        base,
                        end,
                        end - base,
                    )
            else:
                trace.dropped += 1
            continue

        if head == "C":
            m = _C_RE.match(stripped)
            if not m:
                trace.dropped += 1
            if m:
                tail = m.group(5)
                at_call, _ = _parse_strings(tail)
                entry = {
                    "seq": int(m.group(1)),
                    "tid": int(m.group(2)),
                    "api": m.group(3),
                    "site": int(m.group(4), 16),
                    "args": {int(i): int(v, 16) for i, v in _ARG_RE.findall(tail)},
                    "arg_strings": at_call,
                }
                rgn_m = _RGN_RE.search(tail)
                if rgn_m:
                    entry["region_tag"] = (int(rgn_m.group(1)), int(rgn_m.group(2), 16))
                stack = pending.setdefault(entry["tid"], [])
                # Collapse a forwarder hop. Several system DLLs export one name
                # at different addresses, the outer tail-jumping to the inner
                # (kernel32!GetNativeSystemInfo into kernelbase's), and the
                # client wraps both so a sample calling either is seen. One
                # application call then fires two pre-callbacks reporting the
                # *same* site, because a jmp pushes no return address.
                #
                # In isolation that pair is indistinguishable from two real
                # calls. In sequence it is not: the second arrives while the
                # first is still in flight on this thread, with no return
                # between them, and two genuine calls cannot overlap that way.
                #
                # That premise needs the adjacency the test enforces. A
                # forwarder's second pre-callback fires immediately, so its
                # record is the very next one; a genuine second call has at
                # least the first call's own records between them. Matching any
                # entry anywhere on the stack without the adjacency check lets a
                # call whose R never arrived leave a stale entry that swallows
                # the next genuine call at that (api, site) -- and the next R
                # then pops the stale entry, reporting the first call as
                # returned while carrying the SECOND call's return value and
                # out-parameters. A missing R
                # is not hypothetical: the client writes it only when wrapcxt is
                # non-NULL, and that is NULL while drwrap unwinds an exception,
                # which a sample triggers at will by handing a bad pointer to a
                # wrapped API. Truncation and the timeout-kill do the same at the
                # tail. Once an entry is stuck, every later call at that
                # (api, site) on that thread is swallowed too.
                #
                # Adjacency alone does not separate the two cases, because a
                # call that threw immediately has nothing between its C and the
                # next one either. What does separate them is that a forwarder
                # hop is ONE call reported twice, so its arguments are identical
                # by construction, while a second genuine call almost always
                # carries different ones. Requiring innermost, adjacent AND
                # argument-identical leaves only one residue: a loop calling the
                # same API from the same site with identical arguments where the
                # first iteration's R never arrived.
                #
                # The client already suppresses forwarder hops itself, keyed on
                # what is open per thread (drclient/inflight.h), so this is a
                # safety net for a log the client's own dedup did not cover --
                # an older client, or one whose per-thread allocation failed.
                if (
                    stack
                    and stack[-1]["api"] == entry["api"]
                    and stack[-1]["site"] == entry["site"]
                    and entry["seq"] == stack[-1]["seq"] + 1
                    and stack[-1]["args"] == entry["args"]
                    and stack[-1]["arg_strings"] == entry["arg_strings"]
                ):
                    forwarder_hops += 1
                    continue
                stack.append(entry)
                total += 1
            continue

        if head == "R":
            m = _R_RE.match(stripped)
            if not m:
                trace.dropped += 1
            if m:
                tid, api, site = int(m.group(2)), m.group(3), int(m.group(4), 16)
                _, at_return = _parse_strings(m.group(6))
                out_bytes = _parse_out_bytes(m.group(6))
                stack = pending.get(tid, [])
                entry = None
                # Match the innermost in-flight call for this (api, site).
                for i in range(len(stack) - 1, -1, -1):
                    if stack[i]["api"] == api and stack[i]["site"] == site:
                        entry = stack.pop(i)
                        break
                if entry is not None:
                    trace.calls.append(
                        ApiCall(
                            seq=entry["seq"],
                            tid=entry["tid"],
                            api=entry["api"],
                            site=entry["site"],
                            args=entry["args"],
                            arg_strings=entry["arg_strings"],
                            return_seq=int(m.group(1)),
                            retval=int(m.group(5), 16),
                            out_strings=at_return,
                            out_bytes=out_bytes,
                            region_tag=entry.get("region_tag"),
                        )
                    )
                total += 1
            continue

        if head == "A":
            m = _A_RE.match(stripped)
            if m:
                base, size = int(m.group(4), 16), int(m.group(5), 16)
                # An implausible extent would make contains() swallow every
                # anonymous site in the trace, so it is rejected the same way
                # an implausible module extent is.
                if 0 < size <= MAX_REGION_EXTENT:
                    trace.regions.append(
                        RegionRecord(
                            seq=int(m.group(1)),
                            tid=int(m.group(2)),
                            index=int(m.group(3)),
                            base=base,
                            size=size,
                            site=int(m.group(6), 16),
                            parent=None if m.group(7) == "-" else int(m.group(7)),
                            name=decode_hex_string("region name", m.group(8)),
                        )
                    )
                    total += 1
                else:
                    trace.dropped += 1
            else:
                trace.dropped += 1
            continue

        if head == "B":
            m = _B_RE.match(stripped)
            if m:
                trace.blocks.append(
                    BlockRecord(seq=int(m.group(1)), tid=int(m.group(2)), pc=int(m.group(3), 16))
                )
                total += 1
            else:
                trace.dropped += 1
            continue

        if head == "S":
            m = _SCMP_RE.match(stripped)
            if m:
                enc = "A" if m.group(5) == "a" else "W"
                a = "" if not m.group(6) else decode_hex_string(enc, m.group(6))
                b = "" if not m.group(7) else decode_hex_string(enc, m.group(7))
                if a is not None and b is not None:
                    trace.string_comparisons.append(
                        StringComparison(
                            seq=int(m.group(1)),
                            tid=int(m.group(2)),
                            site=int(m.group(3), 16),
                            operator=m.group(4),
                            operand_a=a,
                            operand_b=b,
                        )
                    )
            continue

        if head == "X":
            m = _X_RE.match(stripped)
            if m:
                trace.exceptions.append(
                    CrashRecord(
                        seq=int(m.group(1)),
                        tid=int(m.group(2)),
                        code=int(m.group(3), 16),
                        pc=int(m.group(4), 16),
                        hooksite=int(m.group(5), 16),
                        depth=int(m.group(6)),
                    )
                )
                total += 1
            else:
                trace.dropped += 1
            continue

        record = parse_comparison_line(stripped)
        if record is not None:
            trace.comparisons.append(record)
            total += 1

    # Calls still in flight at the end of the log: the process died before they
    # returned, which CAPE's timeout-kill makes routine. Keep them -- the
    # arguments were still observed, only the return value is missing.
    for stack in pending.values():
        for entry in stack:
            trace.calls.append(
                ApiCall(
                    seq=entry["seq"],
                    tid=entry["tid"],
                    api=entry["api"],
                    site=entry["site"],
                    args=entry["args"],
                    arg_strings=entry["arg_strings"],
                    region_tag=entry.get("region_tag"),
                )
            )
    trace.calls.sort(key=lambda c: c.seq)
    trace.records_consumed = total

    # Stamp the owning process onto every record. One call of this function
    # reads one file, which is one thread of one process, so the header's pid
    # applies to everything it produced. Done in one pass at the end rather
    # than threaded through each construction site, since the records are
    # frozen and the pid is constant for the whole file.
    if pid is not None:
        trace.modules[:] = [replace(m, pid=pid) for m in trace.modules]
        trace.calls[:] = [replace(c, pid=pid) for c in trace.calls]
        trace.comparisons[:] = [replace(r, pid=pid) for r in trace.comparisons]
        trace.blocks[:] = [replace(b, pid=pid) for b in trace.blocks]
        trace.regions[:] = [replace(r, pid=pid) for r in trace.regions]
        trace.exceptions[:] = [replace(e, pid=pid) for e in trace.exceptions]
        trace.string_comparisons[:] = [replace(s, pid=pid) for s in trace.string_comparisons]

    if forwarder_hops:
        logger.debug(
            "collapsed %d forwarder hop(s): one call reaching a wrapped API through "
            "both an export forwarder and its target",
            forwarder_hops,
        )
    return trace


def trace_logs_in_read_order(paths: Iterable[Path]) -> list[Path]:
    """Trace logs ordered so the module table is read first.

    The logs share one record budget, and `drtrace.<pid>.modules.log` sorts
    after every numeric tid under a plain name sort. A truncated trace
    therefore dropped the module table entirely, which sends every call site
    in the run to its raw runtime address: the one identity that does not
    survive to the next detonation.

    One implementation on purpose. The rule had four copies in two different
    spellings, and a sort key that disagrees between the reader that measures a
    run and the reader that shows it to the model is invisible until the two
    answers differ. `.modules.` rather than `modules` because a tid is always
    decimal, so only the table's own filename can match.
    """
    return sorted(paths, key=lambda p: (".modules." not in p.name, p.name))


def parse_drtrace_files(paths: Iterable[Path], max_records: int | None = None) -> Trace:
    """Read and merge drtrace logs. One unreadable file is skipped.

    Merging across files is correct because `seq` is global to the process, not
    per-thread: the module table lives in its own file and the per-thread traces
    interleave into one consistent ordering.
    """
    cap = MAX_RECORDS if max_records is None else max_records
    # <= 0, not == 0: a negative cap is a limit already exceeded, so it
    # discarded every record before the first was read. `-1` is the common
    # spelling of "no limit", and failing open is the safe direction for a
    # value whose only job is to bound memory.
    unlimited = cap <= 0
    merged = Trace()
    for path in paths:
        # The cap is a budget across all files, not per file: a hostile sample
        # can choose how many threads it spawns, and therefore how many logs
        # there are to read.
        # Charged in lines actually consumed, not re-derived from survivors: a
        # matched call pair costs two lines and yields one ApiCall, and a
        # forwarder-collapsed C costs one and yields none, so the old
        # re-derivation let the real spend run to about 2x the declared bound on
        # a call-heavy trace.
        used = merged.records_consumed
        if not unlimited and used >= cap:
            logger.warning(
                "drtrace record cap (%d) reached after %d charged lines; skipping "
                "remaining files -- Trace.truncated is set",
                cap,
                used,
            )
            merged.truncated = True
            break
        try:
            with Path(path).open(encoding="utf-8", errors="replace") as fh:
                # The notice budget is threaded across files for the same
                # reason the record budget is: the sample chooses its thread
                # count, so a per-file bound bounds nothing.
                part = parse_drtrace_lines(
                    _bounded_lines(fh),
                    max_records=0 if unlimited else cap - used,
                    max_notices=max(
                        0,
                        MAX_NOTICES
                        - len(merged.capped)
                        - len(merged.cmp_capped)
                        - len(merged.rgn_ambiguous)
                        - len(merged.build_ids),
                    ),
                )
        except OSError as exc:
            logger.warning("skipping unreadable drtrace file %s (%s)", path, exc)
            continue
        merged.modules.extend(part.modules)
        merged.calls.extend(part.calls)
        merged.comparisons.extend(part.comparisons)
        merged.string_comparisons.extend(part.string_comparisons)
        merged.blocks.extend(part.blocks)
        merged.regions.extend(part.regions)
        merged.exceptions.extend(part.exceptions)
        if part.rgn_capped is not None:
            merged.rgn_capped = max(merged.rgn_capped or 0, part.rgn_capped)
        merged.rgn_ambiguous |= part.rgn_ambiguous
        merged.build_ids |= part.build_ids
        merged.notices_capped = merged.notices_capped or part.notices_capped
        merged.capped.extend(part.capped)
        merged.cmp_capped.extend(part.cmp_capped)
        merged.records_consumed += part.records_consumed
        merged.dropped += part.dropped
        merged.truncated = merged.truncated or part.truncated

    merged.modules.sort(key=lambda m: m.seq)
    merged.calls.sort(key=lambda c: c.seq)
    # Regions are merged from per-thread files, so file order is lexicographic
    # by tid rather than meaningful. Sorting by (pid, index) puts each process's
    # regions in the client's own allocation order, which is what index means.
    merged.regions.sort(key=lambda r: (r.pid or 0, r.index))
    return merged
