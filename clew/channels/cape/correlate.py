"""Join Channel 3's runtime observations onto a static clew record.

The static pipeline emits candidates with placeholder comparison fields
(comparison_operator="unknown", cmp_operand_a/_b=null). This module fills them
from the DynamoRIO logs, and — for `drtrace` logs — adds candidates of its own.
Pure, stdlib plus the two parsers only, so its test runs offline with no network
and no monkeypatch.

Three passes, weakest evidence first so later ones can improve on it:

1. `correlate_record` — the **proximity** join, and all a `cmplog` log supports.
   A comparison whose runtime PC lands in a window after a candidate's call site
   is probably the check that call feeds. It is a guess about code layout, not a
   forward slice, so it emits everything plausible and ranks rather than drops.
2. `merge_observed_calls` — the observed API calls. A call at a site the static
   pass found fills that candidate's unresolved values; a call at a site it never
   enumerated becomes a new candidate. This is what makes Channel 3 a producer
   rather than an annotator of Channel 2.
3. `merge_temporal_comparisons` — the **temporal** join, which needs `drtrace`'s
   global sequence number. A comparison that executed after a traced call
   returned, on the same thread, before any other traced call, is bound to that
   call's result. That is an ordering the instrumentation observed rather than an
   address landing in a guessed window, so it outranks proximity and upgrades any
   proximity guess it confirms.

Every entry records which of the two bindings produced it, because a bare
confidence number hides the difference.
"""

from __future__ import annotations

import bisect
import logging

from clew.branch_values import branch_side_values, constant_operand

from .cmplog_parse import CmpRecord

logger = logging.getLogger(__name__)

# Window sizes in bytes past a call site. NARROW captures comparisons just after
# the call. WIDE is a looser band accepted only for return-value candidates,
# where the check may sit back in the caller. Function-extent-aware windowing is
# a later pass.
NARROW = 256
WIDE = 1024

# Default PE32 preferred image base. Runtime PCs rebase into this static space.
IMAGE_BASE = 0x400000

# Confidence starts here and is scaled by proximity and operand readability.
BASE_CONFIDENCE = 0.6

# Channel token for the source of these comparisons. Reuses the existing enum.
_SOURCE_CHANNELS = ["drio"]

# A wrong or missing --module-base makes every rebased PC miss the static module,
# yielding an empty (but valid-looking) correlation. Warn when that is likely: a
# non-trivial number of records parsed, none landing in the module's VA range.
_MIN_RECORDS_FOR_WARN = 1000


def rebase(pc: int, module_base: int | None, image_base: int) -> int:
    """Map a runtime PC into static VA space. Identity when module_base is None."""
    if module_base is None:
        return pc
    return pc - module_base + image_base


# Which relation a conditional branch tests, for `cmp a, b` immediately before
# it. Both mnemonic spellings of each condition are present because DynamoRIO
# defines them as aliases (OP_jae / OP_jnb) and decode_opcode_name may emit
# either. The schema's ComparisonOperator draws no signed/unsigned distinction,
# so jl (signed) and jb (unsigned) both land on less_than.
#
# Conditions that are not relational -- sign, overflow, parity, and the jcxz
# family -- are deliberately absent and fall through to "unknown" rather than
# being forced onto an operator that would misdescribe them.
_JCC_OPERATOR = {
    "je": "equality",
    "jz": "equality",
    "jne": "inequality",
    "jnz": "inequality",
    "jl": "less_than",
    "jnge": "less_than",
    "jb": "less_than",
    "jnae": "less_than",
    "jc": "less_than",
    "jle": "less_equal",
    "jng": "less_equal",
    "jbe": "less_equal",
    "jna": "less_equal",
    "jg": "greater_than",
    "jnle": "greater_than",
    "ja": "greater_than",
    "jnbe": "greater_than",
    "jge": "greater_equal",
    "jnl": "greater_equal",
    "jae": "greater_equal",
    "jnb": "greater_equal",
    "jnc": "greater_equal",
}


def _operator_for(record: CmpRecord) -> str:
    """The operator this comparison is testing.

    `test` is a mask check and is unambiguous on its own. `cmp` only sets flags;
    what the comparison *meant* is carried by the conditional branch that
    consumes them, which drtrace logs as `jcc`. Without it -- a legacy cmplog
    log, or a cmp whose consumer the client could not attribute -- the operator
    stays unknown rather than being guessed.
    """
    if record.opcode == "test":
        return "bitwise_and"
    if record.jcc:
        return _JCC_OPERATOR.get(record.jcc.lower(), "unknown")
    return "unknown"


def _render_operand(record: CmpRecord, index: int) -> str | None:
    """Render operand `index` value as lowercase hex. None if absent or unreadable."""
    if index >= len(record.operands):
        return None
    value = record.operands[index].value
    return None if value is None else f"0x{value:x}"


def _unrendered_operand(record: CmpRecord) -> bool:
    """True if either of the two rendered operands came out as None.

    Tracks what was actually rendered rather than one operand kind.
    `_render_operand` returns None for any operand whose value is None and for
    an absent index, and the client emits `src%d=other` for pc-relative, far and
    SIMD operands, which parse to `Operand(kind="other", value=None)`. Penalising
    only `kind == "mem"` leaves those at full readability, which lets an entry
    with a missing operand outrank a complete observation and become
    `comparison_candidates[0]`, the entry consumers read. `constant_operand`
    returns None when either operand is None, so the retarget then goes unfilled
    even though a lower-ranked entry would have produced it.
    """
    return _render_operand(record, 0) is None or _render_operand(record, 1) is None


def _clamp(value: float) -> float:
    """Bound a confidence to [0, 1]."""
    return max(0.0, min(1.0, value))


def _comparison_entry(
    record: CmpRecord, confidence: float, binding: str, hit_count: int = 1
) -> dict:
    """One entry for a candidate's comparison_candidates array.

    `binding` records how the comparison was tied to the candidate, because the
    two ways are not equally good evidence and a bare confidence number hides
    which one produced it.
    """
    return {
        "comparison_operator": _operator_for(record),
        "cmp_operand_a": _render_operand(record, 0),
        "cmp_operand_b": _render_operand(record, 1),
        "confidence": _clamp(confidence),
        "source_channels": list(_SOURCE_CHANNELS),
        "binding": binding,
        # The dedup computes this, and it is carried rather than dropped: it is
        # the one recorded signal separating a 55,808-iteration loop from a
        # single flag check, and a consumer cannot re-derive it. It is also the
        # tie-break, because confidence is a function of (distance, band,
        # readability) only, so two entries at the same pc with different
        # operands score identically and a stable sort would otherwise resolve
        # them by whichever the log happened to list first.
        "hit_count": hit_count,
    }


def _warn_if_unrebased(
    cmp_records: list[CmpRecord],
    rebased: list,
    csvas: list[int],
    module_base: int | None,
) -> None:
    """Warn on the likely-wrong-module-base case: many runtime records parsed but
    none land in the static module's VA range (so the correlation is silently
    empty, indistinguishable from a sample that defeated instrumentation)."""
    if len(cmp_records) < _MIN_RECORDS_FOR_WARN or not csvas:
        return
    lo, hi = min(csvas), max(csvas) + WIDE
    if any(lo <= rpc <= hi for rpc, _ in rebased):
        return
    logger.warning(
        "correlate: parsed %d comparison records but none landed in the static "
        "module range [0x%x, 0x%x]; the runtime module base likely differs from "
        "0x%x -- pass the correct --module-base (currently %s).",
        len(cmp_records),
        lo,
        hi,
        IMAGE_BASE,
        f"0x{module_base:x}" if module_base is not None else "unset",
    )


# Confidence stamped on a value drtrace actually watched go into (or come out
# of) an API call. Written out rather than derived: the static ladder is 0.9
# bn_xref+floss, 0.7 bn_xref, 0.6 obfuscated/FLOSS-only, 0.0 unresolved, and it
# is deliberately not monotone in channel count, so "one rung up" means nothing.
# 0.95 sits above every static rung because a runtime observation is the only
# evidence in the record that was not inferred: the value was seen.
RUNTIME_CONFIDENCE = 0.95

# The client logs a call site as drwrap_get_retaddr -- the address the API
# returns to. Enumeration records call_site_va as the address of the call
# *instruction*. They differ by the length of that instruction, so the two never
# join on equality, and a naive match yields zero hits on every sample while
# looking like a sample that simply was not observed.
#
# x86 call encodings in range: FF D0 (register, 2), FF 55 xx (indirect, 3),
# E8 rel32 (direct, 5), FF 15 disp32 (indirect memory, 6), plus room for a
# prefix. A window is used rather than a fixed offset because the encoding is
# not knowable from the return address alone.
MIN_CALL_INSTR_LEN = 2
MAX_CALL_INSTR_LEN = 7


def match_call_site(retaddr: int, call_site_vas) -> int | None:
    """Static call_site_va that the runtime return address `retaddr` came from.

    The nearest call site below `retaddr` that sits within one call instruction
    of it. Returns None when nothing is close enough, which is the honest answer
    for a call site the static pass never found -- exactly the case that becomes
    a new runtime candidate.
    """
    best = None
    for csva in call_site_vas:
        delta = retaddr - csva
        if MIN_CALL_INSTR_LEN <= delta <= MAX_CALL_INSTR_LEN:
            if best is None or csva > best:
                best = csva
    return best


def sample_name(record: dict | None) -> str | None:
    """Basename of the analysed sample, for picking its module out of the table."""
    if not record:
        return None
    path = record.get("sample_path") or ""
    return path.replace("\\", "/").rsplit("/", 1)[-1] or None


def resolve_module_base(
    trace, record: dict | None = None, explicit: int | None = None
) -> int | None:
    """Runtime load base to rebase PCs against, or None to leave them alone.

    An explicit `--module-base` always wins: it is the analyst's override. Failing
    that, the module table the client logs answers the question directly. Working
    the base out by hand instead invites getting it wrong, which produces an
    empty correlation indistinguishable from a sample that defeated
    instrumentation.

    None has three causes and they are not equally benign, so the two that are
    not "no module table" are logged rather than passed over silently. A legacy
    cmplog log has no table at all, and PCs passing through unrebased is correct
    there. A table that exists
    but does not resolve to the sample means either the submitted name is absent
    from it or several processes' tables merged and the choice is ambiguous; PCs
    then pass through unrebased too, but on an assumption nobody checked, and the
    caller deserves to know which situation it is in.
    """
    if explicit is not None:
        return explicit
    main = trace.main_module(sample_name(record))
    if main is None:
        if trace.modules:
            logger.warning(
                "correlate: %d module records logged but none resolve to the sample "
                "(%s); PCs pass through unrebased, which is only right if the module "
                "loaded at its preferred base. Pass --module-base to be sure.",
                len(trace.modules),
                sample_name(record) or "no sample name given",
            )
        return None
    logger.info(
        "correlate: rebasing from the logged module table (%s @ 0x%x)",
        main.name or "<unnamed>",
        main.base,
    )
    return main.base


def correlate_record(
    record: dict,
    cmp_records: list[CmpRecord],
    *,
    module_base: int | None = None,
    image_base: int = IMAGE_BASE,
) -> dict:
    """Enrich `record` in place with proximity-correlated comparison candidates.

    For each candidate, select cmp/test records whose rebased PC sits in the
    window after its call site, dedupe loop noise, rank by confidence, and fill
    the legacy comparison fields from the top entry. Mutates and returns record.
    """
    rebased = [(rebase(r.pc, module_base, image_base), r) for r in cmp_records]
    csvas = [int(c["call_site_va"], 16) for c in record["candidates"]]
    _warn_if_unrebased(cmp_records, rebased, csvas, module_base)

    # Sort once by rebased PC so each candidate's window is a bisected slice, not
    # a full scan. The window select below is a range query (PCs in the band
    # after the call site), so a linear scan per candidate is O(candidates x
    # comparisons): ~1.8e9 on a big numeric trace (2.8k calls x 632k comparisons),
    # which is minutes per node. Sorting plus bisect makes it O((R + C) log R).
    rebased.sort(key=lambda pr: pr[0])
    rpcs = [pr[0] for pr in rebased]

    for candidate in record["candidates"]:
        csva = int(candidate["call_site_va"], 16)
        is_retval = candidate.get("parameter_index") == -1

        # Window select. Narrow for all, wide only for return-value candidates.
        # Only the slice with csva <= rpc <= csva + span can hit, so bisect to it
        # and classify narrow vs wide within.
        span = WIDE if is_retval else NARROW
        lo = bisect.bisect_left(rpcs, csva)
        hi = bisect.bisect_right(rpcs, csva + span)
        hits = []
        for rpc, r in rebased[lo:hi]:
            dist = rpc - csva
            if 0 <= dist <= NARROW:
                hits.append((rpc, r, False))
            elif is_retval and NARROW < dist <= WIDE:
                hits.append((rpc, r, True))

        # Dedupe by (pc, opcode, operand values). A looped PC firing with
        # identical operands collapses to one, hit_count kept internal only.
        seen: dict[tuple, list] = {}
        for rpc, r, wide in hits:
            key = (rpc, r.opcode, tuple(op.value for op in r.operands))
            if key in seen:
                seen[key][3] += 1
            else:
                seen[key] = [rpc, r, wide, 1]

        comparisons = []
        for rpc, r, wide, hit_count in seen.values():
            dist = rpc - csva
            # Two disjoint proximity bands so a narrow hit ALWAYS ranks above any
            # wide hit, and within each band a closer hit ranks higher (monotonic
            # in dist): narrow -> (0.5, 1.0], wide -> [0, 0.5). Nothing is dropped;
            # every comparison is still emitted, just ranked.
            #
            # The readability penalty applies INSIDE the band rather than to the
            # product, so it cannot carry an entry across a band boundary. On the
            # outside it can: a narrow hit's floor drops to 0.5 * 0.7 while a
            # readable wide hit reaches just under 0.5, so from narrow distance
            # 147 upward a guess from the wide band outranks a near hit and
            # supplies the candidate's operator and operands.
            readability = 0.7 if _unrendered_operand(r) else 1.0
            if wide:
                proximity = 0.5 * (1 - (dist - NARROW) / (WIDE - NARROW)) * readability
            else:
                proximity = 0.5 + 0.5 * (1 - dist / NARROW) * readability
            confidence = BASE_CONFIDENCE * proximity
            comparisons.append(_comparison_entry(r, confidence, "proximity", hit_count))

        # Deterministic, and on something that means what the order implies: a
        # comparison seen more often at the same confidence is the better
        # witness. The operand strings are the final key so the result never
        # depends on input order.
        comparisons.sort(
            key=lambda c: (
                c["confidence"],
                c["hit_count"],
                c["cmp_operand_a"] or "",
                c["cmp_operand_b"] or "",
            ),
            reverse=True,
        )
        candidate["comparison_candidates"] = comparisons

        # Fill legacy single fields from the top entry for back-compat. Empty
        # window leaves the placeholders untouched.
        if comparisons:
            top = comparisons[0]
            candidate["comparison_operator"] = top["comparison_operator"]
            candidate["evidence"]["cmp_operand_a"] = top["cmp_operand_a"]
            candidate["evidence"]["cmp_operand_b"] = top["cmp_operand_b"]

    return record


def _value_entry(value) -> dict:
    """A candidate_values entry for something drtrace watched happen."""
    return {
        "value": value,
        "represents": "unknown",
        "retarget_to": None,
        "confidence": RUNTIME_CONFIDENCE,
        "source_channels": list(_SOURCE_CHANNELS),
    }


def _observed_values(call) -> list[tuple[int, object]]:
    """(parameter_index, value) pairs this call demonstrated.

    Arguments read at call time, arguments re-read after the return, and the
    return value itself (parameter_index -1, the schema's "check is on the
    return value"). An argument whose text is unchanged across the call is
    reported once: it was an input, not an out-parameter.
    """
    observed: list[tuple[int, object]] = []
    for idx, text in sorted(call.arg_strings.items()):
        observed.append((idx, text))
    for idx, text in sorted(call.out_strings.items()):
        if call.arg_strings.get(idx) != text:
            observed.append((idx, text))
    if call.returned:
        observed.append((-1, call.retval))
    return observed


def _promote_or_append(candidate: dict, value) -> bool:
    """Record `value` on `candidate`. True if this was new information.

    When the value is already there, this unions `drio` into its provenance and
    raises its confidence rather than adding a duplicate: static inferred the
    value and runtime confirmed it, which is one value with two sources, not
    two values.

    Strictly additive. A candidate that was not observed this run is unobserved,
    not disproven -- one detonation covers one path -- so nothing is ever removed
    or demoted here.
    """
    values = candidate.setdefault("candidate_values", [])
    for existing in values:
        if existing.get("value") == value:
            channels = existing.setdefault("source_channels", [])
            if _SOURCE_CHANNELS[0] not in channels:
                channels.append(_SOURCE_CHANNELS[0])
            existing["confidence"] = max(existing.get("confidence") or 0.0, RUNTIME_CONFIDENCE)
            return False
    values.append(_value_entry(value))
    return True


def build_function_spans(candidates: list[dict]) -> list[tuple[int, int, str]]:
    """(start, known_extent, rendered_va) per function, sorted by start.

    `known_extent` is the highest call site the static pass found inside that
    function -- a *lower bound* on where the function's body reaches, which is
    all the record actually evidences. Used to place a runtime call site into a
    function without inventing boundaries the record does not contain.
    """
    spans: dict[int, tuple[int, str]] = {}
    for candidate in candidates:
        rendered = candidate.get("function_va")
        if not rendered:
            continue
        start = int(rendered, 16)
        csva = int(candidate["call_site_va"], 16)
        known = spans.get(start)
        if known is None or csva > known[0]:
            spans[start] = (csva, rendered)
    return sorted((start, extent, rendered) for start, (extent, rendered) in spans.items())


def function_va_for(site: int, spans: list[tuple[int, int, str]]) -> str | None:
    """The function containing `site`, or None when the record cannot say.

    Takes the nearest function starting at or below `site` and accepts it only
    if `site` falls within the extent that function is *known* to span. Because
    the nearest such function is chosen, a function starting between it and
    `site` automatically disqualifies it.

    Beyond that bound there is no evidence: Binary Ninja may simply not have
    carved a function there at all, which is the usual reason enumeration missed the
    call site in the first place. Returning None there is deliberate -- inventing
    a value would corrupt exactly what the field is for, grouping candidates by
    routine and cross-referencing back into BN.
    """
    lo, hi = 0, len(spans)
    while lo < hi:
        mid = (lo + hi) // 2
        if spans[mid][0] <= site:
            lo = mid + 1
        else:
            hi = mid
    if lo == 0:
        return None
    start, extent, rendered = spans[lo - 1]
    return rendered if site <= extent else None


def _new_candidate(csva: int, api: str, param_index: int, value, function_va: str | None) -> dict:
    """A candidate for a call site the static pass never produced a value for.

    `function_va` is null rather than absent when it cannot be determined: the
    consumer gets a uniform shape, and null says "no answer" where a missing key
    would just look like a different kind of record.

    A negative `csva` is a caller bug, not a value to render: a PC that rebased
    below the sample's module base is a foreign-process call that should have been
    filtered before candidacy. `f"0x{csva:08x}"` would write "0x-..." which the
    same module cannot parse back, so this fails loud here instead of as an opaque
    int() error at the next merge.
    """
    if csva < 0:
        raise ValueError(
            f"negative call_site_va {csva} for {api}: a PC rebased below the "
            "sample's module base, a foreign-process call that must be filtered "
            "before candidacy rather than rendered"
        )
    return {
        "call_site_va": f"0x{csva:08x}",
        "function_va": function_va,
        "api_name": api,
        "api_resolution": "runtime",
        "parameter_index": param_index,
        "comparison_operator": "unknown",
        "candidate_values": [_value_entry(value)],
        "evidence": {
            "channels": list(_SOURCE_CHANNELS),
            "string_source": None,
            "string_va": None,
            "string_function_va": None,
            "dataflow_path": [],
            "cmp_operand_a": None,
            "cmp_operand_b": None,
        },
    }


def merge_observed_calls(
    record: dict,
    trace,
    *,
    module_base: int | None = None,
    image_base: int = IMAGE_BASE,
) -> dict:
    """Merge drtrace's observed API calls into `record["candidates"]`.

    An observed call whose site matches a static candidate enriches that
    candidate in place -- this is what finally answers the unresolved stubs the
    static pass leaves behind, where Channel 2 found the call site but could not
    work out what flowed into it. A call at a site the static pass never
    enumerated becomes a new candidate, which is how Channel 3 stops being an
    annotator of Channel 2 and starts producing candidates of its own.
    """
    candidates = record.setdefault("candidates", [])
    by_key: dict[tuple[int, int], dict] = {}
    function_va_by_site: dict[int, str] = {}
    call_site_vas: set[int] = set()
    for candidate in candidates:
        csva = int(candidate["call_site_va"], 16)
        call_site_vas.add(csva)
        by_key[(csva, candidate.get("parameter_index"))] = candidate
        if candidate.get("function_va") and csva not in function_va_by_site:
            function_va_by_site[csva] = candidate["function_va"]
    spans = build_function_spans(candidates)

    # A traced call's site is wherever the caller was, which is not always the
    # sample: a system DLL calling a wrapped API on the sample's behalf reports a
    # site inside that DLL (KERNELBASE calling
    # NtQueryInformationProcess in ntdll). Such a site is real, but it cannot
    # become a candidate -- the consumer cannot act on an address in a Microsoft
    # DLL that relocates every boot, and the sample did not write that call.
    # Values still merge onto matched static candidates, which are in the sample
    # by construction; only *new* candidates are scoped.
    sample_module = trace.main_module(sample_name(record)) if trace.modules else None

    seen: set[tuple[int, int, object]] = set()
    enriched = added = 0
    unmatched_sites: set[int] = set()
    placed = unplaced = 0
    foreign_sites: set[int] = set()

    for call in trace.calls:
        site = rebase(call.site, module_base, image_base)
        matched = match_call_site(site, call_site_vas)
        # Scoped on the raw runtime address: the module table is in runtime space.
        in_sample = sample_module is None or (
            sample_module.contains(call.site)
            and (call.pid is None or sample_module.pid is None or call.pid == sample_module.pid)
        )
        if matched is None and not in_sample:
            foreign_sites.add(call.site)
            continue
        for param_index, value in _observed_values(call):
            if value is None:
                continue
            arity = _OUTPARAM_ARITY.get(call.api)
            if param_index >= 0 and arity is not None and param_index >= arity:
                # A slot at/beyond the API's real arg count is stack garbage the
                # client over-captured (-nargs=8), not a parameter. Same bound
                # the numeric out-param recovery applies; applied here it stops a
                # garbage stack string becoming a bogus string out-param.
                continue
            key = (matched if matched is not None else site, param_index, value)
            if key in seen:
                continue
            seen.add(key)

            candidate = None
            if matched is not None:
                candidate = by_key.get((matched, param_index))
                # The API must agree, not just the address. match_call_site
                # accepts any enumerated site 2 to 7 bytes below the return
                # address and returns the nearest, which is right when the real
                # site was enumerated and wrong when it was not: a direct
                # `E8 rel32` at X followed by an indirect `call eax` at X+5
                # returns to X+7, exactly MAX_CALL_INSTR_LEN from X, so the
                # indirect call's observation lands on the direct call's
                # candidate. That is the dynamic-resolution idiom, and the
                # indirect target is precisely what static enumeration misses.
                # Without this check a GetUserNameW return of 1 is recorded as
                # IsDebuggerPresent's observed return at confidence 0.95, which
                # fabricates the exact evidence this tool exists to find and
                # stamps `drio` into evidence.channels to vouch for it.
                #
                # Equality is safe here: both sides spell the API the same way,
                # since the client's table is generated from clew.tiers and the
                # static side reads the IAT symbol. A/W variants stay distinct
                # at runtime (CreateFileA and CreateFileW both appear), and a
                # forwarder hop collapses to the one wrapped name.
                if candidate is not None and candidate.get("api_name") != call.api:
                    candidate = None
                    matched = None
            if candidate is not None:
                if _promote_or_append(candidate, value):
                    enriched += 1
                channels = candidate.setdefault("evidence", {}).setdefault("channels", [])
                if _SOURCE_CHANNELS[0] not in channels:
                    channels.append(_SOURCE_CHANNELS[0])
                continue
            if matched is not None:
                # Known call site, but the static pass produced nothing for this
                # parameter -- still a new candidate, and the function is known
                # exactly, from a sibling candidate at the same site.
                fresh = _new_candidate(
                    matched, call.api, param_index, value, function_va_by_site.get(matched)
                )
            else:
                unmatched_sites.add(site)
                fresh = _new_candidate(
                    site, call.api, param_index, value, function_va_for(site, spans)
                )
            if fresh["function_va"] is None:
                unplaced += 1
            else:
                placed += 1

            candidates.append(fresh)
            by_key[(int(fresh["call_site_va"], 16), param_index)] = fresh
            added += 1

    logger.info(
        "correlate: %d observed calls -> %d values onto existing candidates, "
        "%d new candidates (%d call sites the static pass never enumerated)",
        len(trace.calls),
        enriched,
        added,
        len(unmatched_sites),
    )
    if added:
        logger.info(
            "correlate: %d/%d new candidates placed in a known function; %d have "
            "function_va=null (no function the static pass identified spans that address)",
            placed,
            added,
            unplaced,
        )
    if foreign_sites:
        logger.info(
            "correlate: %d observed call site(s) lie outside the sample's module "
            "(a system DLL called the API on its behalf); no candidates emitted for them",
            len(foreign_sites),
        )
    if trace.capped:
        logger.warning(
            "correlate: %d (api, call site) pairs hit the client's logging cap; "
            "their observed call counts are lower bounds",
            len(trace.capped),
        )
    return record


def correlate_trace(
    record: dict,
    trace,
    *,
    module_base: int | None = None,
    image_base: int = IMAGE_BASE,
) -> dict:
    """Full Channel 3 correlation for a drtrace run: comparisons and API calls.

    The module base comes from the trace's own module table unless overridden.
    Comparison correlation runs first so that the candidates created from
    observed calls are not then scanned for comparisons -- their operands come
    from the call itself, not from a proximity guess.
    """
    base = resolve_module_base(trace, record, module_base)
    correlate_record(record, trace.comparisons, module_base=base, image_base=image_base)
    merge_observed_calls(record, trace, module_base=base, image_base=image_base)
    # Last, so it can upgrade the proximity pass's guesses in place and attach to
    # the return-value candidates merge_observed_calls has just created.
    merge_temporal_comparisons(record, trace, module_base=base, image_base=image_base)
    # After the temporal join, so every out-parameter candidate and its observed
    # values are complete: recover clean string out-parameters from the captured
    # string comparisons, and numeric fields from the captured buffer bytes.
    _recover_string_outparams(record, trace)
    _recover_numeric_outparams(record, trace, module_base=base, image_base=image_base)
    # Last: polar-return APIs (bool/handle/status) have no comparand to derive, so
    # offer both outcomes as candidates from the return type itself.
    _fill_return_polarity(record)
    return record


# How far after an API return a comparison is still treated as a check on what
# that call produced, measured in the client's sequence numbers rather than in
# surviving records.
#
# The unit matters more than the number. A count of surviving records measures
# the wrong thing once the client bounds its output, because dropping records
# lets a fixed count reach further in program time and suppression then
# fabricates bindings. Sequence distance is invariant under suppression: the
# client consumes a number whether or not it writes the record, so a dropped
# observation leaves a numbered gap.
#
# Reach and admitted set are two different things. Measured across 145
# thread-files, the distance from a return to its Nth following comparison on
# the same thread is a median of 15 and p90 of 81 at N=1, rising to a median of
# 62 and p90 of 207 at N=32, so 256 seq reaches about as far in program order as
# a 32-record rule typically does. Comparisons are dense (the gap between
# consecutive ones on a thread is a median of 1), so the same 256 admits up to
# 256 records rather than 32.
#
# Every record admitted satisfies the claim this binding makes -- it executed
# after that return, on that thread, before any other traced call, which the
# `limit` bound enforces independently. What to watch is that a temporal binding
# outranks every proximity guess, so a wider window promotes more comparisons
# into the strongest evidence class; `nearness` decays across the band to keep
# the far ones ranked below the near ones.
TEMPORAL_SEQ_SPAN = 256

# A temporally-bound comparison starts here, above every proximity confidence
# (BASE_CONFIDENCE 0.6 scaled down by distance), because it rests on an ordering
# the instrumentation actually observed rather than on an address falling inside
# a guessed window.
TEMPORAL_BASE_CONFIDENCE = 0.9

# The floor of the temporal band, just above every proximity confidence, which
# tops out at BASE_CONFIDENCE. The decay has to be mapped into
# [TEMPORAL_FLOOR, TEMPORAL_BASE_CONFIDENCE] rather than scaled from zero: a
# bare `0.9 * (1 - d/256)` falls below 0.6 past a sequence distance of 85, one
# third of the span, so a genuine ordering observation would lose to an address
# that merely fell inside a guessed window. The measured distance from a return
# to its 32nd following comparison is a median of 62 and a p90 of 207, so a
# large share of real bindings sit in that region. Mapped into the band, the
# stated ordering holds by construction and nearness and readability rank only
# WITHIN the band.
TEMPORAL_FLOOR = BASE_CONFIDENCE + 0.01


def _thread_timeline(trace) -> dict[tuple, list]:
    """Per-thread comparisons ordered by the client's global sequence number.

    Keyed on `(pid, tid)`, not on `tid` alone. Windows recycles a thread id once
    the thread exits, and that happens within one analysis: a single run can
    hold several tids each used by two processes, with overlapping `seq` ranges
    because `seq` restarts at 1 per process. Keyed on `tid` alone, two
    processes' records merge into one timeline and the temporal pass binds
    comparisons from one process to a call in another -- ranked ABOVE proximity,
    because the binding claims to be observed rather than guessed.

    Comparisons with no seq (a legacy cmplog log) are excluded: without ordering
    there is nothing to bind temporally, and the proximity join already covers
    them.
    """
    timeline: dict[tuple, list] = {}
    for record in trace.comparisons:
        if record.seq is None:
            continue
        timeline.setdefault((record.pid, record.tid), []).append(record)
    for records in timeline.values():
        records.sort(key=lambda r: r.seq)
    return timeline


def _next_call_seq(trace) -> dict[tuple, list[int]]:
    """Per-thread sorted seqs at which a traced call was entered.

    Used as the stop bound: once another traced API is entered, subsequent
    comparisons are about that call, not the previous one. Keyed on
    `(pid, tid)` for the thread-id recycling reason in `_thread_timeline`.
    """
    starts: dict[tuple, list[int]] = {}
    for call in trace.calls:
        starts.setdefault((call.pid, call.tid), []).append(call.seq)
    for seqs in starts.values():
        seqs.sort()
    return starts


def _fill_return_retarget(candidate: dict, top: dict, retval: int | None) -> None:
    """Set retarget_to on a return-value candidate from its bound comparison.

    The top comparison says which output value fires the check and which does
    not. `constant_operand` picks the detection threshold using the call's own
    observed return, and `branch_side_values` turns (operator, threshold) into
    (fires, does_not_fire). does_not_fire is the clean-state return a fuzzer
    would retarget the API to, so it fills retarget_to on the candidate_value
    holding the observed (dirty-state) return. The candidate is left untouched
    when the constant cannot be attributed, the operator is not a numeric test
    on the output, or the observed return is not among its recorded values --
    static-only candidates included, whose return was never seen this run.
    """
    # The comparison must demonstrably involve the observed return before its
    # operands can be read as this check's threshold. `constant_operand`'s
    # Rule 5 says exactly this ("a comparison on neither operand is most likely
    # about some other value and must not be read as this check's threshold"),
    # but its Rule 2 returns on a == b first, and value equality is a proxy for
    # operand identity: every `test r, r` satisfies it for any register, not
    # only the one holding the return. `_comparison_entry` has already dropped
    # Operand.kind and Operand.reg by this point, so `test eax, eax` and
    # `test ebx, ebx` are indistinguishable here and the guard has to be the
    # weaker value test. Without it an unrelated flag test sitting first after
    # the return fabricates a retarget directive at confidence 0.95.
    if retval is None or f"0x{retval:x}" not in {top["cmp_operand_a"], top["cmp_operand_b"]}:
        return
    attributed = constant_operand(top["cmp_operand_a"], top["cmp_operand_b"], retval)
    if attributed is None:
        return
    threshold, self_test = attributed
    pair = branch_side_values(top["comparison_operator"], threshold, self_test=self_test)
    if pair is None:
        return
    _fires, does_not_fire = pair
    for entry in candidate.get("candidate_values", []):
        if entry.get("value") == retval and entry.get("retarget_to") is None:
            entry["retarget_to"] = does_not_fire
            return


# api -> (data_type, pass_value, fail_value). A "polar" return has exactly two
# meaningful outcomes -- a BOOL success/failure, a handle null-vs-non-null, an
# NTSTATUS or registry error success-vs-fail -- so the two forcing values are a
# logical consequence of the return TYPE, not a comparand clew can read from the
# binary. clew emits BOTH outcomes as candidates and lets the model pick. The
# values deliberately duplicate the no-clew flip table: FlipSource stays the
# no-clew baseline arm, and clew carries its own polar values so the clew arm is
# self-sufficient and never borrows FlipSource's generic string/int entries.
# Value-typed gates (a specific string or number the check matches, e.g. a sandbox
# username) are NOT here -- those have no polarity and clew derives them.
_RETURN_POLARITY: dict[str, tuple[str, int, int]] = {
    "CheckRemoteDebuggerPresent": ("bool", 1, 0),
    "CreateFileA": ("handle", 256, 4294967295),
    "CreateFileW": ("handle", 256, 4294967295),
    "CreateMutexA": ("handle", 256, 0),
    "CreateMutexW": ("handle", 256, 0),
    "DeviceIoControl": ("bool", 1, 0),
    "EnumDisplayDevicesW": ("bool", 1, 0),
    "FindFirstFileA": ("handle", 256, 4294967295),
    "FindFirstFileW": ("handle", 256, 4294967295),
    "FindNextFileA": ("bool", 1, 0),
    "FindNextFileW": ("bool", 1, 0),
    "FindWindowA": ("handle", 65536, 0),
    "FindWindowExA": ("handle", 65536, 0),
    "FindWindowExW": ("handle", 65536, 0),
    "FindWindowW": ("handle", 65536, 0),
    "GetAdaptersAddresses": ("dword", 0, 111),
    "GetAdaptersInfo": ("dword", 0, 111),
    "GetComputerNameA": ("bool", 1, 0),
    "GetComputerNameExA": ("bool", 1, 0),
    "GetComputerNameExW": ("bool", 1, 0),
    "GetComputerNameW": ("bool", 1, 0),
    "GetCursorPos": ("bool", 1, 0),
    "GetDiskFreeSpaceExA": ("bool", 1, 0),
    "GetDiskFreeSpaceExW": ("bool", 1, 0),
    "GetFileAttributesA": ("dword", 128, 4294967295),
    "GetFileAttributesExA": ("bool", 1, 0),
    "GetFileAttributesExW": ("bool", 1, 0),
    "GetFileAttributesW": ("dword", 128, 4294967295),
    "GetForegroundWindow": ("handle", 65536, 0),
    "GetModuleHandleA": ("handle", 268435456, 0),
    "GetModuleHandleW": ("handle", 268435456, 0),
    "GetSystemFirmwareTable": ("dword", 64, 0),
    "GetUserNameA": ("bool", 1, 0),
    "GetUserNameExW": ("bool", 1, 0),
    "GetUserNameW": ("bool", 1, 0),
    "GetVolumeInformationA": ("bool", 1, 0),
    "GetVolumeInformationW": ("bool", 1, 0),
    "GlobalMemoryStatusEx": ("bool", 1, 0),
    "InternetGetConnectedState": ("bool", 1, 0),
    "IsDebuggerPresent": ("bool", 1, 0),
    "IsNativeVhdBoot": ("bool", 1, 0),
    "IsProcessorFeaturePresent": ("bool", 1, 0),
    "NtCreateFile": ("ntstatus", 0, 3221225524),
    "NtOpenKey": ("ntstatus", 0, 3221225524),
    "NtQueryDirectoryObject": ("ntstatus", 0, 3221225524),
    "NtQueryInformationProcess": ("ntstatus", 0, 3221225524),
    "NtQuerySystemInformation": ("ntstatus", 0, 3221225524),
    "NtQueryValueKey": ("ntstatus", 0, 3221225524),
    "Process32First": ("bool", 1, 0),
    "Process32FirstW": ("bool", 1, 0),
    "Process32Next": ("bool", 1, 0),
    "Process32NextW": ("bool", 1, 0),
    "QueryFullProcessImageNameW": ("bool", 1, 0),
    "QueryPerformanceCounter": ("bool", 1, 0),
    "RegEnumKeyA": ("lstatus", 0, 259),
    "RegEnumKeyExA": ("lstatus", 0, 259),
    "RegEnumKeyExW": ("lstatus", 0, 259),
    "RegEnumKeyW": ("lstatus", 0, 259),
    "RegOpenKeyA": ("lstatus", 0, 2),
    "RegOpenKeyExA": ("lstatus", 0, 2),
    "RegOpenKeyExW": ("lstatus", 0, 2),
    "RegOpenKeyW": ("lstatus", 0, 2),
    "RegQueryValueExA": ("lstatus", 0, 2),
    "RegQueryValueExW": ("lstatus", 0, 2),
    "SetupDiGetDeviceRegistryPropertyW": ("bool", 1, 0),
    "WNetGetProviderNameA": ("dword", 0, 1200),
}


def _fill_return_polarity(record: dict) -> None:
    """Offer both polar outcomes as candidates for a wrapped polar-return API.

    For a return candidate whose API is in `_RETURN_POLARITY`, tag it with its
    `data_type` and add a candidate_value for each polarity the call was not
    already observed to return. This is the boolean/handle/status case that has
    no comparand to derive -- the two forcing values come from the return type,
    not the binary -- so clew proposes both and lets the model choose, rather than
    leaving `retarget_to=None` and the gate silent.
    """
    for candidate in record.get("candidates", []):
        if candidate.get("parameter_index") != -1:
            continue
        spec = _RETURN_POLARITY.get(candidate.get("api_name"))
        if spec is None:
            continue
        data_type, *polarities = spec
        candidate["data_type"] = data_type
        values = candidate.setdefault("candidate_values", [])
        observed = {e.get("value") for e in values}
        already = {e.get("retarget_to") for e in values}
        for target in polarities:
            # Skip a polarity the call already returned (forcing it is a no-op)
            # or one already present, so only the untaken outcome(s) are added.
            if target in observed or target in already:
                continue
            entry = _value_entry(None)
            entry["retarget_to"] = target
            entry["represents"] = data_type
            values.append(entry)
            already.add(target)


# Generic, benign seeds for a string out-parameter's clean value. A string field
# has no single clean value the way a numeric threshold does, so recovery is
# generate-and-test (below): the forbidden set comes from the trace, these are
# only plausible candidates to test against it, and the first that clears every
# observed check is kept. They are not keyed per API -- the evasion is the
# forbidden-set test, not the seed.
_OUTPARAM_STRING_SEEDS: tuple[str, ...] = (
    "User",
    "host",
    "value",
    "name",
    "en-US",
    "C:\\",
)

_STRING_OPERATORS = frozenset({"equality", "inequality", "contains"})


def _predicate_clean(text: str, operator: str, comparand: str) -> bool:
    """True when `text` makes this check NOT fire.

    Mirrors branch_side_values' convention that a check fires when its comparison
    holds. Equality fires on a match, so a clean value differs; inequality fires
    on a mismatch, so a clean value equals. Containment is asymmetric, so it has
    two forms keyed by which operand the buffer was: "contains" means the buffer
    is the haystack (the check is `buffer contains comparand`, fired by holding
    the substring, so a clean value omits it); "contained_by" means the buffer is
    the needle (the check is `comparand contains buffer`, as in a blocklist
    membership test, so a clean value is not a substring of the comparand).
    """
    # The schema's operators do not record case sensitivity, and most Windows
    # string checks are case-insensitive (lstrcmpiW, StrStrIW, _wcsicmp), so a
    # clean value must not trip the check under either reading. For the
    # forbidding predicates (equality differs, containment absent) the
    # case-insensitive test is the stricter one and is required; the matching
    # predicate (inequality equals) stays exact, which also clears a
    # case-insensitive check. A Phase-2 capture that distinguishes case-sensitive
    # from case-insensitive operators could make this exact rather than conservative.
    if operator == "equality":
        return text.casefold() != comparand.casefold()
    if operator == "inequality":
        return text == comparand
    if operator == "contains":
        return comparand.casefold() not in text.casefold()
    if operator == "contained_by":
        return text.casefold() not in comparand.casefold()
    return False


def _cstring(operand):
    """The C-string prefix of a captured comparison operand, up to the first NUL.

    The client captures a fixed buffer window, so a string operand comes back as
    the string, its NUL terminator, then trailing buffer bytes. A candidate's
    observed value is the clean C-string, so an exact match against the whole
    operand always fails. Returns a non-string operand unchanged.
    """
    return operand.split("\x00", 1)[0] if isinstance(operand, str) else operand


def _forbidden_predicates(comparisons: list[dict], observed: str) -> list[tuple[str, str]] | None:
    """The string checks the buffer value was put through, as (operator, comparand).

    A comparison counts only when the observed buffer value is one of its
    operands, the same "demonstrably involved" guard the return path uses; the
    comparand is the other operand. Returns None when an involving comparison
    uses an operator the string recovery cannot model, so the caller declines
    rather than emit a value that might still trip that check.
    """
    predicates: list[tuple[str, str]] = []
    for comparison in comparisons:
        a = comparison.get("cmp_operand_a")
        b = comparison.get("cmp_operand_b")
        # Use each operand's C-string prefix, case insensitively, on both sides.
        # The client over-captures every operand (string + NUL + trailing bytes
        # of adjacent memory), so the real value of a comparison operand is its
        # C-string prefix. This matters twice: the observed value only matches on
        # the prefix, not the trailing garbage, and the comparand only fires the
        # predicate on the prefix -- a path check whose needle is "\SAMPLE" comes
        # back as "\SAMPLE\x00\VIRUS\x00..." (the blocklist stored contiguously),
        # and testing containment of that whole blob reads as clean when the real
        # needle "\SAMPLE" is present. Samples also routinely upper/lower-case a
        # value before comparing (the filename checks do), so the match is case
        # insensitive, mirroring the fill side (_predicate_clean) and Windows
        # string checks themselves.
        ca, cb = _cstring(a), _cstring(b)
        folded = observed.casefold()
        if isinstance(ca, str) and folded == ca.casefold():
            comparand, buffer_is_haystack = cb, True
        elif isinstance(cb, str) and folded == cb.casefold():
            comparand, buffer_is_haystack = ca, False
        else:
            continue
        operator = comparison.get("comparison_operator")
        # An involving comparison we cannot turn into a usable predicate (an
        # unmodellable operator, or an operand that is not a concrete string)
        # voids the whole candidate: declining is safe, where skipping it would
        # risk emitting a value that still trips that check.
        if operator not in _STRING_OPERATORS or not isinstance(comparand, str):
            return None
        # Containment is asymmetric. When the buffer was the needle (operand b of
        # `a contains b`), the check is `comparand contains buffer`, so the clean
        # test is "buffer is not a substring of the comparand", a distinct form.
        if operator == "contains" and not buffer_is_haystack:
            operator = "contained_by"
        predicates.append((operator, comparand))
    return predicates


def _passing_string(predicates: list[tuple[str, str]]) -> str | None:
    """A string that clears every predicate, or None when none is found.

    An inequality check forces its exact comparand, so when one is present that
    is the only candidate worth trying, and two different ones contradict.
    Otherwise the checks only forbid values and a generic seed that avoids them
    all wins.
    """
    required = {comparand for operator, comparand in predicates if operator == "inequality"}
    if len(required) > 1:
        return None
    candidates = list(required) if required else list(_OUTPARAM_STRING_SEEDS)
    for candidate in candidates:
        if all(_predicate_clean(candidate, op, comparand) for op, comparand in predicates):
            return candidate
    return None


def _fill_outparam_retarget(candidate: dict, comparisons: list[dict]) -> None:
    """Set retarget_to on a string out-parameter candidate by generate-and-test.

    Unlike a numeric return, a string field has no single clean value a formula
    yields, so the clean value is whatever the sample's own checks do not reject.
    For each string the buffer was observed to hold that a check fired on,
    `_passing_string` searches for a value clearing every observed check and
    fills it as the retarget target. A value the checks already pass needed no
    retarget and is left alone, as is a value whose checks cannot be modelled or
    admit no clean value. Each observed value is judged on its own involving
    checks, so one unmodellable check does not block a sibling value's retarget.
    """
    for entry in candidate.get("candidate_values", []):
        value = entry.get("value")
        if not isinstance(value, str) or entry.get("retarget_to") is not None:
            continue
        predicates = _forbidden_predicates(comparisons, value)
        if not predicates:
            continue
        if all(_predicate_clean(value, op, comparand) for op, comparand in predicates):
            continue
        clean = _passing_string(predicates)
        if clean is not None:
            entry["retarget_to"] = clean


def _recover_string_outparams(record: dict, trace) -> None:
    """Recover clean string out-parameter values from the captured string
    comparisons (the client's SCMP records).

    These bind by observed VALUE, not call site: `_forbidden_predicates` keeps
    only the comparisons whose operand is the buffer a candidate was seen to
    hold, so this is a post-pass over every out-parameter candidate with the
    whole set of string comparisons. It runs after the temporal join so the
    candidates and their observed values are complete, which is the "post-pass
    over complete comparison_candidates" the integration needs. Scalar numeric
    out-parameters are untouched, since their observed values are not strings
    and `_fill_outparam_retarget` skips a non-string value.
    """
    comparisons = getattr(trace, "string_comparisons", None)
    if not comparisons:
        return
    as_dicts = [
        {
            "cmp_operand_a": c.operand_a,
            "cmp_operand_b": c.operand_b,
            "comparison_operator": c.operator,
        }
        for c in comparisons
    ]
    for candidate in record.get("candidates", []):
        param_index = candidate.get("parameter_index")
        if isinstance(param_index, int) and param_index >= 0:
            _fill_outparam_retarget(candidate, as_dicts)


# Win32 argument counts, for bounding a numeric out-parameter candidate to the
# API's real arguments. The client captures a fixed `-nargs` (8) argument
# slots per call regardless of a function's real arity, so a memory comparison
# landing in an over-captured stack slot past the real arguments gets mis-keyed
# as an out-parameter field -- e.g. CreateMutexW (3 args) "slot 7", or socket/
# send/recv/connect slots that are plain stack garbage. A slot at or beyond the
# argument count is not a real parameter, so no out-param candidate is proposed
# for it. An API absent here is not bounded (kept as before); the map covers the
# out-parameter-producing and environment/winsock set observed on real traces and
# can be extended to the full wrapped set. Counts are Win32 prototype arg counts.
_OUTPARAM_ARITY: dict[str, int] = {
    "DeviceIoControl": 8, "CreateMutexW": 3, "CreateMutexA": 3,
    "GetComputerNameW": 2, "GetComputerNameA": 2, "GetComputerNameExW": 3,
    "GetComputerNameExA": 3, "RegOpenKeyExW": 5, "RegOpenKeyExA": 5,
    "RegQueryValueExW": 6, "RegQueryValueExA": 6, "RegEnumKeyExW": 8, "RegEnumValueW": 8,
    "GetFileAttributesW": 1, "GetFileAttributesA": 1, "GetFileAttributesExW": 3,
    "GetFileAttributesExA": 3, "GetVolumeInformationW": 8, "GetVolumeInformationA": 8,
    "GetSystemFirmwareTable": 4, "GlobalMemoryStatusEx": 1,
    "Process32FirstW": 2, "Process32NextW": 2, "Process32First": 2, "Process32Next": 2,
    "GetUserNameW": 2, "GetUserNameA": 2, "GetModuleFileNameW": 3, "GetModuleFileNameA": 3,
    "GetDiskFreeSpaceExW": 4, "GetDiskFreeSpaceExA": 4, "GetAdaptersInfo": 2,
    "GetAdaptersAddresses": 5, "FindFirstFileW": 2, "FindFirstFileA": 2,
    "FindNextFileW": 2, "FindNextFileA": 2, "GetNativeSystemInfo": 1, "GetSystemInfo": 1,
    "GetCursorPos": 1, "NtQueryInformationProcess": 5, "NtQueryDirectoryObject": 7,
    "NtQuerySystemInformation": 4, "SetupDiGetDeviceRegistryPropertyW": 7,
    "SetupDiGetDeviceRegistryPropertyA": 7, "CheckRemoteDebuggerPresent": 2,
    "EnumDisplayDevicesW": 4, "EnumDisplayDevicesA": 4, "QueryPerformanceCounter": 1,
    "connect": 3, "send": 4, "recv": 4, "socket": 3, "WSAStartup": 2, "getaddrinfo": 4,
    "gethostbyname": 1, "bind": 3, "listen": 2, "accept": 3, "sendto": 6, "recvfrom": 6,
    "closesocket": 1, "ioctlsocket": 3, "select": 5, "setsockopt": 5, "getsockopt": 5,
    "WSASocketW": 6,
    # Return-only / low-arity APIs the client still over-captures into high
    # slots. Without a bound, a stack string (a filename, an API name) read out
    # of the extra slots becomes a bogus string out-param on a function that has
    # no such parameter -- e.g. a filename landing on GetModuleHandleA "slot 5".
    "GetModuleHandleA": 1, "GetModuleHandleW": 1,
    "GetModuleHandleExA": 3, "GetModuleHandleExW": 3,
    "GetTickCount": 0, "GetTickCount64": 0, "IsDebuggerPresent": 0,
    "IsNativeVhdBoot": 1, "FindWindowA": 2, "FindWindowW": 2,
    "WNetGetProviderNameA": 3, "WNetGetProviderNameW": 3,
    # Remainder of the clew target set (clew.tiers.TARGET_ENV_APIS), so every
    # API clew forces is bounded, not just the ones seen as junk on one sample.
    # Win32 prototype arg counts; out-param slots sit within these.
    "CreateFileA": 7, "CreateFileW": 7,
    "FindWindowExA": 4, "FindWindowExW": 4,
    "GetForegroundWindow": 0, "GetKeyboardLayout": 1,
    "GetLocalTime": 1, "GetSystemTime": 1,
    "GetModuleFileNameExA": 4, "GetModuleFileNameExW": 4,
    "GetProcessImageFileNameA": 3, "GetProcessImageFileNameW": 3,
    "GetSystemDefaultLCID": 0, "GetUserDefaultLCID": 0,
    "GetUserNameExW": 3, "GetWindowTextA": 3, "GetWindowTextW": 3,
    "InternetGetConnectedState": 2, "IsProcessorFeaturePresent": 1,
    "K32GetModuleBaseNameA": 4, "K32GetModuleBaseNameW": 4,
    "NtCreateFile": 11, "NtOpenKey": 3, "NtQueryValueKey": 6,
    "QueryFullProcessImageNameW": 4,
    "RegEnumKeyA": 4, "RegEnumKeyW": 4, "RegEnumKeyExA": 8,
    "RegOpenKeyA": 3, "RegOpenKeyW": 3,
    "Sleep": 1, "SleepEx": 2, "timeGetTime": 0,
}


def _recover_numeric_outparams(
    record: dict,
    trace,
    *,
    module_base: int | None,
    image_base: int,
) -> None:
    """Recover numeric out-parameter fields from the captured buffer bytes.

    A scalar comparison with a memory operand whose address falls inside an
    out-parameter buffer the client captured (`out_bytes`) locates a field the
    sample checked: the offset is `cmp_addr - buffer_pointer`, the width is the
    operand size the client now emits (`mem[addr]/N=...`), and the clean value
    comes from the threshold the same way a return value does. These bind by
    ADDRESS, not call site, because the check runs at a different pc than the
    call that filled the buffer. Only a field wholly within the captured window
    is recovered, so the bounded capture bounds what is recoverable.
    """
    candidates = record.setdefault("candidates", [])
    if not trace.comparisons or not any(c.out_bytes for c in trace.calls):
        return
    csvas = {int(c["call_site_va"], 16) for c in candidates}
    by_key = {
        (int(c["call_site_va"], 16), c.get("parameter_index")): c for c in candidates
    }
    # Index the captured out-parameter buffers by address page ONCE, so each
    # comparison tests only the buffers near its memory operand instead of
    # scanning every call. The old nested scan was O(comparisons x calls)
    # (~1.2e9 on a big numeric trace, 76% of correlation time). A buffer is
    # registered in each page it spans; the arity/ptr filtering and the
    # containment test are unchanged, and buffers keep call-then-arg order within
    # a page, so the binding order is identical to the old scan.
    _PAGE = 12
    buckets: dict[int, list] = {}
    for call in trace.calls:
        for arg_idx, buf in call.out_bytes.items():
            arity = _OUTPARAM_ARITY.get(call.api)
            if arity is not None and arg_idx >= arity:
                # A slot at/beyond the API's real arg count is stack garbage the
                # client over-captured (-nargs=8), not an out-param.
                continue
            ptr = call.args.get(arg_idx)
            if ptr is None:
                continue
            end = ptr + len(buf)
            for page in range(ptr >> _PAGE, (end >> _PAGE) + 1):
                buckets.setdefault(page, []).append((ptr, end, call, arg_idx, buf))
    for comparison in trace.comparisons:
        mem = next(
            (
                o
                for o in comparison.operands
                if o.kind == "mem"
                and o.addr is not None
                and o.value is not None
                and isinstance(o.size, int)
                and 1 <= o.size <= 8
            ),
            None,
        )
        if mem is None:
            continue
        for ptr, end, call, arg_idx, buf in buckets.get(mem.addr >> _PAGE, ()):
            if not (ptr <= mem.addr and mem.addr + mem.size <= end):
                continue
            csva = match_call_site(rebase(call.site, module_base, image_base), csvas)
            if csva is None:
                continue
            key = (csva, arg_idx)
            candidate = by_key.get(key)
            if candidate is None:
                candidate = _new_candidate(csva, call.api, arg_idx, mem.value, None)
                candidate["out_param_offset"] = mem.addr - ptr
                candidate["out_param_width"] = mem.size
                candidates.append(candidate)
                by_key[key] = candidate
            entry = _comparison_entry(comparison, 0.9, "numeric-outparam")
            _fill_return_retarget(candidate, entry, mem.value)


def merge_temporal_comparisons(
    record: dict,
    trace,
    *,
    module_base: int | None = None,
    image_base: int = IMAGE_BASE,
) -> dict:
    """Bind comparisons to the API return that produced the value they test.

    This is what Channel 3 is nominally for: "the comparison operands captured
    *after* an API returns". The proximity join can only ask whether a
    comparison's address sits near a call site, which is a guess about layout.
    With the client's global sequence number the question becomes an observed
    fact -- this comparison executed after that call returned, on that thread,
    before any other traced call -- so it is bound and ranked above proximity.

    Comparisons already found by the proximity pass are upgraded in place rather
    than duplicated: same comparison, better evidence for it.
    """
    timeline = _thread_timeline(trace)
    call_starts = _next_call_seq(trace)
    if not timeline:
        return record

    by_key: dict[tuple[int, int], dict] = {}
    call_site_vas: set[int] = set()
    for candidate in record.get("candidates", []):
        csva = int(candidate["call_site_va"], 16)
        call_site_vas.add(csva)
        by_key[(csva, candidate.get("parameter_index"))] = candidate

    bound = upgraded = 0
    for call in trace.calls:
        if not call.returned:
            continue
        records = timeline.get((call.pid, call.tid))
        if not records:
            continue

        # Stop at the next traced call entered on this thread: past that point
        # the comparisons belong to it.
        limit = None
        for seq in call_starts.get((call.pid, call.tid), []):
            if seq > call.return_seq:
                limit = seq
                break

        following = []
        for r in records:
            if r.seq <= call.return_seq:
                continue
            if limit is not None and r.seq >= limit:
                break
            if r.seq - call.return_seq > TEMPORAL_SEQ_SPAN:
                break
            following.append(r)
        if not following:
            continue

        site = rebase(call.site, module_base, image_base)
        matched = match_call_site(site, call_site_vas)
        if matched is None and site in call_site_vas:
            # A runtime-created candidate (an observed call the static pass never
            # enumerated) sits at the EXACT call site, not 2-7 bytes above it the
            # way an enumerated return address does, so match_call_site -- which
            # only scans below -- never finds it. Without this, a comparison can
            # never bind to an observed-only return candidate, which is most of
            # the environment gates. Temporal adjacency plus _fill_return_retarget's
            # own guard keep this clear of the fabrication a331863 closed.
            matched = site
        if matched is None:
            continue
        # The check is on what the call produced, so it belongs to the
        # return-value candidate; fall back to any candidate at the site.
        candidate = by_key.get((matched, -1))
        if candidate is None:
            candidate = next(
                (c for c in record["candidates"] if int(c["call_site_va"], 16) == matched), None
            )
        if candidate is None:
            continue

        comparisons = candidate.setdefault("comparison_candidates", [])
        # Every entry per key, not one. The key omits the pc, so two different
        # comparison instructions sharing an operator and operand values land on
        # it, and keeping only the last would upgrade one while the other stays
        # "proximity" though it is indistinguishable in every emitted field. A
        # consumer counting corroborating observations would then double-count
        # one observation at two confidences.
        existing: dict[tuple, list[dict]] = {}
        for c in comparisons:
            existing.setdefault(
                (c["comparison_operator"], c["cmp_operand_a"], c["cmp_operand_b"]), []
            ).append(c)
        for r in following:
            # Decay with distance from the return: the first comparison after it
            # is the likeliest consumer of the value. Keyed on sequence distance
            # rather than on position in this list, so confidence does not
            # depend on how many of the intervening records survived the
            # client's bound.
            nearness = 1.0 - ((r.seq - call.return_seq) / TEMPORAL_SEQ_SPAN)
            readability = 0.7 if _unrendered_operand(r) else 1.0
            # Ranked within the temporal band, never out of it: see TEMPORAL_FLOOR.
            confidence = TEMPORAL_FLOOR + (TEMPORAL_BASE_CONFIDENCE - TEMPORAL_FLOOR) * (
                nearness * readability
            )
            entry = _comparison_entry(r, confidence, "temporal")
            key = (entry["comparison_operator"], entry["cmp_operand_a"], entry["cmp_operand_b"])
            priors = existing.get(key)
            if not priors:
                comparisons.append(entry)
                existing[key] = [entry]
                bound += 1
            else:
                # Same comparison the proximity pass already guessed at, now with
                # ordering evidence behind it. Upgrade rather than duplicate, and
                # upgrade every entry on the key so two that are identical in
                # every emitted field cannot disagree about their binding.
                for prior in priors:
                    if (
                        entry["confidence"] > prior["confidence"]
                        or prior.get("binding") != "temporal"
                    ):
                        prior["confidence"] = max(prior["confidence"], entry["confidence"])
                        prior["binding"] = "temporal"
                        upgraded += 1

        # Same deterministic key as the proximity pass.
        comparisons.sort(
            key=lambda c: (
                c["confidence"],
                c.get("hit_count", 1),
                c["cmp_operand_a"] or "",
                c["cmp_operand_b"] or "",
            ),
            reverse=True,
        )
        top = comparisons[0]
        candidate["comparison_operator"] = top["comparison_operator"]
        candidate.setdefault("evidence", {})["cmp_operand_a"] = top["cmp_operand_a"]
        candidate["evidence"]["cmp_operand_b"] = top["cmp_operand_b"]

        if candidate.get("parameter_index") == -1:
            _fill_return_retarget(candidate, top, call.retval)
        elif isinstance(candidate.get("parameter_index"), int) and candidate["parameter_index"] >= 0:
            _fill_outparam_retarget(candidate, comparisons)

    logger.info(
        "correlate: temporal join bound %d comparisons to a traced API return, "
        "upgraded %d the proximity pass had already guessed",
        bound,
        upgraded,
    )
    return record
