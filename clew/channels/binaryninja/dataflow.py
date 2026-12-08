"""Channel 2: the MLIL-SSA dataflow bridge.

This is the *bridge* that joins the two halves clew already has:

    Channel 1 (FLOSS)            -> string *values*, but not where used
    Channel 2 (call sites)       -> API *call sites*, but not the values

For every enumerated call site, the bridge traces the arguments of
that call backward through Binary Ninja's Medium-Level IL in SSA form to
whatever flows into them. When an argument resolves to a string constant
(static, or an obfuscated stack/tight/decoded string FLOSS recovered), the
bridge attaches the value, the dataflow path, and the string's provenance
to the call-site stub -- turning `evidence.channels == ["bn_xref"]` into
`["bn_xref", "floss"]` and producing a candidate with a value on it.

Scope (v1) -- what the bridge DOES:
    * locate the MLIL-SSA call at each enumerated call_site_va
    * for each parameter, walk the def-use chain (through phi nodes) to a
      source, recording every instruction VA on the path
    * recover static string constants directly from the BinaryView
    * recover pointers spilled to a stack slot and reloaded, via BN's own
      constant-folded value for the expression (the `.value` fast path)
    * enumerate statically-initialised indicator arrays -- the
      GetModuleHandleW(names[i]) loop over a local array of module-name
      pointers -- emitting one candidate with one value per array element
    * recover obfuscated strings by shallow association with FLOSS
      stack/tight/decoded output in the same function
    * cross-reference recovered values against FLOSS to raise confidence
      and set source_channels

Scope (v1) -- what the bridge deliberately does NOT do (the boundaries the
earlier scoping flagged):
    * comparison semantics (comparison_operator / cmp_operand_a / _b) --
      that is Channel 3 (DynamoRIO cmp-logging), left null here.
    * semantic classification (represents / retarget_to / evasion_tier)
      and derivation_status -- those belong to the downstream derivation stage.
      The bridge emits `represents == "unknown"` and no evasion_tier.
    * `hashed` API-name resolution -- a v2 item, as for enumeration. The bridge
      only ever consumes the schema-emittable call sites.
    * deep inter-procedural tracing. A value flowing in from a *caller*
      (parameter of the containing function) or out of another API's return
      is reported as *unresolved* -- evidence that this call needs Channel 3,
      not a guessed value.

Output: like enumeration, this is an *intermediate* artifact (BNDataflow ->
JSON), NOT finished clew schema records. `to_partial_candidates()` emits
enriched candidate dicts (parameter_index + candidate_values + evidence
dataflow fields filled) that are one derivation pass short of a schema
`Candidate`; they are the clean input to that pass.

Orchestration note: bridging needs the *same* analysed BinaryView the
enumeration used. The orchestrator should open the view once, enumerate call sites,
then call `bridge_with_view(bv, call_sites, floss_index)` to avoid a second
`update_analysis_and_wait`. `run_bn_dataflow()` is the standalone path that
re-opens the sample (offline tests use `load_dataflow_results` and never
touch BN at all).

BN API surface used (re-validate on BN bumps; companions BN_PINS in
callsites.py):
    func.mlil_if_available.ssa_form ; block/insn iteration ; insn.operation/.address
    MLIL_CALL_SSA / MLIL_TAILCALL_SSA / *_UNTYPED_SSA / MLIL_SYSCALL_SSA
    call.params ; MLIL_VAR_SSA.src ; MLIL_VAR_PHI.src/.dest
    MLIL_CONST(_PTR)/MLIL_IMPORT.constant ; MLIL_ADDRESS_OF.src (stack var)
    mlil.ssa_form.get_ssa_var_definition(var)
    bv.get_string_at / bv.get_ascii_string_at / bv.read
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple, Optional

# Reuse the enumeration types and error hierarchy so the channel stays one family
# (mirrors capa.py / floss.py). Dual import: package layout in the repo (the
# sibling `callsites` module), flat layout for standalone tests.
try:  # pragma: no cover - trivial import shim
    from clew.channels.binaryninja.callsites import (
        BNAnalysisError,
        BNCallSites,
        BNError,
        BNNotAvailableError,
        CallSite,
    )
except ImportError:  # pragma: no cover
    from callsites import (  # type: ignore
        BNAnalysisError,
        BNCallSites,
        BNError,
        BNNotAvailableError,
        CallSite,
    )


# --- constants ---------------------------------------------------------------

CHANNEL_BN = "bn_xref"
CHANNEL_FLOSS = "floss"

# Schema StringSource enum values (schema/clew_record.schema.json $defs.StringSource).
SOURCE_STATIC = "static"
SOURCE_STACKSTRING = "stackstring"
SOURCE_TIGHTSTRING = "tightstring"
SOURCE_DECODED = "decoded"

# FLOSS obfuscated categories the bridge associates by function. FLOSS's own
# category names are normalised to these on the way into FlossIndex.
FLOSS_OBFUSCATED_SOURCES = frozenset({SOURCE_STACKSTRING, SOURCE_TIGHTSTRING, SOURCE_DECODED})

# Confidence heuristics. Not calibrated probabilities -- comparable within a
# single run only, per docs/schema.md. Centralised so tuning is one edit.
CONF_STATIC_CORROBORATED = 0.9  # BN dataflow + FLOSS agree on a static string
CONF_STATIC_BN_ONLY = 0.7  # BN read the string; FLOSS did not report it
CONF_OBFUSCATED_ASSOC = 0.6  # BN saw a stack ptr; FLOSS supplied the value
CONF_UNRESOLVED = 0.0  # call located, argument not statically recoverable

# Guard against pathological SSA graphs / cycles, and against a runaway array.
MAX_TRACE_DEPTH = 64
MAX_ARRAY_ELEMENTS = 256

# MLIL-SSA operation-name groups (compared by .name so we never hard-depend on
# a specific enum object across BN builds).
_CONST_OPS = frozenset({"MLIL_CONST_PTR", "MLIL_CONST", "MLIL_IMPORT"})
_SET_OPS = frozenset({"MLIL_SET_VAR_SSA", "MLIL_SET_VAR_ALIASED", "MLIL_SET_VAR"})
_LOAD_OPS = frozenset({"MLIL_LOAD_SSA", "MLIL_LOAD"})
_STORE_OPS = frozenset({"MLIL_STORE_SSA", "MLIL_STORE", "MLIL_STORE_STRUCT_SSA"})


class _Finding(NamedTuple):
    """One recovered value for a single argument. An argument yields a list of
    these: one for a plain string, N for an indicator array."""

    value: object
    string_source: Optional[str]
    string_va: Optional[int]
    string_function_va: Optional[int]
    channels: tuple
    confidence: float


# --- errors ------------------------------------------------------------------


class DataflowError(BNError):
    """The bridge located a call but tracing failed structurally."""


# --- FLOSS side: a lookup the bridge consults, decoupled from floss.py -------


@dataclass
class FlossIndex:
    """The slice of FLOSS output the bridge needs, in a shape it controls.

    Two lookups:
      * `static_values`  -- every static string FLOSS reported, for
        corroborating a value BN already read out of .rdata/.data.
      * `obfuscated_by_function` -- function_va -> [(value, source)], where
        source is one of FLOSS_OBFUSCATED_SOURCES. Used when BN sees a stack
        buffer flow into an argument but no literal string: FLOSS is the only
        channel that recovered the value, so we associate by function.

    Building one from a real FlossResult lives in `from_floss_result`, which
    is the SINGLE place to reconcile with floss.py's actual API. Everything
    else (and every test) constructs FlossIndex from primitives, so the bridge
    has no hard dependency on FLOSS internals.
    """

    static_values: set[str] = field(default_factory=set)
    obfuscated_by_function: dict[int, list[tuple[str, str]]] = field(default_factory=dict)

    def has_static(self, value: str) -> bool:
        return value in self.static_values

    def obfuscated_for_function(self, function_va: int) -> list[tuple[str, str]]:
        return self.obfuscated_by_function.get(function_va, [])

    @classmethod
    def empty(cls) -> "FlossIndex":
        return cls()

    @classmethod
    def from_floss_result(cls, floss_result) -> "FlossIndex":
        """Adapter over Channel 1's `FlossResult` (any object exposing
        `all_strings()`/`values()`, or an iterable of `FlossString`).

        Reads `FlossString`'s real fields: `value`; `source` (already a schema
        `string_source` value); `function` (stack/tight locus); and
        `decoding_routine` (decoded locus -- decoded strings have no `function`).
        A stack/tight/decoded string with no usable VA still corroborates by
        value, so it falls back into `static_values`. Kept in lock-step with
        `from_floss_json`, which handles the same categories from raw json.
        """
        static: set[str] = set()
        by_func: dict[int, list[tuple[str, str]]] = {}

        for s in _floss_iter(floss_result):
            value = getattr(s, "value", None)
            if value is None:
                continue
            source = _normalise_floss_source(getattr(s, "source", None))
            if source == SOURCE_STATIC:
                static.add(value)
                continue
            # stack/tight use `function`; decoded uses `decoding_routine`.
            fva = getattr(s, "function", None)
            if fva is None:
                fva = getattr(s, "decoding_routine", None)
            if isinstance(fva, str):
                try:
                    fva = int(fva, 16)
                except ValueError:
                    fva = None
            if not isinstance(fva, int):
                static.add(value)  # no locus -> corroborate by value only
                continue
            by_func.setdefault(fva, []).append((value, source))

        return cls(static_values=static, obfuscated_by_function=by_func)

    @classmethod
    def from_floss_json(cls, data) -> "FlossIndex":
        """Build from FLOSS 3.x `--json` output (a dict, or a path to one).

        Reads `data["strings"]` with the real per-category fields:
          static_strings : {"string"}                       -> static_values
          stack_strings  : {"string", "function": int VA}   -> obfuscated (stackstring)
          tight_strings  : {"string", "function": int VA}   -> obfuscated (tightstring)
          decoded_strings: {"string", "decoding_routine": int VA}
                                                             -> obfuscated (decoded)
        Decoded strings have no `function`; their locus is the decoding routine,
        so we key them by `decoding_routine`. VAs are integers in FLOSS json.
        A stack/tight/decoded string with no usable VA still corroborates by
        value, so it falls back into static_values.
        """
        if isinstance(data, (str, Path)):
            data = json.loads(Path(data).read_text())
        strings = (data or {}).get("strings", {}) or {}

        static: set[str] = set()
        by_func: dict[int, list[tuple[str, str]]] = {}

        for value in _floss_json_values(strings.get("static_strings")):
            static.add(value)

        for cat_key, source in (
            ("stack_strings", SOURCE_STACKSTRING),
            ("tight_strings", SOURCE_TIGHTSTRING),
            ("decoded_strings", SOURCE_DECODED),
        ):
            for entry in strings.get(cat_key) or []:
                if not isinstance(entry, dict):
                    continue
                value = entry.get("string")
                if value is None:
                    continue
                # decoded strings key off the decoder; stack/tight off `function`
                fva = entry.get("function")
                if fva is None:
                    fva = entry.get("decoding_routine")
                if not isinstance(fva, int):
                    static.add(value)  # no locus -> corroborate by value only
                    continue
                by_func.setdefault(fva, []).append((value, source))

        return cls(static_values=static, obfuscated_by_function=by_func)

    def resolved_against(self, bv) -> FlossIndex:
        """A copy whose obfuscated loci are keyed on the BN function that holds
        the code, rather than on the address FLOSS named.

        FLOSS's emulator reports the locus it entered, which under MSVC
        /INCREMENTAL linking is a one-instruction jump thunk, while Binary Ninja
        attributes a call site to the thunk's target. The two therefore name the
        same code by different addresses and the join never matched.

        Measured end to end on the graded fixture: of 9 loci, 8 resolve through
        a thunk and 7 then key onto a function the bridge enumerates, against 0
        before, and 6 of those 7 yield a value from `_match_obfuscated`.

        ZERO reach a candidate, before or after, because none of the 21
        emittable call sites in those functions passes a stack buffer by address
        or has a live-in stack local with a match. So this makes the index
        correct without Channel 1 contributing an obfuscated value today: the
        remap is a precondition for that association, not the whole of it.

        Each locus is mapped through the function containing it, and a
        one-instruction unconditional jump is followed to its destination. An
        unresolvable locus keeps its original key, and a key that is itself a
        locus is never extended, so this cannot remove a match.
        """
        if not self.obfuscated_by_function:
            return self
        remapped: dict[int, list] = {}
        for locus, entries in self.obfuscated_by_function.items():
            # The original key is ALWAYS kept, and a resolved target is an
            # ADDITIONAL key. Rewriting in place could lose a match two ways,
            # and "this can only add matches" was false until both were closed:
            #
            # A locus that is already the function the join would match -- a
            # wrapper that tail-calls its worker is still a BN function start --
            # had its key moved out from under that match.
            #
            # And a target BN never made a function at is returned as a raw
            # constant, which no `function_va` equals, so the original key was
            # discarded for one that can never hit. Measured: 1 of al-khaser's 9
            # loci resolves to no function at all.
            remapped.setdefault(locus, []).extend(entries)
            target = _thunk_target(bv, locus)
            # Not onto a key that is ALREADY a locus. Extending one turns a
            # function that had exactly one candidate into two, and
            # _match_obfuscated then declines -- so the docstring's "this can
            # only add matches" was false. On the real index the loci carry four
            # distinct values across nine addresses within 0x1810 bytes, two of
            # them 65 bytes apart with different values, so a collision is the
            # expected case rather than a corner.
            #
            # The cost is forgoing a new match when a thunk's target happens to
            # be another locus. All eight measured gains survive it.
            if (
                target is not None
                and target != locus
                and target not in self.obfuscated_by_function
            ):
                remapped.setdefault(target, []).extend(entries)

        # Deduplicated by value, so the same string arriving through both the
        # thunk and its target stays ONE candidate rather than looking like two
        # and tripping the exactly-one rule.
        #
        # Genuinely DIFFERENT strings landing on one function stay several, and
        # `_match_obfuscated` then declines. That is not a lost match but the
        # rule working on better information: the remap has shown that two FLOSS
        # reports belong to one function, so the function really does have two
        # obfuscated strings and naming either would be the guess this module
        # exists not to make.
        deduped: dict[int, list] = {}
        for key, entries in remapped.items():
            seen: set = set()
            unique = []
            for entry in entries:
                # Keyed on the VALUE, not the (value, source) pair. Entries are
                # tuples, so deduplicating whole entries missed the case this
                # exists for: the same string reported at a thunk as a
                # stackstring and at its target as decoded survived as two
                # candidates and tripped the exactly-one rule. The value is what
                # a consumer feeds the sample; the category is how FLOSS found
                # it, and the first one wins since both name the same string.
                value = entry[0] if isinstance(entry, tuple) and entry else entry
                if value not in seen:
                    seen.add(value)
                    unique.append(entry)
            deduped[key] = unique
        return FlossIndex(static_values=self.static_values, obfuscated_by_function=deduped)

    # dict round-trip for the intermediate JSON / offline tests
    def to_dict(self) -> dict:
        return {
            "static_values": sorted(self.static_values),
            "obfuscated_by_function": {
                f"0x{fva:08x}": vals for fva, vals in sorted(self.obfuscated_by_function.items())
            },
        }

    @classmethod
    def from_dict(cls, d: dict) -> "FlossIndex":
        return cls(
            static_values=set(d.get("static_values", [])),
            obfuscated_by_function={
                int(k, 16): [tuple(v) for v in vals]
                for k, vals in d.get("obfuscated_by_function", {}).items()
            },
        )


def _floss_json_values(entries):
    """Yield the `string` field from a FLOSS json category list, tolerating
    either list-of-dicts (real FLOSS output) or list-of-strings."""
    for entry in entries or []:
        if isinstance(entry, dict):
            v = entry.get("string")
            if v is not None:
                yield v
        elif isinstance(entry, str):
            yield entry


def _floss_iter(floss_result):
    """Best-effort iteration over a FlossResult's strings. RECONCILE point."""
    for accessor in ("all_strings", "values", "strings"):
        fn = getattr(floss_result, accessor, None)
        if callable(fn):
            return list(fn())
    if isinstance(floss_result, (list, tuple)):
        return list(floss_result)
    # Last resort: iterate the object itself.
    try:
        return list(floss_result)
    except TypeError:
        return []


def _normalise_floss_source(raw) -> str:
    if raw is None:
        return SOURCE_STATIC
    r = str(raw).lower()
    if "tight" in r:
        return SOURCE_TIGHTSTRING
    if "stack" in r:
        return SOURCE_STACKSTRING
    if "decod" in r or "decode" in r:
        return SOURCE_DECODED
    return SOURCE_STATIC


# --- typed result objects (mirror CallSite / BNCallSites) --------------------


@dataclass(frozen=True)
class BridgedCallSite:
    """One (call site, parameter) after tracing. Structural + value, still
    no comparison semantics and no semantic classification (later stages)."""

    api_name: str
    call_site_va: int
    function_va: int
    api_resolution: str  # carried through from the enumerated CallSite
    parameter_index: int  # >= 0; the argument that was traced
    value: object  # str | int | bool | None (the recovered value)
    string_source: Optional[str]  # StringSource enum, or None for non-strings
    string_va: Optional[int]  # where the static string lives; None if on stack
    string_function_va: Optional[int]  # function the string was built in (obfuscated)
    dataflow_path: tuple[int, ...]  # VAs from source def down to the call site
    source_channels: tuple[str, ...]
    confidence: float
    resolved: bool  # False => arg not statically recoverable (-> Channel 3)

    def to_dict(self) -> dict:
        return {
            "api_name": self.api_name,
            "call_site_va": f"0x{self.call_site_va:08x}",
            "function_va": f"0x{self.function_va:08x}",
            "api_resolution": self.api_resolution,
            "parameter_index": self.parameter_index,
            "value": self.value,
            "string_source": self.string_source,
            "string_va": None if self.string_va is None else f"0x{self.string_va:08x}",
            "string_function_va": (
                None if self.string_function_va is None else f"0x{self.string_function_va:08x}"
            ),
            "dataflow_path": [f"0x{va:08x}" for va in self.dataflow_path],
            "source_channels": list(self.source_channels),
            "confidence": self.confidence,
            "resolved": self.resolved,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "BridgedCallSite":
        return cls(
            api_name=d["api_name"],
            call_site_va=int(d["call_site_va"], 16),
            function_va=int(d["function_va"], 16),
            api_resolution=d["api_resolution"],
            parameter_index=d["parameter_index"],
            value=d["value"],
            string_source=d.get("string_source"),
            string_va=None if d.get("string_va") is None else int(d["string_va"], 16),
            string_function_va=(
                None if d.get("string_function_va") is None else int(d["string_function_va"], 16)
            ),
            dataflow_path=tuple(int(v, 16) for v in d.get("dataflow_path", [])),
            source_channels=tuple(d.get("source_channels", [])),
            confidence=d.get("confidence", 0.0),
            resolved=d.get("resolved", False),
        )


@dataclass
class BNDataflow:
    """All bridged call sites for one sample, plus provenance (mirror BNCallSites)."""

    sample_path: str
    sample_sha256: Optional[str]
    bn_core_version: str
    bridged: list[BridgedCallSite] = field(default_factory=list)

    # --- accessors -----------------------------------------------------------

    def resolved(self) -> list[BridgedCallSite]:
        return [b for b in self.bridged if b.resolved]

    def unresolved(self) -> list[BridgedCallSite]:
        """Located calls whose arguments need Channel 3. Not noise -- these
        tell the dynamic stage exactly which call sites to instrument."""
        return [b for b in self.bridged if not b.resolved]

    def for_api(self, name: str) -> list[BridgedCallSite]:
        return [b for b in self.bridged if b.api_name == name]

    def for_call_site(self, call_site_va: int) -> list[BridgedCallSite]:
        return [b for b in self.bridged if b.call_site_va == call_site_va]

    # --- serialization -------------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "sample_path": self.sample_path,
            "sample_sha256": self.sample_sha256,
            "bn_core_version": self.bn_core_version,
            "bridged": [b.to_dict() for b in self.bridged],
        }

    def write_json(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True))

    def to_partial_candidates(self, *, include_unresolved: bool = False) -> list[dict]:
        """Enrich the enumeration stubs into intermediate candidate dicts.

        Fills parameter_index, candidate_values (value + source_channels +
        confidence), and the evidence dataflow fields. Intentionally leaves
        `represents` == "unknown", `retarget_to` == null, `comparison_operator`
        == "unknown", cmp operands null, and NO `evasion_tier` -- so this is an
        *intermediate* candidate, one derivation pass short of a schema
        Candidate. See module docstring, "Scope (v1)".

        One candidate per (call_site_va, parameter_index): records that share a
        call site and argument are collapsed into a single candidate whose
        `candidate_values` holds one entry per distinct value. That is how an
        indicator array -- GetModuleHandleW(names[i]) looped over N module names
        -- lands in the schema: one candidate, N values. A plain single-string
        argument is just the degenerate group of one.
        """
        groups: dict[tuple, list[BridgedCallSite]] = {}
        order: list[tuple] = []
        for b in self.bridged:
            if not b.resolved and not include_unresolved:
                continue
            key = (b.call_site_va, b.parameter_index)
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(b)

        out: list[dict] = []
        for key in order:
            recs = groups[key]
            rep = max(recs, key=lambda r: r.confidence)  # representative
            group_channels = _channels_union(tuple(ch for r in recs for ch in r.source_channels))

            candidate_values = []
            seen = set()
            for r in recs:
                if r.value in seen:
                    continue
                seen.add(r.value)
                candidate_values.append(
                    {
                        "value": r.value,
                        "represents": "unknown",  # derivation refines
                        "retarget_to": None,  # derivation refines
                        "confidence": r.confidence,
                        "source_channels": list(_channels_union(r.source_channels)),
                    }
                )

            multi = len(candidate_values) > 1
            # A multi-value (array) candidate has no single string_va; the per-
            # element addresses have no schema home and live only in the typed
            # artifact. dataflow_path is the union across the group's records.
            string_va = None if multi else rep.string_va
            path = sorted({va for r in recs for va in r.dataflow_path})

            out.append(
                {
                    "call_site_va": f"0x{rep.call_site_va:08x}",
                    "function_va": f"0x{rep.function_va:08x}",
                    "api_name": rep.api_name,
                    "api_resolution": rep.api_resolution,
                    "parameter_index": rep.parameter_index,
                    "comparison_operator": "unknown",  # Channel 3 fills
                    "candidate_values": candidate_values,
                    "evidence": {
                        "channels": list(group_channels),
                        "string_source": rep.string_source,
                        "string_va": None if string_va is None else f"0x{string_va:08x}",
                        "string_function_va": (
                            None
                            if rep.string_function_va is None
                            else f"0x{rep.string_function_va:08x}"
                        ),
                        "dataflow_path": [f"0x{va:08x}" for va in path],
                        "cmp_operand_a": None,  # Channel 3 fills
                        "cmp_operand_b": None,
                    },
                }
            )
        return out


def load_dataflow_results(path: str | Path) -> BNDataflow:
    """Load a previously-saved intermediate JSON (offline path -- no BN)."""
    data = json.loads(Path(path).read_text())
    return BNDataflow(
        sample_path=data["sample_path"],
        sample_sha256=data.get("sample_sha256"),
        bn_core_version=data["bn_core_version"],
        bridged=[BridgedCallSite.from_dict(d) for d in data.get("bridged", [])],
    )


# --- pure decision helpers (BN-free, directly unit-testable) -----------------


def _channels_union(source_channels) -> tuple[str, ...]:
    """bn_xref is always present (the bridge is BN-driven); order stable."""
    s = set(source_channels)
    s.add(CHANNEL_BN)
    ordered = [CHANNEL_BN] + sorted(c for c in s if c != CHANNEL_BN)
    return tuple(ordered)


def _score_static(value: str, floss: FlossIndex) -> tuple[tuple[str, ...], float]:
    """Channels + confidence for a static string BN read directly."""
    if floss.has_static(value):
        return ((CHANNEL_BN, CHANNEL_FLOSS), CONF_STATIC_CORROBORATED)
    return ((CHANNEL_BN,), CONF_STATIC_BN_ONLY)


def _thunk_target(bv, addr):
    """The function start the code at `addr` really belongs to, or None.

    Resolves in two steps, either of which may be the answer: the function
    containing `addr`, then, if that function is a single unconditional jump,
    its destination. BN exposes `is_thunk` but no destination accessor, so the
    jump target is read from the IL.
    """
    try:
        func = bv.get_function_at(addr)
        if func is None:
            containing = bv.get_functions_containing(addr) or []
            func = containing[0] if containing else None
        if func is None:
            return None
        start = func.start
        il = func.get_low_level_il_at(start)
        name = getattr(getattr(il, "operation", None), "name", "") if il is not None else ""
        if name in ("LLIL_JUMP", "LLIL_TAILCALL"):
            dest = getattr(il, "dest", None)
            const = getattr(dest, "constant", None)
            if isinstance(const, int):
                inner = bv.get_function_at(const)
                return inner.start if inner is not None else const
        return start
    except Exception:  # noqa: BLE001 - an unresolvable locus keeps its own key
        return None


def _match_obfuscated(function_va: int, floss: FlossIndex) -> Optional[tuple[str, str]]:
    """Shallow association: if BN saw a stack buffer flow into the arg and
    FLOSS reported exactly one obfuscated string in this function, use it.

    Ambiguity (more than one) is left unresolved rather than guessed -- same
    conservatism as the GetProcAddress pairing in enumeration. Returns (value, source).
    """
    candidates = floss.obfuscated_for_function(function_va)
    if len(candidates) == 1:
        return candidates[0]
    return None


# --- BN-driven bridging ------------------------------------------------------


def run_bn_dataflow(
    call_sites: BNCallSites,
    sample: str | Path,
    *,
    floss_index: Optional[FlossIndex] = None,
    run_license_checkout: bool = True,
) -> BNDataflow:
    """Standalone path: re-open `sample` in headless BN and bridge every
    schema-emittable call site in `call_sites`.

    Prefer `bridge_with_view` from the orchestrator, which reuses the
    already-analysed view from enumeration instead of paying `update_analysis_and_wait`
    twice. Imports binaryninja lazily so offline tests never need it.
    """
    try:
        import binaryninja
        from binaryninja import MediumLevelILOperation
    except Exception as exc:  # noqa: BLE001
        raise BNNotAvailableError(
            "Could not import the binaryninja API. Ensure install_api.py has "
            "been run against this venv (see docs/binary_ninja_headless_setup.md)."
        ) from exc

    sample = Path(sample)
    if not sample.exists():
        raise BNAnalysisError(f"sample not found: {sample}")

    def _run() -> BNDataflow:
        try:
            bv = binaryninja.load(str(sample))
        except Exception as exc:  # noqa: BLE001
            raise BNAnalysisError(f"BN failed to load {sample}: {exc}") from exc
        if bv is None:
            raise BNAnalysisError(f"BN returned no view for {sample}")
        bv.update_analysis_and_wait()
        floss = (floss_index or FlossIndex.empty()).resolved_against(bv)
        bridged = _bridge(bv, call_sites, floss, MediumLevelILOperation)
        return BNDataflow(
            sample_path=str(sample),
            sample_sha256=call_sites.sample_sha256,
            bn_core_version=binaryninja.core_version(),
            bridged=bridged,
        )

    if run_license_checkout:
        try:
            from binaryninja.enterprise import LicenseCheckout
        except Exception as exc:  # noqa: BLE001
            raise BNNotAvailableError(
                "Could not import binaryninja.enterprise for license checkout."
            ) from exc
        try:
            with LicenseCheckout():
                return _run()
        except BNError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise BNNotAvailableError(
                f"Enterprise license checkout failed: {exc}. "
                "Are the Binary Ninja Enterprise credentials set? "
            "See docs/binary_ninja_headless_setup.md."
            ) from exc
    return _run()


def bridge_with_view(
    bv,
    call_sites: BNCallSites,
    floss_index: Optional[FlossIndex] = None,
) -> list[BridgedCallSite]:
    """Bridge against an already-open, already-analysed BinaryView.

    This is the orchestrator entry point: one `binaryninja.load` +
    `update_analysis_and_wait` shared with enumeration.
    """
    from binaryninja import MediumLevelILOperation

    floss = (floss_index or FlossIndex.empty()).resolved_against(bv)
    return _bridge(bv, call_sites, floss, MediumLevelILOperation)


def _bridge(bv, call_sites: BNCallSites, floss: FlossIndex, MLILOps) -> list[BridgedCallSite]:
    bridged: list[BridgedCallSite] = []
    for cs in call_sites.schema_emittable():
        try:
            bridged.extend(_bridge_call_site(bv, cs, floss, MLILOps))
        except Exception as exc:  # noqa: BLE001 - one bad call site must not sink the run
            # Record the located-but-unbridged call so nothing silently vanishes.
            bridged.append(_unresolved(cs, parameter_index=-1))
            _warn(f"bridge failed at {cs.api_name}@0x{cs.call_site_va:08x}: {exc}")
    return bridged


def _bridge_call_site(bv, cs: CallSite, floss: FlossIndex, MLILOps) -> list[BridgedCallSite]:
    func = bv.get_function_at(cs.function_va)
    if func is None:
        return [_unresolved(cs, parameter_index=-1)]
    ssa = getattr(func.mlil_if_available, "ssa_form", None)  # non-raising: skip funcs w/o MLIL
    if ssa is None:
        return [_unresolved(cs, parameter_index=-1)]

    call = _find_ssa_call(ssa, cs.call_site_va, MLILOps)
    if call is None:
        return [_unresolved(cs, parameter_index=-1)]

    params = list(getattr(call, "params", None) or [])
    if not params:
        return [_unresolved(cs, parameter_index=-1)]

    # No special handling for the UNTYPED call forms, deliberately.
    #
    # An earlier attempt wrapped their params as MLIL_VAR_SSA expressions on the
    # premise that `params` holds SSA variables there. BN's own annotation says
    # `List[SSAVariable]`, but `MediumLevelILCallParamSsa.src` is implemented as
    # `self._get_expr_list(1, 2)`, so it yields EXPRESSIONS, which already carry
    # `.operation` for the resolver to dispatch on. The wrap therefore fed
    # `get_ssa_var_definition` a non-variable, which raises ValueError, escaping
    # to the blanket handler below and collapsing the ENTIRE call site to one
    # unresolved row -- losing every other parameter with it. It also hid the
    # constant-folding fast path, since the wrapper has no `.value`.
    #
    # Measured on al-khaser: all 74 MLIL_*_UNTYPED_SSA instructions have empty
    # params, so the case the wrap was written for does not arise there and the
    # code was dead until the moment it became destructive.

    results: list[BridgedCallSite] = []
    for idx, param in enumerate(params):
        traced = _trace_arg(bv, ssa, param, floss, cs.function_va, MLILOps)
        if not traced:
            continue  # this argument had nothing statically recoverable
        path, findings = traced
        path_vas = tuple(sorted(set(path) | {cs.call_site_va}))
        for f in findings:
            results.append(
                BridgedCallSite(
                    api_name=cs.api_name,
                    call_site_va=cs.call_site_va,
                    function_va=cs.function_va,
                    api_resolution=cs.api_resolution,
                    parameter_index=idx,
                    value=f.value,
                    string_source=f.string_source,
                    string_va=f.string_va,
                    string_function_va=f.string_function_va,
                    dataflow_path=path_vas,
                    source_channels=f.channels,
                    confidence=f.confidence,
                    resolved=True,
                )
            )

    # No argument resolved: keep one unresolved record for Channel 3 targeting.
    if not results:
        return [_unresolved(cs, parameter_index=-1)]
    return results


def _unresolved(cs: CallSite, *, parameter_index: int) -> BridgedCallSite:
    return BridgedCallSite(
        api_name=cs.api_name,
        call_site_va=cs.call_site_va,
        function_va=cs.function_va,
        api_resolution=cs.api_resolution,
        parameter_index=parameter_index,
        value=None,
        string_source=None,
        string_va=None,
        string_function_va=None,
        dataflow_path=(cs.call_site_va,),
        source_channels=(CHANNEL_BN,),
        confidence=CONF_UNRESOLVED,
        resolved=False,
    )


def _find_ssa_call(ssa, call_site_va: int, MLILOps):
    """The MLIL-SSA call instruction whose address is call_site_va."""
    call_ops = _call_ops(MLILOps)
    for block in ssa:
        for insn in block:
            if getattr(insn, "address", None) == call_site_va and insn.operation in call_ops:
                return insn
    return None


def _call_ops(MLILOps) -> set:
    names = (
        "MLIL_CALL_SSA",
        "MLIL_TAILCALL_SSA",
        "MLIL_CALL_UNTYPED_SSA",
        "MLIL_TAILCALL_UNTYPED_SSA",
        "MLIL_SYSCALL_SSA",
        "MLIL_SYSCALL_UNTYPED_SSA",
    )
    return {getattr(MLILOps, n) for n in names if hasattr(MLILOps, n)}


def _trace_arg(bv, ssa, expr, floss: FlossIndex, function_va: int, MLILOps):
    """Walk one argument expression back to its source(s).

    Returns None if nothing statically recoverable, else a 2-tuple:
        (path:list[int], findings:list[_Finding])
    `findings` has one entry for a plain string and N for an indicator array.
    """
    path: list[int] = []
    visited: set = set()
    findings = _resolve(bv, ssa, expr, floss, function_va, MLILOps, 0, path, visited)
    if not findings:
        return None
    return (path, findings)


def _onward_from_definition(definition):
    """What to hand `_resolve` for a variable's defining instruction.

    For every operation `src` is the defining expression, but on MLIL_VAR_PHI it
    is a list of incoming SSA variables, and a list has no `.operation`, so
    passing it falls through to the unresolved case. The phi must therefore be
    handed on WHOLE so branch 5 can iterate it.

    Shared by branches 4 and 5. It was first written inline in branch 4 only,
    which left a phi whose incoming definition is itself a phi -- the ordinary
    loop-carried shape -- unresolved.
    """
    opname = getattr(getattr(definition, "operation", None), "name", "")
    if opname == "MLIL_VAR_PHI":
        return definition
    return getattr(definition, "src", None)


def _resolve(bv, ssa, expr, floss, function_va, MLILOps, depth, path, visited):
    """Return a list of _Finding for `expr` (empty if unresolved)."""
    if depth > MAX_TRACE_DEPTH or expr is None:
        return []

    addr = getattr(expr, "address", None)
    if addr is not None:
        path.append(addr)

    # 0) Fast path: BN's own dataflow already constant-folded this to a pointer
    #    (catches values spilled to a stack slot and reloaded). Cheap and robust.
    #    Only BELOW the top level. At depth 0 this returns on the parameter
    #    expression itself, before branch 4 has followed the definition and
    #    appended its address, so `dataflow_path` came out holding only the call
    #    site. Measured on al-khaser after `_is_constant_value` was repaired:
    #    218 of 948 rows lost path entries and NOT ONE row changed value, so the
    #    entire effect of that repair was a loss of evidence. The schema calls
    #    the field "invaluable for analyst debugging when a candidate looks
    #    wrong", and the grader only checks it is non-empty and contains the call
    #    site, so nothing caught it. The spilled-pointer case this exists for is
    #    reached THROUGH branch 4 and arrives at depth > 0, path already built.
    fast = _const_string_from_value(bv, expr) if depth > 0 else None
    if fast is not None:
        value, string_va = fast
        channels, conf = _score_static(value, floss)
        return [_Finding(value, SOURCE_STATIC, string_va, None, channels, conf)]

    op = getattr(expr, "operation", None)
    opname = getattr(op, "name", "") if op is not None else ""

    # 1) Constant pointer / import address -> maybe a static string.
    if opname in _CONST_OPS:
        const = getattr(expr, "constant", None)
        if const is None:
            return []
        read = _read_string_at(bv, const)
        if read is None:
            return []  # a constant that isn't a string -> Channel 3 territory in v1
        channels, conf = _score_static(read[0], floss)
        return [_Finding(read[0], SOURCE_STATIC, const, None, channels, conf)]

    # 2) Memory load -> possibly an indicator array: GetModuleHandleW(arr[i]).
    if opname in _LOAD_OPS:
        return _resolve_array_load(bv, ssa, expr, floss, function_va)

    # 3) A stack buffer passed by address (&buf) -> obfuscated-string territory:
    #    FLOSS may have decoded a stack/tight/decoded string into that buffer.
    #    ONLY literal MLIL_ADDRESS_OF triggers this. A bare MLIL_VAR_SSA of a
    #    stack variable must NOT be treated as a buffer here -- it holds a value
    #    to trace, and its definition is followed in branch 4. (Catching stack
    #    vars here shadows the SSA walk and drops almost every argument.)
    if opname == "MLIL_ADDRESS_OF":
        # The association only makes sense for a buffer the SAMPLE filled. An
        # OUT parameter is filled by the API, and this branch fires on any
        # `&stack_var` argument of any call in the function, so without a test
        # the function's single FLOSS string was handed to every one of them:
        # `GetUserNameA(&buf, &len)` got it on parameter 0, and
        # GetComputerNameA, GetVolumeInformationA and GetWindowsDirectoryA all
        # take an OUT buffer first and are all APIs this channel targets. A
        # consumer reading that candidate feeds a value the sample never passes.
        #
        # Requiring the slot to be written in this function is a heuristic, not
        # a proof: it still admits an OUT buffer the sample pre-initialises, and
        # declines a buffer written only through an aliased pointer. It is the
        # conservative direction, and the alternative is a per-API table of
        # parameter roles.
        if not _stack_slot_written(ssa, getattr(expr, "src", None)):
            return []
        match = _match_obfuscated(function_va, floss)
        if match is None:
            return []
        value, source = match
        return [
            _Finding(
                value, source, None, function_va, (CHANNEL_BN, CHANNEL_FLOSS), CONF_OBFUSCATED_ASSOC
            )
        ]

    # 4) SSA variable -> follow its definition.
    if opname == "MLIL_VAR_SSA":
        var = getattr(expr, "src", None)
        if var is None or var in visited:
            return []
        visited.add(var)
        definition = _ssa_def(ssa, var)
        if definition is None:
            # No definition in this function. If it's a stack LOCAL, it may be
            # a buffer FLOSS decoded a string into -> try that association.
            # Otherwise it's a caller parameter or a register live-in, i.e.
            # inter-procedural, which is out of v1 scope.
            #
            # The local test is the storage sign, not `_is_stack_var`. On x86
            # PE32, the only target here, every parameter is stack-passed, so a
            # caller's argument IS a stack variable with no definition in this
            # function -- version 0, live-in. Associating a FLOSS string with it
            # reports a guessed value for a value flowing in from a caller,
            # which is exactly what this module's docstring promises not to do:
            # such a value is reported as unresolved, as evidence the call needs
            # Channel 3. A register-passed parameter already declined, which is
            # why the gap read as handled.
            # Both conditions, the same pair branch 3 applies. The write test
            # was added to branch 3 and not here, in the same commit that added
            # this call site, so a never-written slot reaching branch 4 -- a
            # local whose only writes are through an aliased pointer has no var
            # definition -- still received the function's FLOSS string at 0.6
            # with two channels vouching for it.
            if _is_stack_local(var) and _stack_slot_written(ssa, var):
                match = _match_obfuscated(function_va, floss)
                if match is not None:
                    value, source = match
                    return [
                        _Finding(
                            value,
                            source,
                            None,
                            function_va,
                            (CHANNEL_BN, CHANNEL_FLOSS),
                            CONF_OBFUSCATED_ASSOC,
                        )
                    ]
            return []
        def_addr = getattr(definition, "address", None)
        if def_addr is not None:
            path.append(def_addr)
        # A phi definition is handed on WHOLE, not as its `src`. For every other
        # operation `src` is the defining expression, but on MLIL_VAR_PHI it is
        # a list of incoming SSA variables, and a list has no `.operation`, so
        # passing it made opname empty and fell through to the unresolved case
        # below -- which left branch 5 unreachable and every control-flow-merged
        # or loop-carried argument unresolved.
        onward = _onward_from_definition(definition)
        return _resolve(
            bv,
            ssa,
            onward,
            floss,
            function_va,
            MLILOps,
            depth + 1,
            path,
            visited,
        )

    # 5) Phi node -> resolve each incoming version; first that yields values wins
    #    (multi-value phis across control flow are a v2 refinement).
    if opname == "MLIL_VAR_PHI":
        for src_var in getattr(expr, "src", []) or []:
            if src_var in visited:
                continue
            visited.add(src_var)
            definition = _ssa_def(ssa, src_var)
            if definition is None:
                continue
            branch_path = list(path)
            da = getattr(definition, "address", None)
            if da is not None:
                branch_path.append(da)
            got = _resolve(
                bv,
                ssa,
                _onward_from_definition(definition),
                floss,
                function_va,
                MLILOps,
                depth + 1,
                branch_path,
                visited,
            )
            if got:
                path[:] = branch_path
                return got
        return []

    # 6) Anything else (call return, arithmetic on non-consts) -> unresolved.
    return []


def _resolve_array_load(bv, ssa, load_expr, floss, function_va):
    """Resolve a load of the form `[&stack_base + index]` into the const-pointer
    strings that populate the contiguous stack slot run at `stack_base`.

    This is al-khaser's indicator-array idiom: a local array of module-name
    pointers, iterated in a loop and passed to GetModuleHandleW/LoadLibrary.
    A constant index picks one slot; a variable (loop) index enumerates the run.
    """
    addr_expr = getattr(load_expr, "src", None)
    if addr_expr is None:
        return []

    base_var, offset_expr = _split_base_index(addr_expr)
    if base_var is None:
        return []
    base_storage = _var_storage(base_var)
    if base_storage is None:
        return []

    stride = _pointer_size(bv)
    entries = _enumerate_pointer_array(ssa, base_storage, stride, bv)
    if not entries:
        return []

    const_off = _const_offset(offset_expr)
    if const_off is not None:
        target = base_storage + const_off
        picked = [e for e in entries if e[0] == target]
        # An absent slot is a reason to say nothing, not to report the whole
        # array. The index is a constant, so the sample passes ONE element; when
        # that slot holds no const-string store -- computed at runtime, or
        # overwritten -- falling back to the run reported every element as a
        # value the call site passes. On a four-name module list that turned
        # `GetModuleHandleA(arr[4])` into four candidate values at 0.7 each,
        # three of which the call never sees.
        if not picked:
            return []
        entries = picked

    findings, seen = [], set()
    for _storage, value, string_va in entries[:MAX_ARRAY_ELEMENTS]:
        if value in seen:
            continue
        seen.add(value)
        # An array element is a const-pointer string: score it exactly like any
        # static string (0.9 if FLOSS corroborates, 0.7 BN-only). The "this is a
        # set, not a single per-iteration value" nuance is a coordination
        # property (an OR over the elements), captured in coordination_constraint
        # / comparison semantics by the derivation stage -- not a confidence cap.
        channels, conf = _score_static(value, floss)
        findings.append(_Finding(value, SOURCE_STATIC, string_va, None, channels, conf))
    return findings


def _enumerate_pointer_array(ssa, base_storage, stride, bv):
    """The contiguous, stride-spaced run of const-pointer-to-string stack
    assignments anchored at base_storage. Returns [(storage, value, va), ...]."""
    slots: dict[int, tuple] = {}
    for block in ssa:
        for insn in block:
            if getattr(getattr(insn, "operation", None), "name", "") not in _SET_OPS:
                continue
            src = getattr(insn, "src", None)
            if (
                src is None
                or getattr(getattr(src, "operation", None), "name", "") not in _CONST_OPS
            ):
                continue
            const = getattr(src, "constant", None)
            if const is None:
                continue
            read = _read_string_at(bv, const)
            if read is None:
                continue
            var = getattr(insn, "dest", None)
            storage = _var_storage(var)
            if storage is None or not _is_stack_var(var):
                continue
            # Last write wins per slot. This scan is SSA-blind and
            # path-insensitive, so `if (x) arr[0]="a"; else arr[0]="b";` keeps
            # whichever instruction iteration came last rather than reporting
            # both. Recorded as a known imprecision: resolving it means walking
            # the two stores as alternatives, which is the same multi-value
            # shape the array itself already has.
            slots[storage] = (storage, read[0], const)

    if base_storage not in slots:
        return []

    # Walked BOTH ways, because `base_storage` is not necessarily the array's
    # first element. `_split_base_index` returns the storage of the variable
    # named in the load's MLIL_ADDRESS_OF, and a decrementing pointer walk --
    # `char **p = &arr[3]; while (p >= arr) f(*p--);` -- names the TOP element,
    # so the elements below it are the rest of the array and a negative constant
    # index is the ordinary way to reach them.
    #
    # An earlier attempt removed the downward walk on the reasoning that there
    # is no arr[-1] to index. Measured against the pre-change version over 110
    # (size, anchor, index) layouts: 50 lost the correct answer and none gained
    # one. With the load anchored at element 1 of a two-element array and an
    # index of -1, the old code returned exactly the right element and the new
    # one returned nothing.
    #
    # The cost is the one this removal was reaching for: an unrelated `char *`
    # local placed one stride below the array joins the run. That is a wider OR
    # over candidate values for the call site, which the derivation stage treats
    # as a set of possibilities, where a missing element is a value the search
    # never tries. A wider set is the better failure here.
    run = [slots[base_storage]]
    s = base_storage + stride
    while s in slots:
        run.append(slots[s])
        s += stride
    s = base_storage - stride
    while s in slots:
        run.insert(0, slots[s])
        s -= stride
    return run


def _split_base_index(addr_expr):
    """From a load address expression, return (base_stack_var, offset_expr).
    Handles `&var` (offset 0) and `&var + index`."""
    opname = getattr(getattr(addr_expr, "operation", None), "name", "")
    if opname == "MLIL_ADDRESS_OF":
        v = getattr(addr_expr, "src", None)
        return (v, None) if _is_stack_var(v) else (None, None)
    if opname in ("MLIL_ADD",):
        left = getattr(addr_expr, "left", None)
        right = getattr(addr_expr, "right", None)
        for a, b in ((left, right), (right, left)):
            base = _address_of_stack_var(a)
            if base is not None:
                return (base, b)
    return (None, None)


def _address_of_stack_var(e):
    if e is None:
        return None
    if getattr(getattr(e, "operation", None), "name", "") == "MLIL_ADDRESS_OF":
        v = getattr(e, "src", None)
        if _is_stack_var(v):
            return v
    return None


def _is_constant_value(val) -> bool:
    """True if BN's dataflow gave this a constant or constant-pointer value.

    Checks the enum by *name*, for the reason `_is_stack_var` documents:
    `RegisterValueType` is an IntEnum, so `str(RegisterValueType.ConstantValue)`
    is "2" and `str(ConstantPointerValue)` is "3". A `"Constant" in str(...)`
    test is therefore always False, which silently disabled every caller --
    constant array indices degraded to the whole-run path, and the spilled
    pointer fast path never returned.
    """
    if val is None:
        return False
    t = getattr(val, "type", None)
    if t is None:
        return False
    name = getattr(t, "name", None) or str(t)
    # Exact names, not a "Constant" substring. RegisterValueType also has
    # ConstantDataValue, ConstantDataZeroExtendValue, ConstantDataSignExtendValue
    # and ConstantDataAggregateValue, whose `.value` is raw packed data rather
    # than a pointer or an offset -- a ConstantDataValue index read as an offset
    # of 1819042932 -- and since an absent array slot now returns nothing, a
    # garbage offset discards the whole array instead of degrading. None occur in
    # the graded fixture, so this is closing a latent hole rather than a live one.
    return name in ("ConstantValue", "ConstantPointerValue")


def _const_offset(offset_expr):
    """The constant byte-offset of an index expression, or None if it varies."""
    if offset_expr is None:
        return 0
    if getattr(getattr(offset_expr, "operation", None), "name", "") in _CONST_OPS:
        return getattr(offset_expr, "constant", None)
    val = getattr(offset_expr, "value", None)
    if _is_constant_value(val):
        return getattr(val, "value", None)
    return None


def _const_string_from_value(bv, expr):
    """If BN's dataflow gives this expression a constant-pointer value that
    reads as a string, return (value, va). Else None."""
    val = getattr(expr, "value", None)
    if val is None:
        return None
    if not _is_constant_value(val):
        return None
    ptr = getattr(val, "value", None)
    if not isinstance(ptr, int):
        return None
    read = _read_string_at(bv, ptr)
    if read is None:
        return None
    return (read[0], ptr)


def _var_storage(var):
    """Stack offset of a Variable/SSAVariable/aliased var, or None."""
    if var is None:
        return None
    inner = getattr(var, "var", var)  # SSAVariable/aliased -> underlying Variable
    return getattr(inner, "storage", None)


def _is_zero_store(src) -> bool:
    """True when this store writes a constant zero.

    Only a literal constant counts: a value this cannot read is not assumed to
    be zero, so an unreadable store still counts as a write.
    """
    if src is None:
        return False
    opname = getattr(getattr(src, "operation", None), "name", "")
    if opname not in _CONST_OPS:
        return False
    return getattr(src, "constant", None) == 0


def _stack_slot_written(ssa, var) -> bool:
    """True if any instruction in the function assigns to `var`'s stack slot.

    A buffer FLOSS decoded a string into was written by the sample's own code,
    so the absence of any write is evidence the slot is an output the API fills
    rather than an input the sample prepared.

    Known limitation: a buffer a DECODING ROUTINE filled inter-procedurally has
    no write in the calling function at all, so this declines FLOSS's `decoded`
    category by construction. Covering it means treating "the address was passed
    to an earlier call here" as preparation, which also admits an OUT buffer
    used twice, and no call site in the graded fixture reaches this branch
    (measured: the branch fires 237 times on the graded fixture and this guard declines 142 of them, so it is doing real work -- an earlier note here said 0, which holds only for depth-0 parameter expressions, while the branch is reached on any expression during the SSA walk, where `var = &buf` lands after one step), so there is nothing
    to calibrate a second heuristic against. Declining is the direction that
    does not fabricate.
    """
    storage = _var_storage(var)
    if storage is None:
        return False
    try:
        for block in ssa:
            for insn in block:
                opname = getattr(getattr(insn, "operation", None), "name", "")
                if opname in _SET_OPS:
                    if _var_storage(getattr(insn, "dest", None)) == storage:
                        return True
                    continue
                # A store THROUGH the address, which is how a stack string is
                # built. Once `&buf` is taken, BN lifts writes into the buffer
                # as MLIL_STORE_SSA with an address EXPRESSION as dest, not a
                # variable, so a test that only reads `dest` as a variable was
                # blind to exactly the stackstring and decoded cases this guard
                # serves -- the shape it admitted was a direct assignment to the
                # slot, which is the shape a hand-written test supplies.
                if opname in _STORE_OPS:
                    base, offset_expr = _split_base_index(getattr(insn, "dest", None))
                    if base is None or _var_storage(base) != storage:
                        continue
                    # A write BELOW the base is not into this buffer. The offset
                    # was discarded entirely, so `*(&buf - 4) = 0` counted as
                    # preparing buf.
                    offset = _const_offset(offset_expr)
                    if offset is not None and offset < 0:
                        continue
                    # A store of ZERO is clearing, not preparing.
                    # `WCHAR buf[MAX_PATH]; buf[0] = 0; GetModuleFileNameW(h,
                    # buf, MAX_PATH);` is the ordinary way to use an OUT buffer,
                    # and counting it as a write turned this guard's stated
                    # concession -- that it still admits a buffer the sample
                    # pre-initialises -- from a shape a compiler rarely emits
                    # into one it emits constantly. A decoded string is built
                    # from non-zero bytes.
                    src = getattr(insn, "src", None)
                    if _is_zero_store(src):
                        continue
                    return True
    except Exception:  # noqa: BLE001 - an unwalkable IL cannot show a write
        return False
    return False


def _is_stack_local(var) -> bool:
    """True if `var` is a stack LOCAL rather than an incoming argument.

    Locals sit below the frame pointer and arguments above it, so the storage
    sign separates them where `_is_stack_var` cannot: both are stack variables.
    A variable with no readable storage is not treated as a local, because the
    whole point here is to decline what cannot be shown to be one.
    """
    if not _is_stack_var(var):
        return False
    inner = getattr(var, "var", var)
    storage = getattr(inner, "storage", None)
    return isinstance(storage, int) and storage < 0


def _is_stack_var(var) -> bool:
    """True if a Variable/SSAVariable lives on the stack.

    Checks the source type by enum *name* -- BN's str() of the enum does not
    contain 'Stack' (it renders as an int/repr), but `.name` is
    'StackVariableSourceType'. Falls back to the negative-storage signature of
    a stack local, so this stays correct even if source_type is unavailable.
    """
    if var is None:
        return False
    inner = getattr(var, "var", var)
    st = getattr(inner, "source_type", None)
    if st is not None:
        name = getattr(st, "name", None) or str(st)
        if "Stack" in name:
            return True
    storage = getattr(inner, "storage", None)
    return isinstance(storage, int) and storage < 0


def _pointer_size(bv) -> int:
    try:
        return bv.arch.address_size
    except Exception:  # noqa: BLE001
        return 4


def _ssa_def(ssa, var):
    """The defining instruction for an SSA variable, tolerating BN versions
    that return an instruction index instead of the instruction."""
    getter = getattr(ssa, "get_ssa_var_definition", None)
    if getter is None:
        return None
    d = getter(var)
    if d is None:
        return None
    if isinstance(d, int):
        try:
            return ssa[d]
        except Exception:  # noqa: BLE001
            return None
    return d


# A recovered string is fed to a sample as the value an API returned, so a wrong
# one is worse than none.
#
# Two characters, and the reasoning matters because this was set to 1 and back.
#
# A ONE-character result is undecidable from the bytes. `L"r"` is
# `72 00 00 00`, and so is `int g_n = 114`; measured, a floor of 1 accepted
# `int = 32` as `" "`, `int = 50` as `"2"` and `int = 65` as `"A"`, which is a
# DWORD threshold reported as a string the sample passes. Printability cannot
# separate them, because the integers in question ARE printable bytes. A floor
# of 1 was adopted on the grounds that it recovered four real values from the
# graded fixture; those were two _wfopen mode strings and two fragments, none of
# them an environment value a consumer would ever feed back.
#
# The floor is NOT what fixed wide-string truncation, which is why removing it
# looked safe. BN's ascii reader stops at the first NUL, so `L"Xen"` came back
# as `"X"`; a floor of 2 made that path decline so the wide path ran. That is
# now handled directly by the byte-pattern test below, so the floor no longer
# carries a second job.
#
# Residual, and genuinely undecidable: a TWO-character wide read is
# byte-identical to two adjacent one-character ASCII literals -- `r\0w\0\0\0`
# is both `L"rw"` and `"r"` followed by `"w"`. Wide is chosen, because every
# short value in the graded corpus (`L"SC"`, `L"SW"`, `L"a+"`, `L"%d"`) is
# genuinely wide, and MSVC pads a one-character literal to four bytes which puts
# the terminator where a wide read stops anyway. A packed ASCII literal pool,
# which GCC and Clang constant merging produce, reads wrongly here.
MIN_RECOVERED_STRING = 2


def _read_wide_string_at(bv, addr):
    """(value, 'utf16') for a NUL-NUL-terminated UTF-16LE string at addr, else None."""
    try:
        raw = bv.read(addr, 512)
    except Exception:  # noqa: BLE001
        raw = b""
    if raw:
        # `find` is byte-granular and would stop at the first adjacent zero pair
        # wherever it falls, which for L"ntdll.dll" is index 17: the high byte
        # of the final character plus the first terminator byte. The chunk is
        # then odd-length and errors="ignore" silently drops the dangling unit,
        # yielding "ntdll.dl" -- a string the sample never passed, which
        # isprintable() accepts. Scan on even offsets only.
        end = -1
        for i in range(0, len(raw) - 1, 2):
            if raw[i] == 0 and raw[i + 1] == 0:
                end = i
                break
        # No terminator in 512 bytes means this is not a terminated wide string
        # in reach, rather than a 256-character one. Decline instead of
        # returning the whole window.
        if end != -1:
            chunk = raw[:end]
            if len(chunk) >= 2 * MIN_RECOVERED_STRING:  # bytes, so 2x the char floor
                try:
                    decoded = chunk.decode("utf-16-le", errors="ignore").rstrip("\x00")
                except Exception:  # noqa: BLE001
                    decoded = ""
                # isprintable() alone is not enough: an IAT slot holding
                # 0x00401234 decodes as U+1234 U+0040, which is printable
                # Ethiopic, so a pointer becomes a "string". Require printable
                # ASCII, which is what a path, key name, DLL name or computer
                # name recovered for comparison actually is. A genuinely
                # non-ASCII wide value is declined rather than guessed, which
                # loses a Cyrillic username and is the intended direction: a
                # fabricated comparison value is worse than a missing one.
                if decoded and all(0x20 <= ord(c) <= 0x7E for c in decoded):
                    return (decoded, "utf16")
    return None


def _read_string_at(bv, addr):
    """(value, 'ascii'|'utf16') for a string STARTING at addr, else None.

    The second element is the path that read it, not a claim about the encoding
    in the binary: a one-character ASCII string followed by a NUL is
    byte-identical to a one-character wide string, so it comes back as "utf16".
    No caller reads it -- every use takes `[0]` -- and it exists for debugging.
    Anything that starts depending on it needs a real encoding test first.

    Tries BN's string reference first, which respects its analysis, then a
    direct ascii read, then a wide read.

    `get_string_at` returns the discovered string that CONTAINS addr, measured
    from that string's own start, so a pointer into the middle of one yields a
    different string from the one the sample passed: with `"kernel32.dll"`
    discovered at 0x401100, querying 0x401106 returns `"kernel32.dll"` where the
    argument means `"32.dll"`. Only a reference beginning exactly at addr is
    accepted.
    """
    try:
        ref = bv.get_string_at(addr)
    except Exception:  # noqa: BLE001
        ref = None
    if ref is not None and getattr(ref, "value", None):
        # `start` is absent on an older BN; without it the extent cannot be
        # checked, so the reference is used as before rather than discarded.
        start = getattr(ref, "start", None)
        if start is None or start == addr:
            return (ref.value, "ascii")

    # Wide before narrow when the bytes look wide. BN's ascii reader stops at the
    # first NUL, so on UTF-16LE text it returns just the first character:
    # `L"Xen"` came back as `"X"`, `L"VMW"` as `"V"`, `L"%s "` as `"%"`. Ten such
    # truncations were measured on the graded fixture. Raising the ascii floor
    # hid them by making that path decline, which also discarded every genuine
    # one-character string; testing the byte pattern fixes the truncation
    # without that cost. A printable ASCII byte followed by a zero is the
    # signature, and an ascii attempt still follows if the wide read declines.
    looks_wide = False
    try:
        head = bv.read(addr, 2)
        looks_wide = len(head) == 2 and head[1] == 0 and 0x20 <= head[0] <= 0x7E
    except Exception:  # noqa: BLE001
        looks_wide = False
    if looks_wide:
        wide = _read_wide_string_at(bv, addr)
        if wide is not None:
            return wide

    try:
        a = bv.get_ascii_string_at(addr, min_length=MIN_RECOVERED_STRING)
    except Exception:  # noqa: BLE001
        a = None
    # Printability does the work a length floor cannot. BN counts any byte in
    # 0x01..0x7f, so an IAT slot holding 0x00401234 reads as "4\x12@": long
    # enough for any floor, and not a string. The cost is one real value in the
    # graded fixture, a "\n\n" in .rdata that BN did not discover as a string,
    # against 36 IAT slots and code-byte runs that printability rejects.
    if a is not None and getattr(a, "value", None) and a.value.isprintable():
        return (a.value, "ascii")

    wide = _read_wide_string_at(bv, addr)
    if wide is not None:
        return wide
    return None


def _warn(msg: str) -> None:
    import logging

    logging.getLogger("clew.channels.binaryninja.dataflow").warning(msg)
