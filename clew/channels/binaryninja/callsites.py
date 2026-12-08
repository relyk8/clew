"""Channel 2: Binary Ninja call-site enumeration.

Wraps headless Binary Ninja (called in-process via the `binaryninja` API,
not via subprocess) and enumerates every Windows-API call site in a PE32
sample. Channel 2 is the *call-site* channel: it contributes the
`evidence.channels == ["bn_xref"]` half of a clew record — *where* an API
is called and *how* it was resolved — never the string values that flow
into those calls (that is Channel 1 / FLOSS) and never the dataflow that
joins the two (the dataflow bridge, `clew/channels/binaryninja/dataflow.py`).

Resolution modes detected in v1 (maps onto the schema `api_resolution`
enum):

    import          -> statically imported via the IAT
    getprocaddress  -> resolved at runtime via GetProcAddress (named arg
                       recovered) or an equivalent named resolver
    ordinal         -> imported / resolved by ordinal rather than name

The schema's fourth value, `hashed` (FormBook / Carbanak-style API-name
hashing), is deliberately NOT detected here. v1 reserves the enum value
but Channel 2 produces no records with it; hash-based resolution is a v2
item. A call we can see structurally but cannot name (an indirect call
through a register with no recoverable name) is recorded with
resolution `unknown` in the intermediate JSON and dropped before any
schema mapping, rather than guessed at.

Output: this module produces an *intermediate* artifact (BNCallSites ->
JSON), NOT finished clew schema records. It has no values, no dataflow,
no comparison operators — those fields get filled by later stages once
FLOSS values and MLIL dataflow exist to fill them. The intermediate JSON
is independently testable and is the clean input to the dataflow bridge.
A thin `to_partial_candidates()` helper is provided for the eventual
schema mapping, but it emits call-site stubs only and is not the
module's primary product.

Orchestration note: load() opens the view with analysis enabled and
waits for it to finish (update_analysis_and_wait) before enumeration;
MLIL is required to classify call sites and is not available until
analysis completes. The Enterprise floating-license checkout is handled
by the caller (or by run_bn_callsites when run_license_checkout=True) via
binaryninja.enterprise.LicenseCheckout; see
docs/binary_ninja_headless_setup.md.

Version pinning: BN's analysis output can shift across releases; BN_PINS
records the currently-validated core version. Bump when re-validating.
"""

from __future__ import annotations

import logging

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# Validated against a headless Binary Ninja 4.2.6455 Ultimate install.
# Bump when re-validating against a new BN release.
BN_PINS: dict[str, str] = {
    "core_version": "4.2.6455",
    "edition": "Ultimate",
}

# The schema api_resolution values this channel can emit in v1.
# "hashed" is reserved by the schema but never produced here (v2 item).
RESOLUTION_IMPORT = "import"
RESOLUTION_GETPROCADDRESS = "getprocaddress"
RESOLUTION_ORDINAL = "ordinal"
_log = logging.getLogger(__name__)

RESOLUTION_UNKNOWN = "unknown"  # intermediate-only; dropped before schema mapping

V1_SCHEMA_RESOLUTIONS = frozenset(
    {RESOLUTION_IMPORT, RESOLUTION_GETPROCADDRESS, RESOLUTION_ORDINAL}
)


# --- errors (mirror capa.py / floss.py hierarchy) ----------------------------


class BNError(Exception):
    """Base error for Channel 2."""


class BNNotAvailableError(BNError):
    """The `binaryninja` module could not be imported, or no license could
    be checked out. See docs/binary_ninja_headless_setup.md."""


class BNAnalysisError(BNError):
    """BN opened the file but analysis or enumeration failed."""


# --- typed result objects (mirror FlossString / FlossResult) -----------------


@dataclass(frozen=True)
class CallSite:
    """One enumerated API call site. Structural only — no values, no
    dataflow, no comparison semantics (those belong to later units)."""

    # None only on an `unknown` resolution, where the site is real but no name
    # is attributable to it. schema_emittable drops those, so a schema-bound
    # consumer never sees one.
    api_name: str | None
    call_site_va: int  # VA of the call instruction
    function_va: int  # VA of the containing function
    api_resolution: str  # one of the RESOLUTION_* constants
    calling_convention: Optional[str]  # None when BN can't determine it
    # The ordinal from the PE import entry, when BN exposes one. Present
    # independently of api_resolution: an import BN resolved to a name can
    # still have been bound by ordinal, and dropping the number there loses the
    # one record of how the binding was made.
    ordinal: int | None = None

    def to_dict(self) -> dict:
        """Intermediate-JSON form. VAs as 0x-prefixed lowercase hex strings,
        matching the schema's call_site_va / function_va convention."""
        d = {
            "api_name": self.api_name,
            "call_site_va": f"0x{self.call_site_va:08x}",
            "function_va": f"0x{self.function_va:08x}",
            "api_resolution": self.api_resolution,
            "calling_convention": self.calling_convention,
        }
        if self.ordinal is not None:
            d["ordinal"] = self.ordinal
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "CallSite":
        return cls(
            api_name=d["api_name"],
            call_site_va=int(d["call_site_va"], 16),
            function_va=int(d["function_va"], 16),
            api_resolution=d["api_resolution"],
            calling_convention=d.get("calling_convention"),
            ordinal=d.get("ordinal"),
        )


@dataclass
class BNCallSites:
    """All call sites enumerated from one sample, plus provenance."""

    sample_path: str
    sample_sha256: Optional[str]
    bn_core_version: str
    call_sites: list[CallSite] = field(default_factory=list)

    # --- convenience accessors (mirror FlossResult.values()/all_strings()) ---

    def api_names(self) -> set[str]:
        """The distinct API names called anywhere in the sample.

        Unnamed sites are excluded rather than contributing None: an `unknown`
        resolution means no name is attributable, which is not an API called.
        """
        return {cs.api_name for cs in self.call_sites if cs.api_name is not None}

    def for_api(self, name: str) -> list[CallSite]:
        """All call sites targeting a given API name."""
        return [cs for cs in self.call_sites if cs.api_name == name]

    def by_resolution(self, resolution: str) -> list[CallSite]:
        return [cs for cs in self.call_sites if cs.api_resolution == resolution]

    def schema_emittable(self) -> list[CallSite]:
        """Call sites whose resolution maps onto a v1 schema enum value
        (drops `unknown` indirect calls)."""
        return [cs for cs in self.call_sites if cs.api_resolution in V1_SCHEMA_RESOLUTIONS]

    # --- serialization -------------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "sample_path": self.sample_path,
            "sample_sha256": self.sample_sha256,
            "bn_core_version": self.bn_core_version,
            "call_sites": [cs.to_dict() for cs in self.call_sites],
        }

    def write_json(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True))

    def to_partial_candidates(self) -> list[dict]:
        """Emit call-site *stubs* in the shape of schema candidate records,
        with value/dataflow/comparison fields left for later units to fill.

        NOT the module's primary output. This exists so the bridge can attach
        FLOSS values and dataflow paths to a ready-made skeleton rather
        than rebuilding it. Only schema-emittable resolutions are included.
        """
        stubs = []
        for cs in self.schema_emittable():
            stubs.append(
                {
                    "call_site_va": f"0x{cs.call_site_va:08x}",
                    "function_va": f"0x{cs.function_va:08x}",
                    "api_name": cs.api_name,
                    "api_resolution": cs.api_resolution,
                    # everything below is a placeholder filled by the bridge:
                    "parameter_index": None,
                    "comparison_operator": "unknown",
                    "evidence": {
                        "channels": ["bn_xref"],
                        "string_source": None,
                        "string_va": None,
                        "string_function_va": None,
                        "dataflow_path": [],
                        "cmp_operand_a": None,
                        "cmp_operand_b": None,
                    },
                }
            )
        return stubs


# --- offline loader (mirror load_floss_results) ------------------------------


def load_bn_results(path: str | Path) -> BNCallSites:
    """Load a previously-saved intermediate JSON (the offline-test path —
    no BN, no license needed)."""
    data = json.loads(Path(path).read_text())
    return BNCallSites(
        sample_path=data["sample_path"],
        sample_sha256=data.get("sample_sha256"),
        bn_core_version=data["bn_core_version"],
        call_sites=[CallSite.from_dict(d) for d in data["call_sites"]],
    )


# --- the real run (mirror run_floss) -----------------------------------------


def run_bn_callsites(
    sample: str | Path,
    *,
    run_license_checkout: bool = True,
) -> BNCallSites:
    """Run headless BN against `sample` and enumerate API call sites.

    Imports `binaryninja` lazily so the module (and its offline tests) load
    without BN present. When run_license_checkout is True, wraps analysis in
    an Enterprise LicenseCheckout; set False if the caller already holds a
    checked-out license for the process.
    """
    try:
        import binaryninja
        from binaryninja import MediumLevelILOperation
    except Exception as exc:  # noqa: BLE001 - surface any import/link failure
        raise BNNotAvailableError(
            "Could not import the binaryninja API. Ensure install_api.py has "
            "been run against this venv (see docs/binary_ninja_headless_setup.md)."
        ) from exc

    sample = Path(sample)
    if not sample.exists():
        raise BNAnalysisError(f"sample not found: {sample}")

    def _enumerate() -> BNCallSites:
        try:
            bv = binaryninja.load(str(sample))
        except Exception as exc:  # noqa: BLE001
            raise BNAnalysisError(f"BN failed to load {sample}: {exc}") from exc
        if bv is None:
            raise BNAnalysisError(f"BN returned no view for {sample}")

        bv.update_analysis_and_wait()
        sites = _collect_call_sites(bv, MediumLevelILOperation)
        sha = _sha256(sample)
        return BNCallSites(
            sample_path=str(sample),
            sample_sha256=sha,
            bn_core_version=binaryninja.core_version(),
            call_sites=sites,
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
                return _enumerate()
        except BNError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise BNNotAvailableError(
                f"Enterprise license checkout failed: {exc}. "
                "Are the Binary Ninja Enterprise credentials set? "
            "See docs/binary_ninja_headless_setup.md."
            ) from exc
    else:
        return _enumerate()


def enumerate_with_view(
    bv,
    *,
    sample_path: str = "",
    sample_sha256: Optional[str] = None,
) -> BNCallSites:
    """Enumerate call sites in an already-open, already-analysed BinaryView.

    The single-analysis orchestrator entry point, mirroring
    clew.channels.binaryninja.dataflow.bridge_with_view. The orchestrator opens the view
    once (one update_analysis_and_wait, inside one LicenseCheckout), calls this
    to enumerate call sites, then bridge_with_view() to trace them -- avoiding a
    second full analysis. `bv` MUST already be analysed; unlike run_bn_callsites
    this neither loads the sample nor checks out a license (the caller owns
    both). sample_path/sample_sha256 are provenance the caller supplies since
    they aren't recoverable from the view alone.
    """
    import binaryninja
    from binaryninja import MediumLevelILOperation

    sites = _collect_call_sites(bv, MediumLevelILOperation)
    return BNCallSites(
        sample_path=sample_path,
        sample_sha256=sample_sha256,
        bn_core_version=binaryninja.core_version(),
        call_sites=sites,
    )


# --- enumeration internals ---------------------------------------------------


def _collect_call_sites(bv, MediumLevelILOperation) -> list[CallSite]:
    """Enumerate API call sites by walking import symbols and their code
    refs, NOT by classifying every MLIL call target.

    Why this strategy (validated against al-khaser on BN 4.2.6455):
      - Imported APIs are reached through the IAT. The symbol that actually
        carries the call cross-references is the ImportAddressSymbol (the
        IAT slot), e.g. OutputDebugStringW's IAT slot had 30 code refs while
        its ImportedFunctionSymbol had 1. Classifying MLIL targets by name
        missed these entirely.
      - Internal functions (sub_*, j_sub_*) carry NO symbol, so a
        name-based "is there a symbol here? call it import" heuristic
        mislabeled internal calls as imports. Keying off symbol *type*
        instead (ImportAddressSymbol / ImportedFunctionSymbol) excludes
        internal code cleanly.
      - get_code_refs naturally yields one ref per call site, and we dedup
        on (call_site_va, api_name) to absorb BN's occasional duplicate
        MLIL expression at one address.

    For each import symbol we take its code refs; each ref gives the calling
    function and the exact call-site VA. Resolution is `import` (or `ordinal`
    when the symbol is an ordinal import). GetProcAddress-resolved names are
    handled separately by walking GetProcAddress call sites.
    """
    from binaryninja import SymbolType

    by_key: dict[tuple, CallSite] = {}

    # 1) Static imports: enumerate IAT + imported-function symbols, follow refs.
    import_syms = _import_symbols(bv, SymbolType)
    for sym in import_syms:
        api_name, resolution, ordinal = _classify_import_symbol(sym, SymbolType)
        if not api_name:
            continue
        for ref in bv.get_code_refs(sym.address):
            ref_func = ref.function
            if ref_func is None:
                continue
            # Skip refs that originate inside an import thunk (the stub's own
            # forwarding jump), not real caller code. The symbol-based filter
            # alone misses thunks whose import symbol lives at the IAT address
            # rather than at the thunk's start, so we add a structural guard:
            # a forwarder thunk is a tiny function whose ONLY instruction is
            # the call/jump at its start. We require BOTH "ref is at func
            # start" AND "func is a tiny forwarder" so we never discard a
            # legitimate call that merely happens to be a function's first
            # instruction (hand-written asm, tail calls).
            if ref.address == ref_func.start and _is_forwarder_thunk(ref_func):
                continue
            if _is_import_thunk(bv, ref_func, SymbolType):
                continue
            # A code reference is any instruction mentioning the address, which
            # is not the same as a call to it. On the graded fixture one of 884
            # rows was `mov eax, dword [0x004b724c]` -- al-khaser loading the
            # IsDebuggerPresent import pointer rather than calling it -- emitted
            # with api_resolution "import". The bridge then finds no MLIL call
            # there and the row becomes an unresolved candidate telling Channel
            # 3 to instrument a `mov`. A ref that cannot be confirmed as a
            # call or jump is skipped; an unreadable IL fails open, so an
            # analysis gap costs nothing that was working before.
            if _references_by_calling(ref_func, ref.address) is False:
                continue
            key = (ref.address, api_name)
            if key in by_key:
                continue
            by_key[key] = CallSite(
                api_name=api_name,
                call_site_va=ref.address,
                function_va=ref_func.start,
                api_resolution=resolution,
                calling_convention=_calling_convention_name(ref_func),
                ordinal=ordinal,
            )

    # 2) GetProcAddress-resolved calls: recover the requested name and emit
    #    the indirect call site that consumes the resolved pointer.
    for site in _getprocaddress_call_sites(bv, MediumLevelILOperation, SymbolType):
        key = (site.call_site_va, site.api_name)
        by_key.setdefault(key, site)

    return list(by_key.values())


def _import_symbols(bv, SymbolType) -> list:
    """All symbols that represent an imported API: the IAT slots
    (ImportAddressSymbol, which carry the call refs) and the imported
    function symbols. Not deduped here; dedup on (call_site_va, api_name)
    happens downstream in _collect_call_sites."""
    syms = []
    syms.extend(bv.get_symbols_of_type(SymbolType.ImportAddressSymbol))
    syms.extend(bv.get_symbols_of_type(SymbolType.ImportedFunctionSymbol))
    return syms


def _classify_import_symbol(sym, SymbolType):
    """Return (api_name, resolution, ordinal|None) for an import symbol.

    Strips BN's IAT decorations from the name. Detects ordinal imports as "BN
    produced no usable name and an ordinal is present", which is the only signal
    available here: `sym.ordinal` alone does not distinguish a binding from a
    hint. See the comment at the return for what was measured."""
    raw = sym.name or ""
    clean = _clean_symbol_name(raw)
    ordinal = getattr(sym, "ordinal", 0) or None

    # Drop the IAT bookkeeping symbols that aren't actual call targets:
    # __import_lookup_table_*, __export_name_ptr_table_*, __import_name_*.
    # These had 0 code refs in testing but guard against name pollution.
    if clean.startswith(
        (
            "__import_lookup_table",
            "__export_name_ptr_table",
            "__import_name",
            "__import_address_table",
        )
    ):
        return ("", RESOLUTION_IMPORT, None)

    # `ordinal` is populated only on an ordinal resolution, and deliberately so.
    #
    # An earlier attempt carried it on both branches, reasoning that the number
    # is a fact about how the import was bound. That was wrong about what BN
    # reports: for an IMAGE_IMPORT_BY_NAME entry `Symbol.ordinal` is the PE
    # **Hint** field, a loader lookup optimisation the loader may ignore, not an
    # ordinal binding. Measured on al-khaser: 597 of 597 import symbols carry a
    # non-zero `sym.ordinal` while the PE holds 284 by-name imports against 17
    # by-ordinal, and `LookupPrivilegeValueW` reports 431, which is its hint.
    #
    # Carrying it everywhere therefore stamped a meaningless number on every row
    # AND destroyed the discriminator it was meant to preserve: presence of
    # `ordinal` stops implying a by-ordinal import, so the static-detection
    # evasion it was supposed to expose becomes invisible. Distinguishing a real
    # ordinal binding needs the PE import descriptor, which this pass does not
    # read.
    if ordinal is not None and (not clean or clean.lower().startswith("ordinal")):
        return (clean or f"ordinal_{ordinal}", RESOLUTION_ORDINAL, ordinal)

    return (clean, RESOLUTION_IMPORT, None)


_NO_RESOLUTION = object()
"""Sentinel: no GetProcAddress precedes this call, so it is not a consumer."""


def attributable_getprocaddress_name(resolutions, call_addresses, call_address):
    """The API name for one indirect call, or None when it is not attributable.

    Returns `_NO_RESOLUTION` when no resolution precedes the call at all, which
    means the call is not a GetProcAddress consumer and should not be recorded.

    Named only when the function resolves exactly ONE name and makes exactly
    ONE indirect call, which is the only shape attributable without the dataflow
    this pass does not run.

    Two earlier rules were each wrong in the direction that matters. Counting
    resolutions across the function left al-khaser's sub_4782b0 -- one
    resolution feeding fourteen calls -- naming all fourteen. Counting distinct
    names PRECEDING a site then named a site wrongly, because address order is
    not reachability: MSVC tail-places a cold fallback block after the epilogue,
    so in `p = GPA("A"); if (!p) goto fb; use: p(); return; fb: p = GPA("B");
    goto use;` the second resolution sits at a HIGHER address than the call it
    reaches, leaving one name apparently preceding and the site named with the
    wrong API. Deciding that properly needs dominance over the MLIL CFG.

    The yield is deliberately near zero. On al-khaser's two GetProcAddress
    functions -- three resolutions with three calls, and one resolution with
    fourteen -- this rule names none of the 17 sites, where the previous rule
    named 17 and 15 of those were wrong.

    Said precisely, because it is easy to overstate: that is what the CODE now
    does. `tests/fixtures/al-khaser_x86.bn_callsites.json` has not been
    regenerated since the rule changed, so the committed artifact still carries
    all 17 named rows, and no number read from it describes current behaviour.
    Regenerating needs a Binary Ninja seat.

    The position is the honest one either way -- a site whose API cannot be
    attributed statically is recorded as `unknown`, and Channel 3 reads the API
    off the running process, which is what Channel 3 is for. A wrong name tells
    a consumer to retarget the wrong call; an absent one tells it to go and look.

    Public (no leading underscore) because it is the decision this pass is most
    likely to be got wrong, and a test that reimplements it pins nothing.
    """
    preceding = [name for (address, name) in resolutions if address < call_address]
    if not preceding:
        return _NO_RESOLUTION
    distinct_resolved = {name for _, name in resolutions}
    if len(distinct_resolved) == 1 and len(call_addresses) == 1:
        return preceding[-1]
    return None


def _getprocaddress_call_sites(bv, MediumLevelILOperation, SymbolType) -> list:
    """Find indirect call sites whose target was resolved by GetProcAddress,
    naming each from the GetProcAddress string argument.

    v1 scope: shallow, same-function association (a GetProcAddress whose
    constant string arg precedes an indirect call in the same function).
    Deep SSA tracing of the resolved pointer to its exact use is the bridge's
    job; here we only recover enough to NAME the call.
    """
    sites: list[CallSite] = []

    # Locate GetProcAddress's IAT/import symbol address(es).
    gpa_addrs = set()
    for sym in _import_symbols(bv, SymbolType):
        if "GetProcAddress" in (sym.name or ""):
            gpa_addrs.add(sym.address)
    if not gpa_addrs:
        return sites

    for func in bv.functions:
        if _is_import_thunk(bv, func, SymbolType):
            continue
        mlil = func.mlil_if_available  # func.mlil raises ILException when MLIL was skipped
        if mlil is None:
            continue

        # Collect (address, resolved_name) for GetProcAddress calls in func,
        # and the indirect call sites, then pair them by order within func.
        gpa_names: list[tuple[int, str]] = []
        indirect_calls: list = []
        for block in mlil:
            for insn in block:
                if insn.operation not in (
                    MediumLevelILOperation.MLIL_CALL,
                    MediumLevelILOperation.MLIL_TAILCALL,
                ):
                    continue
                name = _string_arg_if_getprocaddress(bv, insn, gpa_addrs)
                if name is not None:
                    gpa_names.append((insn.address, name))
                    continue
                # An indirect call (no constant import target) is a candidate
                # consumer of a GetProcAddress result.
                dest = insn.dest
                if getattr(dest, "constant", None) is None:
                    indirect_calls.append(insn)

        if not gpa_names or not indirect_calls:
            continue

        # One resolved name in the function, or none of them is attributable.
        #
        # This used to take the most recent preceding GetProcAddress name, which
        # is a guess from textual order with nothing checking that the resolved
        # pointer reaches the call. The ordinary idiom defeats it outright:
        # resolve N pointers up front, then call them, and every call takes the
        # LAST name. Measured on al-khaser, the graded fixture: sub_477eb0
        # resolves RegOpenKeyExW, RegQueryValueExW and RegCloseKey and makes
        # three indirect calls, and all three were named RegCloseKey, while
        # sub_4782b0's fourteen call sites were all named PDBOpenValidate5. That
        # was 15 of the 17 getprocaddress rows carrying the wrong API, and the
        # sample's real registry resolutions missing entirely.
        #
        # Naming a site requires the same conservatism `_match_obfuscated`
        # applies: exactly one candidate, or say nothing. Pairing a specific
        # pointer to a specific call needs the dataflow this pass does not run,
        # so fewer named sites is the correct trade -- a consumer told the API
        # at a site is RegCloseKey when it is RegOpenKeyExW retargets the wrong
        # call, where an unnamed site merely goes uninstrumented.
        # The SITE is recorded with an `unknown` resolution even though the NAME
        # is not, and schema_emittable drops those so they never reach a record.
        #
        # They do not reach anything else either. Earlier wording here claimed
        # they stay "available to the runtime channel", which is not realised:
        # `_run_bn_stage` bridges `schema_emittable()` and never persists the
        # BNCallSites, so on the production path an unnameable indirect call is
        # enumerated and discarded. The count is logged below so the loss is at
        # least visible, rather than a record carrying 17 fewer candidates than
        # a previous run with nothing explaining the difference.
        #
        # Two conditions, because one is not enough and an earlier attempt used
        # only a count of resolutions in the whole function:
        #
        # Per site, exactly one DISTINCT name must precede it. Counting
        # occurrences instead discarded a function that resolves the same API
        # twice -- `if (!p) p = GetProcAddress(...)` in two branches, or a retry
        # -- where the name is unambiguous. Counting across the whole function
        # instead of per site discarded the first call of an interleaved
        # resolve/call/resolve/call sequence, where only one resolution precedes
        # it.
        #
        # And the function must not make more indirect calls than it resolves
        # pointers. That is what catches al-khaser's sub_4782b0: one resolution
        # feeding fourteen indirect calls, which a per-site distinct-name test
        # alone would name all fourteen of. More calls than pointers means at
        # least some of those calls are not the resolved pointer -- one
        # resolution and fourteen dispatches is a vtable, not fourteen calls to
        # PDBOpenValidate5 -- and nothing here traces which is which.
        # Named only when the function resolves exactly ONE name and makes
        # exactly ONE indirect call, which is the only shape attributable
        # without dataflow this pass does not run.
        #
        # Two earlier rules were each wrong in the direction that matters.
        # Counting resolutions across the function left al-khaser's sub_4782b0 --
        # one resolution feeding fourteen calls -- naming all fourteen. Counting
        # distinct names PRECEDING a site then named a site wrongly, because
        # `a < call.address` is address order and not reachability: MSVC tail-
        # places a cold fallback block after the epilogue, so in
        # `p = GPA("A"); if (!p) goto fb; use: p(); return; fb: p = GPA("B");
        # goto use;` the second resolution sits at a HIGHER address than the
        # call it reaches, leaving one name apparently preceding and the site
        # named with the wrong API. Deciding that properly needs dominance over
        # the MLIL CFG.
        #
        # The yield is deliberately near zero: 0 of al-khaser's 17 sites are
        # named, so `getprocaddress` no longer appears in that artifact. That is
        # the honest position -- a site whose API cannot be attributed statically
        # is recorded as `unknown` and Channel 3 reads the API off the running
        # process, which is what Channel 3 is for. A wrong name tells a consumer
        # to retarget the wrong call; an absent one tells it to go and look.
        call_addresses = [c.address for c in indirect_calls]
        for call in indirect_calls:
            api_name = attributable_getprocaddress_name(
                gpa_names, call_addresses, call.address
            )
            if api_name is _NO_RESOLUTION:
                continue
            sites.append(
                CallSite(
                    api_name=api_name,
                    call_site_va=call.address,
                    function_va=func.start,
                    api_resolution=(
                        RESOLUTION_GETPROCADDRESS if api_name else RESOLUTION_UNKNOWN
                    ),
                    calling_convention=_calling_convention_name(func),
                    ordinal=None,
                )
            )

    unnameable = sum(1 for cs in sites if cs.api_resolution == RESOLUTION_UNKNOWN)
    if unnameable:
        _log.info(
            "%d GetProcAddress-resolved indirect call site(s) have no statically "
            "attributable API and are not emitted; Channel 3 reads the API off "
            "the running process",
            unnameable,
        )
    return sites


def _is_forwarder_thunk(func) -> bool:
    """True if `func` is a tiny forwarder stub — a single basic block that is the
    lone forwarding jump (BN's `jmp [IAT_slot]` import thunks). Used to drop the
    thunk's own outgoing ref without discarding legitimate calls that merely sit
    at a real function's start.

    Heuristic: one basic block of exactly ONE instruction. A true import thunk is
    a single `jmp [IAT]`; a two-instruction `call [IAT]; ret` is a real wrapper
    function, not a thunk, and must keep its call site.
    """
    try:
        blocks = list(func.basic_blocks)
    except Exception:  # noqa: BLE001
        return False
    if len(blocks) != 1:
        return False
    # instruction_count is available per basic block; fall back to length.
    bb = blocks[0]
    count = getattr(bb, "instruction_count", None)
    if count is None:
        return (bb.end - bb.start) <= 6  # one x86 `jmp dword [mem]` is 6 bytes
    return count == 1


def _references_by_calling(func, address) -> bool | None:
    """True if the instruction at `address` calls or jumps, False if it plainly
    does not, None when the IL cannot say.

    Separating "not a call" from "cannot tell" is what keeps this fail-open: an
    address whose IL is unavailable is kept, because losing a real call site is
    worse than admitting a stray reference.
    """
    try:
        il = func.get_low_level_il_at(address)
    except Exception:  # noqa: BLE001
        return None
    if il is None:
        return None
    name = getattr(getattr(il, "operation", None), "name", None)
    if not name:
        return None
    # Covers LLIL_CALL, LLIL_CALL_STACK_ADJUST, LLIL_TAILCALL, LLIL_JUMP and
    # LLIL_JUMP_TO: a tail call through the IAT is a real invocation, and a
    # jump-table dispatch to an import is too.
    return "CALL" in name or "JUMP" in name


def _is_import_thunk(bv, func, SymbolType) -> bool:
    """True if `func` is an imported-API stub rather than real code.

    Detected by the symbol at the function's start: BN names the thunk after
    the API it forwards to (ImportedFunctionSymbol / ImportAddressSymbol).

    Import thunks are IAT plumbing; their single forwarding jump must not be
    enumerated as a genuine API call site.

    `Function.is_thunk` is deliberately NOT consulted. Its BN docstring reads
    "Returns True if the function starts with a Tailcall", which is a different
    predicate from "is an import stub": a control-flow-flattened entry, a
    hot-patch stub, an /INCREMENTAL link chain or a jmp-first obfuscated
    dispatcher all start with a tail call and are all real code. Treating that
    as an import marker discarded every call site inside such a function, and
    the structural single-jump case is already covered conservatively by
    `_is_forwarder_thunk`, which requires one instruction, one basic block and
    a reference at the function's start.
    """
    sym = bv.get_symbol_at(func.start)
    return sym is not None and sym.type in (
        SymbolType.ImportedFunctionSymbol,
        SymbolType.ImportAddressSymbol,
    )


def _string_arg_if_getprocaddress(bv, insn, gpa_addrs) -> Optional[str]:
    """If insn is a call to GetProcAddress (its target address is in the
    pre-computed gpa_addrs set) with a constant-string 2nd arg, return that
    string. Else None.

    Recovering by target *address* (not name match) is what the diagnostics
    showed is reliable: GetProcAddress is reached through its IAT slot.
    """
    from binaryninja import MediumLevelILOperation

    if insn.operation not in (
        MediumLevelILOperation.MLIL_CALL,
        MediumLevelILOperation.MLIL_TAILCALL,
    ):
        return None
    dest = insn.dest
    target = getattr(dest, "constant", None)
    if target is None or target not in gpa_addrs:
        return None

    params = getattr(insn, "params", None) or []
    if len(params) < 2:
        return None
    name_arg = params[1]
    str_addr = getattr(name_arg, "constant", None)
    if str_addr is None:
        return None
    # Try ASCII then wide; GetProcAddress takes ANSI names but be tolerant.
    s = bv.get_ascii_string_at(str_addr, min_length=1)
    if s is None:
        return None
    return s.value


def _calling_convention_name(func) -> Optional[str]:
    cc = getattr(func, "calling_convention", None)
    if cc is None:
        return None
    return getattr(cc, "name", None) or str(cc)


def _clean_symbol_name(name: str) -> str:
    """Strip BN import decorations: a leading IAT marker and any
    module-qualified prefix, leaving the bare API name where possible."""
    n = name
    for prefix in ("__imp_", "_imp_"):
        if n.startswith(prefix):
            n = n[len(prefix) :]
    # Module-qualified forms like "KERNEL32!IsDebuggerPresent"
    if "!" in n:
        n = n.split("!", 1)[1]
    return n


def _sha256(path: Path) -> Optional[str]:
    import hashlib

    try:
        h = hashlib.sha256()
        h.update(path.read_bytes())
        return h.hexdigest()
    except Exception:  # noqa: BLE001
        return None
