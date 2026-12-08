"""Tests for Channel 2 (Binary Ninja call-site enumeration).

Mirrors tests/test_floss.py: env-var-gated integration tests that run real
headless BN, plus offline unit tests that exercise the adapter/serializer
against a saved intermediate JSON fixture without running BN.

Integration tests run only when BN_INTEGRATION is set (the BN analysis is
slow, needs the sample on disk, and needs a checked-out Enterprise license
-- source bn_env.sh first; see docs/binary_ninja_headless_setup.md).
Generate the offline fixture once with the real run:

    BN_INTEGRATION=1 python -c "from clew.channels.binaryninja.callsites import \
        run_bn_callsites; run_bn_callsites('tests/fixtures/al-khaser_x86.exe')\
        .write_json('tests/fixtures/al-khaser_x86.bn_callsites.json')"
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from clew.channels.binaryninja.callsites import (
    RESOLUTION_GETPROCADDRESS,
    RESOLUTION_IMPORT,
    RESOLUTION_ORDINAL,
    V1_SCHEMA_RESOLUTIONS,
    BNCallSites,
    CallSite,
    load_bn_results,
    run_bn_callsites,
)

# Ground truth is loaded directly from the hand-built record so it has a single
# source of truth -- do not copy its values here. The record's first candidate
# is IsDebuggerPresent, imported, call site 0x00434d4a in function 0x00434d20.
_GT_RECORD = json.loads(
    (Path(__file__).parent / "fixtures" / "1fe91674eb8d_01.expected.json").read_text()
)
_GT_CANDIDATE = _GT_RECORD["candidates"][0]
GT_API = _GT_CANDIDATE["api_name"]
GT_CALL_SITE_VA = int(_GT_CANDIDATE["call_site_va"], 16)
GT_FUNCTION_VA = int(_GT_CANDIDATE["function_va"], 16)

# al-khaser exercises a broad sweep of anti-debug/anti-VM APIs; a handful we
# expect BN to enumerate as call sites regardless of dataflow. Note the WIDE
# variant: al-khaser calls OutputDebugStringW (confirmed via BN symbol probe),
# reached through its ImportAddressSymbol (IAT slot) which carries the refs.
EXPECTED_SOME_APIS = frozenset(
    {
        "IsDebuggerPresent",
        "GetTickCount",
        "OutputDebugStringW",
    }
)


integration = pytest.mark.skipif(
    not os.environ.get("BN_INTEGRATION"),
    reason="set BN_INTEGRATION to run the (slow, licensed) real BN analysis",
)


# --- unit tests (offline; need the saved intermediate JSON fixture) ----------


@pytest.fixture
def bn_fixture(fixtures_dir):
    path = fixtures_dir / "al-khaser_x86.bn_callsites.json"
    if not path.exists():
        pytest.skip(f"BN fixture not generated yet: {path}")
    return path


def test_collect_call_sites_drops_forwarder_thunk_ref(monkeypatch):
    # the offline suite only asserts a frozen post-filter fixture, so a
    # thunk-filter regression stays green. Drive _collect_call_sites' real loop +
    # thunk guard (and the real _is_forwarder_thunk) over controlled fakes, with
    # only the BN-touching helpers monkeypatched.
    import sys
    import types

    import clew.channels.binaryninja.callsites as cs

    # `from binaryninja import SymbolType` needs the module present; its contents
    # are unused because the helpers that would consume it are monkeypatched.
    monkeypatch.setitem(sys.modules, "binaryninja", types.SimpleNamespace(SymbolType=object()))

    sym = types.SimpleNamespace(address=0x1000)
    thunk = types.SimpleNamespace(
        start=0x2000,
        basic_blocks=[types.SimpleNamespace(instruction_count=1, start=0x2000, end=0x2006)],
    )
    real = types.SimpleNamespace(
        start=0x3000,
        basic_blocks=[types.SimpleNamespace(instruction_count=20, start=0x3000, end=0x3100)],
    )
    ref_thunk = types.SimpleNamespace(address=0x2000, function=thunk)  # at func.start -> forwarder
    ref_real = types.SimpleNamespace(address=0x3050, function=real)  # genuine call site

    monkeypatch.setattr(cs, "_import_symbols", lambda bv, st: [sym])
    monkeypatch.setattr(cs, "_classify_import_symbol", lambda s, st: ("CreateFileW", "import", None))
    monkeypatch.setattr(cs, "_is_import_thunk", lambda bv, func, st: False)
    monkeypatch.setattr(cs, "_calling_convention_name", lambda func: "stdcall")
    monkeypatch.setattr(cs, "_getprocaddress_call_sites", lambda bv, op, st: [])

    bv = types.SimpleNamespace(get_code_refs=lambda addr: [ref_thunk, ref_real])
    vas = {s.call_site_va for s in cs._collect_call_sites(bv, object())}
    assert vas == {0x3050}  # the forwarder-thunk ref (at func.start) was dropped


def test_is_forwarder_thunk_rejects_call_ret_wrapper():
    # A 2-instruction `call [IAT]; ret` wrapper is a real function, not a
    # forwarder thunk; its call site must be kept.
    from clew.channels.binaryninja.callsites import _is_forwarder_thunk

    class _BB:
        def __init__(self, n):
            self.instruction_count = n
            self.start = 0
            self.end = n * 4

    class _Func:
        def __init__(self, n):
            self.basic_blocks = [_BB(n)]

    assert _is_forwarder_thunk(_Func(1)) is True  # single `jmp [IAT]` -> thunk
    assert _is_forwarder_thunk(_Func(2)) is False  # `call [IAT]; ret` -> real wrapper


def test_load_intermediate_json(bn_fixture):
    result = load_bn_results(bn_fixture)
    assert isinstance(result, BNCallSites)
    assert result.call_sites, "fixture has no call sites"
    assert result.bn_core_version.startswith("4.")


def test_isdebuggerpresent_call_site_present(bn_fixture):
    """The hand-built record's IsDebuggerPresent call site is enumerated at
    the exact VA, in the exact function, as an import."""
    result = load_bn_results(bn_fixture)
    matches = [cs for cs in result.for_api(GT_API) if cs.call_site_va == GT_CALL_SITE_VA]
    assert matches, (
        f"{GT_API} @ {hex(GT_CALL_SITE_VA)} not enumerated; "
        f"got call sites for {GT_API}: "
        f"{[hex(cs.call_site_va) for cs in result.for_api(GT_API)]}"
    )
    cs = matches[0]
    assert cs.function_va == GT_FUNCTION_VA
    assert cs.api_resolution == RESOLUTION_IMPORT


def test_all_resolutions_are_valid(bn_fixture):
    """Every emitted call site carries a known resolution; the intermediate
    JSON may include 'unknown', but schema_emittable() must not."""
    result = load_bn_results(bn_fixture)
    valid = V1_SCHEMA_RESOLUTIONS | {"unknown"}
    assert all(cs.api_resolution in valid for cs in result.call_sites)
    assert all(cs.api_resolution in V1_SCHEMA_RESOLUTIONS for cs in result.schema_emittable())


def test_no_hashed_resolution_in_v1(bn_fixture):
    """v1 reserves but never produces 'hashed'."""
    result = load_bn_results(bn_fixture)
    assert all(cs.api_resolution != "hashed" for cs in result.call_sites)


def test_partial_candidates_are_callsite_stubs(bn_fixture):
    """to_partial_candidates() emits bn_xref-only stubs, with the value and
    dataflow fields left for the dataflow bridge."""
    result = load_bn_results(bn_fixture)
    stubs = result.to_partial_candidates()
    assert stubs
    for stub in stubs:
        assert stub["evidence"]["channels"] == ["bn_xref"]
        assert stub["parameter_index"] is None
        assert stub["evidence"]["dataflow_path"] == []
        assert stub["api_resolution"] in V1_SCHEMA_RESOLUTIONS


def test_no_import_thunk_rows(bn_fixture):
    """Import-thunk stubs, where the call site sits at the exact start of its
    containing function, must be filtered out. They are a large fraction of the
    raw rows and carry no call site a consumer can act on."""
    result = load_bn_results(bn_fixture)
    degenerate = [cs for cs in result.call_sites if cs.call_site_va == cs.function_va]
    assert not degenerate, (
        f"{len(degenerate)} import-thunk rows leaked through the filter, "
        f"e.g. {[hex(degenerate[0].call_site_va)]}"
    )


def test_isdebuggerpresent_real_sites_only(bn_fixture):
    """Every IsDebuggerPresent row is a genuine call site (distinct call and
    function VAs), not a thunk stub."""
    result = load_bn_results(bn_fixture)
    idp = result.for_api(GT_API)
    assert idp, f"no {GT_API} call sites in fixture"
    for cs in idp:
        assert cs.call_site_va != cs.function_va, (
            f"thunk row for {GT_API} at {hex(cs.call_site_va)}"
        )


def test_no_duplicate_rows(bn_fixture):
    """Each (call_site_va, api_name) pair appears once. Guards the dedup that
    absorbs BN's occasional duplicate MLIL expression at one address."""
    result = load_bn_results(bn_fixture)
    keys = [(cs.call_site_va, cs.api_name) for cs in result.call_sites]
    assert len(keys) == len(set(keys)), (
        f"{len(keys) - len(set(keys))} duplicate (call_site, api) rows"
    )


def test_no_internal_function_names(bn_fixture):
    """No row names an internal function (sub_*, j_sub_*, loc_*) — those have
    no symbol in BN and must not be classified as imports."""
    result = load_bn_results(bn_fixture)
    # api_name is None on an `unknown` resolution, where the site is real but
    # no name is attributable to it, so this cannot assume a string. The
    # enumerator produces such rows on al-khaser, and this fixture is
    # regenerated from it (see the module docstring).
    bad = [
        cs.api_name
        for cs in result.call_sites
        if cs.api_name is not None
        and cs.api_name.startswith(("sub_", "j_sub_", "loc_", "j_loc_"))
    ]
    assert not bad, f"internal-function names leaked in as APIs: {set(bad)}"


def test_roundtrip_serialization(tmp_path):
    """to_dict/write_json -> load_bn_results is lossless."""
    original = BNCallSites(
        sample_path="x.exe",
        sample_sha256="ab" * 32,
        bn_core_version="4.2.6455",
        call_sites=[
            CallSite(GT_API, GT_CALL_SITE_VA, GT_FUNCTION_VA, RESOLUTION_IMPORT, "cdecl"),
            CallSite("LoadLibraryA", 0x401000, 0x401000, RESOLUTION_GETPROCADDRESS, "stdcall"),
            CallSite("ordinal_17", 0x402000, 0x402000, RESOLUTION_ORDINAL, "stdcall", ordinal=17),
        ],
    )
    out = tmp_path / "rt.json"
    original.write_json(out)
    reloaded = load_bn_results(out)
    assert reloaded.to_dict() == original.to_dict()
    assert reloaded.for_api("ordinal_17")[0].ordinal == 17


def test_va_hex_format(tmp_path):
    """VAs serialize as 0x-prefixed lowercase hex, matching the schema."""
    cs = CallSite(GT_API, GT_CALL_SITE_VA, GT_FUNCTION_VA, RESOLUTION_IMPORT, "cdecl")
    d = cs.to_dict()
    assert d["call_site_va"] == "0x00434d4a"
    assert d["function_va"] == "0x00434d20"


# --- integration tests (run the real tool) -----------------------------------


@integration
def test_run_enumerates_isdebuggerpresent(fixtures_dir):
    """Real headless BN enumerates the hand-built IsDebuggerPresent call site
    at the exact VA and function."""
    sample = fixtures_dir / "al-khaser_x86.exe"
    result = run_bn_callsites(sample)
    matches = [cs for cs in result.for_api(GT_API) if cs.call_site_va == GT_CALL_SITE_VA]
    assert matches, (
        f"BN did not enumerate {GT_API} @ {hex(GT_CALL_SITE_VA)}; "
        f"found: {sorted(hex(cs.call_site_va) for cs in result.for_api(GT_API))}"
    )
    assert matches[0].function_va == GT_FUNCTION_VA
    assert matches[0].api_resolution == RESOLUTION_IMPORT


@integration
def test_run_finds_expected_api_sweep(fixtures_dir):
    """BN enumerates the broad anti-analysis API set al-khaser uses."""
    sample = fixtures_dir / "al-khaser_x86.exe"
    result = run_bn_callsites(sample)
    found = result.api_names()
    missing = EXPECTED_SOME_APIS - found
    assert not missing, f"BN missed expected API call sites: {missing}"


@integration
def test_run_reports_pinned_version(fixtures_dir):
    """Surfaces version skew against BN_PINS early."""
    sample = fixtures_dir / "al-khaser_x86.exe"
    result = run_bn_callsites(sample)
    assert result.bn_core_version.startswith("4.2"), (
        f"BN core version {result.bn_core_version} differs from validated pin; "
        "re-validate and bump BN_PINS."
    )


def test_getprocaddress_pairing_names_only_attributable_sites():
    """The production decision, over the shapes that distinguish right from wrong.

    Calls `attributable_getprocaddress_name` directly rather than a copy of it:
    an earlier version of this test reimplemented the rule and guarded against
    drift with substring assertions on the source, which pins the copy and not
    the code.
    """
    from clew.channels.binaryninja.callsites import (
        _NO_RESOLUTION,
        attributable_getprocaddress_name,
    )

    def name_for(resolutions, calls, at):
        return attributable_getprocaddress_name(resolutions, calls, at)

    # One name, one call: the only shape attributable without dataflow.
    assert name_for([(0x401000, "IsDebuggerPresent")], [0x401010], 0x401010) == (
        "IsDebuggerPresent"
    )

    # The same API resolved twice is one name, not an ambiguity.
    assert name_for([(0x401000, "X"), (0x401008, "X")], [0x401010], 0x401010) == "X"

    # A resolution at a HIGHER address can still reach the call, because MSVC
    # tail-places a cold fallback block after the epilogue. Address order cannot
    # see that, so a site with one apparently-preceding name is NOT nameable.
    assert (
        name_for(
            [(0x401000, "RegOpenKeyExW"), (0x401040, "RegCloseKey")], [0x401020], 0x401020
        )
        is None
    )

    # Resolve both up front, then call both: the idiom that produced the wrong
    # names in the first place.
    assert name_for([(0x403000, "A"), (0x403010, "B")], [0x403020, 0x403030], 0x403020) is None

    # al-khaser sub_4782b0: one resolution, fourteen indirect calls.
    calls = [0x4783B0 + i * 8 for i in range(14)]
    assert all(
        name_for([(0x47839F, "PDBOpenValidate5")], calls, at) is None for at in calls
    )

    # al-khaser sub_477eb0: three resolutions, all below three calls.
    resolutions = [
        (0x477F1F, "RegOpenKeyExW"),
        (0x477F31, "RegQueryValueExW"),
        (0x477F43, "RegCloseKey"),
    ]
    three = [0x477F70, 0x477FC4, 0x477FDC]
    assert all(name_for(resolutions, three, at) is None for at in three)

    # No resolution before the call at all: not a consumer, so not recorded.
    assert name_for([(0x401040, "X")], [0x401000], 0x401000) is _NO_RESOLUTION



def test_ambiguous_getprocaddress_keeps_the_site_but_not_the_name():
    """Several resolutions in one function name none of the calls.

    Taking the most recent preceding name is a guess from textual order, and
    the ordinary idiom defeats it: resolve N pointers up front, then call them,
    and every call takes the last name. On the graded fixture that put the wrong
    API on 15 of 17 rows. The site is still recorded, because an indirect call
    is worth instrumenting and Channel 3 reads the API off the running process,
    but it carries no name and `schema_emittable` drops it.
    """
    from clew.channels.binaryninja.callsites import (
        RESOLUTION_GETPROCADDRESS,
        RESOLUTION_UNKNOWN,
        BNCallSites,
        CallSite,
    )

    def site(name, resolution):
        return CallSite(
            api_name=name,
            call_site_va=0x401000,
            function_va=0x401000,
            api_resolution=resolution,
            calling_convention="stdcall",
            ordinal=None,
        )

    ambiguous = BNCallSites(
        sample_path="s.exe",
        sample_sha256="a" * 64,
        bn_core_version="4.2",
        call_sites=[site(None, RESOLUTION_UNKNOWN)],
    )
    assert ambiguous.api_names() == set()
    assert ambiguous.schema_emittable() == []

    unique = BNCallSites(
        sample_path="s.exe",
        sample_sha256="a" * 64,
        bn_core_version="4.2",
        call_sites=[site("GetTickCount", RESOLUTION_GETPROCADDRESS)],
    )
    assert unique.api_names() == {"GetTickCount"}
    assert len(unique.schema_emittable()) == 1


class _FakeSymbolType:
    """The two SymbolType members `_is_import_thunk` checks, plus a third."""

    ImportedFunctionSymbol = "ImportedFunctionSymbol"
    ImportAddressSymbol = "ImportAddressSymbol"
    FunctionSymbol = "FunctionSymbol"


def test_a_tailcall_first_function_is_not_an_import_thunk():
    """`Function.is_thunk` means "starts with a Tailcall", not "is an import stub".

    A control-flow-flattened entry, a hot-patch stub, an /INCREMENTAL link chain
    and a jmp-first obfuscated dispatcher all start with a tail call and are all
    real code, so consulting that flag discarded every call site inside such a
    function. Measured on the real binary, removing it added 7 genuine call
    sites. The symbol type is the predicate that actually detects an import, and
    the structural single-jump case is covered by `_is_forwarder_thunk`.
    """
    from clew.channels.binaryninja.callsites import _is_import_thunk

    class _Sym:
        def __init__(self, type_):
            self.type = type_

    class _BV:
        def __init__(self, sym):
            self._sym = sym

        def get_symbol_at(self, _addr):
            return self._sym

    class _Func:
        start = 0x401000
        is_thunk = True  # must NOT make this an import thunk

    # Real code that happens to start with a tail call.
    assert _is_import_thunk(_BV(None), _Func(), _FakeSymbolType) is False
    assert (
        _is_import_thunk(_BV(_Sym(_FakeSymbolType.FunctionSymbol)), _Func(), _FakeSymbolType)
        is False
    )
    # A genuine import stub is still detected, by its symbol.
    for kind in (
        _FakeSymbolType.ImportedFunctionSymbol,
        _FakeSymbolType.ImportAddressSymbol,
    ):
        assert _is_import_thunk(_BV(_Sym(kind)), _Func(), _FakeSymbolType) is True


def test_the_collection_loop_drops_a_reference_that_does_not_call():
    """The CALLER must act on the verdict, not just compute it.

    Testing `_references_by_calling` alone left the wiring unpinned: deleting
    the `continue` in `_collect_call_sites` kept the whole suite green. On the
    real binary the one non-call reference is `mov eax, dword [0x4b724c]`
    loading the IsDebuggerPresent pointer, which was emitted as a call site so
    the bridge found no call there and the row told Channel 3 to instrument a
    `mov`. Driven through the real collection loop with a fake view.
    """
    pytest.importorskip("binaryninja")

    from binaryninja import SymbolType

    from clew.channels.binaryninja.callsites import _collect_call_sites

    class _Op:
        def __init__(self, name):
            self.name = name

    class _IL:
        def __init__(self, name):
            self.operation = _Op(name)

    class _Block:
        instruction_count = 20
        start = 0x401000
        end = 0x401040

    class _Caller:
        """One function holding both a real call and a bare pointer load."""

        start = 0x401000
        basic_blocks = (_Block(),)

        def get_low_level_il_at(self, address):
            return _IL("LLIL_CALL" if address == 0x401010 else "LLIL_SET_REG")

    class _Ref:
        def __init__(self, address):
            self.address = address
            self.function = _Caller()

    class _Sym:
        def __init__(self):
            self.name = "IsDebuggerPresent"
            self.address = 0x4B724C
            self.ordinal = 0
            self.type = SymbolType.ImportAddressSymbol

    class _BV:
        def get_symbols_of_type(self, type_):
            return [_Sym()] if type_ == SymbolType.ImportAddressSymbol else []

        def get_code_refs(self, _address):
            return [_Ref(0x401010), _Ref(0x454B49)]

        def get_symbol_at(self, _address):
            return None

    sites = _collect_call_sites(_BV(), None)
    addresses = {cs.call_site_va for cs in sites}
    assert 0x401010 in addresses, "the real call must be kept"
    assert 0x454B49 not in addresses, "the `mov` that merely names the IAT slot must be dropped"


def test_a_reference_that_does_not_call_is_distinguished_from_unreadable_il():
    """A code reference is any instruction naming the address, not a call.

    On the real binary 888 of 889 import refs are calls or jumps and the one
    exception is `mov eax, dword [0x4b724c]` loading the IsDebuggerPresent
    pointer -- which was emitted as a call site, so the bridge found no call
    there and the row told Channel 3 to instrument a `mov`. Unreadable IL must
    fail OPEN, because losing a real call site is worse than admitting a stray.
    """
    from clew.channels.binaryninja.callsites import _references_by_calling

    class _Op:
        def __init__(self, name):
            self.name = name

    class _IL:
        def __init__(self, name):
            self.operation = _Op(name)

    class _Func:
        def __init__(self, il):
            self._il = il

        def get_low_level_il_at(self, _addr):
            return self._il

    class _Raises:
        def get_low_level_il_at(self, _addr):
            raise RuntimeError("no IL")

    for name in ("LLIL_CALL", "LLIL_CALL_STACK_ADJUST", "LLIL_TAILCALL", "LLIL_JUMP"):
        assert _references_by_calling(_Func(_IL(name)), 0x401000) is True, name
    for name in ("LLIL_SET_REG", "LLIL_STORE", "LLIL_PUSH"):
        assert _references_by_calling(_Func(_IL(name)), 0x401000) is False, name
    # Fail open: None, not False, so the caller keeps the site.
    assert _references_by_calling(_Func(None), 0x401000) is None
    assert _references_by_calling(_Raises(), 0x401000) is None


def test_the_ordinal_is_carried_only_on_an_ordinal_resolution():
    """BN's `Symbol.ordinal` is the PE Hint for a by-name import.

    Measured: 597 of 597 import symbols in al-khaser carry a non-zero ordinal
    while the PE holds 284 by-name imports against 17 by-ordinal, and
    LookupPrivilegeValueW reports 431, which is its hint. Carrying it on a named
    import therefore stamps a meaningless number on every row AND destroys the
    discriminator -- presence of `ordinal` stops implying a by-ordinal import.
    """
    from clew.channels.binaryninja.callsites import (
        RESOLUTION_IMPORT,
        RESOLUTION_ORDINAL,
        _classify_import_symbol,
    )

    class _Sym:
        def __init__(self, name, ordinal):
            self.name = name
            self.ordinal = ordinal

    # A named import: the hint must not be recorded as an ordinal binding.
    assert _classify_import_symbol(_Sym("LookupPrivilegeValueW", 431), _FakeSymbolType) == (
        "LookupPrivilegeValueW",
        RESOLUTION_IMPORT,
        None,
    )
    assert _classify_import_symbol(_Sym("WSAStartup", 115), _FakeSymbolType) == (
        "WSAStartup",
        RESOLUTION_IMPORT,
        None,
    )
    # No usable name: this IS the by-ordinal case, and the number is kept.
    assert _classify_import_symbol(_Sym("", 115), _FakeSymbolType) == (
        "ordinal_115",
        RESOLUTION_ORDINAL,
        115,
    )
    assert _classify_import_symbol(_Sym("ordinal_115", 115), _FakeSymbolType) == (
        "ordinal_115",
        RESOLUTION_ORDINAL,
        115,
    )
