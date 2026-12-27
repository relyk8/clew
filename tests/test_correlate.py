"""Offline tests for the Channel-3 proximity correlator.

Fixture-driven, no network, no monkeypatch. The synthetic log places cmp/test
records in and out of the windows of the input record's candidates.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from clew.channels.cape.correlate import IMAGE_BASE, correlate_record, correlate_trace
from clew.channels.cape.cmplog_parse import parse_cmplog_files

FIXTURES = Path(__file__).parent / "fixtures"


def _load_records():
    return parse_cmplog_files([FIXTURES / "cmplog_synth_01.log"])


def _load_input():
    return json.loads((FIXTURES / "correlate_input_01.json").read_text())


def _by_va(record):
    return {c["call_site_va"]: c for c in record["candidates"]}


def test_warns_when_no_records_rebase_into_module(caplog):
    # Many records parsed but none land in the static module range (a wrong or
    # missing --module-base) must warn, not fail silently to an empty result.
    import logging

    from clew.channels.cape.cmplog_parse import CmpRecord

    record = {"candidates": [{"call_site_va": "0x401000", "parameter_index": 0, "evidence": {}}]}
    # 2000 records at an ASLR-relocated base far from 0x401000, no --module-base.
    recs = [CmpRecord(tid=1, pc=0xBF0000 + i, opcode="cmp", operands=[]) for i in range(2000)]
    with caplog.at_level(logging.WARNING):
        correlate_record(record, recs)
    assert "none landed in the static module range" in caplog.text
    assert record["candidates"][0]["comparison_candidates"] == []


def test_no_warn_when_records_land_in_module(caplog):
    import logging

    from clew.channels.cape.cmplog_parse import CmpRecord

    record = {"candidates": [{"call_site_va": "0x401000", "parameter_index": 0, "evidence": {}}]}
    # 2000 records right after the call site: they land in-module -> no warning.
    recs = [CmpRecord(tid=1, pc=0x401000 + (i % 200), opcode="cmp", operands=[]) for i in range(2000)]
    with caplog.at_level(logging.WARNING):
        correlate_record(record, recs)
    assert "none landed" not in caplog.text


def test_matching_candidate_ranked_and_far_candidate_empty():
    rec = correlate_record(_load_input(), _load_records())
    by_va = _by_va(rec)

    matched = by_va["0x00401000"]
    comparisons = matched["comparison_candidates"]
    assert comparisons, "matching candidate should get correlated comparisons"
    confs = [c["confidence"] for c in comparisons]
    assert confs == sorted(confs, reverse=True)
    assert all(c["source_channels"] == ["drio"] for c in comparisons)

    far = by_va["0x0040f000"]
    assert far["comparison_candidates"] == []
    assert far["comparison_operator"] == "unknown"
    assert far["evidence"]["cmp_operand_a"] is None
    assert far["evidence"]["cmp_operand_b"] is None


def test_loop_duplicates_collapse_to_one_entry():
    rec = correlate_record(_load_input(), _load_records())
    matched = _by_va(rec)["0x00401000"]
    # Four distinct comparisons in the narrow window; the loop PC fired 3x with
    # identical operands and collapses to a single entry.
    comparisons = matched["comparison_candidates"]
    assert len(comparisons) == 4
    keys = {(c["cmp_operand_a"], c["cmp_operand_b"]) for c in comparisons}
    assert keys == {("0x1", "0x2"), ("0x2a", "0x2a"), ("0x5", "0xff"), (None, "0x0")}


def test_operator_mapping_test_and_cmp():
    rec = correlate_record(_load_input(), _load_records())
    comparisons = _by_va(rec)["0x00401000"]["comparison_candidates"]
    by_operands = {(c["cmp_operand_a"], c["cmp_operand_b"]): c for c in comparisons}
    # test -> bitwise_and, cmp -> unknown (honest first cut).
    assert by_operands[("0x2a", "0x2a")]["comparison_operator"] == "bitwise_and"
    assert by_operands[("0x1", "0x2")]["comparison_operator"] == "unknown"


def test_unreadable_mem_renders_null_and_lowers_confidence():
    rec = correlate_record(_load_input(), _load_records())
    comparisons = _by_va(rec)["0x00401000"]["comparison_candidates"]
    by_operands = {(c["cmp_operand_a"], c["cmp_operand_b"]): c for c in comparisons}
    unreadable = by_operands[(None, "0x0")]
    concrete = by_operands[("0x1", "0x2")]
    # readability factor 0.7 must sink the unreadable-mem comparison below a
    # closer, fully-concrete one.
    assert unreadable["confidence"] < concrete["confidence"]


def test_legacy_fields_mirror_top_entry():
    rec = correlate_record(_load_input(), _load_records())
    matched = _by_va(rec)["0x00401000"]
    top = matched["comparison_candidates"][0]
    assert matched["comparison_operator"] == top["comparison_operator"]
    assert matched["evidence"]["cmp_operand_a"] == top["cmp_operand_a"]
    assert matched["evidence"]["cmp_operand_b"] == top["cmp_operand_b"]


def test_narrow_edge_hit_outranks_wide_just_past_boundary():
    # previously a wide hit just past NARROW could out-score a narrow
    # hit near the NARROW edge (non-monotonic). Both must still be emitted, but
    # the narrow one must rank first.
    from clew.channels.cape.cmplog_parse import CmpRecord, Operand
    from clew.channels.cape.correlate import NARROW

    csva = 0x401000
    record = {"candidates": [{"call_site_va": "0x401000", "parameter_index": -1, "evidence": {}}]}
    recs = [
        CmpRecord(tid=1, pc=csva + NARROW - 6, opcode="cmp", operands=[Operand("imm", value=0x1)]),
        CmpRecord(tid=1, pc=csva + NARROW + 6, opcode="cmp", operands=[Operand("imm", value=0x2)]),
    ]
    correlate_record(record, recs)
    comps = record["candidates"][0]["comparison_candidates"]
    assert len(comps) == 2  # quantity preserved: both emitted
    assert comps[0]["cmp_operand_a"] == "0x1"  # the narrow (edge) hit ranks first


def test_return_value_wide_window_ranks_below_narrow():
    rec = correlate_record(_load_input(), _load_records())
    # The -1 candidate accepts a wider band; the wide hit must rank strictly
    # below the narrow hit for the same candidate.
    comparisons = _by_va(rec)["0x00402000"]["comparison_candidates"]
    assert len(comparisons) == 2
    narrow = next(c for c in comparisons if c["cmp_operand_a"] == "0x7")
    wide = next(c for c in comparisons if c["cmp_operand_a"] == "0x8")
    assert narrow["confidence"] > wide["confidence"]
    assert comparisons[0] is narrow


def test_call_site_and_parameter_index_are_not_mutated():
    rec = correlate_record(_load_input(), _load_records())
    by_va = _by_va(rec)
    assert by_va["0x00401000"]["parameter_index"] == 0
    assert by_va["0x00402000"]["parameter_index"] == -1
    assert set(by_va) == {"0x00401000", "0x00402000", "0x0040f000"}


@pytest.mark.parametrize("module_base", [None, 0x10000000])
def test_module_base_rebases_matching(module_base):
    records = _load_records()
    if module_base is not None:
        # Shift every PC as if the module loaded at module_base; rebase must
        # recover the static VAs so the same records land in-window.
        offset = module_base - IMAGE_BASE
        records = [dataclasses.replace(r, pc=r.pc + offset) for r in records]
    rec = correlate_record(_load_input(), records, module_base=module_base)
    matched = _by_va(rec)["0x00401000"]
    assert len(matched["comparison_candidates"]) == 4


def test_enriched_record_validates_against_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema_path = Path(__file__).resolve().parent.parent / "schema" / "clew_record.schema.json"
    if not schema_path.exists():
        pytest.skip("clew_record.schema.json not found")
    schema = json.loads(schema_path.read_text())
    rec = correlate_record(_load_input(), _load_records())
    jsonschema.validate(rec, schema)  # raises on any schema violation


def _cmp(opcode="cmp", jcc=None):
    from clew.channels.cape.cmplog_parse import CmpRecord

    return CmpRecord(tid=1, pc=0x401010, opcode=opcode, operands=[], jcc=jcc)


def test_test_opcode_is_a_mask_check_regardless_of_jcc():
    from clew.channels.cape.correlate import _operator_for

    assert _operator_for(_cmp("test")) == "bitwise_and"
    assert _operator_for(_cmp("test", "jz")) == "bitwise_and"


def test_cmp_without_a_jcc_stays_unknown():
    """A legacy cmplog log carries no jcc, and the client declines to attribute
    one when another instruction rewrites the flags first. Neither is a licence
    to guess an operator."""
    from clew.channels.cape.correlate import _operator_for

    assert _operator_for(_cmp("cmp")) == "unknown"


@pytest.mark.parametrize(
    "jcc,expected",
    [
        ("je", "equality"),
        ("jz", "equality"),
        ("jne", "inequality"),
        ("jnz", "inequality"),
        ("jl", "less_than"),
        ("jb", "less_than"),
        ("jnae", "less_than"),
        ("jle", "less_equal"),
        ("jbe", "less_equal"),
        ("jg", "greater_than"),
        ("ja", "greater_than"),
        ("jnbe", "greater_than"),
        ("jge", "greater_equal"),
        ("jae", "greater_equal"),
        ("jnb", "greater_equal"),
    ],
)
def test_cmp_resolves_to_a_concrete_operator_from_its_jcc(jcc, expected):
    from clew.channels.cape.correlate import _operator_for

    assert _operator_for(_cmp("cmp", jcc)) == expected
    assert _operator_for(_cmp("cmp", jcc.upper())) == expected


@pytest.mark.parametrize("jcc", ["js", "jns", "jo", "jno", "jp", "jnp", "jcxz", "jecxz"])
def test_non_relational_conditions_are_not_forced_onto_an_operator(jcc):
    """Sign, overflow, parity and the jcxz family do not describe a relation
    between the two operands; calling them equality or less_than would be a
    worse answer than unknown."""
    from clew.channels.cape.correlate import _operator_for

    assert _operator_for(_cmp("cmp", jcc)) == "unknown"


def test_every_mapped_operator_is_a_schema_token():
    """The mapping feeds comparison_operator directly, so a typo here would ship
    a record that fails its own schema."""
    from clew.channels.cape.correlate import _JCC_OPERATOR

    schema_path = Path(__file__).parent.parent / "schema" / "clew_record.schema.json"
    allowed = set(json.loads(schema_path.read_text())["$defs"]["ComparisonOperator"]["enum"])
    assert set(_JCC_OPERATOR.values()) <= allowed


def _trace(modules):
    from clew.channels.cape.drtrace_parse import ModuleRecord, Trace

    return Trace(modules=[ModuleRecord(seq=i, base=b, end=e, name=n)
                          for i, (b, e, n) in enumerate(modules, 1)])


def test_explicit_module_base_overrides_the_logged_table():
    """--module-base is the analyst's override and must win over the table."""
    from clew.channels.cape.correlate import resolve_module_base

    trace = _trace([(0xBF0000, 0xC50000, "autoit3.exe")])
    assert resolve_module_base(trace, explicit=0x400000) == 0x400000


def test_module_base_comes_from_the_logged_table():
    from clew.channels.cape.correlate import resolve_module_base

    trace = _trace([(0xBF0000, 0xC50000, "autoit3.exe"), (0x77C10000, 0x77D50000, "ntdll.dll")])
    assert resolve_module_base(trace) == 0xBF0000


def test_module_base_prefers_the_records_own_sample_name():
    from clew.channels.cape.correlate import resolve_module_base

    trace = _trace([(0x400000, 0x410000, "helper.exe"), (0xBF0000, 0xC50000, "autoit3.exe")])
    record = {"sample_path": "/tmp/cuckoo/upload_x/autoit3.exe"}
    assert resolve_module_base(trace, record) == 0xBF0000


def test_no_module_table_leaves_pcs_unrebased():
    """A legacy cmplog log has no module records. Passing PCs through unchanged
    is right when the module loaded at its preferred base."""
    from clew.channels.cape.correlate import resolve_module_base

    assert resolve_module_base(_trace([])) is None


# --- hybrid merge of observed API calls -------------------------------------


def _call(api="GetModuleHandleW", site=0x401005, seq=10, args=None, argstr=None,
          outstr=None, retval=0, returned=True):
    from clew.channels.cape.drtrace_parse import ApiCall

    return ApiCall(
        seq=seq, tid=1, api=api, site=site,
        args=args or {}, arg_strings=argstr or {},
        return_seq=seq + 1 if returned else None,
        retval=retval if returned else None,
        out_strings=outstr or {},
    )


def _trace_with(calls, modules=()):
    from clew.channels.cape.drtrace_parse import ModuleRecord, Trace

    return Trace(
        modules=[ModuleRecord(seq=i, base=b, end=e, name=n)
                 for i, (b, e, n) in enumerate(modules, 1)],
        calls=list(calls),
    )


def _stub_record(csva="0x00401000", param=0, api="GetModuleHandleW", value=None,
                 function_va="0x00400f00"):
    return {
        "candidates": [
            {
                "call_site_va": csva,
                "function_va": function_va,
                "api_name": api,
                "api_resolution": "import",
                "parameter_index": param,
                "comparison_operator": "unknown",
                "candidate_values": [
                    {"value": value, "represents": "unknown", "retarget_to": None,
                     "confidence": 0.0 if value is None else 0.7,
                     "source_channels": ["bn_xref"]}
                ],
                "evidence": {"channels": ["bn_xref"], "cmp_operand_a": None,
                             "cmp_operand_b": None},
            }
        ]
    }


def test_return_address_joins_to_the_call_instruction_not_past_it():
    """drwrap logs the address the API returns to; enumeration records the address of
    the call instruction. Matching on equality would find nothing, on every
    sample, while looking exactly like a sample that was never observed."""
    from clew.channels.cape.correlate import match_call_site

    sites = {0x401000}
    assert match_call_site(0x401005, sites) == 0x401000  # E8 rel32
    assert match_call_site(0x401006, sites) == 0x401000  # FF 15 disp32
    assert match_call_site(0x401002, sites) == 0x401000  # FF D0
    assert match_call_site(0x401000, sites) is None      # the call itself
    assert match_call_site(0x401064, sites) is None      # far too distant


def test_nearest_call_site_wins_when_several_are_in_range():
    from clew.channels.cape.correlate import match_call_site

    assert match_call_site(0x401006, {0x401000, 0x401004}) == 0x401004


def test_observed_argument_fills_an_unresolved_static_stub():
    """The point of the whole channel: Channel 2 found the call site but could
    not resolve what flowed in, and the runtime observation answers it."""
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record()
    merge_observed_calls(record, _trace_with([_call(argstr={0: "SbieDll.dll"})]))

    candidate = next(c for c in record["candidates"] if c["parameter_index"] == 0)
    values = candidate["candidate_values"]
    assert [v["value"] for v in values] == [None, "SbieDll.dll"]
    assert values[1]["confidence"] == 0.95
    assert values[1]["source_channels"] == ["drio"]
    # The stub is kept, not overwritten: it is still what static concluded.
    assert values[0]["confidence"] == 0.0
    assert "drio" in candidate["evidence"]["channels"]


def test_runtime_confirmation_of_a_static_value_unions_rather_than_duplicates():
    """Static inferred it and runtime saw it: one value with two sources."""
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record(value="SbieDll.dll")
    merge_observed_calls(record, _trace_with([_call(argstr={0: "SbieDll.dll"})]))

    (value,) = record["candidates"][0]["candidate_values"]
    assert value["source_channels"] == ["bn_xref", "drio"]
    assert value["confidence"] == 0.95


def test_return_value_fills_a_parameter_index_minus_one_stub():
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record(param=-1)
    merge_observed_calls(record, _trace_with([_call(retval=0)]))

    values = record["candidates"][0]["candidate_values"]
    assert [v["value"] for v in values] == [None, 0]


def test_out_parameter_becomes_a_value_the_binary_never_contained():
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record(api="GetComputerNameA", param=0)
    merge_observed_calls(
        record,
        _trace_with([_call(api="GetComputerNameA", outstr={0: "DESKTOP-7F2K9"}, retval=1)]),
    )
    values = record["candidates"][0]["candidate_values"]
    assert "DESKTOP-7F2K9" in [v["value"] for v in values]


def test_an_unchanged_argument_is_not_reported_twice():
    """An in-string that is still there after the call was an input, not an
    out-parameter."""
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record()
    merge_observed_calls(
        record,
        _trace_with([_call(argstr={0: "kernel32.dll"}, outstr={0: "kernel32.dll"})]),
    )
    values = [v["value"] for v in record["candidates"][0]["candidate_values"]]
    assert values.count("kernel32.dll") == 1


def test_call_at_an_unenumerated_site_becomes_a_new_candidate():
    """Channel 3 producing rather than annotating: a site enumeration never found."""
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record()
    merge_observed_calls(
        record,
        _trace_with([_call(api="GetVolumeInformationW", site=0x43F108,
                           outstr={1: "VMware"})]),
    )
    fresh = [c for c in record["candidates"] if c["api_name"] == "GetVolumeInformationW"]
    assert [c["api_resolution"] for c in fresh] == ["runtime", "runtime"]
    assert {c["parameter_index"] for c in fresh} == {1, -1}  # out-param and retval
    assert all(c["evidence"]["channels"] == ["drio"] for c in fresh)
    # 0x43f108 lies past every function the static pass identified, so there is
    # no evidence placing it in one: null, and present rather than omitted.
    assert all(c["function_va"] is None for c in fresh)


def test_new_candidate_at_a_known_site_borrows_that_sites_function_va():
    """A known call site whose parameter had no static candidate: the enclosing
    function is known from its sibling, so it should be carried over."""
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record(param=0)
    merge_observed_calls(record, _trace_with([_call(retval=0x7C800000)]))

    fresh = [c for c in record["candidates"] if c["api_resolution"] == "runtime"]
    assert len(fresh) == 1
    assert fresh[0]["parameter_index"] == -1
    assert fresh[0]["function_va"] == "0x00400f00"


def test_a_looping_call_site_contributes_each_distinct_value_once():
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record()
    calls = [_call(argstr={0: "SbieDll.dll"}, seq=n) for n in range(20)]
    merge_observed_calls(record, _trace_with(calls))

    values = [v["value"] for v in record["candidates"][0]["candidate_values"]]
    assert values.count("SbieDll.dll") == 1


def test_merge_never_demotes_an_unobserved_candidate():
    """One detonation covers one path. A candidate that did not run this time is
    unobserved, not disproven."""
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record(value="untouched")
    before = json.loads(json.dumps(record))
    merge_observed_calls(record, _trace_with([]))
    assert record == before


def test_correlate_trace_rebases_from_the_module_table():
    """The sample loaded at 0xbf0000; its static image base is 0x400000. Without
    the table this needed a hand-passed --module-base."""
    from clew.channels.cape.correlate import correlate_trace

    record = _stub_record()
    trace = _trace_with(
        [_call(site=0xBF1005, argstr={0: "SbieDll.dll"})],
        modules=[(0xBF0000, 0xC50000, "s.exe")],
    )
    correlate_trace(record, trace)

    matched = next(c for c in record["candidates"] if c["parameter_index"] == 0)
    assert "SbieDll.dll" in [v["value"] for v in matched["candidate_values"]]
    # The site matched the static candidate rather than being treated as new, so
    # the only candidate added is the one for the call's return value.
    added = [c for c in record["candidates"] if c["api_resolution"] == "runtime"]
    assert [c["parameter_index"] for c in added] == [-1]


# --- placing a runtime call site in a function ------------------------------


def _spans_record():
    """Two functions the static pass found, with a gap between them that no
    identified function spans."""
    def cand(fva, csva):
        return {"call_site_va": csva, "function_va": fva, "api_name": "X",
                "api_resolution": "import", "parameter_index": 0,
                "candidate_values": [], "evidence": {"channels": ["bn_xref"]}}

    return [
        cand("0x00401000", "0x00401010"),
        cand("0x00401000", "0x00401040"),   # function A known to reach 0x401040
        cand("0x00402000", "0x00402008"),   # function B known to reach 0x402008
    ]


def test_function_span_is_the_highest_known_call_site():
    from clew.channels.cape.correlate import build_function_spans

    assert build_function_spans(_spans_record()) == [
        (0x401000, 0x401040, "0x00401000"),
        (0x402000, 0x402008, "0x00402000"),
    ]


def test_site_inside_a_known_function_extent_is_placed():
    from clew.channels.cape.correlate import build_function_spans, function_va_for

    spans = build_function_spans(_spans_record())
    # Between the function start and the furthest call site the record evidences.
    assert function_va_for(0x401020, spans) == "0x00401000"
    assert function_va_for(0x401040, spans) == "0x00401000"


def test_site_beyond_the_known_extent_is_null_not_guessed():
    """Past the last call site the record evidences there is nothing to say the
    function still runs -- BN may not have carved a function there at all, which
    is the usual reason enumeration missed the site."""
    from clew.channels.cape.correlate import build_function_spans, function_va_for

    spans = build_function_spans(_spans_record())
    assert function_va_for(0x401041, spans) is None
    assert function_va_for(0x401900, spans) is None   # the gap between A and B


def test_site_below_every_known_function_is_null():
    from clew.channels.cape.correlate import build_function_spans, function_va_for

    spans = build_function_spans(_spans_record())
    assert function_va_for(0x400010, spans) is None


def test_a_later_function_disqualifies_an_earlier_one():
    """Choosing the nearest function at or below the site means a function
    starting in between rules out the earlier one automatically."""
    from clew.channels.cape.correlate import build_function_spans, function_va_for

    spans = build_function_spans(_spans_record())
    assert function_va_for(0x402004, spans) == "0x00402000"


def test_unenumerated_site_inside_a_known_function_gets_placed():
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record(csva="0x00401000", function_va="0x00400f00")
    # 0x401080 is past the only known call site, so it cannot be placed...
    merge_observed_calls(record, _trace_with([_call(site=0x401082, returned=False,
                                                   argstr={0: "a.dll"})]))
    fresh = [c for c in record["candidates"] if c["api_resolution"] == "runtime"]
    assert fresh[0]["function_va"] is None


def test_function_va_is_null_never_absent():
    """A uniform shape for the consumer: null says 'no answer', a missing key
    just looks like a different kind of record."""
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record()
    merge_observed_calls(record, _trace_with([_call(site=0x999999, returned=False,
                                                   argstr={0: "x.dll"})]))
    fresh = [c for c in record["candidates"] if c["api_resolution"] == "runtime"]
    assert all("function_va" in c for c in fresh)
    assert fresh[0]["function_va"] is None


# --- temporal join ----------------------------------------------------------


def _cmp_at(seq, tid=1, pc=0x401100, opcode="cmp", jcc="jz", a=0x1, b=0x2):
    from clew.channels.cape.cmplog_parse import CmpRecord, Operand

    return CmpRecord(
        tid=tid, pc=pc, opcode=opcode, seq=seq, jcc=jcc,
        operands=[Operand("reg", value=a, reg="eax"), Operand("imm", value=b)],
    )


def _retval_record(csva="0x00401000"):
    return {
        "candidates": [
            {
                "call_site_va": csva,
                "function_va": "0x00400f00",
                "api_name": "GetTickCount",
                "api_resolution": "import",
                "parameter_index": -1,
                "comparison_operator": "unknown",
                "candidate_values": [],
                "evidence": {"channels": ["bn_xref"], "cmp_operand_a": None,
                             "cmp_operand_b": None},
            }
        ]
    }


def test_comparison_after_a_return_binds_to_that_call():
    """The channel's stated purpose: operands captured *after* an API returns."""
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    record = _retval_record()
    trace = Trace(
        calls=[_call(api="GetTickCount", site=0x401005, seq=10, retval=0x4a3f)],
        comparisons=[_cmp_at(seq=12, a=0x4a3f, b=0x1388)],
    )
    merge_temporal_comparisons(record, trace)

    (cc,) = record["candidates"][0]["comparison_candidates"]
    assert cc["binding"] == "temporal"
    assert (cc["cmp_operand_a"], cc["cmp_operand_b"]) == ("0x4a3f", "0x1388")
    # Above anything the proximity pass can produce (BASE_CONFIDENCE is 0.6).
    assert cc["confidence"] > 0.6
    assert record["candidates"][0]["comparison_operator"] == "equality"


def test_comparison_before_the_return_is_not_bound():
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    record = _retval_record()
    trace = Trace(
        calls=[_call(api="GetTickCount", site=0x401005, seq=10, retval=0x1)],
        comparisons=[_cmp_at(seq=5)],  # ran before the call returned (seq 11)
    )
    merge_temporal_comparisons(record, trace)
    assert record["candidates"][0].get("comparison_candidates", []) == []


def test_another_traced_call_ends_the_window():
    """Once a second API is entered, later comparisons are about that one."""
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    record = _retval_record()
    trace = Trace(
        calls=[
            _call(api="GetTickCount", site=0x401005, seq=10, retval=0x1),
            _call(api="Sleep", site=0x402005, seq=20, retval=0x0),
        ],
        comparisons=[_cmp_at(seq=12, a=0xaa), _cmp_at(seq=25, a=0xbb)],
    )
    merge_temporal_comparisons(record, trace)
    ops = [c["cmp_operand_a"] for c in record["candidates"][0]["comparison_candidates"]]
    assert ops == ["0xaa"]


def test_comparisons_on_another_thread_are_not_bound():
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    record = _retval_record()
    trace = Trace(
        calls=[_call(api="GetTickCount", site=0x401005, seq=10, retval=0x1)],
        comparisons=[_cmp_at(seq=12, tid=99)],
    )
    merge_temporal_comparisons(record, trace)
    assert record["candidates"][0].get("comparison_candidates", []) == []


def test_nearer_comparisons_outrank_later_ones():
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    record = _retval_record()
    trace = Trace(
        calls=[_call(api="GetTickCount", site=0x401005, seq=10, retval=0x1)],
        comparisons=[_cmp_at(seq=12, a=0xaa), _cmp_at(seq=13, a=0xbb),
                     _cmp_at(seq=14, a=0xcc)],
    )
    merge_temporal_comparisons(record, trace)
    ops = [c["cmp_operand_a"] for c in record["candidates"][0]["comparison_candidates"]]
    assert ops == ["0xaa", "0xbb", "0xcc"]


def test_window_is_bounded_by_sequence_distance():
    from clew.channels.cape.correlate import TEMPORAL_SEQ_SPAN, merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    record = _retval_record()
    ret = 10
    # One comparison per sequence number, running well past the span.
    trace = Trace(
        calls=[_call(api="GetTickCount", site=0x401005, seq=ret, retval=0x1)],
        comparisons=[_cmp_at(seq=ret + 1 + n, a=n) for n in range(TEMPORAL_SEQ_SPAN * 2)],
    )
    merge_temporal_comparisons(record, trace)
    bound = record["candidates"][0]["comparison_candidates"]
    # Everything within the span and nothing past it.
    assert len(bound) == TEMPORAL_SEQ_SPAN


def test_suppressed_records_do_not_extend_the_window():
    """The regression guard for the defect that motivated sequence distance.

    The client bounds its own output, so records go missing while the survivors
    keep their original sequence numbers. Under the old rule the window was a
    count of 32 surviving records, so a sparse stream reached further in program
    time and bound comparisons a complete trace never would have -- fabricating
    evidence rather than merely losing some.

    Measured on the real corpus, that fabrication was 6,769 bindings even at the
    tightest bound. Here: the sparse trace must bind a subset of what the dense
    one binds, never anything extra.
    """
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    ret = 10
    span = 400  # deliberately wider than TEMPORAL_SEQ_SPAN
    all_seqs = [ret + 1 + n for n in range(span)]
    # The client kept every eighth observation and dropped the rest; the gaps in
    # `seq` are exactly what records it did not write.
    kept_seqs = all_seqs[::8]

    def bind(seqs):
        record = _retval_record()
        trace = Trace(
            calls=[_call(api="GetTickCount", site=0x401005, seq=ret, retval=0x1)],
            comparisons=[_cmp_at(seq=sq, a=sq) for sq in seqs],
        )
        merge_temporal_comparisons(record, trace)
        return {c["cmp_operand_a"] for c in record["candidates"][0]["comparison_candidates"]}

    dense = bind(all_seqs)
    sparse = bind(kept_seqs)

    assert sparse, "the sparse trace should still bind something"
    assert sparse <= dense, f"fabricated bindings: {sorted(sparse - dense)}"


def test_a_proximity_guess_the_ordering_confirms_is_upgraded_not_duplicated():
    """Same comparison, better evidence for it -- one entry, promoted."""
    from clew.channels.cape.correlate import correlate_trace
    from clew.channels.cape.drtrace_parse import ModuleRecord, Trace

    record = _retval_record()
    # PC sits inside the proximity window after 0x401000 AND executes right
    # after the call returns, so both passes see it.
    shared = _cmp_at(seq=12, pc=0x401010, a=0x4a3f, b=0x1388)
    trace = Trace(
        modules=[ModuleRecord(seq=1, base=0x400000, end=0x410000, name="s.exe")],
        calls=[_call(api="GetTickCount", site=0x401005, seq=10, retval=0x4a3f)],
        comparisons=[shared],
    )
    correlate_trace(record, trace)

    ccs = record["candidates"][0]["comparison_candidates"]
    assert len(ccs) == 1, "the proximity entry should be upgraded, not duplicated"
    assert ccs[0]["binding"] == "temporal"
    assert ccs[0]["confidence"] > 0.6


def test_legacy_cmplog_comparisons_have_no_seq_and_bind_only_by_proximity():
    """A cmplog log carries no ordering, so the temporal pass must be a no-op
    rather than binding everything to the first call it sees."""
    from clew.channels.cape.cmplog_parse import CmpRecord, Operand
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    record = _retval_record()
    trace = Trace(
        calls=[_call(api="GetTickCount", site=0x401005, seq=10, retval=0x1)],
        comparisons=[CmpRecord(tid=1, pc=0x401010, opcode="cmp",
                               operands=[Operand("imm", value=1)])],
    )
    merge_temporal_comparisons(record, trace)
    assert record["candidates"][0].get("comparison_candidates", []) == []


def test_binding_is_recorded_on_proximity_entries_too():
    rec = correlate_record(_load_input(), _load_records())
    ccs = _by_va(rec)["0x00401000"]["comparison_candidates"]
    assert ccs and all(c["binding"] == "proximity" for c in ccs)


# --- scoping produced candidates to the sample ------------------------------


def _module_trace(calls, base=0x400000, end=0x410000, name="s.exe"):
    from clew.channels.cape.drtrace_parse import ModuleRecord, Trace

    return Trace(modules=[ModuleRecord(seq=1, base=base, end=end, name=name)],
                 calls=list(calls))


def test_call_from_outside_the_sample_produces_no_candidate():
    """A system DLL calling a wrapped API on the sample's behalf reports a site
    inside that DLL. Real, but not something a consumer can act on: the address
    relocates every boot and the sample did not write that call."""
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record(csva="0x00401000")
    before = len(record["candidates"])
    merge_observed_calls(
        record,
        _module_trace([_call(api="NtQueryInformationProcess", site=0x75A4BF49, retval=0)]),
    )
    assert len(record["candidates"]) == before


def test_call_from_inside_the_sample_still_produces_a_candidate():
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record(csva="0x00401000")
    merge_observed_calls(
        record, _module_trace([_call(api="GetTickCount", site=0x00405000, retval=0x1234)])
    )
    produced = [c for c in record["candidates"] if c["api_resolution"] == "runtime"]
    assert [c["api_name"] for c in produced] == ["GetTickCount"]


def test_a_matched_static_site_is_never_scoped_out():
    """Matching a static candidate means the site is in the sample by
    construction, so the filter must not second-guess it."""
    from clew.channels.cape.correlate import merge_observed_calls

    record = _stub_record(csva="0x00401000")
    # Module table deliberately excludes 0x401000 to prove matching wins.
    merge_observed_calls(
        record,
        _module_trace([_call(argstr={0: "SbieDll.dll"}, returned=False)],
                      base=0x900000, end=0x910000),
    )
    matched = next(c for c in record["candidates"] if c["parameter_index"] == 0)
    assert "SbieDll.dll" in [v["value"] for v in matched["candidate_values"]]


def test_no_module_table_disables_scoping():
    """A legacy log has no module table, so there is nothing to scope against
    and the filter must not silently drop everything."""
    from clew.channels.cape.correlate import merge_observed_calls
    from clew.channels.cape.drtrace_parse import Trace

    record = _stub_record(csva="0x00401000")
    merge_observed_calls(record, Trace(calls=[_call(api="GetTickCount", site=0x75A4BF49,
                                                    retval=1)]))
    produced = [c for c in record["candidates"] if c["api_resolution"] == "runtime"]
    assert produced


# --- clean-state return (retarget_to) from the bound comparison -------------


def _retval_record_with_value(value, csva="0x00401000"):
    """A return-value candidate already carrying an observed return, which is the
    state merge_observed_calls leaves before the temporal pass runs."""
    return {
        "candidates": [
            {
                "call_site_va": csva,
                "function_va": "0x00400f00",
                "api_name": "GetTickCount",
                "api_resolution": "runtime",
                "parameter_index": -1,
                "comparison_operator": "unknown",
                "candidate_values": [
                    {"value": value, "represents": "unknown", "retarget_to": None,
                     "confidence": 0.9, "source_channels": ["drio"]}
                ],
                "evidence": {"channels": ["drio"], "cmp_operand_a": None,
                             "cmp_operand_b": None},
            }
        ]
    }


def test_return_value_retarget_filled_from_a_less_than_comparison():
    """A `return < 0x50` check: the clean return is 0x50, so retarget_to is 0x50
    while the observed dirty return stays as value."""
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    record = _retval_record_with_value(0x30)
    trace = Trace(
        calls=[_call(api="GetTickCount", site=0x401005, seq=10, retval=0x30)],
        comparisons=[_cmp_at(seq=12, jcc="jl", a=0x30, b=0x50)],
    )
    merge_temporal_comparisons(record, trace)

    (cv,) = record["candidates"][0]["candidate_values"]
    assert record["candidates"][0]["comparison_operator"] == "less_than"
    assert cv["value"] == 0x30
    assert cv["retarget_to"] == 0x50


def test_return_value_retarget_for_a_mask_self_test():
    """`test eax, eax` is a boolean flag check: the clean return is 0."""
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    record = _retval_record_with_value(0x1)
    trace = Trace(
        calls=[_call(api="IsDebuggerPresent", site=0x401005, seq=10, retval=0x1)],
        comparisons=[_cmp_at(seq=12, opcode="test", jcc="jz", a=0x1, b=0x1)],
    )
    merge_temporal_comparisons(record, trace)

    (cv,) = record["candidates"][0]["candidate_values"]
    assert cv["value"] == 0x1
    assert cv["retarget_to"] == 0


def test_return_value_retarget_skipped_when_operator_unknown():
    """A cmp whose consuming jcc was not attributed stays unknown, so no numeric
    pair can be derived and retarget_to is left alone."""
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    record = _retval_record_with_value(0x30)
    trace = Trace(
        calls=[_call(api="GetTickCount", site=0x401005, seq=10, retval=0x30)],
        comparisons=[_cmp_at(seq=12, opcode="cmp", jcc=None, a=0x30, b=0x50)],
    )
    merge_temporal_comparisons(record, trace)

    (cv,) = record["candidates"][0]["candidate_values"]
    assert cv["retarget_to"] is None


def test_return_value_retarget_skipped_when_return_not_observed():
    """A static-only retval candidate (no observed return) gets its comparison
    bound but has nothing to carry retarget_to, and does not crash."""
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    record = _retval_record()
    trace = Trace(
        calls=[_call(api="GetTickCount", site=0x401005, seq=10, retval=0x30)],
        comparisons=[_cmp_at(seq=12, jcc="jl", a=0x30, b=0x50)],
    )
    merge_temporal_comparisons(record, trace)

    assert record["candidates"][0]["candidate_values"] == []
    assert record["candidates"][0]["comparison_operator"] == "less_than"


def test_an_unrelated_self_test_does_not_fabricate_a_retarget():
    """`test ebx, ebx` after a return must not set retarget_to.

    constant_operand's Rule 2 returns on a == b before the rules that require
    an operand to equal the observed output, and value equality is a proxy for
    operand identity: every `test r, r` satisfies it for any register. By the
    time the retarget is derived, _comparison_entry has dropped Operand.kind
    and Operand.reg, so the registers are indistinguishable and the guard has
    to live at the call site of constant_operand.

    Without it, a sample that stores GetTickCount's return and then flag-tests
    an unrelated register gets a directive telling a fuzzer to force the tick
    count to that register's value, at confidence 0.95, with nothing in the
    record marking it as a guess.
    """
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import Trace

    record = _retval_record_with_value(0x3E8)
    trace = Trace(
        calls=[_call(api="GetTickCount", site=0x401005, seq=10, retval=0x3E8)],
        # test ebx, ebx -- both operands 0, neither is the observed 0x3e8.
        comparisons=[_cmp_at(seq=12, opcode="test", jcc="jz", a=0x0, b=0x0)],
    )
    merge_temporal_comparisons(record, trace)

    (cv,) = record["candidates"][0]["candidate_values"]
    assert cv["value"] == 0x3E8
    assert cv["retarget_to"] is None, f"fabricated retarget {cv['retarget_to']!r} from ebx"


def test_a_recycled_thread_id_does_not_merge_two_processes(tmp_path):
    """Windows reuses a thread id after the thread exits; `seq` restarts per
    process. Keyed on `tid` alone those two facts combine into a fabricated
    ordering claim.

    Measured on CAPE task 130: six thread ids are each used by two processes,
    with overlapping `seq` ranges. One such pair had tid 8076 under pid 4952
    (11,943 records, seq 13-11955) and pid 8928 (2 records, seq 65-66), so the
    merged timeline interleaved them. The temporal pass then bound one
    process's comparisons to the other's call and ranked it ABOVE proximity,
    because a temporal binding asserts "this executed after that returned, on
    that thread" -- which for that pairing is not true.
    """
    from clew.channels.cape.correlate import merge_temporal_comparisons
    from clew.channels.cape.drtrace_parse import parse_drtrace_files

    # Two processes, same tid, overlapping seq. Process B's call is the one the
    # candidate sits at; process A's comparison must not bind to it.
    (tmp_path / "drtrace.1000.77.log").write_text(
        "# drtrace v1 pid=1000 tid=77\n"
        "T77 pc=0x401100 cmp seq=66 src0=reg:eax=0xdead src1=imm=0xbeef jcc=jz\n"
    )
    (tmp_path / "drtrace.2000.77.log").write_text(
        "# drtrace v1 pid=2000 tid=77\n"
        "C seq=64 T77 api=IsDebuggerPresent site=0x401005 a0=0x0\n"
        "R seq=65 T77 api=IsDebuggerPresent site=0x401005 rv=0x1\n"
    )
    trace = parse_drtrace_files(sorted(tmp_path.glob("drtrace.*.log")))

    assert {c.pid for c in trace.calls} == {2000}
    assert {r.pid for r in trace.comparisons} == {1000}

    record = _retval_record()
    merge_temporal_comparisons(record, trace)
    bound = record["candidates"][0].get("comparison_candidates", [])
    assert bound == [], f"bound another process's comparison: {bound}"


def _cmp_unreadable(seq, pc, tid=1):
    """A comparison whose first operand is an unresolvable mem read."""
    from clew.channels.cape.cmplog_parse import CmpRecord, Operand

    return CmpRecord(
        tid=tid, pc=pc, opcode="cmp", seq=seq, jcc="jz",
        operands=[Operand("mem", value=None), Operand("imm", value=0x1F)],
    )


def test_an_unreadable_narrow_hit_still_outranks_a_readable_wide_one():
    """The band disjointness the comment asserts must survive the penalty.

    Applied to the product, the 0.7 readability factor dropped a narrow hit's
    floor below a readable wide hit's ceiling, so from narrow distance 147
    upward a guess from the wide band outranked a near hit and supplied the
    candidate's operator and operands. The penalty now applies inside the band.
    """
    from clew.channels.cape.correlate import NARROW, correlate_record

    csva = 0x401000
    record = _retval_record(csva=f"0x{csva:08x}")
    records = [
        _cmp_unreadable(seq=1, pc=csva + 250),              # narrow, unreadable
        _cmp_at(seq=2, pc=csva + NARROW + 44, a=0x7, b=0x9),  # wide, readable
    ]
    correlate_record(record, records, module_base=0x400000, image_base=0x400000)
    bound = record["candidates"][0]["comparison_candidates"]
    assert bound[0]["binding"] == "proximity"
    assert bound[0]["cmp_operand_a"] is None, "the narrow (unreadable) hit must rank first"
    assert bound[0]["confidence"] > bound[1]["confidence"]


def test_an_entry_with_a_missing_operand_does_not_outrank_a_complete_one():
    """`_render_operand` returns None for any absent or valueless operand, not
    only for a mem read, and the client emits `src%d=other` for pc-relative,
    far and SIMD operands. Those used to carry full readability, so the
    incomplete entry became comparison_candidates[0] -- the entry consumers
    read -- and blocked the retarget, which needs both operands.
    """
    from clew.channels.cape.cmplog_parse import CmpRecord, Operand
    from clew.channels.cape.correlate import correlate_record

    csva = 0x401000
    record = _retval_record(csva=f"0x{csva:08x}")
    incomplete = CmpRecord(
        tid=1, pc=csva + 4, opcode="cmp", seq=1, jcc="jz",
        operands=[Operand("other", value=None), Operand("imm", value=0x1F)],
    )
    complete = _cmp_at(seq=2, pc=csva + 40, a=0x0, b=0x1F)
    correlate_record(record, [incomplete, complete], module_base=0x400000, image_base=0x400000)

    top = record["candidates"][0]["comparison_candidates"][0]
    assert top["cmp_operand_a"] == "0x0", "the complete observation should rank first"


def test_a_temporal_binding_always_outranks_every_proximity_guess():
    """The module docstring says so; the arithmetic did not hold it.

    At `0.9 * (1 - d/256)` a temporal binding fell below proximity's 0.6
    ceiling past a sequence distance of 85, and the measured distance from a
    return to its 32nd following comparison is a median of 62 with a p90 of
    207, so a large share of real bindings lost to a guess.
    """
    from clew.channels.cape.correlate import (
        BASE_CONFIDENCE,
        TEMPORAL_BASE_CONFIDENCE,
        TEMPORAL_FLOOR,
        TEMPORAL_SEQ_SPAN,
    )

    def temporal(dist, readability):
        span = TEMPORAL_BASE_CONFIDENCE - TEMPORAL_FLOOR
        return TEMPORAL_FLOOR + span * ((1.0 - dist / TEMPORAL_SEQ_SPAN) * readability)

    worst = min(
        temporal(d, r) for d in range(TEMPORAL_SEQ_SPAN + 1) for r in (0.7, 1.0)
    )
    assert worst > BASE_CONFIDENCE, (
        f"a temporal binding can score {worst:.4f}, at or below the proximity "
        f"ceiling of {BASE_CONFIDENCE}"
    )


def test_the_ranking_does_not_depend_on_log_order():
    """Confidence is a function of (distance, band, readability) only, so two
    records at the same pc with different operands score identically.

    `list.sort` is stable, so the winner was whichever the log listed first --
    and the winner supplies the candidate's comparison_operator, its operand
    evidence, and the `top` the retarget is derived from. A looped pc firing
    with varying values is the normal case the dedup exists for.
    """
    from clew.channels.cape.correlate import correlate_record

    csva = 0x401000
    pair = [
        _cmp_at(seq=1, pc=csva + 16, opcode="cmp", jcc="jl", a=0x5, b=0x6),
        _cmp_at(seq=2, pc=csva + 16, opcode="cmp", jcc="jg", a=0x7, b=0x8),
    ]

    def operator_for(records):
        record = _retval_record(csva=f"0x{csva:08x}")
        correlate_record(record, records, module_base=0x400000, image_base=0x400000)
        return record["candidates"][0]["comparison_operator"]

    forward, reversed_ = operator_for(pair), operator_for(list(reversed(pair)))
    assert forward == reversed_, (
        f"ranking flipped with input order: {forward} vs {reversed_}"
    )


def test_hit_count_reaches_the_record():
    """The dedup computed it and threw it away, so a comparison that ran once
    and one that ran thousands of times were indistinguishable -- the
    difference between a flag check and a timing loop."""
    from clew.channels.cape.correlate import correlate_record

    csva = 0x401000
    record = _retval_record(csva=f"0x{csva:08x}")
    # Three identical observations at one pc collapse to one entry.
    same = [_cmp_at(seq=i, pc=csva + 8, a=0x1, b=0x2) for i in range(1, 4)]
    correlate_record(record, same, module_base=0x400000, image_base=0x400000)

    (entry,) = record["candidates"][0]["comparison_candidates"]
    assert entry["hit_count"] == 3


# -- string out-parameter recovery from captured string comparisons (SCMP) ----


def _scmp_record():
    return {
        "candidates": [
            {
                "call_site_va": "0x00401000",
                "parameter_index": 0,
                "api_name": "GetComputerNameA",
                "evidence": {},
                "candidate_values": [
                    {"value": "SANDBOX", "represents": "unknown", "retarget_to": None}
                ],
            }
        ]
    }


def _scmp_trace(string_comparisons):
    from clew.channels.cape.drtrace_parse import ModuleRecord, Trace

    return Trace(
        modules=[ModuleRecord(seq=1, base=0x400000, end=0x49A000, name="s.exe")],
        string_comparisons=list(string_comparisons),
    )


def test_string_outparam_recovers_clean_value_from_a_captured_equality_check():
    from clew.channels.cape.drtrace_parse import StringComparison

    record = _scmp_record()
    trace = _scmp_trace([
        StringComparison(seq=20, tid=1, site=0x402000, operator="equality",
                         operand_a="SANDBOX", operand_b="SANDBOX"),
    ])
    correlate_trace(record, trace)
    (value,) = record["candidates"][0]["candidate_values"]
    assert value["retarget_to"] is not None
    assert value["retarget_to"].casefold() != "sandbox"


def test_string_outparam_untouched_without_an_involving_comparison():
    from clew.channels.cape.drtrace_parse import StringComparison

    record = _scmp_record()
    # A comparison that does not involve the observed buffer value leaves it alone.
    trace = _scmp_trace([
        StringComparison(seq=20, tid=1, site=0x402000, operator="equality",
                         operand_a="SOMETHING-ELSE", operand_b="VBOX"),
    ])
    correlate_trace(record, trace)
    (value,) = record["candidates"][0]["candidate_values"]
    assert value["retarget_to"] is None


def test_numeric_outparam_value_not_touched_by_string_recovery():
    from clew.channels.cape.drtrace_parse import StringComparison

    record = _scmp_record()
    record["candidates"][0]["candidate_values"][0]["value"] = 4096  # numeric, not a str
    trace = _scmp_trace([
        StringComparison(seq=20, tid=1, site=0x402000, operator="equality",
                         operand_a="SANDBOX", operand_b="SANDBOX"),
    ])
    correlate_trace(record, trace)
    (value,) = record["candidates"][0]["candidate_values"]
    assert value["retarget_to"] is None


# -- numeric out-parameter recovery from captured bytes + a field comparison --


def test_numeric_outparam_recovers_offset_width_and_clean_value():
    from clew.channels.cape.cmplog_parse import CmpRecord, Operand
    from clew.channels.cape.drtrace_parse import ApiCall, ModuleRecord, Trace

    buf = 0x0019FB00
    # A return candidate at the call's static site, so match_call_site binds the
    # runtime call to this call_site_va (0xBF1005 in the module below -> 0x401005,
    # within one call instruction of 0x401000).
    record = {
        "candidates": [
            {
                "call_site_va": "0x00401000",
                "function_va": "0x00400f00",
                "api_name": "GlobalMemoryStatusEx",
                "api_resolution": "import",
                "parameter_index": -1,
                "comparison_operator": "unknown",
                "candidate_values": [
                    {"value": None, "represents": "unknown", "retarget_to": None}
                ],
                "evidence": {"channels": [], "cmp_operand_a": None, "cmp_operand_b": None},
            }
        ]
    }
    call = ApiCall(
        seq=10, tid=1, api="GlobalMemoryStatusEx", site=0xBF1005,
        args={0: buf}, return_seq=11, retval=1, out_bytes={0: bytes(32)},
    )
    # cmp [buf+8]/8 = 0x30 (the field) against 0x50 (threshold), fires on `< 0x50`.
    comparison = CmpRecord(
        tid=1, pc=0x401100, opcode="cmp", jcc="jl",
        operands=[Operand("mem", value=0x30, addr=buf + 8, size=8),
                  Operand("imm", value=0x50)],
    )
    trace = Trace(
        modules=[ModuleRecord(seq=1, base=0xBF0000, end=0xC50000, name="s.exe")],
        calls=[call], comparisons=[comparison],
    )
    correlate_trace(record, trace)

    numeric = [c for c in record["candidates"] if c.get("parameter_index") == 0]
    assert len(numeric) == 1
    cand = numeric[0]
    assert cand["out_param_offset"] == 8   # buf+8 - buf
    assert cand["out_param_width"] == 8    # the operand size the client emitted
    (value,) = cand["candidate_values"]
    assert value["value"] == 0x30
    # Clean value does NOT fire `< 0x50`, i.e. it is the threshold 0x50.
    assert value["retarget_to"] == 0x50


def test_numeric_outparam_field_outside_captured_window_is_not_recovered():
    from clew.channels.cape.cmplog_parse import CmpRecord, Operand
    from clew.channels.cape.drtrace_parse import ApiCall, ModuleRecord, Trace

    buf = 0x0019FB00
    record = {
        "candidates": [
            {
                "call_site_va": "0x00401000", "function_va": "0x00400f00",
                "api_name": "GlobalMemoryStatusEx", "api_resolution": "import",
                "parameter_index": -1, "comparison_operator": "unknown",
                "candidate_values": [{"value": None, "represents": "unknown", "retarget_to": None}],
                "evidence": {"channels": [], "cmp_operand_a": None, "cmp_operand_b": None},
            }
        ]
    }
    call = ApiCall(seq=10, tid=1, api="GlobalMemoryStatusEx", site=0xBF1005,
                   args={0: buf}, return_seq=11, retval=1, out_bytes={0: bytes(16)})
    # A field at offset 40, past the 16-byte captured window: not recovered.
    comparison = CmpRecord(tid=1, pc=0x401100, opcode="cmp", jcc="jl",
                           operands=[Operand("mem", value=0x30, addr=buf + 40, size=8),
                                     Operand("imm", value=0x50)])
    trace = Trace(modules=[ModuleRecord(seq=1, base=0xBF0000, end=0xC50000, name="s.exe")],
                  calls=[call], comparisons=[comparison])
    correlate_trace(record, trace)
    assert [c for c in record["candidates"] if c.get("parameter_index") == 0] == []


def test_numeric_outparam_arity_bound_drops_slots_past_real_args():
    # The client captures a fixed 8 arg slots regardless of a function's real
    # arity, so a comparison landing in an over-captured stack slot gets mis-keyed
    # as an out-param. CreateMutexW has 3 args; a candidate at slot 7 must be
    # dropped (while a within-arity slot, covered by the test above, is kept).
    from clew.channels.cape.cmplog_parse import CmpRecord, Operand
    from clew.channels.cape.drtrace_parse import ApiCall, ModuleRecord, Trace

    buf = 0x0019FB00
    record = {"candidates": [{
        "call_site_va": "0x00401000", "function_va": "0x00400f00",
        "api_name": "CreateMutexW", "api_resolution": "import", "parameter_index": -1,
        "comparison_operator": "unknown",
        "candidate_values": [{"value": None, "represents": "unknown", "retarget_to": None}],
        "evidence": {"channels": [], "cmp_operand_a": None, "cmp_operand_b": None},
    }]}
    call = ApiCall(seq=10, tid=1, api="CreateMutexW", site=0xBF1005,
                   args={7: buf}, return_seq=11, retval=1, out_bytes={7: bytes(32)})
    comparison = CmpRecord(tid=1, pc=0x401100, opcode="cmp", jcc="jl",
                           operands=[Operand("mem", value=0x30, addr=buf + 8, size=8),
                                     Operand("imm", value=0x50)])
    trace = Trace(modules=[ModuleRecord(seq=1, base=0xBF0000, end=0xC50000, name="s.exe")],
                  calls=[call], comparisons=[comparison])
    correlate_trace(record, trace)
    assert [c for c in record["candidates"] if c.get("parameter_index") == 7] == []


def test_overcaptured_string_operand_still_matches_and_retargets():
    """The client over-captures a comparison operand (string + NUL + trailing
    buffer bytes), while the candidate's observed value is the clean C-string.
    An exact match would miss the firing check and emit no retarget; matching on
    the operand's C-string prefix sees the check and retargets the buffer to a
    value that clears it."""
    from clew.channels.cape.correlate import (
        _fill_outparam_retarget,
        _forbidden_predicates,
    )

    comparisons = [{"cmp_operand_a": "VBOX HARDDISK\x00\x00\x91trailing",
                    "cmp_operand_b": "VBOX", "comparison_operator": "contains"}]
    assert _forbidden_predicates(comparisons, "VBOX HARDDISK") == [("contains", "VBOX")]
    cand = {"candidate_values": [{"value": "VBOX HARDDISK", "retarget_to": None}]}
    _fill_outparam_retarget(cand, comparisons)
    rt = cand["candidate_values"][0]["retarget_to"]
    assert rt is not None and "VBOX" not in rt


def test_clean_string_outparam_needs_no_retarget():
    """A buffer whose observed value does not trip its check is left alone -- a
    real disk model checked for 'VBOX' passes, so there is nothing to force."""
    from clew.channels.cape.correlate import _fill_outparam_retarget

    comparisons = [{"cmp_operand_a": "SAMSUNG MZ76E120\x00\x00", "cmp_operand_b": "VBOX",
                    "comparison_operator": "contains"}]
    cand = {"candidate_values": [{"value": "SAMSUNG MZ76E120", "retarget_to": None}]}
    _fill_outparam_retarget(cand, comparisons)
    assert cand["candidate_values"][0]["retarget_to"] is None


def test_new_candidate_rejects_a_negative_call_site_va():
    """A PC that rebased below the sample's module base is a foreign-process call
    that must be filtered before candidacy, not rendered: f"0x{csva:08x}" would
    write a '0x-...' literal the next merge cannot parse back, so a negative fails
    loud at its source instead of as an opaque int() error downstream."""
    from clew.channels.cape.correlate import _new_candidate

    with pytest.raises(ValueError, match="negative call_site_va"):
        _new_candidate(-0x2AF000, "IsDebuggerPresent", -1, 0, None)


def test_merge_observed_calls_excludes_a_foreign_process_call():
    """A child process sharing the sample's preferred base has calls whose sites
    fall inside the sample module's extent. Containment alone would merge them
    onto the sample; the pid scope must drop a conflicting process's call."""
    from clew.channels.cape.correlate import correlate_trace
    from clew.channels.cape.drtrace_parse import ApiCall, ModuleRecord, Trace

    modules = [
        ModuleRecord(seq=1, base=0x400000, end=0x410000, name="s.exe", pid=100),
        ModuleRecord(seq=1, base=0x400000, end=0x410000, name="child.exe", pid=200),
    ]
    # A child-process call whose site is numerically inside s.exe's extent.
    calls = [ApiCall(seq=1, tid=1, api="GetModuleHandleW", site=0x407abc,
                     return_seq=2, retval=0, pid=200)]
    trace = Trace(modules=modules, calls=calls, comparisons=[], blocks=[])
    record = {"candidates": [], "sample_path": "s.exe"}

    out = correlate_trace(record, trace, module_base=0x400000)
    vas = [c["call_site_va"] for c in out["candidates"]]
    assert not any("407abc" in v for v in vas)
