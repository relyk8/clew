"""Offline tests for the drtrace log parser.

Fixtures are written inline rather than shipped as files: the format is frozen in
the AriadneX repo's `drclient/README.md`, and a test that spells out the bytes it
expects is the clearer regression guard against drifting from it.
"""

from __future__ import annotations

from clew.channels.cape.drtrace_parse import (
    CrashRecord,
    decode_hex_string,
    parse_drtrace_files,
    parse_drtrace_lines,
)


def _hex(text: str, wide: bool = False) -> str:
    return text.encode("utf-16-le" if wide else "ascii").hex()


_CALL_LINE = (
    "C seq=10 T2224 api=GetModuleHandleW site=0x0041a2f0 "
    f'a0=0x0019fb14 s0=W:{_hex("SbieDll.dll", True)} a1=0x0'
)

# A short but complete trace: two modules, a wrapped call with a wide-string
# argument that returns NULL, an out-parameter call, a comparison carrying its
# jcc, and a capped notice.
SAMPLE_LOG = f"""\
# drtrace v1 pid=5148 tid=2224
M seq=1 base=0x00400000 end=0x0049a000 name={_hex("autoit3.exe")}
M seq=2 base=0x77c10000 end=0x77d50000 name={_hex("kernel32.dll")}
{_CALL_LINE}
R seq=11 T2224 api=GetModuleHandleW site=0x0041a2f0 rv=0x00000000
T2224 pc=0x0041a2f5 cmp seq=12 jcc=jz src0=reg:eax=0x0 src1=imm=0x0
C seq=20 T2224 api=GetComputerNameA site=0x00421b80 a0=0x0019fc00 a1=0x0019fc90
R seq=21 T2224 api=GetComputerNameA site=0x00421b80 rv=0x00000001 o0=A:{_hex("DESKTOP-7F2K9")}
# capped api=GetTickCount site=0x00412345 after 64 calls
"""


def _parse(text: str):
    return parse_drtrace_lines(text.splitlines())


def test_modules_parse_with_decoded_names():
    trace = _parse(SAMPLE_LOG)
    assert [(m.base, m.end, m.name) for m in trace.modules] == [
        (0x00400000, 0x0049A000, "autoit3.exe"),
        (0x77C10000, 0x77D50000, "kernel32.dll"),
    ]


def test_module_contains_bounds_are_half_open():
    trace = _parse(SAMPLE_LOG)
    exe = trace.modules[0]
    assert exe.contains(0x00400000)
    assert exe.contains(0x00499FFF)
    assert not exe.contains(0x0049A000)


def test_call_pairs_with_its_return_and_decodes_a_wide_argument():
    trace = _parse(SAMPLE_LOG)
    call = next(c for c in trace.calls if c.api == "GetModuleHandleW")
    assert call.site == 0x0041A2F0
    assert call.seq == 10 and call.return_seq == 11
    assert call.returned
    assert call.args == {0: 0x0019FB14, 1: 0x0}
    # The value an evasion check is looking for, bound to the site that used it.
    assert call.arg_strings == {0: "SbieDll.dll"}
    assert call.retval == 0


def test_out_parameter_is_captured_only_after_the_return():
    """The whole point of re-reading arguments in the post-callback: before the
    call the buffer holds nothing, so this value exists only at return."""
    trace = _parse(SAMPLE_LOG)
    call = next(c for c in trace.calls if c.api == "GetComputerNameA")
    assert call.arg_strings == {}
    assert call.out_strings == {0: "DESKTOP-7F2K9"}
    assert call.retval == 1


def test_comparison_carries_seq_and_jcc():
    trace = _parse(SAMPLE_LOG)
    (cmp_record,) = trace.comparisons
    assert cmp_record.pc == 0x0041A2F5
    assert cmp_record.opcode == "cmp"
    assert cmp_record.seq == 12
    assert cmp_record.jcc == "jz"
    assert [op.value for op in cmp_record.operands] == [0x0, 0x0]


def test_capped_notice_is_surfaced_not_swallowed():
    trace = _parse(SAMPLE_LOG)
    (notice,) = trace.capped
    assert (notice.api, notice.site, notice.after) == ("GetTickCount", 0x00412345, 64)


def test_comparison_bound_markers_are_surfaced_with_their_true_hit_counts():
    """The bound discards repetition, so the markers carry what the stream lost.

    Two distinct lines, because they survive different failures. `vcapped` is
    flushed when a site first saturates and is all that remains if CAPE kills
    the analysis on timeout; `cmphits` is the thread-exit summary and carries
    the final counts. A site at its limit is otherwise indistinguishable from
    one that genuinely only ever compared against that many values.
    """
    log = """\
# drtrace v1 pid=1 tid=1
# vcapped pc=0x00402000 after 70 hits 64 distinct
T1 pc=0x00402000 cmp seq=5 src0=reg:eax=0x1 src1=imm=0x2
# cmphits pc=0x00402000 hits=55808 distinct=64
"""
    trace = _parse(log)
    transition, final = trace.cmp_capped
    assert (transition.pc, transition.hits, transition.distinct) == (0x00402000, 70, 64)
    assert transition.final is False
    assert (final.pc, final.hits, final.distinct) == (0x00402000, 55808, 64)
    assert final.final is True
    # The record between them still parses: a marker line is not a terminator.
    assert len(trace.comparisons) == 1


def test_a_hit_cap_marker_does_not_parse_as_a_comparison_bound_marker():
    """`capped` and `vcapped` differ by one character and mean different things.

    One reports an (API, call site) pair that stopped logging calls, the other a
    comparison site that stopped logging operands. Keeping them apart matters
    because they are read by different consumers.
    """
    trace = _parse(
        "# capped api=GetTickCount site=0x00401000 after 64\n"
        "# vcapped pc=0x00402000 after 70 hits 64 distinct\n"
    )
    assert len(trace.capped) == 1
    assert len(trace.cmp_capped) == 1
    assert trace.capped[0].api == "GetTickCount"
    assert trace.cmp_capped[0].pc == 0x00402000


def test_nested_calls_pair_innermost_first():
    """One wrapped API calling another must pair by nesting, not nearest match.

    Nesting is keyed on (api, site), so this is the real case: a *different*
    wrapped API entered before the outer one returns. The same (api, site)
    re-entering is treated as a forwarder hop instead -- see
    test_forwarder_hop_collapses_to_one_call. A Windows API cannot recurse
    through the same application call site, so nothing genuine is lost.
    """
    log = """\
C seq=1 T1 api=CreateFileW site=0x00401000 a0=0x0
C seq=2 T1 api=NtCreateFile site=0x75a01000 a0=0x1
R seq=3 T1 api=NtCreateFile site=0x75a01000 rv=0x10
R seq=4 T1 api=CreateFileW site=0x00401000 rv=0x20
"""
    calls = sorted(_parse(log).calls, key=lambda c: c.seq)
    assert [(c.seq, c.return_seq, c.retval) for c in calls] == [(1, 4, 0x20), (2, 3, 0x10)]


def test_threads_do_not_pair_across_each_other():
    log = """\
C seq=1 T1 api=Sleep site=0x00401000 a0=0x64
C seq=2 T2 api=Sleep site=0x00401000 a0=0xc8
R seq=3 T2 api=Sleep site=0x00401000 rv=0x0
"""
    calls = {c.tid: c for c in _parse(log).calls}
    assert calls[2].returned
    assert not calls[1].returned


def test_unreturned_call_is_kept_with_its_arguments():
    """CAPE kills the target at the analysis timeout, so calls in flight at the
    end of the log are routine. The arguments were still observed."""
    log = f'C seq=1 T1 api=GetModuleHandleW site=0x00401000 a0=0x2 s0=A:{_hex("vmware")}\n'
    (call,) = _parse(log).calls
    assert not call.returned
    assert call.retval is None
    assert call.arg_strings == {0: "vmware"}


def test_malformed_and_unknown_lines_are_skipped():
    log = """\
M seq=notanumber base=0x1 end=0x2 name=00
C seq=1 T1 api=X site=notahex
R seq=2 T1 api=X site=0x1 rv=zzz
Q seq=3 something entirely else
"""
    trace = _parse(log)
    assert (trace.modules, trace.calls, trace.comparisons) == ([], [], [])


def test_exception_record_parses_fields_and_tolerates_a_bare_anchor():
    log = (
        "X seq=30 T2224 code=0xc0000005 pc=0x0041b2f0 hooksite=0x0041a2f5 depth=0\n"
        "X seq=31 T2224 code=0x80000003 pc=0x00000000 hooksite=0x0 depth=2\n"
    )
    trace = _parse(log)
    assert trace.exceptions == [
        CrashRecord(seq=30, tid=2224, code=0xC0000005, pc=0x0041B2F0,
                    hooksite=0x0041A2F5, depth=0),
        # hooksite 0 = no anchor seen yet; the host treats that as no reliable
        # crash_offset rather than a spurious one.
        CrashRecord(seq=31, tid=2224, code=0x80000003, pc=0x0, hooksite=0x0, depth=2),
    ]


def test_a_malformed_exception_record_is_dropped_not_crashing():
    before = _parse("X seq=1 T1 code=0xc0000005 pc=0x1 hooksite=0x2 depth=0\n")
    assert len(before.exceptions) == 1
    bad = _parse("X seq=1 T1 code=notahex pc=0x1 hooksite=0x2 depth=0\n")
    assert bad.exceptions == [] and bad.dropped == 1


def test_a_string_containing_a_forged_record_cannot_inject_one():
    """Why the format hex-encodes strings. The sample controls these bytes; as
    literal text this payload would parse as an extra comparison record."""
    forged = "\nT9 pc=0xdeadbeef cmp src0=imm=0x1 src1=imm=0x1\n"
    log = f"C seq=1 T1 api=CreateFileA site=0x00401000 a0=0x2 s0=A:{_hex(forged)}\n"
    trace = _parse(log)
    assert trace.comparisons == []
    (call,) = trace.calls
    assert call.arg_strings[0].strip() == "T9 pc=0xdeadbeef cmp src0=imm=0x1 src1=imm=0x1"


def test_main_module_prefers_the_named_sample_then_the_sole_exe():
    trace = _parse(SAMPLE_LOG)
    assert trace.main_module("autoit3.exe").base == 0x00400000
    # No name given: the SOLE .exe wins over the first-logged module.
    assert trace.main_module().name == "autoit3.exe"


def test_main_module_refuses_to_guess_when_the_named_sample_is_absent():
    """A name miss must not resolve to some other process's executable.

    A task can merge over a hundred module tables, each carrying its own seq==1
    record and its own .exe, so a positional pick returns an unrelated process's
    executable, and resolve_module_base then rebases every pc in the trace by
    that delta. None is the honest answer, and every caller handles it.
    """
    trace = _parse(SAMPLE_LOG)
    assert trace.main_module("nosuch.exe") is None


def test_main_module_is_none_when_several_exes_make_the_choice_arbitrary():
    """"DR reports the main executable first" holds per process, not per task.

    parse_drtrace_files merges every process's module table and sorts by seq,
    and seq restarts at 1 in each process, so a positional pick among several
    .exe records is whichever file the glob happened to read first.
    """
    log = """\
# drtrace v1 pid=1 modules
M seq=1 base=0x00400000 end=0x00410000 name=""" + _hex("sample.exe") + """
M seq=1 base=0x00db0000 end=0x00dca000 name=""" + _hex("net.exe") + """
"""
    trace = _parse(log)
    assert len({m.name for m in trace.modules}) == 2
    assert trace.main_module() is None


def test_main_module_is_none_for_a_legacy_log_with_no_module_records():
    log = "T1 pc=0x401000 cmp src0=imm=0x1 src1=imm=0x2\n"
    trace = _parse(log)
    assert trace.main_module() is None
    assert len(trace.comparisons) == 1


def test_record_cap_truncates():
    log = "".join(f"T1 pc=0x40{i:04x} cmp src0=imm=0x1 src1=imm=0x2\n" for i in range(50))
    assert len(parse_drtrace_lines(log.splitlines(), max_records=10).comparisons) == 10
    assert len(parse_drtrace_lines(log.splitlines(), max_records=0).comparisons) == 50


def test_overlong_lines_are_dropped():
    log = "T1 pc=0x401000 cmp src0=imm=0x1 " + "x" * 9000 + "\nT1 pc=0x401004 test src0=imm=0x3\n"
    trace = _parse(log)
    assert [c.pc for c in trace.comparisons] == [0x401004]


def test_decode_hex_string_rejects_unusable_input():
    assert decode_hex_string("A", "") is None
    assert decode_hex_string("A", "abc") is None  # odd length
    assert decode_hex_string("A", "zz") is None  # not hex
    assert decode_hex_string("A", "00") is None  # decodes to nothing but NULs
    assert decode_hex_string("W", _hex("ok", True)) == "ok"


def test_files_merge_and_sort_by_global_seq(tmp_path):
    """seq is global to the process, so per-thread files and the module table
    merge into one consistent ordering."""
    (tmp_path / "drtrace.1.modules.log").write_text(
        f"M seq=1 base=0x400000 end=0x410000 name={_hex('s.exe')}\n"
    )
    (tmp_path / "drtrace.1.100.log").write_text(
        "C seq=30 T100 api=Sleep site=0x401000 a0=0x1\n"
        "R seq=31 T100 api=Sleep site=0x401000 rv=0x0\n"
    )
    (tmp_path / "drtrace.1.200.log").write_text(
        "C seq=10 T200 api=GetTickCount site=0x402000\n"
        "R seq=11 T200 api=GetTickCount site=0x402000 rv=0x1234\n"
    )
    trace = parse_drtrace_files(sorted(tmp_path.glob("drtrace.*.log")))
    assert [c.seq for c in trace.calls] == [10, 30]
    assert trace.main_module().name == "s.exe"


def test_files_merge_carries_exception_records(tmp_path):
    """The per-file merge must carry Trace.exceptions, not just calls/regions.
    Exercised through parse_drtrace_files because parse_drtrace_lines skips the
    merge, so a dropped field is invisible to a lines-only test."""
    (tmp_path / "drtrace.1.modules.log").write_text(
        f"M seq=1 base=0x400000 end=0x410000 name={_hex('s.exe')}\n"
    )
    (tmp_path / "drtrace.1.100.log").write_text(
        "C seq=10 T100 api=CreateFileA site=0x401000\n"
        "R seq=11 T100 api=CreateFileA site=0x401000 rv=0x0\n"
        "X seq=20 T100 code=0xc0000005 pc=0x401480 hooksite=0x40100b depth=0\n"
    )
    trace = parse_drtrace_files(sorted(tmp_path.glob("drtrace.*.log")))
    assert [(e.seq, e.code, e.pc) for e in trace.exceptions] == [(20, 0xC0000005, 0x401480)]


def test_record_cap_is_a_budget_across_files_not_per_file(tmp_path):
    """A sample chooses how many threads it spawns, and so how many logs there
    are to read; a per-file cap would not bound the total."""
    for n in range(4):
        (tmp_path / f"drtrace.1.{n}.log").write_text(
            "".join(f"T{n} pc=0x40{i:04x} cmp src0=imm=0x1 src1=imm=0x2\n" for i in range(10))
        )
    trace = parse_drtrace_files(sorted(tmp_path.glob("drtrace.*.log")), max_records=15)
    assert len(trace.comparisons) == 15


def test_unreadable_file_is_skipped(tmp_path):
    good = tmp_path / "drtrace.1.1.log"
    good.write_text("T1 pc=0x401000 cmp seq=5 src0=imm=0x1 src1=imm=0x2\n")
    trace = parse_drtrace_files([tmp_path / "missing.log", good])
    assert len(trace.comparisons) == 1


def test_forwarder_hop_collapses_to_one_call():
    """kernel32!X tail-jumps into kernelbase!X and the client wraps both, so one
    application call fires two pre-callbacks reporting the same site. The second
    arrives while the first is still in flight, which two real calls cannot do."""
    log = """\
C seq=10 T1 api=GetNativeSystemInfo site=0x00401005 a0=0x19fb14
C seq=11 T1 api=GetNativeSystemInfo site=0x00401005 a0=0x19fb14
R seq=12 T1 api=GetNativeSystemInfo site=0x00401005 rv=0x0
R seq=13 T1 api=GetNativeSystemInfo site=0x00401005 rv=0x0
"""
    (call,) = _parse(log).calls
    assert call.seq == 10 and call.returned


def test_two_real_calls_to_the_same_site_are_both_kept():
    """The counterpart: sequential calls do not overlap, so a return separates
    them and both must survive."""
    log = """\
C seq=10 T1 api=GetTickCount site=0x00401005
R seq=11 T1 api=GetTickCount site=0x00401005 rv=0x1
C seq=12 T1 api=GetTickCount site=0x00401005
R seq=13 T1 api=GetTickCount site=0x00401005 rv=0x2
"""
    calls = sorted(_parse(log).calls, key=lambda c: c.seq)
    assert [(c.seq, c.retval) for c in calls] == [(10, 0x1), (12, 0x2)]


def test_forwarder_collapse_is_per_site_not_per_api():
    """The same API reached through two different call sites is two real calls."""
    log = """\
C seq=10 T1 api=GetTickCount site=0x00401005
C seq=11 T1 api=GetTickCount site=0x00402005
R seq=12 T1 api=GetTickCount site=0x00402005 rv=0x2
R seq=13 T1 api=GetTickCount site=0x00401005 rv=0x1
"""
    calls = sorted(_parse(log).calls, key=lambda c: c.seq)
    assert [(c.site, c.retval) for c in calls] == [(0x401005, 0x1), (0x402005, 0x2)]


def test_main_module_never_resolves_to_the_tracers_own_dll():
    """DynamoRIO loads itself and the client into the target process.

    Both appear in the module table beside the sample's real modules, so a
    truncated table holding no sample `.exe` would otherwise resolve the
    sample's own module to `drtrace.dll`, and every pc is then scoped and
    rebased against the client's extent.

    The instrumentation is excluded as a candidate even when it is the only
    thing left, and even when its name is the one asked for.
    """
    log = """\
# drtrace v1 pid=1 modules
M seq=1 base=0x6a000000 end=0x6a0c0000 name=""" + _hex("drtrace.dll") + """
M seq=2 base=0x71000000 end=0x71400000 name=""" + _hex("dynamorio.dll") + """
"""
    trace = _parse(log)
    assert len(trace.modules) == 2, "both records should still parse"
    assert trace.main_module() is None
    assert trace.main_module("drtrace.dll") is None


def test_the_sample_still_resolves_alongside_the_tracers_modules():
    """The exclusion must not shadow a real sample sharing the table with it."""
    log = """\
# drtrace v1 pid=1 modules
M seq=1 base=0x6a000000 end=0x6a0c0000 name=""" + _hex("drtrace.dll") + """
M seq=2 base=0x00400000 end=0x00410000 name=""" + _hex("sample.exe") + """
"""
    trace = _parse(log)
    assert trace.main_module().name == "sample.exe"
    assert trace.main_module("sample.exe").base == 0x00400000


def test_a_record_cut_mid_value_is_dropped_not_parsed_with_a_short_number(tmp_path):
    """A log with no trailing newline ends mid-record, at an arbitrary byte.

    Every body regex ends in an open tail and a hex value is a long run of
    acceptable characters, so a truncated record parses with a SHORTENED value
    rather than being rejected. A sample controls how long it runs before
    CAPE's timeout-kill and so where its log stops, and the operand values are
    the quantity Channel 3 exists to measure.

    Goes through parse_drtrace_files rather than the line helper, because the
    guard lives in _bounded_lines and only the file path uses it -- which is
    also the only path where truncation happens.
    """
    from clew.channels.cape.drtrace_parse import parse_drtrace_files

    full = (
        "# drtrace v1 pid=1 tid=1\n"
        "C seq=1 T1 api=GetTickCount site=0x00401000 a0=0x0\n"
        "R seq=2 T1 api=GetTickCount site=0x00401000 rv=0x24f37de\n"
    )
    ok = tmp_path / "drtrace.1.1.log"
    ok.write_text(full)
    assert parse_drtrace_files([ok]).calls[0].retval == 0x24F37DE

    # Same log with the last record cut two bytes short and no trailing newline.
    cut = tmp_path / "drtrace.2.1.log"
    cut.write_text(full.rstrip("\n")[:-2])
    retvals = [c.retval for c in parse_drtrace_files([cut]).calls]
    assert 0x24F37 not in retvals, "a shortened return value was accepted as real"
    assert retvals == [None], f"the unfinished record should be dropped, got {retvals}"


def test_a_truncated_comparison_operand_is_not_accepted_as_a_shorter_value(tmp_path):
    """Same mechanism on the operand values rather than the return value."""
    from clew.channels.cape.drtrace_parse import parse_drtrace_files

    full = (
        "# drtrace v1 pid=1 tid=1\n"
        "T1 pc=0x00401100 cmp seq=1 src0=reg:eax=0x22394 src1=imm=0x1 jcc=jz\n"
    )
    ok = tmp_path / "drtrace.1.1.log"
    ok.write_text(full)
    (rec,) = parse_drtrace_files([ok]).comparisons
    assert rec.operands[0].value == 0x22394

    cut = tmp_path / "drtrace.2.1.log"
    cut.write_text(full.rstrip("\n")[:-8])  # cuts into the operand run
    assert parse_drtrace_files([cut]).comparisons == []


def test_the_record_cap_does_not_discard_a_notice_it_has_reached():
    """A `# capped` notice is not charged to the record budget.

    Those notices are what tell a consumer the counts are lower bounds, and they
    are few, so the comment dispatch runs ahead of the cap check rather than
    dropping every notice left once the budget trips.

    Notices past the break are still unread, since the loop stops rather than
    scanning on; `truncated` is what signals that.
    """
    log = (
        "# drtrace v1 pid=1 tid=1\n"
        "T1 pc=0x00401100 cmp seq=1 src0=reg:eax=0x1 src1=imm=0x2 jcc=jz\n"
        "T1 pc=0x00401200 cmp seq=2 src0=reg:eax=0x3 src1=imm=0x4 jcc=jz\n"
        "# capped api=GetTickCount site=0x00401000 after 64\n"
        "T1 pc=0x00401300 cmp seq=3 src0=reg:eax=0x5 src1=imm=0x6 jcc=jz\n"
    )
    trace = parse_drtrace_lines(log.splitlines(), max_records=2)
    assert trace.truncated is True
    assert len(trace.comparisons) == 2
    assert len(trace.capped) == 1, "the notice sits past the budget but was reached"


def test_a_budget_truncated_trace_says_so():
    """A capped parse must be distinguishable from a complete one.

    Without the flag the counts read as facts and the CLI prints them as totals,
    and a sample picks its own thread count and record volume.
    """
    log = (
        "# drtrace v1 pid=1 tid=1\n"
        "T1 pc=0x00401100 cmp seq=1 src0=reg:eax=0x1 src1=imm=0x2 jcc=jz\n"
        "T1 pc=0x00401200 cmp seq=2 src0=reg:eax=0x3 src1=imm=0x4 jcc=jz\n"
    )
    assert parse_drtrace_lines(log.splitlines(), max_records=0).truncated is False
    assert parse_drtrace_lines(log.splitlines(), max_records=1).truncated is True


def test_the_budget_is_charged_in_lines_not_in_surviving_records():
    """A matched call pair costs two lines and yields one ApiCall, so deriving
    the spend from the survivors undercounts it and lets the real spend reach
    about twice the declared bound on a call-heavy trace.
    """
    log = "# drtrace v1 pid=1 tid=1\n" + "".join(
        f"C seq={2*i+1} T1 api=GetTickCount site=0x0040{i:04x} a0=0x0\n"
        f"R seq={2*i+2} T1 api=GetTickCount site=0x0040{i:04x} rv=0x1\n"
        for i in range(10)
    )
    trace = parse_drtrace_lines(log.splitlines(), max_records=0)
    assert len(trace.calls) == 10, "ten pairs yield ten calls"
    assert trace.records_consumed == 20, "but cost twenty charged lines"


def test_a_call_whose_return_never_arrived_does_not_swallow_the_next_one():
    """A call with no R record must not absorb the next call at its site.

    The client writes an R record only when wrapcxt is non-NULL, and it is
    NULL while drwrap unwinds an exception -- which a sample triggers at will
    by handing a bad pointer to a wrapped API. Truncation and the timeout-kill
    do the same at the tail. Matching an R against any stack entry, with no
    adjacency or argument test, pops the stale one, so the first call is
    reported as having returned while carrying the SECOND call's return value
    and out-parameters, and every later call at that (api, site) on the thread
    is swallowed too.
    """
    log = (
        "# drtrace v1 pid=1 tid=7\n"
        f"C seq=1 T7 api=RegQueryValueExA site=0x401000 a0=0x10 a1=0xAAAA s1=A:{_hex('Key1')}\n"
        f"C seq=2 T7 api=RegQueryValueExA site=0x401000 a0=0x10 a1=0xBBBB s1=A:{_hex('Key2')}\n"
        f"R seq=3 T7 api=RegQueryValueExA site=0x401000 rv=0x0 o1=A:{_hex('RealValue')}\n"
    )
    calls = _parse(log).calls
    assert len(calls) == 2, "the second genuine call was swallowed"
    first, second = calls
    assert first.arg_strings[1] == "Key1"
    assert first.returned is False, "a call with no R must not be reported as returned"
    assert first.out_strings == {}, "it must not carry another call's out-parameter"
    assert second.arg_strings[1] == "Key2"
    assert second.out_strings[1] == "RealValue"


def test_a_real_forwarder_hop_still_collapses_to_one_call():
    """One application call firing two pre-callbacks reports the same site and
    the SAME arguments, because it is one call. That is what separates it from
    a second genuine call, and the collapse must still catch it."""
    log = (
        "# drtrace v1 pid=1 tid=7\n"
        "C seq=1 T7 api=RegOpenKeyExW site=0x401000 a0=0x1\n"
        "C seq=2 T7 api=RegOpenKeyExW site=0x401000 a0=0x1\n"
        "R seq=3 T7 api=RegOpenKeyExW site=0x401000 rv=0x0\n"
    )
    (call,) = _parse(log).calls
    assert call.returned is True


def test_a_loop_at_one_site_still_counts_every_iteration():
    """The collapse must never turn a loop into a single call."""
    log = "# drtrace v1 pid=1 tid=7\n" + "".join(
        f"C seq={2 * i + 1} T7 api=NtOpenKey site=0x401000 a0=0x{i}\n"
        f"R seq={2 * i + 2} T7 api=NtOpenKey site=0x401000 rv=0x0\n"
        for i in range(3)
    )
    assert len(_parse(log).calls) == 3


def test_a_module_record_with_an_implausible_extent_is_rejected():
    """An extent spanning most of the address space is not a module.

    The tracer writes to a fixed path in the guest and the sample shares the
    process, so a planted or stale file in that directory reaches the parser
    like any other. A record claiming base=0x10000000 end=0xffffffff sorts
    first on a low pid and carries seq=1, so main_module resolves to it and
    resolve_module_base hands its base to every pc in the trace as the rebase
    delta.

    Real extents run from 24 KiB to 6.1 MiB over 2,101 observed records, so the
    512 MiB bound refuses nothing real.
    """
    log = (
        "# drtrace v1 pid=0 modules\n"
        f"M seq=1 base=0x10000000 end=0xffffffff name={_hex('evil.exe')}\n"
        f"M seq=2 base=0x00400000 end=0x00410000 name={_hex('sample.exe')}\n"
    )
    trace = _parse(log)
    assert [m.name for m in trace.modules] == ["sample.exe"]
    assert trace.dropped == 1
    assert trace.main_module().name == "sample.exe"


def test_an_inverted_module_extent_is_rejected():
    """base > end makes contains() reject every site, so it is not a module
    either -- and it would still have been taken as the sample's own."""
    log = (
        "# drtrace v1 pid=1 modules\n"
        f"M seq=1 base=0x00410000 end=0x00400000 name={_hex('backwards.exe')}\n"
    )
    trace = _parse(log)
    assert trace.modules == []
    assert trace.dropped == 1
    assert trace.main_module() is None


def test_a_line_that_fails_its_regex_is_counted_not_silently_dropped():
    """The count of records that failed to parse must be recoverable from the
    result, or a format drift reads as a quiet sample."""
    log = (
        "# drtrace v1 pid=1 tid=1\n"
        "C seq=1 T1 api=GetTickCount site=0x00401000 a0=0x0\n"
        "C this is not a call record at all\n"
        "R nor is this a return\n"
        "M seq=2 garbage\n"
    )
    trace = _parse(log)
    assert len(trace.calls) == 1
    assert trace.dropped == 3


# --- Basic-block cover records (client v2) ---------------------------------
#
# The client writes one `B` record the first time control enters a block in a
# scoped module, so the stream carries distinct blocks rather than hits. A v1
# log has none, and these pin the additive parse.

BLOCK_LOG = f"""\
# drtrace v2 pid=5148 tid=2224
M seq=1 base=0x00400000 end=0x0049a000 name={_hex("autoit3.exe")}
B seq=2 T2224 pc=0x00401000
B seq=3 T2224 pc=0x00401120
T2224 pc=0x0041a2f5 cmp seq=4 jcc=jz src0=reg:eax=0x0 src1=imm=0x0
"""


def test_block_records_parse_with_seq_tid_and_pc():
    trace = _parse(BLOCK_LOG)
    assert [(b.seq, b.tid, b.pc) for b in trace.blocks] == [
        (2, 2224, 0x00401000),
        (3, 2224, 0x00401120),
    ]
    # They do not leak into the other record streams.
    assert trace.comparisons and not trace.calls


def test_block_records_are_stamped_with_the_logging_pid():
    (first,) = _parse(BLOCK_LOG).blocks[:1]
    assert first.pid == 5148


def test_a_malformed_block_record_is_counted_not_silently_dropped():
    log = (
        "# drtrace v2 pid=1 tid=1\n"
        "B seq=1 T1 pc=0x00401000\n"
        "B seq=2 T1 pc=notahex\n"
        "B this is not a block record\n"
    )
    trace = _parse(log)
    assert [b.pc for b in trace.blocks] == [0x00401000]
    assert trace.dropped == 2


def test_a_v1_log_carries_no_blocks():
    assert _parse(SAMPLE_LOG).blocks == []


def test_blocks_merge_across_files(tmp_path):
    a = tmp_path / "drtrace.5148.1.log"
    b = tmp_path / "drtrace.5148.2.log"
    a.write_text("# drtrace v2 pid=5148 tid=1\nB seq=1 T1 pc=0x00401000\n", encoding="utf-8")
    b.write_text("# drtrace v2 pid=5148 tid=2\nB seq=2 T2 pc=0x00402000\n", encoding="utf-8")
    trace = parse_drtrace_files([a, b])
    assert sorted(blk.pc for blk in trace.blocks) == [0x00401000, 0x00402000]


def test_regions_survive_the_production_parse_path(tmp_path):
    """Regions must reach the caller through `parse_drtrace_files`.

    Every production caller uses that function and an earlier version of this
    feature merged every record type except regions, so each `A` record was
    parsed, charged against the record cap and thrown away. Tests that used
    `parse_drtrace_lines` all passed against a feature that did nothing, which
    is why this one goes through the file path.
    """
    from clew.channels.cape.drtrace_parse import parse_drtrace_files

    log = tmp_path / "drtrace.7.9.log"
    log.write_text(
        "# drtrace v3 pid=7 tid=9\n"
        "A seq=2 T9 rgn=0 base=0x00db0000 size=0x10000 site=0x00401234 parent=- name=523121732e6578652131323334\n"
        "C seq=3 T9 api=GetTickCount site=0x00db0007 rgn=0+0x7 a0=0x0\n"
        "R seq=4 T9 api=GetTickCount site=0x00db0007 rv=0x1\n"
    )
    trace = parse_drtrace_files([log])
    assert len(trace.regions) == 1
    region = trace.regions[0]
    assert region.pid == 7
    # The name is the field this parser exists to carry, so assert it rather
    # than treating the hex in the fixture as decoration.
    assert region.name == "R1!s.exe!1234"
    assert region.parent is None
    assert (region.base, region.size, region.site) == (0x00DB0000, 0x10000, 0x00401234)
    # The client's own region answer reaches the ApiCall, so a consumer can
    # resolve it instead of re-deriving membership by address.
    assert trace.calls[0].region_tag == (0, 0x7)


def test_region_tag_reaches_a_call_still_in_flight(tmp_path):
    """A call with no `R` record is built at a second site, which must also
    carry the tag. CAPE's timeout-kill leaves such calls routinely."""
    from clew.channels.cape.drtrace_parse import parse_drtrace_files

    log = tmp_path / "drtrace.7.9.log"
    log.write_text(
        "# drtrace v3 pid=7 tid=9\n"
        "A seq=2 T9 rgn=0 base=0x00db0000 size=0x10000 site=0x00401234 parent=- name=523121732e6578652131323334\n"
        "C seq=3 T9 api=Sleep site=0x00db0100 rgn=0+0x100 a0=0x0\n"
    )
    trace = parse_drtrace_files([log])
    assert trace.calls[0].returned is False
    assert trace.calls[0].region_tag == (0, 0x100)


def test_an_implausible_region_extent_is_rejected():
    """A region claiming the address space would capture every anon site.

    The sample picks the size argument and shares the process with the tracer,
    so a planted or stale record reaches the parser. Module records are bounded
    for the same reason.
    """
    from clew.channels.cape.drtrace_parse import parse_drtrace_lines

    trace = parse_drtrace_lines(
        [
            "# drtrace v3 pid=7 tid=9",
            "A seq=2 T9 rgn=0 base=0x0 size=0xffffffffff site=0x00401234 parent=- name=523121732e6578652131323334",
            "A seq=3 T9 rgn=1 base=0x00db0000 size=0x0 site=0x00401234 parent=- name=523121732e6578652131323334",
            "A malformed",
        ]
    )
    assert trace.regions == []
    assert trace.dropped == 3


def test_the_region_cap_notice_is_surfaced(tmp_path):
    """Past the cap every region is untracked, so its call sites fall back to
    the unstable address identity and read as new coverage each run. A quiet
    log must not be mistaken for a sample that allocated nothing."""
    from clew.channels.cape.drtrace_parse import parse_drtrace_files

    log = tmp_path / "drtrace.7.9.log"
    log.write_text("# drtrace v3 pid=7 tid=9\n# rgncapped after 4096 regions\n")
    trace = parse_drtrace_files([log])
    assert trace.rgn_capped == 4096
    assert trace.dropped == 0


def test_the_module_table_is_read_before_the_thread_logs(tmp_path):
    """Under a record budget the table must be read first or it is lost.

    `drtrace.<pid>.modules.log` sorts after every numeric tid, and the logs
    share one budget, so a plain name sort spends the whole budget on thread
    logs and never reaches the table. Losing it is not losing modules: every
    call site in the run falls back to its raw runtime address, the one
    identity that does not survive to the next detonation.
    """
    from clew.channels.cape.drtrace_parse import (
        parse_drtrace_files,
        trace_logs_in_read_order,
    )

    mod = "s.exe".encode().hex()
    (tmp_path / "drtrace.740.modules.log").write_text(
        "# drtrace pid=740\n"
        f"M seq=1 base=0x00400000 end=0x0049a000 name={mod}\n",
        encoding="utf-8",
    )
    busy = ["# drtrace pid=740 tid=9"]
    for i in range(2, 60):
        busy.append(f"C seq={i} T9 api=Sleep site=0x0040{i:04x} a0=0x0")
    (tmp_path / "drtrace.740.9.log").write_text("\n".join(busy) + "\n", encoding="utf-8")

    paths = list(tmp_path.glob("drtrace.*.log"))
    cap = 20  # smaller than the thread log, as a real budget is

    lost = parse_drtrace_files(sorted(paths), max_records=cap)
    assert lost.modules == []

    kept = parse_drtrace_files(trace_logs_in_read_order(paths), max_records=cap)
    assert [m.name for m in kept.modules] == ["s.exe"]

    # Both orders hit the budget, so the difference is the order and not the
    # amount of input.
    assert lost.truncated and kept.truncated


def test_every_reader_orders_the_logs_the_same_way():
    """Four copies of this rule existed in two spellings.

    A sort key that disagrees between the reader that measures a run and the
    reader that shows it to the model is invisible until their answers differ,
    so the rule has one implementation and these are its callers.
    """
    import inspect

    from clew.channels.cape import client as cape_client
    from clew import cli as clew_cli

    for module in (cape_client, clew_cli):
        source = inspect.getsource(module)
        assert "trace_logs_in_read_order(" in source
        assert "modules\" not in" not in source


def test_every_filename_the_client_can_emit_orders_correctly():
    """Including the collision retries, which are a newer shape.

    The client opens its logs REQUIRE_NEW so a reused pid or thread id cannot
    truncate an earlier one's file, and falls back to a numbered name. A new
    filename shape silently breaking the sort key is how the module table got
    dropped in the first place.
    """
    from pathlib import Path

    from clew.channels.cape.drtrace_parse import trace_logs_in_read_order

    ordered = [
        p.name
        for p in trace_logs_in_read_order(
            [
                Path(n)
                for n in (
                    "drtrace.740.9.log",
                    "drtrace.740.modules.log",
                    "drtrace.740-1.modules.log",
                    "drtrace.740.9-1.log",
                    "drtrace.740.10.log",
                )
            ]
        )
    ]
    assert [".modules." in n for n in ordered] == [True, True, False, False, False]


def test_the_region_ambiguity_notice_is_surfaced():
    """A quiet log must be distinguishable from one that reported instability.

    The client emits this when a region's name came from host scheduling
    rather than from the sample, which makes a coverage key on that name
    incomparable across detonations. Skipping the notice would leave the key
    looking as good as any other.
    """
    from clew.channels.cape.drtrace_parse import parse_drtrace_lines

    name = "R1!s.exe!1234".encode().hex()
    base = [
        "# drtrace v3 pid=740 tid=9",
        f"A seq=1 T9 rgn=0 base=0x2000000 size=0x1000 site=0x00401234 parent=- name={name}",
    ]
    assert parse_drtrace_lines(base).rgn_ambiguous == set()

    flagged = parse_drtrace_lines([*base, "# rgnambig rgn=0"])
    assert flagged.rgn_ambiguous == {(740, 0)}
    # The region itself is still parsed: the name is reported as unstable, not
    # withheld, because the offsets it carries are correct.
    assert [r.name for r in flagged.regions] == ["R1!s.exe!1234"]


def test_the_region_ambiguity_notice_survives_the_merge(tmp_path):
    """Per-file state that is not merged is state that does not exist.

    The notice is written by the thread that observed the race, so it arrives
    in one file while the call it concerns can be in another. Omitting the
    merge is how the region table itself was once inert in production while
    every single-file test passed.
    """
    from clew.channels.cape.drtrace_parse import parse_drtrace_files

    name = "R1!s.exe!1234".encode().hex()
    (tmp_path / "drtrace.740.9.log").write_text(
        "# drtrace v3 pid=740 tid=9\n"
        f"A seq=1 T9 rgn=0 base=0x2000000 size=0x1000 site=0x00401234 parent=- name={name}\n"
        "# rgnambig rgn=0\n",
        encoding="utf-8",
    )
    (tmp_path / "drtrace.740.10.log").write_text(
        "# drtrace v3 pid=740 tid=10\n"
        "C seq=2 T10 api=RegOpenKeyExW site=0x2000040 rgn=0+0x40\n"
        "R seq=3 T10 api=RegOpenKeyExW site=0x2000040 rv=0x0\n",
        encoding="utf-8",
    )

    merged = parse_drtrace_files(sorted(tmp_path.glob("drtrace.*.log")))
    assert merged.rgn_ambiguous == {(740, 0)}
    assert len(merged.calls) == 1


def test_the_client_build_id_is_read_from_the_header():
    """A log must say which build wrote it, and an old log must still parse.

    The `v<N>` in the header is the record format version and changes only when
    the format does, so it cannot distinguish a current client from one that
    predates a whole feature. `build=` can, and it trails the other header
    fields so a client too old to emit it is still parsed, reporting no build
    id rather than failing.
    """
    from clew.channels.cape.drtrace_parse import parse_drtrace_lines

    current = parse_drtrace_lines(
        [
            "# drtrace v3 pid=740 tid=9 build=752062d0ffa7",
            "C seq=1 T9 api=Sleep site=0x00401000 a0=0x0",
        ]
    )
    assert current.build_ids == {"752062d0ffa7"}
    assert current.calls[0].pid == 740  # the prefix match is unaffected

    ancient = parse_drtrace_lines(
        ["# drtrace v1 pid=740 tid=9", "C seq=1 T9 api=Sleep site=0x00401000 a0=0x0"]
    )
    assert ancient.build_ids == set()
    assert ancient.calls[0].pid == 740


def test_two_builds_in_one_trace_are_both_reported(tmp_path):
    """Merging logs from different builds should be visible, not averaged.

    It should never happen, and if it does every count in the trace is drawn
    from two different clients, so the merge keeps both ids rather than
    picking one.
    """
    from clew.channels.cape.drtrace_parse import parse_drtrace_files

    (tmp_path / "drtrace.740.9.log").write_text(
        "# drtrace v3 pid=740 tid=9 build=aaaaaaaaaaaa\n"
        "C seq=1 T9 api=Sleep site=0x00401000 a0=0x0\n",
        encoding="utf-8",
    )
    (tmp_path / "drtrace.740.10.log").write_text(
        "# drtrace v3 pid=740 tid=10 build=bbbbbbbbbbbb\n"
        "C seq=2 T10 api=Sleep site=0x00401000 a0=0x0\n",
        encoding="utf-8",
    )
    merged = parse_drtrace_files(sorted(tmp_path.glob("drtrace.*.log")))
    assert merged.build_ids == {"aaaaaaaaaaaa", "bbbbbbbbbbbb"}


def test_notice_lines_are_bounded_and_say_when_they_were():
    """Comment lines are not charged to the record budget, and were unbounded.

    They escape the budget on purpose: the notices that report truncation must
    survive a truncated trace. The parser's own comment justified that with
    "they are few", which is an assumption about the client rather than a
    property of the input. `# applied` is written on every matching call by
    design, and the per-thread comparison notices are bounded per thread while
    the sample chooses how many threads to run. Measured before the bound: 1.2
    million notice lines charged one record and built 174 MB of objects with
    `truncated` still False.

    The bound being hit is reported, because a sampled list presented as a
    whole one is the failure this parser's caps exist to avoid.
    """
    from clew.channels.cape.cmplog_parse import MAX_NOTICES
    from clew.channels.cape.drtrace_parse import parse_drtrace_lines

    many = ["# drtrace v3 pid=740 tid=9"]
    many += ["# capped api=Sleep site=0x00401000 after 64"] * (MAX_NOTICES + 5_000)
    trace = parse_drtrace_lines(many, max_records=1)
    assert len(trace.capped) == MAX_NOTICES
    assert trace.notices_capped is True

    # Under the bound nothing is lost and nothing is claimed.
    few = ["# drtrace v3 pid=740 tid=9", "# capped api=Sleep site=0x00401000 after 64"]
    trace = parse_drtrace_lines(few)
    assert len(trace.capped) == 1
    assert trace.notices_capped is False

    # The region ambiguity set needs no bound: it is keyed on (pid, index), so
    # the client's own region ceiling bounds it. Repeats must collapse.
    repeats = ["# drtrace v3 pid=740 tid=9"] + ["# rgnambig rgn=0"] * 50_000
    trace = parse_drtrace_lines(repeats)
    assert trace.rgn_ambiguous == {(740, 0)}
    assert trace.notices_capped is False


def test_the_notice_bound_survives_the_merge(tmp_path):
    """A bound hit in one file must not be hidden by the clean files beside it.

    Per-file state that is not merged is state that does not exist, and the
    noisy thread is exactly the one whose file a reader might not reach. The
    earlier version of this test asserted the two parses separately and so
    pinned nothing: deleting the merge left it green.
    """
    from clew.channels.cape.cmplog_parse import MAX_NOTICES
    from clew.channels.cape.drtrace_parse import parse_drtrace_files

    (tmp_path / "drtrace.740.9.log").write_text(
        "# drtrace v3 pid=740 tid=9\n"
        + "# capped api=Sleep site=0x00401000 after 64\n" * (MAX_NOTICES + 1),
        encoding="utf-8",
    )
    # Sorts BEFORE the noisy one under a lexicographic sort ("10" < "9"), so
    # the noisy file is read last and "last file wins" would still produce the
    # right answer. The first version of this test had the premise inverted
    # and so pinned nothing: deleting the `or` left it green.
    (tmp_path / "drtrace.740.10.log").write_text(
        "# drtrace v3 pid=740 tid=10\n"
        "C seq=1 T10 api=Sleep site=0x00401000 a0=0x0\n",
        encoding="utf-8",
    )
    logs = sorted(tmp_path.glob("drtrace.*.log"))
    assert logs[-1].name == "drtrace.740.9.log", "premise: the noisy file is last"
    merged = parse_drtrace_files(logs)
    assert merged.notices_capped is True
    assert len(merged.calls) == 1
    # Reversed, so the noisy file is FIRST and a later clean file must not
    # clear the flag. This is the direction the `or` actually guards.
    merged = parse_drtrace_files(list(reversed(logs)))
    assert merged.notices_capped is True
    assert len(merged.calls) == 1
    # And the bound itself holds across the merge, which is what makes it a
    # bound rather than a per-file formality.
    assert len(merged.capped) <= MAX_NOTICES

    # And a directory with no bound hit anywhere must not claim one.
    (tmp_path / "drtrace.740.9.log").write_text(
        "# drtrace v3 pid=740 tid=9\n# capped api=Sleep site=0x00401000 after 64\n",
        encoding="utf-8",
    )
    assert parse_drtrace_files(sorted(tmp_path.glob("drtrace.*.log"))).notices_capped is False


def test_a_sequence_number_past_two_billion_still_parses():
    """The client's counter is unsigned and printed `%u`, so every value it
    can emit matches the readers' `seq=(\\d+)`.

    It used to be signed and printed `%d`. Past 2^31 that writes a negative
    number, and the failure is not a lost ordering: M, C, R, A and B all fail
    to match and are counted as dropped, so every unpacked identity collapses
    to a raw runtime address, while comparison records survive because their
    seq is optional. The trace keeps its comparisons and silently loses
    everything else.

    A real packed sample reaches 17.8 million in seconds, since a sequence
    number is spent on every executed comparison, so the old ceiling was about
    120x away rather than unreachable.
    """
    from clew.channels.cape.drtrace_parse import parse_drtrace_lines

    hi = 3_000_000_000  # above 2^31, inside what %u emits
    trace = parse_drtrace_lines(
        [
            "# drtrace v3 pid=740 tid=9",
            f"M seq={hi} base=0x00400000 end=0x0049a000 name={b's.exe'.hex()}",
            f"C seq={hi + 1} T9 api=Sleep site=0x00401000 a0=0x0",
            f"R seq={hi + 2} T9 api=Sleep site=0x00401000 rv=0x0",
        ]
    )
    assert trace.dropped == 0
    assert [m.name for m in trace.modules] == ["s.exe"]
    assert len(trace.calls) == 1
    assert trace.calls[0].seq == hi + 1

    # The shape the client can no longer produce, kept as a guard: if it ever
    # reappears the records are dropped, and that must stay visible rather
    # than looking like a sample that did nothing.
    negative = parse_drtrace_lines(
        [
            "# drtrace v3 pid=740 tid=9",
            f"M seq=-2147483648 base=0x00400000 end=0x0049a000 name={b's.exe'.hex()}",
            "C seq=-2147483647 T9 api=Sleep site=0x00401000 a0=0x0",
        ]
    )
    assert negative.modules == []
    assert negative.calls == []
    assert negative.dropped == 2


def test_the_notice_bound_is_a_budget_across_files(tmp_path):
    """Per-file, the bound bounds nothing.

    The client's own ceilings are 4096 notices per thread and 8192 per
    process, both under the default, so a per-file check can never fire on a
    well-behaved log while the merged list grows with the thread count the
    sample chooses. Measured that way: 60 legitimate thread logs produced
    245,760 notices against a declared bound of 100,000, and 300 of them
    produced 335 MB, twice the figure the bound was introduced to fix.
    """
    from clew.channels.cape.cmplog_parse import MAX_NOTICES
    from clew.channels.cape.drtrace_parse import parse_drtrace_files

    per_file = 2_000
    files = (MAX_NOTICES // per_file) + 3
    for tid in range(files):
        (tmp_path / f"drtrace.740.{tid:04d}.log").write_text(
            f"# drtrace v3 pid=740 tid={tid}\n"
            + "".join(
                f"# vcapped pc=0x{i:08x} after 5 hits 3 distinct\n" for i in range(per_file)
            ),
            encoding="utf-8",
        )
    merged = parse_drtrace_files(sorted(tmp_path.glob("drtrace.*.log")))
    assert len(merged.cmp_capped) <= MAX_NOTICES
    assert merged.notices_capped is True
    # Every individual file is well under the bound, so a per-file check
    # could not have fired. That is the point.
    assert per_file < MAX_NOTICES


def test_an_over_long_number_cannot_crash_the_parse():
    """`MAX_LINE_LEN` is 8192 and CPython refuses a decimal over 4300 digits,
    so a line that passes the length gate could raise out of the parse, and
    `parse_drtrace_files` catches only `OSError`."""
    from clew.channels.cape.drtrace_parse import parse_drtrace_lines

    # Each of these reaches an int() conversion.
    for line in (
        "# rgnambig rgn=" + "9" * 5_000,
        "# rgncapped after " + "9" * 5_000 + " regions",
        "# capped api=Sleep site=0x00401000 after " + "9" * 5_000,
    ):
        trace = parse_drtrace_lines(["# drtrace v3 pid=740 tid=9", line])
        assert trace.rgn_ambiguous == set()

    # A pid too long is refused outright rather than read as its first ten
    # digits, so the records come back with pid None, which consumers handle.
    trace = parse_drtrace_lines(
        [
            "# drtrace v3 pid=" + "9" * 5_000 + " tid=9",
            "C seq=1 T9 api=Sleep site=0x00401000 a0=0x0",
        ]
    )
    assert trace.calls[0].pid is None


def test_the_log_order_is_total_not_merely_grouped():
    """Without the secondary key the order within each group is glob order,
    which is OS-dependent, so two readers of one directory can disagree."""
    from pathlib import Path

    from clew.channels.cape.drtrace_parse import trace_logs_in_read_order

    names = [
        "drtrace.740.9.log",
        "drtrace.740.10.log",
        "drtrace.740.modules.log",
        "drtrace.740-1.modules.log",
    ]
    for attempt in (names, list(reversed(names)), sorted(names)):
        ordered = [p.name for p in trace_logs_in_read_order(Path(n) for n in attempt)]
        assert [".modules." in n for n in ordered] == [True, True, False, False]
        # Deterministic regardless of the order they arrived in.
        assert ordered == [
            "drtrace.740-1.modules.log",
            "drtrace.740.modules.log",
            "drtrace.740.10.log",
            "drtrace.740.9.log",
        ], attempt


def test_the_region_ambiguity_set_is_bounded_too():
    """Its docstring claimed the client's region ceiling bounds it.

    That is a claim about the client, not a property of the input, which is the
    same mistake "they are few" was. Both components of the key are
    attacker-chosen: the index is any decimal the regex accepts, and the pid is
    re-read from every header line in the stream, so one index repeated under
    many pids grows the set without bound.
    """
    from clew.channels.cape.cmplog_parse import MAX_NOTICES
    from clew.channels.cape.drtrace_parse import parse_drtrace_lines

    # Index varied under one pid.
    many = ["# drtrace v3 pid=740 tid=9"]
    many += [f"# rgnambig rgn={i}" for i in range(MAX_NOTICES + 2_000)]
    trace = parse_drtrace_lines(many)
    assert len(trace.rgn_ambiguous) <= MAX_NOTICES
    assert trace.notices_capped is True

    # One index under many pids, which is what falsifies the ceiling argument.
    spread = []
    for pid in range(MAX_NOTICES + 2_000):
        spread.append(f"# drtrace v3 pid={pid} tid=9")
        spread.append("# rgnambig rgn=0")
    trace = parse_drtrace_lines(spread)
    assert len(trace.rgn_ambiguous) <= MAX_NOTICES
    assert trace.notices_capped is True

    # A real trace is far under the bound and claims nothing.
    trace = parse_drtrace_lines(["# drtrace v3 pid=740 tid=9", "# rgnambig rgn=0"])
    assert trace.rgn_ambiguous == {(740, 0)}
    assert trace.notices_capped is False


# -- out-parameter numeric byte capture (obN=) and string comparisons (SCMP) --


def test_numeric_out_param_bytes_parse_into_out_bytes():
    mod = f"M seq=1 base=0x00400000 end=0x0049a000 name={_hex('s.exe')}"
    lines = [
        mod,
        "C seq=10 T1 api=GlobalMemoryStatusEx site=0x00401000 a0=0x0019fb00",
        # 0x4000 (16384) little-endian in an 8-byte field, raw bytes, no A|W: kind
        "R seq=11 T1 api=GlobalMemoryStatusEx site=0x00401000 rv=0x1 ob0=0040000000000000",
    ]
    trace = parse_drtrace_lines(lines)
    assert len(trace.calls) == 1
    call = trace.calls[0]
    assert call.out_bytes == {0: bytes.fromhex("0040000000000000")}
    assert call.out_strings == {}  # it is not text, so no oN= record


def test_text_out_param_stays_a_string_not_bytes():
    mod = f"M seq=1 base=0x00400000 end=0x0049a000 name={_hex('s.exe')}"
    lines = [
        mod,
        "C seq=10 T1 api=GetComputerNameA site=0x00401000 a0=0x0019fc00",
        f"R seq=11 T1 api=GetComputerNameA site=0x00401000 rv=0x1 o0=A:{_hex('DESKTOP-7F2K9')}",
    ]
    call = parse_drtrace_lines(lines).calls[0]
    assert call.out_strings == {0: "DESKTOP-7F2K9"}
    assert call.out_bytes == {}  # the oN= string form is not read as bytes


def test_scmp_equality_and_contains_parse_with_orientation():
    lines = [
        f"SCMP seq=20 T1 pc=0x00402000 op=equality enc=a a={_hex('SANDBOX')} b={_hex('REAL')}",
        f"SCMP seq=21 T1 pc=0x00402100 op=contains enc=w "
        f"a={_hex('DESKTOP-ABC', True)} b={_hex('VBOX', True)}",
    ]
    cmps = parse_drtrace_lines(lines).string_comparisons
    assert len(cmps) == 2
    eq, contains = cmps
    assert (eq.operator, eq.operand_a, eq.operand_b, eq.site) == (
        "equality", "SANDBOX", "REAL", 0x00402000,
    )
    # contains is asymmetric: operand_a is the haystack, operand_b the needle.
    assert (contains.operator, contains.operand_a, contains.operand_b) == (
        "contains", "DESKTOP-ABC", "VBOX",
    )


def test_scmp_empty_operand_and_malformed_are_handled():
    lines = [
        f"SCMP seq=20 T1 pc=0x00402000 op=equality enc=a a={_hex('X')} b=",  # empty needle
        "SCMP seq=21 T1 pc=0x00402100 op=equality enc=a a=zz b=41",          # bad hex -> dropped
    ]
    cmps = parse_drtrace_lines(lines).string_comparisons
    assert len(cmps) == 1
    assert (cmps[0].operand_a, cmps[0].operand_b) == ("X", "")


def test_files_merge_string_comparisons(tmp_path):
    """SCMP records must survive the multi-file merge, not only
    parse_drtrace_lines. parse_drtrace_files once dropped them: the merge
    extended calls/comparisons/blocks but not string_comparisons, so the string
    out-parameter path was silently empty on every real (multi-thread) trace."""
    (tmp_path / "drtrace.1.modules.log").write_text(
        f"M seq=1 base=0x400000 end=0x410000 name={_hex('s.exe')}\n"
    )
    (tmp_path / "drtrace.1.100.log").write_text(
        f"SCMP seq=20 T100 pc=0x401000 op=equality enc=a a={_hex('SANDBOX')} b={_hex('REAL')}\n"
    )
    (tmp_path / "drtrace.1.200.log").write_text(
        "SCMP seq=21 T200 pc=0x402000 op=contains enc=w "
        f"a={_hex('DESKTOP-ABC', True)} b={_hex('VBOX', True)}\n"
    )
    trace = parse_drtrace_files(sorted(tmp_path.glob("drtrace.*.log")))
    assert len(trace.string_comparisons) == 2
    assert {s.operator for s in trace.string_comparisons} == {"equality", "contains"}
