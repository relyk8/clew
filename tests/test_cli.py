"""Offline tests for the clew CLI entry point (clew/cli.py).

These exercise the parser contract and main()'s exception -> exit-code mapping
without a BN license or capa rules: the missing-sample path raises before any
heavy import, and the stale-cache / success paths monkeypatch
run_static_pipeline so main()'s contract is tested in isolation.
"""

import argparse
import copy
import json
import logging
import os
import shutil
from datetime import datetime
from pathlib import Path

import pytest

from clew import cli

FIXTURES = Path(__file__).parent / "fixtures"

_RECORD = {
    "candidates": [],
    "derivation_status": "no_capa_signal",
    "capa_techniques": [],
}

# A record with one valued candidate and one without, to exercise main()'s
# resolved-count summary logic (the only place cli.py reaches into record shape).
_RECORD_WITH_VALUES = {
    "candidates": [
        {"candidate_values": [{"value": "SbieDll.dll"}]},
        {"candidate_values": [{"value": None}]},
    ],
    "derivation_status": "fully_derivable",
    "capa_techniques": ["anti-vm"],
}


def test_emit_record_creates_missing_parent_dir(tmp_path):
    # `-o <newdir>/f.json` into a non-existent dir must create the parent, not
    # crash after computing the record.
    target = tmp_path / "newdir" / "out.clew.json"
    cli._emit_record({"sample_sha256": "abc123"}, target, "summary")
    assert target.is_file()
    assert json.loads(target.read_text())["sample_sha256"] == "abc123"


def test_detonate_dash_o_streams_to_stdout(monkeypatch, capsys, tmp_path):
    # `detonate -o -` must stream the task-id JSON to stdout, not create a file
    # literally named "-".
    import clew.channels.cape.client as capeclient

    monkeypatch.setattr(capeclient.CapeClient, "submit", lambda self, *a, **k: 42)
    monkeypatch.chdir(tmp_path)
    rc = cli.main(["detonate", "x.exe", "-o", "-"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out) == {"task_id": 42}
    assert not (tmp_path / "-").exists()


def test_detonate_wait_poll_error_returns_2(monkeypatch):
    # poll() raising CapeError under --wait (timeout / CAPE down) must be a clean
    # exit 2, not an uncaught traceback.
    import clew.channels.cape.client as capeclient

    def boom(self, *a, **k):
        raise capeclient.CapeError("timeout")

    monkeypatch.setattr(capeclient.CapeClient, "submit", lambda self, *a, **k: 7)
    monkeypatch.setattr(capeclient.CapeClient, "poll", boom)
    assert cli.main(["detonate", "x.exe", "--wait"]) == 2


def test_poll_timeout_raises_capeerror():
    # poll() must raise CapeError (not builtin TimeoutError) so callers' existing
    # `except CapeError` handles it.
    import clew.channels.cape.client as capeclient

    c = capeclient.CapeClient("http://x")
    with pytest.raises(capeclient.CapeError):
        c.poll(1, poll_interval=0, max_wait=-1)


def test_correlate_rejects_cape_url(monkeypatch):
    # --cape-url was inert on correlate (its --task path reads local disk, not
    # REST) and has been removed: argparse must reject it.
    with pytest.raises(SystemExit):
        cli.main(["correlate", "--record", "r.json", "--task", "1", "--cape-url", "http://x"])


def test_records_computed_for_all_terminal_states(tmp_path):
    # RECORDS reflects any terminal task, not only 'reported'.
    class FakeClient:
        # Logs exist for every task whose analysis actually ran.
        def count_cmplog_lines(self, tid, root):
            return 7 if tid in (1, 2, 4) else None

    tasks = [
        {"id": 1, "status": "reported", "target": "a.exe"},
        {"id": 2, "status": "failed_processing", "target": "b.exe"},
        {"id": 3, "status": "running", "target": "c.exe"},
        {"id": 4, "status": "failed_reporting", "target": "d.exe"},
        {"id": 5, "status": "completed", "target": "e.exe"},
    ]
    rows = cli._build_display_rows(tasks, FakeClient(), str(tmp_path))
    by_id = {r["task"]: r["records"] for r in rows}
    assert by_id["1"] == "7"  # reported
    assert by_id["2"] == "7"  # terminal failure now also counted
    assert by_id["3"] == "-"  # non-terminal: not counted
    # The analysis ran, so its logs exist even though no report landed.
    assert by_id["4"] == "7"
    # 'completed' is mid-flight -- still headed for processing/reporting.
    assert by_id["5"] == "-"


def test_terminal_statuses_match_capes_vocabulary():
    # CAPE groups its failures as these three (lib/cuckoo/common/web_utils.py);
    # omitting one made poll() spin to its max_wait on a task already finished.
    from clew.channels.cape.statuses import TERMINAL_FAILURE_STATUSES, TERMINAL_STATUSES

    assert TERMINAL_FAILURE_STATUSES == {
        "failed_analysis",
        "failed_processing",
        "failed_reporting",
    }
    assert TERMINAL_STATUSES == {"reported", *TERMINAL_FAILURE_STATUSES}
    assert "completed" not in TERMINAL_STATUSES


def test_statuses_module_stays_dependency_free():
    # cli.py imports this at module top, so it must not drag in requests the way
    # client.py does -- that would break `clew static` on a bare checkout.
    import subprocess
    import sys

    code = (
        "import sys; import clew.channels.cape.statuses; "
        "sys.exit(1 if 'requests' in sys.modules else 0)"
    )
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


def test_humanize_age_reads_naive_timestamps_as_utc():
    """CAPE writes added_on in UTC without an offset. Read as local time, every
    task less than one UTC-offset old lands in the future and clamps to "0s" --
    observed on a task an hour old reporting 0s next to a genuinely new one."""
    from datetime import datetime, timedelta, timezone

    an_hour_ago = datetime.now(timezone.utc) - timedelta(hours=1)
    assert cli._humanize_age(an_hour_ago.strftime("%Y-%m-%d %H:%M:%S")) == "1h"

    two_days = datetime.now(timezone.utc) - timedelta(days=2)
    assert cli._humanize_age(two_days.strftime("%Y-%m-%d %H:%M:%S")) == "2d"


def test_humanize_age_iso_tz_and_future(monkeypatch):
    # the fromisoformat fallback, tz-aware drop, and future clamp were
    # untested (only the strptime buckets + garbage were covered).
    assert cli._humanize_age("2020-01-01T00:00:00.123456+00:00").endswith("d")  # ISO + offset
    assert cli._humanize_age("2020-01-01T00:00:00+00:00").endswith("d")  # tz-aware, tzinfo dropped
    assert cli._humanize_age("2999-01-01T00:00:00") == "0s"  # future clamps, no negative
    assert cli._humanize_age("not a date") == "-"
    assert cli._humanize_age(None) == "-"


def test_run_enforce_timeout_threads_to_submit(monkeypatch, tmp_path):
    # `run` exposes --enforce-timeout/--no-enforce-timeout and threads the
    # choice into submit.
    import clew.channels.cape.client as capeclient

    captured = {}

    def fake_submit(self, sample, **kw):
        captured.update(kw)
        raise capeclient.CapeError("stop after submit")  # short-circuit the run

    monkeypatch.setattr(capeclient.CapeClient, "submit", fake_submit)
    monkeypatch.setattr(
        cli, "run_static_pipeline", lambda *a, **k: {"candidates": [], "sample_sha256": "x"}
    )
    monkeypatch.chdir(tmp_path)  # the pre-detonation checkpoint writes results/<sha>
    cli.main(["run", "x.exe", "--no-enforce-timeout"])
    assert captured.get("enforce_timeout") is False


def test_missing_sample_returns_1():
    # run_static_pipeline raises SampleNotFoundError before any heavy import.
    assert cli.main(["/nonexistent/nope.exe", "--no-license-checkout"]) == 1


# The next two tests are a pair and must stay adjacent and in this order.
# Together they pin the _restore_process_environment fixture in conftest: the
# first deliberately triggers the leak, the second asserts the fixture cleaned
# it up before the following test ran. A single test cannot check this, because
# the contract is about what survives *between* tests.


def test_main_leaks_config_into_environ(tmp_path, monkeypatch):
    cfg = tmp_path / "clew" / "config.env"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("CLEW_LEAK_PROBE=leaked-by-load_config\n")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.delenv("CLEW_LEAK_PROBE", raising=False)
    monkeypatch.chdir(tmp_path)
    try:
        cli.main(["tasks"])
    except Exception:
        # CAPE may be unreachable. load_config() has already run by then, which
        # is the leak site under test.
        pass
    assert os.environ.get("CLEW_LEAK_PROBE") == "leaked-by-load_config"


def test_config_leak_does_not_survive_into_next_test():
    # Fails without the conftest fixture: the sentinel planted by the previous
    # test would still be in os.environ.
    assert "CLEW_LEAK_PROBE" not in os.environ


def test_floss_cache_stale_returns_2(monkeypatch):
    def boom(*a, **k):
        raise cli.FlossCacheStale("stale cache")

    monkeypatch.setattr(cli, "run_static_pipeline", boom)
    assert cli.main(["whatever.exe"]) == 2


def test_bare_filenotfound_propagates(monkeypatch):
    # The whole point of SampleNotFoundError: a bare FileNotFoundError raised
    # deeper in the pipeline (e.g. the BN core channel) must NOT be mapped to
    # exit 1 -- it must propagate as a core-channel abort.
    def boom(*a, **k):
        raise FileNotFoundError("BN loader/db failure")

    monkeypatch.setattr(cli, "run_static_pipeline", boom)
    with pytest.raises(FileNotFoundError):
        cli.main(["whatever.exe"])


def test_success_returns_0_and_writes_default_file(monkeypatch, capsys, tmp_path):
    # No -o: the record lands in results/<sha>.clew.json (relative to cwd), not
    # stdout. chdir into a temp dir so the write is isolated.
    rec = dict(_RECORD, sample_sha256="deadbeef")
    monkeypatch.setattr(cli, "run_static_pipeline", lambda *a, **k: rec)
    monkeypatch.chdir(tmp_path)
    assert cli.main(["whatever.exe"]) == 0
    out = tmp_path / "results" / "deadbeef.clew.json"
    assert out.exists() and '"derivation_status"' in out.read_text()
    # stdout stays clean (the summary is logged to stderr).
    assert capsys.readouterr().out == ""


def test_dash_output_prints_json_to_stdout(monkeypatch, capsys):
    # `-o -` is the pipe escape hatch: the record JSON goes to stdout.
    rec = dict(_RECORD, sample_sha256="deadbeef")
    monkeypatch.setattr(cli, "run_static_pipeline", lambda *a, **k: rec)
    assert cli.main(["whatever.exe", "-o", "-"]) == 0
    assert '"derivation_status"' in capsys.readouterr().out


def test_output_flag_writes_file_and_summarizes(monkeypatch, capsys, tmp_path):
    rec = dict(_RECORD, sample_sha256="deadbeef")
    monkeypatch.setattr(cli, "run_static_pipeline", lambda *a, **k: rec)
    out = tmp_path / "rec.json"
    assert cli.main(["whatever.exe", "-o", str(out)]) == 0
    assert out.exists() and '"derivation_status"' in out.read_text()
    # With -o <path>, stdout stays clean; the summary is logged to stderr.
    assert capsys.readouterr().out == ""


# (argv, dest, expected) for every short flag. Shorts are what gets typed from
# memory, so a rename that silently drops one is a quiet break -- pin the map.
_SHORT_FLAGS = [
    (["tasks", "-s", "reported"], "status", "reported"),
    (["tasks", "-l", "3"], "limit", 3),
    (["tasks", "-a"], "all", True),
    (["tasks", "-j"], "json", True),
    (["tasks", "-w"], "watch", True),
    (["tasks", "-i", "5"], "interval", 5.0),
    (["tasks", "-u", "http://x"], "cape_url", "http://x"),
    (["correlate", "-r", "r.json", "--task", "1"], "record", "r.json"),
    (["correlate", "--record", "r.json", "-t", "16"], "task", 16),
    (["correlate", "--record", "r.json", "-t", "1", "-m", "0xc00000"], "module_base", 0xC00000),
    (["detonate", "s.exe", "-p", "exe_drcov"], "package", "exe_drcov"),
    (["detonate", "s.exe", "-T", "300"], "timeout", 300),
    (["detonate", "s.exe", "-w"], "wait", True),
    (["detonate", "s.exe", "-u", "http://x"], "cape_url", "http://x"),
    (["detonate", "s.exe", "-o", "out.json"], "output", Path("out.json")),
    (["static", "x.exe", "-o", "-"], "output", Path("-")),
    (["run", "s.exe", "-T", "60"], "timeout", 60),
    (["run", "s.exe", "-p", "exe_drcov"], "package", "exe_drcov"),
    (["run", "s.exe", "-m", "0x400000"], "module_base", 0x400000),
    (["run", "s.exe", "-u", "http://x"], "cape_url", "http://x"),
    (["doctor", "-u", "http://x"], "cape_url", "http://x"),
    (["doctor", "-T", "30"], "timeout", 30),
]


@pytest.mark.parametrize("argv,dest,expected", _SHORT_FLAGS)
def test_short_flag_maps_to_its_long_option(argv, dest, expected):
    assert getattr(cli.build_parser().parse_args(argv), dest) == expected


def test_short_flag_meaning_is_stable_across_verbs():
    # The letter policy: one letter, one meaning everywhere. -t is always
    # --task, which is why --timeout had to take -T.
    p = cli.build_parser()
    assert p.parse_args(["correlate", "--record", "r", "-t", "9"]).task == 9
    assert p.parse_args(["detonate", "s.exe", "-T", "9"]).timeout == 9
    assert p.parse_args(["run", "s.exe", "-T", "9"]).timeout == 9
    # -t must NOT be a timeout alias on the verbs that lack --task.
    with pytest.raises(SystemExit):
        p.parse_args(["detonate", "s.exe", "-t", "9"])


def test_parser_defaults():
    ns = cli.build_parser().parse_args(["static", "x.exe"])
    assert ns.sample == "x.exe"
    assert ns.exclude_unresolved is False
    assert ns.no_cache is False
    assert ns.no_license_checkout is False
    assert ns.verbose_floss is False


def test_main_wires_inverted_flags_into_pipeline(monkeypatch):
    # main() inverts several opt-out flags into run_static_pipeline's "on"
    # defaults (include_unresolved=not exclude_unresolved, etc.). A dropped `not`
    # would silently flip a default; capture the kwargs and assert the polarity.
    seen = {}

    def capture(sample, **kwargs):
        seen.clear()
        seen["sample"] = sample
        seen.update(kwargs)
        return _RECORD

    monkeypatch.setattr(cli, "run_static_pipeline", capture)

    # -o - keeps these arg-capture runs from writing a results/ file.
    assert cli.main(["s.exe", "-o", "-"]) == 0
    assert seen["include_unresolved"] is True
    assert seen["run_license_checkout"] is True
    assert seen["quiet_floss"] is True
    assert seen["use_floss_cache"] is True
    assert seen["refresh_floss_cache"] is False

    assert (
        cli.main(
            [
                "s.exe",
                "--exclude-unresolved",
                "--no-license-checkout",
                "--verbose-floss",
                "--no-cache",
                "--refresh-floss-cache",
                "-o",
                "-",
            ]
        )
        == 0
    )
    assert seen["include_unresolved"] is False
    assert seen["run_license_checkout"] is False
    assert seen["quiet_floss"] is False
    assert seen["use_floss_cache"] is False
    assert seen["refresh_floss_cache"] is True


def test_output_summary_counts_resolved_candidates(monkeypatch, capsys, tmp_path):
    rec = dict(_RECORD_WITH_VALUES, sample_sha256="deadbeef")
    monkeypatch.setattr(cli, "run_static_pipeline", lambda *a, **k: rec)
    out = tmp_path / "rec.json"
    assert cli.main(["s.exe", "-o", str(out)]) == 0
    # The summary rides the "wrote" log line to stderr, not stdout.
    summary = capsys.readouterr().err
    assert "2 candidates" in summary and "(1 with values)" in summary


@pytest.mark.parametrize(
    "argv,expected",
    [
        (["static", "s.exe"], logging.INFO),
        (["static", "s.exe", "-v"], logging.DEBUG),
        (["static", "s.exe", "-q"], logging.WARNING),
    ],
)
def test_log_level_selection(argv, expected, monkeypatch):
    captured = {}
    monkeypatch.setattr(cli.logging, "basicConfig", lambda **k: captured.update(k))
    ns = cli.build_parser().parse_args(argv)
    cli._configure_logging(ns.verbose, ns.quiet)
    assert captured["level"] == expected


def test_verbose_quiet_mutually_exclusive():
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["static", "x.exe", "-v", "-q"])


def test_bare_invocation_shows_menu(capsys):
    # Bare `clew` no longer errors on a missing sample: subparsers are not
    # required, so it prints the verb menu to stderr and returns 2.
    assert cli.main([]) == 2
    err = capsys.readouterr().err
    assert "static" in err


def test_static_requires_sample():
    # `clew static` with no sample still errors (the static subparser's
    # positional is required).
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["static"])


def test_back_compat_bare_sample_routes_to_static(monkeypatch):
    # `clew x.exe` (no verb) must still run the static pipeline.
    monkeypatch.setattr(cli, "run_static_pipeline", lambda *a, **k: _RECORD)
    assert cli.main(["x.exe", "-o", "-"]) == 0


def test_inject_default_verb():
    verbs = {"static"}
    assert cli._inject_default_verb(["x.exe"], verbs) == ["static", "x.exe"]
    assert cli._inject_default_verb(["static", "x.exe"], verbs) == ["static", "x.exe"]
    assert cli._inject_default_verb(["--version"], verbs) == ["--version"]
    assert cli._inject_default_verb([], verbs) == []


def test_pipeline_has_no_rival_parser():
    # The CLI contract lives in clew.cli; `python -m clew.pipeline` delegates to
    # it. Guard against a divergent parser/entry being reintroduced in pipeline.py
    # (the tautological `cli.main is cli.main` check this replaced guarded nothing).
    import inspect

    from clew import pipeline

    assert not hasattr(pipeline, "build_parser")
    assert not hasattr(pipeline, "main")
    assert "from clew.cli import main" in inspect.getsource(pipeline)


def _has_filled_comparison(record):
    # A candidate whose correlator output is non-empty and whose legacy operand
    # fields were mirrored (non-null) from the top comparison.
    for c in record["candidates"]:
        if c.get("comparison_candidates") and c["evidence"]["cmp_operand_a"] is not None:
            return True
    return False


def test_correlate_cmplog_dir_happy_path(tmp_path, capsys):
    # Pure offline path: copy the synth log into a dir, correlate the fixture
    # record against it, assert exit 0 and a filled comparison in the output.
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    shutil.copy(FIXTURES / "cmplog_synth_01.log", log_dir / "cmplog.1.log")
    out = tmp_path / "enriched.json"
    rc = cli.main(
        [
            "correlate",
            "--record",
            str(FIXTURES / "correlate_input_01.json"),
            "--cmplog-dir",
            str(log_dir),
            "-o",
            str(out),
        ]
    )
    assert rc == 0
    # With -o <path>, stdout stays clean; the summary is logged to stderr.
    assert capsys.readouterr().out == ""
    enriched = json.loads(out.read_text())
    assert _has_filled_comparison(enriched)


def test_correlate_default_writes_results_file(tmp_path, monkeypatch, capsys):
    # No -o: the enriched record lands in results/<sha>.clew.json under cwd.
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    shutil.copy(FIXTURES / "cmplog_synth_01.log", log_dir / "cmplog.1.log")
    monkeypatch.chdir(tmp_path)
    rc = cli.main(
        [
            "correlate",
            "--record",
            str(FIXTURES / "correlate_input_01.json"),
            "--cmplog-dir",
            str(log_dir),
        ]
    )
    assert rc == 0
    assert capsys.readouterr().out == ""
    sha = json.loads((FIXTURES / "correlate_input_01.json").read_text())["sample_sha256"]
    out = tmp_path / "results" / f"{sha}.clew.json"
    assert out.exists()
    assert _has_filled_comparison(json.loads(out.read_text()))


def test_correlate_dash_output_prints_json(tmp_path, capsys):
    # `-o -` streams the enriched record to stdout for piping.
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    shutil.copy(FIXTURES / "cmplog_synth_01.log", log_dir / "cmplog.1.log")
    rc = cli.main(
        [
            "correlate",
            "--record",
            str(FIXTURES / "correlate_input_01.json"),
            "--cmplog-dir",
            str(log_dir),
            "-o",
            "-",
        ]
    )
    assert rc == 0
    assert _has_filled_comparison(json.loads(capsys.readouterr().out))


def test_correlate_missing_record_returns_1(tmp_path):
    rc = cli.main(
        [
            "correlate",
            "--record",
            str(tmp_path / "nope.json"),
            "--cmplog-dir",
            str(tmp_path),
        ]
    )
    assert rc == 1


def test_correlate_empty_cmplog_dir_warns_and_succeeds(tmp_path, capsys):
    # A readable dir with no logs is not an error: correlation just yields empty
    # comparison_candidates.
    out = tmp_path / "enriched.json"
    rc = cli.main(
        [
            "correlate",
            "--record",
            str(FIXTURES / "correlate_input_01.json"),
            "--cmplog-dir",
            str(tmp_path),
            "-o",
            str(out),
        ]
    )
    assert rc == 0
    enriched = json.loads(out.read_text())
    assert all(c["comparison_candidates"] == [] for c in enriched["candidates"])


def test_correlate_task_path_reads_and_enriches(monkeypatch, capsys):
    from clew.channels.cape import client as cape_client

    monkeypatch.setattr(
        cape_client.CapeClient,
        "fetch_trace_logs",
        lambda self, task_id, storage_root: ([FIXTURES / "cmplog_synth_01.log"], "cmplog"),
    )
    rc = cli.main(
        [
            "correlate",
            "--record",
            str(FIXTURES / "correlate_input_01.json"),
            "--task",
            "10",
            "-o",
            "-",
        ]
    )
    assert rc == 0
    enriched = json.loads(capsys.readouterr().out)
    assert _has_filled_comparison(enriched)


def test_correlate_task_cape_error_returns_2(monkeypatch):
    from clew.channels.cape import client as cape_client

    def boom(self, task_id, storage_root):
        raise cape_client.CapeError("cannot read Channel 3 logs")

    monkeypatch.setattr(cape_client.CapeClient, "fetch_trace_logs", boom)
    rc = cli.main(
        [
            "correlate",
            "--record",
            str(FIXTURES / "correlate_input_01.json"),
            "--task",
            "10",
        ]
    )
    assert rc == 2


def test_correlate_source_is_required_and_exclusive():
    # Neither --cmplog-dir nor --task -> the required group errors.
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["correlate", "--record", "r.json"])
    # Both at once -> mutually exclusive.
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(
            ["correlate", "--record", "r.json", "--cmplog-dir", "d", "--task", "1"]
        )


# ---------- detonate ----------


def test_detonate_no_wait_prints_task_id_and_submits_free_mode(monkeypatch, capsys):
    # Guards the critical free-mode requirement: without options={"free":"yes"}
    # and package="exe_drtrace", capemon corrupts DynamoRIO and 0 logs land.
    from clew.channels.cape import client as cape_client

    seen = {}

    def fake_submit(self, sample_path, **kwargs):
        seen["sample_path"] = sample_path
        seen.update(kwargs)
        return 42

    monkeypatch.setattr(cape_client.CapeClient, "submit", fake_submit)
    assert cli.main(["detonate", "x.exe"]) == 0
    assert capsys.readouterr().out.strip() == json.dumps({"task_id": 42})
    assert seen["package"] == "exe_drtrace"
    assert seen["options"] == {"free": "yes"}


def test_detonate_wait_reported_returns_0(monkeypatch, capsys):
    from clew.channels.cape import client as cape_client

    monkeypatch.setattr(cape_client.CapeClient, "submit", lambda self, s, **k: 42)
    monkeypatch.setattr(cape_client.CapeClient, "poll", lambda self, tid, **k: "reported")
    assert cli.main(["detonate", "x.exe", "--wait"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"task_id": 42, "status": "reported"}


def test_detonate_wait_failed_returns_2(monkeypatch, capsys):
    from clew.channels.cape import client as cape_client

    monkeypatch.setattr(cape_client.CapeClient, "submit", lambda self, s, **k: 42)
    monkeypatch.setattr(cape_client.CapeClient, "poll", lambda self, tid, **k: "failed_analysis")
    assert cli.main(["detonate", "x.exe", "--wait"]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "failed_analysis"


def test_detonate_missing_sample_returns_1(monkeypatch):
    from clew.channels.cape import client as cape_client

    def boom(self, sample_path, **kwargs):
        raise FileNotFoundError(sample_path)

    monkeypatch.setattr(cape_client.CapeClient, "submit", boom)
    assert cli.main(["detonate", "x.exe"]) == 1


def test_detonate_cape_error_returns_2(monkeypatch):
    from clew.channels.cape import client as cape_client

    def boom(self, sample_path, **kwargs):
        raise cape_client.CapeError("submit error")

    monkeypatch.setattr(cape_client.CapeClient, "submit", boom)
    assert cli.main(["detonate", "x.exe"]) == 2


def test_detonate_output_flag_writes_file(monkeypatch, capsys, tmp_path):
    from clew.channels.cape import client as cape_client

    monkeypatch.setattr(cape_client.CapeClient, "submit", lambda self, s, **k: 42)
    out = tmp_path / "task.json"
    assert cli.main(["detonate", "x.exe", "-o", str(out)]) == 0
    assert json.loads(out.read_text()) == {"task_id": 42}
    # With -o, stdout carries no task JSON.
    assert capsys.readouterr().out == ""


# ---------- tasks ----------


def test_format_tasks_table_headers_and_values():
    rows = [
        {"task": "10", "sample": "signtool.exe", "pkg": "exe_cmplog",
         "status": "reported", "records": "24429", "age": "2h"},
        {"task": "9", "sample": "al-khaser_x86.exe", "pkg": "exe_cmplog",
         "status": "reported", "records": "0", "age": "3h"},
        {"task": "3", "sample": "clew_smoke.exe", "pkg": "exe",
         "status": "failed_analysis", "records": "-", "age": "3d"},
    ]
    table = cli._format_tasks_table(rows)
    # Header present with the fixed column order.
    assert "TASK  SAMPLE" in table
    assert "RECORDS" in table and "AGE" in table
    # Values line up in the body (incl a "-" RECORDS cell).
    assert "signtool.exe" in table
    assert "24429" in table
    lines = table.splitlines()
    # The failed task's row carries a "-" in the RECORDS column.
    smoke_line = next(line for line in lines if "clew_smoke.exe" in line)
    assert "-" in smoke_line


def test_humanize_age_buckets():
    from datetime import timedelta, timezone

    # UTC, because that is what CAPE writes. Building these from a local now()
    # was the assumption the age column got wrong.
    now = datetime.now(timezone.utc)

    def fmt(delta):
        return (now - delta).strftime("%Y-%m-%d %H:%M:%S")

    assert cli._humanize_age(fmt(timedelta(seconds=12))).endswith("s")
    assert cli._humanize_age(fmt(timedelta(minutes=4))).endswith("m")
    assert cli._humanize_age(fmt(timedelta(hours=2))).endswith("h")
    assert cli._humanize_age(fmt(timedelta(days=3))) == "3d"


def test_humanize_age_garbage_returns_dash():
    assert cli._humanize_age("not a timestamp") == "-"
    assert cli._humanize_age(None) == "-"


_RAW_TASKS = [
    {
        "id": 10,
        "target": "/tmp/cuckoo-tmp/upload_h0nz812e/signtool.exe",
        "sample": {"id": 5, "sha256": "abc"},
        "package": "exe_cmplog",
        "status": "reported",
        "added_on": "2026-07-22 15:43:41",
    },
    {
        "id": 3,
        "target": "/tmp/cuckoo-tmp/upload_1uq71ey_/clew_smoke.exe",
        "sample": {"id": 2},
        "package": "exe",
        "status": "failed_analysis",
        "added_on": "2026-07-20 20:10:40",
    },
]


def _patch_tasks(monkeypatch, records=24429):
    from clew.channels.cape import client as cape_client

    monkeypatch.setattr(
        cape_client.CapeClient, "list_tasks", lambda self, limit=None, status=None: _RAW_TASKS
    )
    monkeypatch.setattr(
        cape_client.CapeClient,
        "count_cmplog_lines",
        lambda self, task_id, storage_root: records,
    )


def test_tasks_table_shows_sample_basename_and_record_count(monkeypatch, capsys):
    _patch_tasks(monkeypatch)
    assert cli.main(["tasks"]) == 0
    out = capsys.readouterr().out
    # Basename taken from the string `target`, not the `sample` metadata dict.
    assert "signtool.exe" in out
    assert "clew_smoke.exe" in out
    # RECORDS filled for the reported task, "-" for the non-terminal one.
    assert "24429" in out


def test_tasks_json_includes_records(monkeypatch, capsys):
    _patch_tasks(monkeypatch)
    assert cli.main(["tasks", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert isinstance(rows, list) and rows
    assert rows[0]["sample"] == "signtool.exe"
    assert rows[0]["records"] == "24429"
    # failed_analysis is terminal too, so its RECORDS are counted.
    assert rows[1]["records"] == "24429"


def _capture_limit(monkeypatch):
    # list_tasks does the windowing, so assert on the limit it is handed.
    from clew.channels.cape import client as cape_client

    seen = {}

    def fake_list(self, limit=None, status=None):
        seen["limit"] = limit
        return []

    monkeypatch.setattr(cape_client.CapeClient, "list_tasks", fake_list)
    return seen


def test_tasks_defaults_to_a_window(monkeypatch, capsys):
    # The dashboard is a recent-activity view: unbounded history costs a
    # filesystem read per terminal row and only grows.
    seen = _capture_limit(monkeypatch)
    assert cli.main(["tasks"]) == 0
    assert seen["limit"] == cli.DEFAULT_TASKS_LIMIT


def test_tasks_all_shows_full_history(monkeypatch, capsys):
    # --all opts back into everything; list_tasks reads None as unlimited.
    seen = _capture_limit(monkeypatch)
    assert cli.main(["tasks", "--all"]) == 0
    assert seen["limit"] is None


def test_tasks_explicit_limit_still_wins(monkeypatch, capsys):
    seen = _capture_limit(monkeypatch)
    assert cli.main(["tasks", "--limit", "3"]) == 0
    assert seen["limit"] == 3


def test_tasks_limit_and_all_are_mutually_exclusive():
    # Asking for both a window and everything is a contradiction, so argparse
    # rejects it rather than silently picking one.
    with pytest.raises(SystemExit):
        cli.main(["tasks", "--limit", "3", "--all"])


def test_tasks_cape_error_returns_2(monkeypatch):
    from clew.channels.cape import client as cape_client

    def boom(self, limit=None, status=None):
        raise cape_client.CapeError("connection refused")

    monkeypatch.setattr(cape_client.CapeClient, "list_tasks", boom)
    assert cli.main(["tasks"]) == 2


def _bounded_watch(monkeypatch, frames: int):
    # Bound the otherwise-infinite loop the way a user does: interrupt it.
    calls = {"n": 0}

    def fake_sleep(_interval):
        calls["n"] += 1
        if calls["n"] >= frames:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    return calls


def test_watch_redraws_in_place_on_a_tty(monkeypatch, capsys):
    # A tty gets the clear-and-home escape per frame, so frames overwrite each
    # other instead of scrolling, and the cursor is hidden then restored.
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True, raising=False)
    _bounded_watch(monkeypatch, frames=3)
    assert cli._watch(lambda: "BODY", 0.0, as_json=False) == 0
    out = capsys.readouterr().out
    assert out.count(cli._ANSI_HOME_CLEAR) == 3
    assert out.startswith(cli._ANSI_CURSOR_HIDE)
    assert out.endswith(cli._ANSI_CURSOR_SHOW)
    assert "Ctrl-C to exit" in out


def test_watch_restores_cursor_when_render_raises(monkeypatch, capsys):
    # The cursor must come back even when the loop dies on a CAPE error, or the
    # user is left with an invisible cursor in their shell.
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True, raising=False)

    def boom():
        raise RuntimeError("cape exploded")

    with pytest.raises(RuntimeError):
        cli._watch(boom, 0.0, as_json=False)
    assert capsys.readouterr().out.endswith(cli._ANSI_CURSOR_SHOW)


def test_watch_emits_no_ansi_when_redirected(monkeypatch, capsys):
    # Redirected output must stay a clean log: no escapes, and the commented
    # timestamp keeps consecutive frames separable.
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: False, raising=False)
    _bounded_watch(monkeypatch, frames=2)
    assert cli._watch(lambda: "BODY", 0.0, as_json=False) == 0
    out = capsys.readouterr().out
    assert "\033[" not in out
    assert out.count("# clew tasks @") == 2


def test_watch_json_stays_machine_readable(monkeypatch, capsys):
    # --json is a data stream even on a tty: no escapes, no header, so each
    # frame parses on its own.
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True, raising=False)
    _bounded_watch(monkeypatch, frames=2)
    assert cli._watch(lambda: '[{"task": "1"}]', 0.0, as_json=True) == 0
    out = capsys.readouterr().out
    assert "\033[" not in out
    assert "clew tasks @" not in out
    assert json.loads(out.strip().splitlines()[0]) == [{"task": "1"}]


def test_watch_reuses_the_one_shot_body(monkeypatch, capsys):
    # The guard against a second table renderer: whatever the one-shot path
    # prints is exactly what a frame redraws.
    from clew.channels.cape import client as cape_client

    tasks = [{"id": 1, "target": "/tmp/s.exe", "package": "exe_cmplog", "status": "reported"}]
    monkeypatch.setattr(cape_client.CapeClient, "list_tasks", lambda self, **k: tasks)
    monkeypatch.setattr(cape_client.CapeClient, "count_cmplog_lines", lambda self, *a: 7)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: False, raising=False)

    assert cli.main(["tasks"]) == 0
    one_shot = capsys.readouterr().out.strip()

    _bounded_watch(monkeypatch, frames=1)
    assert cli.main(["tasks", "--watch"]) == 0
    framed = capsys.readouterr().out
    assert one_shot in framed


# ---------- run (static -> detonate --wait -> correlate) ----------


# A minimal intermediate record whose call sites align with PC windows in the
# synth cmplog log, so correlate lands at least one comparison. The first
# candidate (0x00401000) sits just before the 0x0040100x/0x0040102x comparisons.
_RUN_RECORD = {
    "candidates": [
        {
            "call_site_va": "0x00401000",
            "function_va": "0x00400f00",
            "api_name": "IsDebuggerPresent",
            "parameter_index": 0,
            "comparison_operator": "unknown",
            "candidate_values": [{"value": None}],
            "evidence": {"cmp_operand_a": None, "cmp_operand_b": None},
        },
        {
            "call_site_va": "0x0040f000",
            "function_va": "0x0040ef00",
            "api_name": "GetModuleHandleA",
            "parameter_index": 0,
            "comparison_operator": "unknown",
            "candidate_values": [{"value": None}],
            "evidence": {"cmp_operand_a": None, "cmp_operand_b": None},
        },
    ],
    "derivation_status": "fully_derivable",
    "capa_techniques": [],
    # Real records always carry this (schema-required, filled by assemble_record);
    # `run` needs it to resolve the pre-detonation checkpoint path.
    "sample_sha256": "runsha",
}


def _patch_run_stages(monkeypatch, poll_status="reported"):
    from clew.channels.cape import client as cape_client

    # Deep-copy per call: correlate_record mutates the record in place.
    def fresh_record(*a, **k):
        return copy.deepcopy(_RUN_RECORD)

    monkeypatch.setattr(cli, "run_static_pipeline", fresh_record)
    monkeypatch.setattr(cape_client.CapeClient, "submit", lambda self, s, **k: 77)
    monkeypatch.setattr(cape_client.CapeClient, "poll", lambda self, tid, **k: poll_status)
    monkeypatch.setattr(
        cape_client.CapeClient,
        "fetch_trace_logs",
        lambda self, task_id, storage_root: ([FIXTURES / "cmplog_synth_01.log"], "cmplog"),
    )


def test_run_happy_path_emits_enriched_record(monkeypatch, capsys, tmp_path):
    _patch_run_stages(monkeypatch)
    monkeypatch.chdir(tmp_path)  # the pre-detonation checkpoint writes results/<sha>
    # -o - streams the enriched record to stdout so the test can read it.
    assert cli.main(["run", "sample.exe", "--no-license-checkout", "-o", "-"]) == 0
    enriched = json.loads(capsys.readouterr().out)
    # The matching candidate carries proximity comparisons and mirrored legacy fields.
    first = enriched["candidates"][0]
    assert first["comparison_candidates"]
    assert first["evidence"]["cmp_operand_a"] is not None
    # The out-of-window candidate stays empty.
    assert enriched["candidates"][1]["comparison_candidates"] == []


def test_run_detonation_failed_returns_2_without_correlating(monkeypatch, tmp_path):
    from clew.channels.cape import client as cape_client

    _patch_run_stages(monkeypatch, poll_status="failed_analysis")
    monkeypatch.chdir(tmp_path)

    def boom(self, task_id, storage_root):
        raise AssertionError("correlate must not run after a failed detonation")

    monkeypatch.setattr(cape_client.CapeClient, "fetch_trace_logs", boom)
    assert cli.main(["run", "sample.exe", "--no-license-checkout"]) == 2
    # The expensive stage-1 record survives the failed detonation.
    kept = tmp_path / "results" / "runsha.clew.json"
    assert kept.is_file()
    assert json.loads(kept.read_text())["candidates"][0]["api_name"] == "IsDebuggerPresent"


def test_run_failed_detonation_logs_resume_command(monkeypatch, tmp_path, capsys):
    # The checkpoint is only useful if the user is told where it is and how to
    # pick the run back up, so the failure path names both the file and the task.
    # Asserted on stderr, not caplog: _configure_logging(force=True) drops
    # caplog's root handler.
    _patch_run_stages(monkeypatch, poll_status="failed_analysis")
    monkeypatch.chdir(tmp_path)
    assert cli.main(["run", "sample.exe", "--no-license-checkout"]) == 2
    hint = capsys.readouterr().err
    assert "results/runsha.clew.json" in hint
    assert "clew correlate --record" in hint
    assert "--task 77" in hint


def test_run_checkpoint_written_before_submit(monkeypatch, tmp_path):
    # The checkpoint must land *before* CAPE is touched -- that is the whole
    # point: a submit that never succeeds still leaves the static work on disk.
    import clew.channels.cape.client as capeclient

    seen = {}

    def fake_submit(self, sample, **kw):
        seen["checkpoint_exists"] = (tmp_path / "results" / "runsha.clew.json").is_file()
        raise capeclient.CapeError("cape is down")

    _patch_run_stages(monkeypatch)
    monkeypatch.setattr(capeclient.CapeClient, "submit", fake_submit)
    monkeypatch.chdir(tmp_path)
    assert cli.main(["run", "sample.exe", "--no-license-checkout"]) == 2
    assert seen["checkpoint_exists"] is True


def test_run_static_not_found_returns_1(monkeypatch):
    def boom(*a, **k):
        raise cli.SampleNotFoundError("no such sample")

    monkeypatch.setattr(cli, "run_static_pipeline", boom)
    assert cli.main(["run", "/nonexistent/nope.exe", "--no-license-checkout"]) == 1


def test_run_parser_carries_merged_flags():
    ns = cli.build_parser().parse_args(["run", "x.exe"])
    assert ns.func is cli._cmd_run
    assert ns.sample == "x.exe"
    # Detonate stage defaults.
    assert ns.package == "exe_drtrace"
    assert ns.timeout == 120
    # Correlate stage defaults.
    assert ns.module_base is None
    assert ns.storage_root == "/opt/CAPEv2/storage/analyses"
    # Static stage flags merged in.
    assert ns.exclude_unresolved is False
    assert ns.no_cache is False
    assert ns.no_license_checkout is False




# ---------- correlate: drtrace logs ----------


def _write_drtrace(dir_path):
    """A minimal drtrace log: a module table, and one observed call whose site
    matches the 0x00401000 candidate in correlate_input_01.json."""
    name = "synthetic_pe32.exe".encode("ascii").hex()
    value = "SbieDll.dll".encode("utf-16-le").hex()
    (dir_path / "drtrace.1.modules.log").write_text(
        f"M seq=1 base=0x00400000 end=0x0049a000 name={name}\n"
    )
    (dir_path / "drtrace.1.100.log").write_text(
        "C seq=10 T100 api=GetModuleHandleW site=0x00401005 "
        f"a0=0x0019fb14 s0=W:{value}\n"
        "R seq=11 T100 api=GetModuleHandleW site=0x00401005 rv=0x00000000\n"
    )


def test_correlate_drtrace_dir_produces_runtime_candidates(tmp_path, capsys):
    _write_drtrace(tmp_path)
    out = tmp_path / "out.json"
    rc = cli.main(
        [
            "correlate",
            "--record", str(FIXTURES / "correlate_input_01.json"),
            "--log-dir", str(tmp_path),
            "-o", str(out),
        ]
    )
    assert rc == 0
    record = json.loads(out.read_text())

    # This test used to assert the opposite, and the opposite was a defect.
    # The fixture's candidate at 0x00401000 is IsDebuggerPresent; the log
    # records GetModuleHandleW returning to 0x00401005, five bytes above it,
    # which match_call_site accepts because it is within one call instruction.
    # Nothing compared the API, so GetModuleHandleW's argument -- "SbieDll.dll",
    # a Sandboxie detection string -- was recorded as IsDebuggerPresent's
    # observed value at confidence 0.95 with `drio` stamped into
    # evidence.channels to vouch for it. That fabricates the exact evidence
    # this tool exists to find.
    anti_debug = next(c for c in record["candidates"] if c["call_site_va"] == "0x00401000")
    assert anti_debug["api_name"] == "IsDebuggerPresent"
    assert "SbieDll.dll" not in [v["value"] for v in anti_debug["candidate_values"]], (
        "another API's observed argument was attributed to IsDebuggerPresent"
    )

    # The observation is not lost: it becomes a runtime candidate of its own,
    # under the API that actually produced it.
    produced = [c for c in record["candidates"] if c["api_resolution"] == "runtime"]
    assert produced and all(c["evidence"]["channels"] == ["drio"] for c in produced)
    owner = [c for c in produced if "SbieDll.dll" in [v["value"] for v in c["candidate_values"]]]
    assert owner, "the observed argument should survive as its own candidate"
    assert all(c["api_name"] == "GetModuleHandleW" for c in owner)


def test_correlate_cmplog_dir_alias_still_accepted(tmp_path):
    """--cmplog-dir is documented in usage.md and in muscle memory."""
    _write_drtrace(tmp_path)
    out = tmp_path / "out.json"
    assert cli.main(
        [
            "correlate",
            "--record", str(FIXTURES / "correlate_input_01.json"),
            "--cmplog-dir", str(tmp_path),
            "-o", str(out),
        ]
    ) == 0
    assert json.loads(out.read_text())["candidates"]


def test_drtrace_logs_win_when_both_families_are_present(tmp_path):
    """A guest with both clients deployed must not silently correlate against
    the older comparison-only logs."""
    _write_drtrace(tmp_path)
    (tmp_path / "cmplog.1.100.log").write_text(
        "T100 pc=0x00401010 cmp src0=imm=0x1 src1=imm=0x2\n"
    )
    logs, kind = cli._logs_from_dir(tmp_path)
    assert kind == "drtrace"
    assert all(p.name.startswith("drtrace.") for p in logs)


def test_correlate_missing_logs_warns_and_still_writes(tmp_path, capsys):
    """An empty log set is honest, not a failure: a sample that defeats
    DynamoRIO legitimately produces none. But it must say so, because the result
    is otherwise indistinguishable from a sample that simply had nothing to
    observe."""
    out = tmp_path / "out.json"
    rc = cli.main(
        [
            "correlate",
            "--record", str(FIXTURES / "correlate_input_01.json"),
            "--log-dir", str(tmp_path),
            "-o", str(out),
        ]
    )
    assert rc == 0
    assert "nothing to correlate" in capsys.readouterr().err
    assert json.loads(out.read_text())["candidates"]


# ---------- passing a command line to the sample ----------


def test_sample_args_reach_cape_as_the_arguments_option(monkeypatch):
    """al-khaser only runs the check groups named by --check, which is what lets
    it exercise the target APIs without the groups that defeat DynamoRIO."""
    from clew.channels.cape import client as cape_client

    seen = {}
    monkeypatch.setattr(cape_client.CapeClient, "submit",
                        lambda self, s, **k: (seen.update(k), 7)[1])
    assert cli.main(["detonate", "x.exe", "--sample-args",
                     "--check VBOX --check DEBUG --sleep 5"]) == 0
    assert seen["options"] == {"free": "yes",
                               "arguments": "--check VBOX --check DEBUG --sleep 5"}


def test_free_mode_survives_sample_args(monkeypatch):
    """free=yes is not negotiable -- without it capemon corrupts DynamoRIO."""
    from clew.channels.cape import client as cape_client

    seen = {}
    monkeypatch.setattr(cape_client.CapeClient, "submit",
                        lambda self, s, **k: (seen.update(k), 7)[1])
    cli.main(["detonate", "x.exe"])
    assert seen["options"] == {"free": "yes"}
# --- --capa: one flag carrying both the on/off switch and the timeout --------


def test_capa_off_by_default():
    args = cli.build_parser().parse_args(["static", "s.exe"])
    assert args.capa_timeout is None


def test_capa_bare_uses_the_default_timeout():
    args = cli.build_parser().parse_args(["static", "s.exe", "--capa"])
    assert args.capa_timeout == cli.DEFAULT_CAPA_TIMEOUT


def test_capa_accepts_an_explicit_timeout():
    args = cli.build_parser().parse_args(["static", "s.exe", "--capa", "900"])
    assert args.capa_timeout == 900


def test_capa_accepts_the_equals_form_before_the_sample():
    # The only way to give a value ahead of the positional, since nargs="?"
    # would otherwise eat the sample.
    args = cli.build_parser().parse_args(["static", "--capa=900", "s.exe"])
    assert args.capa_timeout == 900


def test_capa_swallowing_the_sample_gives_an_actionable_error(capsys):
    # `clew static --capa sample.exe` is the ordering argparse cannot
    # disambiguate. It must fail, but the message has to name the two forms
    # that work rather than saying "invalid int value".
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["static", "--capa", "s.exe"])
    err = capsys.readouterr().err
    assert "timeout in seconds" in err
    assert "--capa=600" in err


def test_capa_timeout_rejects_nonsense_but_explains():
    with pytest.raises(argparse.ArgumentTypeError) as excinfo:
        cli._capa_timeout("banana")
    assert "timeout in seconds" in str(excinfo.value)


def test_capa_timeout_parses_an_integer():
    assert cli._capa_timeout("42") == 42


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))


# ---------- refusing to overwrite a correlated record ----------


def _correlated_record(sha="deadbeef"):
    return {
        "sample_sha256": sha,
        "candidates": [
            {
                "call_site_va": "0x00401000",
                "comparison_candidates": [
                    {"comparison_operator": "equality", "cmp_operand_a": "0x1",
                     "cmp_operand_b": "0x2", "confidence": 0.9,
                     "source_channels": ["drio"], "binding": "temporal"}
                ],
            }
        ],
    }


def _static_record(sha="deadbeef"):
    return {
        "sample_sha256": sha,
        "candidates": [{"call_site_va": "0x00401000", "candidate_values": [
            {"value": None, "confidence": 0.0, "source_channels": ["bn_xref"]}]}],
    }


def test_static_refuses_to_clobber_a_correlated_record(tmp_path):
    """static and correlate share a default path keyed on the sample hash, so a
    re-run of static silently replaced a detonation's worth of observation."""
    out = tmp_path / "r.json"
    out.write_text(json.dumps(_correlated_record()))
    with pytest.raises(cli.RecordRegression, match="--force"):
        cli._emit_record(_static_record(), out, "summary")
    # The correlated record is still there, untouched.
    assert cli._has_runtime_data(json.loads(out.read_text()))


def test_force_allows_the_overwrite(tmp_path):
    out = tmp_path / "r.json"
    out.write_text(json.dumps(_correlated_record()))
    cli._emit_record(_static_record(), out, "summary", force=True)
    assert not cli._has_runtime_data(json.loads(out.read_text()))


def test_recorrelating_over_a_correlated_record_is_allowed(tmp_path):
    """Like replacing like: correlate must not be blocked by its own output."""
    out = tmp_path / "r.json"
    out.write_text(json.dumps(_correlated_record()))
    cli._emit_record(_correlated_record(), out, "summary")
    assert cli._has_runtime_data(json.loads(out.read_text()))


def test_static_over_a_static_record_is_allowed(tmp_path):
    out = tmp_path / "r.json"
    out.write_text(json.dumps(_static_record()))
    cli._emit_record(_static_record(), out, "summary")
    assert out.exists()


def test_unreadable_existing_record_does_not_block(tmp_path):
    """Refusing on a file we cannot parse would strand the user behind
    something they cannot inspect, and there is nothing to protect."""
    out = tmp_path / "r.json"
    out.write_text("not json at all")
    cli._emit_record(_static_record(), out, "summary")
    assert json.loads(out.read_text())["sample_sha256"] == "deadbeef"


@pytest.mark.parametrize("shape", [
    {"comparison_candidates": [{"confidence": 0.5}]},
    {"api_resolution": "runtime"},
    {"candidate_values": [{"value": "x", "source_channels": ["drio"]}]},
])
def test_all_three_shapes_of_runtime_data_are_protected(shape):
    """Correlation produces runtime data three ways: comparisons joined onto a
    candidate, a candidate Channel 3 made itself, and a value it contributed."""
    assert cli._has_runtime_data({"candidates": [dict(call_site_va="0x1", **shape)]})


def test_a_purely_static_record_is_not_mistaken_for_runtime_data():
    assert not cli._has_runtime_data(_static_record())


def test_dash_o_stdout_is_never_blocked(capsys):
    """Pipe mode writes no file, so there is nothing to regress."""
    cli._emit_record(_static_record(), Path("-"), "summary")
    assert json.loads(capsys.readouterr().out)["sample_sha256"] == "deadbeef"


def test_regression_exits_1_through_main(monkeypatch, tmp_path):
    rec = dict(_static_record("aa"), derivation_status=None, capa_techniques=[])
    monkeypatch.setattr(cli, "run_static_pipeline", lambda *a, **k: rec)
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "results" / "aa.clew.json"
    target.parent.mkdir()
    target.write_text(json.dumps(_correlated_record("aa")))
    assert cli.main(["static", "x.exe", "--no-license-checkout"]) == 1
    assert cli.main(["static", "x.exe", "--no-license-checkout", "--force"]) == 0


def test_run_checkpoint_does_not_clobber_a_correlated_record(monkeypatch, tmp_path):
    """`run` parks the static record on the default path before detonating, so
    it can regress a correlated record the same way `static` can -- and it does
    it before the detonation that would put runtime data back."""
    rec = dict(_static_record("bb"), derivation_status=None, capa_techniques=[])
    monkeypatch.setattr(cli, "run_static_pipeline", lambda *a, **k: rec)
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "results" / "bb.clew.json"
    target.parent.mkdir()
    target.write_text(json.dumps(_correlated_record("bb")))

    assert cli.main(["run", "x.exe", "--no-license-checkout"]) == 1
    # Untouched: the guard fires before the checkpoint write.
    assert cli._has_runtime_data(json.loads(target.read_text()))


def test_display_string_keeps_windows_paths_readable():
    """repr() would double every backslash and make a path unreadable on screen."""
    assert cli._display_string(r"C:\Users\cape\Temp\s.exe") == r"'C:\Users\cape\Temp\s.exe'"


def test_display_string_neutralises_terminal_escapes():
    """Logged strings come from memory the sample controls, so a crafted one
    must not be able to drive the terminal of whoever reads the trace."""
    out = cli._display_string("safe\x1b[31mred\x07")
    assert "\x1b" not in out and "\x07" not in out
    assert "\\x1b" in out and "\\x07" in out


def test_truncated_parse_marks_the_record_and_the_summary(tmp_path):
    """A capped parse must say so in the durable record, not only on stderr.

    The record outlives the terminal that produced it. Without the marker a
    candidate with no comparisons reads as a call the sample never checked,
    rather than one whose comparisons fell past the cap.
    """
    import logging
    from types import SimpleNamespace

    from clew.cli import _apply_correlation, _correlation_summary

    log = logging.getLogger("test")
    logfile = tmp_path / "drtrace.1.7.log"
    logfile.write_text(
        "# drtrace v2 pid=1 tid=7\n"
        + "".join(
            f"T7 pc=0x40{i:04x} cmp seq={i + 2} src0=reg:eax=0x{i} src1=imm=0x1 jcc=jz\n"
            for i in range(50)
        )
    )
    record = {"candidates": [], "sample_sha256": "x"}

    uncapped = _apply_correlation(
        dict(record), [logfile], "drtrace", SimpleNamespace(max_cmp_records=0, module_base=None), log
    )
    assert "channel3_truncated" not in uncapped
    assert "TRUNCATED" not in _correlation_summary(uncapped)

    capped = _apply_correlation(
        dict(record), [logfile], "drtrace", SimpleNamespace(max_cmp_records=10, module_base=None), log
    )
    assert capped["channel3_truncated"] is True
    assert capped["channel3_records_consumed"] == 10
    assert "TRUNCATED" in _correlation_summary(capped)


def test_a_negative_record_cap_is_refused():
    """`-1` must not mean "discard every comparison".

    The parsers test `cap == 0` for unlimited, so a negative value was a limit
    already exceeded and every record was dropped before the first was read.
    `-1` is the common spelling of "no limit", and the result was a record
    asserting the sample compared against nothing, written with exit 0.
    """
    from clew.cli import build_parser

    parser = build_parser()
    for good in ("0", "5000"):
        ns = parser.parse_args(
            ["correlate", "-r", "x.json", "--log-dir", "d", "--max-cmp-records", good]
        )
        assert ns.max_cmp_records == int(good)
    for bad in ("-1", "-5000"):
        with pytest.raises(SystemExit):
            parser.parse_args(
                ["correlate", "-r", "x.json", "--log-dir", "d", "--max-cmp-records", bad]
            )


def test_a_negative_cap_reaching_a_parser_means_unlimited():
    """Defence in depth for a programmatic caller the CLI cannot guard."""
    from clew.channels.cape.drtrace_parse import parse_drtrace_lines

    lines = ["# drtrace v2 pid=1 tid=7"] + [
        f"T7 pc=0x40{i:04x} cmp seq={i + 2} src0=reg:eax=0x{i} src1=imm=0x1 jcc=jz"
        for i in range(6)
    ]
    assert len(parse_drtrace_lines(lines, max_records=-1).comparisons) == 6
    assert len(parse_drtrace_lines(lines, max_records=0).comparisons) == 6
    assert len(parse_drtrace_lines(lines, max_records=3).comparisons) == 3


def test_regression_guard_compares_quantity_not_presence(tmp_path):
    """One comparison must not be allowed to replace ten thousand.

    "Like replacing like" was enforced only at the level of "has any runtime
    data at all", so a thin record passed the guard and overwrote a rich one
    with no warning and exit 0. Re-running `correlate --task N` after the logs
    were partly pruned, or with a smaller --max-cmp-records, reaches it with no
    user error.
    """
    from clew.cli import _would_regress

    def record(n):
        return {"candidates": [{"comparison_candidates": [{"i": i} for i in range(n)]}]}

    path = tmp_path / "r.json"
    path.write_text(json.dumps(record(10_000)))

    assert _would_regress(record(1), path) is True
    assert _would_regress(record(9_999), path) is True
    assert _would_regress(record(10_000), path) is False
    assert _would_regress(record(10_001), path) is False
    # A static record over a correlated one stays refused, as before.
    assert _would_regress({"candidates": [{}]}, path) is True


def test_record_write_is_atomic(tmp_path):
    """A failed write must leave the previous record intact.

    `write_text` opens "w", destroying the old record before the
    multi-megabyte JSON is written, so a failure part-way -- ENOSPC on the
    analysis host, where the hundreds-of-MB drtrace logs live -- lost the
    correlated record that was there. `_would_regress` then read the remains as
    unparseable and declined to protect them next run, compounding the loss.
    """
    from unittest import mock

    from clew import cli

    path = tmp_path / "r.json"
    original = json.dumps({"candidates": [{"comparison_candidates": [1, 2, 3]}]})
    path.write_text(original)

    # The temporary is written through os.open/os.fdopen so it can be created
    # with its final mode, so the failure is injected at the write itself.
    import errno
    import os as os_module

    real_fdopen = os_module.fdopen

    def fail_on_write(fd, *a, **k):
        handle = real_fdopen(fd, *a, **k)

        def no_space(_text):
            raise OSError(errno.ENOSPC, "No space left on device")

        handle.write = no_space
        return handle

    with mock.patch.object(os_module, "fdopen", fail_on_write), pytest.raises(OSError):
        cli._emit_record(
            {"candidates": [{"comparison_candidates": [1, 2, 3, 4]}]},
            path,
            "summary",
            force=True,
        )

    assert path.read_text() == original
    assert [p.name for p in tmp_path.iterdir() if ".tmp" in p.name] == []


def test_pipe_mode_checkpoint_avoids_the_shared_default():
    """`run -o -` must not park its checkpoint where correlate writes.

    Sending it to the shared default meant pipe mode could not avoid a file it
    never named: unforced it refused and advised `-o <path>`, which the user had
    already passed, and forced it overwrote a correlated record BEFORE the
    detonation that would have restored runtime data.
    """
    from types import SimpleNamespace

    from clew.cli import _default_record_path, _run_checkpoint_path

    record = {"sample_sha256": "ee" + "0" * 62}
    shared = _default_record_path(record)
    piped = _run_checkpoint_path(SimpleNamespace(output=Path("-")), record)

    assert piped != shared
    assert piped.name.endswith(".static.clew.json")
    assert _run_checkpoint_path(SimpleNamespace(output=None), record) == shared


def test_a_bad_task_id_is_an_error_not_an_empty_correlation(tmp_path):
    """A missing analysis directory must not read as "produced no logs".

    `glob` on a path that does not exist yields nothing and raises nothing, so
    `correlate --task 999999` wrote a record stating the sample made no
    observable environment checks and exited 0. A typo in --storage-root did the
    same, and `clew tasks --show-drtrace` returns 1 for the same condition.
    """
    from clew.channels.cape.client import CapeClient, CapeError

    client = CapeClient.__new__(CapeClient)
    with pytest.raises(CapeError):
        client.fetch_trace_logs(999_999, storage_root=tmp_path)

    # A real task that genuinely produced nothing stays the benign empty case.
    (tmp_path / "42" / "files").mkdir(parents=True)
    assert client.fetch_trace_logs(42, storage_root=tmp_path) == ([], None)


def test_poll_ceiling_follows_the_requested_timeout():
    """A long detonation must not be reported as a failure.

    `poll`'s 600s default is shorter than a timeout a caller may legitimately
    ask for, and neither call site passed one: `clew run -T 900` spends 900s in
    the guest alone, so polling gave up and returned a failure for a task that
    reported normally minutes later.
    """
    from types import SimpleNamespace

    from clew.cli import _poll_ceiling

    assert _poll_ceiling(SimpleNamespace(timeout=None)) == 600.0
    assert _poll_ceiling(SimpleNamespace(timeout=120)) == 600.0
    assert _poll_ceiling(SimpleNamespace(timeout=900)) > 900
    assert _poll_ceiling(SimpleNamespace(timeout=3600)) > 3600


def test_poll_is_actually_given_the_ceiling(monkeypatch, tmp_path):
    """The call sites must pass it, not just compute it.

    Testing the helper alone left the behaviour change unpinned: deleting
    `max_wait=_poll_ceiling(args)` from both call sites kept the suite green
    while the reported defect regressed.
    """
    import inspect

    from clew import cli

    source = inspect.getsource(cli)
    poll_calls = source.count("c.poll(")
    ceiling_passes = source.count("max_wait=_poll_ceiling(args)")
    assert poll_calls > 0
    assert ceiling_passes == poll_calls, (
        f"{poll_calls} poll call site(s) but {ceiling_passes} pass a ceiling; "
        f"a site without one falls back to the 600s default"
    )


def test_capa_timeout_refuses_a_value_it_cannot_meet():
    """`--capa=0` must not record no_capa_signal for a capa that never ran.

    Zero is not "skip capa", it is a capa that times out before it starts, and
    the record then claimed capa ran and found nothing usable. The schema
    distinguishes that from null, which means classification was skipped, and
    scripts/analyze_channel0.py aggregates the field across a corpus.
    """
    import argparse

    from clew.cli import _capa_timeout

    assert _capa_timeout("600") == 600
    for bad in ("0", "-1"):
        with pytest.raises(argparse.ArgumentTypeError):
            _capa_timeout(bad)


def test_empty_env_value_falls_back_to_the_default():
    """`KEY=` in a config file must not defeat the default behind it.

    os.environ.get returns "" for a variable set empty, and Path("") is ".",
    so capa was invoked as `-r .`, failed, and degraded to no_capa_signal --
    while doctor reported the variable as "not set". The parser still reports
    what the file says; what empty MEANS is decided at the consumer.
    """
    import os

    from clew.pipeline import DEFAULT_CAPA_RULES, _default_capa_rules

    previous = os.environ.get("CLEW_CAPA_RULES")
    try:
        os.environ["CLEW_CAPA_RULES"] = ""
        assert _default_capa_rules() == DEFAULT_CAPA_RULES
        os.environ["CLEW_CAPA_RULES"] = "/real/rules"
        assert _default_capa_rules() == "/real/rules"
    finally:
        if previous is None:
            os.environ.pop("CLEW_CAPA_RULES", None)
        else:
            os.environ["CLEW_CAPA_RULES"] = previous


def test_records_column_counts_usable_records_only(tmp_path):
    """The RECORDS column must distinguish a working run from a dead one.

    Counting every non-comment line included the module table and lines the
    parser rejects, so a detonation where DynamoRIO loaded and the sample died
    immediately showed a healthy count; the analyst read Channel 3 as
    successful and the correlation then yielded nothing.
    """
    from clew.channels.cape.client import CapeClient

    files = tmp_path / "1" / "files"
    files.mkdir(parents=True)
    (files / "drtrace.100.modules.log").write_text(
        "# drtrace v2 pid=100 modules\n"
        + "".join(f"M seq={i} base=0x40{i}000 end=0x40{i}fff name=6162\n" for i in range(12))
    )
    # Filler a dead detonation actually writes, including lines that open with a
    # record tag, plus basic-block records which have no consumer. A
    # first-character filter counts all of these.
    (files / "drtrace.100.7.log").write_text(
        "# drtrace v2 pid=100 tid=7\n"
        + "Could not attach to process\n" * 7
        + "TIMEOUT waiting for client\n" * 3
        + "Begin trace\n" * 2
        + "".join(f"B seq={i} T7 pc=0x40{i:04x}\n" for i in range(20))
        # API call records are not comparisons either. Counting them put the
        # defect back one record type over: a run where DynamoRIO wrapped APIs
        # but the comparison instrumentation produced nothing showed a healthy
        # number, and `correlate` then filled zero comparison_candidates.
        + "C seq=1 T7 api=GetTickCount site=0x401000 a0=0x0\n"
        + "R seq=2 T7 api=GetTickCount site=0x401000 rv=0x1\n"
    )
    client = CapeClient.__new__(CapeClient)
    assert client.count_cmplog_lines(1, storage_root=tmp_path) == 0

    # An oversized line is dropped by the parser, so it must not be counted.
    (files / "drtrace.100.8.log").write_text(
        "# drtrace v2 pid=100 tid=8\n"
        + f"T8 pc=0x401000 cmp seq=9 src0=reg:eax=0x{'a' * 9000} src1=imm=0x1\n"
    )
    assert client.count_cmplog_lines(1, storage_root=tmp_path) == 0

    # A real comparison IS counted, so the column is not simply always zero.
    (files / "drtrace.100.9.log").write_text(
        "# drtrace v2 pid=100 tid=9\n"
        "T9 pc=0x401000 cmp seq=10 src0=reg:eax=0x1 src1=imm=0x1 jcc=jz\n"
    )
    assert client.count_cmplog_lines(1, storage_root=tmp_path) == 1


def test_requests_fallback_does_not_break_the_handler_it_protects():
    """The absent-requests fallback must be a class, not an empty tuple.

    `except (CapeError, ())` raises TypeError even when CapeError is what was
    raised, so the fallback would have broken the branch it was written to
    preserve rather than simply not matching.

    Drives `_requests_exc()` under a simulated ImportError rather than writing
    its own except clause, so the test fails if the function's fallback is
    changed back to a non-exception.
    """
    import builtins
    from unittest import mock

    from clew.channels.cape.client import CapeError
    from clew.cli import _requests_exc

    real_import = builtins.__import__

    def no_requests(name, *args, **kwargs):
        if name == "requests":
            raise ImportError("simulated: requests not installed")
        return real_import(name, *args, **kwargs)

    with mock.patch.object(builtins, "__import__", no_requests):
        fallback = _requests_exc()

    # The handler the fallback protects must still work when it is in the tuple.
    try:
        raise CapeError("x")
    except (CapeError, fallback) as exc:
        assert isinstance(exc, CapeError)


def test_truncation_marker_clears_on_a_complete_reparse(tmp_path):
    """A later uncapped run must not keep asserting its counts are lower bounds.

    The record is loaded from disk and re-correlated, so a marker that is only
    ever set carried into every later correlation: the fix-up the parser's own
    warning invites left the record claiming truncation with
    records_consumed frozen at the old cap. That inverts the marker's purpose,
    in the direction that makes an analyst discard good data.
    """
    import logging
    from types import SimpleNamespace

    from clew.cli import _apply_correlation, _correlation_summary

    log = logging.getLogger("test")
    logfile = tmp_path / "drtrace.1.7.log"
    logfile.write_text(
        "# drtrace v2 pid=1 tid=7\n"
        + "".join(
            f"T7 pc=0x40{i:04x} cmp seq={i + 2} src0=reg:eax=0x{i} src1=imm=0x1 jcc=jz\n"
            for i in range(50)
        )
    )
    record = {"candidates": [], "sample_sha256": "x"}

    capped = _apply_correlation(
        dict(record), [logfile], "drtrace",
        SimpleNamespace(max_cmp_records=10, module_base=None), log,
    )
    assert capped["channel3_truncated"] is True

    # The capped record is what a later run loads from disk.
    complete = _apply_correlation(
        capped, [logfile], "drtrace",
        SimpleNamespace(max_cmp_records=0, module_base=None), log,
    )
    assert "channel3_truncated" not in complete
    assert "channel3_records_consumed" not in complete
    assert "TRUNCATED" not in _correlation_summary(complete)


def test_runtime_weight_survives_a_malformed_record():
    """A malformed-but-valid-JSON record must not raise out of the guard.

    `_would_regress` guards only the json.loads, so a TypeError from the weight
    computation reached _emit_record and then main(), which catches only
    RecordRegression -- a bare traceback where the boolean helper it replaced
    simply returned True.
    """
    from clew.cli import _runtime_weight

    assert _runtime_weight({"candidates": [{"comparison_candidates": 3}]}) == 0
    assert _runtime_weight({"candidates": [{"comparison_candidates": "abc"}]}) == 0
    assert _runtime_weight({"candidates": "not a list"}) == 0
    assert _runtime_weight({"candidates": [None, 7]}) == 0
    # A string must not satisfy the channel test by substring: "drio" in "drio".
    assert _runtime_weight({"candidates": [{"candidate_values": [{"source_channels": "drio"}]}]}) == 0
    assert _runtime_weight({"candidates": [{"candidate_values": [{"source_channels": ["drio"]}]}]}) == 1


def test_atomic_write_preserves_mode_and_symlinks(tmp_path):
    """os.replace installs a new inode, so identity and mode must be carried.

    Without this a record at 0o600 came back at the umask default, silently
    widening every rewrite on a shared host holding malware-derived data, and a
    symlinked path was replaced by a regular file while the real store kept
    stale content.
    """
    import os
    import stat

    from clew.cli import _write_atomically

    record = tmp_path / "r.json"
    record.write_text('{"old": 1}')
    os.chmod(record, 0o600)
    _write_atomically(record, '{"new": 1}')
    assert stat.S_IMODE(record.stat().st_mode) == 0o600
    assert json.loads(record.read_text()) == {"new": 1}

    real = tmp_path / "real_store.json"
    real.write_text('{"old": 1}')
    link = tmp_path / "link.json"
    link.symlink_to(real)
    _write_atomically(link, '{"new": 1}')
    assert link.is_symlink()
    assert json.loads(real.read_text()) == {"new": 1}


def test_atomic_write_temp_name_is_unique_per_call(tmp_path):
    """Two writers of one record must not share a temporary.

    A name built from the pid collided with a STALE temp left by a crashed run
    whose pid had been recycled -- and os.open ignores its mode argument when
    the file exists, so the stale file's mode survived and os.replace handed it
    to the target, silently defeating the mode preservation in the widening
    direction. A pid is also not unique across threads or PID namespaces.
    """
    import os
    import stat

    from clew.cli import _write_atomically

    target = tmp_path / "r.json"
    target.write_text('{"old": 1}')
    os.chmod(target, 0o600)

    # A leftover temporary at a wider mode, as a crash would leave.
    stale = tmp_path / f".r.json.{os.getpid()}.tmp"
    stale.write_text("leftover junk")
    os.chmod(stale, 0o644)

    _write_atomically(target, '{"new": 1}')

    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert json.loads(target.read_text()) == {"new": 1}

    # Two calls in a row must not leave anything behind either.
    _write_atomically(target, '{"newer": 1}')
    leftovers = [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == [stale.name], leftovers


def test_enospc_propagates_rather_than_writing_in_place(tmp_path):
    """The permission fallback must not catch a full disk.

    Falling back to a direct write is right when the directory will not take a
    new entry, and wrong for ENOSPC: writing in place is exactly how a full
    disk truncates the record this function exists to protect.
    """
    import errno
    from unittest import mock

    from clew.cli import _write_atomically

    record = tmp_path / "r.json"
    original = '{"old": 1}'
    record.write_text(original)

    import os as os_module

    real_fdopen = os_module.fdopen

    def no_space(fd, *a, **k):
        handle = real_fdopen(fd, *a, **k)
        handle.write = lambda _text: (_ for _ in ()).throw(
            OSError(errno.ENOSPC, "No space left on device")
        )
        return handle

    with mock.patch.object(os_module, "fdopen", no_space), pytest.raises(OSError):
        _write_atomically(record, '{"new": 1}')

    # The old record is intact, which is the whole point: the fallback must not
    # catch ENOSPC and write in place.
    assert record.read_text() == original


def test_an_unreadable_task_directory_is_an_error(tmp_path):
    """glob swallows the scandir error, so readability needs its own check.

    An unreadable `files/` returned no matches and raised nothing, so the
    `except OSError` around the glob never fired and a group-restricted
    directory -- which doctor itself calls the common case -- still produced a
    zero-observation record at exit 0.
    """
    import os

    from clew.channels.cape.client import CapeClient, CapeError

    files = tmp_path / "42" / "files"
    files.mkdir(parents=True)
    (files / "drtrace.1.7.log").write_text(
        "# drtrace v2 pid=1 tid=7\n"
        "T7 pc=0x401000 cmp seq=2 src0=reg:eax=0x1 src1=imm=0x1 jcc=jz\n"
    )
    client = CapeClient.__new__(CapeClient)
    os.chmod(files, 0o000)
    try:
        with pytest.raises(CapeError):
            client.fetch_trace_logs(42, storage_root=tmp_path)
        # The dashboard column degrades to None, as its docstring promises.
        assert client.count_cmplog_lines(42, storage_root=tmp_path) is None
    finally:
        os.chmod(files, 0o755)
    assert client.count_cmplog_lines(42, storage_root=tmp_path) == 1


def test_runtime_weight_survives_a_top_level_non_object():
    """`[]`, `"x"`, `42`, `null` and `true` are all valid JSON records on disk.

    Each raised AttributeError on `.get`, out of _emit_record and past main()'s
    `except RecordRegression` as a traceback. The predecessor raised the same
    way, so this closes a gap rather than a regression -- but the docstring
    claimed to be defensive about shape throughout.
    """
    from clew.cli import _runtime_weight

    for shape in ([], "x", 42, None, True, 3.5):
        assert _runtime_weight(shape) == 0, shape


def test_runtime_weight_counts_collection_shapes_consistently():
    """A set must not score differently from a list.

    `_would_regress` compares an on-disk record, always lists because it came
    through json.loads, against an in-memory one that need not be. A shape
    counted on one side and not the other refuses a write carrying the same
    information.
    """
    from clew.cli import _runtime_weight

    as_list = {"candidates": [{"candidate_values": [{"source_channels": ["drio"]}]}]}
    as_tuple = {"candidates": ({"candidate_values": ({"source_channels": ("drio",)},)},)}
    as_set = {"candidates": [{"candidate_values": [{"source_channels": {"drio"}}]}]}
    assert _runtime_weight(as_list) == 1
    assert _runtime_weight(as_tuple) == 1
    assert _runtime_weight(as_set) == 1


def test_the_temp_file_never_holds_the_record_at_a_wider_mode(tmp_path):
    """The payload must not be group-readable even briefly.

    Writing first and fixing the mode afterwards left the complete record
    world-readable for the duration of a multi-megabyte write, which is the
    exposure the mode preservation exists to prevent.
    """
    import os
    import stat
    from unittest import mock

    from clew.cli import _write_atomically

    record = tmp_path / "r.json"
    record.write_text('{"old": 1}')
    os.chmod(record, 0o600)

    modes = []
    real_open = os.open

    def spy(path, flags, mode=0o777, *a, **k):
        if ".tmp" in str(path):
            modes.append(mode)
        return real_open(path, flags, mode, *a, **k)

    with mock.patch.object(os, "open", spy):
        _write_atomically(record, '{"new": 1}' * 5000)

    assert modes == [0o600]
    assert stat.S_IMODE(record.stat().st_mode) == 0o600

    # A record that does not exist yet does not arrive at the umask's discretion.
    fresh = tmp_path / "fresh.json"
    modes.clear()
    with mock.patch.object(os, "open", spy):
        _write_atomically(fresh, "{}")
    assert modes == [0o600]


def test_unreadable_log_dir_is_an_error_not_an_empty_correlation(tmp_path):
    """The same defect fixed for --task, left open on the path --task recommends.

    `pathlib.Path.glob` swallows the scandir error, so an unreadable directory
    returned no matches and raised nothing: exit 0 with a record asserting the
    sample made no observable environment checks, where --task exits 2. And
    --task's own error message says "For logs you already hold, use: clew
    correlate --log-dir <dir>".
    """
    import os
    from types import SimpleNamespace

    from clew import cli

    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    (log_dir / "drtrace.1.1.log").write_text(
        "# drtrace v2 pid=1 tid=1\n"
        "T1 pc=0x401000 cmp seq=2 src0=reg:eax=0x1 src1=imm=0x1 jcc=jz\n"
    )
    record = tmp_path / "r.json"
    record.write_text(
        json.dumps(
            {
                "sample_sha256": "a" * 64,
                "sample_path": "s.exe",
                "clew_version": "0.1.0",
                "capa_techniques": [],
                "derivation_status": None,
                "total_iterations": 1,
                "candidates": [],
            }
        )
    )

    def run(output):
        args = SimpleNamespace(
            record=record, log_dir=str(log_dir), task=None, output=output, force=True,
            max_cmp_records=0, module_base=None, storage_root=str(tmp_path), cape_url="x",
        )
        return cli._cmd_correlate(args)

    unreadable = tmp_path / "o1.json"
    os.chmod(log_dir, 0o000)
    try:
        assert run(unreadable) != 0
        assert not unreadable.exists()
    finally:
        os.chmod(log_dir, 0o755)

    readable = tmp_path / "o2.json"
    assert run(readable) == 0
    assert readable.exists()


def test_a_failed_chmod_does_not_cost_the_atomicity(tmp_path):
    """A mode that cannot be carried is worth a warning, not the guarantee.

    The chmod sat inside the try whose `except OSError` falls back to an
    in-place write, so an EPERM from a filesystem that does not implement chmod
    discarded a perfectly good temporary, truncated the real record and rewrote
    it non-atomically -- while the log blamed "cannot create a temporary file".
    """
    import errno
    import os
    import stat
    from unittest import mock

    from clew.cli import _write_atomically

    record = tmp_path / "r.json"
    record.write_text('{"old": 1}')
    os.chmod(record, 0o640)

    real_chmod = os.chmod

    def refuse_tmp(path, mode, *a, **k):
        if ".tmp" in str(path):
            raise PermissionError(errno.EPERM, "Operation not permitted")
        return real_chmod(path, mode, *a, **k)

    with mock.patch.object(os, "chmod", refuse_tmp):
        _write_atomically(record, '{"new": 1}')

    # The write completed, and it completed atomically: mkstemp's 0o600 is what
    # the target now carries, because the mode could not be set.
    assert json.loads(record.read_text()) == {"new": 1}
    assert stat.S_IMODE(record.stat().st_mode) == 0o600


def test_the_dashboard_count_is_cached_per_directory_state(tmp_path):
    """Counting by parsing is correct and ~48x a line scan.

    `clew tasks --watch` calls render() fresh every interval, so an uncached
    4.5-second count over ten tasks could not finish inside a 2-second frame.
    The mtime key means a task still being written is re-counted.
    """
    from clew.channels.cape.client import CapeClient

    files = tmp_path / "1" / "files"
    files.mkdir(parents=True)
    (files / "drtrace.100.7.log").write_text(
        "# drtrace v2 pid=100 tid=7\n"
        + "".join(
            f"T7 pc=0x40{i:04x} cmp seq={i + 2} src0=reg:eax=0x{i} src1=imm=0x1 jcc=jz\n"
            for i in range(20)
        )
    )
    client = CapeClient.__new__(CapeClient)
    client._count_cache = {}

    assert client.count_cmplog_lines(1, storage_root=tmp_path) == 20
    assert len(client._count_cache) == 1

    # A new log changes the directory mtime, so the count is redone.
    (files / "drtrace.100.8.log").write_text(
        "# drtrace v2 pid=100 tid=8\n"
        "T8 pc=0x402000 cmp seq=99 src0=reg:eax=0x1 src1=imm=0x1 jcc=jz\n"
    )
    assert client.count_cmplog_lines(1, storage_root=tmp_path) == 21


def test_correlate_rejects_an_unreadable_record_without_a_traceback(tmp_path):
    """`-r` pointed at a binary file must give a clean error.

    UnicodeDecodeError is a ValueError and not a JSONDecodeError, so a binary
    file -- the likeliest version of this mistake is pointing `-r` at the
    sample -- still gave a bare traceback, while `_would_regress` 245 lines
    earlier already caught (OSError, ValueError).
    """
    import logging
    from types import SimpleNamespace

    from clew import cli

    log_dir = tmp_path / "logs"
    log_dir.mkdir()

    def correlate(record_path):
        args = SimpleNamespace(
            record=record_path, log_dir=str(log_dir), task=None, output=tmp_path / "o.json",
            force=True, max_cmp_records=0, module_base=None,
            storage_root=str(tmp_path), cape_url="x",
        )
        return cli._cmd_correlate(args)

    binary = tmp_path / "sample.exe"
    binary.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00\xff\xfe\xfd\xfc")
    text = tmp_path / "notes.txt"
    text.write_text("this is not a record")
    half = tmp_path / "half.json"
    half.write_text('{"candidates": ')

    with caplog_at_error(logging.getLogger("clew.cli")):
        for path in (binary, text, half):
            assert correlate(path) == 1, path


def caplog_at_error(logger):
    """Silence the expected error lines without a pytest fixture."""
    import contextlib
    import logging

    @contextlib.contextmanager
    def quiet():
        previous = logger.level
        logger.setLevel(logging.CRITICAL)
        try:
            yield
        finally:
            logger.setLevel(previous)

    return quiet()
