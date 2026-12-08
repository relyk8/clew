"""Tests for the static orchestrator.

Offline (run everywhere): `assemble_record` envelope, `sha256_file`, assembling
from real bridge-shaped candidates, and schema validation of the record *after*
the derivation fields are added -- confirming the pipeline emits exactly the
intermediate shape the boundary calls for.

Guarded: the capa/tiers glue imports `clew.channels.capa` + `clew.tiers`; it runs
where those modules exist and skips otherwise. There is no live
pipeline pytest -- `run_static_pipeline` needs capa rules/sigs paths and a BN
license; drive it via the CLI (`python -m clew.pipeline ...`).
"""

from __future__ import annotations

import hashlib
import json
import pathlib

import pytest

from clew import pipeline
from clew.channels.binaryninja.dataflow import (
    CHANNEL_BN,
    CHANNEL_FLOSS,
    CONF_STATIC_CORROBORATED,
    SOURCE_STATIC,
    BNDataflow,
    BridgedCallSite,
)

# --- helpers -----------------------------------------------------------------


def _resolved(**kw) -> BridgedCallSite:
    base = dict(
        api_name="GetModuleHandleW",
        call_site_va=0x401234,
        function_va=0x401200,
        api_resolution="import",
        parameter_index=0,
        value="SbieDll.dll",
        string_source=SOURCE_STATIC,
        string_va=0x404020,
        string_function_va=None,
        dataflow_path=(0x401220, 0x401228, 0x401234),
        source_channels=(CHANNEL_BN, CHANNEL_FLOSS),
        confidence=CONF_STATIC_CORROBORATED,
        resolved=True,
    )
    base.update(kw)
    return BridgedCallSite(**base)


def _unresolved(**kw) -> BridgedCallSite:
    base = dict(
        api_name="IsDebuggerPresent",
        call_site_va=0x434D4A,
        function_va=0x434D20,
        api_resolution="import",
        parameter_index=-1,
        value=None,
        string_source=None,
        string_va=None,
        string_function_va=None,
        dataflow_path=(0x434D4A,),
        source_channels=(CHANNEL_BN,),
        confidence=0.0,
        resolved=False,
    )
    base.update(kw)
    return BridgedCallSite(**base)


def _candidates(*bridged, include_unresolved=True):
    df = BNDataflow("/x/al.exe", "a" * 64, "4.2.6455", list(bridged))
    return df.to_partial_candidates(include_unresolved=include_unresolved)


# --- assemble_record ---------------------------------------------------------


def test_assemble_record_envelope():
    cands = _candidates(_resolved())
    rec = pipeline.assemble_record(
        sample_sha256="a" * 64,
        sample_path="/x/al.exe",
        capa_techniques=["check for debugger via API"],
        derivation_status="fully_derivable",
        bridge_candidates=cands,
    )
    assert rec["sample_sha256"] == "a" * 64
    assert rec["sample_path"] == "/x/al.exe"
    assert rec["clew_version"] == pipeline.CLEW_VERSION
    assert rec["capa_techniques"] == ["check for debugger via API"]
    assert rec["derivation_status"] == "fully_derivable"
    assert rec["total_iterations"] == 1
    assert rec["candidates"] == cands


def test_assemble_record_copies_inputs():
    techniques = ["a"]
    cands = _candidates(_resolved())
    rec = pipeline.assemble_record(
        sample_sha256="b" * 64,
        sample_path=None,
        capa_techniques=techniques,
        derivation_status=None,
        bridge_candidates=cands,
    )
    techniques.append("b")  # mutating the input must not leak in
    assert rec["capa_techniques"] == ["a"]
    assert rec["sample_path"] is None
    assert rec["derivation_status"] is None  # no_capa_signal path can pass None


def test_assemble_includes_unresolved_when_asked():
    # resolved + return-value stub -> both present with include_unresolved
    cands = _candidates(_resolved(), _unresolved(), include_unresolved=True)
    rec = pipeline.assemble_record(
        sample_sha256="c" * 64,
        sample_path="/x",
        capa_techniques=[],
        derivation_status="partially_derivable",
        bridge_candidates=cands,
    )
    apis = {c["api_name"] for c in rec["candidates"]}
    assert {"GetModuleHandleW", "IsDebuggerPresent"} <= apis


def test_sha256_file(tmp_path):
    p = tmp_path / "blob.bin"
    p.write_bytes(b"clew-static-pipeline")
    assert pipeline.sha256_file(p) == hashlib.sha256(b"clew-static-pipeline").hexdigest()


def test_record_json_round_trips():
    rec = pipeline.assemble_record(
        sample_sha256="d" * 64,
        sample_path="/x",
        capa_techniques=["t"],
        derivation_status="not_derivable",
        bridge_candidates=_candidates(_resolved()),
    )
    assert json.loads(json.dumps(rec)) == rec


# --- schema validation of the record after derivation completes it -----------


def _find_schema():
    here = pathlib.Path(__file__).resolve()
    for cand in (
        here.parent.parent / "schema" / "clew_record.schema.json",
        here.parent / "clew_record.schema.json",
    ):
        if cand.exists():
            return cand
    return None


def test_record_plus_derivation_validates_against_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema_path = _find_schema()
    if schema_path is None:
        pytest.skip("clew_record.schema.json not found")
    schema = json.loads(schema_path.read_text())

    rec = pipeline.assemble_record(
        sample_sha256="e" * 64,
        sample_path="/x/al.exe",
        capa_techniques=["check for debugger via API"],
        derivation_status="fully_derivable",
        bridge_candidates=_candidates(_resolved(), _unresolved()),
    )

    # simulate the derivation stage completing every candidate: the three
    # bridge-absent fields, plus concrete comparison/represents semantics.
    for c in rec["candidates"]:
        c["evasion_tier"] = "tier_1"
        c["iteration_number"] = 0
        # coordination_constraint is a required object; null fields = no constraint
        c["coordination_constraint"] = {"gate_group_id": None, "description": None}
        c["comparison_operator"] = "equality"
        for v in c["candidate_values"]:
            v["represents"] = "sandbox_detected"

    jsonschema.validate(rec, schema)  # raises on any schema violation


# --- capa / tiers glue (guarded: runs on the cluster, skips without them) -----


def test_run_capa_stage_degrades_on_capa_error(monkeypatch):
    # any CapaError must degrade to no_capa_signal, never abort the
    # pipeline -- guards against narrowing the `except capa.CapaError` clause.
    from clew.channels import capa as capa_mod

    def boom(*a, **k):
        raise capa_mod.CapaRunError("nonzero exit")

    monkeypatch.setattr(capa_mod, "run_capa", boom)
    techniques, status = pipeline._run_capa_stage("s.exe", "rules", "sigs", "capa", 300)
    assert techniques == [] and status == "no_capa_signal"


def test_run_capa_stage_degrades_on_timeout(monkeypatch):
    # The timeout used to escape as subprocess.TimeoutExpired, which is not a
    # CapaError, so it crashed the whole run instead of degrading. Observed for
    # real: capa exceeded 300s on autoit3 and `clew static` died with a
    # traceback. CapaTimeoutError is what keeps it inside the policy.
    from clew.channels import capa as capa_mod

    def slow(*a, **k):
        raise capa_mod.CapaTimeoutError("capa timed out after 300s on s.exe")

    monkeypatch.setattr(capa_mod, "run_capa", slow)
    techniques, status = pipeline._run_capa_stage("s.exe", "rules", "sigs", "capa", 300)
    assert techniques == [] and status == "no_capa_signal"


def test_capa_timeout_error_is_a_capa_error():
    # The whole fix rests on this relationship: subprocess.TimeoutExpired
    # descends from SubprocessError, so it slipped past every except CapaError.
    from clew.channels import capa as capa_mod

    assert issubclass(capa_mod.CapaTimeoutError, capa_mod.CapaError)


def test_capa_timeout_is_converted_not_propagated(monkeypatch):
    # Guards the conversion at its source: run_capa must never let a raw
    # TimeoutExpired escape to its callers.
    import subprocess

    from clew.channels import capa as capa_mod

    def fake_run(*a, **k):
        raise subprocess.TimeoutExpired(cmd=["capa"], timeout=300)

    monkeypatch.setattr(capa_mod.subprocess, "run", fake_run)
    with pytest.raises(capa_mod.CapaTimeoutError) as excinfo:
        capa_mod.run_capa(
            pathlib.Path("s.exe"), rules_path=pathlib.Path("r"), sigs_path=pathlib.Path("s")
        )
    # batch_channel0.py catches CapaTimeoutError by type; the message keeps
    # these words for operator-facing logs and any external consumers.
    assert "timed out" in str(excinfo.value)


def test_capa_techniques_and_status_from_capa_result():
    pytest.importorskip("clew.channels.capa")
    pytest.importorskip("clew.tiers")
    import types

    fake = types.SimpleNamespace(
        rule_names=frozenset({"check for debugger via API", "get OS version"}),
        raw={
            "rules": {
                "check for debugger via API": {
                    "meta": {"namespace": "anti-analysis/anti-debugging/debugger-detection"}
                },
                "get OS version": {"meta": {"namespace": "host-interaction/os/version"}},
            }
        },
    )
    techniques, status = pipeline.capa_techniques_and_status(fake)
    # only the anti-analysis rule is an evasion technique
    assert "check for debugger via API" in techniques
    assert "get OS version" not in techniques
    # classify runs over the evasion-FILTERED techniques, so the lone actionable
    # anti-analysis rule yields fully_derivable -- NOT partially_derivable, which
    # classifying the full (unfiltered) rule set used to give.
    assert status == "fully_derivable"


def test_quiet_floss_logging_suppresses_and_restores():
    import logging

    lg = logging.getLogger("vivisect")
    lg.setLevel(logging.DEBUG)  # pretend vivisect is chatty
    with pipeline._quiet_floss_logging():
        assert lg.level == logging.ERROR  # raised inside the block
    assert lg.level == logging.DEBUG  # restored exactly on exit


def test_quiet_floss_logging_restores_on_exception():
    import logging

    lg = logging.getLogger("envi")
    lg.setLevel(logging.INFO)
    with pytest.raises(ValueError):
        with pipeline._quiet_floss_logging():
            raise ValueError("boom")
    assert lg.level == logging.INFO  # restored even when body raises


def test_quiet_floss_logging_is_scoped_not_global():
    import logging

    # a logger OUTSIDE the vivisect/floss trees must be untouched
    other = logging.getLogger("clew.somewhere")
    other.setLevel(logging.DEBUG)
    with pipeline._quiet_floss_logging():
        assert other.level == logging.DEBUG  # unaffected (unlike logging.disable)


# --- FLOSS cache: key, sigs identity, and miss-vs-stale safety ---------------


def test_sigs_identity_stable_and_content_sensitive(tmp_path):
    d = tmp_path / "sigs"
    d.mkdir()
    (d / "a.sig").write_bytes(b"xxxx")
    (d / "sub").mkdir()
    (d / "sub" / "b.sig").write_bytes(b"yy")
    first = pipeline._sigs_identity(d)
    assert first == pipeline._sigs_identity(d)  # deterministic
    (d / "a.sig").write_bytes(b"yyyy")  # SAME size, different bytes
    assert pipeline._sigs_identity(d) != first  # same-size edit detected


def test_sigs_identity_stable_across_mtime_only_change(tmp_path):
    import os
    import time

    d = tmp_path / "sigs"
    d.mkdir()
    f = d / "a.sig"
    f.write_bytes(b"xxxx")
    first = pipeline._sigs_identity(d)
    os.utime(f, (time.time() + 10_000, time.time() + 10_000))  # bump mtime only
    assert pipeline._sigs_identity(d) == first  # content hash must ignore mtime


def test_sigs_identity_bundled_sentinel():
    assert pipeline._sigs_identity(None) == "bundled"


def test_floss_cache_key_shape():
    k = pipeline._floss_cache_key("a" * 64, None)
    assert k["sample_sha256"] == "a" * 64
    assert k["min_length"] == pipeline.FLOSS_MIN_LENGTH
    assert k["sigs_identity"] == "bundled"
    assert set(k["flags"]) == {"static", "stack", "tight", "decoded"}


def test_key_diff_names_the_changed_field():
    have = {"floss_version": "3.0.0", "min_length": 4}
    want = {"floss_version": "3.1.0", "min_length": 4}
    d = pipeline._key_diff(have, want)
    assert "floss_version" in d and "3.0.0" in d and "3.1.0" in d
    assert "min_length" not in d  # unchanged field omitted


def test_cache_read_miss_returns_none(tmp_path):
    # empty cache dir -> clean miss, not an error
    assert pipeline._floss_cache_read("b" * 64, None, tmp_path) is None


def test_cache_read_stale_raises_naming_field(tmp_path):
    sha = "c" * 64
    # write a data file + a key sidecar whose key deliberately disagrees
    (tmp_path / f"{sha}.floss.json").write_text("{}")
    stale_key = pipeline._floss_cache_key(sha, None)
    stale_key["floss_version"] = "SOME-OTHER-VERSION"
    (tmp_path / f"{sha}.floss.key.json").write_text(json.dumps(stale_key))
    with pytest.raises(pipeline.FlossCacheStale) as ei:
        pipeline._floss_cache_read(sha, None, tmp_path)
    assert "floss_version" in str(ei.value)  # tells the operator why
    assert "refresh-floss-cache" in str(ei.value)  # and how to fix it


def test_cache_read_matching_key_attempts_load(tmp_path):
    """A matching key must pass the stale gate and reach the FLOSS loader.

    The loader then fails on this deliberately empty data file, and that
    failure is reported as FlossCacheStale naming --refresh-floss-cache: a
    half-written data file is a cache problem with the same remedy as a
    half-written key, and the writes are not atomic, so an interrupted run
    produces exactly this. What distinguishes "gate opened" from "key logic
    misfired" is the message, which must name the DATA rather than the key.
    """
    sha = "d" * 64
    (tmp_path / f"{sha}.floss.json").write_text("{}")
    (tmp_path / f"{sha}.floss.key.json").write_text(
        json.dumps(pipeline._floss_cache_key(sha, None))
    )
    # FlossCacheStale specifically: _cmd_static catches that type by name, so a
    # different exception reaching it is a traceback rather than a clean error.
    with pytest.raises(pipeline.FlossCacheStale) as ei:
        pipeline._floss_cache_read(sha, None, tmp_path)
    message = str(ei.value)
    assert "cache data" in message, message
    assert "--refresh-floss-cache" in message, message


def test_cache_read_truncated_data_names_the_remedy(tmp_path):
    """A truncated data file must not surface as a bare parser traceback.

    It reached floss.load_floss_results from outside _run_floss_stage's guard
    and outside what _cmd_static catches, so every later run of that sample
    died the same way with no mention of the flag that fixes it.
    """
    sha = "e" * 64
    (tmp_path / f"{sha}.floss.json").write_text('{"truncated": ')
    (tmp_path / f"{sha}.floss.key.json").write_text(
        json.dumps(pipeline._floss_cache_key(sha, None))
    )
    with pytest.raises(pipeline.FlossCacheStale) as ei:
        pipeline._floss_cache_read(sha, None, tmp_path)
    assert "--refresh-floss-cache" in str(ei.value)


def test_cache_read_unreadable_key_is_stale(tmp_path):
    sha = "e" * 64
    (tmp_path / f"{sha}.floss.json").write_text("{}")
    (tmp_path / f"{sha}.floss.key.json").write_text("{ this is not json")
    with pytest.raises(pipeline.FlossCacheStale):
        pipeline._floss_cache_read(sha, None, tmp_path)


def test_floss_cache_stale_escapes_run_floss_stage(tmp_path):
    # FlossCacheStale must propagate out of _run_floss_stage, NOT be swallowed by
    # its `except floss.FlossError` degradation wrapper -- the seam where making
    # FlossCacheStale a FlossError subclass would silently break the halt-on-stale
    # contract. The reader-level tests above don't cover this wrapper.
    sha = "f" * 64
    (tmp_path / f"{sha}.floss.json").write_text("{}")
    stale_key = pipeline._floss_cache_key(sha, None)
    stale_key["floss_version"] = "SOME-OTHER-VERSION"
    (tmp_path / f"{sha}.floss.key.json").write_text(json.dumps(stale_key))
    with pytest.raises(pipeline.FlossCacheStale):
        pipeline._run_floss_stage(
            tmp_path / "sample.exe",
            sha,
            None,
            cache_dir=tmp_path,
            use_cache=True,
            refresh=False,
            quiet=True,
        )


# --- capa path defaults: env-overridable, cluster fallback -------------------


def test_capa_path_defaults_fall_back_when_env_unset(monkeypatch):
    monkeypatch.delenv("CLEW_CAPA_RULES", raising=False)
    monkeypatch.delenv("CLEW_CAPA_SIGS", raising=False)
    assert pipeline._default_capa_rules() == pipeline.DEFAULT_CAPA_RULES
    assert pipeline._default_capa_sigs() == pipeline.DEFAULT_CAPA_SIGS


def test_capa_path_defaults_respect_env(monkeypatch):
    monkeypatch.setenv("CLEW_CAPA_RULES", "/opt/my/rules")
    monkeypatch.setenv("CLEW_CAPA_SIGS", "/opt/my/sigs")
    assert pipeline._default_capa_rules() == "/opt/my/rules"
    assert pipeline._default_capa_sigs() == "/opt/my/sigs"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))


def test_an_undetermined_floss_version_refuses_the_cache(tmp_path, monkeypatch, caplog):
    """The version is a cache-key component and the key is the only thing
    standing between a FLOSS upgrade and reused emulation output.

    `_floss_version` falls back to a sentinel when neither the package
    metadata nor the module attribute answers. Keyed on that sentinel, two
    different FLOSS releases hash alike, the stored key matches, and stale
    emulated strings are served with no FlossCacheStale raised -- which is the
    one thing that cache is designed to halt the run over. The sentinel is
    therefore a refusal, not a version.
    """
    import json
    import logging

    from clew import pipeline as P

    sha = "a" * 64
    # A complete, valid entry on disk under the sentinel version.
    (tmp_path / f"{sha}.floss.json").write_text("{}")
    monkeypatch.setattr(P, "_floss_version", lambda: P.FLOSS_VERSION_UNKNOWN)
    (tmp_path / f"{sha}.floss.key.json").write_text(
        json.dumps(P._floss_cache_key(sha, None), indent=2, sort_keys=True)
    )

    # The key on disk MATCHES, so without the gate this would be served.
    with caplog.at_level(logging.WARNING):
        assert P._floss_cache_read(sha, None, tmp_path) is None
    assert any("cannot be keyed safely" in r.message for r in caplog.records)


def test_a_known_floss_version_still_uses_the_cache(tmp_path, monkeypatch):
    """The gate must not disable caching wherever the version does resolve."""
    import json

    import pytest

    from clew import pipeline as P

    sha = "b" * 64
    monkeypatch.setattr(P, "_floss_version", lambda: "3.1.1")
    (tmp_path / f"{sha}.floss.key.json").write_text(
        json.dumps(P._floss_cache_key(sha, None), indent=2, sort_keys=True)
    )
    # No data file, so this is a miss rather than a hit -- but it got past the
    # gate to reach the miss, which is what this asserts.
    assert P._floss_cache_read(sha, None, tmp_path) is None
    # And a key mismatch still raises rather than being silently refused.
    (tmp_path / f"{sha}.floss.json").write_text("{}")
    (tmp_path / f"{sha}.floss.key.json").write_text(json.dumps({"floss_version": "9.9.9"}))
    with pytest.raises(P.FlossCacheStale):
        P._floss_cache_read(sha, None, tmp_path)


def test_floss_cache_key_changes_when_the_emulator_changes():
    """A vivisect upgrade must invalidate the cache.

    Stack, tight and decoded strings come out of vivisect's emulator, which
    flare-floss declares as an open range, so vivisect moves under a fixed
    flare-floss version. A key carrying only `floss_version` compares equal
    across that upgrade and serves the previous emulator's output.
    """
    from unittest import mock

    from clew import pipeline

    def key_with(viv: str) -> dict:
        versions = {"vivisect": viv, "viv-utils": "0.8.1", "flare-floss": "3.1.1"}
        with mock.patch.object(pipeline, "_package_version", versions.__getitem__):
            return pipeline._floss_cache_key("abc123", None)

    assert key_with("1.3.2") != key_with("1.4.0")

    # The diff must name the component that MOVED and not its neighbour. A
    # top-level comparison printed both whole dicts under `emulator_versions`,
    # so vivisect was named even when only viv-utils had changed.
    moved = pipeline._key_diff(key_with("1.3.2"), key_with("1.4.0"))
    assert "vivisect" in moved, moved

    def key_with_viv_utils(version: str) -> dict:
        versions = {"vivisect": "1.3.2", "viv-utils": version, "flare-floss": "3.1.1"}
        with mock.patch.object(pipeline, "_package_version", versions.__getitem__):
            return pipeline._floss_cache_key("abc123", None)

    other = pipeline._key_diff(key_with_viv_utils("0.8.1"), key_with_viv_utils("0.9.0"))
    assert "viv-utils" in other, other
    assert "vivisect" not in other.replace("viv-utils", ""), other


def test_an_undatable_emulator_refuses_the_cache():
    """Any undatable key component defeats the key, not just flare-floss.

    Both the read and the write consult `_undatable_packages`, so the two cannot
    disagree about whether an entry is safe to use.
    """
    from unittest import mock

    from clew import pipeline

    with mock.patch.object(
        pipeline,
        "_package_version",
        lambda n: pipeline.FLOSS_VERSION_UNKNOWN if n == "vivisect" else "3.1.1",
    ):
        assert pipeline._undatable_packages() == ["vivisect"]


def test_a_floss_failure_is_logged_not_silent(caplog, monkeypatch, tmp_path):
    """A Channel 1 degradation must be visible in the log.

    Five previously unguarded FLOSS calls now arrive at the degradation
    handler instead of aborting the run, which made this the quietest failure
    in the pipeline. An empty index is otherwise indistinguishable in the
    record from a sample that genuinely had no obfuscated strings, which is the
    reasoning the capa path a few lines above already states.
    """
    import logging

    from clew import pipeline
    from clew.channels import floss

    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")

    def boom(*_a, **_k):
        raise floss.FlossRunError("decoding-feature analysis failed: synthetic")

    monkeypatch.setattr(floss, "run_floss", boom)
    with caplog.at_level(logging.WARNING, logger="clew.pipeline"):
        index = pipeline._run_floss_stage(sample, "a" * 64, None, use_cache=False)

    assert index.obfuscated_by_function == {}
    assert any("FLOSS" in r.message for r in caplog.records), [r.message for r in caplog.records]


def test_floss_resource_exhaustion_is_not_degraded(monkeypatch, tmp_path):
    """MemoryError must not become an empty index.

    Vivisect emulating hostile code can exhaust the host, and both MemoryError
    and RecursionError are Exception subclasses, so the broad guard swallowed
    them. Continuing into the Binary Ninja stage on a dead interpreter produces
    a record whose Channel 1 emptiness means something entirely different from
    "no strings found".
    """
    from clew import pipeline
    from clew.channels import floss

    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")

    # Raised the way the real code raises it: THROUGH run_floss's own
    # `except Exception` converters. Monkeypatching run_floss wholesale never
    # crossed them, so this test passed while every MemoryError was in fact
    # being converted to FlossRunError and swallowed by the degradation guard.
    def exhaust_inside_the_converters(*_a, **_k):
        try:
            raise MemoryError()
        except (MemoryError, RecursionError):
            raise
        except Exception as exc:  # pragma: no cover - the path under test
            raise floss.FlossRunError(f"synthetic: {type(exc).__name__}") from exc

    monkeypatch.setattr(floss, "run_floss", exhaust_inside_the_converters)
    with pytest.raises(pipeline.FlossExhausted):
        pipeline._run_floss_stage(sample, "a" * 64, None, use_cache=False)


def test_the_floss_cache_write_is_best_effort_for_every_failure(tmp_path, caplog):
    """The docstring says best-effort, so the guard must be Exception.

    The `floss.render.json` import and the render call both sat outside it and
    the guard caught only OSError, so a moved module or an unserialisable result
    failed the whole pipeline AFTER the expensive emulation had succeeded --
    the one moment where discarding the run costs most.
    """
    import logging
    from unittest import mock

    from clew import pipeline

    class _Result:
        raw = object()  # not serialisable by any renderer

    def unserialisable(_raw):
        raise TypeError("not serialisable")

    with (
        mock.patch.dict(
            "sys.modules",
            {"floss.render.json": mock.MagicMock(render=unserialisable)},
        ),
        caplog.at_level(logging.WARNING, logger="clew.pipeline"),
    ):
        # Must return normally, not raise.
        pipeline._floss_cache_write(_Result(), "a" * 64, None, tmp_path)

    assert any("could not write FLOSS cache" in r.message for r in caplog.records), [
        r.message for r in caplog.records
    ]


def test_refresh_under_no_cache_warns_that_it_does_nothing(tmp_path, caplog, monkeypatch):
    """`--no-cache` disables the write too, so a refresh cannot overwrite.

    It silently did nothing, and the "cache disabled -- running" line read as if
    the request had been honoured. Deliberately a warning rather than mutually
    exclusive flags: a batch script passing --no-cache always and --refresh
    conditionally would hard-fail on an exclusion, and the defect was the silence.
    """
    import logging

    from clew import pipeline
    from clew.channels import floss

    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")

    class _Empty:
        def all_strings(self):
            return []

    monkeypatch.setattr(floss, "run_floss", lambda *_a, **_k: _Empty())
    with caplog.at_level(logging.WARNING, logger="clew.pipeline"):
        pipeline._run_floss_stage(
            sample, "a" * 64, None, use_cache=False, refresh=True, cache_dir=tmp_path
        )

    assert any("no effect with --no-cache" in r.message for r in caplog.records), [
        r.message for r in caplog.records
    ]
