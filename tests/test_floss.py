"""Tests for Channel 1 (FLOSS).

Mirrors tests/test_capa.py: env-var-gated integration tests that run the
real tool, plus offline unit tests that exercise the adapter against a
saved fixture without running FLOSS (~100s).

Integration tests run only when FLOSS_INTEGRATION is set (the FLOSS run is
slow and needs the sample on disk). The unit tests need a saved FLOSS JSON
fixture at tests/fixtures/al-khaser_x86.floss.json; generate it once with:

    floss -j tests/fixtures/al-khaser_x86.exe > tests/fixtures/al-khaser_x86.floss.json
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from clew.channels.floss import (
    FlossResult,
    load_floss_results,
    run_floss,
)

# The 12 DLL fingerprints in al-khaser's loaded_dlls candidate, as recorded in
# the 1fe91674eb8d_02 oracle. capa's `reference anti-VM strings` rule covers 8
# and misses 4, and FLOSS must recover all 12. That gap is Channel 1's reason
# to exist.
#
# The full set of 12 is loaded from the record's candidate_values so it has a
# single source of truth -- do not copy those values here.
_GT_RECORD = json.loads(
    (Path(__file__).parent / "fixtures" / "1fe91674eb8d_02.expected.json").read_text()
)
ALKHASER_DLLS_ALL = frozenset(cv["value"] for cv in _GT_RECORD["candidates"][0]["candidate_values"])
# The 4 DLLs capa's rule misses live nowhere else (the fixture's `represents`
# field is detection-category, not capa coverage), so keep them explicit and
# DERIVE the covered set. Assert the missed set is a subset of the loaded 12 so
# a fixture change that drops one of these DLLs surfaces here immediately.
ALKHASER_DLLS_CAPA_MISSED = frozenset(
    {
        "dbghelp.dll",
        "sbiedll.dll",
        "api_log.dll",
        "dir_watch.dll",
    }
)
assert ALKHASER_DLLS_CAPA_MISSED <= ALKHASER_DLLS_ALL, (
    "capa-missed DLLs absent from fixture "
    "1fe91674eb8d_02.expected.json: "
    f"{ALKHASER_DLLS_CAPA_MISSED - ALKHASER_DLLS_ALL}"
)
ALKHASER_DLLS_CAPA_COVERED = ALKHASER_DLLS_ALL - ALKHASER_DLLS_CAPA_MISSED


integration = pytest.mark.skipif(
    not os.environ.get("FLOSS_INTEGRATION"),
    reason="set FLOSS_INTEGRATION to run the (~100s) real FLOSS analysis",
)


# --- unit tests (offline; need the saved JSON fixture) -----------------------


@pytest.fixture
def floss_fixture(fixtures_dir):
    path = fixtures_dir / "al-khaser_x86.floss.json"
    if not path.exists():
        pytest.skip(f"FLOSS fixture not generated yet: {path}")
    return path


def test_load_and_adapt_static_strings(floss_fixture):
    """Adapter loads a saved ResultDocument and maps static strings, with
    the 4 capa-missed DLLs present (they live as static .rdata strings)."""
    result = load_floss_results(floss_fixture)
    assert isinstance(result, FlossResult)
    values = result.values()
    # the whole point of the channel: the capa-missed DLLs are recoverable.
    missing = ALKHASER_DLLS_CAPA_MISSED - values
    assert not missing, f"FLOSS fixture missing capa-gap DLLs: {missing}"


def test_adapter_drops_language_strings(floss_fixture):
    """language_strings / language_strings_missed are not surfaced, and every
    adapted string carries one of the four schema sources."""
    result = load_floss_results(floss_fixture)
    valid_sources = {"static", "stackstring", "tightstring", "decoded"}
    assert all(s.source in valid_sources for s in result.all_strings())


def test_flossstring_location_fields_by_source(floss_fixture):
    """Each category preserves its native location field and leaves the
    others None (no premature normalization)."""
    result = load_floss_results(floss_fixture)
    for s in result.static:
        assert s.offset is not None
        assert s.address is None and s.function is None
    for s in result.stackstring + result.tightstring:
        assert s.function is not None and s.program_counter is not None
        assert s.offset is None and s.address is None
    for s in result.decoded:
        assert s.address is not None and s.address_type is not None
        assert s.offset is None and s.function is None


# --- integration tests (run the real tool) -----------------------------------


@integration
def test_run_floss_extracts_all_twelve_dlls(fixtures_dir):
    """FLOSS recovers all 12 loaded_dlls fingerprints, including the 4 capa
    misses."""
    sample = fixtures_dir / "al-khaser_x86.exe"
    result = run_floss(sample)
    values = result.values()
    missing = ALKHASER_DLLS_ALL - values
    assert not missing, f"FLOSS failed to extract: {missing}"


@integration
def test_run_floss_recovers_capa_gap(fixtures_dir):
    """The exact 4 DLLs capa's anti-VM rule misses are present in FLOSS output,
    which is the channel's justification."""
    sample = fixtures_dir / "al-khaser_x86.exe"
    result = run_floss(sample)
    values = result.values()
    assert ALKHASER_DLLS_CAPA_MISSED <= values


@integration
def test_run_floss_static_only_is_fast(fixtures_dir):
    """Static-only run (deobfuscation disabled) still recovers the DLLs,
    since they're plain .rdata strings — and skips the expensive workspace."""
    sample = fixtures_dir / "al-khaser_x86.exe"
    result = run_floss(
        sample,
        enable_stack=False,
        enable_tight=False,
        enable_decoded=False,
    )
    assert ALKHASER_DLLS_ALL <= result.values()
    # deobfuscation off -> those categories empty
    assert result.stackstring == []
    assert result.decoded == []


def test_resource_exhaustion_is_not_converted_to_a_floss_fault():
    """Every `except Exception` in run_floss must re-raise these first.

    MemoryError and RecursionError are Exception subclasses, so converting them
    to FlossRunError made them FlossError -- which the pipeline's degradation
    guard catches BEFORE its own FlossExhausted clause. A host that ran out of
    memory emulating hostile code therefore produced an empty Channel 1 index,
    indistinguishable in the record from a sample with no obfuscated strings,
    and `str(MemoryError())` is "" so the log line carried no reason at all.

    Checked structurally, by walking the source, because reaching all twelve
    conversion sites through the real vivisect would need a sample that actually
    exhausts the host.
    """
    import ast
    import inspect

    from clew.channels import floss

    tree = ast.parse(inspect.getsource(floss))
    unguarded = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        names = []
        for handler in node.handlers:
            if handler.type is None:
                names.append(("bare", handler.lineno))
            elif isinstance(handler.type, ast.Name):
                names.append((handler.type.id, handler.lineno))
            elif isinstance(handler.type, ast.Tuple):
                ids = tuple(e.id for e in handler.type.elts if isinstance(e, ast.Name))
                names.append((ids, handler.lineno))
        for index, (caught, lineno) in enumerate(names):
            if caught != "Exception":
                continue
            earlier = [c for c, _ in names[:index]]
            if not any(
                isinstance(c, tuple) and "MemoryError" in c and "RecursionError" in c
                for c in earlier
            ):
                unguarded.append(lineno)
    assert not unguarded, (
        f"`except Exception` at line(s) {unguarded} converts MemoryError and "
        f"RecursionError into a FLOSS fault, which the pipeline then degrades"
    )
