"""clew static pipeline: run the static channels and assemble one record.

Runs Channel 0/1 (capa), Channel 1 (FLOSS), and Channel 2 (Binary Ninja:
call-site enumeration + the dataflow bridge) over a single sample and
assembles the sample-level *intermediate* clew record.

Single analysis: the BN view is opened and analysed ONCE, inside one Enterprise
license checkout, and both `enumerate_with_view` and `bridge_with_view` run on it -- not two `update_analysis_and_wait` passes.

Boundary: this produces an INTERMEDIATE record. The sample-level fields that are
statically available -- `sample_sha256`, `capa_techniques`, `derivation_status`
-- are filled here. The candidates are the bridge's `to_partial_candidates()`
output: call site + argument dataflow + values, with the three derivation-owned
fields (`evasion_tier`, `iteration_number`, `coordination_constraint`) and the
Channel-3 comparison operands deliberately absent. A downstream derivation
stage completes each candidate, and Channel 3 adds comparison semantics.

Degradation: capa and FLOSS are enrichment. If capa fails or times out the
record gets `derivation_status = "no_capa_signal"` and no techniques (the same
operational bucket as zero anti-analysis rules). If FLOSS fails the bridge runs
with an empty index (BN-only static strings). Binary Ninja is the core channel:
its errors propagate.

Heavy dependencies (capa / floss / tiers / binaryninja) are imported lazily
inside the driver, so `assemble_record` and its tests need none of them.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import time
from pathlib import Path
from typing import Optional

CLEW_VERSION = "0.4.1"

_log = logging.getLogger("clew.pipeline")


class SampleNotFoundError(FileNotFoundError):
    """The sample path given to the pipeline does not exist.

    A FileNotFoundError subclass so the CLI can map exactly this case to exit 1
    without catching an unrelated FileNotFoundError raised deeper in the run --
    e.g. by the Binary Ninja core channel, whose errors must propagate.
    """


# Placeholder fallbacks for capa's rules/signatures. Real per-machine locations
# are supplied via the CLEW_CAPA_* env vars (see .env.example) or per-run via
# --capa-rules / --capa-sigs; capa-rules is the checkout pinned to
# CAPA_PINS["capa_rules_tag"], and the sigs come from the capa source tree
# (capa 9.4.0 ships them there, not in the installed package). Kept here -- a
# deployment/orchestration concern -- rather than in capa.py's CAPA_PINS, which
# records version identity (a git hash) not filesystem layout.
DEFAULT_CAPA_RULES = "/path/to/capa-rules"
DEFAULT_CAPA_SIGS = "/path/to/capa-src/sigs"


def _env_or(name: str, default: str) -> str:
    """An environment value, treating empty as unset.

    `os.environ.get(name, default)` returns "" for a variable set to the empty
    string, which a `KEY=` line in a config file produces. That defeated the
    default rather than selecting it: `Path("")` is `.`, so capa was invoked as
    `-r .`, failed, and degraded to no_capa_signal. doctor meanwhile reported
    the variable as "not set", so the two components disagreed about the same
    state, which is the failure doctor exists to prevent. The parser keeps
    reporting what the file says; what empty MEANS is decided here.
    """
    value = os.environ.get(name)
    return value if value else default


def _default_capa_rules() -> str:
    return _env_or("CLEW_CAPA_RULES", DEFAULT_CAPA_RULES)


def _default_capa_sigs() -> str:
    return _env_or("CLEW_CAPA_SIGS", DEFAULT_CAPA_SIGS)


# --- pure record assembly (no heavy imports; fully offline-testable) ---------


def assemble_record(
    *,
    sample_sha256: str,
    sample_path: Optional[str],
    capa_techniques: list,
    derivation_status: Optional[str],
    bridge_candidates: list,
    clew_version: str = CLEW_VERSION,
    total_iterations: int = 1,
) -> dict:
    """Wrap the static outputs in the sample-level clew record envelope.

    The top-level fields are final; each candidate is the bridge's intermediate
    shape (missing the three derivation-owned fields). The record validates
    against `schema/clew_record.schema.json` only after the derivation stage
    completes each candidate.
    """
    return {
        "sample_sha256": sample_sha256,
        "sample_path": sample_path,
        "clew_version": clew_version,
        "capa_techniques": list(capa_techniques),
        "derivation_status": derivation_status,
        "total_iterations": total_iterations,
        "candidates": list(bridge_candidates),
    }


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    h.update(Path(path).read_bytes())
    return h.hexdigest()


# --- capa / tiers glue (lazy imports; runs wherever those modules exist) ------


def capa_techniques_and_status(capa_result) -> tuple:
    """(evasion technique names, derivation_status) from a CapaResult."""
    from clew import tiers
    from clew.channels.capa import filter_evasion_techniques

    rules_meta = (getattr(capa_result, "raw", None) or {}).get("rules", {})
    techniques = filter_evasion_techniques(capa_result.rule_names, rules_meta)
    return techniques, _derivation_status(techniques, tiers)


def _derivation_status(techniques, tiers) -> Optional[str]:
    """Call `tiers.classify` defensively across return shapes (tuple /
    dataclass / bare string).

    Classifies over the evasion-FILTERED technique names (matching
    scripts/batch_channel0), NOT the full capa rule set: classify only rolls up
    anti-analysis rules, so feeding it every matched capa rule (e.g. 'get OS
    version', which nearly every PE matches) dragged the categorical down and made
    'fully_derivable'/'no_capa_signal' practically unreachable on real samples.

    The tiers docstring says classify returns the categorical alongside the list
    of unmapped rules; this pulls just the categorical, whichever shape it comes
    in. Only `derivation_status` has a schema home -- the unmapped list is a
    backlog-sizing aid the record does not carry.
    """
    result = tiers.classify(techniques)
    if isinstance(result, tuple):
        return result[0] if result else None
    for attr in ("derivation_status", "status", "value"):
        if hasattr(result, attr):
            return getattr(result, attr)
    return result if isinstance(result, str) else None


# --- the live driver (lazy imports of every heavy dependency) ----------------


def run_static_pipeline(
    sample: str | Path,
    *,
    capa_rules_path: Path,
    capa_sigs_path: Path,
    floss_sigs_path: Optional[Path] = None,
    capa_bin: str = "capa",
    capa_timeout: Optional[int] = None,
    include_unresolved: bool = True,
    run_license_checkout: bool = True,
    quiet_floss: bool = True,
    floss_cache_dir: Optional[Path] = None,
    use_floss_cache: bool = True,
    refresh_floss_cache: bool = False,
) -> dict:
    """Run the static channels over `sample`; return the intermediate record.

    capa and FLOSS run as ordinary subprocess/library calls; only the Binary
    Ninja stage takes the license checkout, and it opens + analyses the view
    exactly once for both enumeration and the bridge.

    FLOSS output is cached (by default under `.floss_cache/`, keyed on
    sample+FLOSS-version+min_length+sigs+flags): a matching entry is reused
    verbatim (fast, silent, deterministic), a disagreeing entry raises
    FlossCacheStale rather than silently using stale strings. `use_floss_cache`
    disables it; `refresh_floss_cache` forces a re-run and overwrite.
    """
    sample = Path(sample)
    if not sample.exists():
        raise SampleNotFoundError(f"sample not found: {sample}")
    sha = sha256_file(sample)
    cache_dir = Path(floss_cache_dir) if floss_cache_dir else Path(DEFAULT_FLOSS_CACHE)
    _log.info("sample %s (sha256 %s)", sample.name, sha[:12])

    if capa_timeout is None:
        # capa is off unless asked for. It is the most expensive stage by a wide
        # margin and contributes no candidate values: it classifies the sample
        # rather than extracting from it. derivation_status stays null, which the
        # schema already defines as "classification was skipped" and which is
        # deliberately distinct from no_capa_signal, i.e. capa ran and found
        # nothing usable.
        capa_techniques, derivation_status = [], None
        _log.info("capa: skipped (pass --capa to enable)")
    else:
        _log.info("capa: detecting techniques...")
        t = time.perf_counter()
        capa_techniques, derivation_status = _run_capa_stage(
            sample, capa_rules_path, capa_sigs_path, capa_bin, capa_timeout
        )
        _log.info(
            "capa: %d technique(s), derivation_status=%s (%.1fs)",
            len(capa_techniques),
            derivation_status,
            time.perf_counter() - t,
        )

    t = time.perf_counter()
    floss_index = _run_floss_stage(
        sample,
        sha,
        floss_sigs_path,
        cache_dir=cache_dir,
        use_cache=use_floss_cache,
        refresh=refresh_floss_cache,
        quiet=quiet_floss,
    )
    _log.info("FLOSS: done (%.1fs)", time.perf_counter() - t)

    _log.info("Binary Ninja: enumerating call sites + running dataflow bridge...")
    t = time.perf_counter()
    candidates = _run_bn_stage(sample, sha, floss_index, include_unresolved, run_license_checkout)
    _log.info("Binary Ninja: %d candidate(s) (%.1fs)", len(candidates), time.perf_counter() - t)

    return assemble_record(
        sample_sha256=sha,
        sample_path=str(sample),
        capa_techniques=capa_techniques,
        derivation_status=derivation_status,
        bridge_candidates=candidates,
    )


def _run_capa_stage(sample, rules_path, sigs_path, capa_bin, timeout):
    from clew.channels import capa

    try:
        result = capa.run_capa(
            sample,
            rules_path=rules_path,
            sigs_path=sigs_path,
            capa_bin=capa_bin,
            timeout=timeout,
        )
    except capa.CapaUnavailableError as e:
        # Null, not no_capa_signal: nothing was classified, which is exactly
        # what null means in the schema. Logged at error level because a host
        # that cannot start a subprocess will affect every later sample too.
        _log.error("capa: %s -- classification skipped, not recorded as a signal", e)
        return [], None
    except capa.CapaError as e:
        # capa ran (or tried to) and produced nothing usable. Distinct from the
        # skip path above, which leaves derivation_status null. Logged because a
        # silent downgrade to no_capa_signal is indistinguishable in the record
        # from a sample capa genuinely had nothing to say about.
        _log.warning("capa: %s -- continuing with no_capa_signal", e)
        return [], "no_capa_signal"
    return capa_techniques_and_status(result)


# vivisect/FLOSS emit their emulator griping (parseOpcode errors, prehook
# failures, PC-restore warnings, incomplete-CFG warnings) via the standard
# logging tree. On adversarial code like al-khaser this is hundreds of lines of
# expected noise -- the emulator choking on junk-byte anti-disassembly, which
# FLOSS logs and works around. Raising these top-level trees suppresses their
# sub-loggers (envi.codeflow, vivisect.impemu.*, viv_utils.emulator_drivers,
# ...) by inheritance. `viv_utils` is FLARE's emulation-driver wrapper that
# FLOSS drives; it is a SEPARATE package from vivisect and needs naming
# explicitly (it emits the "hook failed to restore PC" / "incomplete control
# flow graph" warnings).
_FLOSS_NOISY_LOGGERS = ("floss", "vivisect", "viv_utils", "envi", "viv", "vtrace", "Elf", "PE")


@contextlib.contextmanager
def _quiet_floss_logging(level=logging.ERROR):
    """Temporarily raise vivisect/FLOSS loggers to `level`, restoring them after.

    Scoped and reversible: only the named trees are touched, so capa/BN/clew
    logging is unaffected (unlike logging.disable, which is a global kill
    switch). Default ERROR keeps genuine FLOSS errors visible while dropping the
    INFO/WARNING emulator chatter. Set level=logging.NOTSET-adjacent (e.g. via a
    verbose flag) to see everything again.
    """
    saved = {name: logging.getLogger(name).level for name in _FLOSS_NOISY_LOGGERS}
    for name in _FLOSS_NOISY_LOGGERS:
        logging.getLogger(name).setLevel(level)
    try:
        yield
    finally:
        for name, lvl in saved.items():
            logging.getLogger(name).setLevel(lvl)


class FlossExhausted(Exception):
    """FLOSS exhausted host memory or recursion depth.

    Not a FlossError, so the degradation guard does not swallow it: an empty
    Channel 1 index caused by a dead interpreter is not the same fact as a
    sample with no obfuscated strings, and the Binary Ninja stage should not run
    on afterwards as though it were.
    """


class FlossCacheStale(Exception):
    """A FLOSS cache entry exists for this sample but its key disagrees with the
    current run (FLOSS version, min_length, sigs, or flags changed). Raised so a
    stale artifact can never silently poison downstream candidates; the operator
    must opt into regeneration with --refresh-floss-cache (or bypass caching with
    --no-cache). Deliberately NOT a floss.FlossError, so the FLOSS-degradation
    path can't swallow it into an empty index."""


FLOSS_MIN_LENGTH = 4  # the pipeline uses run_floss's default; in the key
DEFAULT_FLOSS_CACHE = ".floss_cache"


FLOSS_VERSION_UNKNOWN = "unknown"


def _package_version(name: str) -> str:
    """Installed version of one distribution, or FLOSS_VERSION_UNKNOWN.

    That sentinel is a cache REFUSAL, not a version: see _floss_cache_read and
    _floss_cache_write. Keyed on it, two different releases would hash alike and
    stale emulated strings would be reused silently -- the exact outcome
    FlossCacheStale exists to halt the run over.
    """
    try:
        from importlib.metadata import version

        return version(name)
    except Exception:
        return FLOSS_VERSION_UNKNOWN


def _floss_version() -> str:
    """Installed flare-floss version, for the cache key.

    Falls back to the module attribute, which answers for a source checkout that
    was never pip-installed and so has no distribution metadata.
    """
    found = _package_version("flare-floss")
    if found != FLOSS_VERSION_UNKNOWN:
        return found
    try:
        import floss

        return str(getattr(floss, "__version__", FLOSS_VERSION_UNKNOWN))
    except Exception:
        return FLOSS_VERSION_UNKNOWN


def _emulator_versions() -> dict[str, str]:
    """The versions of the packages that actually produce the emulated strings.

    Stack, tight and decoded strings come out of vivisect's emulator, which
    flare-floss declares as an open range (`vivisect >=1.1.1`), so vivisect can
    be upgraded under a fixed flare-floss and change what FLOSS reports. A key
    carrying only `floss_version` compares equal across that upgrade and serves
    the previous emulator's output, which is the same defect as keying on the
    unknown-version sentinel, one dependency layer down.

    Any package here reporting FLOSS_VERSION_UNKNOWN refuses the cache, for the
    reason given in _package_version.
    """
    return {name: _package_version(name) for name in ("vivisect", "viv-utils")}


def _undatable_packages() -> list[str]:
    """Packages whose version is needed for the key but could not be read.

    A non-empty list refuses the cache. Both the read and the write consult this
    rather than checking flare-floss alone, because any undatable component of
    the key defeats the key the same way.
    """
    versions = {"flare-floss": _floss_version(), **_emulator_versions()}
    return sorted(n for n, v in versions.items() if v == FLOSS_VERSION_UNKNOWN)


def _file_sha256(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _sigs_identity(sigs_path) -> str:
    """Content fingerprint of the signatures used.

    Hashes sorted (relative-path, content-hash) pairs -- file *content*, NOT size
    (a same-size edit must still trigger a stale), and NOT mtime (a git
    checkout or `cp -p` changes mtime without changing bytes and must not trigger
    a false stale). `None` means FLOSS's bundled sigs, which are version-locked to
    the FLOSS version already in the key, so a stable sentinel is sufficient.
    """
    if sigs_path is None:
        return "bundled"
    p = Path(sigs_path)
    if p.is_dir():
        files = [f for f in sorted(p.rglob("*")) if f.is_file()]
        rels = [str(f.relative_to(p)) for f in files]
    elif p.is_file():
        files, rels = [p], [p.name]
    else:
        files, rels = [], []
    h = hashlib.sha256()
    for rel, f in zip(rels, files):
        h.update(f"{rel}:{_file_sha256(f)}\n".encode())
    return h.hexdigest()[:16]


def _floss_cache_key(sha, sigs_path) -> dict:
    return {
        "sample_sha256": sha,
        "floss_version": _floss_version(),
        "emulator_versions": _emulator_versions(),
        "min_length": FLOSS_MIN_LENGTH,
        "sigs_identity": _sigs_identity(sigs_path),
        "flags": {"static": True, "stack": True, "tight": True, "decoded": True},
    }


def _key_diff(have: dict, want: dict) -> str:
    """Name every key whose value moved, descending one level into a dict value.

    Without the descent a nested value printed both whole dicts under one key,
    so `emulator_versions` named vivisect and viv-utils whatever had actually
    changed -- the opposite of the point, which is to tell the reader which
    component invalidated their cache.
    """

    def entries(key, old, new):
        if isinstance(old, dict) and isinstance(new, dict):
            return [
                f"{key}.{k}: cached={old.get(k)!r} current={new.get(k)!r}"
                for k in sorted(set(old) | set(new))
                if old.get(k) != new.get(k)
            ]
        return [f"{key}: cached={old!r} current={new!r}"]

    diffs = [
        line
        for k in sorted(set(have) | set(want))
        if have.get(k) != want.get(k)
        for line in entries(k, have.get(k), want.get(k))
    ]
    return "; ".join(diffs) or "unknown difference"


def _floss_cache_read(sha, sigs_path, cache_dir):
    """Return a FlossResult on a valid hit, None on a miss (no entry).

    Raise FlossCacheStale if an entry exists but its stored key disagrees. The
    stale check runs BEFORE importing FLOSS, so it's exercised offline.
    """
    undatable = _undatable_packages()
    if undatable:
        # These versions are the key components, and the key is the only thing
        # standing between an upgrade and reused emulation output. Unknown cannot
        # distinguish two releases, so an entry written under one would be
        # served under the other with the keys matching and no stale raised.
        # Refuse the cache instead of keying on a sentinel.
        _log.warning(
            "FLOSS: version undetermined for %s, so the cache cannot be keyed "
            "safely; treating as a miss and not writing an entry",
            ", ".join(undatable),
        )
        return None
    cache_dir = Path(cache_dir)
    data_path = cache_dir / f"{sha}.floss.json"
    key_path = cache_dir / f"{sha}.floss.key.json"
    if not data_path.exists() or not key_path.exists():
        return None  # miss
    want = _floss_cache_key(sha, sigs_path)
    try:
        have = json.loads(key_path.read_text())
    except (OSError, json.JSONDecodeError) as e:
        raise FlossCacheStale(
            f"FLOSS cache key for {sha[:12]} is unreadable: {e}; re-run with --refresh-floss-cache"
        ) from e
    if have != want:
        raise FlossCacheStale(
            f"FLOSS cache for {sha[:12]} is stale ({_key_diff(have, want)}). "
            f"Re-run with --refresh-floss-cache to regenerate, or --no-cache to bypass."
        )
    from clew.channels import floss  # only needed to actually load

    try:
        return floss.load_floss_results(data_path)
    except floss.FlossParseError as e:
        # FlossParseError only. load_floss_results also raises FlossImportError
        # when flare-floss is absent, and both are FlossError, so a missing
        # install was reported as "FLOSS cache data is unreadable: flare-floss is
        # not installed; re-run with --refresh-floss-cache" and `clew static`
        # exited 2. The cache was fine and the suggested flag does not help. An
        # import failure now propagates to _run_floss_stage, which degrades it
        # with a warning -- matching what the same sample does with no cache
        # entry at all, instead of the presence of one turning a degraded run
        # into a failed one.
        # A corrupt KEY file already raised FlossCacheStale naming the fix; a
        # corrupt or truncated DATA file raised FlossParseError from here, which
        # is outside _run_floss_stage's guard and outside what _cmd_static
        # catches, so it surfaced as a traceback with no mention of
        # --refresh-floss-cache. The writes are not atomic, so a disk-full or
        # interrupted run is how a half-written data file appears, and every
        # later run of that sample died the same way.
        raise FlossCacheStale(
            f"FLOSS cache data for {sha[:12]} is unreadable: {e}; "
            f"re-run with --refresh-floss-cache to regenerate, or --no-cache to bypass."
        ) from e


def _floss_cache_write(result, sha, sigs_path, cache_dir) -> None:
    """Persist FLOSS output as native `floss -j` JSON plus a key sidecar.
    Best-effort: a write failure warns but does not fail the pipeline."""
    undatable = _undatable_packages()
    if undatable:
        # Writing an entry keyed on the sentinel would make it readable under a
        # different release with the keys matching. Nothing is written, so the
        # next run re-emulates rather than reusing output it cannot date.
        _log.warning(
            "FLOSS: version undetermined for %s, not writing a cache entry",
            ", ".join(undatable),
        )
        return
    cache_dir = Path(cache_dir)
    # The import and the render are inside the guard, and the guard is
    # `Exception`, so this really is best-effort as the docstring says. Both ran
    # outside it: `floss.render.json` has moved between major versions and
    # nothing enforces the FLOSS_PINS entry, and render_floss_json raises
    # TypeError on anything it cannot serialise. Either one failed the whole
    # pipeline AFTER the expensive emulation had already succeeded, which is the
    # one moment where discarding the run costs most.
    try:
        from floss.render.json import render as render_floss_json

        cache_dir.mkdir(parents=True, exist_ok=True)
        (cache_dir / f"{sha}.floss.json").write_text(render_floss_json(result.raw))
        (cache_dir / f"{sha}.floss.key.json").write_text(
            json.dumps(_floss_cache_key(sha, sigs_path), indent=2, sort_keys=True)
        )
    except Exception as e:  # noqa: BLE001 - documented best-effort
        _log.warning("could not write FLOSS cache: %s", e)


def _run_floss_stage(
    sample,
    sha,
    floss_sigs_path,
    *,
    cache_dir=DEFAULT_FLOSS_CACHE,
    use_cache=True,
    refresh=False,
    quiet=True,
):
    from clew.channels.binaryninja.dataflow import FlossIndex
    from clew.channels import floss

    if refresh and not use_cache:
        # --no-cache disables the write as well as the read, so a refresh
        # requested alongside it cannot overwrite anything. Said out loud rather
        # than ignored: the user asked for the entry to be regenerated and no
        # entry is written, and the "cache disabled -- running" line below reads
        # as if the request had been honoured.
        _log.warning(
            "FLOSS: --refresh-floss-cache has no effect with --no-cache, "
            "which also disables the cache write; no entry will be written"
        )

    # cache lookup (a stale entry raises FlossCacheStale -> halts the run by design)
    if use_cache and not refresh:
        cached = _floss_cache_read(sha, floss_sigs_path, cache_dir)
        if cached is not None:
            _log.info("FLOSS: cache hit (%s)", sha[:12])
            return FlossIndex.from_floss_result(cached)

    # miss / refresh / disabled: run FLOSS (the slow, noisy, emulated path)
    note = (
        "refreshing cache"
        if (use_cache and refresh)
        else ("cache miss -- running" if use_cache else "cache disabled -- running")
    )
    _log.info("FLOSS: %s", note)
    cm = _quiet_floss_logging() if quiet else contextlib.nullcontext()
    try:
        with cm:
            result = floss.run_floss(sample, sigs_path=floss_sigs_path)
    except floss.FlossError as e:
        # Logged, for the reason the capa path above gives: a silent downgrade is
        # indistinguishable in the record from a sample that genuinely had no
        # obfuscated strings. That mattered more once the five previously
        # unguarded FLOSS calls started arriving here instead of aborting the
        # run, which made this the quietest failure in the pipeline rather than
        # the loudest.
        _log.warning("FLOSS: %s -- continuing with BN-only static strings", e)
        return FlossIndex.empty()
    except (MemoryError, RecursionError) as e:
        # Not degraded. Vivisect emulating hostile code can exhaust the host,
        # and continuing into the Binary Ninja stage on a dead interpreter
        # produces a record whose Channel 1 emptiness means something entirely
        # different from "no strings found".
        raise FlossExhausted(f"FLOSS exhausted host resources: {type(e).__name__}") from e

    if use_cache:
        _floss_cache_write(result, sha, floss_sigs_path, cache_dir)
    return FlossIndex.from_floss_result(result)


def _run_bn_stage(sample, sha, floss_index, include_unresolved, run_license_checkout):
    import binaryninja

    from clew.channels.binaryninja.callsites import BNError, enumerate_with_view
    from clew.channels.binaryninja.dataflow import BNDataflow, bridge_with_view

    def _work():
        bv = binaryninja.load(str(sample))
        if bv is None:
            raise BNError(f"BN returned no view for {sample}")
        bv.update_analysis_and_wait()
        cs = enumerate_with_view(bv, sample_path=str(sample), sample_sha256=sha)
        bridged = bridge_with_view(bv, cs, floss_index)
        df = BNDataflow(
            sample_path=str(sample),
            sample_sha256=sha,
            bn_core_version=binaryninja.core_version(),
            bridged=bridged,
        )
        return df.to_partial_candidates(include_unresolved=include_unresolved)

    if run_license_checkout:
        from binaryninja.enterprise import LicenseCheckout

        with LicenseCheckout():
            return _work()
    return _work()


# --- CLI ---------------------------------------------------------------------
# The command-line entry point lives in `clew/cli.py` (the `clew` console script
# and the top-level controller). `python -m clew.pipeline` delegates to it so
# both invocations share one parser and one logging setup.

if __name__ == "__main__":
    from clew.cli import main

    raise SystemExit(main())
