"""Channel 0: capa preprocessing.

Wraps the capa CLI (flare-capa) and parses its JSON output. capa is a
sample-level / feature-level signal, not a per-call-site signal.

Version pinning: this module assumes a coordinated set of (flare-capa,
capa-rules tag, capa sigs commit) — `CAPA_PINS` below records the
currently-validated set. Mismatches will silently change which rules
fire; bump all three together when integrating. Reports generated under
a given pin should cite it (see scripts/analyze_channel0.py).
"""

from __future__ import annotations

import json
import errno
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

# Validated pin set from the 500-sample scale test.
# Bump all three together when re-validating.
CAPA_PINS: dict[str, str] = {
    "flare_capa": "9.4.0",
    "capa_rules_tag": "be59710a",
    "capa_sigs_commit": "46188228",
}


class CapaError(Exception):
    """Base error for Channel 0."""


class CapaUnavailableError(CapaError):
    """The host could not start capa, so no classification was attempted.

    Distinct from CapaNotFoundError, which says the binary is unusable, and from
    CapaRunError, which says capa ran and failed. The record must leave
    derivation_status null for this, because the schema reserves null for
    "classification was skipped" and no_capa_signal for "capa ran and found
    nothing usable" -- and an aggregate over a corpus cannot tell a sample with
    no anti-analysis rules from a host that was out of file descriptors.
    """


class CapaNotFoundError(CapaError):
    """capa binary not on PATH or not executable."""


class CapaRunError(CapaError):
    """capa ran but returned a nonzero exit code."""


class CapaTimeoutError(CapaError):
    """capa did not finish within its timeout.

    A CapaError subclass on purpose. subprocess raises TimeoutExpired, which
    descends from SubprocessError and so slipped past every `except CapaError`
    in the pipeline, crashing a run that the degradation policy says should
    continue with no capa signal.
    """


class CapaParseError(CapaError):
    """capa returned output that wasn't parseable JSON."""


@dataclass(frozen=True)
class CapaResult:
    rule_names: frozenset[str]
    rule_matches: dict[str, list[int]]  # rule_name -> [function_VAs]
    raw: dict


EVASION_NAME_OVERRIDES: frozenset[str] = frozenset(
    {
        "find graphical window",
        "check process job object",
        "check for unmoving mouse cursor",
        "check for time delay via GetTickCount",
        "acquire debug privileges",
        "execute anti-debugging instructions",
    }
)


def run_capa(
    sample_path: Path,
    *,
    rules_path: Path,
    sigs_path: Path,
    capa_bin: str = "capa",
    timeout: int = 300,
) -> CapaResult:
    """Run capa against a PE; return parsed result."""
    cmd = [
        capa_bin,
        "-r",
        str(rules_path),
        "-s",
        str(sigs_path),
        "-j",
        str(sample_path),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        # Convert to the channel's own error type so the pipeline's
        # `except CapaError` degrades to no_capa_signal, which is what the
        # degradation policy promises. The message keeps the words "timed out"
        # because scripts/batch_channel0.py sniffs for them.
        raise CapaTimeoutError(f"capa timed out after {timeout}s on {sample_path}") from e
    except OSError as e:
        # Host resource exhaustion is not a fact about the binary or the sample.
        # ENOMEM, EMFILE, ENFILE and EAGAIN from subprocess.run are all OSError
        # and none is a FileNotFoundError, so they landed in the clause below and
        # the record then said no_capa_signal -- which the schema defines as capa
        # having run and found nothing usable, and which
        # scripts/analyze_channel0.py charts as a property of the sample. capa
        # never started.
        if e.errno in (errno.ENOMEM, errno.EMFILE, errno.ENFILE, errno.EAGAIN):
            raise CapaUnavailableError(
                f"the host could not start capa: {e.strerror} (errno {e.errno})"
            ) from e
        # Every way the OS can refuse to run the binary, not only a missing
        # path. A --capa-bin pointing at a directory or at a file that lost its
        # +x bit raises PermissionError, which is an OSError but not a
        # FileNotFoundError, so it escaped `except capa.CapaError` in the
        # pipeline and killed a run the degradation policy says should continue
        # with no_capa_signal. This is the same shape as the bug CapaTimeoutError
        # exists to fix, and CapaNotFoundError's own docstring already claimed to
        # cover "not executable".
        #
        # Ordered after TimeoutExpired deliberately: that is a subclass of
        # SubprocessError, not OSError, so the two do not overlap, but keeping
        # the specific conversion first survives a future reshuffle.
        raise CapaNotFoundError(f"capa binary not usable: {capa_bin} ({e})") from e

    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace")
        raise CapaRunError(f"capa exited with code {proc.returncode}: {stderr}")

    stdout = proc.stdout.decode("utf-8", errors="replace")
    return _parse_capa_json(stdout)


def _parse_capa_json(data: dict | str) -> CapaResult:
    """Parse capa JSON output into a CapaResult.

    Address objects in capa output have shape {"type": "absolute", "value": int}.
    Each rule's `matches` is a list of [address_obj, result_node] pairs.
    Extract the function VA from match[0]["value"] for each match.

    If `data` is a string, json.loads it. If parsing fails, raise CapaParseError.
    Handles capa's banner/log lines that may precede the JSON by finding the
    first '{' if needed.
    """
    if isinstance(data, str):
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            brace = data.find("{")
            if brace == -1:
                raise CapaParseError("no JSON object found in capa output")
            try:
                parsed = json.loads(data[brace:])
            except json.JSONDecodeError as e:
                raise CapaParseError(f"could not parse capa JSON: {e}") from e
    elif isinstance(data, dict):
        parsed = data
    else:
        raise CapaParseError(f"unexpected data type for capa output: {type(data)}")

    rules = parsed.get("rules")
    if not isinstance(rules, dict):
        raise CapaParseError("capa output missing 'rules' object")

    rule_names = frozenset(rules.keys())
    rule_matches: dict[str, list[int]] = {}
    for name, rule in rules.items():
        matches = rule.get("matches") or []
        vas: set[int] = set()
        for match in matches:
            if not isinstance(match, list) or len(match) < 1:
                continue
            addr = match[0]
            if not isinstance(addr, dict):
                continue
            if addr.get("type") != "absolute":
                continue
            value = addr.get("value")
            if isinstance(value, int):
                vas.add(value)
        rule_matches[name] = sorted(vas)

    return CapaResult(rule_names=rule_names, rule_matches=rule_matches, raw=parsed)


def filter_evasion_techniques(
    rule_names: Iterable[str],
    rules_meta: dict,
) -> list[str]:
    """Filter rule_names to evasion-relevant rules. Returns sorted list.

    A rule is evasion-relevant if its meta.namespace starts with 'anti-analysis/'
    OR its name is in EVASION_NAME_OVERRIDES.
    """
    out: set[str] = set()
    for name in rule_names:
        if name in EVASION_NAME_OVERRIDES:
            out.add(name)
            continue
        rule = rules_meta.get(name)
        if not isinstance(rule, dict):
            continue
        ns = rule.get("meta", {}).get("namespace") or ""
        if ns == "anti-analysis" or ns.startswith("anti-analysis/"):
            out.add(name)
    return sorted(out)
