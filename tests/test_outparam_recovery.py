"""String out-parameter recovery: derive retarget_to by generate-and-test.

A string field has no single clean value a formula yields, so the clean value is
whatever the sample's own checks do not reject. These exercise
`_fill_outparam_retarget` directly over synthetic candidate/comparison records,
the shape the temporal join hands it, independent of the Phase-2 client capture
that will eventually produce the string comparisons at run time.
"""

from clew.channels.cape.correlate import _fill_outparam_retarget


def _cmp(operator: str, a: str, b: str) -> dict:
    return {"comparison_operator": operator, "cmp_operand_a": a, "cmp_operand_b": b}


def _retarget(value, comparisons) -> object:
    candidate = {
        "parameter_index": 1,
        "candidate_values": [{"value": value, "retarget_to": None}],
    }
    _fill_outparam_retarget(candidate, comparisons)
    return candidate["candidate_values"][0]["retarget_to"]


def test_equality_fire_retargets_away_from_the_match():
    # Buffer held the name the check rejects, so the clean value is anything else.
    rt = _retarget("SANDBOX01", [_cmp("equality", "SANDBOX01", "SANDBOX01")])
    assert rt is not None and rt != "SANDBOX01"


def test_contains_fire_retargets_to_a_string_without_the_substring():
    rt = _retarget("VBOX-HOST", [_cmp("contains", "VBOX-HOST", "VBOX")])
    assert rt is not None and "VBOX" not in rt


def test_inequality_fire_retargets_to_the_required_value():
    # The check fires unless the buffer equals the expected value, so the clean
    # value is exactly that comparand (the positive case).
    rt = _retarget("GUEST", [_cmp("inequality", "GUEST", "PROD-KEY")])
    assert rt == "PROD-KEY"


def test_multiple_checks_are_all_cleared():
    rt = _retarget(
        "VBOX-SANDBOX",
        [_cmp("contains", "VBOX-SANDBOX", "VBOX"), _cmp("contains", "VBOX-SANDBOX", "SANDBOX")],
    )
    assert rt is not None and "VBOX" not in rt and "SANDBOX" not in rt


def test_value_that_already_passes_is_left_alone():
    # The check did not fire on the observed value (name differs from the one it
    # rejects), so there is nothing to evade and no retarget is written.
    rt = _retarget("REAL-PC", [_cmp("equality", "REAL-PC", "SANDBOX")])
    assert rt is None


def test_unmodellable_operator_declines():
    rt = _retarget("X", [_cmp("greater_than", "X", "Y")])
    assert rt is None


def test_comparison_not_involving_the_buffer_is_ignored():
    rt = _retarget("MYPC", [_cmp("equality", "OTHER-A", "OTHER-B")])
    assert rt is None


def test_contradictory_inequalities_yield_no_value():
    rt = _retarget(
        "GUEST",
        [_cmp("inequality", "GUEST", "KEY-A"), _cmp("inequality", "GUEST", "KEY-B")],
    )
    assert rt is None


def test_non_string_value_is_skipped():
    candidate = {
        "parameter_index": 1,
        "candidate_values": [{"value": 5, "retarget_to": None}],
    }
    _fill_outparam_retarget(candidate, [_cmp("equality", "5", "5")])
    assert candidate["candidate_values"][0]["retarget_to"] is None
