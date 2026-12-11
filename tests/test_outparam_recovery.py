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


def test_contains_blocklist_orientation_recovers_and_is_truly_clean():
    # Buffer is the NEEDLE: the check is `blocklist contains buffer`. A recovered
    # value must not be a substring of the blocklist, or it still fires.
    rt = _retarget("host", [_cmp("contains", "User,host,sandbox", "host")])
    assert rt is not None and rt not in "User,host,sandbox"


def test_contains_blocklist_mixed_check_no_false_clean():
    # The regression hunt 3 found: an equality forces a search, and the earlier
    # code returned a seed that the blocklist-contains check still accepts.
    rt = _retarget(
        "sand",
        [_cmp("contains", "User,sandbox,host", "sand"), _cmp("equality", "sand", "sand")],
    )
    assert rt is None or (rt not in "User,sandbox,host" and rt != "sand")


def test_non_string_comparand_declines_without_crashing():
    # A non-string operand (schema drift) must not raise and must decline.
    rt = _retarget("VBOXHOST", [_cmp("contains", "VBOXHOST", 5)])
    assert rt is None


def test_null_comparand_on_an_involving_check_declines():
    rt = _retarget("MYPC", [_cmp("equality", "MYPC", None)])
    assert rt is None


def test_case_insensitive_blocklist_has_no_false_clean():
    # Windows name checks are usually case-insensitive; a recovered value must not
    # match the blocklist under casefold either, or it still fires.
    rt = _retarget("SANDBOX", [_cmp("contains", "USER,SANDBOX", "SANDBOX")])
    assert rt is None or rt.casefold() not in "USER,SANDBOX".casefold()


def test_case_insensitive_equality_recovers_a_distinct_value():
    # Treated as firing even though the case differs, and the recovered value
    # differs even under casefold.
    rt = _retarget("sandbox", [_cmp("equality", "sandbox", "SANDBOX")])
    assert rt is not None and rt.casefold() != "sandbox".casefold()
