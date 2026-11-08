"""Tests for constant_operand().

`constant_operand()` attributes which of a comparison's two rendered
operands is the constant the check tests against, using the call's own
observed output to tell the output operand from the detection criterion.
Each test below mirrors one rule of the attribution card.
"""

from __future__ import annotations

from clew.branch_values import constant_operand


def test_output_on_side_a():
    assert constant_operand("0x5", "0x1f", 5) == (0x1F, False)


def test_output_on_side_b_operand_order_does_not_matter():
    assert constant_operand("0x1f", "0x5", 5) == (0x1F, False)


def test_self_test_when_both_operands_equal():
    assert constant_operand("0x7", "0x7", 7) == (7, True)


def test_self_test_precedes_missing_output():
    # Rule 2 precedes rule 3: a self-test is attributable without the
    # call's own output.
    assert constant_operand("0x7", "0x7", None) == (7, True)


def test_missing_operand_a_is_none():
    assert constant_operand(None, "0x1f", 5) is None


def test_missing_operand_b_is_none():
    assert constant_operand("0x5", None, 5) is None


def test_both_operands_missing_is_none():
    assert constant_operand(None, None, 5) is None


def test_missing_output_is_none():
    assert constant_operand("0x5", "0x1f", None) is None


def test_neither_operand_matches_output_is_none():
    assert constant_operand("0x5", "0x1f", 99) is None


def test_zero_output_is_matched_not_treated_as_falsy():
    # The test that fails on `if not output_value`.
    assert constant_operand("0x0", "0x1f", 0) == (0x1F, False)


def test_zero_self_test():
    assert constant_operand("0x0", "0x0", 0) == (0, True)


def test_unparseable_operand_treated_as_absent():
    assert constant_operand("nonsense", "0x1f", 5) is None


def test_uppercase_prefix_parses():
    assert constant_operand("0X1F", "0x5", 0x1F) == (5, False)


def test_threshold_is_an_int_not_a_str():
    result = constant_operand("0x5", "0x1f", 5)
    assert result is not None
    threshold, self_test = result
    assert isinstance(threshold, int)
    assert not isinstance(threshold, str)
    assert self_test is False
