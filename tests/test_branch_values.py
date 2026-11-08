"""Branch-side value tests.

`branch_side_values()` maps one recorded comparison (operator + constant
threshold) to the two concrete output values on each side of the branch:
(fires, does_not_fire). It returns None for non-numeric operators and for
thresholds where no informative pair exists. Each test below mirrors one
row of the semantics table in the card.
"""

from __future__ import annotations

from clew import branch_values
from clew.branch_values import MAX, branch_side_values


def test_equality():
    assert branch_side_values("equality", 0) == (0, 1)
    assert branch_side_values("equality", 5) == (5, 6)


def test_equality_at_max_wraps_around_to_k_minus_1():
    assert branch_side_values("equality", MAX) == (MAX, MAX - 1)


def test_inequality():
    assert branch_side_values("inequality", 0) == (1, 0)
    assert branch_side_values("inequality", 5) == (6, 5)


def test_inequality_at_max_wraps_around_to_k_minus_1():
    assert branch_side_values("inequality", MAX) == (MAX - 1, MAX)


def test_less_than():
    assert branch_side_values("less_than", 1) == (0, 1)
    assert branch_side_values("less_than", 5) == (4, 5)


def test_less_than_at_zero_boundary_is_none():
    # Boundary: no value is strictly below 0.
    assert branch_side_values("less_than", 0) is None


def test_less_than_one_step_inside_boundary():
    # One step inside the boundary, so an off-by-one in the guard fails.
    assert branch_side_values("less_than", 1) == (0, 1)


def test_less_equal():
    assert branch_side_values("less_equal", 0) == (0, 1)
    assert branch_side_values("less_equal", 5) == (5, 6)


def test_less_equal_at_max_boundary_is_none():
    # Boundary: every value is <= MAX, so nothing does not fire.
    assert branch_side_values("less_equal", MAX) is None


def test_less_equal_one_step_inside_boundary():
    assert branch_side_values("less_equal", MAX - 1) == (MAX - 1, MAX)


def test_greater_than():
    assert branch_side_values("greater_than", 5) == (6, 5)


def test_greater_than_at_max_boundary_is_none():
    # Boundary: no value is strictly above MAX.
    assert branch_side_values("greater_than", MAX) is None


def test_greater_than_one_step_inside_boundary():
    assert branch_side_values("greater_than", MAX - 1) == (MAX, MAX - 1)


def test_greater_equal():
    assert branch_side_values("greater_equal", 5) == (5, 4)


def test_greater_equal_at_zero_boundary_is_none():
    # Boundary: every value is >= 0, so everything fires.
    assert branch_side_values("greater_equal", 0) is None


def test_greater_equal_one_step_inside_boundary():
    assert branch_side_values("greater_equal", 1) == (1, 0)


def test_bitwise_and_mask():
    # The mask itself has every masked bit set (fires); 0 clears them all.
    assert branch_side_values("bitwise_and", 5) == (5, 0)


def test_bitwise_and_multi_bit_mask():
    assert branch_side_values("bitwise_and", 0x30) == (0x30, 0)


def test_bitwise_and_at_zero_boundary_is_none():
    # Boundary: mask 0 fires on no output, so no firing value exists.
    assert branch_side_values("bitwise_and", 0) is None


def test_bitwise_and_one_step_inside_boundary():
    assert branch_side_values("bitwise_and", 1) == (1, 0)


def test_bitwise_and_self_test_is_one_and_zero():
    # `test eax, eax`: the threshold is not a mask; the informative pair
    # is nonzero vs zero. Never None, even at the boundary constants.
    assert branch_side_values("bitwise_and", 0, self_test=True) == (1, 0)
    assert branch_side_values("bitwise_and", MAX, self_test=True) == (1, 0)


def test_self_test_with_non_and_operator_is_none():
    assert branch_side_values("equality", 0, self_test=True) is None


def test_excluded_operators_are_none():
    # bitwise_or is excluded on purpose: the test holds for every output
    # when the constant is nonzero, so it carries no information.
    # contains is string containment, unknown means unclassified, and
    # anything unrecognized is not a numeric test on the output.
    assert branch_side_values("bitwise_or", 5) is None
    assert branch_side_values("contains", 5) is None
    assert branch_side_values("unknown", 5) is None
    assert branch_side_values("not_an_operator", 5) is None


def test_threshold_outside_32_bit_domain_is_none():
    assert branch_side_values("equality", -1) is None
    assert branch_side_values("equality", MAX + 1) is None
    assert branch_side_values("less_than", -1) is None
    assert branch_side_values("bitwise_and", MAX + 1) is None


def test_all_returned_values_stay_in_32_bit_domain():
    # Whole operator vocabulary at both boundary thresholds: any pair the
    # function returns must sit inside 0 <= v <= 0xFFFFFFFF.
    vocabulary = [
        "equality",
        "inequality",
        "less_than",
        "less_equal",
        "greater_than",
        "greater_equal",
        "bitwise_and",
        "bitwise_or",
        "contains",
        "unknown",
    ]
    for operator in vocabulary:
        for threshold in (0, MAX):
            pair = branch_side_values(operator, threshold)
            if pair is None:
                continue
            fires, does_not_fire = pair
            assert 0 <= fires <= MAX
            assert 0 <= does_not_fire <= MAX
    assert branch_values.MAX == 0xFFFFFFFF
