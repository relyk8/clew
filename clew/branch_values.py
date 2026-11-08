"""The two values that take each side of a recorded comparison.

`branch_side_values()` turns one recorded environment-check comparison --
an operator plus the constant operand the check tests against -- into the
two concrete output values that land on each side of the branch:
`(fires, does_not_fire)`. `fires` is a value that makes the environment
check report detected, `does_not_fire` one that makes it report not
detected. The fuzzer's move at such a check is a choice between exactly
these two values.

Convention: the check fires when its comparison holds, per docs/schema.md
("consider the check fired when the return matches value").

The function is pure: no I/O, no imports from the rest of clew. It returns
`None` when the operator is not a numeric test on the output, or when no
informative pair exists. Domain is 32-bit unsigned, 0 <= v <= MAX where
MAX = 0xFFFFFFFF.
"""

from __future__ import annotations

MAX = 0xFFFFFFFF


def branch_side_values(
    operator: str, threshold: int, *, self_test: bool = False
) -> tuple[int, int] | None:
    """Return (fires, does_not_fire) for one comparison, or None.

    `fires` is an output value that makes the environment check report
    detected; `does_not_fire` is one that makes it report not detected.
    The check fires when its comparison holds (docs/schema.md: equality
    means "consider the check fired when the return matches value").

    `threshold` is the constant operand, already parsed to an int by the
    caller. `self_test=True` means the comparison tested the output
    against itself (`test eax, eax`), so the threshold is not a mask and
    the only informative pair is (1, 0).

    Returns None when the operator is not a numeric test on the output
    (string containment, unknown, or unrecognized operators), or when no
    informative pair exists: comparisons that cannot fail, thresholds at
    a boundary with no valid neighbour, or thresholds outside the
    32-bit unsigned domain.
    """
    if self_test:
        # `test eax, eax` compares the output with itself, so the recorded
        # constant is not a mask; (1, 0) is the informative pair, and only
        # for the AND form.
        if operator == "bitwise_and":
            return (1, 0)
        return None

    if not 0 <= threshold <= MAX:
        return None

    if operator == "equality":
        # Fires when the return matches the value. At MAX there is no K+1,
        # so the non-firing neighbour is K-1 instead.
        fires = threshold
        does_not_fire = threshold + 1 if threshold < MAX else threshold - 1
        return (fires, does_not_fire)

    if operator == "inequality":
        # Fires when the return differs from the value. At MAX there is no
        # K+1, so the firing neighbour is K-1 instead.
        does_not_fire = threshold
        fires = threshold + 1 if threshold < MAX else threshold - 1
        return (fires, does_not_fire)

    if operator == "less_than":
        if threshold == 0:
            return None
        return (threshold - 1, threshold)

    if operator == "less_equal":
        if threshold == MAX:
            return None
        return (threshold, threshold + 1)

    if operator == "greater_than":
        if threshold == MAX:
            return None
        return (threshold + 1, threshold)

    if operator == "greater_equal":
        if threshold == 0:
            return None
        return (threshold, threshold - 1)

    if operator == "bitwise_and":
        # A flag mask: the mask itself has every masked bit set, so it
        # fires; 0 clears every bit, so it does not.
        if threshold == 0:
            return None
        return (threshold, 0)

    if operator == "bitwise_or":
        # Excluded on purpose: the test holds for every output when the
        # constant is nonzero, so it carries no information -- there is no
        # non-firing value to return.
        return None

    # contains, unknown, and anything unrecognized: not a numeric test on
    # the output.
    return None
