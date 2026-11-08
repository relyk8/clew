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


def constant_operand(
    operand_a: str | None, operand_b: str | None, output_value: int | None
) -> tuple[int, bool] | None:
    """Attribute which operand of a comparison is the constant.

    `operand_a` and `operand_b` arrive as lowercase hex strings like
    "0x1f", or None when the operand was absent or an unresolved memory
    read. `output_value` is the call's own observed output, used to tell
    the API's output from the detection criterion.

    Returns `(threshold, self_test)` ready to hand to branch_side_values,
    or None when the constant cannot be attributed. `threshold` is an
    int; `self_test` is True when the comparison tested the output
    against itself (`test eax, eax`), where the recorded constant is not
    a threshold at all.
    """

    def parse(operand: str | None) -> int | None:
        # A string that is not parseable hex is treated as absent, the
        # same as a None operand, rather than raising.
        if not isinstance(operand, str):
            return None
        try:
            return int(operand, 16)
        except ValueError:
            return None

    a = parse(operand_a)
    b = parse(operand_b)

    # Rule 1: an unreadable operand cannot be attributed, and guessing
    # from the other one would silently invent a threshold.
    if a is None or b is None:
        return None

    # Rule 2: both operands parse to the same int -- `test eax, eax`,
    # where the recorded constant is not a threshold at all.
    if a == b:
        return (a, True)

    # Rule 3: without the call's own output there is nothing to match
    # against, so attribution is impossible rather than merely uncertain.
    if output_value is None:
        return None

    # Rule 4: the operand equal to the observed output is the output; the
    # other one is the constant the check tests against.
    if a == output_value:
        return (b, False)
    if b == output_value:
        return (a, False)

    # Rule 5: the comparison is bound to this call site by proximity, not
    # by dataflow, so a comparison on neither operand is most likely
    # about some other value and must not be read as this check's
    # threshold.
    return None
