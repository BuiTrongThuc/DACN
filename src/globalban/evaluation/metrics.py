"""Binary detection metrics shared by the benchmark and report generator."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DetectionMetrics:
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int

    @property
    def precision(self) -> float:
        denominator = self.true_positive + self.false_positive
        return self.true_positive / denominator if denominator else 0.0

    @property
    def recall(self) -> float:
        denominator = self.true_positive + self.false_negative
        return self.true_positive / denominator if denominator else 0.0

    @property
    def f1(self) -> float:
        total = self.precision + self.recall
        return 2 * self.precision * self.recall / total if total else 0.0

    @property
    def false_positive_rate(self) -> float:
        denominator = self.false_positive + self.true_negative
        return self.false_positive / denominator if denominator else 0.0


def evaluate_binary(
    expected: list[bool], predicted: list[bool]
) -> DetectionMetrics:
    if len(expected) != len(predicted):
        raise ValueError("expected and predicted must have the same number of items")

    true_positive = false_positive = false_negative = true_negative = 0
    for actual, detection in zip(expected, predicted):
        if actual and detection:
            true_positive += 1
        elif not actual and detection:
            false_positive += 1
        elif actual:
            false_negative += 1
        else:
            true_negative += 1
    return DetectionMetrics(
        true_positive=true_positive,
        false_positive=false_positive,
        false_negative=false_negative,
        true_negative=true_negative,
    )
