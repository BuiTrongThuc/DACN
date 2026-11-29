"""Reproducible binary detection metrics (TP, FP, FN, TN, Precision, Recall, F1, FPR, Detection Time)."""

from dataclasses import dataclass
from typing import Mapping, Sequence


@dataclass(frozen=True, slots=True)
class DetectionMetrics:
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    avg_detection_time_ms: float = 0.0


def evaluate_binary(
    expected: list[bool],
    predicted: list[bool],
    *,
    detection_times_ms: Sequence[float] | None = None,
) -> DetectionMetrics:
    if len(expected) != len(predicted):
        raise ValueError("expected and predicted must have equal length")
    if detection_times_ms is not None and len(detection_times_ms) != len(expected):
        raise ValueError("detection_times_ms must have equal length to expected")
    true_positive = sum(actual and result for actual, result in zip(expected, predicted))
    false_positive = sum(not actual and result for actual, result in zip(expected, predicted))
    false_negative = sum(actual and not result for actual, result in zip(expected, predicted))
    true_negative = sum(not actual and not result for actual, result in zip(expected, predicted))
    precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0.0
    recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    false_positive_rate = false_positive / (false_positive + true_negative) if false_positive + true_negative else 0.0
    avg_time = (
        round(sum(float(t) for t in detection_times_ms) / len(detection_times_ms), 3)
        if detection_times_ms
        else 0.0
    )
    return DetectionMetrics(
        true_positive,
        false_positive,
        false_negative,
        true_negative,
        precision,
        recall,
        f1,
        false_positive_rate,
        avg_time,
    )


def compare_methods(
    expected: list[bool],
    predictions: Mapping[str, list[bool]],
    *,
    detection_times_ms: Mapping[str, Sequence[float]] | None = None,
) -> dict[str, DetectionMetrics]:
    """Evaluate multiple detectors (e.g. Sigma, UEBA, Combined) against the same ground-truth labels."""
    times_map = detection_times_ms or {}
    return {
        name: evaluate_binary(expected, predicted, detection_times_ms=times_map.get(name))
        for name, predicted in predictions.items()
    }
