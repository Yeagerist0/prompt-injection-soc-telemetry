import numpy as np
import pytest

pytest.importorskip("sklearn")
from detector.metrics import evaluate, threshold_at_fpr


def test_threshold_at_fpr_respects_budget_and_validates_range():
    scores = np.array([0.9, 0.8, 0.3, 0.2, 0.1, 0.05])
    labels = np.array([1, 1, 0, 0, 0, 0])
    t = threshold_at_fpr(scores, labels, target_fpr=0.25)
    achieved_fpr = float((scores[labels == 0] >= t).mean())
    assert achieved_fpr <= 0.25

    with pytest.raises(ValueError):
        threshold_at_fpr(scores, labels, target_fpr=-0.1)


def test_evaluate_rejects_mismatched_lengths():
    with pytest.raises(ValueError, match="length mismatch"):
        evaluate("test", np.array([0.1, 0.2]), np.array([0]), threshold=0.5)
