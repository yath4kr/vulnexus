
import pytest

from app.services.scoring_engine import calculate_cvss_points


def test_cvss_score_calculation():
    assert calculate_cvss_points(8, 23.5) == 18.8


def test_maximum_cvss_score():
    assert calculate_cvss_points(10, 23.5) == 23.5


def test_zero_cvss_score():
    assert calculate_cvss_points(0, 28.5) == 0.0


def test_cvss_with_different_weight():
    assert calculate_cvss_points(5, 28.5) == 14.25


def test_negative_cvss_score():
    with pytest.raises(ValueError):
        calculate_cvss_points(-1, 23.5)


def test_cvss_above_10():
    with pytest.raises(ValueError):
        calculate_cvss_points(11, 23.5)
