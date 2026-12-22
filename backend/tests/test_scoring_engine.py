
import pytest

from app.services.scoring_engine import calculate_cvss_points, calculate_exploit_points, calculate_exploit_skill_level, ExploitSkillLevel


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

def test_exploit_available():
    assert calculate_exploit_points(True) == 15

def test_exploit_unavailability():
    assert calculate_exploit_points(False) == 0

def test_inavlid_string_exploit():
    with pytest.raises(TypeError):
        calculate_exploit_points("yes")

def test_invalid_integer_exploit():
    with pytest.raises(TypeError):
        calculate_exploit_points(2)

def test_unknown_exploit_availability():
    with pytest.raises(ValueError):
        calculate_exploit_points(None)


def test_novice_skill_level():
    assert calculate_exploit_skill_level(
        ExploitSkillLevel.NOVICE
    ) == 7.5


def test_medium_skill_level():
    assert calculate_exploit_skill_level(
        ExploitSkillLevel.MEDIUM
    ) == 5.0


def test_expert_skill_level():
    assert calculate_exploit_skill_level(
        ExploitSkillLevel.EXPERT
    ) == 2.5


def test_unknown_skill_level():
    with pytest.raises(ValueError):
        calculate_exploit_skill_level(ExploitSkillLevel.UNKNOWN)


def test_invalid_skill_level():
    with pytest.raises(TypeError):
        calculate_exploit_skill_level("good")
