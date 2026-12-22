
import pytest

from app.services.scoring_engine import (
    calculate_cvss_points,
    calculate_exploit_points,
    calculate_exploit_skill_level,
    calculate_user_interaction_points,
    calculate_privileges_required_points,
    calculate_attack_vector_points,
    calculate_erf_points,
    ExploitSkillLevel,
    UserInteraction,
    PrivilegesRequired,
    ExploitAttackVector,
    EnvironmentalRiskFactor,
    calculate_exploit_dependent_component
)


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

def test_cvss_bool_value():
    with pytest.raises(TypeError):
        calculate_cvss_points(True, 23.5)

def test_cvss_bool_weight_value():
    with pytest.raises(TypeError):
        calculate_cvss_points(2, False)

def test_invalid_cvss_weight():
    with pytest.raises(TypeError):
        calculate_cvss_points(3, "heavy")

def test_cvss_negative_weight_value():
    with pytest.raises(ValueError):
        calculate_cvss_points(4, -2)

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


def test_user_interaction_required():
    assert calculate_user_interaction_points(UserInteraction.REQUIRED) == 0


def test_user_interaction_not_required():
    assert calculate_user_interaction_points(UserInteraction.NOT_REQUIRED) == 7


def test_unknown_user_interaction():
    with pytest.raises(ValueError):
        calculate_user_interaction_points(UserInteraction.UNKNOWN)


def test_invalid_user_interaction_string():
    with pytest.raises(TypeError):
        calculate_user_interaction_points("required")


def test_invalid_user_interaction_none():
    with pytest.raises(TypeError):
        calculate_user_interaction_points(None)


def test_privileges_required():
    assert calculate_privileges_required_points(PrivilegesRequired.REQUIRED) == 0


def test_privileges_not_required():
    assert calculate_privileges_required_points(PrivilegesRequired.NOT_REQUIRED) == 7


def test_unknown_privileges_required():
    with pytest.raises(ValueError):
        calculate_privileges_required_points(PrivilegesRequired.UNKNOWN)


def test_invalid_privileges_required_string():
    with pytest.raises(TypeError):
        calculate_privileges_required_points("required")


def test_invalid_privileges_required_none():
    with pytest.raises(TypeError):
        calculate_privileges_required_points(None)


def test_attack_vector_network():
    assert calculate_attack_vector_points(ExploitAttackVector.NETWORK) == 5


def test_attack_vector_local():
    assert calculate_attack_vector_points(ExploitAttackVector.LOCAL) == 0


def test_unknown_attack_vector():
    with pytest.raises(ValueError):
        calculate_attack_vector_points(ExploitAttackVector.UNKNOWN)


def test_invalid_attack_vector_string():
    with pytest.raises(TypeError):
        calculate_attack_vector_points("network")


def test_invalid_attack_vector_none():
    with pytest.raises(TypeError):
        calculate_attack_vector_points(None)


def test_erf_low():
    assert calculate_erf_points(EnvironmentalRiskFactor.LOW) == 5


def test_erf_moderate():
    assert calculate_erf_points(EnvironmentalRiskFactor.MODERATE) == 12


def test_erf_high():
    assert calculate_erf_points(EnvironmentalRiskFactor.HIGH) == 25


def test_erf_critical():
    assert calculate_erf_points(EnvironmentalRiskFactor.CRITICAL) == 35


def test_unknown_erf():
    with pytest.raises(ValueError):
        calculate_erf_points(EnvironmentalRiskFactor.UNKNOWN)


def test_invalid_erf_string():
    with pytest.raises(TypeError):
        calculate_erf_points("high")


def test_invalid_erf_none():
    with pytest.raises(TypeError):
        calculate_erf_points(None)

def test_exploit_dependent_component_unknown():
    assert calculate_exploit_dependent_component(
        None,
        ExploitSkillLevel.NOVICE,
        calculate_exploit_skill_level
    ) is None


def test_exploit_dependent_component_unavailable():
    assert calculate_exploit_dependent_component(
        False,
        ExploitSkillLevel.NOVICE,
        calculate_exploit_skill_level
    ) == 0


def test_exploit_dependent_component_available():
    assert calculate_exploit_dependent_component(
        True,
        ExploitSkillLevel.NOVICE,
        calculate_exploit_skill_level
    ) == 7.5


def test_exploit_dependent_component_missing_value():
    assert calculate_exploit_dependent_component(
        True,
        None,
        calculate_exploit_skill_level
    ) is None