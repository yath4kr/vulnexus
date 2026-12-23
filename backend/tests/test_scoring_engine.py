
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
    VulnerabilityScoreInput,
    calculate_exploit_dependent_component,
    aggregate_vulnerability_score,
    validate_score_input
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


def test_aggregate_all_valid_inputs():
    input_data = VulnerabilityScoreInput(
        cvss_score=8.0,
        exploit_available=True,
        skill_level=ExploitSkillLevel.NOVICE,
        user_interaction=UserInteraction.NOT_REQUIRED,
        privileges_required=PrivilegesRequired.NOT_REQUIRED,
        attack_vector=ExploitAttackVector.NETWORK,
        erf=EnvironmentalRiskFactor.HIGH,
    )
    result = aggregate_vulnerability_score(input_data)
    assert result.score == 85.3
    assert result.is_provisional is False
    assert result.missing_parameters == []


def test_aggregate_cvss_none():
    input_data = VulnerabilityScoreInput(
        cvss_score=None,
        exploit_available=True,
        skill_level=ExploitSkillLevel.NOVICE,
        user_interaction=UserInteraction.NOT_REQUIRED,
        privileges_required=PrivilegesRequired.NOT_REQUIRED,
        attack_vector=ExploitAttackVector.NETWORK,
        erf=EnvironmentalRiskFactor.HIGH,
    )
    result = aggregate_vulnerability_score(input_data)
    assert result.score == 66.5
    assert result.is_provisional is True
    assert result.missing_parameters == ["cvss_score"]
    assert result.breakdown["cvss_score_point"] is None


def test_aggregate_erf_unknown():
    input_data = VulnerabilityScoreInput(
        cvss_score=8.0,
        exploit_available=True,
        skill_level=ExploitSkillLevel.NOVICE,
        user_interaction=UserInteraction.NOT_REQUIRED,
        privileges_required=PrivilegesRequired.NOT_REQUIRED,
        attack_vector=ExploitAttackVector.NETWORK,
        erf=EnvironmentalRiskFactor.UNKNOWN,
    )
    result = aggregate_vulnerability_score(input_data)
    assert result.score == 60.3
    assert result.is_provisional is True
    assert result.missing_parameters == ["erf"]
    assert result.breakdown["erf_point"] is None


def test_aggregate_exploit_true_skill_none():
    input_data = VulnerabilityScoreInput(
        cvss_score=8.0,
        exploit_available=True,
        skill_level=None,
        user_interaction=UserInteraction.NOT_REQUIRED,
        privileges_required=PrivilegesRequired.NOT_REQUIRED,
        attack_vector=ExploitAttackVector.NETWORK,
        erf=EnvironmentalRiskFactor.HIGH,
    )
    result = aggregate_vulnerability_score(input_data)
    assert result.score == 77.8
    assert result.is_provisional is True
    assert result.missing_parameters == ["skill_level"]
    assert result.breakdown["skill_level_point"] is None


def test_aggregate_exploit_false_skill_and_attack_vector_none():
    input_data = VulnerabilityScoreInput(
        cvss_score=8.0,
        exploit_available=False,
        skill_level=None,
        user_interaction=UserInteraction.NOT_REQUIRED,
        privileges_required=PrivilegesRequired.NOT_REQUIRED,
        attack_vector=None,
        erf=EnvironmentalRiskFactor.HIGH,
    )
    result = aggregate_vulnerability_score(input_data)
    assert result.score == 61.8
    assert result.is_provisional is False
    assert result.missing_parameters == []
    assert result.breakdown["skill_level_point"] == 0
    assert result.breakdown["attack_vector_point"] == 0


def test_aggregate_exploit_availability_none():
    input_data = VulnerabilityScoreInput(
        cvss_score=8.0,
        exploit_available=None,
        skill_level=ExploitSkillLevel.NOVICE,
        user_interaction=UserInteraction.NOT_REQUIRED,
        privileges_required=PrivilegesRequired.NOT_REQUIRED,
        attack_vector=ExploitAttackVector.NETWORK,
        erf=EnvironmentalRiskFactor.HIGH,
    )
    result = aggregate_vulnerability_score(input_data)
    assert result.score is None
    assert result.is_provisional is True
    assert result.missing_parameters == ["exploit_available"]
    assert result.breakdown["exploit_availability_point"] is None
    assert result.breakdown["cvss_score_point"] is None
    assert result.breakdown["skill_level_point"] is None
    assert result.breakdown["attack_vector_point"] is None


def test_aggregate_exploit_true_skill_unknown():
    input_data = VulnerabilityScoreInput(
        cvss_score=8.0,
        exploit_available=True,
        skill_level=ExploitSkillLevel.UNKNOWN,
        user_interaction=UserInteraction.NOT_REQUIRED,
        privileges_required=PrivilegesRequired.NOT_REQUIRED,
        attack_vector=ExploitAttackVector.NETWORK,
        erf=EnvironmentalRiskFactor.HIGH,
    )
    result = aggregate_vulnerability_score(input_data)
    assert result.score == 77.8
    assert result.is_provisional is True
    assert result.missing_parameters == ["skill_level"]
    assert result.breakdown["skill_level_point"] is None

def test_valid_score_input():
    data = VulnerabilityScoreInput(
        cvss_score=8.5,
        exploit_available=True,
        skill_level=ExploitSkillLevel.NOVICE,
        user_interaction=UserInteraction.NOT_REQUIRED,
        privileges_required=PrivilegesRequired.NOT_REQUIRED,
        attack_vector=ExploitAttackVector.NETWORK,
        erf=EnvironmentalRiskFactor.HIGH
    )

    assert validate_score_input(data) is None

def test_none_and_unknown_values_are_valid():
    data = VulnerabilityScoreInput(
        cvss_score=None,
        exploit_available=None,
        skill_level=ExploitSkillLevel.UNKNOWN,
        user_interaction=None,
        privileges_required=PrivilegesRequired.UNKNOWN,
        attack_vector=None,
        erf=EnvironmentalRiskFactor.UNKNOWN
    )

    assert validate_score_input(data) is None

@pytest.mark.parametrize("cvss_score", [-1, 10.1])
def test_invalid_cvss_range(cvss_score):
    data = VulnerabilityScoreInput(
        cvss_score=cvss_score,
        exploit_available=True,
        skill_level=ExploitSkillLevel.NOVICE,
        user_interaction=UserInteraction.NOT_REQUIRED,
        privileges_required=PrivilegesRequired.NOT_REQUIRED,
        attack_vector=ExploitAttackVector.NETWORK,
        erf=EnvironmentalRiskFactor.HIGH
    )

    with pytest.raises(ValueError):
        validate_score_input(data)

@pytest.mark.parametrize("cvss_score", ["8.5", True, False])
def test_invalid_cvss_type(cvss_score):
    data = VulnerabilityScoreInput(
        cvss_score=cvss_score,
        exploit_available=True,
        skill_level=ExploitSkillLevel.NOVICE,
        user_interaction=UserInteraction.NOT_REQUIRED,
        privileges_required=PrivilegesRequired.NOT_REQUIRED,
        attack_vector=ExploitAttackVector.NETWORK,
        erf=EnvironmentalRiskFactor.HIGH
    )

    with pytest.raises(TypeError):
        validate_score_input(data)

@pytest.mark.parametrize("value", ["yes", 1, 0, "true"])
def test_invalid_exploit_availability(value):
    data = VulnerabilityScoreInput(
        cvss_score=8.5,
        exploit_available=value,
        skill_level=ExploitSkillLevel.NOVICE,
        user_interaction=UserInteraction.NOT_REQUIRED,
        privileges_required=PrivilegesRequired.NOT_REQUIRED,
        attack_vector=ExploitAttackVector.NETWORK,
        erf=EnvironmentalRiskFactor.HIGH
    )

    with pytest.raises(TypeError):
        validate_score_input(data)

def test_invalid_skill_level_type():
    data = VulnerabilityScoreInput(
        cvss_score=8.5,
        exploit_available=True,
        skill_level="novice",
        user_interaction=UserInteraction.NOT_REQUIRED,
        privileges_required=PrivilegesRequired.NOT_REQUIRED,
        attack_vector=ExploitAttackVector.NETWORK,
        erf=EnvironmentalRiskFactor.HIGH
    )

    with pytest.raises(TypeError):
        validate_score_input(data)

@pytest.mark.parametrize(
    "field_name, invalid_value",
    [
        ("skill_level", "novice"),
        ("user_interaction", "required"),
        ("privileges_required", "required"),
        ("attack_vector", "network"),
        ("erf", "high"),
    ]
)
def test_invalid_enum_field_types(field_name, invalid_value):
    values = {
        "cvss_score": 8.5,
        "exploit_available": True,
        "skill_level": ExploitSkillLevel.NOVICE,
        "user_interaction": UserInteraction.NOT_REQUIRED,
        "privileges_required": PrivilegesRequired.NOT_REQUIRED,
        "attack_vector": ExploitAttackVector.NETWORK,
        "erf": EnvironmentalRiskFactor.HIGH
    }

    values[field_name] = invalid_value

    data = VulnerabilityScoreInput(**values)

    with pytest.raises(TypeError):
        validate_score_input(data)

def test_invalid_input_object():
    with pytest.raises(TypeError):
        validate_score_input({"cvss_score": 8.5})