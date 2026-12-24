from enum import Enum
from dataclasses import dataclass, fields
import math

class ExploitSkillLevel(Enum):
    NOVICE = "novice"
    MEDIUM = "medium"
    EXPERT = "expert"
    UNKNOWN = "unknown"

class UserInteraction(Enum):
    REQUIRED = "required"
    NOT_REQUIRED = "not_required"
    UNKNOWN = "unknown"


class PrivilegesRequired(Enum):
    REQUIRED = "required"
    NOT_REQUIRED = "not_required"
    UNKNOWN = "unknown"

class ExploitAttackVector(Enum):
    NETWORK = "network"
    LOCAL = "local"
    UNKNOWN = "unknown"

class EnvironmentalRiskFactor(Enum):
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"

@dataclass
class VulnerabilityScoreInput:
    cvss_score: float | None 
    exploit_available : bool | None
    skill_level : ExploitSkillLevel | None
    user_interaction : UserInteraction | None
    privileges_required : PrivilegesRequired | None
    attack_vector : ExploitAttackVector | None
    erf : EnvironmentalRiskFactor | None

@dataclass
class VulnerabilityScoreOutput:
    score: float | None
    is_provisional: bool
    missing_parameters: list[str]
    breakdown: dict[str, float | None]
    model_version: str

ERF_MAP = {
    EnvironmentalRiskFactor.LOW: 5,
    EnvironmentalRiskFactor.MODERATE: 12,
    EnvironmentalRiskFactor.HIGH: 25,
    EnvironmentalRiskFactor.CRITICAL: 35
}

SKILL_LEVEL_MAP = {
    ExploitSkillLevel.NOVICE : 7.5,
    ExploitSkillLevel.MEDIUM : 5,
    ExploitSkillLevel.EXPERT : 2.5,
}

USER_INTERACTION_MAP = {UserInteraction.REQUIRED: 0, UserInteraction.NOT_REQUIRED: 7}
PRIVILEGES_REQUIRED_MAP = {PrivilegesRequired.REQUIRED: 0, PrivilegesRequired.NOT_REQUIRED: 7}
ATTACK_VECTOR_MAP = {ExploitAttackVector.NETWORK : 5, ExploitAttackVector.LOCAL: 0}


def calculate_cvss_points(cvss_score, weight):
    if isinstance(cvss_score, bool) or isinstance(weight, bool):
        raise TypeError("cvss score should only be number")
    if not isinstance(cvss_score, (int, float)):
        raise TypeError("cvss_score should be a number")
    if not isinstance(weight, (int, float)):
        raise TypeError("Weight should be a number")
    if cvss_score > 10 or cvss_score < 0:
        raise ValueError("cvss_score should be in range of 0 to 10")
    if weight < 0:
        raise ValueError("Weight should not be smaller than 0")
    if not math.isfinite(cvss_score) or not math.isfinite(weight):
        raise ValueError("CVSS score and weight must be finite")
    cvss_points = ((cvss_score / 10) * weight)
    return round(cvss_points, 2)

def calculate_exploit_points(exploit_available):
    if exploit_available is None:
        raise ValueError("Information not available")
    if not isinstance(exploit_available, bool):
        raise TypeError("exploit_available must be boolean value")
    if(exploit_available):
        return 15
    else:
        return 0

def calculate_exploit_skill_level(skill_level):
    if not isinstance(skill_level, ExploitSkillLevel):
        raise TypeError("skill_level must be an ExploitSkillLevel")
    if skill_level == ExploitSkillLevel.UNKNOWN:
        raise ValueError("Exploit skill level is unknown")
    return SKILL_LEVEL_MAP[skill_level]

def calculate_user_interaction_points(user_interaction):
    if not isinstance(user_interaction, UserInteraction):
        raise TypeError("Invalid Type")
    if user_interaction == UserInteraction.UNKNOWN:
        raise ValueError('UI is unknown')
    return USER_INTERACTION_MAP[user_interaction]

def calculate_privileges_required_points(privileges_required):
    if not isinstance(privileges_required, PrivilegesRequired):
        raise TypeError("Invalid Type")
    if privileges_required == PrivilegesRequired.UNKNOWN:
        raise ValueError('PR is unknown')
    return PRIVILEGES_REQUIRED_MAP[privileges_required]

def calculate_attack_vector_points(attack_vector):
    if not isinstance(attack_vector, ExploitAttackVector):
        raise TypeError("Invalid Value")
    if attack_vector == ExploitAttackVector.UNKNOWN:
        raise ValueError("AV is unknown")
    return ATTACK_VECTOR_MAP[attack_vector]

def calculate_erf_points(erf):
    if not isinstance(erf, EnvironmentalRiskFactor):
        raise TypeError("Invalid ERF Value")
    if erf == EnvironmentalRiskFactor.UNKNOWN:
        raise ValueError("Unknown ERF")
    return ERF_MAP[erf]

def calculate_cvss_component(input_data):
    if input_data.cvss_score is None or input_data.exploit_available is None:
        return None
    if input_data.exploit_available :
        return calculate_cvss_points(input_data.cvss_score, 23.5)
    else:
        return calculate_cvss_points(input_data.cvss_score, 28.5)

def is_missing(value):
    if value is None:
        return True

    if isinstance(value, Enum) and value.value == "unknown":
        return True

    return False

def safe_calculate(func, val):
    if is_missing(val):
        return None
    else:
        return func(val)

def calculate_exploit_dependent_component(
    exploit_available,
    value,
    calculation_function
):
    if exploit_available is None:
        return None

    if not isinstance(exploit_available, bool):
        raise TypeError("Value must be boolean or None")

    if exploit_available is False:
        return 0

    return safe_calculate(calculation_function, value)

def calculate_vulnerability_score(input_data):
    output_data = {
        "cvss_score_point" : calculate_cvss_component(input_data),
        "exploit_availability_point" : safe_calculate(calculate_exploit_points,input_data.exploit_available),
        "skill_level_point" : calculate_exploit_dependent_component(input_data.exploit_available, input_data.skill_level, calculate_exploit_skill_level),
        "user_interaction_point" : safe_calculate(calculate_user_interaction_points, input_data.user_interaction),
        "privileges_required_point" : safe_calculate(calculate_privileges_required_points,input_data.privileges_required),
        "attack_vector_point" : calculate_exploit_dependent_component(input_data.exploit_available, input_data.attack_vector, calculate_attack_vector_points),
        "erf_point" : safe_calculate(calculate_erf_points,input_data.erf)
    }
    return output_data


def identify_missing_parameters(input_data):
    ea = input_data.exploit_available
    missing = []

    for field in fields(input_data):
        param = field.name
        value = getattr(input_data, param)

        if param in ("skill_level", "attack_vector"):
            if is_missing(ea) or ea is False:
                continue

        if is_missing(value):
            missing.append(param)

    return missing

def validate_score_input(input_data):
    # Validate input object
    if not isinstance(input_data, VulnerabilityScoreInput):
        raise TypeError("Expected VulnerabilityScoreInput")

    # Validate CVSS score
    if isinstance(input_data.cvss_score, bool):
        raise TypeError("cvss_score must be a number, not a boolean")

    if input_data.cvss_score is not None:
        if not isinstance(input_data.cvss_score, (int, float)):
            raise TypeError("cvss_score must be an integer or float")

        if not 0 <= input_data.cvss_score <= 10:
            raise ValueError("cvss_score must be between 0 and 10")

        if not math.isfinite(input_data.cvss_score):
            raise ValueError("cvss_score must be finite")

    if input_data.exploit_available is not None:
        if not isinstance(input_data.exploit_available, bool):
            raise TypeError("exploit_available must be a boolean or None")

    enum_fields = {
        "skill_level": ExploitSkillLevel,
        "user_interaction": UserInteraction,
        "privileges_required": PrivilegesRequired,
        "attack_vector": ExploitAttackVector,
        "erf": EnvironmentalRiskFactor
    }

    for field_name, expected_enum in enum_fields.items():
        value = getattr(input_data, field_name)

        if value is not None and not isinstance(value, expected_enum):
            raise TypeError(
                f"{field_name} must be an instance of {expected_enum.__name__} or None"
            )

def aggregate_vulnerability_score(input_data):
    validate_score_input(input_data)
    total_score = 0
    data = calculate_vulnerability_score(input_data)
    lst = identify_missing_parameters(input_data)
    exploit_unknown = input_data.exploit_available is None
    for value in data.values():
        if value is not None:
            total_score += value
    total_score = round(total_score, 2)
    output_data = VulnerabilityScoreOutput(
        score = None if exploit_unknown else total_score,
        is_provisional = len(lst) != 0,
        missing_parameters = lst,
        breakdown = data,
        model_version = "1.0.1"
    )
    return output_data


