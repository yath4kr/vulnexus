from enum import Enum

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

