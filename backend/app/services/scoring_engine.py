def calculate_cvss_points(cvss_score, weight):
    if not isinstance(cvss_score, (int, float)):
        raise TypeError("cvss_score should be a number")
    if not isinstance(weight, (int, float)):
        raise TypeError("Weight should be a number")
    if cvss_score > 10 or cvss_score < 0:
        raise ValueError("cvss_scrore should be in range of 0 to 10")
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