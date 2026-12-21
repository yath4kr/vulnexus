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


if __name__ == "__main__":
    test_cases = [[10, 23.5], [8, 23.5], [5, 28.5], [0, 28.5], [11, 23.5]]
    for it in test_cases:
        print(f"{it[0]} => {it[1]} => {calculate_cvss_points(it[0], it[1])}")   