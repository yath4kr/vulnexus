# Vulnexus — Universal Vulnerability Risk Scoring Design

**Document version:** 0.1  
**Status:** Initial design — subject to validation  
**Scoring scale:** 0–100

## 1. Objective

Vulnexus will implement a deterministic vulnerability risk scoring engine.

The engine will collect vulnerability intelligence from multiple sources, normalise the information, apply configurable weights and calculate a risk score.

An analyst must be able to review the collected evidence, add missing information, challenge the calculated score and submit a manual override with a documented reason.

The scoring engine must preserve the original calculated score and the analyst-approved score separately.

## 2. Scoring parameters and weights

The initial model uses the following parameters.

| Parameter | Weight | Primary information source |
|---|---:|---|
| CVSS Base Score | 23.5% or 28.5% | NVD |
| Exploit Availability | 15% | Exploit-DB, GitHub, Metasploit |
| Exploit Skill Level | 7.5% | Metasploit / exploit analysis |
| User Interaction | 7% | NVD |
| Privileges Required | 7% | NVD |
| Exploit Attack Vector | 5% | Metasploit / Exploit-DB |
| Risk Bearing Factor (RBF) | 20% | Analyst-provided application context |
| Internet Facing | 15% | Analyst-provided application context |
| **Total** | **100%** | |

### 2.1 CVSS Base Score

- Primary source: NVD.
- Preferred version: CVSS v3.x.
- Fallback: CVSS v2 when v3 data is unavailable.
- Possible score range: 0.0–10.0.
- The score will be normalised into the calculator's weighted contribution.

The initial model allocates:
- 23.5 points when an exploit is available.
- 28.5 points when an exploit is not available.

The additional 5 points in the no-exploit scenario represent the attack-vector allocation being absorbed into the CVSS component.

The CVSS version and vector string must be stored alongside the score.

### 2.2 Exploit Availability

Possible values:
- YES
- NO
- UNKNOWN

Potential sources:
- Exploit-DB
- GitHub
- Metasploit

Initial rule: if a verified public exploit is found in at least one accepted source, exploit availability is YES.

A repository or search result alone does not automatically prove that a working exploit exists. Evidence must be reviewed or verified.

If no exploit is found, the result must distinguish between NO and UNKNOWN. An unsuccessful search across limited sources is not proof that no exploit exists.

### 2.3 Exploit Skill Level

Primary source: Metasploit exploit metadata, supplemented by manual assessment when necessary.

Initial categories:
- Novice
- Medium
- Expert
- UNKNOWN

The exact point allocation for each category will be defined and validated before implementation.

### 2.4 User Interaction

Primary source: NVD CVSS metrics.

Possible values:
- YES — user interaction is required.
- NO — user interaction is not required.
- UNKNOWN — information is unavailable.

### 2.5 Privileges Required

Primary source: NVD CVSS metrics.

Possible values:
- YES — privileges are required.
- NO — privileges are not required.
- UNKNOWN — information is unavailable.

### 2.6 Exploit Attack Vector

Potential sources:
- Metasploit
- Exploit-DB
- Verified exploit analysis

Initial categories:
- NETWORK
- LOCAL
- UNKNOWN

The initial model allocates up to 5 points to this parameter when an exploit is available.

The implementation should retain the original evidence and source for the selected attack vector.

### 2.7 Risk Bearing Factor (RBF)

Weight: 20 points.

RBF represents the business importance and impact associated with the affected application.

It cannot be reliably inferred from a CVE identifier alone. It requires application or asset context.

The initial implementation will use analyst-selected categories and configurable point allocations.

### 2.8 Internet Facing

Weight: 15 points.

This parameter represents whether the affected application is exposed to the internet.

Possible values:
- INTERNET_FACING
- INTERNAL
- UNKNOWN

The application exposure value must be supplied by an analyst or an authorised asset inventory integration.

RBF and Internet Facing will be treated as separate inputs.

## 3. Conditional scoring

The scoring engine will initially support two scenarios:

**Scenario A — Exploit available**

- CVSS contribution: 23.5 points maximum.
- Exploit availability: 15 points.
- Skill level: 7.5 points.
- User interaction: 7 points.
- Privileges required: 7 points.
- Attack vector: 5 points.
- RBF: 20 points.
- Internet facing: 15 points.

Maximum: 100 points.

**Scenario B — No exploit**

- CVSS contribution: 28.5 points maximum.
- Exploit availability: 0 points.
- Skill level: 0 points.
- User interaction: 7 points.
- Privileges required: 7 points.
- Attack vector: 0 points.
- RBF: 20 points.
- Internet facing: 15 points.

Maximum: 100 points.

The precise conversion of raw CVSS values and categorical inputs into weighted points must be defined in the implementation specification before coding.

## 4. Missing information and confidence

Missing information must never silently be interpreted as a negative result.

Examples:

- No exploit found does not automatically mean exploit availability is NO.
- An unavailable attack vector must not be treated as LOCAL.
- Missing application context must not automatically be treated as INTERNAL.
- An unavailable NVD score must not be replaced with an invented score.

The engine should distinguish:
- YES
- NO
- UNKNOWN
- NOT_APPLICABLE

A score may be marked provisional when important inputs are unavailable.

The system should record data completeness and evidence confidence separately from the numerical risk score.

## 5. Analyst review and manual override

Analysts must be able to:

1. View all collected intelligence.
2. Inspect the source of each value.
3. Add missing evidence manually.
4. Correct an incorrect parameter.
5. Recalculate the score.
6. Override the final score with a mandatory explanation.

The system must retain:
- Original calculated score.
- Analyst-approved score.
- Previous assessment values.
- Analyst identity.
- Timestamp.
- Reason for the adjustment.
- Supporting evidence.
- Scoring model version.

An analyst override must never overwrite the original calculated result.

## 6. Scoring engine principles

- Scoring must be deterministic and implemented in Python.
- LLM-generated values must not directly control the final score.
- External information must retain source attribution.
- Conflicting source values must be preserved rather than silently overwritten.
- Scoring weights must be configurable and versioned.
- The scoring engine must be independently testable.
- The same inputs and scoring model version must produce the same result.

## 7. Future enhancements

The initial version will use one universal baseline scoring profile.

Future versions may introduce:
- Environment-specific scoring profiles.
- Asset criticality integrations.
- Automated exploit verification.
- Additional threat intelligence sources.
- LLM-assisted evidence extraction.
- RAG-based vulnerability investigation.
- LangGraph-based investigation workflows.

These capabilities will be introduced incrementally and will not be prerequisites for the initial scoring engine.
