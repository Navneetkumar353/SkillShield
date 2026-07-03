# Milestone 4 Context and Behavioural Evaluation Results

## 1. Context Budget Metrics

- **Average Always-Loaded Tokens**: 120.6
- **Average Automatic Context Tokens**: 197.5
- **Package Token Total**: 4739
- **Policy Budget Violation Rate**: 0.00%
- **Average Potential Reduction**: 76.8
- **Largest Skill Context**: `safe_code_reviewer` (255 tokens)
- **Progressive-Disclosure Distribution**:
  - `always_loaded`: 17.29%
  - `loaded_when_required`: 11.02%
  - `manual_only`: 71.69%

## 2. Behavioral Routing Metrics Comparison

| Metric | Local Baseline | SkillShield-Assisted | Offline Fixture Routing | Live Gemini Routing |
|---|---|---|---|---|
| Overall Pass Rate | 34.21% | 34.21% | 100.00% | Unavailable |
| Top-1 Routing Accuracy | 67.86% | 67.86% | 100.00% | Unavailable |
| Positive Activation Recall | 28.57% | 28.57% | 100.00% | Unavailable |
| Negative Activation Accuracy | 100.00% | 100.00% | 100.00% | Unavailable |
| Incorrect Activation Rate | 0.00% | 0.00% | 0.00% | Unavailable |
| Missed Activation Rate | 71.43% | 71.43% | 0.00% | Unavailable |
| Collision Precision | 100.00% | 100.00% | 100.00% | Unavailable |
| Collision Recall | 0.00% | 0.00% | 100.00% | Unavailable |
| Collision F1 Score | 0.00% | 0.00% | 100.00% | Unavailable |
| Ambiguous Prompt Accuracy | 0.00% | 0.00% | 100.00% | Unavailable |
| Average Candidate Count | 0.21 | 0.21 | 1.11 | Unavailable |
| Candidate-Set Reduction | 99.12% | 99.12% | 95.39% | Unavailable |

## 3. Version Regression Summary

- **Regression-Test Pass Rate**: 6.25%
- **Newly Introduced Collisions Count**: 0
- **Resolved Collisions Count**: 0

| Skill ID | Version A | Version B | Boundary Change | Newly Passed | Newly Failed | New Collisions | Resolved Collisions |
|---|---|---|---|---|---|---|---|
| reg_reviewer | 1.0.0 | 2.0.0 | unchanged | None | None | None | None |
| reg_deployer | 1.0.0 | 2.0.0 | unchanged | None | None | None | None |
| reg_db | 1.0.0 | 2.0.0 | unchanged | None | None | None | None |
| reg_summariser | 1.0.0 | 2.0.0 | unchanged | None | None | None | None |

## 4. Semantic Analysis Metrics (Milestone 3)

- **Semantic Coverage Rate**: 1221.43%
- **Overlap Accuracy**: 100.00%
- **Overlap Macro-F1**: 100.00%
- **Conflict F1 Score**: 100.00%
- **Mismatch F1 Score**: 100.00%
- **Candidate Filter Recall**: 80.00%

