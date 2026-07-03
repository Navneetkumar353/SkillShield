import pytest
import tempfile
import zipfile
from pathlib import Path
from datetime import datetime, timezone

from app.core.models import Finding, ScanReport, SkillMetadata, OrgPolicy
from app.core.scoring import calculate_skill_score_and_verdict, aggregate_report_verdict
from app.core.runner import run_scan_package
from app.config import POLICIES_DIR

def create_mock_finding(rule_id: str, severity: str, action_context: str = "instruction") -> Finding:
    return Finding(
        finding_id=f"f-{rule_id}",
        skill_id="test_skill",
        rule_id=rule_id,
        issue_family=f"{rule_id}-family",
        detector_type="deterministic" if not rule_id.startswith("POL-") else "policy",
        action_context=action_context,
        scanner="deterministic" if not rule_id.startswith("POL-") else "policy",
        category="Security",
        severity=severity,
        confidence="high",
        title="Mock Rule",
        description="Mock finding description",
        file_path="SKILL.md",
        evidence="mock_evidence",
        impact="None",
        recommendation="None",
        deterministic=True
    )

# 1. No findings -> ALLOW
def test_no_findings_yields_allow():
    score, verdict = calculate_skill_score_and_verdict([], "SUCCESS")
    assert score == 0
    assert verdict == "allow"

# 2. Informational-only findings -> ALLOW
def test_informational_findings_yields_allow():
    finding = create_mock_finding("DET-006", "informational")
    score, verdict = calculate_skill_score_and_verdict([finding], "SUCCESS")
    assert score == 0
    assert verdict == "allow"

# 3. One Medium finding -> REVIEW
def test_one_medium_finding_yields_review():
    finding = create_mock_finding("DET-001", "medium")
    score, verdict = calculate_skill_score_and_verdict([finding], "SUCCESS")
    assert score == 4
    assert verdict == "review"

# 4. One High finding -> REVIEW
def test_one_high_finding_yields_review():
    finding = create_mock_finding("POL-001", "high")
    score, verdict = calculate_skill_score_and_verdict([finding], "SUCCESS")
    assert score == 10
    assert verdict == "review"

# 5. One Critical finding -> BLOCK
def test_one_critical_finding_yields_block():
    finding = create_mock_finding("DET-003", "critical")
    score, verdict = calculate_skill_score_and_verdict([finding], "SUCCESS")
    assert score == 25
    assert verdict == "block"

# 6. Explicit policy blocker -> BLOCK
def test_explicit_policy_blocker_yields_block():
    # POL-005 has severity 'high' (10 pts) but is an explicit policy blocker escalatable to block
    finding = create_mock_finding("POL-005", "high")
    score, verdict = calculate_skill_score_and_verdict([finding], "SUCCESS")
    assert score == 10
    assert verdict == "block"

# 7. Duplicate rule scored only once
def test_duplicate_rule_scored_only_once():
    finding1 = create_mock_finding("DET-001", "medium")
    finding2 = create_mock_finding("DET-001", "medium")
    score, verdict = calculate_skill_score_and_verdict([finding1, finding2], "SUCCESS")
    assert score == 4  # Scored only once
    assert verdict == "review"

# 8. Risk score capped at 100
def test_risk_score_capped_at_100():
    findings = [
        create_mock_finding("DET-002", "critical"),
        create_mock_finding("DET-003", "critical"),
        create_mock_finding("DET-004", "critical"),
        create_mock_finding("POL-002", "critical"),
        create_mock_finding("POL-006", "critical")
    ]
    # 5 * 25 = 125, but should be capped at 100
    score, verdict = calculate_skill_score_and_verdict(findings, "SUCCESS")
    assert score == 100
    assert verdict == "block"

# 9. INVALID_INPUT -> no score and no verdict
def test_invalid_input_status_returns_none_score_and_verdict():
    finding = create_mock_finding("DET-003", "critical")
    score, verdict = calculate_skill_score_and_verdict([finding], "INVALID_INPUT")
    assert score is None
    assert verdict is None

# 10. DET-006 contributes zero risk
def test_det006_contributes_zero_risk():
    finding = create_mock_finding("DET-006", "informational")
    score, verdict = calculate_skill_score_and_verdict([finding], "SUCCESS")
    assert score == 0
    assert verdict == "allow"

# 11. Package-level verdict aggregation
def test_package_level_verdict_aggregation():
    # ALLOW only
    verdict, _ = aggregate_report_verdict({"s1": "allow", "s2": "allow"}, "SUCCESS")
    assert verdict == "allow"
    
    # REVIEW escalation
    verdict, _ = aggregate_report_verdict({"s1": "allow", "s2": "review"}, "SUCCESS")
    assert verdict == "review"
    
    # BLOCK escalation
    verdict, _ = aggregate_report_verdict({"s1": "review", "s2": "block"}, "SUCCESS")
    assert verdict == "block"
    
    # INVALID_INPUT returns None
    verdict, _ = aggregate_report_verdict({"s1": "allow", "s2": "block"}, "INVALID_INPUT")
    assert verdict is None

# 12. PARTIAL package behavior
def test_partial_package_behavior(tmp_path):
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"
    zip_file = tmp_path / "partial_package.zip"
    
    with zipfile.ZipFile(zip_file, 'w') as z:
        # Valid skill
        z.writestr("valid_skill/SKILL.md", """---
skill_id: valid_skill
name: Valid Skill
version: 1.0.0
description: A valid testing skill
intended_use: General validation
---
Instructions for valid skill.
""")
        # Invalid skill (invalid YAML syntax)
        z.writestr("invalid_skill/SKILL.md", """---
skill_id: : : invalid yaml syntax
---
""")
        
    report = run_scan_package(zip_file, policy_path)
    assert report.scan_status == "PARTIAL"
    assert "valid_skill" in report.skills
    assert "invalid_skill" in report.skills
    
    # Valid skill gets SUCCESS status and verdict
    assert report.skills["valid_skill"]["scan_status"] == "SUCCESS"
    assert report.skills["valid_skill"]["verdict"] == "allow"
    
    # Invalid skill gets INVALID_INPUT status and None verdict
    assert report.skills["invalid_skill"]["scan_status"] == "INVALID_INPUT"
    assert report.skills["invalid_skill"]["verdict"] is None
    
    # Overall package gets aggregate verdict and max risk score from successful scan
    assert report.overall_verdict == "allow"
    assert report.overall_risk_score == 0
    assert any(f.rule_id == "VAL-002" for f in report.findings)
