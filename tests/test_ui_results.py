import io
import os
import sys
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

from app.core.models import ScanReport
from app.ui.components.cards import (
    normalize_scan_status,
    resolve_security_verdict,
    resolve_display_risk_score,
    derive_finding_blocking_state,
    summarize_scan_report,
    normalize_findings,
    filter_findings,
    sort_findings,
    prepare_display_text
)

# 1. Scan Status Normalization Tests
def test_normalize_scan_status():
    assert normalize_scan_status("success") == "SUCCESS"
    assert normalize_scan_status("SUCCESS") == "SUCCESS"
    assert normalize_scan_status("partial") == "PARTIAL"
    assert normalize_scan_status("invalid_input") == "INVALID_INPUT"
    assert normalize_scan_status("error") == "ERROR"
    assert normalize_scan_status("scanning") == "SCANNING"
    assert normalize_scan_status("validating") == "VALIDATING"
    assert normalize_scan_status("idle") == "IDLE"
    assert normalize_scan_status(None) == "UNKNOWN"
    assert normalize_scan_status("some_weird_status") == "UNKNOWN"
    assert normalize_scan_status(123) == "UNKNOWN"

# 2. Verdict Resolution Hardening Tests
def test_resolve_security_verdict():
    # Precedence: final_verdict over overall_verdict
    report = {"final_verdict": "ALLOW", "overall_verdict": "BLOCK"}
    assert resolve_security_verdict(report) == "allow"
    
    report = {"overall_verdict": "review"}
    assert resolve_security_verdict(report) == "review"
    
    report = {"final_verdict": None, "overall_verdict": "block"}
    assert resolve_security_verdict(report) == "block"
    
    # Invalid values
    assert resolve_security_verdict({"final_verdict": "UNKNOWN"}) is None
    assert resolve_security_verdict({"overall_verdict": "allow_alias"}) is None
    assert resolve_security_verdict(None) is None
    assert resolve_security_verdict({}) is None
    assert resolve_security_verdict("not_a_dict") is None

# 3. Risk Score Resolution Hardening Tests
def test_resolve_display_risk_score():
    # Precedence: overall over deterministic
    assert resolve_display_risk_score({"overall_risk_score": 75, "deterministic_risk_score": 50}) == 75
    assert resolve_display_risk_score({"deterministic_risk_score": 42}) == 42
    
    # Bounds check [0, 100]
    assert resolve_display_risk_score({"overall_risk_score": 100}) == 100
    assert resolve_display_risk_score({"overall_risk_score": 0}) == 0
    assert resolve_display_risk_score({"overall_risk_score": -10}) is None
    assert resolve_display_risk_score({"overall_risk_score": 101}) is None
    
    # Type checks
    assert resolve_display_risk_score({"overall_risk_score": True}) is None  # Rejects booleans
    assert resolve_display_risk_score({"overall_risk_score": "50"}) == 50
    assert resolve_display_risk_score({"overall_risk_score": "50.5"}) is None
    assert resolve_display_risk_score({"overall_risk_score": "invalid"}) is None
    assert resolve_display_risk_score({"overall_risk_score": []}) is None

# 4. Blocking Rule Integration & Regression Tests
def test_blocking_rules():
    # Critical severity finding is blocking
    f_crit = {
        "detector_type": "deterministic",
        "action_context": "script",
        "severity": "critical",
        "rule_id": "DET-001"
    }
    block_crit = derive_finding_blocking_state(f_crit)
    assert block_crit["blocking_state"] == "blocking"
    assert block_crit["blocking_basis"] == "Critical Severity"
    
    # Blocker rule IDs are blocking (e.g. POL-002)
    f_pol = {
        "detector_type": "policy",
        "action_context": "metadata",
        "severity": "high",
        "rule_id": "POL-002"
    }
    block_pol = derive_finding_blocking_state(f_pol)
    assert block_pol["blocking_state"] == "blocking"
    assert "Policy Blocker Rule" in block_pol["blocking_basis"]
    
    # Semantic findings are non-blocking
    f_sem = {
        "detector_type": "semantic",
        "action_context": "metadata",
        "severity": "critical",
        "rule_id": "SEM-001"
    }
    block_sem = derive_finding_blocking_state(f_sem)
    assert block_sem["blocking_state"] == "non_blocking"
    
    # Inactive contexts are non-blocking
    f_example = {
        "detector_type": "deterministic",
        "action_context": "example",
        "severity": "critical",
        "rule_id": "DET-001"
    }
    block_ex = derive_finding_blocking_state(f_example)
    assert block_ex["blocking_state"] == "non_blocking"
    
    # Missing fields yield unknown
    f_missing = {
        "detector_type": "deterministic",
        "action_context": "script",
        "severity": "critical"
    }
    block_missing = derive_finding_blocking_state(f_missing)
    assert block_missing["blocking_state"] == "unknown"

# 5. Summary Metrics Test
def test_summarize_scan_report():
    report = {
        "overall_risk_score": 45,
        "findings": [
            {"detector_type": "deterministic", "action_context": "script", "severity": "critical", "rule_id": "DET-001"},
            {"detector_type": "semantic", "action_context": "metadata", "severity": "high", "rule_id": "SEM-001"},
            {"detector_type": "policy", "action_context": "metadata", "severity": "medium", "rule_id": "POL-001"}
        ],
        "skills": {"skill_a": {}, "skill_b": {}},
        "package_context_analysis": {
            "package_automatic_context_tokens": 15000,
            "package_policy_limit": 50000
        }
    }
    summary = summarize_scan_report(report)
    assert summary["risk_score"] == 45
    assert summary["total_findings"] == 3
    assert summary["critical_count"] == 1
    assert summary["high_count"] == 1
    assert summary["medium_count"] == 1
    assert summary["blocking_count"] == 1
    assert summary["skills_count"] == 2
    assert summary["package_tokens"] == 15000

# 6. Sorting and Filtering Tests
def test_sorting_and_filtering():
    findings = [
        {"finding_id": "1", "skill_id": "skill_b", "rule_id": "DET-002", "detector_type": "deterministic", "action_context": "script", "severity": "medium"},
        {"finding_id": "2", "skill_id": "skill_a", "rule_id": "DET-001", "detector_type": "deterministic", "action_context": "script", "severity": "critical"},
        {"finding_id": "3", "skill_id": "skill_c", "rule_id": "SEM-001", "detector_type": "semantic", "action_context": "metadata", "severity": "high"}
    ]
    
    normalized = normalize_findings({"findings": findings})
    
    # Filter by blocking state
    blocking_only = filter_findings(normalized, blocking_state="blocking")
    assert len(blocking_only) == 1
    assert blocking_only[0]["finding_id"] == "2"
    
    # Filter by search query (case-insensitive)
    search_res = filter_findings(normalized, search_query="SKill_B")
    assert len(search_res) == 1
    assert search_res[0]["finding_id"] == "1"
    
    # Deterministic sorting
    sorted_res = sort_findings(normalized)
    assert sorted_res[0]["finding_id"] == "2"  # Blocking first
    assert sorted_res[1]["finding_id"] == "3"  # High severity next
    assert sorted_res[2]["finding_id"] == "1"  # Medium severity last

# 7. Privacy Redaction & Truncation
def test_secret_redaction_before_truncation():
    # Long text with credential near truncation boundary
    secret_part = "secret=abcdefghijklmnop"
    filler = "A" * 480
    raw_text = filler + " " + secret_part + " BBBBB"
    
    # Sanitize and check that secret was redacted before truncation
    clean_text = prepare_display_text(raw_text, limit=500)
    assert "abcdef" not in clean_text
    assert "[REDACTED]" in clean_text
    assert "[TRUNCATED]" in clean_text

def test_absolute_path_redaction():
    win_path = "C:\\Users\\admin\\AppData\\Local\\Temp\\tmp123abc\\SKILL.md"
    posix_path = "/tmp/tmpabc123/SKILL.md"
    
    assert "[TEMP_DIR]" in prepare_display_text(win_path)
    assert "[TEMP_DIR]" in prepare_display_text(posix_path)

# 8. Mutations Guard
def test_mutations_guard():
    report = {"overall_risk_score": 10, "findings": [{"severity": "low"}]}
    report_copy = dict(report)
    
    summarize_scan_report(report)
    assert report == report_copy

# 9. Isolation Audits
def test_isolation():
    # Ensure no file access, Gemini or scanner API calls
    with patch("builtins.open") as mock_open, \
         patch("urllib.request.urlopen") as mock_url:
         
        res = normalize_scan_status("success")
        assert res == "SUCCESS"
        assert not mock_open.called
        assert not mock_url.called
