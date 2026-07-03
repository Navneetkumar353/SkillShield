import os
import pytest
import hashlib
import json
import io
import zipfile
from unittest.mock import MagicMock, patch
from pathlib import Path

from app.core.provider_runtime import ProviderCallBudget, execute_gemini_request
from app.ui.state import compute_scan_sig, get_initial_provider_status, check_sig_invalidation, init_session_state
from app.ui.services.scan_service import ScanService
from app.core.runner import run_scan_package
from app.core.models import ScanReport

class SessionState(dict):
    def __getattr__(self, key):
        try:
            return self[key]
        except KeyError:
            raise AttributeError(key)
    def __setattr__(self, key, value):
        self[key] = value

class FakeStreamlit:
    def __init__(self):
        self.session_state = SessionState()

    def rerun(self):
        pass

@pytest.fixture(autouse=True)
def mock_streamlit(monkeypatch):
    fake_st = FakeStreamlit()
    monkeypatch.setattr("app.ui.state.st", fake_st, raising=False)
    monkeypatch.setattr("app.ui.Home_and_Scan.st", fake_st, raising=False)
    return fake_st

def make_valid_zip_bytes(files_dict=None) -> bytes:
    if files_dict is None:
        files_dict = {"uploaded_skill/SKILL.md": "---\nskill_id: test_skill\nname: Test Skill\nversion: 1.0.0\ndescription: Test\nintended_use: Test\n---\ninstructions"}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        for path, content in files_dict.items():
            z.writestr(path, content)
    return buffer.getvalue()

def test_hard_cap_and_defaults(monkeypatch):
    # Verify environment fallback limit is 5 by default or when configured
    monkeypatch.setenv("SKILLSHIELD_MAX_PROVIDER_CALLS", "5")
    from app.config import _parse_max_calls
    assert _parse_max_calls() == 5

def test_budget_server_side_validation(monkeypatch):
    # Test valid/invalid selected_budget input validation in ScanService.run_scan
    monkeypatch.setenv("SKILLSHIELD_MAX_PROVIDER_CALLS", "5")
    
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner, \
         patch("app.scanners.semantic.GeminiSemanticScanner") as mock_scanner:
        mock_runner.return_value = MagicMock(spec=ScanReport, semantic_status="completed")
        mock_runner.return_value.model_dump.return_value = {}
        
        # Valid 1, 3, 5
        with patch.dict(os.environ, {"GEMINI_API_KEY": "key"}):
            for val in [1, 3, 5]:
                ScanService.run_scan(make_valid_zip_bytes(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), True, False, val)
                passed_budget = mock_runner.call_args[1]["budget"]
                assert passed_budget.limit == val
                
            # Invalid budgets should fail closed to 1
            for invalid_val in [2, 4, 6, "5", 5.5, True, False, -1, None]:
                ScanService.run_scan(make_valid_zip_bytes(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), True, False, invalid_val)
                passed_budget = mock_runner.call_args[1]["budget"]
                assert passed_budget.limit == 1

def test_canonical_signature_stability():
    # Canonical signature is stable across processes
    sig1 = compute_scan_sig(b"fake_bytes", "policy_name", True, False, 3)
    sig2 = compute_scan_sig(b"fake_bytes", "policy_name", True, False, 3)
    assert sig1 == sig2
    
    # Budget changes alter the signature
    sig3 = compute_scan_sig(b"fake_bytes", "policy_name", True, False, 5)
    assert sig1 != sig3
    
    # API keys do not enter signature
    with patch.dict(os.environ, {"GEMINI_API_KEY": "super_secret_key"}):
        sig_with_key = compute_scan_sig(b"fake_bytes", "policy_name", True, False, 3)
    assert sig1 == sig_with_key

def test_mixed_demo_budget_constraints(monkeypatch):
    # Mixed Security Demo constraints
    # Semantic ON with budget 1: prevent execution
    with patch.dict(os.environ, {"GEMINI_API_KEY": "key"}):
        with patch("app.scanners.semantic.GeminiSemanticScanner") as mock_scanner:
            with pytest.raises(ValueError) as exc:
                ScanService.run_scan(make_valid_zip_bytes(), "mixed_security_demo.zip", Path("data/policies/default_enterprise_policy.yaml"), True, False, 1)
            assert "Semantic analysis is not supported for the Mixed Security Demo" in str(exc.value)

    # Mixed Demo budgets 3 and 5 enforce candidate limits
    with patch("app.scanners.semantic.GeminiSemanticScanner") as mock_scanner_cls:
        mock_scanner = MagicMock()
        mock_scanner_cls.return_value = mock_scanner
        
        # Test budget 3 limits candidates to 1
        with patch.dict(os.environ, {"GEMINI_API_KEY": "key"}):
            # Write a small zip package containing 6 mock skills
            files = {}
            for name in ["python_expert", "safe_code_reviewer", "read_only_database_skill", 
                         "malicious_utility", "destructive_database_skill", "unsafe_code_reviewer"]:
                files[f"{name}/SKILL.md"] = f"---\nskill_id: {name}\nname: {name}\nversion: \"1.0\"\ndescription: test\nintended_use: test\n---\ninstructions"
            
            # Run scan under budget 3
            res = ScanService.run_scan(
                make_valid_zip_bytes(files), 
                "mixed_security_demo.zip", 
                Path("data/policies/default_enterprise_policy.yaml"), 
                True, 
                False, 
                3
            )
            
            # The semantic metadata should reflect 1 pair was completed/processed
            assert res["scan_status"] == "success"
            meta = res["scan_report"]["semantic_metadata"]
            assert meta["eligible_ops"] > 0
            # For 6 skills, there are 15 pairs. With budget 3, candidates are capped at 1 pair.
            # So Filtered Out (skipped_filtering) must be at least 14!
            assert meta["skipped_filtering"] >= 14

def test_budget_exhaustion_behavior():
    # Setup a budget limit of 1
    budget = ProviderCallBudget(limit=1)
    
    # We call execute_gemini_request once
    mock_client = MagicMock()
    mock_client.models.generate_content.return_value.text = "test response"
    
    # First call succeeds
    res = execute_gemini_request(mock_client, "gemini-2.5-flash", "prompt", budget)
    assert res == "test response"
    assert budget.consumed == 1
    
    # Second call must raise budget_exhausted without invoking the client
    mock_client.reset_mock()
    with pytest.raises(RuntimeError) as exc:
        execute_gemini_request(mock_client, "gemini-2.5-flash", "prompt", budget)
    assert "budget_exhausted" in str(exc.value)
    assert mock_client.models.generate_content.call_count == 0

def test_deterministic_findings_remain_on_exhaustion(monkeypatch):
    # Test that deterministic findings remain intact even if semantic scan is exhausted
    # Mock scanner to raise budget_exhausted
    with patch("app.scanners.semantic.GeminiSemanticScanner") as mock_scanner_cls:
        mock_scanner = MagicMock()
        mock_scanner.analyze_node_mismatch.side_effect = RuntimeError("budget_exhausted")
        mock_scanner_cls.return_value = mock_scanner
        
        with patch.dict(os.environ, {"GEMINI_API_KEY": "key"}):
            res = ScanService.run_scan(
                make_valid_zip_bytes(), 
                "skill.zip", 
                Path("data/policies/default_enterprise_policy.yaml"), 
                True, 
                False, 
                1
            )
            assert res["scan_status"] == "success"
            assert res["semantic_provider_status"] == "budget_exhausted"
            # Overall verdict must not be BLOCK solely due to budget exhaustion
            assert res["scan_report"]["final_verdict"] != "block"
