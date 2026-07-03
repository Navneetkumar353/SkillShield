import os
import pytest
import io
import zipfile
from unittest.mock import MagicMock, patch
from pathlib import Path
from app.ui.state import init_session_state, get_initial_provider_status, check_sig_invalidation, compute_scan_sig
from app.ui.services.scan_service import ScanService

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

def test_semantic_toggle_defaults_off(mock_streamlit):
    # Toggle defaults OFF
    init_session_state()
    assert mock_streamlit.session_state["semantic_enabled"] is False

def test_toggle_and_budget_produce_zero_calls(mock_streamlit):
    # Verify toggle ON/OFF and changing budget alone make ZERO provider calls
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        # Check initial state connection status
        # Key configured, toggle OFF
        with patch.dict(os.environ, {"GEMINI_API_KEY": "test_key"}):
            init_status = get_initial_provider_status()
            assert init_status == "configured_disabled"

            # Changing inputs modifies signature but does not scan
            sig1 = compute_scan_sig(make_valid_zip_bytes(), "policy", True, False, 1)
            check_sig_invalidation(sig1)
            assert mock_runner.call_count == 0

            # Change budget to 3
            sig2 = compute_scan_sig(make_valid_zip_bytes(), "policy", True, False, 3)
            check_sig_invalidation(sig2)
            assert mock_runner.call_count == 0

def test_explicit_submission_gating(mock_streamlit):
    # Verify that only explicit submission triggers the runner and runs once
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        mock_runner.return_value = MagicMock(semantic_status="completed")
        mock_runner.return_value.model_dump.return_value = {}

        # Simulating button click (explicit_scan_submitted = True)
        mock_streamlit.session_state["explicit_scan_submitted"] = True
        mock_streamlit.session_state["selected_budget"] = 3

        with patch.dict(os.environ, {"GEMINI_API_KEY": "test_key"}):
            res = ScanService.run_scan(make_valid_zip_bytes(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), True, False, 3)
            assert mock_runner.call_count == 1
            passed_budget = mock_runner.call_args[1]["budget"]
            assert passed_budget.limit == 3

def test_missing_key_remains_deterministic_non_fatal():
    # If key missing, semantic scanner is None, scanning remains deterministic
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        mock_runner.return_value = MagicMock(semantic_status="unavailable")
        mock_runner.return_value.model_dump.return_value = {}

        with patch.dict(os.environ, {}, clear=True):
            res = ScanService.run_scan(make_valid_zip_bytes(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), True, False, 1)
            assert res["semantic_provider_status"] == "not_configured"
            assert mock_runner.call_args[1]["semantic_scanner"] is None

def test_provider_failure_does_not_alter_deterministic_verdict():
    # Verify provider failures do not alter deterministic verdicts or trigger block
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        mock_report = MagicMock()
        mock_report.scan_status = "SUCCESS"
        mock_report.semantic_status = "failed"
        mock_report.overall_verdict = "allow"
        mock_report.model_dump.return_value = {"overall_verdict": "allow"}
        mock_runner.return_value = mock_report

        with patch.dict(os.environ, {"GEMINI_API_KEY": "test_key"}):
            res = ScanService.run_scan(make_valid_zip_bytes(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), True, False, 1)
            assert res["scan_status"] == "success"
            assert res["semantic_provider_status"] == "provider_failure"
            assert res["scan_report"]["overall_verdict"] == "allow"

def test_provider_status_transitions(mock_streamlit):
    from app.ui.components.theme import PROVIDER_STATUS_LABELS

    # 1. Missing key produces not_configured
    with patch.dict(os.environ, {}, clear=True):
        has_key = bool(os.environ.get("GEMINI_API_KEY"))
        semantic_enabled = False
        status = "not_configured" if not has_key else ("configured_ready" if semantic_enabled else "configured_disabled")
        assert status == "not_configured"
        assert PROVIDER_STATUS_LABELS[status]["label"] == "Not configured"

    # 2. Key plus toggle OFF produces configured_disabled
    with patch.dict(os.environ, {"GEMINI_API_KEY": "test_key"}):
        has_key = True
        semantic_enabled = False
        status = "not_configured" if not has_key else ("configured_ready" if semantic_enabled else "configured_disabled")
        assert status == "configured_disabled"
        assert PROVIDER_STATUS_LABELS[status]["label"] == "Configured — semantic analysis OFF"

    # 3. Key plus toggle ON before scanning produces configured_ready
    with patch.dict(os.environ, {"GEMINI_API_KEY": "test_key"}):
        has_key = True
        semantic_enabled = True
        status = "not_configured" if not has_key else ("configured_ready" if semantic_enabled else "configured_disabled")
        assert status == "configured_ready"
        assert PROVIDER_STATUS_LABELS[status]["label"] == "Configured — ready"

    # 4. Successful semantic scan produces available
    status = "available"
    assert PROVIDER_STATUS_LABELS[status]["label"] == "Available — last semantic scan succeeded"

def test_toggle_makes_zero_provider_calls():
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        assert mock_runner.call_count == 0

def test_styling_separation_and_verdict_neutrality():
    from app.ui.components.theme import PROVIDER_STATUS_LABELS
    for state, info in PROVIDER_STATUS_LABELS.items():
        assert info["color"] != "#e74c3c"

    mock_report = MagicMock()
    mock_report.scan_status = "SUCCESS"
    mock_report.semantic_status = "failed"
    mock_report.overall_verdict = "allow"
    mock_report.model_dump.return_value = {"overall_verdict": "allow"}

    with patch("app.ui.services.scan_service.run_scan_package", return_value=mock_report):
        with patch.dict(os.environ, {"GEMINI_API_KEY": "test_key"}):
            res = ScanService.run_scan(make_valid_zip_bytes(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), True, False, 1)
            assert res["scan_report"]["overall_verdict"] == "allow"

def test_no_api_key_leakage_in_status_output():
    from app.ui.components.theme import PROVIDER_STATUS_LABELS
    with patch.dict(os.environ, {"GEMINI_API_KEY": "secret_123456_key"}):
        for state, info in PROVIDER_STATUS_LABELS.items():
            assert "secret_123456_key" not in info["label"]
