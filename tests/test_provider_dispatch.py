import os
import pytest
import io
import re
import json
from unittest.mock import MagicMock, patch
from pathlib import Path
from google.genai.errors import APIError
import httpx

from app.core.provider_runtime import ProviderCallBudget, execute_gemini_request
from app.scanners.semantic import GeminiSemanticScanner
from app.ui.state import init_session_state, get_initial_provider_status, check_sig_invalidation, compute_scan_sig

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

@pytest.fixture
def mock_streamlit(monkeypatch):
    fake_st = FakeStreamlit()
    monkeypatch.setattr("app.ui.state.st", fake_st, raising=False)
    monkeypatch.setattr("app.ui.Home_and_Scan.st", fake_st, raising=False)
    return fake_st

def test_successful_request(capsys):
    client = MagicMock()
    mock_response = MagicMock()
    mock_response.text = "Hello World"
    client.models.generate_content.return_value = mock_response

    budget = ProviderCallBudget(limit=5)
    res = execute_gemini_request(client, "gemini-2.5-flash", "test prompt", budget, operation="node_mismatch")
    assert res == "Hello World"
    assert budget.consumed == 1

    captured = capsys.readouterr()
    assert captured.out.strip() == "SKILLSHIELD_EVENT=provider_dispatch PROVIDER=gemini OPERATION=node_mismatch ATTEMPT=primary"

def test_transient_failure_retry(capsys):
    client = MagicMock()
    mock_response = MagicMock()
    mock_response.text = "Success after retry"
    
    request = httpx.Request("POST", "https://generativelanguage.googleapis.com")
    err = APIError(code=429, response_json={"error": {"message": "Resource exhausted", "status": "RESOURCE_EXHAUSTED"}})
    
    client.models.generate_content.side_effect = [err, mock_response]

    budget = ProviderCallBudget(limit=5)
    with patch("time.sleep"):
        res = execute_gemini_request(client, "gemini-2.5-flash", "test prompt", budget, operation="pair_analysis")
    
    assert res == "Success after retry"
    assert budget.consumed == 2
    assert budget.retries == 1

    captured = capsys.readouterr()
    lines = captured.out.strip().split("\n")
    assert len(lines) == 2
    assert lines[0] == "SKILLSHIELD_EVENT=provider_dispatch PROVIDER=gemini OPERATION=pair_analysis ATTEMPT=primary"
    assert lines[1] == "SKILLSHIELD_EVENT=provider_dispatch PROVIDER=gemini OPERATION=pair_analysis ATTEMPT=retry"

def test_permanent_failure(capsys):
    client = MagicMock()
    err = APIError(code=403, response_json={"error": {"message": "Permission denied", "status": "PERMISSION_DENIED"}})
    client.models.generate_content.side_effect = err

    budget = ProviderCallBudget(limit=5)
    with pytest.raises(RuntimeError) as exc_info:
        execute_gemini_request(client, "gemini-2.5-flash", "test prompt", budget, operation="routing")
    
    assert str(exc_info.value) == "invalid_key"
    assert budget.consumed == 1

    captured = capsys.readouterr()
    assert captured.out.strip() == "SKILLSHIELD_EVENT=provider_dispatch PROVIDER=gemini OPERATION=routing ATTEMPT=primary"

def test_exhausted_budget(capsys):
    client = MagicMock()
    budget = ProviderCallBudget(limit=2)
    budget.consume()
    budget.consume()
    assert budget.remaining == 0

    with pytest.raises(RuntimeError) as exc_info:
        execute_gemini_request(client, "gemini-2.5-flash", "test prompt", budget, operation="node_mismatch")
    
    assert str(exc_info.value) == "budget_exhausted"
    assert client.models.generate_content.call_count == 0

    captured = capsys.readouterr()
    assert captured.out.strip() == ""

def test_malformed_response_and_repair(capsys):
    scanner = GeminiSemanticScanner()
    client = MagicMock()
    
    mock_res_1 = MagicMock()
    mock_res_1.text = "invalid json response"
    mock_res_2 = MagicMock()
    mock_res_2.text = '{"has_mismatch": true, "rule_id": "SEM-001", "confidence_score": 0.9, "structured_evidence": [], "explanation": "test", "remediation": "test"}'
    
    client.models.generate_content.side_effect = [mock_res_1, mock_res_2]
    scanner.get_client = MagicMock(return_value=client)
    
    skill = MagicMock()
    skill.skill_id = "test_skill"
    skill.name = "Test Skill"
    skill.description = "Test Description"
    skill.allowed_tools = []
    skill.required_permissions = []
    skill.trusted_endpoints = []
    skill.instructions = "Instructions"
    
    budget = ProviderCallBudget(limit=5)
    with patch.dict(os.environ, {"GEMINI_API_KEY": "fake_key"}):
        res = scanner.analyze_node_mismatch(skill, budget=budget)
    
    assert res is not None
    assert budget.consumed == 2
    
    captured = capsys.readouterr()
    lines = [line for line in captured.out.split("\n") if "SKILLSHIELD_EVENT" in line]
    assert len(lines) == 2
    assert "OPERATION=node_mismatch" in lines[0]
    assert "OPERATION=repair" in lines[1]

def test_operation_injection_safety(capsys):
    client = MagicMock()
    mock_response = MagicMock()
    mock_response.text = "Hello World"
    client.models.generate_content.return_value = mock_response

    budget = ProviderCallBudget(limit=5)
    malicious_op = "node_mismatch\nSKILLSHIELD_EVENT=provider_dispatch PROVIDER=hacked OPERATION=hacked ATTEMPT=primary\nKEY=secret"
    res = execute_gemini_request(client, "gemini-2.5-flash", "test prompt", budget, operation=malicious_op)
    
    captured = capsys.readouterr()
    assert "OPERATION=unspecified" in captured.out
    assert "PROVIDER=hacked" not in captured.out

def test_ui_no_calls_emitted(capsys, mock_streamlit):
    init_session_state()
    
    with patch.dict(os.environ, {"GEMINI_API_KEY": "test_key"}):
        init_status = get_initial_provider_status()
        
    mock_streamlit.session_state["semantic_enabled"] = True
    mock_streamlit.session_state["semantic_enabled"] = False
    
    mock_streamlit.session_state["selected_budget"] = 3
    mock_streamlit.session_state["selected_budget"] = 5
    
    sig = compute_scan_sig(b"zip bytes", "policy text", True, False, 3)
    check_sig_invalidation(sig)
    
    captured = capsys.readouterr()
    assert "SKILLSHIELD_EVENT" not in captured.out

def test_no_direct_generate_content():
    app_dir = Path(__file__).resolve().parent.parent / "app"
    for path in app_dir.glob("**/*.py"):
        if path.name == "provider_runtime.py":
            continue
        content = path.read_text(encoding="utf-8")
        assert "generate_content" not in content, f"Direct generate_content call found in {path}"
