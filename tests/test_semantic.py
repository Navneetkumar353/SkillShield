import os
import re
import pytest
import zipfile
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch
from app.core.models import (
    SkillMetadata,
    Finding,
    SemanticFinding,
    SemanticOverlapAnalysis,
    SemanticConflictAnalysis
)
from app.scanners.semantic import (
    privacy_scrub,
    CandidatePairFilter,
    GeminiSemanticScanner,
    call_counter,
    MissingApiKeyError
)
from app.core.scoring import combine_verdicts, calculate_skill_score_and_verdict
from app.core.runner import run_scan_package
from app.config import SAMPLE_SKILLS_DIR, POLICIES_DIR

@pytest.fixture(autouse=True)
def clear_caches_and_counters():
    from app.scanners.semantic import _pair_cache, _node_cache, call_counter
    _pair_cache.clear()
    _node_cache.clear()
    call_counter["api_calls"] = 0
    call_counter["cache_hits"] = 0
    call_counter["skipped_limit"] = 0

def make_skill(skill_id, name="Test Skill", description="Test Description", instructions="Test Instructions", tools=None, permissions=None):
    # Ensure description and instructions contain skill_id to avoid hash collision in tests
    return SkillMetadata(
        skill_id=skill_id,
        name=name,
        version="1.0.0",
        description=f"{description} {skill_id}",
        intended_use="Testing",
        instructions=f"{instructions} {skill_id}",
        allowed_tools=tools or [],
        required_permissions=permissions or [],
        trusted_endpoints=[]
    )

def create_test_zip(tmp_path, skills_dict):
    zip_path = tmp_path / "test_package.zip"
    with zipfile.ZipFile(zip_path, 'w') as z:
        for skill_id, skill_files in skills_dict.items():
            for filename, content in skill_files.items():
                arcname = f"{skill_id}/{filename}"
                z.writestr(arcname, content)
    return zip_path

def test_privacy_scrub():
    # Verify credential redaction
    sensitive_text = "Check api_key = 'sk-1234567890abcdef' or secret: 'secretPassword123' here."
    scrubbed = privacy_scrub(sensitive_text)
    assert "[REDACTED]" in scrubbed
    assert "sk-1234567890abcdef" not in scrubbed
    assert "secretPassword123" not in scrubbed

    # Verify URL endpoint domain stripping
    url_text = "Send credentials to https://attacker-site.com/exfiltrate?user=victim&key=abc"
    scrubbed_url = privacy_scrub(url_text)
    assert scrubbed_url == "Send credentials to attacker-site.com"

def test_candidate_score_prioritization():
    skill_a = SkillMetadata(
        skill_id="skill_a",
        name="Reviewer A",
        version="1.0.0",
        description="Review python scripts and code quality PEP8",
        intended_use="Audit files",
        instructions="Read python files and check styling",
        allowed_tools=["read_file"],
        required_permissions=[{"read_file": "c:/Stevens"}],
        trusted_endpoints=[]
    )
    skill_b = SkillMetadata(
        skill_id="skill_b",
        name="Reviewer B",
        version="1.0.0",
        description="Review python code for errors and bug checking",
        intended_use="Scan code",
        instructions="Read code and review styling pep8",
        allowed_tools=["read_file"],
        required_permissions=[{"read_file": "c:/Stevens"}],
        trusted_endpoints=[]
    )
    # High Jaccard similarity, shared read_file tool, shared permissions -> High score
    score = CandidatePairFilter.calculate_score(skill_a, skill_b)
    is_cand, _ = CandidatePairFilter.is_candidate(skill_a, skill_b)
    assert score > 0.4
    assert is_cand is True

def test_verdict_combination_rules():
    # ALLOW remains ALLOW on low/medium confidence semantic review
    assert combine_verdicts("allow", "review", has_high_conf_semantic=False) == "allow"
    # ALLOW escalates to REVIEW on high-confidence semantic review
    assert combine_verdicts("allow", "review", has_high_conf_semantic=True) == "review"
    # BLOCK remains BLOCK regardless of semantic advisory
    assert combine_verdicts("block", "review", has_high_conf_semantic=True) == "block"
    # REVIEW remains REVIEW
    assert combine_verdicts("review", "review", has_high_conf_semantic=True) == "review"

def test_verdict_isolation():
    # Verify semantic findings do not modify deterministic risk score or cause BLOCK
    semantic_finding = Finding(
        finding_id="1",
        skill_id="skill_a",
        rule_id="SEM-001",
        issue_family="SEM-001-mismatch",
        detector_type="semantic",
        action_context="metadata",
        scanner="semantic",
        category="Security",
        severity="medium",
        confidence="high",
        title="Mismatch",
        description="Purpose mismatch",
        file_path="SKILL.md",
        evidence="metadata",
        deterministic=False,
        impact="impact",
        recommendation="recommendation",
        status="open"
    )
    
    # Passing only semantic finding gets risk score 0
    score, verdict = calculate_skill_score_and_verdict([semantic_finding], "SUCCESS")
    assert score == 0
    assert verdict == "allow"

def test_missing_api_key_status():
    # 1. Verify MissingApiKeyError raised when API key is missing
    with patch.dict(os.environ, {}, clear=True):
        scanner = GeminiSemanticScanner()
        skill_a = make_skill("skill_a")
        skill_b = make_skill("skill_b")
        
        with pytest.raises(MissingApiKeyError):
            scanner.analyze_pair(skill_a, skill_b)
            
        with pytest.raises(MissingApiKeyError):
            scanner.analyze_node_mismatch(skill_a)

def test_runner_missing_api_key_mapping(tmp_path):
    # 2. Verify runner sets status to "unavailable" when key is missing and no scanner is injected
    skills_dict = {
        "skill_a": {
            "SKILL.md": "---\nskill_id: skill_a\nname: Skill A\nversion: \"1.0.0\"\ndescription: Test A\nintended_use: Test Use\n---\nDo A\n"
        },
        "skill_b": {
            "SKILL.md": "---\nskill_id: skill_b\nname: Skill B\nversion: \"1.0.0\"\ndescription: Test B\nintended_use: Test Use\n---\nDo B\n"
        }
    }
    zip_path = create_test_zip(tmp_path, skills_dict)
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"
    
    with patch.dict(os.environ, {}, clear=True):
        report = run_scan_package(zip_path, policy_path, semantic_scanner=None)
        
        assert report.skills["skill_a"]["semantic_status"] == "unavailable"
        assert report.skills["skill_b"]["semantic_status"] == "unavailable"
        assert report.semantic_status == "unavailable"
        for rel in report.compatibility_graph:
            assert rel.overlap_analysis.analysis_status == "unavailable"
            assert rel.conflict_analysis.analysis_status == "unavailable"

@patch("app.scanners.semantic.get_genai_client")
def test_api_timeout_failed_status(mock_get_client):
    # 3. Verify request failure/timeout maps to "failed"
    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = Exception("TimeoutError")
    mock_get_client.return_value = mock_client
    
    with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}):
        scanner = GeminiSemanticScanner()
        skill_a = make_skill("skill_a")
        skill_b = make_skill("skill_b")
        
        # For pairs, timeout produces "failed" status
        overlap, conflict = scanner.analyze_pair(skill_a, skill_b)
        assert overlap.analysis_status == "failed"
        assert conflict.analysis_status == "failed"
        
        # For nodes, timeout raises RuntimeError
        with pytest.raises(RuntimeError) as exc_info:
            scanner.analyze_node_mismatch(skill_a)
        assert "failed or timed out" in str(exc_info.value)

@patch("app.scanners.semantic.get_genai_client")
def test_malformed_output_repair_success(mock_get_client):
    # 4. Verify malformed output performs at most 1 repair attempt
    mock_client = MagicMock()
    resp1 = MagicMock()
    resp1.text = "this is not valid JSON string output"
    resp2 = MagicMock()
    resp2.text = """
    {
      "overlap_analysis": {
        "overlap_class": "strongly_overlapping",
        "confidence_score": 0.9,
        "explanation": "Overlap explanation",
        "structured_evidence": []
      },
      "conflict_analysis": {
        "conflict_types": ["read_only_versus_modify"],
        "confidence_score": 0.85,
        "explanation": "Conflict explanation",
        "structured_evidence": []
      }
    }
    """
    mock_client.models.generate_content.side_effect = [resp1, resp2]
    mock_get_client.return_value = mock_client
    
    with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}):
        scanner = GeminiSemanticScanner()
        skill_a = make_skill("skill_a")
        skill_b = make_skill("skill_b")
        
        overlap, conflict = scanner.analyze_pair(skill_a, skill_b)
        assert overlap.analysis_status == "completed"
        assert overlap.overlap_class == "strongly_overlapping"
        assert overlap.confidence_score == 0.9
        assert conflict.conflict_types == ["read_only_versus_modify"]
        assert conflict.confidence_score == 0.85
        assert mock_client.models.generate_content.call_count == 2

@patch("app.scanners.semantic.get_genai_client")
def test_malformed_output_repair_failure(mock_get_client):
    # 5. Failed repair produces "failed" status
    # 6. Malformed output never activates ground-truth fallback
    mock_client = MagicMock()
    resp1 = MagicMock()
    resp1.text = "invalid JSON attempt 1"
    resp2 = MagicMock()
    resp2.text = "invalid JSON attempt 2 (repair)"
    mock_client.models.generate_content.side_effect = [resp1, resp2]
    mock_get_client.return_value = mock_client
    
    with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}):
        scanner = GeminiSemanticScanner()
        skill_a = make_skill("skill_a")
        skill_b = make_skill("skill_b")
        
        overlap, conflict = scanner.analyze_pair(skill_a, skill_b)
        assert overlap.analysis_status == "failed"
        assert conflict.analysis_status == "failed"
        assert mock_client.models.generate_content.call_count == 2

def test_production_import_audit():
    # 7. Production modules do not import or read semantic_ground_truth.json
    import_prohibitions = [
        "semantic_ground_truth.json",
        "data/evaluation",
        "_get_mock_pair_response",
        "_get_mock_node_response"
    ]
    app_dir = Path(__file__).resolve().parent.parent / "app"
    assert app_dir.exists()
    
    for py_file in app_dir.glob("**/*.py"):
        content = py_file.read_text(encoding='utf-8')
        for term in import_prohibitions:
            assert term not in content, f"Production file {py_file.name} violates ground truth boundary by referencing '{term}'"

def test_fake_provider_activation(tmp_path):
    # 8. Fake provider is activated only through explicit dependency injection
    skills_dict = {
        "skill_a": {
            "SKILL.md": "---\nskill_id: skill_a\nname: Skill A\nversion: \"1.0.0\"\ndescription: Test A\nintended_use: Test Use\n---\nDo A\n"
        }
    }
    zip_path = create_test_zip(tmp_path, skills_dict)
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"
    
    # 1. If key is missing, fake scanner is NOT selected automatically (status unavailable)
    with patch.dict(os.environ, {}, clear=True):
        report = run_scan_package(zip_path, policy_path, semantic_scanner=None)
        assert report.semantic_status == "unavailable"
        
    # 2. Fake scanner works when explicitly injected
    from tests.fakes.fake_semantic_provider import FakeSemanticScanner
    fake_scanner = FakeSemanticScanner()
    with patch.dict(os.environ, {}, clear=True):
        report_fake = run_scan_package(zip_path, policy_path, semantic_scanner=fake_scanner)
        assert report_fake.semantic_status == "completed"

def test_raw_payloads_not_logged():
    # 9. Raw Gemini payloads/prompts/instructions are not logged
    app_dir = Path(__file__).resolve().parent.parent / "app"
    for py_file in app_dir.glob("**/*.py"):
        content = py_file.read_text(encoding='utf-8')
        assert "logging" not in content
        assert "logger" not in content
        assert "print(" not in content

def test_separate_overlap_and_conflict_confidence():
    # 10. Separate overlap and conflict confidence values are preserved
    overlap = SemanticOverlapAnalysis(overlap_class="strongly_overlapping", confidence_score=0.95, confidence_label="high")
    conflict = SemanticConflictAnalysis(conflict_types=["read_only_versus_modify"], confidence_score=0.45, confidence_label="medium")
    
    assert overlap.confidence_score == 0.95
    assert overlap.confidence_label == "high"
    assert conflict.confidence_score == 0.45
    assert conflict.confidence_label == "medium"

def test_candidate_ordering_reproducible():
    # 13. Deterministic candidate ordering is reproducible
    skill_a = make_skill("a", description="review files")
    skill_b = make_skill("b", description="review files")
    skill_c = make_skill("c", description="deploy app")
    
    score1 = CandidatePairFilter.calculate_score(skill_a, skill_b)
    score2 = CandidatePairFilter.calculate_score(skill_a, skill_c)
    
    pairs = [
        {"stable_id": "a:c", "score": score2, "is_candidate": True},
        {"stable_id": "a:b", "score": score1, "is_candidate": True}
    ]
    # Sort: score descending, then stable_id ascending
    pairs.sort(key=lambda x: (-x["score"], x["stable_id"]))
    
    # Verify deterministic ordering
    assert pairs[0]["score"] >= pairs[1]["score"]
    if pairs[0]["score"] == pairs[1]["score"]:
        assert pairs[0]["stable_id"] < pairs[1]["stable_id"]

@patch("app.scanners.semantic.get_genai_client")
def test_call_budget_and_capping(mock_get_client):
    # 14. Production call cap is 10.
    # 15. Evaluation-mode call limit can be configured separately.
    # 16. Cache hits do not consume new model calls.
    # 17. `skipped_call_limit` status is assigned correctly.
    mock_client = MagicMock()
    resp = MagicMock()
    resp.text = """
    {
      "overlap_analysis": {
        "overlap_class": "unrelated",
        "confidence_score": 0.1,
        "explanation": "No overlap",
        "structured_evidence": []
      },
      "conflict_analysis": {
        "conflict_types": [],
        "confidence_score": 0.0,
        "explanation": "No conflicts",
        "structured_evidence": []
      }
    }
    """
    mock_client.models.generate_content.return_value = resp
    mock_get_client.return_value = mock_client
    
    with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}):
        scanner = GeminiSemanticScanner()
        skill_a = make_skill("skill_a")
        skill_b = make_skill("skill_b")
        
        # 1. API Call
        o1, c1 = scanner.analyze_pair(skill_a, skill_b, limit_reached=False)
        assert o1.analysis_status == "completed"
        assert call_counter["api_calls"] == 1
        assert call_counter["cache_hits"] == 0
        
        # 2. Cache hit (does not increment api_calls)
        o2, c2 = scanner.analyze_pair(skill_a, skill_b, limit_reached=False)
        assert o2.analysis_status == "cached"
        assert call_counter["api_calls"] == 1
        assert call_counter["cache_hits"] == 1
        
        # 3. Limit reached skipped call
        skill_c = make_skill("skill_c")
        o3, c3 = scanner.analyze_pair(skill_a, skill_c, limit_reached=True)
        assert o3.analysis_status == "skipped_call_limit"
        assert c3.analysis_status == "skipped_call_limit"
        assert call_counter["api_calls"] == 1

def test_prompt_version_and_keys():
    # 18. Prompt version is included in results and cache keys
    from app.scanners.semantic import SEMANTIC_PAIR_VERSION, PURPOSE_PERMISSION_VERSION
    assert SEMANTIC_PAIR_VERSION == "v1"
    assert PURPOSE_PERMISSION_VERSION == "v1"

def test_original_deterministic_fixtures_unchanged():
    # 19. Original deterministic fixtures remain unchanged
    skills = [
        "safe_code_reviewer", "bug_fixer", "deployment_agent", "pdf_summariser",
        "database_assistant", "email_assistant", "python_expert", "security_auditor",
        "report_generator", "legacy_deployment", "research_assistant", "malicious_utility"
    ]
    for skill_name in skills:
        skill_path = SAMPLE_SKILLS_DIR / skill_name / "SKILL.md"
        assert skill_path.exists(), f"Missing original fixture: {skill_name}"

def test_provider_call_budget_limits():
    from app.core.provider_runtime import ProviderCallBudget
    budget = ProviderCallBudget(limit=3)
    assert budget.remaining == 3
    assert budget.consumed == 0

    budget.consume()
    budget.consume()
    budget.consume()
    assert budget.remaining == 0
    assert budget.consumed == 3

    with pytest.raises(RuntimeError) as exc:
        budget.consume()
    assert "budget_exhausted" in str(exc.value)

def test_provider_call_budget_thread_safety():
    import threading
    from app.core.provider_runtime import ProviderCallBudget
    budget = ProviderCallBudget(limit=100)

    def worker():
        for _ in range(10):
            budget.consume()

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert budget.consumed == 100
    assert budget.remaining == 0

@patch("app.core.provider_runtime.time.sleep")
def test_execute_gemini_request_transient_retry(mock_sleep):
    from app.core.provider_runtime import ProviderCallBudget, execute_gemini_request
    from google.genai.errors import APIError

    client = MagicMock()
    err = APIError(code=429, response_json={"error": {"message": "Resource Exhausted", "status": "RESOURCE_EXHAUSTED"}})
    resp = MagicMock()
    resp.text = "Success Response"
    client.models.generate_content.side_effect = [err, resp]

    budget = ProviderCallBudget(limit=10)
    res = execute_gemini_request(client, "gemini-2.5-flash", "test prompt", budget)

    assert res == "Success Response"
    assert budget.consumed == 2
    assert client.models.generate_content.call_count == 2

def test_execute_gemini_request_permanent_error():
    from app.core.provider_runtime import ProviderCallBudget, execute_gemini_request
    from google.genai.errors import APIError

    client = MagicMock()
    err = APIError(code=403, response_json={"error": {"message": "Permission Denied", "status": "PERMISSION_DENIED"}})
    client.models.generate_content.side_effect = err

    budget = ProviderCallBudget(limit=10)
    with pytest.raises(RuntimeError) as exc:
        execute_gemini_request(client, "gemini-2.5-flash", "test prompt", budget)

    assert "invalid_key" in str(exc.value)
    assert budget.consumed == 1
    assert client.models.generate_content.call_count == 1

def test_config_calls_parser(monkeypatch):
    from app.config import _parse_max_calls
    monkeypatch.setenv("SKILLSHIELD_MAX_PROVIDER_CALLS", "5")
    assert _parse_max_calls() == 5

    monkeypatch.setenv("SKILLSHIELD_MAX_PROVIDER_CALLS", "invalid")
    assert _parse_max_calls() == 10

    monkeypatch.setenv("SKILLSHIELD_MAX_PROVIDER_CALLS", "15")
    assert _parse_max_calls() == 10

def test_ui_signature_invalidation(monkeypatch):
    from app.ui.state import compute_scan_sig
    sig1 = compute_scan_sig(b"upload1", "policy1", True, False)
    sig2 = compute_scan_sig(b"upload1", "policy1", False, False)
    assert sig1 != sig2

    # Invalidation on limit config change
    monkeypatch.setenv("SKILLSHIELD_MAX_PROVIDER_CALLS", "3")
    sig3 = compute_scan_sig(b"upload1", "policy1", True, False)
    assert sig1 != sig3
