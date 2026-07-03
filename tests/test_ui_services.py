import os
import io
import sys
import zipfile
import tempfile
import warnings
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
import streamlit as st

from app.core.models import ScanReport
from app.ui.state import (
    init_session_state,
    compute_scan_sig,
    check_sig_invalidation
)
from app.ui.services.scan_service import ScanService, sanitize_absolute_paths
from app.ui.Home_and_Scan import build_demo_zip, DEMO_WHITELIST

# Helper to build valid ZIP bytes
def make_valid_zip_bytes(files_dict=None) -> bytes:
    if files_dict is None:
        files_dict = {"uploaded_skill/SKILL.md": "---\nskill_id: test_skill\nname: Test Skill\nversion: 1.0.0\ndescription: Test\nintended_use: Test\n---\ninstructions"}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        for path, content in files_dict.items():
            z.writestr(path, content)
    return buffer.getvalue()

@pytest.fixture
def mock_scan_report():
    return ScanReport(
        scan_id="test-scan-id",
        package_hash="test-hash",
        scan_status="SUCCESS",
        overall_verdict="allow",
        summary="Scan completed successfully.",
        skills={"test_skill": {"name": "Test Skill", "deterministic_verdict": "allow", "verdict": "allow", "scan_status": "SUCCESS", "semantic_status": None}},
        findings=[],
        compatibility_graph=[],
        context_analysis={},
        behaviour_tests=[],
        policy_results={},
        limitations=[],
        context_budget_analysis={},
        behaviour_tests_results=[]
    )

# --- Upload & Formats Tests ---

def test_upload_valid_zip(mock_scan_report):
    zip_bytes = make_valid_zip_bytes()
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        mock_runner.return_value = mock_scan_report
        res = ScanService.run_scan(zip_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
        assert res["scan_status"] == "success"
        assert res["scan_report"] is not None
        assert res["scan_error"] is None

def test_upload_valid_md(mock_scan_report):
    md_bytes = b"---\nskill_id: test_skill\nname: Test Skill\nversion: 1.0.0\ndescription: Test\nintended_use: Test\n---\ninstructions"
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        mock_runner.return_value = mock_scan_report
        res = ScanService.run_scan(md_bytes, "SKILL.md", Path("data/policies/default_enterprise_policy.yaml"), False, False)
        assert res["scan_status"] == "success"
        assert res["scan_report"] is not None
        assert res["scan_error"] is None

def test_md_converted_to_zip(mock_scan_report):
    md_content = b"---\nskill_id: md_skill\nname: MD Skill\nversion: 1.0.0\ndescription: test\nintended_use: test\n---\ninstructions"
    
    # We define a side_effect mock to check the file while the context manager is open on the temp directory.
    def side_effect(*args, **kwargs):
        zip_path = kwargs["zip_path"]
        assert zip_path.suffix == ".zip"
        with zipfile.ZipFile(zip_path, "r") as zf:
            assert "uploaded_skill/SKILL.md" in zf.namelist()
            assert zf.read("uploaded_skill/SKILL.md") == md_content
        return mock_scan_report

    with patch("app.ui.services.scan_service.run_scan_package", side_effect=side_effect) as mock_runner:
        res = ScanService.run_scan(md_content, "SKILL.md", Path("data/policies/default_enterprise_policy.yaml"), False, False)
        assert res["scan_status"] == "success"
        assert mock_runner.called

def test_upload_empty():
    res = ScanService.run_scan(b"", "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "empty" in res["scan_error"]

def test_upload_unsupported_extension():
    res = ScanService.run_scan(b"content", "skill.txt", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "unsupported" in res["scan_error"].lower()

def test_upload_oversized():
    oversized_bytes = b"A" * (50 * 1024 * 1024 + 1)
    res = ScanService.run_scan(oversized_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "exceeds" in res["scan_error"].lower()

def test_malformed_zip_handling():
    bad_bytes = b"invalid zip header stuff"
    res = ScanService.run_scan(bad_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "invalid zip" in res["scan_error"].lower()

def test_path_traversal_rejection():
    # Construct a zip with a traversal entry path
    zip_bytes = make_valid_zip_bytes({"../evil_traversal.txt": "evil payload"})
    res = ScanService.run_scan(zip_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "path traversal" in res["scan_error"].lower()

# --- Duplicate Entries Preflight Validation Tests ---

def test_duplicate_entries_rejected_before_backend():
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buffer, "w") as z:
            z.writestr("skill/SKILL.md", "metadata_a")
            z.writestr("skill/SKILL.md", "metadata_b")
    
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
        assert res["scan_status"] == "invalid_input"
        assert "duplicate" in res["scan_error"].lower()
        # Verify the backend scan was NEVER invoked
        assert not mock_runner.called

def test_case_insensitive_duplicate_entries_rejected():
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buffer, "w") as z:
            z.writestr("skill/SKILL.md", "metadata_a")
            z.writestr("skill/skill.md", "metadata_b")
        
    res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "duplicate" in res["scan_error"].lower()

def test_normalized_separator_duplicate_entries_rejected():
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buffer, "w") as z:
            z.writestr("skill\\SKILL.md", "metadata_a")
            z.writestr("skill/SKILL.md", "metadata_b")
        
    res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "duplicate" in res["scan_error"].lower()

# --- Regression Tests for Strict ZIP Canonicalization ---

def test_dot_segment_duplicate_rejected():
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buffer, "w") as z:
            z.writestr("skill/./SKILL.md", "metadata_a")
            z.writestr("skill/SKILL.md", "metadata_b")
            
    res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "duplicate" in res["scan_error"].lower()

def test_double_slash_duplicate_rejected():
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buffer, "w") as z:
            z.writestr("skill//SKILL.md", "metadata_a")
            z.writestr("skill/SKILL.md", "metadata_b")
            
    res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "duplicate" in res["scan_error"].lower()

def test_backslash_dot_duplicate_rejected():
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buffer, "w") as z:
            z.writestr("skill\\.\\SKILL.md", "metadata_a")
            z.writestr("skill/SKILL.md", "metadata_b")
            
    res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "duplicate" in res["scan_error"].lower()

def test_absolute_and_drive_paths_rejected():
    # POSIX absolute path
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("/absolute/SKILL.md", "metadata")
    res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "absolute" in res["scan_error"].lower()

    # Windows drive absolute with backslash
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("C:\\absolute\\SKILL.md", "metadata")
    res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "drive-letter" in res["scan_error"].lower()

    # Windows drive absolute with forward slash
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("C:/absolute/SKILL.md", "metadata")
    res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "drive-letter" in res["scan_error"].lower()

    # Windows drive relative with backslash
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("C:relative\\SKILL.md", "metadata")
    res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "drive-letter" in res["scan_error"].lower()

def test_no_temp_workspace_and_no_runner_on_rejection():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("../outside/SKILL.md", "metadata")
        
    with patch("tempfile.TemporaryDirectory") as mock_temp_dir, \
         patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
         
        res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
        assert res["scan_status"] == "invalid_input"
        
        # Verify no workspace was created and no runner was executed
        assert not mock_temp_dir.called
        assert not mock_runner.called

def test_nul_characters_rejected():
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buffer, "w") as z:
            z.writestr("skill/SK_ILL.md", "metadata")
            
    zip_bytes = buffer.getvalue()
    # Replace SK_ILL with SK\x00ILL
    patched_bytes = zip_bytes.replace(b"SK_ILL", b"SK\x00ILL")
    
    res = ScanService.run_scan(patched_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "nul" in res["scan_error"].lower()

def test_empty_normalized_path_rejected():
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buffer, "w") as z:
            z.writestr(".", "metadata")
            
    res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] == "invalid_input"
    assert "empty" in res["scan_error"].lower()

def test_distinct_paths_with_same_basename_are_allowed(mock_scan_report):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("skill_a/SKILL.md", "---\nskill_id: test_skill\nname: Test Skill\nversion: 1.0.0\ndescription: Test\nintended_use: Test\n---\ninstructions")
        z.writestr("skill_b/SKILL.md", "---\nskill_id: test_skill_b\nname: Test Skill B\nversion: 1.0.0\ndescription: Test\nintended_use: Test\n---\ninstructions")
        
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        mock_runner.return_value = mock_scan_report
        res = ScanService.run_scan(buffer.getvalue(), "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
        assert res["scan_status"] == "success"

# --- Workspace & Temp Lifecycle Tests ---

def test_temp_directory_removed_on_success(mock_scan_report):
    zip_bytes = make_valid_zip_bytes()
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        mock_runner.return_value = mock_scan_report
        
        # Capture temporary directory passed to runner
        res = ScanService.run_scan(zip_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
        assert res["scan_status"] == "success"
        
        zip_path_passed = mock_runner.call_args[1]["zip_path"]
        temp_dir_passed = zip_path_passed.parent
        
        # Verify the workspace directory no longer exists on disk
        assert not temp_dir_passed.exists()

def test_temp_directory_removed_on_failure():
    zip_bytes = make_valid_zip_bytes()
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        # Simulate runner crashing with an exception
        mock_runner.side_effect = RuntimeError("Fatal scanner error")
        
        res = ScanService.run_scan(zip_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
        assert res["scan_status"] == "error"
        
        zip_path_passed = mock_runner.call_args[1]["zip_path"]
        temp_dir_passed = zip_path_passed.parent
        
        # Verify the workspace directory was still cleaned up
        assert not temp_dir_passed.exists()

def test_report_contains_no_absolute_paths():
    temp_dir = "C:/Users/testuser/AppData/Local/Temp/tmpabc123"
    raw_findings = [
        {
            "finding_id": "1",
            "file_path": f"{temp_dir}/my_skill/SKILL.md",
            "evidence": f"Path error in {temp_dir}/my_skill/scripts/run.py",
            "description": "Sensitive credentials leaked in temporary folder absolute path."
        }
    ]
    
    clean_findings = sanitize_absolute_paths(raw_findings, temp_dir)
    assert temp_dir not in clean_findings[0]["file_path"]
    assert temp_dir not in clean_findings[0]["evidence"]
    assert clean_findings[0]["file_path"] == "my_skill/SKILL.md"
    assert clean_findings[0]["evidence"] == "Path error in my_skill/scripts/run.py"

# --- Signature & State Invalidation Tests ---

def test_sig_change_on_bytes():
    fp_a = compute_scan_sig(b"bytes_a", "policy.yaml", False, False)
    fp_b = compute_scan_sig(b"bytes_b", "policy.yaml", False, False)
    assert fp_a != fp_b

def test_sig_change_on_policy():
    fp_a = compute_scan_sig(b"bytes", "policy_a.yaml", False, False)
    fp_b = compute_scan_sig(b"bytes", "policy_b.yaml", False, False)
    assert fp_a != fp_b

def test_sig_change_on_semantic_mode():
    fp_a = compute_scan_sig(b"bytes", "policy.yaml", True, False)
    fp_b = compute_scan_sig(b"bytes", "policy.yaml", False, False)
    assert fp_a != fp_b

def test_sig_change_on_fast_mode():
    fp_a = compute_scan_sig(b"bytes", "policy.yaml", False, True)
    fp_b = compute_scan_sig(b"bytes", "policy.yaml", False, False)
    assert fp_a != fp_b

def test_scan_state_invalidated_after_sig_change():
    # Setup initial mock state
    st.session_state.scan_sig = "fp_old"
    st.session_state.scan_report = {"result": "success"}
    st.session_state.scan_status = "success"
    st.session_state.scan_error = None
    
    # Invalidate fingerprint
    check_sig_invalidation("fp_new")
    
    # Assert stale results are cleared
    assert st.session_state.scan_report is None
    assert st.session_state.scan_status == "idle"
    assert st.session_state.scan_sig == "fp_new"

# --- Exception Conversion Test ---

def test_backend_exception_conversion():
    zip_bytes = make_valid_zip_bytes()
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        mock_runner.side_effect = ZeroDivisionError("division by zero")
        res = ScanService.run_scan(zip_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
        assert res["scan_status"] == "error"
        assert "division by zero" in res["scan_error"]

# --- Semantic-Toggle Wiring Tests ---

def test_semantic_disabled_wiring(mock_scan_report):
    zip_bytes = make_valid_zip_bytes()
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        mock_runner.return_value = mock_scan_report
        # Mock key exists in env
        with patch.dict(os.environ, {"GEMINI_API_KEY": "test_key"}):
            res = ScanService.run_scan(zip_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
            assert res["scan_status"] == "success"
            # Verify scanner passed to backend is None
            assert mock_runner.call_args[1]["semantic_scanner"] is None
            assert res["semantic_provider_status"] == "configured_disabled"

def test_semantic_enabled_key_absent_wiring(mock_scan_report):
    zip_bytes = make_valid_zip_bytes()
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        mock_runner.return_value = mock_scan_report
        # API key missing
        with patch.dict(os.environ, {}, clear=True):
            res = ScanService.run_scan(zip_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), True, False)
            assert res["scan_status"] == "success"
            # Verify no scanner passed
            assert mock_runner.call_args[1]["semantic_scanner"] is None
            assert res["semantic_provider_status"] == "not_configured"

def test_semantic_enabled_key_present_wiring(mock_scan_report):
    zip_bytes = make_valid_zip_bytes()
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        mock_runner.return_value = mock_scan_report
        # Mock key present
        with patch.dict(os.environ, {"GEMINI_API_KEY": "test_key"}):
            with patch("app.scanners.semantic.GeminiSemanticScanner") as mock_scanner_cls:
                mock_scanner_instance = MagicMock()
                mock_scanner_cls.return_value = mock_scanner_instance
                
                res = ScanService.run_scan(zip_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), True, False)
                assert res["scan_status"] == "success"
                # Verify GeminiSemanticScanner was instantiated and passed
                assert mock_scanner_cls.called
                assert mock_runner.call_args[1]["semantic_scanner"] == mock_scanner_instance

def test_no_client_instantiation_during_rerun():
    # Verify that importing or using state helper does not instantiate client
    with patch("app.scanners.semantic.GeminiSemanticScanner") as mock_scanner_cls:
        init_session_state()
        assert not mock_scanner_cls.called

def test_gemini_assisted_router_disabled():
    with patch("app.core.routing.GeminiAssistedRouter") as mock_router_cls:
        init_session_state()
        # Router is offline/local only in Task 5A
        assert not mock_router_cls.called

# --- Isolation & Security Tests ---

def test_uploaded_code_not_imported():
    # Make a zip with code files
    zip_bytes = make_valid_zip_bytes({"skill/scripts/malicious.py": "raise RuntimeError('imported!')"})
    
    with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
        mock_runner.return_value = MagicMock(spec=ScanReport, scan_status="SUCCESS", summary="Mock ok", semantic_status=None, model_dump=lambda: {"scan_status": "SUCCESS"})
        res = ScanService.run_scan(zip_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
        assert res["scan_status"] == "success"

def test_evaluation_data_isolation():
    # Asserting no evaluation data paths are read/opened
    with patch("builtins.open", side_effect=open) as mock_open:
        zip_bytes = make_valid_zip_bytes()
        with patch("app.ui.services.scan_service.run_scan_package") as mock_runner:
            mock_runner.return_value = MagicMock(spec=ScanReport, scan_status="SUCCESS", summary="Mock ok", semantic_status=None, model_dump=lambda: {"scan_status": "SUCCESS"})
            ScanService.run_scan(zip_bytes, "skill.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
            
            for call in mock_open.call_args_list:
                file_path = str(call[0][0])
                # Ensure files under data/evaluation/ were never opened during scan execution
                assert "data/evaluation" not in file_path.replace("\\", "/")

def test_demo_whitelist_isolation():
    demo_bytes = build_demo_zip()
    assert len(demo_bytes) > 0
    
    # Extract the created demo package and assert only whitelist directories are present
    with zipfile.ZipFile(io.BytesIO(demo_bytes)) as zf:
        namelist = zf.namelist()
        for name in namelist:
            first_dir = name.replace("\\", "/").split("/")[0]
            # Must belong exclusively to whitelisted sample folders
            assert first_dir in DEMO_WHITELIST
            assert "evaluation" not in name.lower()
