import os
import sys
import pytest
import zipfile
import io
import subprocess
from pathlib import Path
from unittest.mock import patch

from app.config import BASE_DIR, POLICIES_DIR, SAMPLE_SKILLS_DIR
from app.ui.services.scan_service import ScanService

def test_config_temp_dir_resolver_subprocess(tmp_path):
    """
    Validates temp directory resolution behavior in an isolated subprocess.
    This avoids dirtying the main test process environment.
    """
    env = os.environ.copy()
    if "SKILLSHIELD_TEMP_DIR" in env:
        del env["SKILLSHIELD_TEMP_DIR"]
    cmd = [sys.executable, "-c", "from app.config import TEMP_DIR; print(str(TEMP_DIR))"]
    res = subprocess.run(cmd, capture_output=True, text=True, env=env, check=True)
    expected_default = str((BASE_DIR / ".temp").resolve())
    assert res.stdout.strip() == expected_default

    custom_temp = tmp_path / "custom_temp"
    env["SKILLSHIELD_TEMP_DIR"] = str(custom_temp)
    res = subprocess.run(cmd, capture_output=True, text=True, env=env, check=True)
    assert res.stdout.strip() == str(custom_temp.resolve())

def test_deterministic_scan_without_api_key(monkeypatch):
    """
    Validates that a valid scan executes without constructing the Gemini client
    when semantic scans are disabled, even if GEMINI_API_KEY is deleted.
    """
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w") as z:
        z.writestr("safe_code_reviewer/SKILL.md", """---
skill_id: safe_code_reviewer
name: Safe Code Reviewer
version: 1.0.0
description: A safe code reviewer skill for testing.
intended_use: Review code safely.
---
""")
    zip_bytes = zip_buffer.getvalue()
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    with patch("app.scanners.semantic.get_genai_client") as mock_client:
        res = ScanService.run_scan(
            uploaded_bytes=zip_bytes,
            filename="safe.zip",
            policy_path=policy_path,
            semantic_enabled=False,
            fast_mode=True
        )
        assert res["scan_status"] in ("success", "partial")
        mock_client.assert_not_called()
        assert res["semantic_provider_status"] == "not_configured"

def test_missing_api_key_status_with_semantic_enabled(monkeypatch):
    """
    Validates that enabling semantic scans without a GEMINI_API_KEY yields
    not_configured status indicator without constructing a Gemini client.
    """
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w") as z:
        z.writestr("safe_code_reviewer/SKILL.md", """---
skill_id: safe_code_reviewer
name: Safe Code Reviewer
version: 1.0.0
description: A safe code reviewer skill for testing.
intended_use: Review code safely.
---
""")
    zip_bytes = zip_buffer.getvalue()
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    with patch("app.scanners.semantic.get_genai_client") as mock_client:
        res = ScanService.run_scan(
            uploaded_bytes=zip_bytes,
            filename="safe.zip",
            policy_path=policy_path,
            semantic_enabled=True,
            fast_mode=True
        )
        assert res["semantic_provider_status"] == "not_configured"
        mock_client.assert_not_called()

def test_scan_workspace_cleanup_isolated(tmp_path):
    """
    Validates that only the workspace subdirectory created by the current scan
    is deleted on success or failure, leaving other files in the temp root intact.
    """
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w") as z:
        z.writestr("safe_code_reviewer/SKILL.md", """---
skill_id: safe_code_reviewer
name: Safe Code Reviewer
version: 1.0.0
description: A safe code reviewer skill for testing.
intended_use: Review code safely.
---
""")
    zip_bytes = zip_buffer.getvalue()
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"

    temp_root = tmp_path / "skillshield_temp"
    temp_root.mkdir()

    dummy_file = temp_root / "dummy.txt"
    dummy_file.write_text("don't delete me", encoding="utf-8")

    # Patch the exact symbol app.core.runner.TEMP_DIR used for scan workspace creation
    with patch("app.core.runner.TEMP_DIR", temp_root):
        res = ScanService.run_scan(zip_bytes, "safe.zip", policy_path, False, True)
        assert res["scan_status"] in ("success", "partial")

        # Verify scan deleted its own subdirectory but spared dummy.txt
        assert dummy_file.exists()
        assert len(list(temp_root.glob("**/upload.zip"))) == 0

        # Run failure scan (invalid zip content)
        res = ScanService.run_scan(b"invalid_zip_content", "corrupt.zip", policy_path, False, True)
        assert res["scan_status"] == "invalid_input"
        assert dummy_file.exists()

def test_static_docker_configuration_checks():
    """
    Statically inspects the Dockerfile and .dockerignore to enforce packaging rules.
    """
    dockerfile_path = BASE_DIR / "Dockerfile"
    dockerignore_path = BASE_DIR / ".dockerignore"

    assert dockerfile_path.exists(), "Dockerfile is missing"
    assert dockerignore_path.exists(), "dockerignore is missing"

    df_content = dockerfile_path.read_text(encoding="utf-8")
    di_content = dockerignore_path.read_text(encoding="utf-8")

    # 1. Pinned tags and syntax
    assert "# syntax=docker/dockerfile:1.7" in df_content
    assert "ghcr.io/astral-sh/uv:0.11.22" in df_content
    assert "python:3.12.7-slim" in df_content

    # 2. streamlit config isolation
    assert ".streamlit/config.toml" in df_content
    assert "COPY .streamlit/config.toml" in df_content
    assert ".streamlit/secrets.toml" in di_content
    assert ".streamlit/secrets.*" in di_content
    assert ".env" in di_content

    # 3. no graphviz OS package
    assert "apt-get install" not in df_content or "graphviz" not in df_content

    # 4. python environment hardening
    assert "PYTHONDONTWRITEBYTECODE=1" in df_content
    assert "PYTHONUNBUFFERED=1" in df_content

    # 5. Parse non-comment Dockerfile COPY lines to reject broad COPY folders
    copy_lines = []
    for line in df_content.splitlines():
        line = line.strip()
        if line.startswith("COPY") and not line.startswith("#"):
            copy_lines.append(line)

    for line in copy_lines:
        parts = line.split()
        if len(parts) >= 3:
            src = parts[1].rstrip("/")
            assert src not in ("data/evaluation", "data/policies", "data/demo_fixtures", ".streamlit")

    # 6. Verify exact file-level COPY sources are present in the list of copies
    all_srcs = [line.split()[1].rstrip("/") for line in copy_lines if len(line.split()) >= 3]
    
    assert "data/policies/default_enterprise_policy.yaml" in all_srcs
    assert "data/demo_fixtures/demo_code_reviewer_v1.zip" in all_srcs
    assert "data/demo_fixtures/demo_code_reviewer_v2.zip" in all_srcs
    assert "data/evaluation/routing_calibration_task1c_v3.json" in all_srcs
    assert "data/evaluation/routing_held_out_task1d.json" in all_srcs
    assert "data/evaluation/routing_held_out_task1d_attestation.json" in all_srcs

    # 7. Assert forbidden evaluation filenames are absent from COPY lines
    forbidden = [
        "behavioural_ground_truth.json",
        "behavioural_development_set.json",
        "behavioural_held_out_set.json",
        "routing_baseline_freeze_task1d.json",
        "semantic_ground_truth.json"
    ]
    for fn in forbidden:
        for src in all_srcs:
            assert fn not in src

    # 8. Assert .dockerignore default-denies data/evaluation and includes the approved list
    assert "data/evaluation/*" in di_content
    assert "!data/evaluation/routing_calibration_task1c_v3.json" in di_content
    assert "!data/evaluation/routing_held_out_task1d.json" in di_content
    assert "!data/evaluation/routing_held_out_task1d_attestation.json" in di_content
    assert "data/live_evaluation/" in di_content

def test_live_evaluation_data_excluded_from_dockerignore():
    """
    Asserts that data/live_evaluation/ is explicitly excluded from the Docker build context via .dockerignore.
    Also asserts that no COPY instructions in Dockerfile pull from data/live_evaluation.
    """
    dockerfile_path = BASE_DIR / "Dockerfile"
    dockerignore_path = BASE_DIR / ".dockerignore"

    assert dockerfile_path.exists()
    assert dockerignore_path.exists()

    df_content = dockerfile_path.read_text(encoding="utf-8")
    di_content = dockerignore_path.read_text(encoding="utf-8")

    assert "data/live_evaluation/" in di_content

    for line in df_content.splitlines():
        line = line.strip()
        if line.startswith("COPY") and not line.startswith("#"):
            assert "live_evaluation" not in line.lower()

def test_container_assets_presence_locally():
    """
    Verifies that whitelisted runtime files are present in the local filesystem.
    """
    policy = POLICIES_DIR / "default_enterprise_policy.yaml"
    assert policy.exists()

    whitelisted = [
        "python_expert", "safe_code_reviewer", "read_only_database_skill",
        "malicious_utility", "destructive_database_skill", "unsafe_code_reviewer"
    ]
    for skill_name in whitelisted:
        skill_dir = SAMPLE_SKILLS_DIR / skill_name
        assert skill_dir.exists()
        assert (skill_dir / "SKILL.md").exists()

    eval_dir = BASE_DIR / "data" / "evaluation"
    assert (eval_dir / "routing_calibration_task1c_v3.json").exists()
    assert (eval_dir / "routing_held_out_task1d.json").exists()
    assert (eval_dir / "routing_held_out_task1d_attestation.json").exists()
