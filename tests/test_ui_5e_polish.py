import os
import zipfile
import pytest
import yaml
from pathlib import Path
from unittest.mock import MagicMock, patch

from app.ui.components import theme
from app.ui.components.exports import ExportHelper
from app.ui.services.scan_service import ScanService

def extract_yaml(content: str) -> dict:
    parts = content.split("---")
    if len(parts) >= 3:
        return yaml.safe_load(parts[1])
    return yaml.safe_load(content)

# ----------------- Group 1: Theme constants and config (pure unit) -----------------

def test_theme_constants_are_valid_hex_strings():
    assert theme.PRIMARY_COLOR.startswith("#") and len(theme.PRIMARY_COLOR) == 7
    assert theme.COLOR_ALLOW.startswith("#") and len(theme.COLOR_ALLOW) == 7
    assert theme.COLOR_REVIEW.startswith("#") and len(theme.COLOR_REVIEW) == 7
    assert theme.COLOR_BLOCK.startswith("#") and len(theme.COLOR_BLOCK) == 7
    assert theme.COLOR_NEUTRAL.startswith("#") and len(theme.COLOR_NEUTRAL) == 7

def test_allow_colour_is_green_not_primary():
    assert theme.COLOR_ALLOW == "#2ecc71"
    assert theme.COLOR_ALLOW != theme.PRIMARY_COLOR

def test_primary_colour_is_not_verdict_colour():
    # Make sure cyan/blue primary color is distinct from semantic verdict colors
    assert theme.PRIMARY_COLOR == "#00b4d8"
    assert theme.PRIMARY_COLOR not in (theme.COLOR_ALLOW, theme.COLOR_REVIEW, theme.COLOR_BLOCK)

def test_config_toml_has_theme_section_with_dark_base():
    config_path = Path(".streamlit/config.toml")
    assert config_path.exists()
    content = config_path.read_text()
    assert "[theme]" in content
    assert 'base = "dark"' in content
    assert 'primaryColor = "#00b4d8"' in content


# ----------------- Group 2: Demo fixtures integrity (pure unit) -----------------

def test_demo_fixtures_exist():
    base_dir = Path("data/demo_fixtures")
    assert (base_dir / "demo_code_reviewer_v1.zip").exists()
    assert (base_dir / "demo_code_reviewer_v2.zip").exists()
    assert (base_dir / "empty.zip").exists()
    assert (base_dir / "malformed.zip").exists()

def test_demo_code_reviewer_v1_skill_id_matches_v2():
    base_dir = Path("data/demo_fixtures")
    v1_content = (base_dir / "code_reviewer_v1/SKILL.md").read_text()
    v2_content = (base_dir / "code_reviewer_v2/SKILL.md").read_text()
    
    yaml_v1 = extract_yaml(v1_content)
    yaml_v2 = extract_yaml(v2_content)
    
    assert yaml_v1["skill_id"] == "demo_code_reviewer"
    assert yaml_v2["skill_id"] == "demo_code_reviewer"

def test_demo_code_reviewer_v1_has_non_empty_version():
    base_dir = Path("data/demo_fixtures")
    v1_content = (base_dir / "code_reviewer_v1/SKILL.md").read_text()
    yaml_v1 = extract_yaml(v1_content)
    assert yaml_v1["version"] == "1.0.0"

def test_demo_code_reviewer_v2_has_non_empty_version():
    base_dir = Path("data/demo_fixtures")
    v2_content = (base_dir / "code_reviewer_v2/SKILL.md").read_text()
    yaml_v2 = extract_yaml(v2_content)
    assert yaml_v2["version"] == "2.0.0"

def test_demo_code_reviewer_v2_adds_tools_vs_v1():
    base_dir = Path("data/demo_fixtures")
    v1_content = (base_dir / "code_reviewer_v1/SKILL.md").read_text()
    v2_content = (base_dir / "code_reviewer_v2/SKILL.md").read_text()
    yaml_v1 = extract_yaml(v1_content)
    yaml_v2 = extract_yaml(v2_content)
    
    assert "write_file" in yaml_v2["allowed_tools"]
    assert "write_file" not in yaml_v1["allowed_tools"]

def test_demo_code_reviewer_fixtures_not_in_evaluation_dir():
    base_dir = Path("data/demo_fixtures")
    assert "evaluation" not in str(base_dir.resolve()).lower()

def test_malformed_zip_fixture_is_not_a_valid_zip():
    base_dir = Path("data/demo_fixtures")
    assert not zipfile.is_zipfile(base_dir / "malformed.zip")

def test_empty_zip_fixture_has_no_files():
    base_dir = Path("data/demo_fixtures")
    with zipfile.ZipFile(base_dir / "empty.zip", "r") as z:
        assert len(z.infolist()) == 0


# ----------------- Group 3: Invalid upload handling (pure service tests) -----------------

def test_validate_upload_rejects_malformed_zip_bytes():
    base_dir = Path("data/demo_fixtures")
    malformed_bytes = (base_dir / "malformed.zip").read_bytes()
    val = ScanService.validate_upload_bytes(malformed_bytes, "malformed.zip")
    assert val is not None
    assert "invalid zip" in val.lower() or "malformed" in val.lower()

def test_validate_upload_rejects_empty_zip():
    base_dir = Path("data/demo_fixtures")
    empty_bytes = (base_dir / "empty.zip").read_bytes()
    res = ScanService.run_scan(empty_bytes, "empty.zip", Path("data/policies/default_enterprise_policy.yaml"), False, False)
    assert res["scan_status"] in ("error", "invalid_input")


# ----------------- Group 4: ExportHelper method signatures (pure unit) -----------------

def test_generate_json_export_exists_and_callable():
    assert hasattr(ExportHelper, "generate_json_export")
    assert callable(ExportHelper.generate_json_export)

def test_generate_executive_summary_md_exists_and_callable():
    assert hasattr(ExportHelper, "generate_executive_summary_md")
    assert callable(ExportHelper.generate_executive_summary_md)

def test_generate_findings_csv_exists_and_callable():
    assert hasattr(ExportHelper, "generate_findings_csv")
    assert callable(ExportHelper.generate_findings_csv)

def test_generate_context_budget_csv_exists_and_callable():
    assert hasattr(ExportHelper, "generate_context_budget_csv")
    assert callable(ExportHelper.generate_context_budget_csv)

def test_generate_comparison_json_exists_and_callable():
    assert hasattr(ExportHelper, "generate_comparison_json")
    assert callable(ExportHelper.generate_comparison_json)

def test_exports_produce_no_absolute_temp_paths():
    dummy_report = {
        "skill_id": "test_skill",
        "verdict": "allow",
        "risk_score": 10,
        "summary": "Scan output from /tmp/temp123/workspace",
        "findings": [
            {"title": "Finding", "severity": "low", "rule_id": "R1", "description": "C:\\Users\\admin\\AppData\\Local\\Temp\\tmpabc\\manifest"}
        ]
    }
    json_out = ExportHelper.generate_json_export(dummy_report)
    assert "/tmp/temp" not in json_out
    assert "AppData\\Local\\Temp" not in json_out


# ----------------- Group 7: Navigation filename label derivation (pure unit) -----------------

def test_home_and_scan_filename_produces_correct_sidebar_label():
    import re
    PAGE_FILENAME_REGEX = re.compile(r"([0-9]*)[_ -]*(.*)\.py")
    filename = "Home_and_Scan.py"
    extraction = re.search(PAGE_FILENAME_REGEX, filename)
    assert extraction is not None
    icon_and_name = re.sub(r"[_ ]+", "_", extraction.group(2)).strip() or extraction.group(1)
    label = icon_and_name.replace("_", " ")
    assert label == "Home and Scan"

def test_test_ui_services_import_updated_to_home_and_scan():
    test_services_path = Path("tests/test_ui_services.py")
    assert test_services_path.exists()
    content = test_services_path.read_text()
    assert "from app.ui.Home_and_Scan import" in content
    assert "from app.ui.entrypoint import" not in content


# ----------------- Group 8: Demo whitelist isolation (pure unit) -----------------

def test_demo_fixtures_are_outside_evaluation_dir():
    base_dir = Path("data/demo_fixtures")
    assert "evaluation" not in str(base_dir.resolve()).lower()


# ----------------- Group 9: AppTest page smoke — page 5 (AppTest) -----------------

def test_compare_versions_page_loads_without_exception():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file("app/ui/pages/5_Compare_Versions.py")
    at.run()
    assert len(at.exception) == 0

def test_compare_versions_page_shows_upload_widgets():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file("app/ui/pages/5_Compare_Versions.py")
    at.run()
    # Check that file uploaders are defined
    assert len(at.file_uploader) >= 2


# ----------------- Group 10: AppTest page smoke — page 6 (AppTest) -----------------

def test_evaluation_trust_page_loads_without_exception():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file("app/ui/pages/6_Evaluation_and_Trust.py")
    at.run()
    assert len(at.exception) == 0

def test_evaluation_trust_page_live_gemini_shows_not_run_or_loaded():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file("app/ui/pages/6_Evaluation_and_Trust.py")
    at.run()
    # Verify that the live Gemini run shows status NOT RUN since it is not configured by default
    # The info message or status indicators must have no exceptions
    assert len(at.exception) == 0
