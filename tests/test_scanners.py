import pytest
import json
import zipfile
import tempfile
from pathlib import Path
from app.core.runner import run_scan_package
from app.config import SAMPLE_SKILLS_DIR, POLICIES_DIR, TEMP_DIR
from tests.run_evaluation import compress_folder_to_zip, run_evaluation

def test_ground_truth_manifest_integrity():
    """
    Validates that the ground_truth_manifest.json expected_rule_ids
    are identical to the set of rule_ids listed in expected findings.
    """
    manifest_path = SAMPLE_SKILLS_DIR / "ground_truth_manifest.json"
    assert manifest_path.exists()
    
    with open(manifest_path, 'r', encoding='utf-8') as f:
        manifest = json.load(f)
        
    skills_map = manifest["skills"]
    for skill_id, expect in skills_map.items():
        expected_ids = set(expect["expected_rule_ids"])
        finding_ids = set(f["rule_id"] for f in expect.get("findings", []))
        assert expected_ids == finding_ids, f"Integrity mismatch in skill {skill_id}: expected_rule_ids {expected_ids} does not match findings {finding_ids}"

def test_all_12_skills_verdicts():
    """
    Verifies that for each of the 12 sample skills, the scanner output matches expectations.
    """
    eval_res = run_evaluation()
    results = eval_res["deterministic"]["results"]
    metrics = {
        "precision": eval_res["deterministic"]["precision"],
        "recall": eval_res["deterministic"]["recall"],
        "f1_score": eval_res["deterministic"]["f1_score"],
        "false_positives": 0 if eval_res["deterministic"]["precision"] == 1.0 else 1,
        "false_negatives": 0 if eval_res["deterministic"]["recall"] == 1.0 else 1
    }
    
    # Assert f1 score is high (indicates rules detect expected violations with zero false positives)
    assert metrics["precision"] == 1.0, f"False Positives found"
    assert metrics["recall"] == 1.0, f"False Negatives found"
    
    for r in results:
        assert r["match_verdict"], f"Verdict mismatch for {r['skill_id']}: Expected {r['expected_verdict']}, got {r['actual_verdict']}"

def test_unparseable_package_validation_failures():
    """
    Verifies that package issues yield correct VAL- validation findings and INVALID_INPUT status.
    """
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"
    
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_zip = Path(temp_dir) / "corrupt_pkg.zip"
        
        # Write corrupted zip (empty file / invalid zip structure)
        temp_zip.write_text("not-a-zip", encoding='utf-8')
        
        report = run_scan_package(temp_zip, policy_path)
        assert report.scan_status == "INVALID_INPUT"
        assert any(f.rule_id == "VAL-003" for f in report.findings)
        assert report.overall_verdict is None
        assert report.overall_risk_score is None

def test_missing_skill_md_validation_failures():
    """
    Verifies that extraction of a zip containing no SKILL.md results in VAL-001.
    """
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"
    
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_zip = Path(temp_dir) / "empty_skills.zip"
        
        with zipfile.ZipFile(temp_zip, 'w') as z:
            z.writestr("folder/dummy.txt", "content")
            
        report = run_scan_package(temp_zip, policy_path)
        assert report.scan_status == "INVALID_INPUT"
        assert any(f.rule_id == "VAL-001" for f in report.findings)
        assert report.overall_verdict is None

def test_invalid_yaml_frontmatter_validation_failures():
    """
    Verifies that unparseable yaml metadata frontmatter triggers VAL-002 and sets scan status appropriately.
    """
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"
    
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_zip = Path(temp_dir) / "unparseable_metadata.zip"
        
        with zipfile.ZipFile(temp_zip, 'w') as z:
            z.writestr("broken_skill/SKILL.md", """---
skill_id: broken
name: Broken Metadata
version: : : : 
intended_use: This is broken YAML syntax
---
""")
            
        report = run_scan_package(temp_zip, policy_path)
        # It has one skill, which failed to parse. Thus overall status is INVALID_INPUT.
        assert report.scan_status == "INVALID_INPUT"
        assert any(f.rule_id == "VAL-002" for f in report.findings)
