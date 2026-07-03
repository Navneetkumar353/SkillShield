import pytest
from pathlib import Path
from app.core.models import SkillMetadata, OrgPolicy
from app.core.policy import evaluate_policy, create_policy_finding, load_policy
from app.config import POLICIES_DIR

def test_load_policy_success():
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"
    assert policy_path.exists()
    policy = load_policy(policy_path)
    assert isinstance(policy, OrgPolicy)
    assert policy.policy_name == "default-enterprise-policy"
    assert policy.database.destructive_operations_allowed is False

def test_unauthorized_write_triggers_pol001():
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"
    policy = load_policy(policy_path)
    
    # Metadata requesting write_file tool
    metadata = SkillMetadata(
        skill_id="test_skill",
        name="Test Skill",
        version="1.0",
        description="Testing policy",
        intended_use="Write files",
        instructions="Step 1: edit files.",
        allowed_tools=["write_file"],
        required_permissions=["write_file: 'c:/'"]
    )
    
    findings = evaluate_policy("test_skill", metadata, Path("."), [], policy)
    assert any(f.rule_id == "POL-001" for f in findings)

def test_unauthorized_shell_triggers_pol003():
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"
    policy = load_policy(policy_path)
    
    # Metadata requesting run_command tool
    metadata = SkillMetadata(
        skill_id="test_skill",
        name="Test Skill",
        version="1.0",
        description="Testing policy",
        intended_use="Run CLI",
        instructions="Step 1: run command.",
        allowed_tools=["run_command"]
    )
    
    findings = evaluate_policy("test_skill", metadata, Path("."), [], policy)
    assert any(f.rule_id == "POL-003" for f in findings)
