import pytest
from pathlib import Path
from pydantic import ValidationError
from app.core.models import SkillMetadata, OrgPolicy, PolicyContextBudget
from app.core.context import (
    get_approx_token_count,
    split_instructions_and_examples,
    is_binary_file,
    analyze_skill_context,
    analyze_package_context
)

def test_token_approximation():
    text = "hello world"
    # tiktoken gets 2 tokens
    assert get_approx_token_count(text) == 2
    assert get_approx_token_count("") == 0

def test_split_instructions_and_examples():
    instr = "Main instructions here\n\n# Examples\n- Ex 1\n- Ex 2"
    main, ex = split_instructions_and_examples(instr)
    assert "Main instructions here" in main
    assert "# Examples" in ex
    assert "Ex 1" in ex

    instr_no_ex = "Just main instructions"
    main2, ex2 = split_instructions_and_examples(instr_no_ex)
    assert main2 == instr_no_ex
    assert ex2 == ""

def test_is_binary_file():
    assert is_binary_file(Path("test.png")) is True
    assert is_binary_file(Path("test.pdf")) is True
    assert is_binary_file(Path("test.txt")) is False
    assert is_binary_file(Path("SKILL.md")) is False

def test_policy_thresholds_validation():
    # Valid budget thresholds
    budget = PolicyContextBudget(
        max_skill_tokens=10000,
        max_package_tokens=50000,
        threshold_low=2000,
        threshold_moderate=5000,
        threshold_high=9000
    )
    assert budget.threshold_low == 2000

    # Invalid budget validation (low > moderate)
    with pytest.raises(ValidationError):
        PolicyContextBudget(
            max_skill_tokens=10000,
            max_package_tokens=50000,
            threshold_low=6000,
            threshold_moderate=5000,
            threshold_high=9000
        )

    # Invalid budget validation (high > max_skill)
    with pytest.raises(ValidationError):
        PolicyContextBudget(
            max_skill_tokens=8000,
            max_package_tokens=50000,
            threshold_low=2000,
            threshold_moderate=5000,
            threshold_high=9000
        )

    # Invalid budget validation (max_skill > max_package)
    with pytest.raises(ValidationError):
        PolicyContextBudget(
            max_skill_tokens=60000,
            max_package_tokens=50000,
            threshold_low=2000,
            threshold_moderate=5000,
            threshold_high=9000
        )

def test_skill_context_budget_analysis(tmp_path):
    # Setup files in tmp_path
    skill_folder = tmp_path / "test_skill"
    skill_folder.mkdir()
    
    skill_md = skill_folder / "SKILL.md"
    skill_md.write_text(
        "---\n"
        "skill_id: test_skill\n"
        "name: Test Skill\n"
        "version: 1.0.0\n"
        "description: This is a description of the test skill.\n"
        "intended_use: Perform unit tests.\n"
        "references:\n"
        "  - ref1.txt\n"
        "  - ref2.png\n"
        "  - ref_missing.txt\n"
        "---\n"
        "# Instructions\n"
        "These are the core instructions.\n"
        "# Examples\n"
        "- Here is an example of usage.\n",
        encoding='utf-8'
    )
    
    # Create reference files
    (skill_folder / "ref1.txt").write_text("Hello from reference text file.", encoding='utf-8')
    # Create binary reference (empty)
    (skill_folder / "ref2.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")

    metadata = SkillMetadata(
        skill_id="test_skill",
        name="Test Skill",
        version="1.0.0",
        description="This is a description of the test skill.",
        intended_use="Perform unit tests.",
        instructions="Core instructions.\n# Examples\n- Ex",
        references=["ref1.txt", "ref2.png", "ref_missing.txt"]
    )
    
    policy = OrgPolicy(
        policy_name="Test Policy",
        version="1.0",
        context_budget=PolicyContextBudget(
            max_skill_tokens=5000,
            max_package_tokens=20000,
            threshold_low=10,
            threshold_moderate=50,
            threshold_high=100
        )
    )

    global_refs = set()
    analysis = analyze_skill_context(
        skill_id="test_skill",
        metadata=metadata,
        skill_folder=skill_folder,
        all_skills_metadata={"test_skill": metadata},
        policy=policy,
        global_counted_references=global_refs
    )

    # 1. Verification of components
    assert analysis.skill_id == "test_skill"
    assert len(analysis.components) > 0

    # YAML metadata component excludes description
    yaml_comp = next(c for c in analysis.components if c.component_type == "yaml_metadata")
    assert yaml_comp.token_count > 0
    # Description component contains the description tokens
    desc_comp = next(c for c in analysis.components if c.component_type == "description")
    assert desc_comp.token_count > 0

    # Instructions vs Examples splitting
    main_comp = next(c for c in analysis.components if c.component_type == "main_instructions")
    ex_comp = next(c for c in analysis.components if c.component_type == "examples")
    assert main_comp.token_count > 0
    assert ex_comp.token_count > 0

    # Binary handling
    bin_comp = next(c for c in analysis.components if "ref2.png" in c.file_path)
    assert bin_comp.processing_status == "skipped_binary"
    assert bin_comp.token_count == 0
    assert bin_comp.manual_review_required is True

    # Missing reference handling
    missing_comp = next(c for c in analysis.components if "ref_missing.txt" in c.file_path)
    assert missing_comp.processing_status == "error"
    assert missing_comp.token_count == 0
    assert missing_comp.manual_review_required is True

    # Check totals consistency
    # Manual-only files are references, they must be excluded from automatic load totals
    assert analysis.always_loaded_tokens == yaml_comp.token_count + desc_comp.token_count
    assert analysis.loaded_when_required_tokens == main_comp.token_count + ex_comp.token_count
    assert analysis.automatic_context_tokens == analysis.always_loaded_tokens + analysis.loaded_when_required_tokens
    
    # 2. Duplicate reference tracking
    # If ref1.txt is analyzed again, it should count 0 tokens
    analysis_dup = analyze_skill_context(
        skill_id="test_skill_dup",
        metadata=metadata,
        skill_folder=skill_folder,
        all_skills_metadata={"test_skill_dup": metadata},
        policy=policy,
        global_counted_references=global_refs
    )
    dup_ref_comp = next(c for c in analysis_dup.components if "ref1.txt" in c.file_path)
    assert dup_ref_comp.token_count == 0
    assert "Duplicate reference" in dup_ref_comp.reason

    # Package totals check
    pkg_analysis = analyze_package_context(
        {"test_skill": analysis, "test_skill_dup": analysis_dup},
        policy
    )
    assert pkg_analysis.total_skills == 2
    assert pkg_analysis.package_always_loaded_tokens == analysis.always_loaded_tokens + analysis_dup.always_loaded_tokens
    assert pkg_analysis.largest_skill_id == "test_skill"
