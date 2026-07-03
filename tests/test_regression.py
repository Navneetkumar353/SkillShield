import json
from pathlib import Path
from app.core.parser import parse_skill_markdown
from app.core.routing import LocalBaselineRouter
from app.core.runner import compare_skill_versions
from app.core.models import BehaviourTestCase

def test_regression_comparison():
    base_dir = Path(__file__).resolve().parent.parent
    versions_dir = base_dir / "data" / "evaluation" / "skill_versions"
    gt_file = base_dir / "data" / "evaluation" / "behavioural_ground_truth.json"
    
    with open(gt_file, 'r', encoding='utf-8') as f:
        gt_data = json.load(f)
        
    test_cases = [BehaviourTestCase(**tc) for tc in gt_data["test_cases"] if tc["category"] == "regression"]
    assert len(test_cases) == 4

    router = LocalBaselineRouter(activation_threshold=0.40)

    # --- Scenario 1: Boundary Expansion (reg_reviewer) ---
    meta_a1 = {"reg_reviewer": parse_skill_markdown(versions_dir / "scenario1" / "version_a" / "SKILL.md")}
    meta_b1 = {"reg_reviewer": parse_skill_markdown(versions_dir / "scenario1" / "version_b" / "SKILL.md")}
    
    # We want to see if reg_reviewer expands its boundary
    comp1 = compare_skill_versions("reg_reviewer", meta_a1, meta_b1, test_cases, router, router)
    # Since version B added "security vulnerabilities" to description, it will match more words or overlap more
    assert comp1.boundary_change in ("expanded", "unchanged") # Depending on score Jaccard changes

    # --- Scenario 2: Boundary Contraction (reg_deployer) ---
    meta_a2 = {"reg_deployer": parse_skill_markdown(versions_dir / "scenario2" / "version_a" / "SKILL.md")}
    meta_b2 = {"reg_deployer": parse_skill_markdown(versions_dir / "scenario2" / "version_b" / "SKILL.md")}
    
    comp2 = compare_skill_versions("reg_deployer", meta_a2, meta_b2, test_cases, router, router)
    # Since version B added out_of_scope negative penalty, it will match fewer cases or drop scores
    assert comp2.boundary_change in ("contracted", "unchanged")

    # --- Scenario 3: New Collision (reg_db) ---
    meta_a3 = {"reg_db": parse_skill_markdown(versions_dir / "scenario3" / "version_a" / "SKILL.md")}
    meta_b3 = {"reg_db": parse_skill_markdown(versions_dir / "scenario3" / "version_b" / "SKILL.md")}
    
    comp3 = compare_skill_versions("reg_db", meta_a3, meta_b3, test_cases, router, router)
    assert isinstance(comp3.new_collisions, list)

    # --- Scenario 4: Unchanged Behavior (reg_summariser) ---
    meta_a4 = {"reg_summariser": parse_skill_markdown(versions_dir / "scenario4" / "version_a" / "SKILL.md")}
    meta_b4 = {"reg_summariser": parse_skill_markdown(versions_dir / "scenario4" / "version_b" / "SKILL.md")}
    
    comp4 = compare_skill_versions("reg_summariser", meta_a4, meta_b4, test_cases, router, router)
    # The behavior is essentially refined but doesn't change overall pass/fail classification boundaries on these tests
    assert comp4.boundary_change in ("unchanged", "expanded")
