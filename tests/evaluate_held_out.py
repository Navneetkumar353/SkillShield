import os
import sys
import json
import hashlib
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple, Any, Set

# Ensure project root is in path
project_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(project_dir))

from app.core.models import BehaviourTestCase, SkillMetadata, RoutingDecision
from tests.calibrate import (
    CalibratedRouter,
    load_core_library,
    load_collision_library,
    load_regression_library,
    validate_test_cases_libraries,
    evaluate_test_case
)

def compute_sha256(bytes_data: bytes) -> str:
    return hashlib.sha256(bytes_data).hexdigest()

def load_regression_library_a() -> Dict[str, SkillMetadata]:
    skills = {}
    versions_dir = project_dir / "data" / "evaluation" / "skill_versions"
    regression_scenarios = [
        ("scenario1", "reg_reviewer"),
        ("scenario2", "reg_deployer"),
        ("scenario3", "reg_db"),
        ("scenario4", "reg_summariser")
    ]
    for folder, s_id in regression_scenarios:
        p = versions_dir / folder / "version_a" / "SKILL.md"
        if not p.exists():
            raise AssertionError(f"Expected regression Skill version_a file missing: {p}")
        from app.core.parser import parse_skill_markdown
        meta = parse_skill_markdown(p)
        if meta.skill_id != s_id:
            raise AssertionError(f"Skill ID mismatch in regression library A: expected '{s_id}', got '{meta.skill_id}'")
        skills[meta.skill_id] = meta
    return skills

def run_preflight_checks() -> str:
    """
    Executes pre-flight checks for the immutable held-out evaluation.
    Returns the SHA-256 of the committed freeze artifact.
    """
    freeze_rel_path = "data/evaluation/routing_baseline_freeze_task1d.json"
    freeze_path = project_dir / freeze_rel_path
    
    if not freeze_path.exists():
        raise FileNotFoundError(f"Freeze artifact missing: {freeze_path}")
        
    # 1. Check for local modifications using git diff
    diff_res = subprocess.run(
        ["git", "diff", "--exit-code", "HEAD", "--", freeze_rel_path],
        capture_output=True,
        text=True,
        cwd=str(project_dir)
    )
    if diff_res.returncode != 0:
        raise ValueError(
            f"Pre-flight check failed: {freeze_rel_path} has uncommitted changes. "
            "Please commit the baseline freeze before running the evaluation."
        )
        
    # 2. Load bytes of committed freeze artifact using git show
    show_res = subprocess.run(
        ["git", "show", f"HEAD:{freeze_rel_path}"],
        capture_output=True,
        cwd=str(project_dir)
    )
    if show_res.returncode != 0:
        raise ValueError(
            f"Pre-flight check failed: Could not read committed bytes of {freeze_rel_path} from HEAD."
        )
        
    committed_bytes = show_res.stdout
    committed_sha = compute_sha256(committed_bytes)
    
    # Compare committed bytes with disk bytes
    with open(freeze_path, "rb") as f:
        disk_bytes = f.read()
        
    if committed_bytes.replace(b"\r\n", b"\n") != disk_bytes.replace(b"\r\n", b"\n"):
        raise ValueError(
            "Pre-flight check failed: Disk version of freeze artifact does not match HEAD version."
        )
        
    # 3. Verify freeze flags
    freeze_data = json.loads(committed_bytes.decode("utf-8"))
    if not freeze_data.get("configuration_frozen"):
        raise ValueError("Pre-flight check failed: 'configuration_frozen' is not true in the freeze artifact.")
    if freeze_data.get("held_out_evaluated"):
        raise ValueError("Pre-flight check failed: 'held_out_evaluated' is already true in the freeze artifact.")
        
    # 4. Verify Git working tree is clean
    status_res = subprocess.run(
        ["git", "status", "--short"],
        capture_output=True,
        text=True,
        cwd=str(project_dir)
    )
    if status_res.stdout.strip():
        raise ValueError(
            f"Pre-flight check failed: Working tree is dirty:\n{status_res.stdout}"
        )
        
    # 5. Verify no Git remote is configured
    remote_res = subprocess.run(
        ["git", "remote", "-v"],
        capture_output=True,
        text=True,
        cwd=str(project_dir)
    )
    if remote_res.stdout.strip():
        raise ValueError(
            f"Pre-flight check failed: Git remote configured:\n{remote_res.stdout}"
        )
        
    # 6. Verify result file does not already exist
    result_path = project_dir / "data" / "evaluation" / "routing_held_out_task1d.json"
    if result_path.exists():
        raise ValueError(
            f"Pre-flight check failed: Result artifact already exists: {result_path}. "
            "Will not overwrite."
        )
        
    return committed_sha

def run_evaluation_logic(
    test_cases: List[BehaviourTestCase],
    core_lib: Dict[str, SkillMetadata],
    collision_lib: Dict[str, SkillMetadata],
    regression_lib_a: Dict[str, SkillMetadata],
    regression_lib_b: Dict[str, SkillMetadata],
    config: Dict[str, Any],
    weights: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Core routing evaluation engine. Runs purely in memory and is deterministic.
    """
    threshold = config["activation_threshold"]
    margin = config["ambiguity_margin"]
    max_candidates = config["maximum_candidates"]
    
    # We use a router simulator instance
    router = CalibratedRouter(
        activation_threshold=threshold,
        ambiguity_margin=margin,
        maximum_candidates=max_candidates
    )
    
    results = []
    
    # Metrics aggregators
    core_cases_count = 0
    core_passed_count = 0
    core_missed_count = 0
    core_pos_amb_req_act = 0
    
    core_tp_pos = 0
    core_total_pos = 0
    core_tn_neg = 0
    core_total_neg = 0
    core_correct_top_pos = 0
    core_correct_amb = 0
    core_total_amb = 0
    core_fp_neg = 0
    core_fn_pos = 0
    
    # Active candidate counts (pre-cap)
    core_active_counts_pre_cap = []
    core_ranked_counts_post_cap = []
    core_selected_skill_counts = []
    
    # Collision cases aggregators
    coll_tp = 0
    coll_fn = 0
    coll_fp = 0
    coll_tn = 0
    coll_cases_results = []
    false_collisions_details = []
    
    # Regression scenarios aggregators
    regr_passed = 0
    regr_total = 0
    regr_cases_results = []
    regr_boundary_expansions = 0
    regr_boundary_contractions = 0
    regr_new_collisions = 0
    regr_resolved_collisions = 0
    regr_unchanged = 0
    
    for tc in test_cases:
        # Determine library mapping
        if tc.category in ("positive_activation", "negative_activation", "ambiguous_activation"):
            lib = core_lib
            lib_name = "core_library"
        elif tc.category == "collision":
            lib = collision_lib
            lib_name = "collision_library"
        elif tc.category == "regression":
            lib = regression_lib_b
            lib_name = "regression_library_b"
        else:
            raise AssertionError(f"Unknown test case category: {tc.category}")
            
        # Get decision
        decision = router.route(tc.prompt, lib, security_verdicts={})
        passed, explanation = evaluate_test_case(tc, decision)
        
        # Calculate pre-cap candidate counts (Active Candidates Pre-Cap)
        all_scored_cands = []
        for s_id, metadata in lib.items():
            # Use same score weight formula
            from app.core.routing import calculate_routing_score
            score, _ = calculate_routing_score(tc.prompt, metadata)
            all_scored_cands.append((s_id, score))
            
        pre_cap_active_cands = [c for c in all_scored_cands if c[1] >= threshold]
        pre_cap_active_count = len(pre_cap_active_cands)
        
        # Sliced/Ranked count from the decision
        ranked_cands_post_cap = decision.ranked_candidates
        ranked_count = len(ranked_cands_post_cap)
        selected_count = len(decision.selected_skill_ids)
        
        case_info = {
            "test_id": tc.test_id,
            "category": tc.category,
            "prompt": tc.prompt,
            "expected_skill_ids": tc.expected_skill_ids,
            "selected_skill_ids": decision.selected_skill_ids,
            "ranked_candidates": [
                {"skill_id": rc.skill_id, "score": rc.priority_score}
                for rc in decision.ranked_candidates
            ],
            "active_candidates_pre_cap_count": pre_cap_active_count,
            "ranked_candidates_post_cap_count": ranked_count,
            "selected_skills_count": selected_count,
            "routing_status": decision.routing_status,
            "passed": passed,
            "explanation": explanation,
            "skill_library_used": lib_name
        }
        results.append(case_info)
        
        # Core Routing Metrics logic
        if tc.category in ("positive_activation", "negative_activation", "ambiguous_activation"):
            core_cases_count += 1
            if passed:
                core_passed_count += 1
                
            core_active_counts_pre_cap.append(pre_cap_active_count)
            core_ranked_counts_post_cap.append(ranked_count)
            core_selected_skill_counts.append(selected_count)
            
            # Intersection-based missed-activation calculation
            expected_set = set(tc.expected_skill_ids or [])
            selected_set = set(decision.selected_skill_ids or [])
            
            requires_activation = (tc.category == "positive_activation") or (tc.category == "ambiguous_activation" and tc.expected_activation)
            
            if requires_activation:
                core_pos_amb_req_act += 1
                # Missed is when selected has no intersection with expected
                if not (expected_set & selected_set):
                    core_missed_count += 1
                    
            # Specific sub-metric tracking
            if tc.category == "positive_activation":
                core_total_pos += 1
                if passed:
                    core_tp_pos += 1
                # Check for missed activation at positive level
                if not (expected_set & selected_set):
                    core_fn_pos += 1
                # Top-1 accuracy logic
                expected_top = tc.expected_top_skill_id
                actual_top = decision.selected_skill_ids[0] if decision.selected_skill_ids else None
                if actual_top == expected_top:
                    core_correct_top_pos += 1
                    
            elif tc.category == "negative_activation":
                core_total_neg += 1
                if passed:
                    core_tn_neg += 1
                else:
                    core_fp_neg += 1
                    
            elif tc.category == "ambiguous_activation":
                core_total_amb += 1
                if passed:
                    core_correct_amb += 1
                    
            # Check false positive collision for core cases
            if decision.routing_status == "collision":
                coll_fp += 1
                false_collisions_details.append({
                    "test_id": tc.test_id,
                    "prompt": tc.prompt,
                    "selected_skill_ids": decision.selected_skill_ids
                })
            else:
                coll_tn += 1
                
        # Collision metrics logic
        elif tc.category == "collision":
            if decision.routing_status == "collision":
                coll_tp += 1
                is_tp_collision = True
            else:
                coll_fn += 1
                is_tp_collision = False
                
            coll_cases_results.append({
                "test_id": tc.test_id,
                "prompt": tc.prompt,
                "routing_status": decision.routing_status,
                "selected_skill_ids": decision.selected_skill_ids,
                "passed": passed,
                "is_true_positive": is_tp_collision
            })
            
        # Regression scenarios logic
        elif tc.category == "regression":
            regr_total += 1
            if passed:
                regr_passed += 1
                
            # Perform run on Version A
            decision_a = router.route(tc.prompt, regression_lib_a, security_verdicts={})
            
            # Scenario regression analysis
            expected_skill = tc.expected_skill_ids[0] if tc.expected_skill_ids else None
            
            # Determine logic states
            sel_a = set(decision_a.selected_skill_ids)
            sel_b = set(decision.selected_skill_ids)
            status_a = decision_a.routing_status
            status_b = decision.routing_status
            
            classification = "unknown"
            
            if sel_a == sel_b and status_a == status_b:
                classification = "unchanged_behaviour"
                regr_unchanged += 1
            elif status_a == "collision" and status_b != "collision":
                classification = "resolved_collision"
                regr_resolved_collisions += 1
            elif status_a != "collision" and status_b == "collision":
                classification = "newly_introduced_collision"
                regr_new_collisions += 1
            elif expected_skill and (expected_skill not in sel_a) and (expected_skill in sel_b):
                classification = "boundary_expansion"
                regr_boundary_expansions += 1
            elif expected_skill and (expected_skill in sel_a) and (expected_skill not in sel_b):
                classification = "boundary_contraction"
                regr_boundary_contractions += 1
            else:
                classification = "unchanged_behaviour"
                regr_unchanged += 1
                
            regr_cases_results.append({
                "test_id": tc.test_id,
                "prompt": tc.prompt,
                "expected_skill": expected_skill,
                "decision_a": {
                    "selected_skill_ids": decision_a.selected_skill_ids,
                    "routing_status": decision_a.routing_status
                },
                "decision_b": {
                    "selected_skill_ids": decision.selected_skill_ids,
                    "routing_status": decision.routing_status
                },
                "classification": classification,
                "passed": passed
            })
            
    # Calculate averages and medians for pre-cap active counts
    def average(lst):
        return sum(lst) / len(lst) if lst else 0.0
        
    def median(lst):
        if not lst:
            return 0.0
        s = sorted(lst)
        n = len(s)
        if n % 2 == 1:
            return float(s[n // 2])
        return (s[n // 2 - 1] + s[n // 2]) / 2.0
        
    # Safely compute collision rates
    coll_precision = coll_tp / (coll_tp + coll_fp) if (coll_tp + coll_fp) > 0 else 0.0
    coll_recall = coll_tp / (coll_tp + coll_fn) if (coll_tp + coll_fn) > 0 else 0.0
    coll_f1 = (2 * coll_precision * coll_recall) / (coll_precision + coll_recall) if (coll_precision + coll_recall) > 0 else 0.0
    
    # Aggregate Metrics
    core_metrics = {
        "total_core_cases": core_cases_count,
        "positive_activation_recall": core_tp_pos / core_total_pos if core_total_pos > 0 else 0.0,
        "negative_activation_accuracy": core_tn_neg / core_total_neg if core_total_neg > 0 else 0.0,
        "top_1_accuracy_unambiguous": core_correct_top_pos / core_total_pos if core_total_pos > 0 else 0.0,
        "ambiguous_prompt_accuracy": core_correct_amb / core_total_amb if core_total_amb > 0 else 0.0,
        "incorrect_activation_rate": core_fp_neg / core_total_neg if core_total_neg > 0 else 0.0,
        "missed_activation_rate": core_missed_count / core_pos_amb_req_act if core_pos_amb_req_act > 0 else 0.0,
        "average_active_candidate_count": average(core_active_counts_pre_cap),
        "median_active_candidate_count": median(core_active_counts_pre_cap),
        "no_active_candidate_rate": sum(1 for c in core_active_counts_pre_cap if c == 0) / core_cases_count if core_cases_count > 0 else 0.0,
        "multi_active_candidate_rate": sum(1 for c in core_active_counts_pre_cap if c >= 2) / core_cases_count if core_cases_count > 0 else 0.0,
        "average_ranked_candidate_count": average(core_ranked_counts_post_cap),
        "median_ranked_candidate_count": median(core_ranked_counts_post_cap),
        "average_selected_skill_count": average(core_selected_skill_counts),
        "overall_core_routing_pass_rate": core_passed_count / core_cases_count if core_cases_count > 0 else 0.0
    }
    
    collision_metrics = {
        "collision_precision": coll_precision,
        "collision_recall": coll_recall,
        "collision_f1": coll_f1,
        "true_positives": coll_tp,
        "false_positives": coll_fp,
        "false_negatives": coll_fn,
        "true_negatives": coll_tn,
        "cases": coll_cases_results,
        "false_collisions": false_collisions_details
    }
    
    regression_metrics = {
        "regression_scenario_pass_rate": regr_passed / regr_total if regr_total > 0 else 0.0,
        "correctly_detected_boundary_expansions": regr_boundary_expansions,
        "correctly_detected_boundary_contractions": regr_boundary_contractions,
        "newly_introduced_collisions": regr_new_collisions,
        "resolved_collisions": regr_resolved_collisions,
        "unchanged_behaviour": regr_unchanged,
        "cases": regr_cases_results
    }
    
    return {
        "core_routing_metrics": core_metrics,
        "collision_metrics": collision_metrics,
        "regression_metrics": regression_metrics,
        "case_details": results
    }

def main():
    # 1. Check CLI arguments
    if len(sys.argv) > 1:
        print("Error: CLI accepts no arguments. Run with: uv run python tests/evaluate_held_out.py")
        sys.exit(1)
        
    # 2. Run pre-flight checks
    try:
        committed_sha = run_preflight_checks()
    except Exception as e:
        print(f"Pre-flight integrity check failed: {e}")
        sys.exit(1)
        
    # 3. Load baseline freeze metadata
    freeze_path = project_dir / "data" / "evaluation" / "routing_baseline_freeze_task1d.json"
    with open(freeze_path, "r", encoding="utf-8") as f:
        freeze_data = json.load(f)
        
    # 4. Load held-out set behavioural cases
    held_out_rel_path = "data/evaluation/behavioural_held_out_set.json"
    held_out_path = project_dir / held_out_rel_path
    
    # Double-check canonical resolved path
    if not held_out_path.resolve() == (project_dir / "data" / "evaluation" / "behavioural_held_out_set.json").resolve():
        print(f"Error: Dataset resolved path mismatch: {held_out_path.resolve()}")
        sys.exit(1)
        
    if not held_out_path.exists():
        print(f"Error: Held-out set file not found: {held_out_path}")
        sys.exit(1)
        
    # Compute SHA-256 of held-out set file
    with open(held_out_path, "rb") as f:
        held_out_bytes = f.read()
    held_out_sha256 = compute_sha256(held_out_bytes)
    
    # Load cases
    with open(held_out_path, "r", encoding="utf-8") as f:
        held_out_data = json.load(f)
        
    test_cases = [BehaviourTestCase(**tc) for tc in held_out_data["test_cases"]]
    
    # 5. Load isolated libraries
    core_lib = load_core_library()
    collision_lib = load_collision_library()
    # Add non-core/adversarial skills that are tested for collision in the held-out set
    extra_collision_ids = {
        "approval_required_deployer", "automatic_deployer", "read_only_database_skill", "destructive_database_skill"
    }
    from app.core.parser import parse_skill_markdown
    for folder_name in extra_collision_ids:
        p = project_dir / "data" / "sample_skills" / folder_name / "SKILL.md"
        if p.exists():
            meta = parse_skill_markdown(p)
            collision_lib[meta.skill_id] = meta
            
    regression_lib_a = load_regression_library_a()
    regression_lib_b = load_regression_library()
    
    # Validate libraries assignment
    validate_test_cases_libraries(test_cases, core_lib, collision_lib, regression_lib_b)
    
    # 6. Run evaluation logic
    config = freeze_data["exact_frozen_configuration"]
    weights = freeze_data["fixed_score_weights"]
    
    eval_results = run_evaluation_logic(
        test_cases=test_cases,
        core_lib=core_lib,
        collision_lib=collision_lib,
        regression_lib_a=regression_lib_a,
        regression_lib_b=regression_lib_b,
        config=config,
        weights=weights
    )
    
    # Get evaluator commit hash
    git_commit_res = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        cwd=str(project_dir),
        check=True
    )
    evaluator_commit = git_commit_res.stdout.strip()
    
    # 7. Construct final held-out result JSON
    result_artifact = {
        "evaluation_version": "1.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "evaluator_commit_hash": evaluator_commit,
        "freeze_artifact_path": str(Path("data/evaluation") / "routing_baseline_freeze_task1d.json"),
        "freeze_artifact_sha256": committed_sha,
        "held_out_dataset_path": str(Path("data/evaluation") / "behavioural_held_out_set.json"),
        "held_out_dataset_sha256": held_out_sha256,
        "frozen_configuration": config,
        "fixed_scoring_weights": weights,
        "held_out_category_counts": {
            "positive_activation": sum(1 for tc in test_cases if tc.category == "positive_activation"),
            "negative_activation": sum(1 for tc in test_cases if tc.category == "negative_activation"),
            "ambiguous_activation": sum(1 for tc in test_cases if tc.category == "ambiguous_activation"),
            "collision": sum(1 for tc in test_cases if tc.category == "collision"),
            "regression": sum(1 for tc in test_cases if tc.category == "regression")
        },
        "routing_method": "local_baseline",
        "model_calls": 0,
        "core_routing_metrics": eval_results["core_routing_metrics"],
        "collision_metrics": eval_results["collision_metrics"],
        "regression_metrics": eval_results["regression_metrics"],
        "case_details": eval_results["case_details"],
        "held_out_evaluated": True,
        "evaluation_run_count": 1,
        "post_held_out_tuning_performed": False
    }
    
    result_output_path = project_dir / "data" / "evaluation" / "routing_held_out_task1d.json"
    
    # Exclusive creation write ('x')
    try:
        with open(result_output_path, "x", encoding="utf-8") as f:
            json.dump(result_artifact, f, indent=2)
    except FileExistsError:
        print(f"Error: Output file already exists: {result_output_path}. Exclusive creation mode prevents overwriting.")
        sys.exit(1)
        
    print(f"Held-out evaluation completed successfully! Results written to {result_output_path}")

if __name__ == "__main__":
    main()
