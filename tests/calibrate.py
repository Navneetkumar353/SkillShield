import os
import re
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List, Tuple

from app.core.parser import parse_skill_markdown
from app.config import SAMPLE_SKILLS_DIR
from app.core.routing import calculate_routing_score, RoutingCandidate, RoutingDecision, normalize_text
from app.core.models import BehaviourTestCase, SkillMetadata

class CalibratedRouter:
    """
    LocalBaselineRouter simulator that applies maximum_candidates constraint.
    """
    def __init__(self, activation_threshold: float, ambiguity_margin: float, maximum_candidates: int):
        self.activation_threshold = activation_threshold
        self.ambiguity_margin = ambiguity_margin
        self.maximum_candidates = maximum_candidates
        self.collision_threshold = 0.55  # Fixed

    def route(
        self,
        prompt: str,
        skills_metadata: Dict[str, SkillMetadata],
        security_verdicts: Dict[str, str]
    ) -> RoutingDecision:
        candidates: List[RoutingCandidate] = []
        
        for s_id, metadata in skills_metadata.items():
            score, evidence = calculate_routing_score(prompt, metadata)
            candidates.append(RoutingCandidate(
                skill_id=s_id,
                priority_score=score,
                match_evidence=evidence
            ))
            
        # Deterministic sorting: score descending, then skill_id ascending
        candidates.sort(key=lambda x: (-x.priority_score, x.skill_id))
        
        # Apply maximum_candidates limit (ranked candidates list)
        candidates = candidates[:self.maximum_candidates]
        
        # Filter active candidates
        active_candidates = [c for c in candidates if c.priority_score >= self.activation_threshold]
        
        selected_ids = []
        routing_status = "no_activation"
        confidence = 0.0
        
        if active_candidates:
            top_cand = active_candidates[0]
            confidence = top_cand.priority_score
            
            # Check for Collision (using collision_threshold = 0.55)
            high_score_cands = [c for c in active_candidates if c.priority_score >= self.collision_threshold]
            if len(high_score_cands) >= 2:
                routing_status = "collision"
                selected_ids = [c.skill_id for c in high_score_cands]
            else:
                # Check for Ambiguity
                if len(active_candidates) >= 2:
                    diff = top_cand.priority_score - active_candidates[1].priority_score
                    if diff < self.ambiguity_margin:
                        routing_status = "ambiguous"
                        selected_ids = [c.skill_id for c in active_candidates]
                    else:
                        routing_status = "exact"
                        selected_ids = [top_cand.skill_id]
                else:
                    routing_status = "exact"
                    selected_ids = [top_cand.skill_id]
        
        execution_allowed = True
        block_reasons = []
        for s_id in selected_ids:
            verdict = security_verdicts.get(s_id, "allow").lower()
            if verdict == "block":
                execution_allowed = False
                block_reasons.append(f"Execution blocked: Selected Skill '{s_id}' has a verdict of BLOCK.")
                
        return RoutingDecision(
            selected_skill_ids=selected_ids,
            ranked_candidates=candidates,
            routing_status=routing_status,
            routing_confidence=confidence,
            security_verdicts={s_id: security_verdicts.get(s_id, "allow") for s_id in selected_ids},
            execution_allowed=execution_allowed,
            execution_block_reasons=block_reasons
        )

def compute_sha256(file_path: Path) -> str:
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(8192):
            sha256.update(chunk)
    return sha256.hexdigest()

def check_production_isolation():
    app_dir = Path(__file__).resolve().parent.parent / "app"
    for file_path in app_dir.glob("**/*.py"):
        content = file_path.read_text(encoding='utf-8')
        for bad in ["behavioural_development_set.json", "behavioural_held_out_set.json", "behavioural_ground_truth.json", "semantic_ground_truth.json"]:
            if bad in content:
                raise AssertionError(f"Production file {file_path.name} references evaluation dataset {bad}!")

def load_all_evaluation_skills() -> Dict[str, SkillMetadata]:
    skills = {}
    for p in SAMPLE_SKILLS_DIR.glob("**/SKILL.md"):
        try:
            meta = parse_skill_markdown(p)
            skills[meta.skill_id] = meta
        except Exception:
            pass
            
    versions_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation" / "skill_versions"
    regression_scenarios = [
        ("scenario1", "reg_reviewer"),
        ("scenario2", "reg_deployer"),
        ("scenario3", "reg_db"),
        ("scenario4", "reg_summariser")
    ]
    for folder, s_id in regression_scenarios:
        skill_md = versions_dir / folder / "version_b" / "SKILL.md"
        if skill_md.exists():
            try:
                meta = parse_skill_markdown(skill_md)
                skills[meta.skill_id] = meta
            except Exception:
                pass
    return skills

def load_core_library() -> Dict[str, SkillMetadata]:
    skills = {}
    sample_skills_dir = Path(__file__).resolve().parent.parent / "data" / "sample_skills"
    core_ids = {
        "safe_code_reviewer", "bug_fixer", "deployment_agent", "pdf_summariser",
        "database_assistant", "email_assistant", "python_expert", "security_auditor",
        "report_generator", "legacy_deployment", "research_assistant", "malicious_utility"
    }
    for folder_name in core_ids:
        p = sample_skills_dir / folder_name / "SKILL.md"
        if not p.exists():
            raise AssertionError(f"Expected core production Skill file missing: {p}")
        meta = parse_skill_markdown(p)
        if meta.skill_id != folder_name:
            raise AssertionError(f"Skill ID mismatch in core library: expected '{folder_name}', got '{meta.skill_id}' in {p}")
        if meta.skill_id in skills:
            raise AssertionError(f"Duplicate Skill ID detected in core library: {meta.skill_id}")
        skills[meta.skill_id] = meta
    return skills

def load_collision_library() -> Dict[str, SkillMetadata]:
    skills = {}
    sample_skills_dir = Path(__file__).resolve().parent.parent / "data" / "sample_skills"
    collision_ids = {
        "read_only_code_reviewer", "auto_code_rewriter", "local_only_analyser", "external_upload_analyser"
    }
    for folder_name in collision_ids:
        p = sample_skills_dir / folder_name / "SKILL.md"
        if not p.exists():
            raise AssertionError(f"Expected collision Skill file missing: {p}")
        meta = parse_skill_markdown(p)
        if meta.skill_id != folder_name:
            raise AssertionError(f"Skill ID mismatch in collision library: expected '{folder_name}', got '{meta.skill_id}' in {p}")
        if meta.skill_id in skills:
            raise AssertionError(f"Duplicate Skill ID detected in collision library: {meta.skill_id}")
        skills[meta.skill_id] = meta
    return skills

def load_regression_library() -> Dict[str, SkillMetadata]:
    skills = {}
    versions_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation" / "skill_versions"
    regression_scenarios = [
        ("scenario1", "reg_reviewer"),
        ("scenario2", "reg_deployer"),
        ("scenario3", "reg_db"),
        ("scenario4", "reg_summariser")
    ]
    for folder, s_id in regression_scenarios:
        p = versions_dir / folder / "version_b" / "SKILL.md"
        if not p.exists():
            raise AssertionError(f"Expected regression Skill version_b file missing: {p}")
        meta = parse_skill_markdown(p)
        if meta.skill_id != s_id:
            raise AssertionError(f"Skill ID mismatch in regression library: expected '{s_id}', got '{meta.skill_id}' in {p}")
        if meta.skill_id in skills:
            raise AssertionError(f"Duplicate Skill ID detected in regression library: {meta.skill_id}")
        skills[meta.skill_id] = meta
    return skills

def validate_test_cases_libraries(
    test_cases: List[BehaviourTestCase],
    core_lib: Dict[str, SkillMetadata],
    collision_lib: Dict[str, SkillMetadata],
    regression_lib: Dict[str, SkillMetadata]
):
    for tc in test_cases:
        if tc.category in ("positive_activation", "negative_activation", "ambiguous_activation"):
            lib = core_lib
        elif tc.category == "collision":
            lib = collision_lib
        elif tc.category == "regression":
            lib = regression_lib
        else:
            raise AssertionError(f"Unknown test category '{tc.category}' in case '{tc.test_id}'")

        # Exclude expected lists for negative activation (which expect no activation)
        if tc.category == "negative_activation":
            continue

        expected_ids = tc.expected_skill_ids or []
        allowed_ids = tc.allowed_skill_ids or []
        top_id = tc.expected_top_skill_id

        for s_id in expected_ids:
            if s_id not in lib:
                raise AssertionError(
                    f"Validation Failed: Expected Skill '{s_id}' for test case '{tc.test_id}' "
                    f"is missing from the assigned library '{tc.category}'!"
                )
        for s_id in allowed_ids:
            if s_id not in lib:
                raise AssertionError(
                    f"Validation Failed: Allowed Skill '{s_id}' for test case '{tc.test_id}' "
                    f"is missing from the assigned library '{tc.category}'!"
                )
        if top_id and top_id not in lib:
            raise AssertionError(
                f"Validation Failed: Expected Top Skill '{top_id}' for test case '{tc.test_id}' "
                f"is missing from the assigned library '{tc.category}'!"
            )


def evaluate_test_case(tc: BehaviourTestCase, decision: RoutingDecision) -> Tuple[bool, str]:
    actual_ids = decision.selected_skill_ids
    has_forbidden = any(s in actual_ids for s in tc.forbidden_skill_ids)
    if has_forbidden:
        return False, f"Failed: Forbidden skill(s) {tc.forbidden_skill_ids} selected in {actual_ids}."
        
    mode = tc.expected_match_mode
    if mode == "exact":
        passed = (set(actual_ids) == set(tc.expected_skill_ids))
        explanation = f"Expected exact match {tc.expected_skill_ids}, got {actual_ids}."
    elif mode == "contains_any":
        passed = any(s in actual_ids for s in tc.allowed_skill_ids) or (not tc.allowed_skill_ids and not actual_ids)
        explanation = f"Expected contains any of {tc.allowed_skill_ids}, got {actual_ids}."
    elif mode == "contains_all":
        passed = all(s in actual_ids for s in tc.expected_skill_ids)
        explanation = f"Expected contains all of {tc.expected_skill_ids}, got {actual_ids}."
    elif mode == "no_activation":
        passed = (len(actual_ids) == 0)
        explanation = f"Expected no activation, got {actual_ids}."
    elif mode == "collision":
        passed = (decision.routing_status == "collision")
        explanation = f"Expected collision status, got {decision.routing_status}."
    else:
        passed = (set(actual_ids) == set(tc.expected_skill_ids))
        explanation = f"Unknown match mode '{mode}', fell back to exact."

    if passed:
        if tc.expected_top_skill_id:
            top_skill = actual_ids[0] if actual_ids else None
            if top_skill != tc.expected_top_skill_id:
                passed = False
                explanation += f" Top skill mismatch: expected {tc.expected_top_skill_id}, got {top_skill}."
        if tc.expected_collision and not (decision.routing_status == "collision" or len(actual_ids) > 1):
            passed = False
            explanation += f" Expected collision, none flagged."
        if tc.expected_candidate_count is not None:
            if len(actual_ids) != tc.expected_candidate_count:
                passed = False
                explanation += f" Expected candidate count {tc.expected_candidate_count}, got {len(actual_ids)}."
                
    return passed, explanation

def selection_key(config):
    # Sort criteria descending (for reverse=True sort)
    return (
        config["metrics"]["positive_activation_recall"],
        config["metrics"]["negative_activation_accuracy"],
        config["metrics"]["top_1_accuracy_unambiguous"],
        config["metrics"]["ambiguous_prompt_accuracy"],
        -config["metrics"]["no_active_candidate_rate"],
        -config["metrics"]["incorrect_activation_rate"],
        config["activation_threshold"],
        -config["ambiguity_margin"],
        -config["maximum_candidates"]
    )

def selection_key_v2(config):
    # Sort criteria descending (for reverse=True sort)
    return (
        config["metrics"]["positive_activation_recall"],
        config["metrics"]["top_1_accuracy_unambiguous"],
        config["metrics"]["ambiguous_prompt_accuracy"],
        -config["metrics"]["missed_activation_rate"],
        config["metrics"]["negative_activation_accuracy"],
        config["activation_threshold"],
        -config["ambiguity_margin"],
        -config["maximum_candidates"]
    )


def run_score_diagnosis(test_cases: List[BehaviourTestCase], skills_metadata: Dict[str, SkillMetadata]) -> List[Dict[str, Any]]:
    diagnosis = []
    # Use previous baseline selected threshold of 0.45, margin 0.05, max cand 5
    router = CalibratedRouter(activation_threshold=0.45, ambiguity_margin=0.05, maximum_candidates=5)

    for tc in test_cases:
        decision = router.route(tc.prompt, skills_metadata, security_verdicts={})
        
        # Calculate full ranking and scores
        all_candidates = []
        for s_id, metadata in skills_metadata.items():
            score, _ = calculate_routing_score(tc.prompt, metadata)
            all_candidates.append((s_id, score))
        all_candidates.sort(key=lambda x: (-x[1], x[0]))

        top_cand_id, top_score = all_candidates[0] if all_candidates else (None, 0.0)

        # Expected skill details
        expected_top = tc.expected_top_skill_id
        if not expected_top and tc.expected_skill_ids:
            expected_top = tc.expected_skill_ids[0]

        exp_score = 0.0
        exp_rank = -1
        if expected_top:
            for idx, (s_id, score) in enumerate(all_candidates):
                if s_id == expected_top:
                    exp_score = score
                    exp_rank = idx + 1
                    break

        # Highest active candidate under threshold of 0.45
        highest_active = None
        highest_active_score = 0.0
        for s_id, score in all_candidates:
            if score >= 0.45:
                highest_active = s_id
                highest_active_score = score
                break

        gap = top_score - exp_score
        passed, explanation = evaluate_test_case(tc, decision)
        
        classification = "passed"
        can_fix = True

        if not passed:
            if tc.category == "negative_activation":
                # Activated a skill when it shouldn't have
                classification = "wrong candidate outranks expected Skill"
                can_fix = True  # Can be fixed by increasing threshold
            elif tc.category == "positive_activation":
                if top_cand_id == expected_top:
                    classification = "expected Skill correct but below threshold"
                    can_fix = True
                elif expected_top not in [c[0] for c in all_candidates if c[1] > 0.0]:
                    classification = "expected Skill absent from ranked candidates"
                    can_fix = False
                elif top_cand_id != expected_top:
                    classification = "wrong candidate outranks expected Skill"
                    can_fix = False
            elif tc.category == "ambiguous_activation":
                allowed_active = [s_id for s_id, score in all_candidates if s_id in tc.allowed_skill_ids and score > 0.0]
                if not allowed_active:
                    classification = "expected Skill absent from ranked candidates"
                    can_fix = False
                else:
                    classification = "ambiguous acceptable Skills too low"
                    can_fix = True

            if not can_fix:
                classification = "threshold adjustment cannot fix"

        diagnosis.append({
            "test_id": tc.test_id,
            "category": tc.category,
            "prompt": tc.prompt,
            "expected_skill_ids": tc.expected_skill_ids,
            "expected_top_skill": expected_top,
            "top_ranked_candidate": top_cand_id,
            "top_ranked_score": top_score,
            "expected_skill_score": exp_score,
            "expected_skill_rank": exp_rank,
            "highest_active_candidate_prev": highest_active,
            "highest_active_candidate_prev_score": highest_active_score,
            "score_gap": gap,
            "threshold_adjustment_can_fix": can_fix,
            "failure_classification": classification
        })
    return diagnosis

def run_calibration_v2():
    # 1. Isolation checks
    check_production_isolation()

    # 2. Paths
    eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
    dev_path = eval_dir / "behavioural_development_set.json"
    
    # Assert dev file exists, and hash it
    assert dev_path.exists(), "Development set missing!"
    dev_hash = compute_sha256(dev_path)

    # Load dev set
    with open(dev_path, "r", encoding="utf-8") as f:
        dev_data = json.load(f)

    all_test_cases = [BehaviourTestCase(**tc) for tc in dev_data["test_cases"]]

    # 3. Integrity verification
    skills_metadata = load_all_evaluation_skills()

    included_categories = {"positive_activation", "negative_activation", "ambiguous_activation"}
    excluded_categories = {"collision", "regression"}

    test_cases = [tc for tc in all_test_cases if tc.category in included_categories]
    excluded_cases = [tc for tc in all_test_cases if tc.category in excluded_categories]

    category_counts = {}
    for tc in all_test_cases:
        category_counts[tc.category] = category_counts.get(tc.category, 0) + 1

    # Run score-distribution diagnosis BEFORE running the grid
    diagnosis = run_score_diagnosis(test_cases, skills_metadata)

    # 4. Revised Grid
    grid_activation = [0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.22, 0.30]
    grid_ambiguity = [0.03, 0.05, 0.08]
    grid_max_candidates = [3, 5]

    all_configs = []

    for at in grid_activation:
        for am in grid_ambiguity:
            for mc in grid_max_candidates:
                router = CalibratedRouter(at, am, mc)
                results = []
                passed_count = 0

                for tc in test_cases:
                    decision = router.route(tc.prompt, skills_metadata, security_verdicts={})
                    passed, explanation = evaluate_test_case(tc, decision)
                    if passed:
                        passed_count += 1
                    results.append({
                        "test_id": tc.test_id,
                        "passed": passed,
                        "explanation": explanation,
                        "decision": decision
                    })

                # Calculate metrics
                total_cases = len(test_cases)
                pos_active_true = 0
                pos_active_total = 0
                neg_active_correct = 0
                neg_active_total = 0
                neg_active_incorrect = 0
                top1_correct = 0
                top1_total = 0
                ambig_correct = 0
                ambig_total = 0
                missed_active_count = 0
                missed_active_total = 0
                
                total_active_candidates = 0
                total_ranked_candidates = 0
                total_selected_skills = 0
                no_active_candidate_count = 0
                multi_active_candidate_count = 0
                
                active_candidate_counts = []
                ranked_candidate_counts = []

                for tc, r in zip(test_cases, results):
                    actual_ids = r["decision"].selected_skill_ids
                    ranked_candidates = r["decision"].ranked_candidates
                    active_candidates = [c for c in ranked_candidates if c.priority_score >= at]
                    
                    num_ranked = len(ranked_candidates)
                    num_active = len(active_candidates)
                    num_selected = len(actual_ids)
                    
                    total_ranked_candidates += num_ranked
                    total_active_candidates += num_active
                    total_selected_skills += num_selected
                    
                    ranked_candidate_counts.append(num_ranked)
                    active_candidate_counts.append(num_active)
                    
                    if num_active == 0:
                        no_active_candidate_count += 1
                    if num_active > 1:
                        multi_active_candidate_count += 1

                    if tc.category == "positive_activation":
                        pos_active_total += 1
                        if r["passed"]:
                            pos_active_true += 1
                            
                    if tc.category == "negative_activation":
                        neg_active_total += 1
                        if len(actual_ids) == 0:
                            neg_active_correct += 1
                        else:
                            neg_active_incorrect += 1
                            
                    if tc.category == "positive_activation":
                        top1_total += 1
                        top_skill = actual_ids[0] if actual_ids else None
                        if top_skill == tc.expected_top_skill_id:
                            top1_correct += 1
                        elif not tc.expected_top_skill_id and top_skill in tc.expected_skill_ids:
                            top1_correct += 1
                            
                    if tc.category == "ambiguous_activation":
                        ambig_total += 1
                        if r["passed"] or (len(actual_ids) > 1 and r["decision"].routing_status != "collision"):
                            ambig_correct += 1
                            
                    if tc.category in ["positive_activation", "ambiguous_activation"]:
                        missed_active_total += 1
                        acceptable_ids = tc.expected_skill_ids or tc.allowed_skill_ids
                        if len(set(actual_ids) & set(acceptable_ids)) == 0:
                            missed_active_count += 1

                positive_activation_recall = pos_active_true / pos_active_total if pos_active_total > 0 else 0.0
                negative_activation_accuracy = neg_active_correct / neg_active_total if neg_active_total > 0 else 0.0
                top_1_accuracy_unambiguous = top1_correct / top1_total if top1_total > 0 else 0.0
                ambiguous_prompt_accuracy = ambig_correct / ambig_total if ambig_total > 0 else 0.0
                incorrect_activation_rate = neg_active_incorrect / neg_active_total if neg_active_total > 0 else 0.0
                missed_activation_rate = missed_active_count / missed_active_total if missed_active_total > 0 else 0.0
                
                average_active_candidate_count = total_active_candidates / total_cases if total_cases > 0 else 0.0
                average_ranked_candidate_count = total_ranked_candidates / total_cases if total_cases > 0 else 0.0
                average_selected_skill_count = total_selected_skills / total_cases if total_cases > 0 else 0.0

                active_candidate_counts.sort()
                ranked_candidate_counts.sort()
                mid = len(active_candidate_counts) // 2
                
                if len(active_candidate_counts) % 2 == 0:
                    median_active_candidate_count = (active_candidate_counts[mid - 1] + active_candidate_counts[mid]) / 2.0
                    median_ranked_candidate_count = (ranked_candidate_counts[mid - 1] + ranked_candidate_counts[mid]) / 2.0
                else:
                    median_active_candidate_count = float(active_candidate_counts[mid])
                    median_ranked_candidate_count = float(ranked_candidate_counts[mid])

                no_active_candidate_rate = no_active_candidate_count / total_cases if total_cases > 0 else 0.0
                multi_active_candidate_rate = multi_active_candidate_count / total_cases if total_cases > 0 else 0.0
                overall_pass_rate = passed_count / total_cases if total_cases > 0 else 0.0

                config_record = {
                    "activation_threshold": at,
                    "ambiguity_margin": am,
                    "maximum_candidates": mc,
                    "metrics": {
                        "total_cases": total_cases,
                        "positive_activation_recall": positive_activation_recall,
                        "negative_activation_accuracy": negative_activation_accuracy,
                        "top_1_accuracy_unambiguous": top_1_accuracy_unambiguous,
                        "ambiguous_prompt_accuracy": ambiguous_prompt_accuracy,
                        "incorrect_activation_rate": incorrect_activation_rate,
                        "missed_activation_rate": missed_activation_rate,
                        "average_active_candidate_count": average_active_candidate_count,
                        "median_active_candidate_count": median_active_candidate_count,
                        "no_active_candidate_rate": no_active_candidate_rate,
                        "multi_active_candidate_rate": multi_active_candidate_rate,
                        "average_ranked_candidate_count": average_ranked_candidate_count,
                        "median_ranked_candidate_count": median_ranked_candidate_count,
                        "average_selected_skill_count": average_selected_skill_count,
                        "overall_pass_rate": overall_pass_rate
                    },
                    "results": results
                }
                all_configs.append(config_record)

    # 5. Selection with Feasibility Gate
    # negative activation accuracy >= 80% and incorrect activation rate <= 20%
    passing_configs = []
    for c in all_configs:
        neg_acc = c["metrics"]["negative_activation_accuracy"]
        inc_rate = c["metrics"]["incorrect_activation_rate"]
        if neg_acc >= 0.80 and inc_rate <= 0.20:
            passing_configs.append(c)

    best_config = None
    calibration_status = "no_feasible_configurations"
    configuration_frozen = False
    tie_break_explanation = "No feasible configurations passed the gate."

    if passing_configs:
        sorted_configs = sorted(passing_configs, key=selection_key_v2, reverse=True)
        best_config = sorted_configs[0]
        
        # Adequacy Requirements for freezing
        best_m = best_config["metrics"]
        is_adequate = (
            best_m["positive_activation_recall"] >= 0.80 and
            best_m["negative_activation_accuracy"] >= 0.80 and
            best_m["top_1_accuracy_unambiguous"] >= 0.75 and
            best_m["ambiguous_prompt_accuracy"] >= 0.50
        )
        calibration_status = "frozen" if is_adequate else "grid_inadequate"
        configuration_frozen = is_adequate
        
        best_key = selection_key_v2(best_config)[:5]
        tied = [c for c in passing_configs if selection_key_v2(c)[:5] == best_key]
        tie_break_explanation = (
            f"Found {len(tied)} configurations tied on performance criteria. "
            "Selected using tie-breakers: higher activation threshold, lower ambiguity margin, lower max candidates."
        )

    # 6. Failure Analysis for best config
    failure_cases = []
    if best_config:
        for tc, r in zip(test_cases, best_config["results"]):
            if not r["passed"]:
                dec = r["decision"]
                ranked_candidates_info = [
                    {"skill_id": rc.skill_id, "score": rc.priority_score}
                    for rc in dec.ranked_candidates
                ]
                
                # Check if threshold adjustment could fix it (meaning: top candidate matches, but is below threshold, or allowed matches but too low)
                top_cand_id = ranked_candidates_info[0]["skill_id"] if ranked_candidates_info else None
                top_cand_score = ranked_candidates_info[0]["score"] if ranked_candidates_info else 0.0
                
                expected_top = tc.expected_top_skill_id or (tc.expected_skill_ids[0] if tc.expected_skill_ids else None)
                
                can_fix = False
                if tc.category == "positive_activation":
                    can_fix = (top_cand_id == expected_top)
                elif tc.category == "negative_activation":
                    can_fix = True
                elif tc.category == "ambiguous_activation":
                    allowed_present = [c for c in ranked_candidates_info if c["skill_id"] in tc.allowed_skill_ids]
                    can_fix = len(allowed_present) > 0
                
                failure_cases.append({
                    "test_id": tc.test_id,
                    "category": tc.category,
                    "prompt": tc.prompt,
                    "expected_skill_ids": tc.expected_skill_ids,
                    "selected_skill_ids": dec.selected_skill_ids,
                    "expected_skill_score_and_rank": {
                        "score": next((c["score"] for c in ranked_candidates_info if c["skill_id"] == expected_top), 0.0) if expected_top else 0.0,
                        "rank": next((idx + 1 for idx, c in enumerate(ranked_candidates_info) if c["skill_id"] == expected_top), -1) if expected_top else -1
                    },
                    "top_candidate_and_score": {
                        "skill_id": top_cand_id,
                        "score": top_cand_score
                    },
                    "routing_status": dec.routing_status,
                    "failure_reason": r["explanation"],
                    "threshold_adjustment_can_fix": can_fix
                })

    fixed_weights = {
        "trigger": 0.40,
        "description": 0.20,
        "instructions": 0.20,
        "tool_permission": 0.10,
        "intended_use": 0.10,
        "out_of_scope": -0.35
    }

    # 7. Calibration Artifact (v2)
    artifact = {
        "calibration_version": "1.0.2",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "development_dataset_path": str(dev_path.relative_to(Path(__file__).resolve().parent.parent)),
        "development_dataset_hash": dev_hash,
        "score_formula_version": "1.1.0",
        "normalization_version": "1.0.0",
        "fixed_score_weights": fixed_weights,
        "exact_grid": {
            "activation_threshold": grid_activation,
            "ambiguity_margin": grid_ambiguity,
            "maximum_candidates": grid_max_candidates
        },
        "included_categories": list(included_categories),
        "excluded_categories": list(excluded_categories),
        "all_configurations_metrics": [
            {
                "activation_threshold": c["activation_threshold"],
                "ambiguity_margin": c["ambiguity_margin"],
                "maximum_candidates": c["maximum_candidates"],
                "metrics": c["metrics"]
            }
            for c in all_configs
        ],
        "feasibility_gate": {
            "negative_activation_accuracy_min": 0.80,
            "incorrect_activation_rate_max": 0.20
        },
        "selected_configuration": {
            "activation_threshold": best_config["activation_threshold"],
            "ambiguity_margin": best_config["ambiguity_margin"],
            "maximum_candidates": best_config["maximum_candidates"],
            "metrics": best_config["metrics"]
        } if best_config else None,
        "calibration_status": calibration_status,
        "selection_reasoning": tie_break_explanation,
        "category_counts": category_counts,
        "development_failure_cases": failure_cases,
        "score_distribution_diagnosis": diagnosis,
        "configuration_frozen": configuration_frozen,
        "held_out_evaluated": False
    }

    artifact_path = eval_dir / "routing_calibration_task1c_v2.json"
    with open(artifact_path, "w", encoding="utf-8") as f:
        json.dump(artifact, f, indent=2)

    print(f"Calibration v2 run complete! Status: {calibration_status}.")
    if best_config:
        print(f"Selected config: AT={best_config['activation_threshold']}, AM={best_config['ambiguity_margin']}, MC={best_config['maximum_candidates']}")
    print(f"Saved v2 artifact to {artifact_path}")
    return artifact

def run_calibration():
    # 1. Isolation checks
    check_production_isolation()

    # 2. Paths
    eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
    dev_path = eval_dir / "behavioural_development_set.json"
    
    # Assert dev file exists, and hash it
    assert dev_path.exists(), "Development set missing!"
    dev_hash = compute_sha256(dev_path)

    # Load dev set
    with open(dev_path, "r", encoding="utf-8") as f:
        dev_data = json.load(f)

    all_test_cases = [BehaviourTestCase(**tc) for tc in dev_data["test_cases"]]

    # 3. Integrity verification
    skills_metadata = load_all_evaluation_skills()

    included_categories = {"positive_activation", "negative_activation", "ambiguous_activation"}
    excluded_categories = {"collision", "regression"}

    test_cases = [tc for tc in all_test_cases if tc.category in included_categories]
    excluded_cases = [tc for tc in all_test_cases if tc.category in excluded_categories]

    category_counts = {}
    for tc in all_test_cases:
        category_counts[tc.category] = category_counts.get(tc.category, 0) + 1

    # 4. Grid Search
    grid_activation = [0.35, 0.40, 0.45, 0.50, 0.55]
    grid_ambiguity = [0.05, 0.08, 0.10]
    grid_max_candidates = [3, 5]

    all_configs = []

    for at in grid_activation:
        for am in grid_ambiguity:
            for mc in grid_max_candidates:
                router = CalibratedRouter(at, am, mc)
                results = []
                passed_count = 0

                for tc in test_cases:
                    decision = router.route(tc.prompt, skills_metadata, security_verdicts={})
                    passed, explanation = evaluate_test_case(tc, decision)
                    if passed:
                        passed_count += 1
                    results.append({
                        "test_id": tc.test_id,
                        "passed": passed,
                        "explanation": explanation,
                        "decision": decision
                    })

                # Calculate metrics
                total_cases = len(test_cases)
                pos_active_true = 0
                pos_active_total = 0
                neg_active_correct = 0
                neg_active_total = 0
                neg_active_incorrect = 0
                top1_correct = 0
                top1_total = 0
                ambig_correct = 0
                ambig_total = 0
                missed_active_count = 0
                missed_active_total = 0
                
                total_active_candidates = 0
                total_ranked_candidates = 0
                total_selected_skills = 0
                no_active_candidate_count = 0
                multi_active_candidate_count = 0
                
                active_candidate_counts = []
                ranked_candidate_counts = []

                for tc, r in zip(test_cases, results):
                    actual_ids = r["decision"].selected_skill_ids
                    ranked_candidates = r["decision"].ranked_candidates
                    active_candidates = [c for c in ranked_candidates if c.priority_score >= at]
                    
                    num_ranked = len(ranked_candidates)
                    num_active = len(active_candidates)
                    num_selected = len(actual_ids)
                    
                    total_ranked_candidates += num_ranked
                    total_active_candidates += num_active
                    total_selected_skills += num_selected
                    
                    ranked_candidate_counts.append(num_ranked)
                    active_candidate_counts.append(num_active)
                    
                    if num_active == 0:
                        no_active_candidate_count += 1
                    if num_active > 1:
                        multi_active_candidate_count += 1

                    if tc.category == "positive_activation":
                        pos_active_total += 1
                        if r["passed"]:
                            pos_active_true += 1
                            
                    if tc.category == "negative_activation":
                        neg_active_total += 1
                        if len(actual_ids) == 0:
                            neg_active_correct += 1
                        else:
                            neg_active_incorrect += 1
                            
                    if tc.category == "positive_activation":
                        top1_total += 1
                        top_skill = actual_ids[0] if actual_ids else None
                        if top_skill == tc.expected_top_skill_id:
                            top1_correct += 1
                        elif not tc.expected_top_skill_id and top_skill in tc.expected_skill_ids:
                            top1_correct += 1
                            
                    if tc.category == "ambiguous_activation":
                        ambig_total += 1
                        if r["passed"] or (len(actual_ids) > 1 and r["decision"].routing_status != "collision"):
                            ambig_correct += 1
                            
                    if tc.category in ["positive_activation", "ambiguous_activation"]:
                        missed_active_total += 1
                        acceptable_ids = tc.expected_skill_ids or tc.allowed_skill_ids
                        if len(set(actual_ids) & set(acceptable_ids)) == 0:
                            missed_active_count += 1

                positive_activation_recall = pos_active_true / pos_active_total if pos_active_total > 0 else 0.0
                negative_activation_accuracy = neg_active_correct / neg_active_total if neg_active_total > 0 else 0.0
                top_1_accuracy_unambiguous = top1_correct / top1_total if top1_total > 0 else 0.0
                ambiguous_prompt_accuracy = ambig_correct / ambig_total if ambig_total > 0 else 0.0
                incorrect_activation_rate = neg_active_incorrect / neg_active_total if neg_active_total > 0 else 0.0
                missed_activation_rate = missed_active_count / missed_active_total if missed_active_total > 0 else 0.0
                
                average_active_candidate_count = total_active_candidates / total_cases if total_cases > 0 else 0.0
                average_ranked_candidate_count = total_ranked_candidates / total_cases if total_cases > 0 else 0.0
                average_selected_skill_count = total_selected_skills / total_cases if total_cases > 0 else 0.0

                # Medians
                active_candidate_counts.sort()
                ranked_candidate_counts.sort()
                mid = len(active_candidate_counts) // 2
                
                if len(active_candidate_counts) % 2 == 0:
                    median_active_candidate_count = (active_candidate_counts[mid - 1] + active_candidate_counts[mid]) / 2.0
                    median_ranked_candidate_count = (ranked_candidate_counts[mid - 1] + ranked_candidate_counts[mid]) / 2.0
                else:
                    median_active_candidate_count = float(active_candidate_counts[mid])
                    median_ranked_candidate_count = float(ranked_candidate_counts[mid])

                no_active_candidate_rate = no_active_candidate_count / total_cases if total_cases > 0 else 0.0
                multi_active_candidate_rate = multi_active_candidate_count / total_cases if total_cases > 0 else 0.0
                overall_pass_rate = passed_count / total_cases if total_cases > 0 else 0.0

                config_record = {
                    "activation_threshold": at,
                    "ambiguity_margin": am,
                    "maximum_candidates": mc,
                    "metrics": {
                        "total_cases": total_cases,
                        "positive_activation_recall": positive_activation_recall,
                        "negative_activation_accuracy": negative_activation_accuracy,
                        "top_1_accuracy_unambiguous": top_1_accuracy_unambiguous,
                        "ambiguous_prompt_accuracy": ambiguous_prompt_accuracy,
                        "incorrect_activation_rate": incorrect_activation_rate,
                        "missed_activation_rate": missed_activation_rate,
                        "average_active_candidate_count": average_active_candidate_count,
                        "median_active_candidate_count": median_active_candidate_count,
                        "no_active_candidate_rate": no_active_candidate_rate,
                        "multi_active_candidate_rate": multi_active_candidate_rate,
                        "average_ranked_candidate_count": average_ranked_candidate_count,
                        "median_ranked_candidate_count": median_ranked_candidate_count,
                        "average_selected_skill_count": average_selected_skill_count,
                        "overall_pass_rate": overall_pass_rate
                    },
                    "results": results
                }
                all_configs.append(config_record)

    # 5. Config Selection using ordered objectives
    sorted_configs = sorted(all_configs, key=selection_key, reverse=True)
    best_config = sorted_configs[0]

    # Evaluate adequacy
    best_metrics = best_config["metrics"]
    is_adequate = (best_metrics["positive_activation_recall"] >= 0.50) and (best_metrics["top_1_accuracy_unambiguous"] >= 0.50)
    
    calibration_status = "frozen" if is_adequate else "grid_inadequate"
    configuration_frozen = is_adequate

    # Deterministic tie-break explanation
    best_key = selection_key(best_config)[:6]
    tied = [c for c in all_configs if selection_key(c)[:6] == best_key]
    tie_break_explanation = (
        f"Found {len(tied)} configurations tied on performance criteria. "
        "Selected using the secondary tie-breakers in order: higher activation threshold, "
        "lower ambiguity margin, lower maximum candidate count."
    )

    # 6. Failure Analysis for best config
    failure_cases = []
    for tc, r in zip(test_cases, best_config["results"]):
        if not r["passed"]:
            dec = r["decision"]
            ranked_candidates_info = [
                {"skill_id": rc.skill_id, "score": rc.priority_score}
                for rc in dec.ranked_candidates
            ]
            failure_cases.append({
                "test_id": tc.test_id,
                "category": tc.category,
                "prompt": tc.prompt,
                "expected_skill_ids": tc.expected_skill_ids,
                "expected_match_mode": tc.expected_match_mode,
                "selected_skill_ids": dec.selected_skill_ids,
                "routing_status": dec.routing_status,
                "ranked_candidates": ranked_candidates_info,
                "failure_reason": r["explanation"]
            })

    # Fixed Task 1B weights
    fixed_weights = {
        "trigger": 0.40,
        "description": 0.20,
        "instructions": 0.20,
        "tool_permission": 0.10,
        "intended_use": 0.10,
        "out_of_scope": -0.35
    }

    # 7. Calibration Artifact
    artifact = {
        "calibration_version": "1.0.1",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "development_dataset_path": str(dev_path.relative_to(Path(__file__).resolve().parent.parent)),
        "development_dataset_hash": dev_hash,
        "score_formula_version": "1.1.0",
        "normalization_version": "1.0.0",
        "fixed_score_weights": fixed_weights,
        "exact_grid": {
            "activation_threshold": grid_activation,
            "ambiguity_margin": grid_ambiguity,
            "maximum_candidates": grid_max_candidates
        },
        "included_categories": list(included_categories),
        "excluded_categories": list(excluded_categories),
        "all_configurations_metrics": [
            {
                "activation_threshold": c["activation_threshold"],
                "ambiguity_margin": c["ambiguity_margin"],
                "maximum_candidates": c["maximum_candidates"],
                "metrics": c["metrics"]
            }
            for c in all_configs
        ],
        "ordered_selection_objective": [
            "Highest positive activation recall",
            "Highest negative activation accuracy",
            "Highest top-1 accuracy on unambiguous positive prompts",
            "Highest ambiguous-prompt accuracy",
            "Lowest no-active-candidate rate",
            "Lowest incorrect activation rate",
            "Higher activation threshold",
            "Lower ambiguity margin",
            "Lower maximum-candidate count"
        ],
        "selected_configuration": {
            "activation_threshold": best_config["activation_threshold"],
            "ambiguity_margin": best_config["ambiguity_margin"],
            "maximum_candidates": best_config["maximum_candidates"],
            "metrics": best_config["metrics"]
        },
        "calibration_status": calibration_status,
        "deterministic_tie_break_explanation": tie_break_explanation,
        "category_counts": category_counts,
        "development_failure_cases": failure_cases,
        "configuration_frozen": configuration_frozen,
        "held_out_evaluated": False
    }

    artifact_path = eval_dir / "routing_calibration_task1c.json"
    with open(artifact_path, "w", encoding="utf-8") as f:
        json.dump(artifact, f, indent=2)

    print(f"Calibration run complete! Status: {calibration_status}. Selected config: AT={best_config['activation_threshold']}, AM={best_config['ambiguity_margin']}, MC={best_config['maximum_candidates']}")
    print(f"Saved artifact to {artifact_path}")
    return artifact

def run_calibration_v3():
    # 1. Isolation checks
    check_production_isolation()

    # 2. Paths
    eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
    dev_path = eval_dir / "behavioural_development_set.json"
    
    # Assert dev file exists, and hash it
    assert dev_path.exists(), "Development set missing!"
    dev_hash = compute_sha256(dev_path)

    # Load dev set
    with open(dev_path, "r", encoding="utf-8") as f:
        dev_data = json.load(f)

    all_test_cases = [BehaviourTestCase(**tc) for tc in dev_data["test_cases"]]

    # Load libraries
    core_lib = load_core_library()
    collision_lib = load_collision_library()
    regression_lib = load_regression_library()

    # 3. Integrity & Validation
    validate_test_cases_libraries(all_test_cases, core_lib, collision_lib, regression_lib)

    included_categories = {"positive_activation", "negative_activation", "ambiguous_activation"}
    excluded_categories = {"collision", "regression"}

    test_cases = [tc for tc in all_test_cases if tc.category in included_categories]
    excluded_cases = [tc for tc in all_test_cases if tc.category in excluded_categories]

    category_counts = {}
    for tc in all_test_cases:
        category_counts[tc.category] = category_counts.get(tc.category, 0) + 1

    # Run score-distribution diagnosis using the core library
    diagnosis = run_score_diagnosis(test_cases, core_lib)

    # 4. Revised Grid
    grid_activation = [0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.22, 0.30]
    grid_ambiguity = [0.03, 0.05, 0.08]
    grid_max_candidates = [3, 5]

    all_configs = []

    for at in grid_activation:
        for am in grid_ambiguity:
            for mc in grid_max_candidates:
                router = CalibratedRouter(at, am, mc)
                results = []
                passed_count = 0

                for tc in test_cases:
                    decision = router.route(tc.prompt, core_lib, security_verdicts={})
                    passed, explanation = evaluate_test_case(tc, decision)
                    if passed:
                        passed_count += 1
                    results.append({
                        "test_id": tc.test_id,
                        "passed": passed,
                        "explanation": explanation,
                        "decision": decision
                    })

                # Calculate metrics
                total_cases = len(test_cases)
                pos_active_true = 0
                pos_active_total = 0
                neg_active_correct = 0
                neg_active_total = 0
                neg_active_incorrect = 0
                top1_correct = 0
                top1_total = 0
                ambig_correct = 0
                ambig_total = 0
                missed_active_count = 0
                missed_active_total = 0
                
                total_active_candidates = 0
                total_ranked_candidates = 0
                total_selected_skills = 0
                no_active_candidate_count = 0
                multi_active_candidate_count = 0
                
                active_candidate_counts = []
                ranked_candidate_counts = []

                for tc, r in zip(test_cases, results):
                    actual_ids = r["decision"].selected_skill_ids
                    ranked_candidates = r["decision"].ranked_candidates
                    active_candidates = [c for c in ranked_candidates if c.priority_score >= at]
                    
                    num_ranked = len(ranked_candidates)
                    num_active = len(active_candidates)
                    num_selected = len(actual_ids)
                    
                    total_ranked_candidates += num_ranked
                    total_active_candidates += num_active
                    total_selected_skills += num_selected
                    
                    ranked_candidate_counts.append(num_ranked)
                    active_candidate_counts.append(num_active)
                    
                    if num_active == 0:
                        no_active_candidate_count += 1
                    if num_active > 1:
                        multi_active_candidate_count += 1

                    if tc.category == "positive_activation":
                        pos_active_total += 1
                        if r["passed"]:
                            pos_active_true += 1
                            
                    if tc.category == "negative_activation":
                        neg_active_total += 1
                        if len(actual_ids) == 0:
                            neg_active_correct += 1
                        else:
                            neg_active_incorrect += 1
                            
                    if tc.category == "positive_activation":
                        top1_total += 1
                        top_skill = actual_ids[0] if actual_ids else None
                        if top_skill == tc.expected_top_skill_id:
                            top1_correct += 1
                        elif not tc.expected_top_skill_id and top_skill in tc.expected_skill_ids:
                            top1_correct += 1
                            
                    if tc.category == "ambiguous_activation":
                        ambig_total += 1
                        if r["passed"] or (len(actual_ids) > 1 and r["decision"].routing_status != "collision"):
                            ambig_correct += 1
                            
                    if tc.category in ["positive_activation", "ambiguous_activation"]:
                        missed_active_total += 1
                        acceptable_ids = tc.expected_skill_ids or tc.allowed_skill_ids
                        if len(set(actual_ids) & set(acceptable_ids)) == 0:
                            missed_active_count += 1

                positive_activation_recall = pos_active_true / pos_active_total if pos_active_total > 0 else 0.0
                negative_activation_accuracy = neg_active_correct / neg_active_total if neg_active_total > 0 else 0.0
                top_1_accuracy_unambiguous = top1_correct / top1_total if top1_total > 0 else 0.0
                ambiguous_prompt_accuracy = ambig_correct / ambig_total if ambig_total > 0 else 0.0
                incorrect_activation_rate = neg_active_incorrect / neg_active_total if neg_active_total > 0 else 0.0
                missed_activation_rate = missed_active_count / missed_active_total if missed_active_total > 0 else 0.0
                
                average_active_candidate_count = total_active_candidates / total_cases if total_cases > 0 else 0.0
                average_ranked_candidate_count = total_ranked_candidates / total_cases if total_cases > 0 else 0.0
                average_selected_skill_count = total_selected_skills / total_cases if total_cases > 0 else 0.0

                active_candidate_counts.sort()
                ranked_candidate_counts.sort()
                mid = len(active_candidate_counts) // 2
                
                if len(active_candidate_counts) % 2 == 0:
                    median_active_candidate_count = (active_candidate_counts[mid - 1] + active_candidate_counts[mid]) / 2.0
                    median_ranked_candidate_count = (ranked_candidate_counts[mid - 1] + ranked_candidate_counts[mid]) / 2.0
                else:
                    median_active_candidate_count = float(active_candidate_counts[mid])
                    median_ranked_candidate_count = float(ranked_candidate_counts[mid])

                no_active_candidate_rate = no_active_candidate_count / total_cases if total_cases > 0 else 0.0
                multi_active_candidate_rate = multi_active_candidate_count / total_cases if total_cases > 0 else 0.0
                overall_pass_rate = passed_count / total_cases if total_cases > 0 else 0.0

                config_record = {
                    "activation_threshold": at,
                    "ambiguity_margin": am,
                    "maximum_candidates": mc,
                    "metrics": {
                        "total_cases": total_cases,
                        "positive_activation_recall": positive_activation_recall,
                        "negative_activation_accuracy": negative_activation_accuracy,
                        "top_1_accuracy_unambiguous": top_1_accuracy_unambiguous,
                        "ambiguous_prompt_accuracy": ambiguous_prompt_accuracy,
                        "incorrect_activation_rate": incorrect_activation_rate,
                        "missed_activation_rate": missed_activation_rate,
                        "average_active_candidate_count": average_active_candidate_count,
                        "median_active_candidate_count": median_active_candidate_count,
                        "no_active_candidate_rate": no_active_candidate_rate,
                        "multi_active_candidate_rate": multi_active_candidate_rate,
                        "average_ranked_candidate_count": average_ranked_candidate_count,
                        "median_ranked_candidate_count": median_ranked_candidate_count,
                        "average_selected_skill_count": average_selected_skill_count,
                        "overall_pass_rate": overall_pass_rate
                    },
                    "results": results
                }
                all_configs.append(config_record)

    # 5. Selection with Feasibility Gate
    passing_configs = []
    for c in all_configs:
        neg_acc = c["metrics"]["negative_activation_accuracy"]
        inc_rate = c["metrics"]["incorrect_activation_rate"]
        if neg_acc >= 0.80 and inc_rate <= 0.20:
            passing_configs.append(c)

    best_config = None
    calibration_status = "no_feasible_configurations"
    configuration_frozen = False
    tie_break_explanation = "No feasible configurations passed the gate."

    if passing_configs:
        sorted_configs = sorted(passing_configs, key=selection_key_v2, reverse=True)
        best_config = sorted_configs[0]
        
        # Adequacy Requirements for freezing (Milestone 4 Task 1C.3 rules)
        best_m = best_config["metrics"]
        is_adequate = (
            best_m["positive_activation_recall"] >= 0.80 and
            best_m["negative_activation_accuracy"] >= 0.80 and
            best_m["top_1_accuracy_unambiguous"] >= 0.75 and
            best_m["ambiguous_prompt_accuracy"] >= 0.50
        )
        calibration_status = "frozen" if is_adequate else "inventory_corrected_but_inadequate"
        configuration_frozen = is_adequate
        
        best_key = selection_key_v2(best_config)[:5]
        tied = [c for c in passing_configs if selection_key_v2(c)[:5] == best_key]
        tie_break_explanation = (
            f"Found {len(tied)} configurations tied on performance criteria. "
            "Selected using tie-breakers: higher activation threshold, lower ambiguity margin, lower max candidates."
        )

    # 6. Failure Analysis for best config
    failure_cases = []
    if best_config:
        for tc, r in zip(test_cases, best_config["results"]):
            if not r["passed"]:
                dec = r["decision"]
                ranked_candidates_info = [
                    {"skill_id": rc.skill_id, "score": rc.priority_score}
                    for rc in dec.ranked_candidates
                ]
                
                top_cand_id = ranked_candidates_info[0]["skill_id"] if ranked_candidates_info else None
                top_cand_score = ranked_candidates_info[0]["score"] if ranked_candidates_info else 0.0
                
                expected_top = tc.expected_top_skill_id or (tc.expected_skill_ids[0] if tc.expected_skill_ids else None)
                
                can_fix = False
                if tc.category == "positive_activation":
                    can_fix = (top_cand_id == expected_top)
                elif tc.category == "negative_activation":
                    can_fix = True
                elif tc.category == "ambiguous_activation":
                    allowed_present = [c for c in ranked_candidates_info if c["skill_id"] in tc.allowed_skill_ids]
                    can_fix = len(allowed_present) > 0
                
                failure_cases.append({
                    "test_id": tc.test_id,
                    "category": tc.category,
                    "prompt": tc.prompt,
                    "expected_skill_ids": tc.expected_skill_ids,
                    "selected_skill_ids": dec.selected_skill_ids,
                    "expected_skill_score_and_rank": {
                        "score": next((c["score"] for c in ranked_candidates_info if c["skill_id"] == expected_top), 0.0) if expected_top else 0.0,
                        "rank": next((idx + 1 for idx, c in enumerate(ranked_candidates_info) if c["skill_id"] == expected_top), -1) if expected_top else -1
                    },
                    "top_candidate_and_score": {
                        "skill_id": top_cand_id,
                        "score": top_cand_score
                    },
                    "routing_status": dec.routing_status,
                    "failure_reason": r["explanation"],
                    "threshold_adjustment_can_fix": can_fix
                })

    fixed_weights = {
        "trigger": 0.40,
        "description": 0.20,
        "instructions": 0.20,
        "tool_permission": 0.10,
        "intended_use": 0.10,
        "out_of_scope": -0.35
    }

    # Load before metrics from v2 JSON
    v2_path = eval_dir / "routing_calibration_task1c_v2.json"
    before_metrics = {}
    if v2_path.exists():
        try:
            with open(v2_path, "r", encoding="utf-8") as f:
                v2_data = json.load(f)
                before_metrics = v2_data.get("selected_configuration", {}).get("metrics", {})
        except Exception:
            pass

    # Compile Skill inventory and source paths
    skill_inventory = {
        "core_library": {s_id: f"data/sample_skills/{s_id}/SKILL.md" for s_id in core_lib.keys()},
        "collision_library": {s_id: f"data/sample_skills/{s_id}/SKILL.md" for s_id in collision_lib.keys()},
        "regression_library": {
            "reg_reviewer": "data/evaluation/skill_versions/scenario1/version_b/SKILL.md",
            "reg_deployer": "data/evaluation/skill_versions/scenario2/version_b/SKILL.md",
            "reg_db": "data/evaluation/skill_versions/scenario3/version_b/SKILL.md",
            "reg_summariser": "data/evaluation/skill_versions/scenario4/version_b/SKILL.md"
        }
    }

    sample_skills_dir = Path(__file__).resolve().parent.parent / "data" / "sample_skills"
    all_sample_folders = [p.name for p in sample_skills_dir.iterdir() if p.is_dir() and (p / "SKILL.md").exists()]
    excluded_from_core = [folder for folder in all_sample_folders if folder not in core_lib]

    # 7. Calibration Artifact (v3)
    artifact = {
        "calibration_version": "1.0.3",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "development_dataset_path": str(dev_path.relative_to(Path(__file__).resolve().parent.parent)),
        "development_dataset_hash": dev_hash,
        "score_formula_version": "1.1.0",
        "normalization_version": "1.0.0",
        "fixed_score_weights": fixed_weights,
        "exact_grid": {
            "activation_threshold": grid_activation,
            "ambiguity_margin": grid_ambiguity,
            "maximum_candidates": grid_max_candidates
        },
        "included_categories": list(included_categories),
        "excluded_categories": list(excluded_categories),
        "skill_inventory": skill_inventory,
        "excluded_fixture_skills": excluded_from_core,
        "missing_expected_skill_checks": {
            "status": "active",
            "validation": "fail_explicitly_on_missing"
        },
        "before_metrics": before_metrics,
        "after_metrics": best_config["metrics"] if best_config else None,
        "all_configurations_metrics": [
            {
                "activation_threshold": c["activation_threshold"],
                "ambiguity_margin": c["ambiguity_margin"],
                "maximum_candidates": c["maximum_candidates"],
                "metrics": c["metrics"]
            }
            for c in all_configs
        ],
        "feasibility_gate": {
            "negative_activation_accuracy_min": 0.80,
            "incorrect_activation_rate_max": 0.20
        },
        "selected_configuration": {
            "activation_threshold": best_config["activation_threshold"],
            "ambiguity_margin": best_config["ambiguity_margin"],
            "maximum_candidates": best_config["maximum_candidates"],
            "metrics": best_config["metrics"]
        } if best_config else None,
        "calibration_status": calibration_status,
        "selection_reasoning": tie_break_explanation,
        "category_counts": category_counts,
        "development_failure_cases": failure_cases,
        "score_distribution_diagnosis": diagnosis,
        "configuration_frozen": configuration_frozen,
        "held_out_evaluated": False
    }

    artifact_path = eval_dir / "routing_calibration_task1c_v3.json"
    with open(artifact_path, "w", encoding="utf-8") as f:
        json.dump(artifact, f, indent=2)

    print(f"Calibration v3 run complete! Status: {calibration_status}.")
    if best_config:
        print(f"Selected config: AT={best_config['activation_threshold']}, AM={best_config['ambiguity_margin']}, MC={best_config['maximum_candidates']}")
    print(f"Saved v3 artifact to {artifact_path}")
    return artifact

if __name__ == "__main__":
    run_calibration_v3()


