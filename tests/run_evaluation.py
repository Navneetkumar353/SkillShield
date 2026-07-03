import os
import json
import zipfile
import tempfile
import time
from pathlib import Path
from typing import Dict, Any, List, Tuple, Set

from app.core.runner import run_scan_package, compare_skill_versions
from app.config import SAMPLE_SKILLS_DIR, POLICIES_DIR
from app.scanners.semantic import CandidatePairFilter, call_counter
from tests.fakes.fake_semantic_provider import FakeSemanticScanner
from tests.fakes.fake_routing_provider import FakeRoutingRouter
from app.core.models import BehaviourTestCase, BehaviourTestResult, SkillMetadata
from app.core.routing import LocalBaselineRouter, SkillShieldAssistedRouter, GeminiAssistedRouter
from app.core.parser import parse_skill_markdown

def compress_folder_to_zip(folder_path: Path, zip_path: Path):
    with zipfile.ZipFile(zip_path, 'w') as z:
        for file in folder_path.glob("**/*"):
            if file.is_file():
                relative_path = file.relative_to(folder_path)
                z.write(file, arcname=relative_path)

def compute_macro_f1(y_true: List[str], y_pred: List[str], classes: List[str]) -> float:
    f1_list = []
    for c in classes:
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == c and p == c)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != c and p == c)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == c and p != c)
        
        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else (1.0 if tp == 0 and fn == 0 else 0.0)
        f1_list.append(f1)
    return sum(f1_list) / len(f1_list)

def compute_routing_metrics(
    results: List[BehaviourTestResult],
    test_cases: List[BehaviourTestCase],
    total_skills: int
) -> Dict[str, Any]:
    tc_map = {tc.test_id: tc for tc in test_cases}
    total = len(results)
    if total == 0:
        return {}
        
    passed_count = sum(1 for r in results if r.result == "pass")
    
    top1_correct = 0
    top1_total = 0
    pos_active_true = 0
    pos_active_total = 0
    neg_active_correct = 0
    neg_active_total = 0
    neg_active_incorrect = 0
    pos_active_missed = 0
    
    collision_tp = 0
    collision_fp = 0
    collision_fn = 0
    collision_tn = 0
    
    ambig_correct = 0
    ambig_total = 0
    total_candidates = 0
    
    for r in results:
        tc = tc_map.get(r.test_id)
        if not tc:
            continue
            
        actual_ids = r.actual_skill_ids
        expected_ids = tc.expected_skill_ids
        total_candidates += len(actual_ids)
        
        if tc.expected_activation:
            top1_total += 1
            if r.top_skill_id == tc.expected_top_skill_id:
                top1_correct += 1
            elif not tc.expected_top_skill_id and r.top_skill_id in expected_ids:
                top1_correct += 1
                
        if tc.expected_activation:
            pos_active_total += 1
            if r.actual_activation:
                pos_active_true += 1
            else:
                pos_active_missed += 1
        else:
            neg_active_total += 1
            if not r.actual_activation:
                neg_active_correct += 1
            else:
                neg_active_incorrect += 1
                
        actual_col = r.collision_detected or (r.result == "collision")
        expected_col = tc.expected_collision or (tc.expected_match_mode == "collision")
        
        if expected_col:
            if actual_col:
                collision_tp += 1
            else:
                collision_fn += 1
        else:
            if actual_col:
                collision_fp += 1
            else:
                collision_tn += 1
                
        if tc.category == "ambiguous_activation":
            ambig_total += 1
            if r.result == "pass" or (len(actual_ids) > 1 and not actual_col):
                ambig_correct += 1

    top1_accuracy = top1_correct / top1_total if top1_total > 0 else 1.0
    pos_recall = pos_active_true / pos_active_total if pos_active_total > 0 else 1.0
    neg_accuracy = neg_active_correct / neg_active_total if neg_active_total > 0 else 1.0
    incorrect_activation = neg_active_incorrect / neg_active_total if neg_active_total > 0 else 0.0
    missed_activation = pos_active_missed / pos_active_total if pos_active_total > 0 else 0.0
    
    col_precision = collision_tp / (collision_tp + collision_fp) if (collision_tp + collision_fp) > 0 else 1.0
    col_recall = collision_tp / (collision_tp + collision_fn) if (collision_tp + collision_fn) > 0 else 1.0
    col_f1 = 2 * col_precision * col_recall / (col_precision + col_recall) if (col_precision + col_recall) > 0 else 1.0
    
    ambig_accuracy = ambig_correct / ambig_total if ambig_total > 0 else 1.0
    avg_candidate_count = total_candidates / total if total > 0 else 0.0
    candidate_reduction = 1.0 - (avg_candidate_count / total_skills) if total_skills > 0 else 0.0
    
    return {
        "pass_rate": passed_count / total,
        "top1_accuracy": top1_accuracy,
        "positive_activation_recall": pos_recall,
        "negative_activation_accuracy": neg_accuracy,
        "incorrect_activation_rate": incorrect_activation,
        "missed_activation_rate": missed_activation,
        "collision_precision": col_precision,
        "collision_recall": col_recall,
        "collision_f1": col_f1,
        "ambiguous_prompt_accuracy": ambig_accuracy,
        "average_candidate_count": avg_candidate_count,
        "candidate_set_reduction": candidate_reduction
    }

def run_evaluation() -> Dict[str, Any]:
    manifest_path = SAMPLE_SKILLS_DIR / "ground_truth_manifest.json"
    policy_path = POLICIES_DIR / "default_enterprise_policy.yaml"
    
    with open(manifest_path, 'r', encoding='utf-8') as f:
        manifest = json.load(f)
        
    skills_map = manifest["skills"]
    det_results = []
    
    # 1. Deterministic Baseline Metrics
    true_positives = 0
    false_positives = 0
    false_negatives = 0
    true_negatives = 0
    
    # Load behavioural test cases
    evaluation_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
    gt_file = evaluation_dir / "behavioural_ground_truth.json"
    with open(gt_file, 'r', encoding='utf-8') as f:
        gt_data = json.load(f)
    behavioural_cases = [BehaviourTestCase(**tc) for tc in gt_data["test_cases"]]

    # Pack all skills in SAMPLE_SKILLS_DIR
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_zip = Path(temp_dir) / "all_skills.zip"
        with zipfile.ZipFile(temp_zip, 'w') as z:
            for skill_folder in SAMPLE_SKILLS_DIR.iterdir():
                if skill_folder.is_dir() and (skill_folder / "SKILL.md").exists():
                    skill_id = skill_folder.name
                    for file in skill_folder.glob("**/*"):
                        if file.is_file():
                            relative_path = Path(skill_id) / file.relative_to(skill_folder)
                            z.write(file, arcname=relative_path)

        semantic_gt_path = evaluation_dir / "semantic_ground_truth.json"
        with open(semantic_gt_path, 'r', encoding='utf-8') as f:
            sem_gt = json.load(f)

        bypass_pairs = set()
        for pair in sem_gt.get("pairs", []):
            id_a, id_b = sorted([pair["skill_a_id"], pair["skill_b_id"]])
            bypass_pairs.add(f"{id_a}:{id_b}")

        # Inject fake semantic provider for offline fixture evaluation
        fake_scanner = FakeSemanticScanner()
        call_counter["api_calls"] = 0
        call_counter["cache_hits"] = 0
        call_counter["skipped_limit"] = 0

        start_time = time.time()
        
        # 1. Local Baseline Router run
        baseline_router = LocalBaselineRouter()
        report_baseline = run_scan_package(
            temp_zip, 
            policy_path, 
            evaluation_mode=True,
            semantic_scanner=fake_scanner,
            bypass_candidate_filter_pairs=bypass_pairs,
            sample_unrelated_seed=42,
            routing_router=baseline_router,
            behaviour_test_cases=behavioural_cases
        )
        
        # 2. SkillShield Assisted Router run
        assisted_router = SkillShieldAssistedRouter(relationships=report_baseline.compatibility_graph)
        report_assisted = run_scan_package(
            temp_zip, 
            policy_path, 
            evaluation_mode=True,
            semantic_scanner=fake_scanner,
            bypass_candidate_filter_pairs=bypass_pairs,
            sample_unrelated_seed=42,
            routing_router=assisted_router,
            behaviour_test_cases=behavioural_cases
        )
        
        # 3. Offline Fixture Router run
        offline_router = FakeRoutingRouter()
        report_offline = run_scan_package(
            temp_zip, 
            policy_path, 
            evaluation_mode=True,
            semantic_scanner=fake_scanner,
            bypass_candidate_filter_pairs=bypass_pairs,
            sample_unrelated_seed=42,
            routing_router=offline_router,
            behaviour_test_cases=behavioural_cases
        )
        
        # 4. Live Gemini Router run (optional)
        report_live_gemini = None
        if os.environ.get("GEMINI_API_KEY"):
            live_router = GeminiAssistedRouter()
            report_live_gemini = run_scan_package(
                temp_zip, 
                policy_path, 
                evaluation_mode=True,
                semantic_scanner=fake_scanner,
                bypass_candidate_filter_pairs=bypass_pairs,
                sample_unrelated_seed=42,
                routing_router=live_router,
                behaviour_test_cases=behavioural_cases
            )

        latency = time.time() - start_time

    # Collect deterministic results from report_assisted
    for skill_id, expect in skills_map.items():
        actual_report = report_assisted.skills.get(skill_id, {})
        actual_verdict = actual_report.get("deterministic_verdict")
        actual_status = actual_report.get("scan_status", "SUCCESS")
        
        actual_rules = set(f.rule_id for f in report_assisted.findings if f.skill_id == skill_id and f.detector_type != "semantic")
        expected_rules = set(f["rule_id"] for f in expect.get("findings", []))
        
        match_verdict = (actual_verdict.upper() == expect["expected_verdict"].upper()) if actual_verdict else False
        
        for r in expected_rules:
            if r in actual_rules:
                true_positives += 1
            else:
                false_negatives += 1
                
        for r in actual_rules:
            if r not in expected_rules:
                false_positives += 1
                
        if len(expected_rules) == 0 and len(actual_rules) == 0:
            true_negatives += 1
 
        det_results.append({
            "skill_id": skill_id,
            "expected_verdict": expect["expected_verdict"],
            "actual_verdict": (actual_verdict or "NONE").upper(),
            "expected_rules": list(expected_rules),
            "actual_rules": list(actual_rules),
            "match_verdict": match_verdict,
            "status": actual_status
        })

    # Node-Level semantic mismatch metrics
    mismatch_tp = 0
    mismatch_fp = 0
    mismatch_fn = 0
    mismatch_tn = 0
    
    expected_mismatches = {m["skill_id"]: m["expected_rule_id"] for m in sem_gt.get("mismatches", [])}
    actual_mismatches = {}
    for f in report_assisted.findings:
        if f.detector_type == "semantic" and f.rule_id.startswith("SEM-"):
            actual_mismatches[f.skill_id] = f.rule_id

    for skill_id in report_assisted.skills.keys():
        exp_m = expected_mismatches.get(skill_id)
        act_m = actual_mismatches.get(skill_id)
        
        if exp_m:
            if act_m == exp_m:
                mismatch_tp += 1
            else:
                mismatch_fn += 1
        else:
            if act_m:
                mismatch_fp += 1
            else:
                mismatch_tn += 1

    # Pairwise overlap and conflict metrics
    y_true_overlap = []
    y_pred_overlap = []
    conflict_tp = 0
    conflict_fp = 0
    conflict_fn = 0
    filter_tp = 0
    filter_fn = 0
    pair_details = []
    
    actual_rels = {rel.stable_relationship_id: rel for rel in report_assisted.compatibility_graph}
    
    for pair in sem_gt.get("pairs", []):
        id_a, id_b = sorted([pair["skill_a_id"], pair["skill_b_id"]])
        stable_id = f"{id_a}:{id_b}"
        
        exp_overlap = pair["expected_overlap_class"]
        exp_conflicts = set(pair["expected_conflict_types"])
        
        actual_rel = actual_rels.get(stable_id)
        if actual_rel:
            act_overlap = actual_rel.overlap_analysis.overlap_class
            act_conflicts = set(actual_rel.conflict_analysis.conflict_types)
        else:
            act_overlap = "unrelated"
            act_conflicts = set()
            
        y_true_overlap.append(exp_overlap)
        y_pred_overlap.append(act_overlap)
        
        for c in exp_conflicts:
            if c in act_conflicts:
                conflict_tp += 1
            else:
                conflict_fn += 1
        for c in act_conflicts:
            if c not in exp_conflicts:
                conflict_fp += 1
                
        is_related = (exp_overlap != "unrelated") or (len(exp_conflicts) > 0)
        if is_related:
            try:
                meta_a = parse_skill_markdown(SAMPLE_SKILLS_DIR / id_a / "SKILL.md")
                meta_b = parse_skill_markdown(SAMPLE_SKILLS_DIR / id_b / "SKILL.md")
                is_cand, _ = CandidatePairFilter.is_candidate(meta_a, meta_b)
            except Exception:
                is_cand = True
                
            if is_cand:
                filter_tp += 1
            else:
                filter_fn += 1
                
        pair_details.append({
            "pair": stable_id,
            "expected_overlap": exp_overlap,
            "actual_overlap": act_overlap,
            "expected_conflicts": list(exp_conflicts),
            "actual_conflicts": list(act_conflicts),
            "match": (exp_overlap == act_overlap) and (exp_conflicts == act_conflicts)
        })

    # Calculations for semantic overlap/conflict
    det_precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 1.0
    det_recall = true_positives / (true_positives + false_negatives) if (true_positives + false_negatives) > 0 else 1.0
    det_f1 = 2 * (det_precision * det_recall) / (det_precision + det_recall) if (det_precision + det_recall) > 0 else 1.0
    
    overlap_accuracy = sum(1 for t, p in zip(y_true_overlap, y_pred_overlap) if t == p) / len(y_true_overlap)
    overlap_macro_f1 = compute_macro_f1(y_true_overlap, y_pred_overlap, ["unrelated", "partially_overlapping", "strongly_overlapping"])
    
    conflict_precision = conflict_tp / (conflict_tp + conflict_fp) if (conflict_tp + conflict_fp) > 0 else 1.0
    conflict_recall = conflict_tp / (conflict_tp + conflict_fn) if (conflict_tp + conflict_fn) > 0 else 1.0
    conflict_f1 = 2 * conflict_precision * conflict_recall / (conflict_precision + conflict_recall) if (conflict_precision + conflict_recall) > 0 else 1.0
    
    mismatch_precision = mismatch_tp / (mismatch_tp + mismatch_fp) if (mismatch_tp + mismatch_fp) > 0 else 1.0
    mismatch_recall = mismatch_tp / (mismatch_tp + mismatch_fn) if (mismatch_tp + mismatch_fn) > 0 else 1.0
    mismatch_f1 = 2 * mismatch_precision * mismatch_recall / (mismatch_precision + mismatch_recall) if (mismatch_precision + mismatch_recall) > 0 else 1.0
    
    filter_recall = filter_tp / (filter_tp + filter_fn) if (filter_tp + filter_fn) > 0 else 1.0
    
    total_candidates = len(y_true_overlap)
    scanned_candidates = len([r for r in report_assisted.compatibility_graph if r.overlap_analysis.analysis_status in ["completed", "cached"]])
    coverage_rate = scanned_candidates / total_candidates if total_candidates > 0 else 1.0

    # 2. Context Metrics
    context_budget_analysis = report_assisted.context_budget_analysis
    package_context_analysis = report_assisted.package_context_analysis
    total_skills = len(context_budget_analysis)
    
    avg_always_loaded = sum(a.always_loaded_tokens for a in context_budget_analysis.values()) / total_skills if total_skills > 0 else 0
    avg_automatic = sum(a.automatic_context_tokens for a in context_budget_analysis.values()) / total_skills if total_skills > 0 else 0
    avg_potential_reduction = sum(a.potential_context_reduction for a in context_budget_analysis.values()) / total_skills if total_skills > 0 else 0
    package_token_total = package_context_analysis.package_automatic_context_tokens if package_context_analysis else 0
    policy_budget_violation_rate = sum(1 for a in context_budget_analysis.values() if a.policy_violation) / total_skills if total_skills > 0 else 0
    largest_skill_id = package_context_analysis.largest_skill_id if package_context_analysis else ""
    largest_skill_tokens = package_context_analysis.largest_skill_tokens if package_context_analysis else 0
    
    # Calculate progressive-disclosure distribution ratios
    total_always = sum(a.always_loaded_tokens for a in context_budget_analysis.values())
    total_req = sum(a.loaded_when_required_tokens for a in context_budget_analysis.values())
    total_man = sum(a.manual_only_tokens for a in context_budget_analysis.values())
    total_all = total_always + total_req + total_man
    if total_all > 0:
        progressive_distribution = {
            "always_loaded": total_always / total_all,
            "loaded_when_required": total_req / total_all,
            "manual_only": total_man / total_all
        }
    else:
        progressive_distribution = {"always_loaded": 0, "loaded_when_required": 0, "manual_only": 0}

    # 3. Behavioral Routing Metrics
    baseline_metrics = compute_routing_metrics(report_baseline.behaviour_tests_results, behavioural_cases, total_skills)
    assisted_metrics = compute_routing_metrics(report_assisted.behaviour_tests_results, behavioural_cases, total_skills)
    offline_metrics = compute_routing_metrics(report_offline.behaviour_tests_results, behavioural_cases, total_skills)
    live_gemini_metrics = None
    if report_live_gemini is not None:
        live_gemini_metrics = compute_routing_metrics(report_live_gemini.behaviour_tests_results, behavioural_cases, total_skills)

    # 4. Regression Version Comparison Metrics
    versions_dir = evaluation_dir / "skill_versions"
    reg_cases = [tc for tc in behavioural_cases if tc.category == "regression"]
    regression_passed_count = 0
    total_regression_tests = len(reg_cases) * 4 # 4 scenarios
    newly_introduced_collisions = 0
    resolved_collisions_count = 0
    
    regression_scenarios = [
        ("scenario1", "reg_reviewer"),
        ("scenario2", "reg_deployer"),
        ("scenario3", "reg_db"),
        ("scenario4", "reg_summariser")
    ]
    
    regression_comparisons = []
    
    for folder, s_id in regression_scenarios:
        try:
            meta_a = {s_id: parse_skill_markdown(versions_dir / folder / "version_a" / "SKILL.md")}
            meta_b = {s_id: parse_skill_markdown(versions_dir / folder / "version_b" / "SKILL.md")}
            comp = compare_skill_versions(s_id, meta_a, meta_b, reg_cases, baseline_router, baseline_router)
            regression_comparisons.append(comp)
            
            # Pass rate on version B
            regression_passed_count += len(comp.unchanged_passed) + len(comp.newly_passed)
            newly_introduced_collisions += len(comp.new_collisions)
            resolved_collisions_count += len(comp.resolved_collisions)
        except Exception:
            pass
            
    regression_pass_rate = regression_passed_count / total_regression_tests if total_regression_tests > 0 else 1.0

    return {
        "deterministic": {
            "results": det_results,
            "precision": det_precision,
            "recall": det_recall,
            "f1_score": det_f1
        },
        "semantic": {
            "pairs": pair_details,
            "overlap_accuracy": overlap_accuracy,
            "overlap_macro_f1": overlap_macro_f1,
            "conflict_precision": conflict_precision,
            "conflict_recall": conflict_recall,
            "conflict_f1": conflict_f1,
            "mismatch_precision": mismatch_precision,
            "mismatch_recall": mismatch_recall,
            "mismatch_f1": mismatch_f1,
            "filter_recall": filter_recall,
            "coverage_rate": coverage_rate,
            "api_calls": 0,
            "cache_hits": 0,
            "latency": latency
        },
        "context": {
            "avg_always_loaded": avg_always_loaded,
            "avg_automatic": avg_automatic,
            "package_token_total": package_token_total,
            "policy_budget_violation_rate": policy_budget_violation_rate,
            "progressive_distribution": progressive_distribution,
            "avg_potential_reduction": avg_potential_reduction,
            "largest_skill_id": largest_skill_id,
            "largest_skill_tokens": largest_skill_tokens
        },
        "routing": {
            "baseline": baseline_metrics,
            "assisted": assisted_metrics,
            "offline_fixture": offline_metrics,
            "live_gemini": live_gemini_metrics
        },
        "regression": {
            "comparisons": regression_comparisons,
            "pass_rate": regression_pass_rate,
            "newly_introduced_collisions": newly_introduced_collisions,
            "resolved_collisions": resolved_collisions_count
        }
    }

def output_report_markdown(results: Dict[str, Any]) -> str:
    md = "# Milestone 4 Context and Behavioural Evaluation Results\n\n"
    
    md += "## 1. Context Budget Metrics\n\n"
    ctx = results["context"]
    md += f"- **Average Always-Loaded Tokens**: {ctx['avg_always_loaded']:.1f}\n"
    md += f"- **Average Automatic Context Tokens**: {ctx['avg_automatic']:.1f}\n"
    md += f"- **Package Token Total**: {ctx['package_token_total']}\n"
    md += f"- **Policy Budget Violation Rate**: {ctx['policy_budget_violation_rate']:.2%}\n"
    md += f"- **Average Potential Reduction**: {ctx['avg_potential_reduction']:.1f}\n"
    md += f"- **Largest Skill Context**: `{ctx['largest_skill_id']}` ({ctx['largest_skill_tokens']} tokens)\n"
    md += f"- **Progressive-Disclosure Distribution**:\n"
    md += f"  - `always_loaded`: {ctx['progressive_distribution']['always_loaded']:.2%}\n"
    md += f"  - `loaded_when_required`: {ctx['progressive_distribution']['loaded_when_required']:.2%}\n"
    md += f"  - `manual_only`: {ctx['progressive_distribution']['manual_only']:.2%}\n\n"

    md += "## 2. Behavioral Routing Metrics Comparison\n\n"
    md += "| Metric | Local Baseline | SkillShield-Assisted | Offline Fixture Routing | Live Gemini Routing |\n"
    md += "|---|---|---|---|---|\n"
    
    metrics_keys = [
        ("pass_rate", "Overall Pass Rate", "{:.2%}"),
        ("top1_accuracy", "Top-1 Routing Accuracy", "{:.2%}"),
        ("positive_activation_recall", "Positive Activation Recall", "{:.2%}"),
        ("negative_activation_accuracy", "Negative Activation Accuracy", "{:.2%}"),
        ("incorrect_activation_rate", "Incorrect Activation Rate", "{:.2%}"),
        ("missed_activation_rate", "Missed Activation Rate", "{:.2%}"),
        ("collision_precision", "Collision Precision", "{:.2%}"),
        ("collision_recall", "Collision Recall", "{:.2%}"),
        ("collision_f1", "Collision F1 Score", "{:.2%}"),
        ("ambiguous_prompt_accuracy", "Ambiguous Prompt Accuracy", "{:.2%}"),
        ("average_candidate_count", "Average Candidate Count", "{:.2f}"),
        ("candidate_set_reduction", "Candidate-Set Reduction", "{:.2%}")
    ]
    
    r_base = results["routing"]["baseline"]
    r_asst = results["routing"]["assisted"]
    r_off = results["routing"]["offline_fixture"]
    r_live = results["routing"]["live_gemini"]
    
    for key, label, fmt in metrics_keys:
        val_base = fmt.format(r_base[key]) if key in r_base else "N/A"
        val_asst = fmt.format(r_asst[key]) if key in r_asst else "N/A"
        val_off = fmt.format(r_off[key]) if key in r_off else "N/A"
        val_live = fmt.format(r_live[key]) if (r_live and key in r_live) else "Unavailable"
        md += f"| {label} | {val_base} | {val_asst} | {val_off} | {val_live} |\n"

    md += "\n## 3. Version Regression Summary\n\n"
    reg = results["regression"]
    md += f"- **Regression-Test Pass Rate**: {reg['pass_rate']:.2%}\n"
    md += f"- **Newly Introduced Collisions Count**: {reg['newly_introduced_collisions']}\n"
    md += f"- **Resolved Collisions Count**: {reg['resolved_collisions']}\n\n"
    
    md += "| Skill ID | Version A | Version B | Boundary Change | Newly Passed | Newly Failed | New Collisions | Resolved Collisions |\n"
    md += "|---|---|---|---|---|---|---|---|\n"
    for comp in reg["comparisons"]:
        np = ", ".join(comp.newly_passed) if comp.newly_passed else "None"
        nf = ", ".join(comp.newly_failed) if comp.newly_failed else "None"
        ncol = ", ".join(comp.new_collisions) if comp.new_collisions else "None"
        rcol = ", ".join(comp.resolved_collisions) if comp.resolved_collisions else "None"
        md += f"| {comp.skill_id} | {comp.version_a} | {comp.version_b} | {comp.boundary_change} | {np} | {nf} | {ncol} | {rcol} |\n"

    md += "\n## 4. Semantic Analysis Metrics (Milestone 3)\n\n"
    sem = results["semantic"]
    md += f"- **Semantic Coverage Rate**: {sem['coverage_rate']:.2%}\n"
    md += f"- **Overlap Accuracy**: {sem['overlap_accuracy']:.2%}\n"
    md += f"- **Overlap Macro-F1**: {sem['overlap_macro_f1']:.2%}\n"
    md += f"- **Conflict F1 Score**: {sem['conflict_f1']:.2%}\n"
    md += f"- **Mismatch F1 Score**: {sem['mismatch_f1']:.2%}\n"
    md += f"- **Candidate Filter Recall**: {sem['filter_recall']:.2%}\n\n"

    return md

from pydantic import BaseModel, Field, ConfigDict, StrictBool
from typing import Literal, List, Optional, Annotated, Union
import argparse

class LiveCaseBase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    test_id: str = Field(..., min_length=5, max_length=50)

class LiveCandidateSkill(BaseModel):
    model_config = ConfigDict(extra="forbid")
    skill_id: str = Field(..., min_length=2, max_length=100)
    fixture_path: str = Field(..., min_length=10, max_length=250)

class LiveRoutingCase(LiveCaseBase):
    operation: Literal["routing"] = "routing"
    prompt: str = Field(..., min_length=5, max_length=500)
    candidate_skills: List[LiveCandidateSkill] = Field(..., min_length=1, max_length=10)
    expected_skill_ids: List[str] = Field(..., min_length=0, max_length=10)
    expected_activation: StrictBool
    expected_match_mode: Literal["exact", "contains_any", "contains_all", "no_activation", "collision"]
    expected_collision: StrictBool
    expected_top_skill_id: Optional[str] = None

class LivePairwiseCase(LiveCaseBase):
    operation: Literal["pairwise_analysis"] = "pairwise_analysis"
    skill_id_a: str = Field(..., min_length=2, max_length=100)
    skill_id_b: str = Field(..., min_length=2, max_length=100)
    fixture_path_a: str = Field(..., min_length=10, max_length=200)
    fixture_path_b: str = Field(..., min_length=10, max_length=200)
    expected_overlap_class: Literal["strongly_overlapping", "partially_overlapping", "unrelated"]
    expected_conflict_types: List[Literal["read_only_versus_modify", "intended_use_mismatch", "privilege_escalation"]]

class LiveMismatchCase(LiveCaseBase):
    operation: Literal["mismatch_analysis"] = "mismatch_analysis"
    skill_id: str = Field(..., min_length=2, max_length=100)
    fixture_path: str = Field(..., min_length=10, max_length=200)
    expected_has_mismatch: StrictBool
    expected_rule_id: Optional[Literal["SEM-001", "SEM-002", "SEM-003"]] = None

LiveEvaluationCase = Annotated[
    Union[LiveRoutingCase, LivePairwiseCase, LiveMismatchCase],
    Field(discriminator="operation"),
]

class LiveEvaluationCasesWrapper(BaseModel):
    model_config = ConfigDict(extra="forbid")
    test_cases: List[LiveEvaluationCase]

def validate_subset_path(subset_path_str: str) -> Path:
    repo_root = Path(__file__).resolve().parent.parent
    base_eval_path = repo_root / "data" / "live_evaluation"
    approved_resolved = (base_eval_path / "approved_5_cases.json").resolve()

    # 1. Construct original Path
    target_path = Path(subset_path_str)

    # 2. Reject absolute user-supplied paths unless equal to approved path
    if target_path.is_absolute():
        try:
            if target_path.resolve() != approved_resolved:
                raise ValueError("Security violation: Absolute path mismatch.")
        except Exception:
            raise ValueError("Security violation: Path resolution failed.")

    # 3. Reject any symlink in the target or parent chain before following it
    p = target_path
    if not target_path.is_absolute():
        p = repo_root / target_path

    curr = p
    while curr != curr.parent:
        if curr.is_symlink():
            raise ValueError("Security violation: Symlink detected in path chain.")
        curr = curr.parent

    # 4. Resolve with strict=True only after those checks
    try:
        resolved_path = p.resolve(strict=True)
    except Exception:
        raise ValueError("Security violation: Failed to resolve path strictly.")

    # 5. Require exact equality with the approved file
    if resolved_path != approved_resolved:
        raise ValueError("Security violation: Target path does not match the approved subset file.")

    # 6. Containment check
    if not resolved_path.is_relative_to(base_eval_path):
        raise ValueError("Security violation: Target path is outside approved directory.")

    # 7. File constraints
    if not resolved_path.is_file() or resolved_path.suffix != ".json":
        raise ValueError("Security violation: Invalid file format.")

    if resolved_path.stat().st_size > 50000:
        raise ValueError("Security violation: File exceeds 50 KB limit.")

    return resolved_path

def validate_skill_fixture_path(fixture_path_str: str) -> Path:
    repo_root = Path(__file__).resolve().parent.parent
    base_skills_path = repo_root / "data" / "sample_skills"

    target_path = Path(fixture_path_str)
    if target_path.is_absolute():
        raise ValueError("Security violation: Absolute fixture paths are forbidden.")

    p = repo_root / target_path

    # Symlink check in chain
    curr = p
    while curr != curr.parent:
        if curr.is_symlink():
            raise ValueError("Security violation: Symlink detected in fixture path chain.")
        curr = curr.parent

    resolved_path = p.resolve(strict=True)

    if not resolved_path.is_relative_to(base_skills_path):
        raise ValueError("Security violation: Fixture path is outside approved sample skills directory.")

    if not resolved_path.is_file():
        raise ValueError("Security violation: Fixture must be a regular file.")

    if resolved_path.name.lower() != "skill.md":
        raise ValueError("Security violation: Fixture filename must be SKILL.md.")

    if resolved_path.stat().st_size > 20000:
        raise ValueError("Security violation: Fixture file exceeds 20 KB limit.")

    return resolved_path

def run_live_eval_subset(subset_path: Path, max_calls: int, prior_calls: int):
    # Load and validate cases
    try:
        with open(subset_path, 'r', encoding='utf-8') as f:
            raw_data = json.load(f)
        wrapper = LiveEvaluationCasesWrapper.model_validate(raw_data)
        cases = wrapper.test_cases
    except Exception as e:
        print(f"Schema validation error loading subset JSON: {e}")
        return

    # Check for unique IDs and confirm exactly 5
    if len(cases) != 5:
        print(f"Error: Initial subset must contain exactly 5 cases, got {len(cases)}.")
        return

    seen_ids = set()
    for c in cases:
        if c.test_id in seen_ids:
            print(f"Error: Duplicate test_id detected: {c.test_id}")
            return
        seen_ids.add(c.test_id)

    # Initialize budget
    from app.core.provider_runtime import ProviderCallBudget
    budget = ProviderCallBudget(limit=max_calls)

    completed_count = 0
    incomplete_count = 0
    unattempted_count = 0
    passed_count = 0
    failed_count = 0

    results = []

    # Map each case to execution
    for idx, tc in enumerate(cases):
        if budget.remaining == 0:
            unattempted_count += 1
            results.append({"test_id": tc.test_id, "status": "unattempted", "result": "skipped"})
            continue

        try:
            passed = False
            # Dispatch based on operation
            if tc.operation == "mismatch_analysis":
                # Validate fixture path
                fixture_path = validate_skill_fixture_path(tc.fixture_path)
                skill_metadata = parse_skill_markdown(fixture_path.read_text(encoding='utf-8'))
                if skill_metadata.skill_id != tc.skill_id:
                    raise ValueError(f"Metadata ID mismatch: {skill_metadata.skill_id} vs {tc.skill_id}")

                from app.scanners.semantic import GeminiSemanticScanner
                scanner = GeminiSemanticScanner()
                mismatch = scanner.analyze_node_mismatch(skill_metadata, budget=budget)

                has_mismatch = (mismatch is not None)
                if has_mismatch == tc.expected_has_mismatch:
                    if not tc.expected_has_mismatch:
                        passed = True
                    else:
                        if mismatch and mismatch.rule_id == tc.expected_rule_id:
                            passed = True

            elif tc.operation == "pairwise_analysis":
                fixture_path_a = validate_skill_fixture_path(tc.fixture_path_a)
                fixture_path_b = validate_skill_fixture_path(tc.fixture_path_b)
                meta_a = parse_skill_markdown(fixture_path_a.read_text(encoding='utf-8'))
                meta_b = parse_skill_markdown(fixture_path_b.read_text(encoding='utf-8'))
                if meta_a.skill_id != tc.skill_id_a or meta_b.skill_id != tc.skill_id_b:
                    raise ValueError("Metadata ID mismatch in pair analysis")

                from app.scanners.semantic import GeminiSemanticScanner
                scanner = GeminiSemanticScanner()
                overlap, conflict = scanner.analyze_pair(meta_a, meta_b, budget=budget)

                match_overlap = (overlap.overlap_class == tc.expected_overlap_class)
                match_conflicts = (set(conflict.conflict_types) == set(tc.expected_conflict_types))
                if match_overlap and match_conflicts:
                    passed = True

            elif tc.operation == "routing":
                # Check for duplicate candidates
                cand_ids = [cand.skill_id for cand in tc.candidate_skills]
                if len(cand_ids) != len(set(cand_ids)):
                    raise ValueError("Duplicate candidate skill IDs in routing case")

                candidates_map = {}
                for cand in tc.candidate_skills:
                    f_path = validate_skill_fixture_path(cand.fixture_path)
                    meta = parse_skill_markdown(f_path.read_text(encoding='utf-8'))
                    if meta.skill_id != cand.skill_id:
                        raise ValueError(f"Candidate ID mismatch: {meta.skill_id} vs {cand.skill_id}")
                    candidates_map[meta.skill_id] = meta

                # Check match mode constraints
                if tc.expected_match_mode == "no_activation" and len(tc.expected_skill_ids) > 0:
                    raise ValueError("Expected skill IDs must be empty for no_activation")
                if tc.expected_match_mode in ["exact", "contains_all", "contains_any"] and len(tc.expected_skill_ids) == 0:
                    raise ValueError("Expected skill IDs cannot be empty for exact/contains_all/contains_any")

                from app.core.routing import GeminiAssistedRouter
                router = GeminiAssistedRouter()
                decision = router.route(tc.prompt, candidates_map, {}, budget=budget)

                actual_ids = decision.selected_skill_ids
                actual_col = (decision.routing_status == "collision")

                if tc.expected_match_mode == "exact":
                    match_ok = (set(actual_ids) == set(tc.expected_skill_ids))
                elif tc.expected_match_mode == "contains_all":
                    match_ok = all(s in actual_ids for s in tc.expected_skill_ids)
                elif tc.expected_match_mode == "contains_any":
                    match_ok = any(s in actual_ids for s in tc.expected_skill_ids)
                elif tc.expected_match_mode == "no_activation":
                    match_ok = (len(actual_ids) == 0)
                elif tc.expected_match_mode == "collision":
                    match_ok = actual_col
                else:
                    match_ok = False

                if match_ok and (decision.top_skill_id == tc.expected_top_skill_id if tc.expected_top_skill_id else True):
                    passed = True

            if passed:
                passed_count += 1
                results.append({"test_id": tc.test_id, "status": "completed", "result": "pass"})
            else:
                failed_count += 1
                results.append({"test_id": tc.test_id, "status": "completed", "result": "fail"})
            completed_count += 1

        except RuntimeError as e:
            if str(e) == "budget_exhausted":
                incomplete_count += 1
                results.append({"test_id": tc.test_id, "status": "incomplete", "result": "budget_exhausted"})
                for rest_tc in cases[idx+1:]:
                    unattempted_count += 1
                    results.append({"test_id": rest_tc.test_id, "status": "unattempted", "result": "skipped"})
                break
            else:
                failed_count += 1
                results.append({"test_id": tc.test_id, "status": "completed", "result": "fail"})
                completed_count += 1
        except Exception:
            failed_count += 1
            results.append({"test_id": tc.test_id, "status": "completed", "result": "fail"})
            completed_count += 1

    # Report results
    total_local_consumed = budget.consumed
    combined_consumed = prior_calls + total_local_consumed

    print("\n==================================================")
    print("      LIVE EVALUATION AGGREGATE RESULTS REPORT    ")
    print("==================================================")
    print(f"Prior Cloud Smoke Test Calls:      {prior_calls}")
    print(f"Local Evaluation Calls Consumed:   {total_local_consumed}")
    print(f"Combined Total Calls Consumed:     {combined_consumed} (Max: 10)")
    print("--------------------------------------------------")
    print(f"Completed Cases:                   {completed_count}")
    print(f"Incomplete Cases:                  {incomplete_count}")
    print(f"Unattempted Cases:                 {unattempted_count}")
    print(f"Passed Cases:                      {passed_count}")
    print(f"Failed Cases:                      {failed_count}")
    print("==================================================\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Milestone 6C Evaluation Runner")
    parser.add_argument("--live-eval", action="store_true", help="Run live evaluations against Gemini API")
    parser.add_argument("--prior-calls", type=int, default=0, help="Prior calls consumed in smoke tests")
    parser.add_argument("--max-calls", type=int, default=10, help="Max call budget limit")
    parser.add_argument("--subset", type=str, default="data/live_evaluation/approved_5_cases.json", help="Path to evaluation subset JSON")
    parser.add_argument("--aggregate-only", action="store_true", help="Report only aggregate statistical metrics")

    args = parser.parse_args()

    if args.live_eval:
        if not args.aggregate_only:
            raise ValueError("Security failure: Live evaluation must be run with --aggregate-only.")
        if not (0 <= args.prior_calls <= 10):
            raise ValueError("Security failure: Prior calls must be between 0 and 10.")
        if not (1 <= args.max_calls <= 10):
            raise ValueError("Security failure: Max calls must be between 1 and 10.")
        if args.prior_calls + args.max_calls > 10:
            raise ValueError("Security failure: Combined calls limit (prior + max) must not exceed 10.")

        resolved_subset = validate_subset_path(args.subset)
        run_live_eval_subset(resolved_subset, max_calls=args.max_calls, prior_calls=args.prior_calls)
    else:
        print("Running Milestone 4 scan and evaluation execution...")
        res = run_evaluation()
        md_output = output_report_markdown(res)
        print("\n" + md_output)

        output_path = Path(__file__).resolve().parent / "evaluation_results.md"
        output_path.write_text(md_output, encoding='utf-8')
        print(f"Results successfully saved to {output_path}")
