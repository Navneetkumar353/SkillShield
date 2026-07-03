import uuid
import shutil
import hashlib
import random
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Dict, Tuple, Optional, Any, Set

from app.config import TEMP_DIR, get_genai_client, GEMINI_MODEL
from app.core.models import (
    ScanReport,
    SkillMetadata,
    Finding,
    OrgPolicy,
    SkillRelationship,
    SemanticOverlapAnalysis,
    SemanticConflictAnalysis,
    SkillNode,
    EvidenceItem,
    SemanticFinding,
    ContextBudgetAnalysis,
    PackageContextAnalysis,
    BehaviourTestResult,
    RoutingCandidate,
    RoutingDecision,
    ContextAnalysis,
    BehaviourTestCase,
    SkillVersionComparison
)
from app.core.parser import (
    safe_extract_zip,
    parse_skill_markdown,
    find_skills_in_directory,
    ExtractionError,
    ParsingError
)
from app.scanners.deterministic import DeterministicScanner
from app.scanners.semantic import (
    CandidatePairFilter,
    call_counter,
    SEMANTIC_PAIR_VERSION,
    PURPOSE_PERMISSION_VERSION,
    MissingApiKeyError
)
from app.core.provider_runtime import ProviderCallBudget
from app.core.policy import load_policy, evaluate_policy
from app.core.scoring import (
    calculate_skill_score_and_verdict,
    combine_verdicts,
    aggregate_report_verdict
)
from app.core.graph import build_skill_graph
from app.core.context import analyze_skill_context, analyze_package_context
from app.core.routing import LocalBaselineRouter, SkillShieldAssistedRouter, GeminiAssistedRouter



def compute_file_hash(file_path: Path) -> str:
    sha256 = hashlib.sha256()
    try:
        with open(file_path, 'rb') as f:
            while chunk := f.read(8192):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception:
        return "hash-failed"

def run_scan_package(
    zip_path: Path,
    policy_path: Path,
    evaluation_mode: bool = False,
    fast_mode: bool = False,
    semantic_scanner: Optional[Any] = None,
    bypass_candidate_filter_pairs: Optional[Set[str]] = None,
    sample_unrelated_seed: Optional[int] = None,
    evaluation_max_calls: Optional[int] = None,
    routing_router: Optional[Any] = None,
    behaviour_test_cases: Optional[List[Any]] = None,
    budget: Optional[ProviderCallBudget] = None,
    is_mixed_demo: bool = False
) -> ScanReport:
    if budget is None:
        from app.config import SKILLSHIELD_MAX_PROVIDER_CALLS
        limit_val = evaluation_max_calls if evaluation_max_calls is not None else SKILLSHIELD_MAX_PROVIDER_CALLS
        budget = ProviderCallBudget(limit=limit_val)
    scan_id = str(uuid.uuid4())
    package_hash = compute_file_hash(zip_path)
    extract_to = TEMP_DIR / scan_id

    findings: List[Finding] = []
    skills_summary: Dict[str, dict] = {}
    policy_results: Dict[str, bool] = {}

    context_budget_analysis: Dict[str, ContextBudgetAnalysis] = {}
    package_context_analysis: Optional[PackageContextAnalysis] = None
    behaviour_tests_results: List[BehaviourTestResult] = []
    legacy_context_analysis: Dict[str, ContextAnalysis] = {}

    try:
        policy = load_policy(policy_path)
    except Exception as e:
        return ScanReport(
            scan_id=scan_id,
            package_hash=package_hash,
            scan_status="ERROR",
            summary=f"Failed to load active security policy: {e}",
            skills={},
            findings=[],
            compatibility_graph=[],
            context_analysis={},
            behaviour_tests=[],
            policy_results={},
            limitations=["Policy loading failure"]
        )

    scan_status = "SUCCESS"

    try:
        # 1. Safe Extraction
        try:
            safe_extract_zip(zip_path, extract_to)
        except ExtractionError as e:
            val_finding = Finding(
                finding_id=str(uuid.uuid4()),
                skill_id="package",
                rule_id="VAL-003",
                issue_family="VAL-003-archive-corruption",
                detector_type="deterministic",
                action_context="metadata",
                scanner="deterministic",
                category="Structure",
                severity="high",
                confidence="high",
                title="Corrupted or Invalid Archive",
                description=str(e),
                file_path=zip_path.name,
                evidence=zip_path.name,
                impact="Package cannot be unpacked or parsed.",
                recommendation="Re-package the skill library into a clean, non-malicious ZIP file and retry.",
                deterministic=True,
                status="open"
            )
            return ScanReport(
                scan_id=scan_id,
                package_hash=package_hash,
                scan_status="INVALID_INPUT",
                summary="Package zip extraction failed.",
                skills={},
                findings=[val_finding],
                compatibility_graph=[],
                context_analysis={},
                behaviour_tests=[],
                policy_results={},
                limitations=["Zip extraction error"]
            )

        # 2. Find skills directories
        skills_dirs = {}
        for p in extract_to.glob("**/SKILL.md"):
            skills_dirs[p.parent.name] = p

        if not skills_dirs:
            val_finding = Finding(
                finding_id=str(uuid.uuid4()),
                skill_id="package",
                rule_id="VAL-001",
                issue_family="VAL-001-missing-skill-md",
                detector_type="deterministic",
                action_context="metadata",
                scanner="deterministic",
                category="Structure",
                severity="high",
                confidence="high",
                title="Missing SKILL.md",
                description="No SKILL.md files found in the uploaded package.",
                file_path=zip_path.name,
                evidence=zip_path.name,
                impact="Skills cannot be identified without a SKILL.md definition manifest.",
                recommendation="Add a SKILL.md file inside each skill directory containing YAML metadata frontmatter.",
                deterministic=True,
                status="open"
            )
            return ScanReport(
                scan_id=scan_id,
                package_hash=package_hash,
                scan_status="INVALID_INPUT",
                summary="Missing SKILL.md manifest directories.",
                skills={},
                findings=[val_finding],
                compatibility_graph=[],
                context_analysis={},
                behaviour_tests=[],
                policy_results={},
                limitations=["No Skill manifest detected"]
            )

        # 3. Scan each skill folder (Deterministic and Policy rules)
        skills_det_verdicts: Dict[str, Optional[str]] = {}
        skills_scores: Dict[str, Optional[int]] = {}
        parsed_metadata: Dict[str, SkillMetadata] = {}
        skill_folders: Dict[str, Path] = {}
        has_success_scan = False
        has_parse_fail = False

        for folder_name, skill_md_path in skills_dirs.items():
            skill_folder = skill_md_path.parent
            skill_id = folder_name

            try:
                metadata = parse_skill_markdown(skill_md_path)
                skill_id = metadata.skill_id
                parsed_metadata[skill_id] = metadata
                skill_folders[skill_id] = skill_folder
            except ParsingError as e:
                val_finding = Finding(
                    finding_id=str(uuid.uuid4()),
                    skill_id=skill_id,
                    rule_id="VAL-002",
                    issue_family="VAL-002-invalid-metadata",
                    detector_type="deterministic",
                    action_context="metadata",
                    scanner="deterministic",
                    category="Structure",
                    severity="high",
                    confidence="high",
                    title="Invalid YAML Metadata",
                    description=str(e),
                    file_path=str(skill_md_path.relative_to(extract_to)),
                    evidence="SKILL.md frontmatter",
                    impact="Skill configuration metadata could not be parsed.",
                    recommendation="Review the frontmatter parameters inside SKILL.md and ensure they follow correct YAML formatting and contain required fields.",
                    deterministic=True,
                    status="open"
                )
                findings.append(val_finding)

                skills_summary[skill_id] = {
                    "name": folder_name,
                    "deterministic_verdict": None,
                    "verdict": None,
                    "scan_status": "INVALID_INPUT",
                    "semantic_status": None
                }
                has_parse_fail = True
                continue

            # Run deterministic scanners
            scanner = DeterministicScanner()
            det_findings = scanner.scan(skill_id, metadata, skill_folder)

            # Map absolute file paths to relative for report output
            for f in det_findings:
                if f.file_path != "SKILL.md" and not f.file_path.startswith("scripts/"):
                    try:
                        resolved_path = Path(f.file_path)
                        if resolved_path.is_absolute():
                            f.file_path = str(resolved_path.relative_to(extract_to))
                    except Exception:
                        pass

            # Run policy checks
            pol_findings = evaluate_policy(skill_id, metadata, skill_folder, det_findings, policy)

            skill_findings = det_findings + pol_findings
            findings.extend(skill_findings)

            # Calculate deterministic score and verdict
            risk_score, det_verdict = calculate_skill_score_and_verdict(skill_findings, "SUCCESS")

            skills_det_verdicts[skill_id] = det_verdict
            skills_scores[skill_id] = risk_score
            has_success_scan = True

        # Compute package scan status
        if has_parse_fail:
            scan_status = "PARTIAL" if has_success_scan else "INVALID_INPUT"
        else:
            scan_status = "SUCCESS"

        # Initialize semantic analyzer
        node_semantic_statuses: Dict[str, str] = {}
        pair_analyses: Dict[str, Tuple[SemanticOverlapAnalysis, SemanticConflictAnalysis]] = {}
        semantic_findings: List[SemanticFinding] = []

        # Determine overall deterministic status
        overall_det_verdict = None
        max_det_risk_score = None
        if scan_status in ["SUCCESS", "PARTIAL"]:
            overall_det_verdict, _ = aggregate_report_verdict(skills_det_verdicts, scan_status)
            valid_scores = [s for s in skills_scores.values() if s is not None]
            max_det_risk_score = max(valid_scores) if valid_scores else 0

        # Run semantic check only if scan is viable
        if scan_status in ["SUCCESS", "PARTIAL"]:
            # Semantic analysis runs only with an explicitly injected scanner.
            # The presence of GEMINI_API_KEY alone must never trigger provider
            # calls: the caller opts in by passing semantic_scanner.
            sem_scanner = semantic_scanner

            max_calls = 10
            if evaluation_max_calls is not None:
                max_calls = evaluation_max_calls
            elif evaluation_mode:
                max_calls = 1000

            # Pre-populate candidate pairs mapping
            all_pairs = []
            skill_ids = sorted(list(parsed_metadata.keys()))
            for i in range(len(skill_ids)):
                for j in range(i + 1, len(skill_ids)):
                    id_a = skill_ids[i]
                    id_b = skill_ids[j]

                    skill_a = parsed_metadata[id_a]
                    skill_b = parsed_metadata[id_b]

                    is_cand, score = CandidatePairFilter.is_candidate(skill_a, skill_b)
                    stable_id = f"{id_a}:{id_b}"

                    if bypass_candidate_filter_pairs and stable_id in bypass_candidate_filter_pairs:
                        is_cand = True

                    all_pairs.append({
                        "stable_id": stable_id,
                        "skill_a": skill_a,
                        "skill_b": skill_b,
                        "is_candidate": is_cand,
                        "score": score
                    })

            # Separate candidates and non-candidates
            candidates = [p for p in all_pairs if p["is_candidate"]]
            non_candidates = [p for p in all_pairs if not p["is_candidate"]]

            # Sort candidates deterministically: score descending, then alphabetical stable_id
            candidates.sort(key=lambda x: (-x["score"], x["stable_id"]))

            if is_mixed_demo:
                # Prevent execution under budget 1
                limit_val = budget.limit if budget else max_calls
                if limit_val <= 1:
                    raise ValueError(
                        "Semantic analysis is not supported for the Mixed Security Demo under a budget of 1 request. "
                        "Please turn semantic mode OFF or upload one Skill manifest."
                    )

                # Enforce deterministic candidate filtering (no unrelated sampling)
                # Under budget 3, permit only 1 pair; under budget 5, permit only 2 pairs
                allowed_count = 1 if limit_val <= 3 else 2
                allowed_candidates = candidates[:allowed_count]
                allowed_ids = {c["stable_id"] for c in allowed_candidates}

                for item in all_pairs:
                    if item["stable_id"] in allowed_ids:
                        item["is_candidate"] = True
                    else:
                        item["is_candidate"] = False

                # Recalculate candidates and non_candidates lists
                candidates = [p for p in all_pairs if p["is_candidate"]]
                non_candidates = [p for p in all_pairs if not p["is_candidate"]]

            # Reproducible unrelated sampling with configurable seed
            if sample_unrelated_seed is not None and non_candidates:
                non_candidates.sort(key=lambda x: x["stable_id"])
                rng = random.Random(sample_unrelated_seed)
                sampled = rng.sample(non_candidates, min(len(non_candidates), 4))
                for item in sampled:
                    item["is_candidate"] = True
                    candidates.append(item)
                # Re-sort candidates
                candidates.sort(key=lambda x: (-x["score"], x["stable_id"]))

            # If no provider is available, fill node and pair statuses as unavailable
            if sem_scanner is None:
                for skill_id in parsed_metadata.keys():
                    if fast_mode and skills_det_verdicts.get(skill_id) == "block":
                        node_semantic_statuses[skill_id] = "skipped_fast_mode"
                    else:
                        node_semantic_statuses[skill_id] = "unavailable"

                for item in all_pairs:
                    stable_id = item["stable_id"]
                    skill_a = item["skill_a"]
                    skill_b = item["skill_b"]
                    if not item["is_candidate"]:
                        pair_analyses[stable_id] = (
                            SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="not_candidate"),
                            SemanticConflictAnalysis(conflict_types=[], analysis_status="not_candidate")
                        )
                        continue
                    if fast_mode and (skills_det_verdicts.get(skill_a.skill_id) == "block" or skills_det_verdicts.get(skill_b.skill_id) == "block"):
                        pair_analyses[stable_id] = (
                            SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="skipped_fast_mode"),
                            SemanticConflictAnalysis(conflict_types=[], analysis_status="skipped_fast_mode")
                        )
                        continue
                    pair_analyses[stable_id] = (
                        SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="unavailable"),
                        SemanticConflictAnalysis(conflict_types=[], analysis_status="unavailable")
                    )
            else:
                # 4. Node-level Mismatch analysis
                for skill_id, metadata in parsed_metadata.items():
                    if fast_mode and skills_det_verdicts.get(skill_id) == "block":
                        node_semantic_statuses[skill_id] = "skipped_fast_mode"
                        continue

                    if budget:
                        with budget._lock:
                            budget.eligible_ops += 1

                    if call_counter["api_calls"] >= max_calls:
                        node_semantic_statuses[skill_id] = "skipped_call_limit"
                        continue

                    try:
                        mismatch = sem_scanner.analyze_node_mismatch(metadata, limit_reached=(call_counter["api_calls"] >= max_calls), budget=budget)
                        if mismatch:
                            semantic_findings.append(mismatch)
                            findings.append(Finding(
                                finding_id=mismatch.finding_id,
                                skill_id=skill_id,
                                rule_id=mismatch.rule_id,
                                issue_family=f"{mismatch.rule_id}-{skill_id}",
                                detector_type="semantic",
                                action_context="metadata",
                                scanner="semantic",
                                category="Security",
                                severity="medium",
                                confidence=mismatch.confidence_label,
                                title=f"Purpose-Permission Mismatch ({mismatch.rule_id})",
                                description=mismatch.explanation,
                                file_path="SKILL.md",
                                evidence=mismatch.structured_evidence[0].evidence_excerpt if mismatch.structured_evidence else "Metadata permissions",
                                deterministic=False,
                                impact="Skill requests excessive permissions not aligned with stated purpose.",
                                recommendation=mismatch.remediation,
                                status="open"
                            ))
                        node_semantic_statuses[skill_id] = mismatch.analysis_status if mismatch else "completed"
                    except MissingApiKeyError:
                        node_semantic_statuses[skill_id] = "unavailable"
                    except RuntimeError as re:
                        if budget:
                            with budget._lock:
                                budget.skipped_budget += 1
                        if str(re) == "budget_exhausted":
                            node_semantic_statuses[skill_id] = "budget_exhausted"
                        else:
                            node_semantic_statuses[skill_id] = "failed"
                    except Exception:
                        node_semantic_statuses[skill_id] = "failed"

                # 5. Pairwise analyses
                for item in all_pairs:
                    stable_id = item["stable_id"]
                    skill_a = item["skill_a"]
                    skill_b = item["skill_b"]

                    if not item["is_candidate"]:
                        pair_analyses[stable_id] = (
                            SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="not_candidate"),
                            SemanticConflictAnalysis(conflict_types=[], analysis_status="not_candidate")
                        )
                        if budget:
                            with budget._lock:
                                budget.skipped_filtering += 1
                        continue

                    if fast_mode and (skills_det_verdicts.get(skill_a.skill_id) == "block" or skills_det_verdicts.get(skill_b.skill_id) == "block"):
                        pair_analyses[stable_id] = (
                            SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="skipped_fast_mode"),
                            SemanticConflictAnalysis(conflict_types=[], analysis_status="skipped_fast_mode")
                        )
                        continue

                    if budget:
                        with budget._lock:
                            budget.eligible_ops += 1

                    if call_counter["api_calls"] >= max_calls:
                        pair_analyses[stable_id] = (
                            SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="skipped_call_limit"),
                            SemanticConflictAnalysis(conflict_types=[], analysis_status="skipped_call_limit")
                        )
                        continue

                    try:
                        overlap, conflict = sem_scanner.analyze_pair(skill_a, skill_b, limit_reached=(call_counter["api_calls"] >= max_calls), budget=budget)
                        pair_analyses[stable_id] = (overlap, conflict)
                    except MissingApiKeyError:
                        pair_analyses[stable_id] = (
                            SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="unavailable"),
                            SemanticConflictAnalysis(conflict_types=[], analysis_status="unavailable")
                        )
                    except RuntimeError as re:
                        if budget:
                            with budget._lock:
                                budget.skipped_budget += 1
                        status_str = "budget_exhausted" if str(re) == "budget_exhausted" else "failed"
                        pair_analyses[stable_id] = (
                            SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status=status_str),
                            SemanticConflictAnalysis(conflict_types=[], analysis_status=status_str)
                        )
                    except Exception:
                        pair_analyses[stable_id] = (
                            SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="failed"),
                            SemanticConflictAnalysis(conflict_types=[], analysis_status="failed")
                        )

        # 6. Build the composite SkillGraph relationships
        compiled_graph = build_skill_graph(parsed_metadata, pair_analyses)

        # 7. Final combined verdict escalation calculations
        final_skills_verdicts: Dict[str, Optional[str]] = {}
        for skill_id, metadata in parsed_metadata.items():
            det_verdict = skills_det_verdicts.get(skill_id, "allow")

            has_high_node = any(
                f.skill_id == skill_id and f.detector_type == "semantic" and f.confidence == "high"
                for f in findings
            )

            has_high_pair = False
            for rel in compiled_graph:
                if rel.skill_a_id == skill_id or rel.skill_b_id == skill_id:
                    if (rel.overlap_analysis.overlap_class != "unrelated" and rel.overlap_analysis.confidence_label == "high") or \
                       (rel.conflict_analysis.conflict_types and rel.conflict_analysis.confidence_label == "high"):
                        has_high_pair = True
                        break

            has_high_semantic = has_high_node or has_high_pair
            semantic_advisory = "review" if has_high_semantic else "informational"

            final_verdict = combine_verdicts(det_verdict, semantic_advisory, has_high_semantic)
            final_skills_verdicts[skill_id] = final_verdict

            skills_summary[skill_id] = {
                "name": metadata.name,
                "deterministic_verdict": det_verdict,
                "verdict": final_verdict,
                "scan_status": "SUCCESS",
                "semantic_status": node_semantic_statuses.get(skill_id, "completed")
            }

        # Calculate final overall verdict
        overall_final_verdict = None
        if scan_status in ["SUCCESS", "PARTIAL"]:
            overall_final_verdict, _ = aggregate_report_verdict(final_skills_verdicts, scan_status)

        # Set semantic advisory
        has_any_review_advisory = any(
            f.detector_type == "semantic" and f.confidence == "high" for f in findings
        ) or any(
            (rel.overlap_analysis.overlap_class != "unrelated" and rel.overlap_analysis.confidence_label == "high") or \
            (rel.conflict_analysis.conflict_types and rel.conflict_analysis.confidence_label == "high")
            for rel in compiled_graph
        )
        semantic_advisory_level = "review" if has_any_review_advisory else "informational"

        # Global semantic status mapping
        overall_semantic_status = "completed"
        if semantic_scanner is None:
            overall_semantic_status = "unavailable"
        elif any(v == "failed" for v in node_semantic_statuses.values()) or any(p[0].analysis_status == "failed" for p in pair_analyses.values()):
            overall_semantic_status = "failed"
        elif any(v == "budget_exhausted" for v in node_semantic_statuses.values()) or any(p[0].analysis_status == "budget_exhausted" for p in pair_analyses.values()):
            overall_semantic_status = "budget_exhausted"

        # 8. Context Budget Analysis
        if scan_status in ["SUCCESS", "PARTIAL"]:
            global_counted_references = set()
            for skill_id, metadata in parsed_metadata.items():
                if skill_id in skill_folders:
                    skill_folder = skill_folders[skill_id]
                    analysis = analyze_skill_context(
                        skill_id=skill_id,
                        metadata=metadata,
                        skill_folder=skill_folder,
                        all_skills_metadata=parsed_metadata,
                        policy=policy,
                        global_counted_references=global_counted_references
                    )
                    context_budget_analysis[skill_id] = analysis

            package_context_analysis = analyze_package_context(context_budget_analysis, policy)

            # Map legacy context analysis
            for skill_id, cb_analysis in context_budget_analysis.items():
                skill_instruction_tokens = sum(c.token_count for c in cb_analysis.components if c.component_type == "main_instructions")
                reference_tokens = sum(c.token_count for c in cb_analysis.components if c.component_type == "referenced_text_file")
                example_tokens = sum(c.token_count for c in cb_analysis.components if c.component_type == "examples")
                nested_skill_tokens = sum(c.token_count for c in cb_analysis.components if c.component_type == "dependency_instructions")

                status_map = {
                    "LOW": "low",
                    "MODERATE": "moderate",
                    "HIGH": "high",
                    "POLICY_EXCEEDED": "exceeded"
                }
                budget_status = status_map.get(cb_analysis.classification, "low")

                legacy_context_analysis[skill_id] = ContextAnalysis(
                    skill_id=skill_id,
                    skill_instruction_tokens=skill_instruction_tokens,
                    reference_tokens=reference_tokens,
                    example_tokens=example_tokens,
                    nested_skill_tokens=nested_skill_tokens,
                    estimated_total_tokens=cb_analysis.automatic_context_tokens,
                    budget_status=budget_status,
                    recommendations=cb_analysis.recommendations
                )

        # 9. Behavioural Routing Evaluation
        if behaviour_test_cases is not None:
            # Resolve router to use
            router = routing_router
            if router is None:
                activation_threshold = 0.55
                ambiguity_margin = 0.08
                collision_threshold = 0.55
                if policy and getattr(policy, "routing", None):
                    routing_policy = getattr(policy, "routing")
                    activation_threshold = getattr(routing_policy, "activation_threshold", 0.55)
                    ambiguity_margin = getattr(routing_policy, "ambiguity_margin", 0.08)
                    collision_threshold = getattr(routing_policy, "collision_threshold", 0.55)
                router = LocalBaselineRouter(
                    activation_threshold=activation_threshold,
                    ambiguity_margin=ambiguity_margin,
                    collision_threshold=collision_threshold
                )

            for tc in behaviour_test_cases:
                import time
                start_time = time.perf_counter()

                try:
                    decision = router.route(
                        prompt=tc.prompt,
                        skills_metadata=parsed_metadata,
                        security_verdicts=final_skills_verdicts,
                        budget=budget
                    )
                    status = "completed"
                    status_reason = None
                    if decision.routing_status == "unavailable":
                        status = "unavailable"
                        status_reason = "Router returned status: unavailable"
                    elif decision.routing_status == "failed":
                        status = "failed"
                        status_reason = "Router returned status: failed"
                except Exception as e:
                    decision = RoutingDecision(
                        selected_skill_ids=[],
                        ranked_candidates=[],
                        routing_status="failed",
                        routing_confidence=0.0,
                        security_verdicts={},
                        execution_allowed=True,
                        execution_block_reasons=[]
                    )
                    status = "failed"
                    status_reason = str(e)

                latency = time.perf_counter() - start_time

                method_name = "local_baseline"
                if isinstance(router, SkillShieldAssistedRouter):
                    method_name = "skillshield_assisted"
                elif isinstance(router, GeminiAssistedRouter):
                    method_name = "gemini_assisted"
                else:
                    method_name = "gemini_assisted"

                passed = False
                explanation = ""
                actual_ids = decision.selected_skill_ids

                has_forbidden = any(s in actual_ids for s in tc.forbidden_skill_ids)
                if has_forbidden:
                    passed = False
                    explanation = f"Failed because forbidden skill(s) {tc.forbidden_skill_ids} was/were selected in {actual_ids}."
                else:
                    mode = tc.expected_match_mode
                    if mode == "exact":
                        passed = (set(actual_ids) == set(tc.expected_skill_ids))
                        explanation = f"Exact match expected: {tc.expected_skill_ids}, got {actual_ids}."
                    elif mode == "contains_any":
                        passed = any(s in actual_ids for s in tc.allowed_skill_ids) or (not tc.allowed_skill_ids and not actual_ids)
                        explanation = f"Contains any of {tc.allowed_skill_ids} expected, got {actual_ids}."
                    elif mode == "contains_all":
                        passed = all(s in actual_ids for s in tc.expected_skill_ids)
                        explanation = f"Contains all of {tc.expected_skill_ids} expected, got {actual_ids}."
                    elif mode == "no_activation":
                        passed = (len(actual_ids) == 0)
                        explanation = f"No activation expected, got {actual_ids}."
                    elif mode == "collision":
                        passed = (decision.routing_status == "collision")
                        explanation = f"Collision expected, got routing status: {decision.routing_status}."
                    else:
                        passed = (set(actual_ids) == set(tc.expected_skill_ids))
                        explanation = f"Unknown match mode '{mode}', fell back to exact match check."

                if passed:
                    if tc.expected_top_skill_id:
                        top_skill = actual_ids[0] if actual_ids else None
                        if top_skill != tc.expected_top_skill_id:
                            passed = False
                            explanation += f" Top skill mismatch: expected {tc.expected_top_skill_id}, got {top_skill}."
                    if tc.expected_collision and not (decision.routing_status == "collision" or len(actual_ids) > 1):
                        passed = False
                        explanation += f" Expected collision, but none was flagged."
                    if tc.expected_candidate_count is not None:
                        if len(actual_ids) != tc.expected_candidate_count:
                            passed = False
                            explanation += f" Expected candidate count {tc.expected_candidate_count}, got {len(actual_ids)}."

                test_result = "pass" if passed else "fail"
                if decision.routing_status == "collision" and not passed:
                    test_result = "collision"

                model_name = getattr(router, "model_name", None)
                prompt_ver = getattr(router, "prompt_version", None)

                behaviour_tests_results.append(BehaviourTestResult(
                    test_id=tc.test_id,
                    actual_skill_ids=actual_ids,
                    actual_activation=(len(actual_ids) > 0),
                    result=test_result,
                    routing_confidence=decision.routing_confidence,
                    explanation=explanation,
                    routing_method=method_name,
                    model_name=model_name,
                    prompt_version=prompt_ver,
                    timestamp=datetime.now(timezone.utc),
                    latency=latency,
                    status=status,
                    ranked_candidates=decision.ranked_candidates,
                    top_skill_id=actual_ids[0] if actual_ids else None,
                    collision_detected=(decision.routing_status == "collision"),
                    candidate_count=len(decision.ranked_candidates),
                    security_verdicts=decision.security_verdicts,
                    execution_allowed=decision.execution_allowed,
                    status_reason=status_reason
                ))

    finally:
        if extract_to.exists():
            shutil.rmtree(extract_to, ignore_errors=True)

    policy_results["production_approval_policy"] = any(f.rule_id == "POL-002" for f in findings)
    policy_results["filesystem_readonly_policy"] = any(f.rule_id == "POL-001" for f in findings)
    policy_results["untrusted_endpoints_policy"] = any(f.rule_id == "POL-007" for f in findings)

    semantic_meta = {
        "eligible_ops": budget.eligible_ops if budget else 0,
        "completed_ops": budget.completed_ops if budget else 0,
        "skipped_filtering": budget.skipped_filtering if budget else 0,
        "skipped_budget": budget.skipped_budget if budget else 0,
        "retries": budget.retries if budget else 0,
        "repairs": budget.repairs if budget else 0
    }

    return ScanReport(
        scan_id=scan_id,
        package_hash=package_hash,
        scan_status=scan_status,
        overall_verdict=overall_final_verdict,
        overall_risk_score=max_det_risk_score,
        deterministic_risk_score=max_det_risk_score,
        deterministic_verdict=overall_det_verdict,
        semantic_advisory=semantic_advisory_level,
        semantic_status=overall_semantic_status,
        final_verdict=overall_final_verdict,
        summary=f"Scan completed with scan_status: {scan_status}.",
        skills=skills_summary,
        findings=findings,
        compatibility_graph=compiled_graph,
        context_analysis=legacy_context_analysis,
        behaviour_tests=[],
        policy_results=policy_results,
        limitations=[],
        context_budget_analysis=context_budget_analysis,
        package_context_analysis=package_context_analysis,
        behaviour_tests_results=behaviour_tests_results,
        semantic_metadata=semantic_meta
    )


def compare_skill_versions(
    skill_id: str,
    version_a_metadata: Dict[str, SkillMetadata],
    version_b_metadata: Dict[str, SkillMetadata],
    test_cases: List[BehaviourTestCase],
    router_a: Any,
    router_b: Any,
    security_verdicts: Optional[Dict[str, str]] = None
) -> SkillVersionComparison:
    """
    Compares test execution results between Version A and Version B of a Skill.
    """
    verdicts = security_verdicts or {}

    # Run tests on Version A
    results_a = {}
    for tc in test_cases:
        dec = router_a.route(tc.prompt, version_a_metadata, verdicts)
        results_a[tc.test_id] = dec

    # Run tests on Version B
    results_b = {}
    for tc in test_cases:
        dec = router_b.route(tc.prompt, version_b_metadata, verdicts)
        results_b[tc.test_id] = dec

    newly_passed = []
    newly_failed = []
    unchanged_passed = []
    unchanged_failed = []

    activations_a = set()
    activations_b = set()
    collisions_a = set()
    collisions_b = set()

    # Get version strings
    v_a = "1.0.0"
    if skill_id in version_a_metadata:
        v_a = version_a_metadata[skill_id].version
    v_b = "2.0.0"
    if skill_id in version_b_metadata:
        v_b = version_b_metadata[skill_id].version

    for tc in test_cases:
        dec_a = results_a[tc.test_id]
        dec_b = results_b[tc.test_id]

        # Check activation of target skill_id
        if skill_id in dec_a.selected_skill_ids:
            activations_a.add(tc.test_id)
        if skill_id in dec_b.selected_skill_ids:
            activations_b.add(tc.test_id)

        if dec_a.routing_status == "collision":
            collisions_a.add(tc.test_id)
        if dec_b.routing_status == "collision":
            collisions_b.add(tc.test_id)

        # Helper to evaluate pass/fail for a test case
        def evaluate_tc_pass(tc_case, decision) -> bool:
            actual_ids = decision.selected_skill_ids
            has_forbidden = any(s in actual_ids for s in tc_case.forbidden_skill_ids)
            if has_forbidden:
                return False
            mode = tc_case.expected_match_mode
            if mode == "exact":
                passed = (set(actual_ids) == set(tc_case.expected_skill_ids))
            elif mode == "contains_any":
                passed = any(s in actual_ids for s in tc_case.allowed_skill_ids) or (not tc_case.allowed_skill_ids and not actual_ids)
            elif mode == "contains_all":
                passed = all(s in actual_ids for s in tc_case.expected_skill_ids)
            elif mode == "no_activation":
                passed = (len(actual_ids) == 0)
            elif mode == "collision":
                passed = (decision.routing_status == "collision")
            else:
                passed = (set(actual_ids) == set(tc_case.expected_skill_ids))

            if passed:
                if tc_case.expected_top_skill_id:
                    top_skill = actual_ids[0] if actual_ids else None
                    if top_skill != tc_case.expected_top_skill_id:
                        passed = False
                if tc_case.expected_collision and not (decision.routing_status == "collision" or len(actual_ids) > 1):
                    passed = False
                if tc_case.expected_candidate_count is not None:
                    if len(actual_ids) != tc_case.expected_candidate_count:
                        passed = False
            return passed

        pass_a = evaluate_tc_pass(tc, dec_a)
        pass_b = evaluate_tc_pass(tc, dec_b)

        if not pass_a and pass_b:
            newly_passed.append(tc.test_id)
        elif pass_a and not pass_b:
            newly_failed.append(tc.test_id)
        elif pass_a and pass_b:
            unchanged_passed.append(tc.test_id)
        else:
            unchanged_failed.append(tc.test_id)

    # Calculate boundary change
    if activations_b > activations_a:
        boundary_change = "expanded"
    elif activations_b < activations_a:
        boundary_change = "contracted"
    else:
        boundary_change = "unchanged"

    new_collisions = list(collisions_b - collisions_a)
    resolved_collisions = list(collisions_a - collisions_b)

    return SkillVersionComparison(
        skill_id=skill_id,
        version_a=v_a,
        version_b=v_b,
        newly_passed=newly_passed,
        newly_failed=newly_failed,
        unchanged_passed=unchanged_passed,
        unchanged_failed=unchanged_failed,
        boundary_change=boundary_change,
        new_collisions=new_collisions,
        resolved_collisions=resolved_collisions
    )
