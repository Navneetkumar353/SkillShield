import os
import sys
import json
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

# Ensure project root is in path
project_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(project_dir))

from app.core.models import BehaviourTestCase, SkillMetadata, RoutingDecision, RoutingCandidate
from tests.evaluate_held_out import run_evaluation_logic

def make_dummy_skill(skill_id: str) -> SkillMetadata:
    return SkillMetadata(
        skill_id=skill_id,
        name=skill_id,
        version="1.0.0",
        description="Dummy description",
        intended_use="Dummy use",
        instructions="Dummy instructions"
    )

class TestEvaluatorConstraints:
    """
    Unit tests for the Milestone 4 Task 1D held-out evaluator constraints.
    """

    def test_cli_locks_rejects_arguments(self):
        """Verify that CLI validation rejects all arguments."""
        import tests.evaluate_held_out
        
        with patch.object(sys, "argv", ["evaluate_held_out.py", "--some-arg"]):
            with pytest.raises(SystemExit) as exc_info:
                tests.evaluate_held_out.main()
            assert exc_info.value.code == 1

    def test_cli_locks_runs_baseline_offline(self):
        """Verify the evaluator runs purely offline and uses the local baseline routing method."""
        import tests.evaluate_held_out
        
        with patch("tests.evaluate_held_out.run_preflight_checks", return_value="dummy_sha"), \
             patch("tests.evaluate_held_out.load_core_library", return_value={}), \
             patch("tests.evaluate_held_out.load_collision_library", return_value={}), \
             patch("tests.evaluate_held_out.load_regression_library_a", return_value={}), \
             patch("tests.evaluate_held_out.load_regression_library", return_value={}), \
             patch("builtins.open") as mock_open, \
             patch("json.load") as mock_json_load, \
             patch("json.dump") as mock_json_dump, \
             patch("tests.evaluate_held_out.run_evaluation_logic") as mock_eval_logic, \
             patch("subprocess.run") as mock_subproc:
             
             # Mock the JSON loading of the baseline freeze and test cases
             mock_json_load.side_effect = [
                 {
                     "exact_frozen_configuration": {
                         "activation_threshold": 0.08,
                         "ambiguity_margin": 0.03,
                         "maximum_candidates": 5
                     },
                     "fixed_score_weights": {}
                 },
                 {
                     "test_cases": []
                 }
             ]
             
             # Mock evaluator outputs
             mock_eval_logic.return_value = {
                 "core_routing_metrics": {},
                 "collision_metrics": {"cases": []},
                 "regression_metrics": {"cases": []},
                 "case_details": []
             }
             
             # Mock git subprocess for commit hash
             mock_subproc.return_value = MagicMock(stdout="dummy_commit", returncode=0)
             
             with patch("tests.evaluate_held_out.compute_sha256", return_value="dummy_held_out_sha"), \
                  patch("tests.evaluate_held_out.validate_test_cases_libraries"), \
                  patch("app.core.parser.parse_skill_markdown", return_value=make_dummy_skill("dummy")), \
                  patch.object(sys, "argv", ["evaluate_held_out.py"]):
                 tests.evaluate_held_out.main()
                 
             # Verify it wrote the correct routing method and 0 model calls (Gemini/LLM bypass)
             assert mock_json_dump.called
             args, kwargs = mock_json_dump.call_args
             result_artifact = args[0]
             assert result_artifact["routing_method"] == "local_baseline"
             assert result_artifact["model_calls"] == 0

    def test_missed_activation_status_semantics(self):
        """
        Verify missed activation status semantics:
        1. Expected activation but empty selected_skill_ids counts as missed.
        2. Expected activation but only incorrect skill selected counts as missed.
        3. At least one expected skill selected does NOT count as missed.
        4. Additional incorrect skills selected does NOT count as missed.
        """
        core_lib = {
            "skill_A": make_dummy_skill("skill_A"),
            "skill_B": make_dummy_skill("skill_B"),
            "skill_C": make_dummy_skill("skill_C")
        }
        
        # Scenario 1: Expected [skill_A], got [] -> MISSED
        tc1 = BehaviourTestCase(
            test_id="BHV-TEST-001",
            prompt="prompt1",
            category="positive_activation",
            expected_skill_ids=["skill_A"],
            expected_activation=True,
            rationale="test1",
            expected_match_mode="exact",
            allowed_skill_ids=[],
            forbidden_skill_ids=[],
            expected_collision=False,
            fixture_version="normal"
        )
        
        # Scenario 2: Expected [skill_A], got [skill_B] -> MISSED
        tc2 = BehaviourTestCase(
            test_id="BHV-TEST-002",
            prompt="prompt2",
            category="positive_activation",
            expected_skill_ids=["skill_A"],
            expected_activation=True,
            rationale="test2",
            expected_match_mode="exact",
            allowed_skill_ids=[],
            forbidden_skill_ids=[],
            expected_collision=False,
            fixture_version="normal"
        )
        
        # Scenario 3: Expected [skill_A, skill_B], got [skill_A, skill_C] -> NOT MISSED (intersection exists)
        tc3 = BehaviourTestCase(
            test_id="BHV-TEST-003",
            prompt="prompt3",
            category="positive_activation",
            expected_skill_ids=["skill_A", "skill_B"],
            expected_activation=True,
            rationale="test3",
            expected_match_mode="contains_any",
            allowed_skill_ids=[],
            forbidden_skill_ids=[],
            expected_collision=False,
            fixture_version="normal"
        )
        
        # Scenario 4: Expected [skill_A], got [skill_A, skill_B] -> NOT MISSED (intersection exists)
        tc4 = BehaviourTestCase(
            test_id="BHV-TEST-004",
            prompt="prompt4",
            category="positive_activation",
            expected_skill_ids=["skill_A"],
            expected_activation=True,
            rationale="test4",
            expected_match_mode="contains_all",
            allowed_skill_ids=[],
            forbidden_skill_ids=[],
            expected_collision=False,
            fixture_version="normal"
        )
        
        test_cases = [tc1, tc2, tc3, tc4]
        
        config = {
            "activation_threshold": 0.08,
            "ambiguity_margin": 0.03,
            "maximum_candidates": 5
        }
        
        # Mock calculate_routing_score to avoid executing scoring code
        with patch("app.core.routing.calculate_routing_score", return_value=(0.0, [])):
            # Mock CalibratedRouter.route to return our custom selected skills for each prompt
            with patch("tests.calibrate.CalibratedRouter.route") as mock_route:
                def mock_route_side_effect(prompt, skills_metadata, security_verdicts):
                    if prompt == "prompt1":
                        return RoutingDecision(selected_skill_ids=[], ranked_candidates=[], routing_status="no_activation", routing_confidence=0.0, security_verdicts={}, execution_allowed=True, execution_block_reasons=[])
                    elif prompt == "prompt2":
                        return RoutingDecision(selected_skill_ids=["skill_B"], ranked_candidates=[], routing_status="exact", routing_confidence=0.0, security_verdicts={}, execution_allowed=True, execution_block_reasons=[])
                    elif prompt == "prompt3":
                        return RoutingDecision(selected_skill_ids=["skill_A", "skill_C"], ranked_candidates=[], routing_status="ambiguous", routing_confidence=0.0, security_verdicts={}, execution_allowed=True, execution_block_reasons=[])
                    elif prompt == "prompt4":
                        return RoutingDecision(selected_skill_ids=["skill_A", "skill_B"], ranked_candidates=[], routing_status="exact", routing_confidence=0.0, security_verdicts={}, execution_allowed=True, execution_block_reasons=[])
                    return RoutingDecision(selected_skill_ids=[], ranked_candidates=[], routing_status="no_activation", routing_confidence=0.0, security_verdicts={}, execution_allowed=True, execution_block_reasons=[])
                
                mock_route.side_effect = mock_route_side_effect
                
                results = run_evaluation_logic(
                    test_cases=test_cases,
                    core_lib=core_lib,
                    collision_lib={},
                    regression_lib_a={},
                    regression_lib_b={},
                    config=config,
                    weights={}
                )
                
                metrics = results["core_routing_metrics"]
                
                # Denominator should be 4 cases
                assert metrics["total_core_cases"] == 4
                # Missed rate = 2 missed cases / 4 cases requiring activation = 0.5
                assert metrics["missed_activation_rate"] == 0.5
                
                # Check individual details
                case_details = {c["test_id"]: c for c in results["case_details"]}
                assert case_details["BHV-TEST-001"]["selected_skill_ids"] == []
                assert case_details["BHV-TEST-002"]["selected_skill_ids"] == ["skill_B"]
                assert case_details["BHV-TEST-003"]["selected_skill_ids"] == ["skill_A", "skill_C"]
                assert case_details["BHV-TEST-004"]["selected_skill_ids"] == ["skill_A", "skill_B"]

    def test_threshold_overflow_and_ranking_cap(self):
        """
        Verify that active candidate counts are computed pre-cap (before maximum_candidates truncation)
        while ranked candidates are truncated post-cap.
        """
        # Library has 6 skills
        library = {f"skill_{i}": make_dummy_skill(f"skill_{i}") for i in range(1, 7)}
        
        tc = BehaviourTestCase(
            test_id="BHV-OVERFLOW-001",
            prompt="overflow_prompt",
            category="positive_activation",
            expected_skill_ids=["skill_1"],
            expected_activation=True,
            rationale="test overflow",
            expected_match_mode="exact",
            allowed_skill_ids=[],
            forbidden_skill_ids=[],
            expected_collision=False,
            fixture_version="normal"
        )
        
        config = {
            "activation_threshold": 0.08,
            "ambiguity_margin": 0.03,
            "maximum_candidates": 5  # Cap at 5
        }
        
        # 1. Mock calculate_routing_score so that all 6 skills get a score of 0.1 (exceeds threshold 0.08)
        with patch("app.core.routing.calculate_routing_score", return_value=(0.1, ["match"])):
            
            # 2. Mock CalibratedRouter.route to simulate normal route decision returning the capped 5 ranked candidates
            with patch("tests.calibrate.CalibratedRouter.route") as mock_route:
                mock_candidates = [
                    RoutingCandidate(skill_id=f"skill_{i}", priority_score=0.1, match_evidence=["match"])
                    for i in range(1, 6) # Capped at 5
                ]
                mock_route.return_value = RoutingDecision(
                    selected_skill_ids=["skill_1"],
                    ranked_candidates=mock_candidates,
                    routing_status="exact",
                    routing_confidence=0.1,
                    security_verdicts={},
                    execution_allowed=True,
                    execution_block_reasons=[]
                )
                
                results = run_evaluation_logic(
                    test_cases=[tc],
                    core_lib=library,
                    collision_lib={},
                    regression_lib_a={},
                    regression_lib_b={},
                    config=config,
                    weights={}
                )
                
                case_detail = results["case_details"][0]
                
                # Pre-cap active candidate count should be 6
                assert case_detail["active_candidates_pre_cap_count"] == 6
                # Post-cap ranked candidate count should be exactly 5
                assert case_detail["ranked_candidates_post_cap_count"] == 5
                # Selected skill count is independent and calculated based on routing decision (1 skill)
                assert case_detail["selected_skills_count"] == 1
                
                metrics = results["core_routing_metrics"]
                assert metrics["average_active_candidate_count"] == 6.0
                assert metrics["median_active_candidate_count"] == 6.0
                assert metrics["average_ranked_candidate_count"] == 5.0
                assert metrics["median_ranked_candidate_count"] == 5.0
                assert metrics["average_selected_skill_count"] == 1.0
