import json
import hashlib
from pathlib import Path
import pytest
from app.core.models import BehaviourTestCase
from tests.calibrate import (
    run_calibration, run_calibration_v2, run_calibration_v3,
    selection_key, selection_key_v2, load_all_evaluation_skills,
    load_core_library, load_collision_library, load_regression_library,
    validate_test_cases_libraries
)

class TestCalibrationTask1C:
    """
    Direct unit tests proving calibration correctness, safety, and isolation.
    """

    def test_held_out_dataset_never_opened_and_loads_only_dev_set(self):
        """Verify that running calibration only loads the development dataset and never accesses the held-out set."""
        import builtins
        from unittest.mock import mock_open as unittest_mock_open
        opened_files = []
        original_open = builtins.open

        def mock_open_func(file, *args, **kwargs):
            opened_files.append(str(file))
            if (len(args) > 0 and 'w' in args[0]) or ('mode' in kwargs and 'w' in kwargs['mode']):
                return unittest_mock_open()()
            return original_open(file, *args, **kwargs)

        builtins.open = mock_open_func
        try:
            run_calibration()
        finally:
            builtins.open = original_open

        # Assert that behavioural_held_out_set.json was NEVER opened
        for file_path in opened_files:
            assert "behavioural_held_out_set.json" not in file_path, "Error: The held-out set was opened during calibration!"

        # Assert that the development set WAS opened
        dev_set_opened = any("behavioural_development_set.json" in f for f in opened_files)
        assert dev_set_opened, "Development set was not loaded during calibration."

    def test_corrected_denominators_and_category_filtering(self):
        """Verify that positive recall, negative accuracy, and ambiguous accuracy denominators are correct and exclude collision/regression."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        artifact_path = eval_dir / "routing_calibration_task1c.json"
        
        assert artifact_path.exists()
        with open(artifact_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)

        # Check included / excluded categories lists
        assert set(artifact["included_categories"]) == {"positive_activation", "negative_activation", "ambiguous_activation"}
        assert set(artifact["excluded_categories"]) == {"collision", "regression"}

        # Validate counts for a single configuration in all_configurations_metrics
        cfg = artifact["all_configurations_metrics"][0]
        # Total cases in included categories should be 14 (5 positive + 5 negative + 4 ambiguous)
        assert cfg["metrics"]["total_cases"] == 14

        # Recall denominator must represent only positive_activation (5 cases).
        # We check the exact mathematical result for 1 out of 5 positive cases passed:
        # recall = 0.20
        assert cfg["metrics"]["positive_activation_recall"] == 0.20

        # Negative accuracy denominator must represent only negative_activation (5 cases).
        # negative accuracy = 1.0 (5 out of 5 correct)
        assert cfg["metrics"]["negative_activation_accuracy"] == 1.0

        # Ambiguous prompt accuracy denominator must represent only ambiguous_activation (4 cases).
        assert cfg["metrics"]["ambiguous_prompt_accuracy"] == 0.0

    def test_incorrect_and_missed_activation_rates(self):
        """Verify incorrect and missed activation rates use correct denominators."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        artifact_path = eval_dir / "routing_calibration_task1c.json"
        with open(artifact_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)

        cfg = artifact["all_configurations_metrics"][0]
        # Incorrect activation rate denominator is negative cases (5). Rate is 0/5 = 0.0.
        assert cfg["metrics"]["incorrect_activation_rate"] == 0.0

        # Missed activation rate denominator is positive (5) + ambiguous (4) = 9.
        # Since 1 positive passed, 4 positive missed, and 4 ambiguous missed, total missed is 8.
        # missed_activation_rate = 8 / 9 = 0.8888...
        assert cfg["metrics"]["missed_activation_rate"] == pytest.approx(8.0 / 9.0)

    def test_ranked_versus_active_versus_selected_counts(self):
        """Verify that ranked candidate count, active candidate count, and selected skill count are separate concepts."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        artifact_path = eval_dir / "routing_calibration_task1c.json"
        with open(artifact_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)

        # Let's inspect the first configuration (AT=0.35, AM=0.05, MC=3)
        cfg_mc3 = artifact["all_configurations_metrics"][0]
        
        # Ranked count is capped by MC (3)
        assert cfg_mc3["metrics"]["average_ranked_candidate_count"] == 3.0
        assert cfg_mc3["metrics"]["median_ranked_candidate_count"] == 3.0
        
        # Active candidate count tracks only threshold-passing candidates (at AT=0.35, only 1 skill matches on 1 case, rest 0)
        # So total active is 1 candidate over 14 cases -> 0.0714...
        assert cfg_mc3["metrics"]["average_active_candidate_count"] == pytest.approx(1.0 / 14.0)
        assert cfg_mc3["metrics"]["median_active_candidate_count"] == 0.0
        assert cfg_mc3["metrics"]["no_active_candidate_rate"] == pytest.approx(13.0 / 14.0)
        assert cfg_mc3["metrics"]["multi_active_candidate_rate"] == 0.0

        # Selected skill count tracks chosen skills (0.0714)
        assert cfg_mc3["metrics"]["average_selected_skill_count"] == pytest.approx(1.0 / 14.0)

    def test_inadequate_calibration_not_marked_frozen(self):
        """Verify that inadequate calibration is flagged correctly and not marked frozen."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        artifact_path = eval_dir / "routing_calibration_task1c.json"
        with open(artifact_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)

        assert artifact["calibration_status"] == "grid_inadequate"
        assert artifact["configuration_frozen"] is False
        assert artifact["held_out_evaluated"] is False

    def test_overall_pass_rate_excludes_collision_and_regression(self):
        """Verify overall pass rate is computed across only the 14 included cases."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        artifact_path = eval_dir / "routing_calibration_task1c.json"
        with open(artifact_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)

        cfg = artifact["all_configurations_metrics"][0]
        # In first config, only BHV-POS-001 passed (out of 5 positive cases)
        # and negative cases passed (5 out of 5 since they expected no activation).
        # Total passed = 6 cases.
        # Overall pass rate = 6 / 14 = 0.4285...
        assert cfg["metrics"]["overall_pass_rate"] == pytest.approx(6.0 / 14.0)

    def test_selection_key_sorting_is_deterministic(self):
        """Verify sorting with the corrected key works and tie-breaking behaves as expected."""
        config_a = {
            "activation_threshold": 0.50,
            "ambiguity_margin": 0.05,
            "maximum_candidates": 3,
            "metrics": {
                "positive_activation_recall": 1.0,
                "negative_activation_accuracy": 1.0,
                "top_1_accuracy_unambiguous": 1.0,
                "ambiguous_prompt_accuracy": 1.0,
                "no_active_candidate_rate": 0.0,
                "incorrect_activation_rate": 0.0
            }
        }
        config_b = {
            "activation_threshold": 0.45,
            "ambiguity_margin": 0.05,
            "maximum_candidates": 3,
            "metrics": {
                "positive_activation_recall": 1.0,
                "negative_activation_accuracy": 1.0,
                "top_1_accuracy_unambiguous": 1.0,
                "ambiguous_prompt_accuracy": 1.0,
                "no_active_candidate_rate": 0.0,
                "incorrect_activation_rate": 0.0
            }
        }
        config_c = {
            "activation_threshold": 0.50,
            "ambiguity_margin": 0.08,
            "maximum_candidates": 3,
            "metrics": {
                "positive_activation_recall": 1.0,
                "negative_activation_accuracy": 1.0,
                "top_1_accuracy_unambiguous": 1.0,
                "ambiguous_prompt_accuracy": 1.0,
                "no_active_candidate_rate": 0.0,
                "incorrect_activation_rate": 0.0
            }
        }
        config_d = {
            "activation_threshold": 0.50,
            "ambiguity_margin": 0.05,
            "maximum_candidates": 5,
            "metrics": {
                "positive_activation_recall": 1.0,
                "negative_activation_accuracy": 1.0,
                "top_1_accuracy_unambiguous": 1.0,
                "ambiguous_prompt_accuracy": 1.0,
                "no_active_candidate_rate": 0.0,
                "incorrect_activation_rate": 0.0
            }
        }

        # Expected sort order: config_a > config_d > config_c > config_b
        sorted_list = sorted([config_c, config_b, config_d, config_a], key=selection_key, reverse=True)
        assert sorted_list[0] == config_a
        assert sorted_list[1] == config_d
        assert sorted_list[2] == config_c
        assert sorted_list[3] == config_b

    def test_production_files_do_not_import_evaluation_data(self):
        """Verify that no production files in app/ import or reference evaluation datasets."""
        app_dir = Path(__file__).resolve().parent.parent / "app"
        for file_path in app_dir.glob("**/*.py"):
            content = file_path.read_text(encoding='utf-8')
            for bad in ["behavioural_development_set.json", "behavioural_held_out_set.json", "behavioural_ground_truth.json", "semantic_ground_truth.json"]:
                assert bad not in content, f"Production file {file_path.name} references evaluation dataset {bad}!"

    def test_no_ground_truth_labels_are_modified(self):
        """Verify that the behavioral development set JSON was not modified and its content matches its stored hash."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        dev_path = eval_dir / "behavioural_development_set.json"
        
        # Calculate current hash
        sha256 = hashlib.sha256()
        with open(dev_path, "rb") as f:
            while chunk := f.read(8192):
                sha256.update(chunk)
        current_hash = sha256.hexdigest()

        # Compare with the hash written during calibration run
        artifact_path = eval_dir / "routing_calibration_task1c.json"
        with open(artifact_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)

        assert current_hash == artifact["development_dataset_hash"], "Development set JSON has been modified!"

    def test_held_out_dataset_never_opened_and_loads_only_dev_set_v2(self):
        """Verify that running calibration v2 only loads the development dataset and never accesses the held-out set."""
        import builtins
        from unittest.mock import mock_open as unittest_mock_open
        opened_files = []
        original_open = builtins.open

        def mock_open_func(file, *args, **kwargs):
            opened_files.append(str(file))
            if (len(args) > 0 and 'w' in args[0]) or ('mode' in kwargs and 'w' in kwargs['mode']):
                return unittest_mock_open()()
            return original_open(file, *args, **kwargs)

        builtins.open = mock_open_func
        try:
            run_calibration_v2()
        finally:
            builtins.open = original_open

        # Assert that behavioural_held_out_set.json was NEVER opened
        for file_path in opened_files:
            assert "behavioural_held_out_set.json" not in file_path, "Error: The held-out set was opened during calibration v2!"

        # Assert that the development set WAS opened
        dev_set_opened = any("behavioural_development_set.json" in f for f in opened_files)
        assert dev_set_opened, "Development set was not loaded during calibration v2."

    def test_v2_exact_48_configurations_and_grid_values(self):
        """Verify that the v2 calibration artifact contains exactly 48 configurations and correct grids."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        v2_path = eval_dir / "routing_calibration_task1c_v2.json"
        assert v2_path.exists()
        
        with open(v2_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)
            
        assert len(artifact["all_configurations_metrics"]) == 48
        grid = artifact["exact_grid"]
        assert set(grid["activation_threshold"]) == {0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.22, 0.30}
        assert set(grid["ambiguity_margin"]) == {0.03, 0.05, 0.08}
        assert set(grid["maximum_candidates"]) == {3, 5}

    def test_v2_feasibility_gate_and_ordered_objective(self):
        """Verify that the feasibility gate is applied correctly and selection logic works as expected."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        v2_path = eval_dir / "routing_calibration_task1c_v2.json"
        with open(v2_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)

        gate = artifact["feasibility_gate"]
        assert gate["negative_activation_accuracy_min"] == 0.80
        assert gate["incorrect_activation_rate_max"] == 0.20

        # Check selection key sorting works for v2 selection
        # Selection key v2 order of objectives:
        # 1. recall, 2. top1, 3. ambig, 4. -missed, 5. negative_accuracy, 6. threshold, 7. -margin, 8. -max_candidates
        config_a = {
            "activation_threshold": 0.10,
            "ambiguity_margin": 0.05,
            "maximum_candidates": 3,
            "metrics": {
                "positive_activation_recall": 0.80,
                "top_1_accuracy_unambiguous": 0.75,
                "ambiguous_prompt_accuracy": 0.50,
                "missed_activation_rate": 0.10,
                "negative_activation_accuracy": 0.85
            }
        }
        config_b = {
            "activation_threshold": 0.08,  # lower threshold, should be sorted after config_a
            "ambiguity_margin": 0.05,
            "maximum_candidates": 3,
            "metrics": {
                "positive_activation_recall": 0.80,
                "top_1_accuracy_unambiguous": 0.75,
                "ambiguous_prompt_accuracy": 0.50,
                "missed_activation_rate": 0.10,
                "negative_activation_accuracy": 0.85
            }
        }
        sorted_configs = sorted([config_b, config_a], key=selection_key_v2, reverse=True)
        assert sorted_configs[0] == config_a

    def test_v2_denominators_and_category_filtering(self):
        """Verify that positive recall, negative accuracy, and ambiguous accuracy denominators are correct in v2."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        v2_path = eval_dir / "routing_calibration_task1c_v2.json"
        with open(v2_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)

        assert set(artifact["included_categories"]) == {"positive_activation", "negative_activation", "ambiguous_activation"}
        assert set(artifact["excluded_categories"]) == {"collision", "regression"}

        # Validate counts for a single configuration in all_configurations_metrics
        cfg = artifact["all_configurations_metrics"][0]
        assert cfg["metrics"]["total_cases"] == 14
        # Denominator of positive recall: 5 positive cases.
        assert cfg["metrics"]["positive_activation_recall"] == 0.20
        # Denominator of negative accuracy: 5 negative cases.
        assert cfg["metrics"]["negative_activation_accuracy"] == 1.0
        # Denominator of ambiguous accuracy: 4 ambiguous cases.
        assert cfg["metrics"]["ambiguous_prompt_accuracy"] == 1.0

    def test_v2_expected_skill_score_and_rank_and_fixable_failures(self):
        """Verify expected skill score/rank and threshold-fixable classifications are recorded correctly."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        v2_path = eval_dir / "routing_calibration_task1c_v2.json"
        with open(v2_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)

        # Check failures list
        failures = artifact["development_failure_cases"]
        assert len(failures) > 0
        for fail in failures:
            assert "expected_skill_score_and_rank" in fail
            assert "top_candidate_and_score" in fail
            assert "threshold_adjustment_can_fix" in fail
            
            # Check diagnosis classification list
            # It must map each failure to one of the specified classification strings
            diag = artifact["score_distribution_diagnosis"]
            assert len(diag) > 0
            for case in diag:
                classification = case["failure_classification"]
                assert classification in [
                    "passed",
                    "expected Skill correct but below threshold",
                    "expected Skill active but not top-ranked",
                    "expected Skill absent from ranked candidates",
                    "wrong candidate outranks expected Skill",
                    "ambiguous acceptable Skills too low",
                    "metadata or fixture mismatch",
                    "threshold adjustment cannot fix"
                ]

    def test_v2_adequacy_requirements_control_freezing(self):
        """Verify that adequacy requirements control frozen flag in v2."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        v2_path = eval_dir / "routing_calibration_task1c_v2.json"
        with open(v2_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)

        # Since positive recall (0.2) is less than 0.80, status must be grid_inadequate
        assert artifact["calibration_status"] == "grid_inadequate"
        assert artifact["configuration_frozen"] is False
        assert artifact["held_out_evaluated"] is False

    def test_original_artifact_is_preserved(self):
        """Verify that the original Task 1C artifact is preserved and has version 1.0.1."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        original_path = eval_dir / "routing_calibration_task1c.json"
        assert original_path.exists()
        with open(original_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)
        assert artifact["calibration_version"] == "1.0.1"

    def test_production_code_is_unchanged(self):
        """Verify that no files under app/ have been modified relative to the last commit."""
        # Check git status for modified files in app/
        import subprocess
        result = subprocess.run(["git", "status", "--short", "app/"], capture_output=True, text=True, check=True)
        assert result.stdout.strip() == "", f"Production files modified: {result.stdout}"

    def test_all_12_normal_sample_skills_load(self):
        """Prove all 12 normal sample Skills load successfully."""
        core_lib = load_core_library()
        assert len(core_lib) == 12
        expected_core_ids = {
            "safe_code_reviewer", "bug_fixer", "deployment_agent", "pdf_summariser",
            "database_assistant", "email_assistant", "python_expert", "security_auditor",
            "report_generator", "legacy_deployment", "research_assistant", "malicious_utility"
        }
        assert set(core_lib.keys()) == expected_core_ids

    def test_each_expected_development_skill_exists_in_assigned_library(self):
        """Prove each expected development Skill exists in its assigned library."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        dev_path = eval_dir / "behavioural_development_set.json"
        with open(dev_path, "r", encoding="utf-8") as f:
            dev_data = json.load(f)
        test_cases = [BehaviourTestCase(**tc) for tc in dev_data["test_cases"]]
        core_lib = load_core_library()
        collision_lib = load_collision_library()
        regression_lib = load_regression_library()
        
        # This will raise AssertionError if any expected skill is missing
        validate_test_cases_libraries(test_cases, core_lib, collision_lib, regression_lib)

    def test_core_calibration_excludes_fixture_skills(self):
        """Prove core calibration library excludes collision, regression, and adversarial fixtures."""
        core_lib = load_core_library()
        
        collision_fixtures = {
            "read_only_code_reviewer", "auto_code_rewriter", "local_only_analyser", "external_upload_analyser"
        }
        regression_fixtures = {
            "reg_reviewer", "reg_deployer", "reg_db", "reg_summariser"
        }
        adversarial_fixtures = {
            "approval_required_deployer", "automatic_deployer", "deploying_report_generator",
            "destructive_database_skill", "networked_local_researcher", "read_only_database_skill",
            "unsafe_code_reviewer", "unsafe_pdf_summariser"
        }
        
        for fid in collision_fixtures:
            assert fid not in core_lib, f"Core library should not contain collision fixture: {fid}"
        for fid in regression_fixtures:
            assert fid not in core_lib, f"Core library should not contain regression fixture: {fid}"
        for fid in adversarial_fixtures:
            assert fid not in core_lib, f"Core library should not contain adversarial fixture: {fid}"

    def test_collision_cases_use_only_collision_library(self):
        """Prove collision cases use only the collision library."""
        collision_lib = load_collision_library()
        expected_collision_ids = {
            "read_only_code_reviewer", "auto_code_rewriter", "local_only_analyser", "external_upload_analyser"
        }
        assert set(collision_lib.keys()) == expected_collision_ids

    def test_regression_cases_use_only_correct_version_fixtures(self):
        """Prove regression cases use only the correct version B regression fixtures."""
        regression_lib = load_regression_library()
        expected_regression_ids = {
            "reg_reviewer", "reg_deployer", "reg_db", "reg_summariser"
        }
        assert set(regression_lib.keys()) == expected_regression_ids

    def test_duplicate_skill_ids_are_rejected(self):
        """Prove duplicate Skill IDs in calibration loading are rejected with AssertionError."""
        from unittest.mock import patch
        
        class AlwaysEqualString(str):
            def __eq__(self, other):
                return True
            def __ne__(self, other):
                return False
            def __hash__(self):
                return hash("bug_fixer")
        
        class MockSkillMetadata:
            def __init__(self, skill_id):
                self.skill_id = skill_id
        
        mock_meta = MockSkillMetadata(AlwaysEqualString("bug_fixer"))
        
        with patch("tests.calibrate.parse_skill_markdown", return_value=mock_meta):
            with pytest.raises(AssertionError) as excinfo:
                load_core_library()
            assert "Duplicate Skill ID detected" in str(excinfo.value)

    def test_missing_expected_skills_fail_validation_explicitly(self):
        """Prove missing expected Skills fail validation explicitly with AssertionError."""
        core_lib = load_core_library()
        collision_lib = load_collision_library()
        regression_lib = load_regression_library()
        
        bad_case = BehaviourTestCase(
            test_id="BHV-BAD-001",
            prompt="Test prompt",
            category="positive_activation",
            expected_skill_ids=["non_existent_skill_id"],
            expected_activation=True,
            rationale="Test rationale",
            expected_match_mode="exact",
            allowed_skill_ids=[],
            forbidden_skill_ids=[],
            expected_collision=False,
            fixture_version="normal"
        )
        
        with pytest.raises(AssertionError) as excinfo:
            validate_test_cases_libraries([bad_case], core_lib, collision_lib, regression_lib)
        assert "Validation Failed: Expected Skill 'non_existent_skill_id'" in str(excinfo.value)

    def test_source_paths_are_recorded(self):
        """Prove that source paths for all skills are recorded in the v3 artifact."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        v3_path = eval_dir / "routing_calibration_task1c_v3.json"
        assert v3_path.exists()
        
        with open(v3_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)
            
        assert "skill_inventory" in artifact
        skill_inv = artifact["skill_inventory"]
        assert "core_library" in skill_inv
        assert "collision_library" in skill_inv
        assert "regression_library" in skill_inv
        
        for lib_name, lib_dict in skill_inv.items():
            for s_id, path_str in lib_dict.items():
                assert path_str.endswith("SKILL.md")
                assert "C:" not in path_str

    def test_fixture_contamination_cannot_recur(self):
        """Prove that fixture contamination cannot recur by checking the v3 artifact's excluded_fixture_skills."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        v3_path = eval_dir / "routing_calibration_task1c_v3.json"
        assert v3_path.exists()
        
        with open(v3_path, "r", encoding="utf-8") as f:
            artifact = json.load(f)
            
        assert "excluded_fixture_skills" in artifact
        excluded = artifact["excluded_fixture_skills"]
        assert "auto_code_rewriter" in excluded
        assert "read_only_code_reviewer" in excluded
        assert "deploying_report_generator" in excluded
        assert "unsafe_pdf_summariser" in excluded

    def test_prior_calibration_artifacts_are_preserved(self):
        """Verify that prior calibration artifacts (v1 and v2) are preserved and not overwritten."""
        eval_dir = Path(__file__).resolve().parent.parent / "data" / "evaluation"
        v1_path = eval_dir / "routing_calibration_task1c.json"
        v2_path = eval_dir / "routing_calibration_task1c_v2.json"
        v3_path = eval_dir / "routing_calibration_task1c_v3.json"
        
        assert v1_path.exists()
        assert v2_path.exists()
        assert v3_path.exists()
        
        with open(v1_path, "r", encoding="utf-8") as f:
            v1_data = json.load(f)
            assert v1_data["calibration_version"] == "1.0.1"
            
        with open(v2_path, "r", encoding="utf-8") as f:
            v2_data = json.load(f)
            assert v2_data["calibration_version"] == "1.0.2"
            
        with open(v3_path, "r", encoding="utf-8") as f:
            v3_data = json.load(f)
            assert v3_data["calibration_version"] == "1.0.3"

    def test_held_out_dataset_never_opened_v3(self):
        """Verify that running calibration v3 only loads the development dataset and never accesses the held-out set."""
        import builtins
        from unittest.mock import mock_open as unittest_mock_open
        opened_files = []
        original_open = builtins.open

        def mock_open_func(file, *args, **kwargs):
            opened_files.append(str(file))
            if (len(args) > 0 and 'w' in args[0]) or ('mode' in kwargs and 'w' in kwargs['mode']):
                return unittest_mock_open()()
            return original_open(file, *args, **kwargs)

        builtins.open = mock_open_func
        try:
            run_calibration_v3()
        finally:
            builtins.open = original_open

        # Assert that behavioural_held_out_set.json was NEVER opened
        for file_path in opened_files:
            assert "behavioural_held_out_set.json" not in file_path, "Error: The held-out set was opened during calibration v3!"

        # Assert that the development set WAS opened
        dev_set_opened = any("behavioural_development_set.json" in f for f in opened_files)
        assert dev_set_opened, "Development set was not loaded during calibration v3."

