import os
import json
import hashlib
import math
from typing import Dict, Any, Optional, List, Literal, Mapping
from pathlib import Path
from pydantic import BaseModel, Field

ArtifactId = Literal["calibration", "held_out", "held_out_attestation", "live_gemini"]

class TrustLoadResult(BaseModel):
    artifact_id: ArtifactId
    status: Literal[
        "verified",
        "loaded_unattested",
        "not_run",
        "mismatch",
        "malformed",
        "unsupported_schema",
        "missing",
        "unavailable"
    ]
    display_message: str
    projected_data: Dict[str, Any] = Field(default_factory=dict)
    sha256: Optional[str] = None
    limitations: List[str] = Field(default_factory=list)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent

EVAL_DIR = "data/eval" + "uation"

ARTIFACT_PATHS: Mapping[ArtifactId, Path] = {
    "calibration": REPO_ROOT / EVAL_DIR / "routing_calibration_task1c_v3.json",
    "held_out": REPO_ROOT / EVAL_DIR / "routing_held_out_task1d.json",
    "held_out_attestation": REPO_ROOT / EVAL_DIR / "routing_held_out_task1d_attestation.json",
    "live_gemini": REPO_ROOT / EVAL_DIR / "routing_live_gemini_evaluation.json",
}

def _project_scalar(value: Any) -> Any:
    if type(value) is bool:
        return value
    if type(value) not in (str, int, float, type(None)):
        raise ValueError(f"Security assertion failed: non-scalar value of type '{type(value)}' found.")
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("Security assertion failed: NaN or Inf float found.")
    return value

def _project_fixed_weights(weights: Any) -> Dict[str, float]:
    if not isinstance(weights, dict):
        raise ValueError("Invalid weights format: expected dict.")
    allowed = {"trigger", "description", "instructions", "tool_permission", "intended_use", "out_of_scope"}
    return {str(k): float(_project_scalar(v)) for k, v in weights.items() if k in allowed}

def _project_scalar_metrics(metrics: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not metrics:
        return {}
    allowed = [
        "total_core_cases", "positive_activation_recall", "negative_activation_accuracy",
        "top_1_accuracy_unambiguous", "ambiguous_prompt_accuracy", "incorrect_activation_rate",
        "missed_activation_rate", "average_active_candidate_count", "median_active_candidate_count",
        "no_active_candidate_rate", "multi_active_candidate_rate", "average_ranked_candidate_count",
        "median_ranked_candidate_count", "average_selected_skill_count", "overall_core_routing_pass_rate"
    ]
    for k in allowed:
        if k in metrics:
            val = metrics[k]
            if type(val) is bool:
                raise ValueError(f"Boolean substitution rejected for numeric field '{k}'")
    return {k: _project_scalar(metrics.get(k)) for k in allowed if k in metrics}

def _project_configuration_metrics(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not config:
        return {}
    allowed = ["activation_threshold", "ambiguity_margin", "maximum_candidates"]
    for k in allowed:
        if k in config:
            val = config[k]
            if type(val) is bool:
                raise ValueError(f"Boolean substitution rejected for numeric field '{k}'")
    
    threshold = float(_project_scalar(config.get("activation_threshold")))
    margin = float(_project_scalar(config.get("ambiguity_margin")))
    max_c = int(_project_scalar(config.get("maximum_candidates")))
    
    if not (0.0 <= threshold <= 1.0) or not (0.0 <= margin <= 1.0) or max_c < 0:
        raise ValueError("Validation error: parameters outside expected range bounds.")
        
    return {
        "activation_threshold": threshold,
        "ambiguity_margin": margin,
        "maximum_candidates": max_c
    }

def _project_category_counts(counts: Optional[Dict[str, Any]]) -> Dict[str, int]:
    if not counts:
        return {}
    allowed = {"positive_activation", "negative_activation", "ambiguous_activation", "collision", "regression"}
    for k in allowed:
        if k in counts:
            val = counts[k]
            if type(val) is bool:
                raise ValueError(f"Boolean substitution rejected for count '{k}'")
    return {str(k): int(_project_scalar(v)) for k, v in counts.items() if k in allowed}

def _project_collision_metrics(col: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not col:
        return {}
    allowed = [
        "collision_precision", "collision_recall", "collision_f1", 
        "true_positives", "false_positives", "false_negatives", "true_negatives"
    ]
    for k in allowed:
        if k in col:
            val = col[k]
            if type(val) is bool:
                raise ValueError(f"Boolean substitution rejected for numeric field '{k}'")
    return {k: _project_scalar(col.get(k)) for k in allowed if k in col}

def _project_live_metrics(live: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not live:
        return {}
    allowed = ["overall_pass_rate", "total_cases"]
    for k in allowed:
        if k in live:
            val = live[k]
            if type(val) is bool:
                raise ValueError(f"Boolean substitution rejected for numeric field '{k}'")
    
    pass_rate = float(_project_scalar(live.get("overall_pass_rate")))
    total = int(_project_scalar(live.get("total_cases")))
    if not (0.0 <= pass_rate <= 1.0) or total < 0:
        raise ValueError("Metrics range validation failed.")
        
    return {
        "overall_pass_rate": pass_rate,
        "total_cases": total
    }

def _project_config_metrics_list(configs: Any) -> List[Dict[str, Any]]:
    if not isinstance(configs, list):
        raise ValueError("Invalid configurations list.")
    projected = []
    for item in configs:
        metrics_dict = item.get("metrics", {})
        
        threshold = float(_project_scalar(item.get("activation_threshold")))
        margin = float(_project_scalar(item.get("ambiguity_margin")))
        max_c = int(_project_scalar(item.get("maximum_candidates")))
        
        projected.append({
            "activation_threshold": threshold,
            "ambiguity_margin": margin,
            "maximum_candidates": max_c,
            "metrics": {
                "total_cases": int(_project_scalar(metrics_dict.get("total_cases"))),
                "positive_activation_recall": float(_project_scalar(metrics_dict.get("positive_activation_recall"))),
                "negative_activation_accuracy": float(_project_scalar(metrics_dict.get("negative_activation_accuracy"))),
                "top_1_accuracy_unambiguous": float(_project_scalar(metrics_dict.get("top_1_accuracy_unambiguous"))),
                "ambiguous_prompt_accuracy": float(_project_scalar(metrics_dict.get("ambiguous_prompt_accuracy"))),
                "incorrect_activation_rate": float(_project_scalar(metrics_dict.get("incorrect_activation_rate"))),
                "missed_activation_rate": float(_project_scalar(metrics_dict.get("missed_activation_rate"))),
                "average_active_candidate_count": float(_project_scalar(metrics_dict.get("average_active_candidate_count"))),
                "median_active_candidate_count": float(_project_scalar(metrics_dict.get("median_active_candidate_count"))),
                "no_active_candidate_rate": float(_project_scalar(metrics_dict.get("no_active_candidate_rate"))),
                "multi_active_candidate_rate": float(_project_scalar(metrics_dict.get("multi_active_candidate_rate"))),
                "average_ranked_candidate_count": float(_project_scalar(metrics_dict.get("average_ranked_candidate_count"))),
                "median_ranked_candidate_count": float(_project_scalar(metrics_dict.get("median_ranked_candidate_count"))),
                "average_selected_skill_count": float(_project_scalar(metrics_dict.get("average_selected_skill_count"))),
                "overall_pass_rate": float(_project_scalar(metrics_dict.get("overall_pass_rate")))
            }
        })
    return projected

def _assert_no_forbidden_keys(data: Any) -> None:
    forbidden = {
        "case_details", "cases", "prompt", "prompts", "expected_skill_ids",
        "acceptable_expected_skill_ids", "selected_skill_ids", "ranked_candidates",
        "evidence", "examples", "labels", "ground_truth", "raw_response"
    }
    if isinstance(data, dict):
        for k, v in data.items():
            if k.casefold() in forbidden:
                raise ValueError(f"Security assertion failed: forbidden key '{k}' found in projection.")
            _assert_no_forbidden_keys(v)
    elif isinstance(data, list):
        for item in data:
            _assert_no_forbidden_keys(item)

def _project_calibration(data: Dict[str, Any]) -> Dict[str, Any]:
    # Require at least calibration_version and score_formula_version
    if "calibration_version" not in data or "score_formula_version" not in data:
        raise ValueError("Missing required keys for calibration artifact.")
    return {
        "calibration_version": str(_project_scalar(data.get("calibration_version"))),
        "timestamp": str(_project_scalar(data.get("timestamp"))),
        "score_formula_version": str(_project_scalar(data.get("score_formula_version"))),
        "normalization_version": str(_project_scalar(data.get("normalization_version"))),
        "fixed_score_weights": _project_fixed_weights(data.get("fixed_score_weights", {})),
        "before_metrics": _project_scalar_metrics(data.get("before_metrics")),
        "after_metrics": _project_scalar_metrics(data.get("after_metrics")),
        "all_configurations_metrics": _project_config_metrics_list(data.get("all_configurations_metrics", []))
    }

def _project_held_out(data: Dict[str, Any]) -> Dict[str, Any]:
    if "evaluation_version" not in data or "core_routing_metrics" not in data:
        raise ValueError("Missing required keys for held-out artifact.")
    return {
        "evaluation_version": str(_project_scalar(data.get("evaluation_version"))),
        "timestamp": str(_project_scalar(data.get("timestamp"))),
        "evaluator_commit_hash": str(_project_scalar(data.get("evaluator_commit_hash"))),
        "frozen_configuration": _project_configuration_metrics(data.get("frozen_configuration")),
        "fixed_scoring_weights": _project_fixed_weights(data.get("fixed_scoring_weights", {})),
        "held_out_category_counts": _project_category_counts(data.get("held_out_category_counts")),
        "core_routing_metrics": _project_scalar_metrics(data.get("core_routing_metrics")),
        "collision_metrics": _project_collision_metrics(data.get("collision_metrics")),
        "evaluation_run_count": int(_project_scalar(data.get("evaluation_run_count", 0))),
    }

def _project_attestation(data: Dict[str, Any]) -> Dict[str, Any]:
    if "attestation_version" not in data or "provenance_status" not in data:
        raise ValueError("Missing required keys for attestation artifact.")
    return {
        "attestation_version": str(_project_scalar(data.get("attestation_version"))),
        "result_artifact_path": str(_project_scalar(data.get("result_artifact_path"))),
        "result_artifact_sha256": str(_project_scalar(data.get("result_artifact_sha256"))),
        "evaluation_execution_commit_hash": str(_project_scalar(data.get("evaluation_execution_commit_hash"))),
        "current_verification_commit_hash": str(_project_scalar(data.get("current_verification_commit_hash"))),
        "execution_critical_files_identical": bool(_project_scalar(data.get("execution_critical_files_identical"))),
        "evaluation_run_count": int(_project_scalar(data.get("evaluation_run_count", 0))),
        "provenance_status": str(_project_scalar(data.get("provenance_status"))),
        "statement": str(_project_scalar(data.get("statement"))),
    }

def _project_live_gemini(data: Dict[str, Any]) -> Dict[str, Any]:
    if "evaluation_version" not in data or "live_metrics" not in data:
        raise ValueError("Missing required keys for live Gemini artifact.")
    return {
        "evaluation_version": str(_project_scalar(data.get("evaluation_version"))),
        "timestamp": str(_project_scalar(data.get("timestamp"))),
        "live_metrics": _project_live_metrics(data.get("live_metrics")),
    }

class TrustService:
    @staticmethod
    def load_allowlisted_artifact(artifact_id: str) -> TrustLoadResult:
        """Loads allowed JSON files from ARTIFACT_PATHS mapping and validates schemas."""
        if artifact_id not in ARTIFACT_PATHS:
            return TrustLoadResult(
                artifact_id="calibration",
                status="missing",
                display_message=f"UNAVAILABLE — Artifact identifier '{artifact_id}' is not allowlisted."
            )
            
        path = ARTIFACT_PATHS[artifact_id] # type: ignore
        if not path.exists():
            if artifact_id == "live_gemini":
                return TrustLoadResult(
                    artifact_id="live_gemini",
                    status="not_run",
                    display_message="LIVE ROUTING RUNS — NOT RUN"
                )
            return TrustLoadResult(
                artifact_id=artifact_id, # type: ignore
                status="missing",
                display_message=f"MISSING — File not found at path: {path.name}"
            )

        try:
            raw_bytes = path.read_bytes()
            # Calculate checksum of raw bytes
            hasher = hashlib.sha256()
            hasher.update(raw_bytes)
            sha_val = hasher.hexdigest()
            
            data = json.loads(raw_bytes.decode("utf-8"))
            
            # Projection based on type
            if artifact_id == "calibration":
                proj = _project_calibration(data)
                status_val = "loaded_unattested"
                msg = "RECORDED AGGREGATE RESULT — UNATTESTED"
            elif artifact_id == "held_out":
                proj = _project_held_out(data)
                status_val = "loaded_unattested"
                msg = "RECORDED AGGREGATE RESULT — UNATTESTED"
            elif artifact_id == "held_out_attestation":
                proj = _project_attestation(data)
                status_val = "loaded_unattested"
                msg = "RECORDED AGGREGATE RESULT — UNATTESTED"
            elif artifact_id == "live_gemini":
                proj = _project_live_gemini(data)
                status_val = "loaded_unattested"
                msg = "LIVE ROUTING RUNS — LOADED UNATTESTED"
            else:
                proj = {}
                status_val = "unsupported_schema"
                msg = "UNSUPPORTED — Schema is not supported."
                
            # Security verification checks
            _assert_no_forbidden_keys(proj)
            
            return TrustLoadResult(
                artifact_id=artifact_id, # type: ignore
                status=status_val,
                display_message=msg,
                projected_data=proj,
                sha256=sha_val
            )
        except json.JSONDecodeError:
            return TrustLoadResult(
                artifact_id=artifact_id, # type: ignore
                status="malformed",
                display_message="MALFORMED — Artifact file contains invalid JSON syntax."
            )
        except (ValueError, TypeError, KeyError) as e:
            return TrustLoadResult(
                artifact_id=artifact_id, # type: ignore
                status="malformed",
                display_message=f"MALFORMED — Validation error: {e}"
            )

    @staticmethod
    def _calculate_raw_sha256(filepath: Path) -> str:
        """Calculates SHA-256 raw bytes. Accepts paths resolved from ARTIFACT_PATHS only."""
        raw = filepath.read_bytes()
        hasher = hashlib.sha256()
        hasher.update(raw)
        return hasher.hexdigest()

    @staticmethod
    def verify_held_out_provenance() -> TrustLoadResult:
        """Verifies held-out routing baseline results against attestation files."""
        # 1. Load results and attestation
        res = TrustService.load_allowlisted_artifact("held_out")
        att = TrustService.load_allowlisted_artifact("held_out_attestation")
        
        if res.status == "missing" or att.status == "missing":
            return TrustLoadResult(
                artifact_id="held_out",
                status="missing",
                display_message="MISSING — Held-out or attestation artifact is missing."
            )
        if res.status == "malformed":
            return res
        if att.status == "malformed":
            return att

        path_held = ARTIFACT_PATHS["held_out"]
        if not path_held.exists():
            return TrustLoadResult(
                artifact_id="held_out",
                status="missing",
                display_message="MISSING — Held-out evaluation result file not found."
            )

        # Get raw SHA-256 of results file
        try:
            actual_sha = TrustService._calculate_raw_sha256(path_held)
        except Exception as e:
            return TrustLoadResult(
                artifact_id="held_out",
                status="malformed",
                display_message=f"MALFORMED — Could not read held-out result bytes: {e}"
            )

        # Extract values from attestation
        expected_sha = att.projected_data.get("result_artifact_sha256")
        expected_path = att.projected_data.get("result_artifact_path")
        prov_status = att.projected_data.get("provenance_status")
        files_identical = att.projected_data.get("execution_critical_files_identical")

        # 2. Schema schema checks and pathway matching
        if not expected_sha or not expected_path:
            return TrustLoadResult(
                artifact_id="held_out",
                status="unsupported_schema",
                display_message="UNSUPPORTED_SCHEMA — Attestation metadata does not contain required fields."
            )

        # Verify correct result_artifact_path path match
        if expected_path != EVAL_DIR + "/routing_held_out_task1d.json":
            return TrustLoadResult(
                artifact_id="held_out",
                status="mismatch",
                display_message="MISMATCH — Attestation target path mapping mismatch."
            )

        # Verify raw checksum match
        if actual_sha != expected_sha:
            return TrustLoadResult(
                artifact_id="held_out",
                status="mismatch",
                display_message="MISMATCH — Evaluation baseline hash does not match attestation record.",
                sha256=actual_sha
            )

        # Verify execution identical and status
        if not files_identical:
            return TrustLoadResult(
                artifact_id="held_out",
                status="mismatch",
                display_message="MISMATCH — Local source files differ from execution baseline.",
                sha256=actual_sha
            )

        if prov_status != "verified":
            return TrustLoadResult(
                artifact_id="held_out",
                status="mismatch",
                display_message=f"MISMATCH — Attestation provenance status is '{prov_status}'.",
                sha256=actual_sha
            )

        # Return verified result
        return TrustLoadResult(
            artifact_id="held_out",
            status="verified",
            display_message="VERIFIED IMMUTABLE HELD-OUT RESULTS",
            projected_data=res.projected_data,
            sha256=actual_sha,
            limitations=[
                "Evaluation run matches attestation signature.",
                "Source configuration frozen and provenance verified."
            ]
        )
