import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path

def compute_sha256(file_path: Path) -> str:
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(8192):
            sha256.update(chunk)
    return sha256.hexdigest()

def run_freeze():
    project_dir = Path(__file__).resolve().parent.parent
    eval_dir = project_dir / "data" / "evaluation"
    
    v3_path = eval_dir / "routing_calibration_task1c_v3.json"
    if not v3_path.exists():
        raise FileNotFoundError(f"Source calibration artifact not found: {v3_path}")
        
    with open(v3_path, "r", encoding="utf-8") as f:
        v3_data = json.load(f)
        
    # Extract & validate configuration parameters
    selected = v3_data.get("selected_configuration")
    if not selected:
        raise ValueError("Field 'selected_configuration' missing from source calibration artifact.")
        
    threshold = selected.get("activation_threshold")
    margin = selected.get("ambiguity_margin")
    candidates = selected.get("maximum_candidates")
    
    if threshold != 0.08 or margin != 0.03 or candidates != 5:
        raise ValueError(
            f"Invalid configuration parameters in v3 artifact: AT={threshold}, AM={margin}, MC={candidates}. "
            "Expected AT=0.08, AM=0.03, MC=5."
        )
        
    # Compute SHA-256 of v3 artifact
    v3_sha = compute_sha256(v3_path)
    expected_v3_sha = "9ae68520bdbf14e6d3b77832a3e490c65389f86cea01f1775e06b1af55b90efc"
    if v3_sha.lower() != expected_v3_sha.lower():
        raise ValueError(f"SHA-256 mismatch for v3 artifact. Expected {expected_v3_sha}, got {v3_sha}")
        
    # Extract development dataset parameters
    dev_dataset_path = v3_data.get("development_dataset_path")
    dev_dataset_hash = v3_data.get("development_dataset_hash")
    
    # Calculate dataset path
    full_dev_path = project_dir / dev_dataset_path
    if not full_dev_path.exists():
        raise FileNotFoundError(f"Development dataset not found: {full_dev_path}")
        
    computed_dev_hash = compute_sha256(full_dev_path)
    if computed_dev_hash.lower() != dev_dataset_hash.lower():
         raise ValueError(f"SHA-256 mismatch for development dataset. Expected {dev_dataset_hash}, got {computed_dev_hash}")
         
    # Extract weights and formula parameters
    fixed_weights = v3_data.get("fixed_score_weights")
    score_formula_version = v3_data.get("score_formula_version")
    normalization_version = v3_data.get("normalization_version")
    
    # Extract other fields
    category_counts = v3_data.get("category_counts")
    dev_metrics = selected.get("metrics")
    dev_failures = v3_data.get("development_failure_cases")
    
    # Selection objective
    selection_objective = v3_data.get("selection_reasoning")
    
    # Construct freeze metadata
    freeze_artifact = {
        "freeze_version": "1.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_baseline_commit": "9f3146489a013679f7e34f507c1bc4de768a4f30",
        "source_calibration_artifact": str(Path("data/evaluation") / "routing_calibration_task1c_v3.json"),
        "source_calibration_artifact_sha256": v3_sha,
        "development_dataset_path": str(Path("data/evaluation") / "behavioural_development_set.json"),
        "development_dataset_sha256": dev_dataset_hash,
        "exact_frozen_configuration": {
            "activation_threshold": threshold,
            "ambiguity_margin": margin,
            "maximum_candidates": candidates
        },
        "fixed_score_weights": fixed_weights,
        "score_formula_version": score_formula_version,
        "normalization_version": normalization_version,
        "configuration_selection_objective": selection_objective,
        "development_category_counts": category_counts,
        "development_metrics": dev_metrics,
        "remaining_development_failures": dev_failures,
        "known_limitations": "Under-representation of documentation deployment and package structure security auditing in core skill metadata triggers.",
        "baseline_status": "frozen_for_unbiased_evaluation",
        "production_readiness": "not_approved",
        "development_adequacy": "below_target",
        "configuration_frozen": True,
        "held_out_evaluated": False,
        "no_tuning_permitted_after_held_out_access": True
    }
    
    freeze_output_path = eval_dir / "routing_baseline_freeze_task1d.json"
    with open(freeze_output_path, "w", encoding="utf-8") as f:
        json.dump(freeze_artifact, f, indent=2)
        
    print(f"Baseline freeze artifact successfully written to {freeze_output_path}")

if __name__ == "__main__":
    run_freeze()
