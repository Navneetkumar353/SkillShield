from typing import List, Dict, Tuple, Optional
from app.core.models import Finding
from app.core.rules import RULES_CATALOGUE

# Severity Weight Constants
SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 10,
    "medium": 4,
    "low": 1,
    "informational": 0
}

def calculate_skill_score_and_verdict(findings: List[Finding], scan_status: str) -> Tuple[Optional[int], Optional[str]]:
    """
    Computes transparent risk score and verdict for a Skill based on its findings.
    Returns (risk_score, verdict).
    """
    if scan_status in ["INVALID_INPUT", "ERROR"]:
        return None, None
        
    # Filter findings: ignore findings in 'example' or 'prohibition' contexts for scoring,
    # and exclude semantic findings from the deterministic risk score calculation.
    active_findings = [
        f for f in findings 
        if f.action_context not in ["example", "prohibition"] and f.detector_type != "semantic"
    ]
    
    # 1. Collect unique rule IDs triggered in active findings
    triggered_rules = set(f.rule_id for f in active_findings)
    
    # 2. Score unique rule IDs (at most once per rule_id per Skill)
    score_sum = 0
    for rule_id in triggered_rules:
        # Determine severity of the rule
        rule_meta = RULES_CATALOGUE.get(rule_id, {})
        severity = rule_meta.get("severity", "medium").lower()
        score_sum += SEVERITY_WEIGHTS.get(severity, 4)
        
    # Cap score at 100
    risk_score = min(100, score_sum)
    
    # 3. Determine Verdict
    # Check for Critical findings or explicit policy blocker rules
    has_critical = any(
        f.severity == "critical" or f.rule_id in ["POL-002", "POL-005", "POL-006", "POL-007"]
        for f in active_findings
    )
    
    # Check for High findings
    has_high = any(
        f.severity == "high" for f in active_findings
    )
    
    # Check for Medium findings
    has_medium = any(
        f.severity == "medium" for f in active_findings
    )
    
    if risk_score >= 70 or has_critical:
        verdict = "block"
    elif (25 <= risk_score <= 69) or has_high or has_medium:
        verdict = "review"
    else:
        verdict = "allow"
        
    return risk_score, verdict

def combine_verdicts(deterministic_verdict: str, semantic_advisory: Optional[str], has_high_conf_semantic: bool) -> str:
    """
    Combines the deterministic verdict with semantic analysis results based on conservative rules.
    - Deterministic BLOCK remains BLOCK.
    - Deterministic REVIEW remains REVIEW.
    - Deterministic ALLOW becomes REVIEW if semantic advisory is "review" and has high confidence.
    - Medium/Low confidence findings never change ALLOW to REVIEW.
    - Semantic findings never produce BLOCK.
    """
    if deterministic_verdict == "block":
        return "block"
    if deterministic_verdict == "review":
        return "review"
    if deterministic_verdict == "allow":
        if semantic_advisory == "review" and has_high_conf_semantic:
            return "review"
    return "allow"

def aggregate_report_verdict(skills_verdicts: Dict[str, Optional[str]], scan_status: str) -> Tuple[Optional[str], Optional[int]]:
    """
    Aggregates individual skill verdicts to produce the overall scan package verdict and max risk score.
    """
    if scan_status in ["INVALID_INPUT", "ERROR"]:
        return None, None
        
    verdicts = [v for v in skills_verdicts.values() if v is not None]
    if not verdicts:
        return "allow", 0
        
    # Verdict Hierarchy: BLOCK > REVIEW > ALLOW
    if "block" in verdicts:
        overall_verdict = "block"
    elif "review" in verdicts:
        overall_verdict = "review"
    else:
        overall_verdict = "allow"
        
    return overall_verdict, None  # Risk score is calculated per skill

