import re
from typing import Mapping, List, Any, Optional, Literal, TypedDict
from app.scanners.semantic import privacy_scrub

class DisplayBlockingInfo(TypedDict):
    blocking_state: Literal["blocking", "non_blocking", "unknown"]
    blocking_basis: Optional[str]

def normalize_scan_status(value: Any) -> str:
    """
    Normalizes a scan status value case-insensitively.
    Allowed outputs: "IDLE", "VALIDATING", "SCANNING", "SUCCESS", "PARTIAL", "INVALID_INPUT", "ERROR", "UNKNOWN"
    """
    if value is None:
        return "UNKNOWN"
    val_str = str(value).strip().upper()
    valid_statuses = {"IDLE", "VALIDATING", "SCANNING", "SUCCESS", "PARTIAL", "INVALID_INPUT", "ERROR"}
    if val_str in valid_statuses:
        return val_str
    
    mapping = {
        "SCANNING": "SCANNING",
        "VALIDATING": "VALIDATING",
        "SUCCESS": "SUCCESS",
        "PARTIAL": "PARTIAL",
        "INVALID_INPUT": "INVALID_INPUT",
        "ERROR": "ERROR",
        "IDLE": "IDLE"
    }
    return mapping.get(val_str, "UNKNOWN")

def resolve_security_verdict(report: Mapping[str, Any]) -> Optional[str]:
    """
    Resolves the overall security verdict in order of precedence:
    1. final_verdict
    2. overall_verdict
    Only accepts 'allow', 'review', or 'block' case-insensitively, returning the lowercase normalized value.
    Returns None for missing, empty, malformed, or unsupported values.
    """
    if not report or not isinstance(report, dict):
        return None
        
    for key in ("final_verdict", "overall_verdict"):
        val = report.get(key)
        if val is not None:
            val_str = str(val).strip().lower()
            if val_str in ("allow", "review", "block"):
                return val_str
    return None

def resolve_display_risk_score(report: Mapping[str, Any]) -> Optional[int]:
    """
    Resolves the display risk score in order of precedence:
    1. overall_risk_score
    2. deterministic_risk_score
    Rejects booleans. Safely handles malformed strings and unsupported objects.
    Accepts only numeric values representing an integer from 0 through 100.
    Returns None for invalid, negative, or out-of-range (>100) values.
    """
    if not report or not isinstance(report, dict):
        return None
        
    for key in ("overall_risk_score", "deterministic_risk_score"):
        val = report.get(key)
        if val is None or isinstance(val, bool):  # Python bool is a subclass of int
            continue
        try:
            val_num = float(val)
            if val_num.is_integer():
                val_int = int(val_num)
                if 0 <= val_int <= 100:
                    return val_int
        except (ValueError, TypeError):
            continue
    return None

def derive_finding_blocking_state(finding: Mapping[str, Any]) -> DisplayBlockingInfo:
    """
    Evaluates whether a finding is a blocker based on backend scoring rules.
    If required fields are missing, returns 'unknown' state rather than defaulting to False.
    """
    required_fields = ["detector_type", "action_context", "severity", "rule_id"]
    if any(field not in finding or finding[field] is None for field in required_fields):
        return {"blocking_state": "unknown", "blocking_basis": None}

    detector = finding["detector_type"]
    context = finding["action_context"]
    severity = finding["severity"]
    rule_id = finding["rule_id"]

    # 1. Semantic findings and examples/prohibitions do not block in the backend
    if detector == "semantic" or context in ["example", "prohibition"]:
        return {"blocking_state": "non_blocking", "blocking_basis": None}

    # 2. Critical severity is blocking
    if severity == "critical":
        return {"blocking_state": "blocking", "blocking_basis": "Critical Severity"}

    # 3. Explicit policy blocker rule IDs are blocking
    if rule_id in ["POL-002", "POL-005", "POL-006", "POL-007"]:
        return {"blocking_state": "blocking", "blocking_basis": f"Policy Blocker Rule ({rule_id})"}

    return {"blocking_state": "non_blocking", "blocking_basis": None}

def summarize_scan_report(report_dict: Mapping[str, Any]) -> Mapping[str, Any]:
    """
    Extracts summary statistics using the canonical verdicts, scores, and blocking helpers.
    """
    if not report_dict or not isinstance(report_dict, dict):
        return {
            "risk_score": None,
            "total_findings": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "info_count": 0,
            "blocking_count": 0,
            "skills_count": 0,
            "package_tokens": None
        }

    findings = report_dict.get("findings", [])
    normalized_findings = []
    for f in findings:
        if isinstance(f, dict):
            normalized_findings.append(f)
        elif hasattr(f, "model_dump"):
            normalized_findings.append(f.model_dump())

    critical_count = 0
    high_count = 0
    medium_count = 0
    low_count = 0
    info_count = 0
    blocking_count = 0

    for f in normalized_findings:
        sev = str(f.get("severity", "")).strip().lower()
        if sev == "critical":
            critical_count += 1
        elif sev == "high":
            high_count += 1
        elif sev in ("medium", "moderate"):
            medium_count += 1
        elif sev == "low":
            low_count += 1
        elif sev in ("informational", "info"):
            info_count += 1

        block_info = derive_finding_blocking_state(f)
        if block_info["blocking_state"] == "blocking":
            blocking_count += 1

    skills = report_dict.get("skills", {})
    skills_count = len(skills) if isinstance(skills, dict) else 0

    package_tokens = None
    package_context = report_dict.get("package_context_analysis")
    if package_context and isinstance(package_context, dict):
        package_tokens = package_context.get("package_automatic_context_tokens")
    elif package_context and hasattr(package_context, "package_automatic_context_tokens"):
        package_tokens = package_context.package_automatic_context_tokens

    return {
        "risk_score": resolve_display_risk_score(report_dict),
        "total_findings": len(normalized_findings),
        "critical_count": critical_count,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "info_count": info_count,
        "blocking_count": blocking_count,
        "skills_count": skills_count,
        "package_tokens": package_tokens
    }

def normalize_findings(report_dict: Mapping[str, Any]) -> List[Mapping[str, Any]]:
    """
    Collects findings list from the report, injecting blocking_state and blocking_basis.
    """
    if not report_dict or not isinstance(report_dict, dict):
        return []
    
    raw_findings = report_dict.get("findings", [])
    normalized = []
    for f in raw_findings:
        if not isinstance(f, dict):
            if hasattr(f, "model_dump"):
                f_dict = f.model_dump()
            else:
                continue
        else:
            f_dict = dict(f)
            
        block_info = derive_finding_blocking_state(f_dict)
        f_dict["blocking_state"] = block_info["blocking_state"]
        f_dict["blocking_basis"] = block_info["blocking_basis"]
        normalized.append(f_dict)
        
    return normalized

def filter_findings(
    findings: List[Mapping[str, Any]],
    severity: Optional[str] = None,
    category: Optional[str] = None,
    scanner: Optional[str] = None,
    detector_type: Optional[str] = None,
    blocking_state: Optional[str] = None,
    skill_id: Optional[str] = None,
    rule_id: Optional[str] = None,
    search_query: Optional[str] = None
) -> List[Mapping[str, Any]]:
    """
    Applies strict, case-insensitive parameter-based filters.
    """
    filtered = []
    for f in findings:
        if severity and severity != "All":
            f_sev = str(f.get("severity", "")).strip().lower()
            if f_sev != severity.lower():
                continue
        if category and category != "All":
            f_cat = str(f.get("category", "")).strip().lower()
            if f_cat != category.lower():
                continue
        if scanner and scanner != "All":
            f_scan = str(f.get("scanner", "")).strip().lower()
            if f_scan != scanner.lower():
                continue
        if detector_type and detector_type != "All":
            f_det = str(f.get("detector_type", "")).strip().lower()
            if f_det != detector_type.lower():
                continue
        if blocking_state and blocking_state != "All":
            f_block = str(f.get("blocking_state", "")).strip().lower()
            if f_block != blocking_state.lower():
                continue
        if skill_id and skill_id != "All":
            f_skill = str(f.get("skill_id", "")).strip().lower()
            if f_skill != skill_id.lower():
                continue
        if rule_id and rule_id != "All":
            f_rule = str(f.get("rule_id", "")).strip().lower()
            if f_rule != rule_id.lower():
                continue
        if search_query:
            query = str(search_query).strip().casefold()
            title = str(f.get("title", "")).casefold()
            desc = str(f.get("description", "")).casefold()
            r_id = str(f.get("rule_id", "")).casefold()
            s_id = str(f.get("skill_id", "")).casefold()
            cat = str(f.get("category", "")).casefold()
            rec = str(f.get("recommendation", "")).casefold()
            if query not in title and query not in desc and query not in r_id and query not in s_id and query not in cat and query not in rec:
                continue
        filtered.append(f)
    return filtered

def sort_findings(findings: List[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    """
    Sorts findings deterministically:
    1. Blocking state ("blocking" > "unknown" > "non_blocking")
    2. Severity (critical > high > medium > low > informational > unknown)
    3. Skill ID (alphabetical)
    4. Rule ID (alphabetical)
    """
    severity_weights = {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "moderate": 3,
        "low": 2,
        "informational": 1,
        "info": 1
    }
    
    block_weights = {
        "blocking": 2,
        "unknown": 1,
        "non_blocking": 0
    }
    
    def sort_key(f):
        b_state = str(f.get("blocking_state", "non_blocking")).strip().lower()
        b_weight = block_weights.get(b_state, 0)
        
        sev = str(f.get("severity", "")).strip().lower()
        s_weight = severity_weights.get(sev, 0)
        
        s_id = str(f.get("skill_id", "")).casefold()
        r_id = str(f.get("rule_id", "")).casefold()
        
        return (-b_weight, -s_weight, s_id, r_id)
        
    return sorted(findings, key=sort_key)

def prepare_display_text(value: Any, limit: int = 500) -> str:
    """
    Formats, redacts, and truncates display fields.
    Guarantees that credentials/secrets at the boundary are redacted before truncation.
    """
    if value is None:
        return ""
    
    text = str(value)
    
    # 1. Apply backend credentials and URL query-scrubbing
    text = privacy_scrub(text)
    
    # 2. Redact Bearer and Auth header tokens
    text = re.sub(r'(?i)Bearer\s+[a-zA-Z0-9\-_\.\~]{8,120}', 'Bearer [REDACTED]', text)
    
    # 3. Redact absolute temporary paths (both Windows and POSIX variants)
    text = re.sub(
        r'(?i)(?:[A-Z]:)?(?:\\[a-zA-Z0-9\.\-_]+)*\\Temp\\[a-zA-Z0-9\.\-_]+',
        '[TEMP_DIR]',
        text
    )
    text = re.sub(
        r'/tmp/tmp[a-zA-Z0-9\.\-_]+',
        '[TEMP_DIR]',
        text
    )
    
    # 4. Truncate strictly AFTER redactions are applied
    if len(text) > limit:
        return text[:limit] + " [TRUNCATED]"
        
    return text
