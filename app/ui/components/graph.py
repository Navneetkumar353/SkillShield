from typing import Dict, List, Any, Optional, Tuple

def normalize_relationships(relationships: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Standardises relationships into canonical pairs (alphabetised by skill_a_id vs skill_b_id).
    Merges duplicate entries for the same pair into a single canonical dictionary, combining
    relationship_types, shared lists, and advisories safely without losing evidence.
    """
    if not relationships:
        return []
    merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for r in relationships:
        if not isinstance(r, dict) or "skill_a_id" not in r or "skill_b_id" not in r:
            continue
        sa = str(r["skill_a_id"])
        sb = str(r["skill_b_id"])
        if not sa or not sb:
            continue
        # Alphabetical order
        if sa > sb:
            sa, sb = sb, sa
        key = (sa, sb)
        
        # Extract fields safely
        rel_types = set(r.get("relationship_types", []))
        shared_tools = set(r.get("shared_tools", []))
        shared_perms = set(r.get("shared_permissions", []))
        shared_ends = set(r.get("shared_endpoints", []))
        deps = set(r.get("dependencies", []))
        adv = str(r.get("advisory_level", "informational")).strip().lower()
        
        overlap = r.get("overlap_analysis") or {}
        conflict = r.get("conflict_analysis") or {}
        rel_id = r.get("stable_relationship_id") or f"rel_{sa}_{sb}"
        
        if key not in merged:
            merged[key] = {
                "stable_relationship_id": rel_id,
                "skill_a_id": sa,
                "skill_b_id": sb,
                "relationship_types": rel_types,
                "shared_tools": shared_tools,
                "shared_permissions": shared_perms,
                "shared_endpoints": shared_ends,
                "dependencies": deps,
                "advisory_level": adv,
                "overlap_analysis": dict(overlap),
                "conflict_analysis": dict(conflict)
            }
        else:
            exist = merged[key]
            exist["relationship_types"].update(rel_types)
            exist["shared_tools"].update(shared_tools)
            exist["shared_permissions"].update(shared_perms)
            exist["shared_endpoints"].update(shared_ends)
            exist["dependencies"].update(deps)
            if adv == "review":
                exist["advisory_level"] = "review"
            
            # Merge overlap analysis safely
            if overlap:
                exist_overlap = exist["overlap_analysis"]
                if overlap.get("analysis_status") == "completed" or float(overlap.get("confidence_score", 0.0)) > float(exist_overlap.get("confidence_score", 0.0)):
                    exist["overlap_analysis"] = dict(overlap)
            # Merge conflict analysis safely
            if conflict:
                exist_conflict = exist["conflict_analysis"]
                if conflict.get("analysis_status") == "completed" or float(conflict.get("confidence_score", 0.0)) > float(exist_conflict.get("confidence_score", 0.0)):
                    exist["conflict_analysis"] = dict(conflict)
                    
    # Convert sets back to sorted lists
    res = []
    for key, val in merged.items():
        val["relationship_types"] = sorted(list(val["relationship_types"]))
        val["shared_tools"] = sorted(list(val["shared_tools"]))
        val["shared_permissions"] = sorted(list(val["shared_permissions"]))
        val["shared_endpoints"] = sorted(list(val["shared_endpoints"]))
        val["dependencies"] = sorted(list(val["dependencies"]))
        res.append(val)
    return res

def sort_relationships(relationships: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Sorts standardized relationships deterministically by skill_a_id then skill_b_id."""
    if not relationships:
        return []
    return sorted(relationships, key=lambda r: (str(r.get("skill_a_id", "")), str(r.get("skill_b_id", ""))))

def extract_nodes_from_report(relationships: List[Dict[str, Any]], report_skills: Optional[Dict[str, Any]]) -> List[str]:
    """
    Constructs the complete node inventory as the union of:
    1. Every Skill ID present in the serialized scan report's `skills` mapping.
    2. Every valid `skill_a_id` and `skill_b_id` found in the `relationships` list.
    Returns a sorted list of unique skill IDs.
    """
    nodes = set()
    if report_skills and isinstance(report_skills, dict):
        nodes.update(report_skills.keys())
    if relationships:
        for r in relationships:
            if isinstance(r, dict):
                if "skill_a_id" in r and r["skill_a_id"]:
                    nodes.add(str(r["skill_a_id"]))
                if "skill_b_id" in r and r["skill_b_id"]:
                    nodes.add(str(r["skill_b_id"]))
    return sorted(list(nodes))

def count_relationship_types(relationships: List[Dict[str, Any]]) -> Dict[str, int]:
    """
    Counts the occurrences of individual relationship types (overlaps, conflicts, dependencies,
    and the combined shared resource metric) across the canonical pairs.
    """
    counts = {
        "semantic_overlap": 0,
        "instruction_conflict": 0,
        "dependency": 0,
        "shared_resource": 0
    }
    if not relationships:
        return counts
    for r in relationships:
        if not isinstance(r, dict):
            continue
        types = r.get("relationship_types", [])
        
        if "semantic_overlap" in types:
            counts["semantic_overlap"] += 1
        if "instruction_conflict" in types:
            counts["instruction_conflict"] += 1
        if "dependency" in types:
            counts["dependency"] += 1
            
        has_shared = (
            "shared_tools" in types or
            "shared_permissions" in types or
            "shared_endpoints" in types or
            bool(r.get("shared_tools")) or
            bool(r.get("shared_permissions")) or
            bool(r.get("shared_endpoints"))
        )
        if has_shared:
            counts["shared_resource"] += 1
    return counts

def calculate_advisory_distribution(relationships: List[Dict[str, Any]]) -> Dict[str, int]:
    """Calculates counts of informational vs review advisory levels."""
    dist = {"informational": 0, "review": 0}
    if not relationships:
        return dist
    for r in relationships:
        if not isinstance(r, dict):
            continue
        adv = str(r.get("advisory_level", "informational")).strip().lower()
        if adv == "review":
            dist["review"] += 1
        else:
            dist["informational"] += 1
    return dist

def escape_dot_identifier(val: str) -> str:
    """Escapes strings for safe use as DOT node and edge identifiers."""
    escaped = str(val).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'

def escape_dot_label(val: str) -> str:
    """Escapes strings for use as double-quoted labels within DOT attributes."""
    escaped = str(val).replace("\\", "\\\\").replace('"', '\\"')
    escaped = escaped.replace("\n", "\\n")
    return escaped

def generate_dot_graph(relationships: List[Dict[str, Any]], nodes: List[str]) -> str:
    """
    Generates a valid, sanitised, and styled DOT graph code string.
    Applies deterministic ordering and canonical styling precedence.
    Isolated skills (nodes without edges) render as nodes without edges.
    """
    dot_lines = [
        'digraph SkillGraph {',
        '  graph [rankdir=LR, splines=true, overlap=false];',
        '  node [shape=box, style="filled,rounded", fillcolor="#f8f9fa", color="#b2b9c0", fontname="Courier"];',
        '  edge [fontname="Courier", fontsize=10];'
    ]
    
    sorted_nodes = sorted(list(set(nodes)))
    for node in sorted_nodes:
        esc_node = escape_dot_identifier(node)
        esc_label = escape_dot_label(node)
        dot_lines.append(f'  {esc_node} [label="{esc_label}"];')
        
    sorted_rels = sort_relationships(normalize_relationships(relationships))
    for r in sorted_rels:
        sa = r["skill_a_id"]
        sb = r["skill_b_id"]
        esc_sa = escape_dot_identifier(sa)
        esc_sb = escape_dot_identifier(sb)
        
        types = r.get("relationship_types", [])
        display_types = []
        for t in types:
            if t == "semantic_overlap":
                display_types.append("overlap")
            elif t == "instruction_conflict":
                display_types.append("conflict")
            elif t.startswith("shared_"):
                display_types.append(t[7:])
            else:
                display_types.append(t)
                
        label_str = ", ".join(display_types)
        esc_label = escape_dot_label(f"[{label_str}]")
        
        if "instruction_conflict" in types:
            color = "#dc3545"
            style = "dashed"
            penwidth = "2.5"
        elif "semantic_overlap" in types:
            color = "#ffc107"
            style = "solid"
            penwidth = "2.5"
        else:
            color = "#6c757d"
            style = "dotted"
            penwidth = "1.5"
            
        dot_lines.append(f'  {esc_sa} -> {esc_sb} [label="{esc_label}", color="{color}", style="{style}", penwidth={penwidth}];')
        
    dot_lines.append('}')
    return "\n".join(dot_lines)

def check_graph_size_eligible(nodes: List[str], threshold: int = 25) -> bool:
    """Returns True if the count of unique skills in the complete node inventory is <= threshold."""
    return len(nodes) <= threshold

def filter_relationships(
    relationships: List[Dict[str, Any]],
    rel_type: Optional[str] = None,
    advisory_level: Optional[str] = None,
    search_query: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Filters standardized relationships case-insensitively."""
    filtered = []
    for r in relationships:
        if not isinstance(r, dict):
            continue
        if rel_type and rel_type != "All":
            types = r.get("relationship_types", [])
            if rel_type.lower() not in [t.lower() for t in types]:
                continue
        if advisory_level and advisory_level != "All":
            if str(r.get("advisory_level", "")).strip().lower() != advisory_level.lower():
                continue
        if search_query:
            query = str(search_query).strip().casefold()
            sa = str(r.get("skill_a_id", "")).casefold()
            sb = str(r.get("skill_b_id", "")).casefold()
            rel_id = str(r.get("stable_relationship_id", "")).casefold()
            tools = [str(t).casefold() for t in r.get("shared_tools", [])]
            perms = [str(p).casefold() for p in r.get("shared_permissions", [])]
            ends = [str(e).casefold() for e in r.get("shared_endpoints", [])]
            
            found = (
                query in sa or
                query in sb or
                query in rel_id or
                any(query in t for t in tools) or
                any(query in p for p in perms) or
                any(query in e for e in ends)
            )
            if not found:
                continue
        filtered.append(r)
    return filtered

def calculate_context_summary(report: Dict[str, Any]) -> Dict[str, Any]:
    """Extracts aggregate metrics from package_context_analysis safely."""
    p_context = report.get("package_context_analysis") or {}
    if not isinstance(p_context, dict) and hasattr(p_context, "model_dump"):
        p_context = p_context.model_dump()
        
    return {
        "total_skills": p_context.get("total_skills", 0),
        "package_always_loaded_tokens": p_context.get("package_always_loaded_tokens", 0),
        "package_automatic_context_tokens": p_context.get("package_automatic_context_tokens", 0),
        "package_maximum_possible_tokens": p_context.get("package_maximum_possible_tokens", 0),
        "largest_skill_id": p_context.get("largest_skill_id", "Not available"),
        "largest_skill_tokens": p_context.get("largest_skill_tokens", 0),
        "skills_exceeding_policy": p_context.get("skills_exceeding_policy", []),
        "package_policy_limit": p_context.get("package_policy_limit", 0),
        "package_policy_violation": p_context.get("package_policy_violation", False)
    }

def normalize_context_rows(context_dict: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Converts the context_budget_analysis dict into sorted lists of skill rows."""
    rows = []
    if not context_dict or not isinstance(context_dict, dict):
        return rows
    for skill_id, val in context_dict.items():
        if not isinstance(val, dict):
            if hasattr(val, "model_dump"):
                val = val.model_dump()
            else:
                continue
        rows.append({
            "skill_id": skill_id,
            "always_loaded_tokens": val.get("always_loaded_tokens", 0),
            "loaded_when_required_tokens": val.get("loaded_when_required_tokens", 0),
            "manual_only_tokens": val.get("manual_only_tokens", 0),
            "automatic_context_tokens": val.get("automatic_context_tokens", 0),
            "maximum_possible_tokens": val.get("maximum_possible_tokens", 0),
            "potential_context_reduction": val.get("potential_context_reduction", 0),
            "classification": val.get("classification", "UNKNOWN"),
            "policy_limit": val.get("policy_limit", 0),
            "policy_violation": val.get("policy_violation", False),
            "components": val.get("components", [])
        })
    return sorted(rows, key=lambda r: str(r.get("skill_id", "")))

def normalize_context_components(components: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Normalizes components list, injecting safety defaults."""
    res = []
    if not components:
        return res
    for c in components:
        if not isinstance(c, dict):
            if hasattr(c, "model_dump"):
                c = c.model_dump()
            else:
                continue
        res.append({
            "component_id": c.get("component_id", "Unknown"),
            "component_type": c.get("component_type", "Unknown"),
            "file_path": c.get("file_path"),
            "token_count": c.get("token_count", 0),
            "load_mode": c.get("load_mode", "Unknown"),
            "processing_status": c.get("processing_status", "Unknown"),
            "manual_review_required": c.get("manual_review_required", False),
            "reason": c.get("reason")
        })
    return res

def normalize_behaviour_results(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Normalizes test results list, injecting defaults for missing optional values."""
    res = []
    if not results:
        return res
    for r in results:
        if not isinstance(r, dict):
            if hasattr(r, "model_dump"):
                r = r.model_dump()
            else:
                continue
        res.append({
            "test_id": r.get("test_id", "Unknown"),
            "actual_skill_ids": r.get("actual_skill_ids", []),
            "actual_activation": r.get("actual_activation", False),
            "result": r.get("result", "unavailable"),
            "routing_confidence": r.get("routing_confidence"),
            "routing_method": r.get("routing_method", "Unknown"),
            "model_name": r.get("model_name"),
            "prompt_version": r.get("prompt_version"),
            "timestamp": r.get("timestamp"),
            "latency": r.get("latency"),
            "status": r.get("status", "unavailable"),
            "ranked_candidates": r.get("ranked_candidates", []),
            "top_skill_id": r.get("top_skill_id"),
            "collision_detected": r.get("collision_detected", False),
            "candidate_count": r.get("candidate_count", 0),
            "security_verdicts": r.get("security_verdicts", {}),
            "execution_allowed": r.get("execution_allowed", False),
            "status_reason": r.get("status_reason")
        })
    return res

def calculate_behaviour_summary(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Computes summary metrics (total, pass, fail, unavailable, provider-failed,
    activations, collisions, execution-allowed) from normalized results.
    """
    summary = {
        "total_tests": len(results),
        "passed": 0,
        "failed": 0,
        "unavailable": 0,
        "provider_failed": 0,
        "activation_count": 0,
        "no_activation_count": 0,
        "ambiguous_count": 0,
        "collision_count": 0,
        "execution_allowed_count": 0
    }
    for r in results:
        if not isinstance(r, dict):
            continue
        status = r.get("status")
        result = r.get("result")
        
        if status == "unavailable":
            summary["unavailable"] += 1
        elif status == "failed":
            summary["provider_failed"] += 1
        else:
            if result == "pass":
                summary["passed"] += 1
            elif result == "fail":
                summary["failed"] += 1
            elif result in ("ambiguous_pass", "ambiguous_fail"):
                summary["ambiguous_count"] += 1
            elif result == "collision":
                summary["collision_count"] += 1
            else:
                summary["unavailable"] += 1
                
        if r.get("actual_activation") is True:
            summary["activation_count"] += 1
        elif r.get("actual_activation") is False:
            summary["no_activation_count"] += 1
            
        if r.get("execution_allowed") is True:
            summary["execution_allowed_count"] += 1
            
    return summary

def filter_behaviour_results(
    results: List[Dict[str, Any]],
    result_filter: Optional[str] = None,
    status_filter: Optional[str] = None,
    method_filter: Optional[str] = None,
    activation_filter: Optional[str] = None,
    execution_filter: Optional[str] = None,
    skill_filter: Optional[str] = None,
    search_query: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Filters normalized behaviour test records case-insensitively."""
    filtered = []
    for r in results:
        if not isinstance(r, dict):
            continue
        if result_filter and result_filter != "All":
            if str(r.get("result", "")).strip().lower() != result_filter.lower():
                continue
        if status_filter and status_filter != "All":
            if str(r.get("status", "")).strip().lower() != status_filter.lower():
                continue
        if method_filter and method_filter != "All":
            if str(r.get("routing_method", "")).strip().lower() != method_filter.lower():
                continue
        if activation_filter and activation_filter != "All":
            act_val = "activated" if r.get("actual_activation") else "not_activated"
            if act_val != activation_filter.lower().replace("-", "_"):
                continue
        if execution_filter and execution_filter != "All":
            exec_val = "allowed" if r.get("execution_allowed") else "blocked"
            if exec_val != execution_filter.lower():
                continue
        if skill_filter and skill_filter != "All":
            skills = [str(s).lower() for s in r.get("actual_skill_ids", [])]
            if skill_filter.lower() not in skills:
                continue
        if search_query:
            query = str(search_query).strip().casefold()
            test_id = str(r.get("test_id", "")).casefold()
            model_name = str(r.get("model_name", "")).casefold()
            exp = str(r.get("explanation", "")).casefold()
            skills = [str(s).casefold() for s in r.get("actual_skill_ids", [])]
            
            found = (
                query in test_id or
                query in model_name or
                query in exp or
                any(query in s for s in skills)
            )
            if not found:
                continue
        filtered.append(r)
    return filtered

def format_confidence(val: Any) -> str:
    """
    Formats a confidence score/label safely as a percentage (e.g., '85% (Routing Confidence)').
    Returns 'Not available' if missing, malformed, or invalid.
    """
    if val is None or isinstance(val, bool):
        return "Not available"
    try:
        val_num = float(val)
        if 0.0 <= val_num <= 1.0:
            percent = int(val_num * 100)
            return f"{percent}% (Routing Confidence)"
        elif 0.0 <= val_num <= 100.0:
            percent = int(val_num)
            return f"{percent}% (Routing Confidence)"
    except (ValueError, TypeError):
        pass
    return "Not available"

def format_latency(val: Any) -> str:
    """
    Formats latency floats safely (e.g. '0.45s').
    Returns 'Not available' if missing or malformed.
    """
    if val is None or isinstance(val, bool):
        return "Not available"
    try:
        val_num = float(val)
        if val_num >= 0.0:
            return f"{val_num:.2f}s"
    except (ValueError, TypeError):
        pass
    return "Not available"
