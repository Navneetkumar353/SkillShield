import pytest
import os
from unittest.mock import patch, MagicMock
from app.ui.components.graph import (
    normalize_relationships,
    sort_relationships,
    extract_nodes_from_report,
    count_relationship_types,
    calculate_advisory_distribution,
    escape_dot_identifier,
    escape_dot_label,
    generate_dot_graph,
    check_graph_size_eligible,
    filter_relationships,
    calculate_context_summary,
    normalize_context_rows,
    normalize_context_components,
    normalize_behaviour_results,
    calculate_behaviour_summary,
    filter_behaviour_results,
    format_confidence,
    format_latency
)
from app.ui.components.cards import prepare_display_text

# 1. Empty and malformed relationship data
def test_empty_and_malformed_relationships():
    assert normalize_relationships([]) == []
    assert normalize_relationships(None) == []
    assert normalize_relationships([{"stable_relationship_id": "r1"}]) == []  # missing skill ids
    assert normalize_relationships([None, 123, "not_dict"]) == []
    
# 2. Canonical pair deduplication
def test_canonical_pair_deduplication():
    # Skill A and Skill B ordered differently
    rels = [
        {
            "skill_a_id": "skill_b",
            "skill_b_id": "skill_a",
            "relationship_types": ["semantic_overlap"],
            "advisory_level": "informational"
        },
        {
            "skill_a_id": "skill_a",
            "skill_b_id": "skill_b",
            "relationship_types": ["shared_tools"],
            "advisory_level": "review"
        }
    ]
    normalized = normalize_relationships(rels)
    assert len(normalized) == 1
    pair = normalized[0]
    assert pair["skill_a_id"] == "skill_a"
    assert pair["skill_b_id"] == "skill_b"
    assert "semantic_overlap" in pair["relationship_types"]
    assert "shared_tools" in pair["relationship_types"]
    assert pair["advisory_level"] == "review"

# 3. Multiple relationship types on one pair
def test_multi_type_relationship_precedence_and_labels():
    # Precedence: conflict > overlap > others
    r_conflict = [
        {"skill_a_id": "skill_a", "skill_b_id": "skill_b", "relationship_types": ["instruction_conflict", "shared_tools"]}
    ]
    dot_c = generate_dot_graph(r_conflict, ["skill_a", "skill_b"])
    assert 'color="#dc3545"' in dot_c  # Red for conflict
    assert 'style="dashed"' in dot_c
    assert '[conflict, tools]' in dot_c  # Aggregated label
    
    r_overlap = [
        {"skill_a_id": "skill_a", "skill_b_id": "skill_b", "relationship_types": ["semantic_overlap", "shared_permissions"]}
    ]
    dot_o = generate_dot_graph(r_overlap, ["skill_a", "skill_b"])
    assert 'color="#ffc107"' in dot_o  # Amber for overlap
    assert 'style="solid"' in dot_o
    assert '[overlap, permissions]' in dot_o
    
    r_others = [
        {"skill_a_id": "skill_a", "skill_b_id": "skill_b", "relationship_types": ["shared_tools", "shared_endpoints", "dependency"]}
    ]
    dot_oth = generate_dot_graph(r_others, ["skill_a", "skill_b"])
    assert 'color="#6c757d"' in dot_oth  # Gray/neutral for others
    assert 'style="dotted"' in dot_oth
    assert '[dependency, endpoints, tools]' in dot_oth

# 4. Deterministic node and edge ordering
def test_deterministic_ordering():
    # Verify nodes and edges are output in sorted alphabetical order
    rels = [
        {"skill_a_id": "skill_c", "skill_b_id": "skill_d", "relationship_types": ["dependency"]},
        {"skill_a_id": "skill_a", "skill_b_id": "skill_b", "relationship_types": ["dependency"]}
    ]
    nodes = ["skill_d", "skill_c", "skill_b", "skill_a"]
    dot = generate_dot_graph(rels, nodes)
    
    # Check node order
    node_lines = [line.strip() for line in dot.splitlines() if "label=" in line and "->" not in line]
    assert node_lines[0].startswith('"skill_a"')
    assert node_lines[1].startswith('"skill_b"')
    assert node_lines[2].startswith('"skill_c"')
    assert node_lines[3].startswith('"skill_d"')
    
    # Check edge order
    edge_lines = [line.strip() for line in dot.splitlines() if "->" in line]
    assert "skill_a" in edge_lines[0]
    assert "skill_c" in edge_lines[1]

# 5. DOT identifier escaping & label escaping
def test_dot_escaping():
    assert escape_dot_identifier("skill a") == '"skill a"'
    assert escape_dot_identifier('skill"a') == '"skill\\"a"'
    assert escape_dot_identifier('skill\\a') == '"skill\\\\a"'
    
    assert escape_dot_label('my "label"\nnext line') == 'my \\"label\\"\\nnext line'

# 6. Injection protection
def test_dot_injection_protection():
    # Attempt to inject braces, quotes, pipes, DOT keywords
    naughty_name = 'skill_a" [color=red]; digraph Hack { }'
    esc = escape_dot_identifier(naughty_name)
    assert esc == '"skill_a\\" [color=red]; digraph Hack { }"'
    
    # Ensure generated DOT contains no raw unescaped injection
    dot = generate_dot_graph([{"skill_a_id": naughty_name, "skill_b_id": "skill_b", "relationship_types": ["dependency"]}], [naughty_name, "skill_b"])
    # The identifier must be escaped properly
    assert '"skill_a\\" [color=red]; digraph Hack { }"' in dot

# 7. No HTML labels or clickable links
def test_no_html_labels_and_clickable_links():
    rels = [
        {"skill_a_id": "skill_a", "skill_b_id": "skill_b", "relationship_types": ["dependency"]}
    ]
    dot = generate_dot_graph(rels, ["skill_a", "skill_b"])
    
    # No HTML labels like label=<...>
    assert "label=<" not in dot
    # No clickable attributes
    assert "URL=" not in dot
    assert "href=" not in dot
    assert "target=" not in dot
    assert "image=" not in dot
    assert "tooltip=" not in dot

# 8. Graph-size fallback threshold
def test_graph_size_fallback():
    # 25-node fallback threshold
    nodes_25 = [f"skill_{i}" for i in range(25)]
    nodes_26 = [f"skill_{i}" for i in range(26)]
    assert check_graph_size_eligible(nodes_25) is True
    assert check_graph_size_eligible(nodes_26) is False

# 9. Relationship filtering and sorting
def test_relationship_filtering_and_sorting():
    rels = [
        {"skill_a_id": "skill_c", "skill_b_id": "skill_d", "relationship_types": ["dependency"], "advisory_level": "informational"},
        {"skill_a_id": "skill_a", "skill_b_id": "skill_b", "relationship_types": ["semantic_overlap"], "advisory_level": "review"},
        {"skill_a_id": "skill_x", "skill_b_id": "skill_y", "relationship_types": ["instruction_conflict"], "advisory_level": "review"}
    ]
    
    # Filter by rel_type
    filtered_overlap = filter_relationships(rels, rel_type="semantic_overlap")
    assert len(filtered_overlap) == 1
    assert filtered_overlap[0]["skill_a_id"] == "skill_a"
    
    # Filter by advisory level
    filtered_review = filter_relationships(rels, advisory_level="review")
    assert len(filtered_review) == 2
    
    # Search query
    filtered_search = filter_relationships(rels, search_query="SKill_D")
    assert len(filtered_search) == 1
    assert filtered_search[0]["skill_a_id"] == "skill_c"

# 10. Exact PackageContextAnalysis field extraction & missing context
def test_context_summary():
    report_valid = {
        "package_context_analysis": {
            "total_skills": 5,
            "package_always_loaded_tokens": 1000,
            "package_automatic_context_tokens": 5000,
            "package_maximum_possible_tokens": 12000,
            "largest_skill_id": "skill_a",
            "largest_skill_tokens": 3000,
            "skills_exceeding_policy": ["skill_b"],
            "package_policy_limit": 8000,
            "package_policy_violation": False
        }
    }
    summary = calculate_context_summary(report_valid)
    assert summary["total_skills"] == 5
    assert summary["largest_skill_id"] == "skill_a"
    assert summary["package_policy_violation"] is False
    
    # Missing package context
    summary_empty = calculate_context_summary({})
    assert summary_empty["total_skills"] == 0
    assert summary_empty["largest_skill_id"] == "Not available"
    assert summary_empty["package_policy_violation"] is False

# 11. Context components load modes and review handling
def test_context_components_load_modes_and_review():
    components = [
        {"component_id": "c1", "component_type": "script", "load_mode": "always_loaded", "processing_status": "tokenized"},
        {"component_id": "c2", "component_type": "binary", "load_mode": "manual_only", "processing_status": "skipped_binary", "manual_review_required": True}
    ]
    norm = normalize_context_components(components)
    assert len(norm) == 2
    assert norm[0]["load_mode"] == "always_loaded"
    assert norm[1]["processing_status"] == "skipped_binary"
    assert norm[1]["manual_review_required"] is True

# 12. Behaviour summary calculation and filters
def test_behaviour_summary_and_filters():
    results = [
        {"test_id": "t1", "result": "pass", "status": "completed", "actual_activation": True, "execution_allowed": True},
        {"test_id": "t2", "result": "fail", "status": "completed", "actual_activation": False, "execution_allowed": False},
        {"test_id": "t3", "result": "collision", "status": "completed", "actual_activation": True, "execution_allowed": False},
        {"test_id": "t4", "result": "unavailable", "status": "failed", "actual_activation": False, "execution_allowed": False}
    ]
    norm = normalize_behaviour_results(results)
    summary = calculate_behaviour_summary(norm)
    assert summary["total_tests"] == 4
    assert summary["passed"] == 1
    assert summary["failed"] == 1
    assert summary["collision_count"] == 1
    assert summary["provider_failed"] == 1  # status = "failed"
    assert summary["activation_count"] == 2
    assert summary["execution_allowed_count"] == 1
    
    # Filter activation
    filt_act = filter_behaviour_results(norm, activation_filter="Activated")
    assert len(filt_act) == 2
    assert filt_act[0]["test_id"] == "t1"
    
    # Filter execution allowed
    filt_exec = filter_behaviour_results(norm, execution_filter="allowed")
    assert len(filt_exec) == 1
    assert filt_exec[0]["test_id"] == "t1"

# 13. Missing or unavailable behaviour handling
def test_unavailable_behaviour_handling():
    results = [
        {"test_id": "t1", "result": "unavailable", "status": "unavailable"}
    ]
    norm = normalize_behaviour_results(results)
    summary = calculate_behaviour_summary(norm)
    assert summary["passed"] == 0
    assert summary["unavailable"] == 1

# 14. Confidence/security and routing/execution separation
def test_confidence_and_latency_formatting():
    assert format_confidence(0.85) == "85% (Routing Confidence)"
    assert format_confidence(85.0) == "85% (Routing Confidence)"
    assert format_confidence(None) == "Not available"
    assert format_confidence("invalid") == "Not available"
    assert format_confidence(True) == "Not available"
    
    assert format_latency(0.456) == "0.46s"
    assert format_latency(None) == "Not available"
    assert format_latency(False) == "Not available"

# 15. Redaction occurs before truncation
def test_redaction_before_truncation():
    # Check that secrets are redacted even if near boundary
    secret = "secret=abcdefghijklmnop"
    filler = "A" * 480
    raw = filler + " " + secret + " BBB"
    res = prepare_display_text(raw, limit=500)
    assert "abcdef" not in res
    assert "[REDACTED]" in res
    assert "[TRUNCATED]" in res

# 16. Mutations guard
def test_mutations_guard():
    rels = [{"skill_a_id": "b", "skill_b_id": "a", "relationship_types": ["shared_tools"]}]
    rels_orig = [dict(rels[0])]
    normalize_relationships(rels)
    assert rels == rels_orig

# 17. Sandbox isolation
def test_sandbox_isolation():
    with patch("builtins.open") as mock_open, \
         patch("urllib.request.urlopen") as mock_url:
         
        assert escape_dot_identifier("skill") == '"skill"'
        assert not mock_open.called
        assert not mock_url.called

# 18. Isolated Skills preserved in DOT
def test_isolated_skills_preserved_in_dot():
    rels = [
        {"skill_a_id": "skill_a", "skill_b_id": "skill_b", "relationship_types": ["dependency"]}
    ]
    # skill_c is isolated (present in nodes list but not in rels)
    nodes = ["skill_a", "skill_b", "skill_c"]
    dot = generate_dot_graph(rels, nodes)
    
    # skill_c must exist as a node label line in DOT
    assert '"skill_c" [label="skill_c"];' in dot
    # but must have no edges
    assert "skill_c ->" not in dot
    assert "-> skill_c" not in dot

# 19. Isolated Skills in totals & rendering limits
def test_isolated_skills_in_totals_and_limits():
    rels = [
        {"skill_a_id": "skill_a", "skill_b_id": "skill_b", "relationship_types": ["dependency"]}
    ]
    report_skills = {"skill_a": {}, "skill_b": {}, "skill_c": {}}
    
    # Complete inventory should union both
    nodes = extract_nodes_from_report(rels, report_skills)
    assert nodes == ["skill_a", "skill_b", "skill_c"]
    assert len(nodes) == 3  # included in total skill count
    
    # Check limit check correctly counts skill_c
    assert check_graph_size_eligible(nodes, threshold=2) is False
    assert check_graph_size_eligible(nodes, threshold=3) is True

# 20. Combined shared-resource relationship metric
def test_combined_shared_resource_metric():
    # canonical pair A-B contains shared_tools, shared_permissions, shared_endpoints
    rels = [
        {
            "skill_a_id": "skill_a",
            "skill_b_id": "skill_b",
            "relationship_types": ["shared_tools", "shared_permissions", "shared_endpoints"]
        }
    ]
    norm = normalize_relationships(rels)
    assert len(norm) == 1
    pair = norm[0]
    # Edge labels and drill-down must retain all three types
    assert "shared_tools" in pair["relationship_types"]
    assert "shared_permissions" in pair["relationship_types"]
    assert "shared_endpoints" in pair["relationship_types"]
    
    # Combined count metric must contribute exactly 1
    counts = count_relationship_types(norm)
    assert counts["shared_resource"] == 1
