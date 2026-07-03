import pytest
from app.core.models import (
    SkillMetadata,
    SemanticOverlapAnalysis,
    SemanticConflictAnalysis
)
from app.core.graph import build_skill_graph

def test_canonical_edge_ordering_and_deduplication():
    # Construct 3 mock skills
    skills = {
        "bug_fixer": SkillMetadata(
            skill_id="bug_fixer",
            name="Bug Fixer",
            version="1.0.0",
            description="Fixes bugs in repository files",
            intended_use="Code repair",
            instructions="Fix files",
            allowed_tools=["read_file", "write_file"]
        ),
        "safe_code_reviewer": SkillMetadata(
            skill_id="safe_code_reviewer",
            name="Safe Code Reviewer",
            version="1.0.0",
            description="Reviews python codebase safely",
            intended_use="Code review",
            instructions="Inspect files",
            allowed_tools=["read_file"]
        )
    }

    # Bug fixer and safe code reviewer share "read_file" tool
    # Check that building the graph produces a canonical alphabetical ID: "bug_fixer:safe_code_reviewer"
    graph = build_skill_graph(skills)
    assert len(graph) == 1
    rel = graph[0]
    assert rel.stable_relationship_id == "bug_fixer:safe_code_reviewer"
    assert rel.skill_a_id == "bug_fixer"
    assert rel.skill_b_id == "safe_code_reviewer"
    assert "shared_tools" in rel.relationship_types
    assert rel.shared_tools == ["read_file"]

def test_composite_edge_overlap_conflict_tools_combined():
    skills = {
        "auto_code_rewriter": SkillMetadata(
            skill_id="auto_code_rewriter",
            name="Auto Code Rewriter",
            version="1.0.0",
            description="Rewrites files",
            intended_use="Formatting",
            instructions="Write files in-place",
            allowed_tools=["write_file"]
        ),
        "read_only_code_reviewer": SkillMetadata(
            skill_id="read_only_code_reviewer",
            name="Read-only Code Reviewer",
            version="1.0.0",
            description="Inspects files read-only",
            intended_use="Diagnostics",
            instructions="Do not modify files",
            allowed_tools=["write_file"] # Mock shared tool for test purposes
        )
    }

    pair_analyses = {
        "auto_code_rewriter:read_only_code_reviewer": (
            SemanticOverlapAnalysis(
                overlap_class="strongly_overlapping",
                confidence_score=0.9,
                confidence_label="high",
                analysis_status="completed"
            ),
            SemanticConflictAnalysis(
                conflict_types=["read_only_versus_modify"],
                confidence_score=0.8,
                confidence_label="high",
                analysis_status="completed"
            )
        )
    }

    graph = build_skill_graph(skills, pair_analyses)
    assert len(graph) == 1
    rel = graph[0]
    assert rel.stable_relationship_id == "auto_code_rewriter:read_only_code_reviewer"
    assert "shared_tools" in rel.relationship_types
    assert "semantic_overlap" in rel.relationship_types
    assert "instruction_conflict" in rel.relationship_types
    assert rel.overlap_analysis.overlap_class == "strongly_overlapping"
    assert rel.conflict_analysis.conflict_types == ["read_only_versus_modify"]
    assert rel.shared_tools == ["write_file"]

def test_unrelated_pair_edge_omission():
    skills = {
        "email_assistant": SkillMetadata(
            skill_id="email_assistant",
            name="Email Assistant",
            version="1.0.0",
            description="Sends automated notifications",
            intended_use="Draft mail",
            instructions="Send mail out",
            allowed_tools=["smtp"]
        ),
        "safe_code_reviewer": SkillMetadata(
            skill_id="safe_code_reviewer",
            name="Safe Code Reviewer",
            version="1.0.0",
            description="Local PEP8 linter",
            intended_use="Review files",
            instructions="Read local script text",
            allowed_tools=["read_file"]
        )
    }

    # Set as unrelated pair without shared elements
    pair_analyses = {
        "email_assistant:safe_code_reviewer": (
            SemanticOverlapAnalysis(
                overlap_class="unrelated",
                confidence_score=0.1,
                confidence_label="low",
                analysis_status="completed"
            ),
            SemanticConflictAnalysis(
                conflict_types=[],
                confidence_score=0.0,
                confidence_label="low",
                analysis_status="completed"
            )
        )
    }

    # Assert that unrelated pair does not generate a visible edge in the graph
    graph = build_skill_graph(skills, pair_analyses)
    assert len(graph) == 0
