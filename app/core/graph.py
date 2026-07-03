import re
from typing import List, Dict, Set, Tuple
from app.core.models import (
    SkillMetadata,
    SkillRelationship,
    SemanticOverlapAnalysis,
    SemanticConflictAnalysis
)

def clean_permission(p) -> str:
    if isinstance(p, dict):
        return str(sorted(p.items()))
    return str(p)

def clean_endpoint(e) -> str:
    e = e.lower().strip()
    e = re.sub(r'^https?://', '', e)
    return e.split('/')[0].split('?')[0]

def build_skill_graph(
    skills_map: Dict[str, SkillMetadata],
    pair_analyses: Dict[str, Tuple[SemanticOverlapAnalysis, SemanticConflictAnalysis]] = None
) -> List[SkillRelationship]:
    """
    Builds the SkillGraph composite relationships. Consolidates multiple shared tools,
    permissions, and endpoints into canonical alphabetical edges.
    Omit 'unrelated' pairs from the visible edges list.
    """
    if pair_analyses is None:
        pair_analyses = {}
        
    relationships: List[SkillRelationship] = []
    skill_ids = sorted(list(skills_map.keys()))
    
    # Iterate over all unique pairs exactly once
    for i in range(len(skill_ids)):
        for j in range(i + 1, len(skill_ids)):
            id_a = skill_ids[i]
            id_b = skill_ids[j]
            
            # Ensure stable order (id_a < id_b)
            stable_id = f"{id_a}:{id_b}"
            
            skill_a = skills_map[id_a]
            skill_b = skills_map[id_b]
            
            rel_types = []
            
            # 1. Deterministic shared tools
            shared_tools = sorted(list(set(skill_a.allowed_tools) & set(skill_b.allowed_tools)))
            if shared_tools:
                rel_types.append("shared_tools")
                
            # 2. Deterministic shared permissions
            perms_a = {clean_permission(p) for p in skill_a.required_permissions}
            perms_b = {clean_permission(p) for p in skill_b.required_permissions}
            shared_perms = sorted(list(perms_a & perms_b))
            if shared_perms:
                rel_types.append("shared_permissions")
                
            # 3. Deterministic shared endpoints
            ends_a = {clean_endpoint(e) for e in skill_a.trusted_endpoints}
            ends_b = {clean_endpoint(e) for e in skill_b.trusted_endpoints}
            shared_endpoints = sorted(list(ends_a & ends_b))
            if shared_endpoints:
                rel_types.append("shared_endpoints")
                
            # 4. Semantic overlap and conflict components
            overlap = SemanticOverlapAnalysis()
            conflict = SemanticConflictAnalysis()
            
            if stable_id in pair_analyses:
                overlap, conflict = pair_analyses[stable_id]
                
            if overlap.overlap_class != "unrelated":
                rel_types.append("semantic_overlap")
            if conflict.conflict_types:
                rel_types.append("instruction_conflict")
                
            # Compute advisory level: review if any high confidence findings, otherwise informational
            advisory = "informational"
            # High-confidence overlap (review) or high-confidence conflict
            if (overlap.overlap_class != "unrelated" and overlap.confidence_label == "high") or \
               (conflict.conflict_types and conflict.confidence_label == "high"):
                advisory = "review"
                
            # Check edge omission rule:
            # If the pair is unrelated and has no other relationship types, skip adding to compatibility_graph
            if overlap.overlap_class == "unrelated" and not rel_types:
                continue
                
            relationship = SkillRelationship(
                stable_relationship_id=stable_id,
                skill_a_id=id_a,
                skill_b_id=id_b,
                relationship_types=rel_types,
                overlap_analysis=overlap,
                conflict_analysis=conflict,
                shared_tools=shared_tools,
                shared_permissions=shared_perms,
                shared_endpoints=shared_endpoints,
                dependencies=[],
                advisory_level=advisory
            )
            relationships.append(relationship)
            
    return relationships
