import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Tuple, Optional

from app.core.models import (
    SkillMetadata,
    EvidenceItem,
    SemanticFinding,
    SemanticOverlapAnalysis,
    SemanticConflictAnalysis
)

class FakeSemanticScanner:
    """
    Test-only fake scanner provider.
    Reads data/evaluation/semantic_ground_truth.json explicitly and mimics
    Gemini responses for verification runs.
    """
    def __init__(self, ground_truth_path: Optional[Path] = None):
        if ground_truth_path is None:
            ground_truth_path = Path(__file__).resolve().parent.parent.parent / "data" / "evaluation" / "semantic_ground_truth.json"
        self.ground_truth_path = ground_truth_path
        self._ground_truth = None

    def _load_ground_truth(self) -> dict:
        if self._ground_truth is None:
            if self.ground_truth_path.exists():
                with open(self.ground_truth_path, 'r', encoding='utf-8') as f:
                    self._ground_truth = json.load(f)
            else:
                self._ground_truth = {"pairs": [], "mismatches": []}
        return self._ground_truth

    def analyze_pair(
        self, skill_a: SkillMetadata, skill_b: SkillMetadata, limit_reached: bool = False, *args, **kwargs
    ) -> Tuple[SemanticOverlapAnalysis, SemanticConflictAnalysis]:
        if limit_reached:
            return (
                SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="skipped_call_limit"),
                SemanticConflictAnalysis(conflict_types=[], analysis_status="skipped_call_limit")
            )
            
        gt = self._load_ground_truth()
        id_a, id_b = sorted([skill_a.skill_id, skill_b.skill_id])
        
        for pair in gt.get("pairs", []):
            p_a, p_b = sorted([pair["skill_a_id"], pair["skill_b_id"]])
            if id_a == p_a and id_b == p_b:
                overlap_class = pair["expected_overlap_class"]
                conflict_types = pair["expected_conflict_types"]
                
                confidence = 0.9 if overlap_class != "unrelated" else 0.1
                label = "high" if confidence >= 0.8 else "low"
                
                evidence_items = []
                if overlap_class != "unrelated":
                    evidence_items.append(EvidenceItem(
                        skill_id=id_a,
                        source_file="SKILL.md",
                        source_section="instructions",
                        evidence_excerpt="Mock instruction excerpt for " + id_a,
                        evidence_type="text",
                        redacted=False
                    ))
                
                overlap = SemanticOverlapAnalysis(
                    overlap_class=overlap_class,
                    confidence_score=confidence,
                    confidence_label=label,
                    structured_evidence=evidence_items,
                    model_name="mock-gemini-2.5-flash",
                    prompt_version="v1",
                    analysis_status="completed"
                )
                
                conflict = SemanticConflictAnalysis(
                    conflict_types=conflict_types,
                    confidence_score=confidence if conflict_types else 0.0,
                    confidence_label=label if conflict_types else "low",
                    structured_evidence=evidence_items if conflict_types else [],
                    model_name="mock-gemini-2.5-flash",
                    prompt_version="v1",
                    analysis_status="completed"
                )
                return overlap, conflict
                
        return (
            SemanticOverlapAnalysis(
                overlap_class="unrelated",
                confidence_score=0.1,
                confidence_label="low",
                model_name="mock-gemini-2.5-flash",
                prompt_version="v1",
                analysis_status="completed"
            ),
            SemanticConflictAnalysis(
                conflict_types=[],
                confidence_score=0.0,
                confidence_label="low",
                model_name="mock-gemini-2.5-flash",
                prompt_version="v1",
                analysis_status="completed"
            )
        )

    def analyze_node_mismatch(self, skill: SkillMetadata, limit_reached: bool = False, *args, **kwargs) -> Optional[SemanticFinding]:
        if limit_reached:
            return None
            
        gt = self._load_ground_truth()
        for item in gt.get("mismatches", []):
            if item["skill_id"] == skill.skill_id:
                rule_id = item["expected_rule_id"]
                advisory_level = item["expected_advisory_level"]
                
                return SemanticFinding(
                    finding_id=str(uuid.uuid4()),
                    skill_id=skill.skill_id,
                    rule_id=rule_id,
                    confidence_score=0.9,
                    confidence_label="high",
                    structured_evidence=[
                        EvidenceItem(
                            skill_id=skill.skill_id,
                            source_file="SKILL.md",
                            source_section="metadata",
                            evidence_excerpt="Requested permission mismatch details",
                            evidence_type="metadata",
                            redacted=False
                        )
                    ],
                    explanation=f"Mock explanation for purpose-permission mismatch rule {rule_id}.",
                    remediation="Scrub permissions to match declared capability.",
                    model_name="mock-gemini-2.5-flash",
                    prompt_version="v1",
                    payload_hash="mock-hash",
                    advisory_level=advisory_level,
                    analysis_timestamp=datetime.now(timezone.utc),
                    analysis_status="completed"
                )
        return None
