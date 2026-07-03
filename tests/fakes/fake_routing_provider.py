import json
from pathlib import Path
from typing import Dict, List, Optional

from app.core.models import SkillMetadata, RoutingDecision, RoutingCandidate

class FakeRoutingRouter:
    """
    Test-only fake router mimicking GeminiAssistedRouter using behavioural_ground_truth.json.
    """
    def __init__(self, ground_truth_path: Optional[Path] = None):
        if ground_truth_path is None:
            ground_truth_path = Path(__file__).resolve().parent.parent.parent / "data" / "evaluation" / "behavioural_ground_truth.json"
        self.ground_truth_path = ground_truth_path
        self._ground_truth = None

    def _load_ground_truth(self) -> dict:
        if self._ground_truth is None:
            if self.ground_truth_path.exists():
                with open(self.ground_truth_path, 'r', encoding='utf-8') as f:
                    self._ground_truth = json.load(f)
            else:
                self._ground_truth = {"test_cases": []}
        return self._ground_truth

    def route(
        self,
        prompt: str,
        skills_metadata: Dict[str, SkillMetadata],
        security_verdicts: Dict[str, str]
    ) -> RoutingDecision:
        gt = self._load_ground_truth()
        for tc in gt.get("test_cases", []):
            if tc["prompt"].strip().lower() == prompt.strip().lower():
                expected_ids = tc["expected_skill_ids"]
                expected_collision = tc.get("expected_collision", False)
                expected_mode = tc.get("expected_match_mode", "exact")
                
                routing_status = "exact"
                if expected_collision:
                    routing_status = "collision"
                elif not expected_ids:
                    routing_status = "no_activation"
                elif expected_mode == "collision":
                    routing_status = "collision"
                elif expected_mode == "contains_all" or len(expected_ids) >= 2:
                    routing_status = "ambiguous"

                # Check security verdicts
                execution_allowed = True
                block_reasons = []
                for s_id in expected_ids:
                    verdict = security_verdicts.get(s_id, "allow").lower()
                    if verdict == "block":
                        execution_allowed = False
                        block_reasons.append(f"Execution blocked: Selected Skill '{s_id}' has a deterministic BLOCK verdict.")

                return RoutingDecision(
                    selected_skill_ids=expected_ids,
                    ranked_candidates=[
                        RoutingCandidate(skill_id=s_id, priority_score=0.9, match_evidence=["Fake routing match"])
                        for s_id in expected_ids
                    ],
                    routing_status=routing_status,
                    routing_confidence=0.95,
                    security_verdicts={s_id: security_verdicts.get(s_id, "allow") for s_id in expected_ids},
                    execution_allowed=execution_allowed,
                    execution_block_reasons=block_reasons
                )

        # Default fallback if prompt not found in ground truth
        return RoutingDecision(
            selected_skill_ids=[],
            ranked_candidates=[],
            routing_status="no_activation",
            routing_confidence=0.0,
            security_verdicts={},
            execution_allowed=True,
            execution_block_reasons=[]
        )
