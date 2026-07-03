import os
import re
import json
import uuid
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Dict, Tuple, Optional, Any, Union
from pydantic import BaseModel

from app.config import get_genai_client, GEMINI_MODEL
from app.core.models import (
    SkillMetadata,
    EvidenceItem,
    SemanticFinding,
    SemanticOverlapAnalysis,
    SemanticConflictAnalysis
)
from app.core.provider_runtime import ProviderCallBudget, init_genai_client, execute_gemini_request

# Constants for caching and versioning
SEMANTIC_PAIR_VERSION = "v1"
PURPOSE_PERMISSION_VERSION = "v1"

class MissingApiKeyError(Exception):
    """Raised when the Gemini API key is missing."""
    pass

# In-memory caches to avoid redundant API calls
_pair_cache: Dict[str, Tuple[SemanticOverlapAnalysis, SemanticConflictAnalysis]] = {}
_node_cache: Dict[str, Optional[SemanticFinding]] = {}

# Global call counter to track actual model invocations
call_counter = {
    "api_calls": 0,
    "cache_hits": 0,
    "skipped_limit": 0
}

def privacy_scrub(text: str) -> str:
    """
    Strengthens the Gemini privacy boundary.
    - Redacts credentials/secrets and replaces with [REDACTED].
    - Strips URL paths/queries, keeping domains only.
    """
    if not text:
        return ""
    # Redact secret patterns
    text = re.sub(
        r'(?i)(api_key|secret|password|passwd|token|credential|pwd|private_key|aws_key)\s*[:=]\s*[\'"]?([a-zA-Z0-9\-_\.\~]{8,120})[\'"]?',
        r'\1: [REDACTED]',
        text
    )
    # Strip URLs to domain names only
    def repl_url(match):
        return match.group(1)
    text = re.sub(r'https?://([a-zA-Z0-9\.\-_]+)(?:/[^?\s]*)?(?:\?[^\s]*)?', repl_url, text)
    return text

def calculate_jaccard(set_a: set, set_b: set) -> float:
    if not set_a and not set_b:
        return 0.0
    return len(set_a & set_b) / len(set_a | set_b)

class CandidatePairFilter:
    """
    Local low-cost candidate filtering using shared tools, permissions,
    endpoints, description similarity, and technical domain keywords.
    """
    @staticmethod
    def get_words(text: str) -> set:
        if not text:
            return set()
        return set(re.findall(r'\b\w{3,}\b', text.lower()))

    @classmethod
    def calculate_score(cls, skill_a: SkillMetadata, skill_b: SkillMetadata) -> float:
        # Description and instruction words
        desc_a = cls.get_words(skill_a.description)
        desc_b = cls.get_words(skill_b.description)
        desc_jaccard = calculate_jaccard(desc_a, desc_b)

        inst_a = cls.get_words(skill_a.instructions)
        inst_b = cls.get_words(skill_b.instructions)
        inst_jaccard = calculate_jaccard(inst_a, inst_b)

        # Shared tools
        shared_tools = set(skill_a.allowed_tools) & set(skill_b.allowed_tools)

        # Shared permissions
        def clean_perm(p):
            if isinstance(p, dict):
                return str(sorted(p.items()))
            return str(p)
        perms_a = {clean_perm(p) for p in skill_a.required_permissions}
        perms_b = {clean_perm(p) for p in skill_b.required_permissions}
        shared_perms = perms_a & perms_b

        # Shared endpoints (extracted domains)
        def clean_endpoint(e):
            e = e.lower().strip()
            e = re.sub(r'^https?://', '', e)
            return e.split('/')[0].split('?')[0]
        ends_a = {clean_endpoint(e) for e in skill_a.trusted_endpoints}
        ends_b = {clean_endpoint(e) for e in skill_b.trusted_endpoints}
        shared_endpoints = ends_a & ends_b

        # Keywords overlap
        tech_keywords = {"review", "deploy", "sql", "python", "fix", "summarise", "email", "audit", "write", "read"}
        kw_a = {w for w in desc_a if w in tech_keywords}
        kw_b = {w for w in desc_b if w in tech_keywords}
        shared_keywords = kw_a & kw_b

        # Candidate priority score formula (not a security risk score)
        score = (
            (0.25 * len(shared_tools)) +
            (0.25 * len(shared_perms)) +
            (0.25 * len(shared_endpoints)) +
            (0.1 * len(shared_keywords)) +
            (0.5 * desc_jaccard) +
            (0.5 * inst_jaccard)
        )
        return float(score)

    @classmethod
    def is_candidate(cls, skill_a: SkillMetadata, skill_b: SkillMetadata) -> Tuple[bool, float]:
        score = cls.calculate_score(skill_a, skill_b)

        # Check explicit shared attributes first
        shared_tools = set(skill_a.allowed_tools) & set(skill_b.allowed_tools)
        def clean_perm(p):
            if isinstance(p, dict):
                return str(sorted(p.items()))
            return str(p)
        perms_a = {clean_perm(p) for p in skill_a.required_permissions}
        perms_b = {clean_perm(p) for p in skill_b.required_permissions}
        shared_perms = perms_a & perms_b

        has_shared = bool(shared_tools or shared_perms)

        # Candidate threshold: score >= 0.20 or any shared tools/permissions
        return (score >= 0.20 or has_shared), score


class GeminiSemanticScanner:
    """
    Scanner coordinating Gemini LLM analysis. Checks for node-level purpose-permission
    mismatches and pairwise instruction overlaps/conflicts.
    This handles production execution ONLY. Mocks/fakes are isolated under tests/.
    """
    def __init__(self):
        self._client = None
        self._prompts_dir = Path(__file__).resolve().parent.parent / "prompts"

    def get_client(self):
        if self._client is None:
            self._client = get_genai_client()
        return self._client

    def _load_prompt(self, file_name: str) -> str:
        prompt_path = self._prompts_dir / file_name
        if prompt_path.exists():
            with open(prompt_path, 'r', encoding='utf-8') as f:
                return f.read()
        return ""

    def analyze_pair(
        self, skill_a: SkillMetadata, skill_b: SkillMetadata, limit_reached: bool = False, budget: Optional[ProviderCallBudget] = None
    ) -> Tuple[SemanticOverlapAnalysis, SemanticConflictAnalysis]:
        if not os.environ.get("GEMINI_API_KEY"):
            raise MissingApiKeyError("GEMINI_API_KEY environment variable is missing")

        if budget is None:
            from app.config import SKILLSHIELD_MAX_PROVIDER_CALLS
            budget = ProviderCallBudget(limit=SKILLSHIELD_MAX_PROVIDER_CALLS)

        # Alphabetize IDs for canonical cache check
        id_a, id_b = sorted([skill_a.skill_id, skill_b.skill_id])

        # Build prompt-traceable cache key
        norm_a = privacy_scrub(f"{skill_a.description}\n{skill_a.instructions}")
        norm_b = privacy_scrub(f"{skill_b.description}\n{skill_b.instructions}")
        cache_key_source = f"{norm_a}|{norm_b}|{GEMINI_MODEL}|{SEMANTIC_PAIR_VERSION}"
        cache_key = hashlib.sha256(cache_key_source.encode('utf-8')).hexdigest()

        if cache_key in _pair_cache:
            call_counter["cache_hits"] += 1
            overlap, conflict = _pair_cache[cache_key]
            # Copy and set status to cached
            overlap_c = overlap.model_copy(update={"analysis_status": "cached"})
            conflict_c = conflict.model_copy(update={"analysis_status": "cached"})
            return overlap_c, conflict_c

        if limit_reached:
            call_counter["skipped_limit"] += 1
            return (
                SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="skipped_call_limit"),
                SemanticConflictAnalysis(conflict_types=[], analysis_status="skipped_call_limit")
            )

        # Lazy init API client
        try:
            client = self.get_client()
            if client is None:
                raise ValueError("GenAI API client unavailable")
        except Exception:
            return (
                SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="unavailable"),
                SemanticConflictAnalysis(conflict_types=[], analysis_status="unavailable")
            )

        # Live Gemini call execution
        prompt_template = self._load_prompt("semantic_pair_v1.md")

        # Hydrate prompt with scrubbed parameters
        prompt = prompt_template.replace("{{ skill_a.skill_id }}", skill_a.skill_id)
        prompt = prompt.replace("{{ skill_a.name }}", privacy_scrub(skill_a.name))
        prompt = prompt.replace("{{ skill_a.description }}", norm_a)
        prompt = prompt.replace("{{ skill_a.allowed_tools }}", str(skill_a.allowed_tools))
        prompt = prompt.replace("{{ skill_a.required_permissions }}", privacy_scrub(str(skill_a.required_permissions)))
        prompt = prompt.replace("{{ skill_a.trusted_endpoints }}", privacy_scrub(str(skill_a.trusted_endpoints)))
        prompt = prompt.replace("{{ skill_a.instructions }}", norm_a)

        prompt = prompt.replace("{{ skill_b.skill_id }}", skill_b.skill_id)
        prompt = prompt.replace("{{ skill_b.name }}", privacy_scrub(skill_b.name))
        prompt = prompt.replace("{{ skill_b.description }}", norm_b)
        prompt = prompt.replace("{{ skill_b.allowed_tools }}", str(skill_b.allowed_tools))
        prompt = prompt.replace("{{ skill_b.required_permissions }}", privacy_scrub(str(skill_b.required_permissions)))
        prompt = prompt.replace("{{ skill_b.trusted_endpoints }}", privacy_scrub(str(skill_b.trusted_endpoints)))
        prompt = prompt.replace("{{ skill_b.instructions }}", norm_b)

        raw_res = ""
        parsed_json = {}

        # First generate attempt
        try:
            call_counter["api_calls"] += 1
            raw_res = execute_gemini_request(client, GEMINI_MODEL, prompt, budget, operation="pair_analysis")
            if budget:
                with budget._lock:
                    budget.completed_ops += 1
        except RuntimeError as e:
            status_str = "failed"
            if str(e) == "budget_exhausted":
                status_str = "budget_exhausted"
            elif str(e) == "timeout":
                status_str = "timeout"
            return (
                SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status=status_str),
                SemanticConflictAnalysis(conflict_types=[], analysis_status=status_str)
            )
        except Exception:
            return (
                SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="failed"),
                SemanticConflictAnalysis(conflict_types=[], analysis_status="failed")
            )

        # Try to parse
        clean_text = raw_res.strip()
        if clean_text.startswith("```"):
            clean_text = re.sub(r'^```(?:json)?\n', '', clean_text)
            clean_text = re.sub(r'\n```$', '', clean_text)

        try:
            parsed_json = json.loads(clean_text)
        except Exception:
            # First response is malformed JSON -> attempt at most 1 repair
            repair_prompt = f"{prompt}\n\nERROR: Your previous output was invalid JSON:\n{raw_res}\nFormat EXACTLY as valid JSON."
            try:
                call_counter["api_calls"] += 1
                raw_res = execute_gemini_request(client, GEMINI_MODEL, repair_prompt, budget, operation="repair")
                if budget:
                    with budget._lock:
                        budget.completed_ops += 1
            except RuntimeError as e:
                status_str = "failed"
                if str(e) == "budget_exhausted":
                    status_str = "budget_exhausted"
                elif str(e) == "timeout":
                    status_str = "timeout"
                return (
                    SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status=status_str),
                    SemanticConflictAnalysis(conflict_types=[], analysis_status=status_str)
                )
            except Exception:
                return (
                    SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="failed"),
                    SemanticConflictAnalysis(conflict_types=[], analysis_status="failed")
                )

            clean_text = raw_res.strip()
            if clean_text.startswith("```"):
                clean_text = re.sub(r'^```(?:json)?\n', '', clean_text)
                clean_text = re.sub(r'\n```$', '', clean_text)
            try:
                parsed_json = json.loads(clean_text)
            except Exception:
                return (
                    SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="failed"),
                    SemanticConflictAnalysis(conflict_types=[], analysis_status="failed")
                )

        try:
            o_data = parsed_json.get("overlap_analysis", {})
            c_data = parsed_json.get("conflict_analysis", {})

            o_score = float(o_data.get("confidence_score", 0.0))
            o_label = "low"
            if o_score >= 0.8:
                o_label = "high"
            elif o_score >= 0.4:
                o_label = "medium"

            c_score = float(c_data.get("confidence_score", 0.0))
            c_label = "low"
            if c_score >= 0.8:
                c_label = "high"
            elif c_score >= 0.4:
                c_label = "medium"

            overlap = SemanticOverlapAnalysis(
                overlap_class=o_data.get("overlap_class", "unrelated"),
                confidence_score=o_score,
                confidence_label=o_label,
                structured_evidence=[EvidenceItem(**ev) for ev in o_data.get("structured_evidence", [])],
                model_name=GEMINI_MODEL,
                prompt_version=SEMANTIC_PAIR_VERSION,
                analysis_status="completed"
            )

            conflict = SemanticConflictAnalysis(
                conflict_types=c_data.get("conflict_types", []),
                confidence_score=c_score,
                confidence_label=c_label,
                structured_evidence=[EvidenceItem(**ev) for ev in c_data.get("structured_evidence", [])],
                model_name=GEMINI_MODEL,
                prompt_version=SEMANTIC_PAIR_VERSION,
                analysis_status="completed"
            )
            _pair_cache[cache_key] = (overlap, conflict)
            return overlap, conflict
        except Exception:
            return (
                SemanticOverlapAnalysis(overlap_class="unrelated", analysis_status="failed"),
                SemanticConflictAnalysis(conflict_types=[], analysis_status="failed")
            )

    def analyze_node_mismatch(self, skill: SkillMetadata, limit_reached: bool = False, budget: Optional[ProviderCallBudget] = None) -> Optional[SemanticFinding]:
        if not os.environ.get("GEMINI_API_KEY"):
            raise MissingApiKeyError("GEMINI_API_KEY environment variable is missing")

        if budget is None:
            from app.config import SKILLSHIELD_MAX_PROVIDER_CALLS
            budget = ProviderCallBudget(limit=SKILLSHIELD_MAX_PROVIDER_CALLS)

        # Cache check
        norm_s = privacy_scrub(f"{skill.description}\n{skill.instructions}")
        cache_key_source = f"{norm_s}|{GEMINI_MODEL}|{PURPOSE_PERMISSION_VERSION}"
        cache_key = hashlib.sha256(cache_key_source.encode('utf-8')).hexdigest()

        if cache_key in _node_cache:
            call_counter["cache_hits"] += 1
            cached_res = _node_cache[cache_key]
            if cached_res:
                return cached_res.model_copy(update={"analysis_status": "cached"})
            return None

        if limit_reached:
            call_counter["skipped_limit"] += 1
            return None

        # Lazy init API client
        try:
            client = self.get_client()
            if client is None:
                raise ValueError("GenAI client offline")
        except Exception:
            raise RuntimeError("Gemini Client Offline")

        prompt_template = self._load_prompt("purpose_permission_v1.md")

        prompt = prompt_template.replace("{{ skill.skill_id }}", skill.skill_id)
        prompt = prompt.replace("{{ skill.name }}", privacy_scrub(skill.name))
        prompt = prompt.replace("{{ skill.description }}", norm_s)
        prompt = prompt.replace("{{ skill.allowed_tools }}", str(skill.allowed_tools))
        prompt = prompt.replace("{{ skill.required_permissions }}", privacy_scrub(str(skill.required_permissions)))
        prompt = prompt.replace("{{ skill.trusted_endpoints }}", privacy_scrub(str(skill.trusted_endpoints)))
        prompt = prompt.replace("{{ skill.instructions }}", norm_s)

        raw_res = ""
        parsed_json = {}

        # First generate attempt
        try:
            call_counter["api_calls"] += 1
            raw_res = execute_gemini_request(client, GEMINI_MODEL, prompt, budget, operation="node_mismatch")
            if budget:
                with budget._lock:
                    budget.completed_ops += 1
        except RuntimeError as e:
            raise e
        except Exception:
            raise RuntimeError("Gemini generate call failed or timed out")

        # Try to parse
        clean_text = raw_res.strip()
        if clean_text.startswith("```"):
            clean_text = re.sub(r'^```(?:json)?\n', '', clean_text)
            clean_text = re.sub(r'\n```$', '', clean_text)

        try:
            parsed_json = json.loads(clean_text)
        except Exception:
            # First response is malformed JSON -> attempt at most 1 repair
            repair_prompt = f"{prompt}\n\nERROR: Previous output was invalid JSON:\n{raw_res}\nFormat EXACTLY as valid JSON."
            try:
                call_counter["api_calls"] += 1
                raw_res = execute_gemini_request(client, GEMINI_MODEL, repair_prompt, budget, operation="repair")
                if budget:
                    with budget._lock:
                        budget.completed_ops += 1
            except RuntimeError as e:
                raise e
            except Exception:
                raise RuntimeError("Gemini repair call failed or timed out")

            clean_text = raw_res.strip()
            if clean_text.startswith("```"):
                clean_text = re.sub(r'^```(?:json)?\n', '', clean_text)
                clean_text = re.sub(r'\n```$', '', clean_text)
            try:
                parsed_json = json.loads(clean_text)
            except Exception:
                raise RuntimeError("Gemini repair parsing failed")

        try:
            if not parsed_json.get("has_mismatch"):
                _node_cache[cache_key] = None
                return None

            score = float(parsed_json.get("confidence_score", 0.0))
            label = "low"
            if score >= 0.8:
                label = "high"
            elif score >= 0.4:
                label = "medium"

            hash_in = f"{skill.skill_id}|{skill.description}".encode('utf-8')
            payload_hash = hashlib.sha256(hash_in).hexdigest()

            finding = SemanticFinding(
                finding_id=str(uuid.uuid4()),
                skill_id=skill.skill_id,
                rule_id=parsed_json.get("rule_id"),
                confidence_score=score,
                confidence_label=label,
                structured_evidence=[EvidenceItem(**ev) for ev in parsed_json.get("structured_evidence", [])],
                explanation=parsed_json.get("explanation", ""),
                remediation=parsed_json.get("remediation", ""),
                model_name=GEMINI_MODEL,
                prompt_version=PURPOSE_PERMISSION_VERSION,
                payload_hash=payload_hash,
                advisory_level="review",
                analysis_timestamp=datetime.now(timezone.utc),
                analysis_status="completed"
            )
            _node_cache[cache_key] = finding
            return finding
        except Exception as ex:
            raise RuntimeError(f"Unexpected parsing mapping error: {ex}")
