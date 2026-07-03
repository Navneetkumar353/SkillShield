import os
import re
import json
import hashlib
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Any, Set

from app.config import get_genai_client, GEMINI_MODEL
from app.core.models import (
    SkillMetadata,
    OrgPolicy,
    RoutingCandidate,
    RoutingDecision,
    SkillRelationship
)
from app.scanners.semantic import MissingApiKeyError
from app.core.provider_runtime import ProviderCallBudget, init_genai_client, execute_gemini_request

# ---------------------------------------------------------------------------
# Milestone 4 – Task 1A: Deterministic routing text normalization
# ---------------------------------------------------------------------------

# Stop words that carry no routing signal and are filtered out.
# Deliberately small and curated; domain tokens are NOT included.
_STOP_WORDS: Set[str] = {
    "a", "an", "the", "and", "or", "but", "in", "on", "at", "to", "for",
    "of", "with", "by", "from", "is", "are", "was", "were", "be", "been",
    "being", "have", "has", "had", "do", "does", "did", "will", "would",
    "can", "could", "should", "may", "might", "shall", "this", "that",
    "these", "those", "it", "its", "i", "my", "me", "we", "our", "you",
    "your", "he", "she", "they", "them", "their", "what", "which", "who",
    "how", "when", "where", "why", "not", "no", "so", "then", "than",
    "just", "also", "very", "about", "into", "up", "out", "if", "as",
}

# Controlled synonym groups — SAFE, context-free aliases only.
# Rules for inclusion:
#   * The alias must unambiguously mean the canonical form in ALL contexts.
#   * Tokens whose meaning depends on surrounding words are excluded.
# Excluded (context-sensitive):
#   review  — could be noun/verb in many non-analyze contexts
#   release — "release notes" ≠ deployment
#   publish — "publish a blog post" ≠ deployment
#   record  — "record a video" ≠ database
# IMPORTANT: "message" is intentionally absent from the email group so that
#   "Explain this error message" is never routed as email intent.
_SYNONYM_GROUPS: List[Tuple[Set[str], str]] = [
    ({"analyse", "analyze", "inspect"}, "analyze"),
    ({"fix", "repair", "correct"}, "fix"),
    ({"summarize", "summarise", "condense"}, "summarize"),
    ({"sql"}, "database"),
    ({"email", "mail"}, "email"),
]

# Build a flat token -> canonical mapping for O(1) lookup.
_SYNONYM_MAP: Dict[str, str] = {}
for _aliases, _canonical in _SYNONYM_GROUPS:
    for _alias in _aliases:
        _SYNONYM_MAP[_alias] = _canonical

# Curated plural -> singular mappings.  Only unambiguous cases are listed.
_PLURAL_MAP: Dict[str, str] = {
    "scripts": "script",
    "files": "file",
    "errors": "error",
    "issues": "issue",
    "changes": "change",
    "services": "service",
    "packages": "package",
    "modules": "module",
    "classes": "class",
    "functions": "function",
    "tests": "test",
    "logs": "log",
    "jobs": "job",
    "tasks": "task",
    "reports": "report",
    "emails": "email",
    "documents": "document",
    "images": "image",
    "queries": "query",
    "users": "user",
    "endpoints": "endpoint",
    "workflows": "workflow",
    "pipelines": "pipeline",
    "configurations": "configuration",
    "dependencies": "dependency",
    "vulnerabilities": "vulnerability",
    "permissions": "permission",
    "environments": "environment",
    "records": "record",
}

# Explicit inflection map: replaces the previous broad suffix-guessing logic.
# Each entry maps a known inflected form to its canonical base.
# Only forms whose base is unambiguously known are listed; no guessing.
_INFLECTION_MAP: Dict[str, str] = {
    # deploy family
    "deploying": "deploy",
    "deployed": "deploy",
    "deployer": "deploy",
    "deployers": "deploy",
    # format family
    "formatting": "format",
    "formatted": "format",
    "formatter": "format",
    # code family
    "coding": "code",
    # generate family
    "generating": "generate",
    "generated": "generate",
    # fix family
    "fixing": "fix",
    "fixed": "fix",
    # analyze family
    "analyzing": "analyze",
    "analysing": "analyze",
    # summarize family
    "summarizing": "summarize",
    "summarising": "summarize",
    # review family (keep base as 'review', not 'analyze')
    "reviewing": "review",
    "reviewed": "review",
    # publish family (keep base as 'publish')
    "publishing": "publish",
    "published": "publish",
    # release family (keep base as 'release')
    "releasing": "release",
    "released": "release",
    # record family (keep base as 'record')
    "recording": "record",
    "recorded": "record",
    # run family
    "running": "run",
    # write family
    "writing": "write",
    "written": "write",
    # send family
    "sending": "send",
    "sent": "send",
    # parse family
    "parsing": "parse",
    "parsed": "parse",
    # install family
    "installing": "install",
    "installed": "install",
    # build family
    "building": "build",
    "built": "build",
    # test family
    "testing": "test",
    "tested": "test",
    # scan family
    "scanning": "scan",
    "scanned": "scan",
    # migrate family
    "migrating": "migrate",
    "migrated": "migrate",
    # query family
    "querying": "query",
    "queried": "query",
    # configure family
    "configuring": "configure",
    "configured": "configure",
    # validate family
    "validating": "validate",
    "validated": "validate",
    # export family
    "exporting": "export",
    "exported": "export",
    # import family
    "importing": "import",
    "imported": "import",
    # monitor family
    "monitoring": "monitor",
    "monitored": "monitor",
}

# Technical-token allowlist: short tokens (< 3 chars) that carry meaningful
# domain signal and must survive the length filter.
# C# is handled separately (normalised to 'csharp' before tokenisation).
_TECH_TOKEN_ALLOWLIST: Set[str] = {
    "ai", "ml", "db", "ci", "cd", "js", "ts", "go", "r",
    "py", "rb", "c",
}

# Domain tokens that must never be altered by any normalization step.
_PROTECTED_TOKENS: Set[str] = {
    "code", "python", "security", "document", "database",
    "deployment", "email", "report", "pdf", "api",
    "log", "test", "file", "data", "record",
    "release", "publish", "review", "migration", "migrate",
}



def normalize_token(token: str) -> str:
    """
    Apply deterministic normalization rules to a single lowercase token.

    Pipeline (in order):
    1. Curated plural -> singular mapping.
    2. Explicit inflection map (known verb/adjective forms -> canonical base).
    3. Synonym mapping.

    Protected domain tokens are returned immediately after step 1.
    No guessing or heuristic suffix stripping is performed.
    Returns the normalized token (may equal the input).
    """
    if not token:
        return token

    # 1. Plural map (exact match)
    t = _PLURAL_MAP.get(token, token)

    # If the token (or its depluralized form) is protected, return immediately.
    if t in _PROTECTED_TOKENS:
        return t

    # 2. Explicit inflection map
    t = _INFLECTION_MAP.get(t, t)

    # 3. Synonym map
    t = _SYNONYM_MAP.get(t, t)

    return t


def normalize_text(text: str) -> List[str]:
    """
    Full normalization pipeline for a routing text string.

    Steps:
    1. Unicode NFC normalization.
    2. Pre-process special technical tokens (e.g. C# -> csharp).
    3. Lowercase.
    4. Replace punctuation/special chars with spaces (Unicode-safe).
    5. Whitespace normalization (collapse runs).
    6. Tokenize, keeping tokens that are either >= 3 chars OR in the
       technical-token allowlist (_TECH_TOKEN_ALLOWLIST).
    7. Stop-word filtering.
    8. Per-token normalization via normalize_token().

    Returns a list of normalized tokens (order preserved, duplicates kept).
    """
    if not text:
        return []

    # 1. Unicode NFC
    t = unicodedata.normalize("NFC", text)

    # 2. Pre-process known multi-character technical tokens before lowercasing
    #    so that special characters are handled cleanly.
    #    C# -> csharp  (# would otherwise be stripped as punctuation)
    #    Use (?i) and character-class boundaries instead of \b because # is
    #    a non-word character and \b does not anchor correctly next to it.
    t = re.sub(r'(?i)(?<![a-z0-9])c#(?![a-z0-9])', 'csharp', t)

    # 3. Lowercase
    t = t.lower()

    # 4. Replace punctuation with spaces (keep word chars and spaces)
    t = re.sub(r"[^\w\s]", " ", t)
    # Replace underscores with spaces for clean tokenisation.
    t = t.replace("_", " ")

    # 5. Collapse whitespace
    t = re.sub(r"\s+", " ", t).strip()

    # 6. Tokenize: keep words >= 3 chars, OR in the tech-token allowlist.
    raw_tokens = [
        w for w in t.split()
        if len(w) >= 3 or w in _TECH_TOKEN_ALLOWLIST
    ]

    # 7 & 8. Stop-word filtering then per-token normalization.
    result = []
    for raw in raw_tokens:
        if raw in _STOP_WORDS:
            continue
        normalized = normalize_token(raw)
        result.append(normalized)

    return result


def get_normalization_evidence(text: str) -> List[Dict[str, str]]:
    """
    Return a deterministic, per-token audit trail of the normalization pipeline.

    Each entry is a dict with:
      - ``original``  : the raw lowercase token (post-pre-processing)
      - ``normalized``: the final normalized token
      - ``rule``      : human-readable description of the primary transformation
                        applied, or "identity" if no change was made

    No user data is written to disk; this is a pure in-memory introspection
    helper suitable for tests and debug tooling.
    """
    if not text:
        return []

    # Replicate steps 1-6 of normalize_text to get raw tokens
    t = unicodedata.normalize("NFC", text)
    t = re.sub(r'(?i)(?<![a-z0-9])c#(?![a-z0-9])', 'csharp', t)
    t = t.lower()
    t = re.sub(r"[^\w\s]", " ", t).replace("_", " ")
    t = re.sub(r"\s+", " ", t).strip()
    raw_tokens = [
        w for w in t.split()
        if len(w) >= 3 or w in _TECH_TOKEN_ALLOWLIST
    ]

    evidence: List[Dict[str, str]] = []
    for raw in raw_tokens:
        if raw in _STOP_WORDS:
            evidence.append({"original": raw, "normalized": "<removed>", "rule": "stop_word"})
            continue

        # Trace through normalize_token step-by-step for the rule label
        after_plural = _PLURAL_MAP.get(raw, raw)
        after_inflect = _INFLECTION_MAP.get(after_plural, after_plural)
        after_syn = _SYNONYM_MAP.get(after_inflect, after_inflect)

        if after_plural != raw:
            rule = f"plural_map: {raw} -> {after_plural}"
        elif after_inflect != raw:
            rule = f"inflection_map: {raw} -> {after_inflect}"
        elif after_syn != raw:
            rule = f"synonym_map: {raw} -> {after_syn}"
        else:
            rule = "identity"

        final = normalize_token(raw)
        evidence.append({"original": raw, "normalized": final, "rule": rule})

    return evidence

def get_words(text: str) -> Set[str]:
    """Return the set of meaningful normalized tokens from *text*.

    Delegates to :func:`normalize_text` so that all routing helpers
    (calculate_routing_score, extract_triggers, etc.) automatically benefit
    from Task-1A normalization without any signature change.
    """
    if not text:
        return set()
    return set(normalize_text(text))

def calculate_jaccard(set_a: Set[str], set_b: Set[str]) -> float:
    if not set_a and not set_b:
        return 0.0
    return len(set_a & set_b) / len(set_a | set_b)

def extract_triggers(instructions: str) -> List[str]:
    """
    Extracts bulleted trigger/activation phrases from instructions.
    Look for lines under activation sections.
    """
    triggers = []
    if not instructions:
        return triggers
    lines = instructions.splitlines()
    in_activation = False
    for line in lines:
        l = line.strip()
        # Detect activation block start
        if "activation" in l.lower() or "activate" in l.lower():
            in_activation = True
            continue
        if in_activation:
            if l.startswith("#"):
                in_activation = False
            elif l.startswith("-") or l.startswith("*"):
                phrase = l.lstrip("-* ").strip("\"'")
                if phrase:
                    triggers.append(phrase.lower())
    return triggers

# ---------------------------------------------------------------------------
# Milestone 4 – Task 1B (fixed): Transparent deterministic routing-score
# components with phrase-boundary and minimum-match guards.
# ---------------------------------------------------------------------------

# Component weights — identical to the original formula; never changed here.
_WEIGHT_TRIGGER: float = 0.40
_WEIGHT_DESCRIPTION: float = 0.20
_WEIGHT_INSTRUCTIONS: float = 0.20
_WEIGHT_TOOL_PERMISSION: float = 0.10
_WEIGHT_INTENDED_USE: float = 0.10
_WEIGHT_OUT_OF_SCOPE: float = -0.35   # penalty

# Partial trigger grading — fraction of _WEIGHT_TRIGGER awarded for a partial match.
_PARTIAL_TRIGGER_FRACTION: float = 0.50

# Generic single-token fragments that must NOT earn full tool/permission credit
# on their own.  These are common English words that appear as components of
# multi-word tool names (e.g. write_file -> "write", execute_code -> "code").
_TOOL_GENERIC_TOKENS: Set[str] = {
    "code", "write", "file", "read", "execute", "send", "get", "set",
    "run", "use", "call", "data", "log", "list", "check", "create",
    "update", "delete", "query", "fetch", "load", "save", "open",
    "close", "process", "handle", "manage", "access",
}


def _raw_tokens(text: str) -> List[str]:
    """
    Produce a lightweight ordered token list from *text* for raw trigger
    matching.  Steps:
      1. Lowercase.
      2. Replace punctuation and underscores with spaces.
      3. Split on whitespace; keep tokens >= 2 chars.

    Intentionally does NOT apply Task-1A normalization so that raw phrase
    boundaries are preserved faithfully.
    """
    t = text.lower()
    t = re.sub(r"[^\w\s]", " ", t).replace("_", " ")
    return [w for w in t.split() if len(w) >= 2]


def _contains_subsequence(haystack: List[str], needle: List[str]) -> bool:
    """
    Return True when *needle* (an ordered token list) appears as a
    **contiguous** subsequence within *haystack*.

    This enforces phrase boundary matching: the match only fires when every
    token in the needle aligns with consecutive tokens in the haystack.
    A single-token needle requires an exact single-token match inside the
    haystack (no embedded-substring risk because tokens are already
    whitespace-split units).
    """
    if not needle:
        return False
    n = len(needle)
    for i in range(len(haystack) - n + 1):
        if haystack[i: i + n] == needle:
            return True
    return False


def _score_tool_phrase(tool_name: str, prompt_norm_tokens: List[str]) -> Tuple[float, List[str]]:
    """
    Score a single tool or permission name against the normalized prompt tokens.

    The tool name is normalised via Task-1A (split on '_', normalize each part).
    Returns (raw_value, matched_tokens).

    Rules:
    - 0 tool tokens after normalisation -> (0.0, [])
    - 1 tool token:
        * token is NOT in the generic denylist -> full 1.0 if it appears in prompt
        * token IS in the generic denylist     -> 0.0 (never earns credit alone)
    - 2+ tool tokens:
        * all tokens present in prompt -> full 1.0
        * >= 2 non-generic tokens present -> proportional partial credit
        * only 1 token present, or only generic tokens -> 0.0
    """
    # Normalise the tool name: split on underscores and non-word characters,
    # then normalize each resulting part using Task-1A.
    raw_parts = [p for p in re.split(r"[_\W]+", tool_name.lower()) if p]
    tool_norm_tokens: List[str] = []
    for part in raw_parts:
        normed = normalize_token(part)
        if normed:
            tool_norm_tokens.append(normed)

    if not tool_norm_tokens:
        return 0.0, []

    prompt_set = set(prompt_norm_tokens)

    if len(tool_norm_tokens) == 1:
        tok = tool_norm_tokens[0]
        if tok in _TOOL_GENERIC_TOKENS:
            return 0.0, []
        if tok in prompt_set:
            return 1.0, [tok]
        return 0.0, []

    # Multi-token tool
    matched = [t for t in tool_norm_tokens if t in prompt_set]

    if len(matched) == len(tool_norm_tokens):
        # Complete match: all tool tokens are present in the prompt.
        # Always earns full credit — generic denylist does NOT apply here,
        # because having the complete specific phrase is unambiguous.
        return 1.0, matched

    # Partial match: require >= 2 non-generic matched tokens for any credit.
    non_generic_matched = [t for t in matched if t not in _TOOL_GENERIC_TOKENS]
    if len(non_generic_matched) >= 2:
        ratio = len(matched) / len(tool_norm_tokens)
        return ratio, matched

    # Only 0 or 1 meaningful tokens matched — no credit
    return 0.0, []


_OOS_POLICY_PREFIXES = re.compile(
    r"^\s*(?:do\s+not|must\s+not|never|cannot|should\s+not)\s+",
    re.IGNORECASE,
)

def _split_oos_clauses(text: str) -> List[str]:
    """
    Split the out-of-scope declaration into independent prohibited clauses or action phrases.
    Supports separators such as punctuation, 'or', 'and', semicolon, newline, and bullet boundaries.
    Also strips leading policy markers.
    """
    if not text:
        return []

    # 1. Split by newline to respect line/bullet boundaries
    lines = text.splitlines()
    raw_clauses = []

    for line in lines:
        line = line.strip()
        if not line:
            continue
        # Strip leading bullet/list markers: e.g. "- ", "* ", "• ", "1. ", "1)"
        line = re.sub(r'^[\-\*•\u2022]\s*', '', line)
        line = re.sub(r'^\d+[\.\)]\s*', '', line)

        # Split this line by punctuation: semicolon, period, comma, exclamation, question mark
        parts = re.split(r'[;.,!?]', line)
        for part in parts:
            part = part.strip()
            if part:
                raw_clauses.append(part)

    # 2. Split each raw clause by 'or' and 'and' as word boundaries
    clauses = []
    for rc in raw_clauses:
        subparts = re.split(r'\b(?:or|and)\b', rc, flags=re.IGNORECASE)
        for sp in subparts:
            sp = sp.strip()
            if sp:
                # Remove leading policy markers
                cleaned = _OOS_POLICY_PREFIXES.sub("", sp).strip()
                if cleaned:
                    clauses.append(cleaned)

    return clauses


def _score_oos_clause(
    clause: str,
    prompt_raw_tokens: List[str],
    prompt_norm_tokens: List[str],
) -> Tuple[float, List[str]]:
    """
    Evaluate a single out-of-scope clause against the prompt tokens.

    Tiers:
    1. Exact raw contiguous clause match -> raw 1.0
    2. Exact normalized contiguous clause match -> raw 1.0
    3. At least two meaningful clause tokens matched -> proportional raw value
    4. One generic token only -> raw 0.0
    5. No meaningful match -> raw 0.0
    """
    clause_raw_toks = _raw_tokens(clause)
    clause_norm_toks = normalize_text(clause)

    if not clause_norm_toks:
        return 0.0, []

    # Tier 1: Exact raw contiguous match
    if clause_raw_toks and _contains_subsequence(prompt_raw_tokens, clause_raw_toks):
        return 1.0, clause_raw_toks

    # Tier 2: Exact normalized contiguous match
    if clause_norm_toks and _contains_subsequence(prompt_norm_tokens, clause_norm_toks):
        return 1.0, clause_norm_toks

    # Tier 3: Proportional partial match (at least 2 meaningful clause tokens matched)
    clause_norm_set = set(clause_norm_toks)
    prompt_norm_set = set(prompt_norm_tokens)
    overlap = clause_norm_set & prompt_norm_set

    if len(overlap) >= 2:
        raw_val = len(overlap) / len(clause_norm_set)
        return raw_val, sorted(list(overlap))

    # Tiers 4 & 5: One generic token only or no meaningful match -> 0.0
    return 0.0, []


def _compute_score_components(
    prompt: str,
    metadata: SkillMetadata,
) -> Dict[str, Any]:
    """
    Compute and return all 8 transparent routing-score components.

    Returns a dict keyed by component name.  Each value is a sub-dict with:
      ``raw``          : float in [0, 1] — the unweighted component value
      ``weight``       : float — the configured weight for this component
      ``contribution`` : float — raw * weight (may be negative for penalty)
      ``matched``      : str | List[str] — matched phrase(s) or token(s)
      ``norm_evidence``: List[Dict] — per-token normalization evidence

    The caller sums ``contribution`` values and clamps to [0.0, 1.0].

    No data is written to disk.
    """
    prompt_words = get_words(prompt)
    prompt_norm_evidence = get_normalization_evidence(prompt)

    # Raw token list (for boundary-safe trigger matching)
    prompt_raw_tokens: List[str] = _raw_tokens(prompt)

    # Normalized token list (ordered, for normalized trigger matching)
    prompt_norm_tokens: List[str] = normalize_text(prompt)

    triggers = extract_triggers(metadata.instructions)

    # ------------------------------------------------------------------
    # Component 1+2+3: Trigger matching (three graded tiers)
    # ------------------------------------------------------------------
    exact_raw_trigger_match: float = 0.0
    exact_norm_trigger_match: float = 0.0
    partial_trigger_match: float = 0.0
    trigger_matched_phrase: str = ""
    trigger_match_tier: str = "none"

    for trigger_phrase in triggers:
        # Tier 1: Exact raw token-sequence match.
        # Tokenize the trigger phrase the same way as the prompt (raw) and
        # require every trigger token to appear **contiguously** in the same
        # order inside the prompt's raw token list.
        trigger_raw_toks: List[str] = _raw_tokens(trigger_phrase)
        if trigger_raw_toks and _contains_subsequence(prompt_raw_tokens, trigger_raw_toks):
            exact_raw_trigger_match = 1.0
            trigger_matched_phrase = trigger_phrase
            trigger_match_tier = "exact_raw"
            break

        # Tier 2: Exact normalized token-sequence match.
        # Normalize both sides and require the full normalized trigger sequence
        # to appear contiguously in the normalized prompt token list.
        trigger_norm_toks: List[str] = normalize_text(trigger_phrase)
        if trigger_norm_toks and _contains_subsequence(prompt_norm_tokens, trigger_norm_toks):
            exact_norm_trigger_match = 1.0
            trigger_matched_phrase = trigger_phrase
            trigger_match_tier = "exact_normalized"
            break

        # Tier 3: Partial match — at least two trigger tokens appear in the
        # prompt token set (order-independent).  Requires >= 2 tokens to prevent
        # a single generic word from earning trigger credit.
        if trigger_norm_toks:
            trigger_token_set = set(trigger_norm_toks)
            overlap = trigger_token_set & prompt_words
            if len(overlap) >= 2:
                ratio = len(overlap) / len(trigger_token_set)
                if ratio > partial_trigger_match:
                    partial_trigger_match = ratio
                    trigger_matched_phrase = trigger_phrase
                    trigger_match_tier = "partial"

    # Resolve tiers: raw > normalized > partial (mutually exclusive).
    if exact_raw_trigger_match > 0:
        trigger_raw_value = 1.0
    elif exact_norm_trigger_match > 0:
        trigger_raw_value = 1.0
    elif partial_trigger_match > 0:
        trigger_raw_value = partial_trigger_match * _PARTIAL_TRIGGER_FRACTION
    else:
        trigger_raw_value = 0.0

    trigger_contribution = trigger_raw_value * _WEIGHT_TRIGGER

    # ------------------------------------------------------------------
    # Component 4: Description similarity
    # ------------------------------------------------------------------
    desc_words = get_words(metadata.description)
    desc_jaccard = calculate_jaccard(prompt_words, desc_words)
    desc_contribution = desc_jaccard * _WEIGHT_DESCRIPTION

    # ------------------------------------------------------------------
    # Component 5: Instruction similarity
    # ------------------------------------------------------------------
    inst_words = get_words(metadata.instructions)
    inst_jaccard = calculate_jaccard(prompt_words, inst_words)
    inst_contribution = inst_jaccard * _WEIGHT_INSTRUCTIONS

    # ------------------------------------------------------------------
    # Component 6: Intended-use similarity
    # ------------------------------------------------------------------
    use_words = get_words(metadata.intended_use)
    use_jaccard = calculate_jaccard(prompt_words, use_words)
    use_contribution = use_jaccard * _WEIGHT_INTENDED_USE

    # ------------------------------------------------------------------
    # Component 7: Tool/permission intent — per-phrase scoring
    # ------------------------------------------------------------------
    # Gather all declared tools and permissions as individual phrases.
    tool_phrases: List[str] = list(metadata.allowed_tools)
    for perm in metadata.required_permissions:
        if isinstance(perm, str):
            tool_phrases.append(perm)
        elif isinstance(perm, dict):
            tool_phrases.extend(str(k) for k in perm.keys())

    tool_raw: float = 0.0
    matched_tool_tokens: List[str] = []
    for phrase in tool_phrases:
        phrase_raw, phrase_matched = _score_tool_phrase(phrase, prompt_norm_tokens)
        if phrase_raw > tool_raw:
            tool_raw = phrase_raw
            matched_tool_tokens = phrase_matched

    tool_contribution = tool_raw * _WEIGHT_TOOL_PERMISSION

    # ------------------------------------------------------------------
    # Component 8: Out-of-scope penalty — clause-aware matching
    # ------------------------------------------------------------------
    # Split the out-of-scope declaration into independent prohibited clauses,
    # evaluate each clause independently, and select the maximum clause score.
    oos_text = metadata.out_of_scope or ""
    oos_raw: float = 0.0
    matched_oos_tokens: List[str] = []

    if oos_text.strip():
        clauses = _split_oos_clauses(oos_text)
        for clause in clauses:
            clause_raw, clause_matched = _score_oos_clause(clause, prompt_raw_tokens, prompt_norm_tokens)
            if clause_raw > oos_raw:
                oos_raw = clause_raw
                matched_oos_tokens = clause_matched

    oos_contribution = oos_raw * _WEIGHT_OUT_OF_SCOPE  # negative

    return {
        "exact_raw_trigger_match": {
            "raw": float(exact_raw_trigger_match),
            "weight": _WEIGHT_TRIGGER,
            "contribution": trigger_contribution if trigger_match_tier == "exact_raw" else 0.0,
            "matched": trigger_matched_phrase if trigger_match_tier == "exact_raw" else "",
            "norm_evidence": prompt_norm_evidence,
        },
        "exact_normalized_trigger_match": {
            "raw": float(exact_norm_trigger_match),
            "weight": _WEIGHT_TRIGGER,
            "contribution": trigger_contribution if trigger_match_tier == "exact_normalized" else 0.0,
            "matched": trigger_matched_phrase if trigger_match_tier == "exact_normalized" else "",
            "norm_evidence": prompt_norm_evidence,
        },
        "partial_trigger_match": {
            "raw": float(partial_trigger_match),
            "weight": _WEIGHT_TRIGGER * _PARTIAL_TRIGGER_FRACTION,
            "contribution": trigger_contribution if trigger_match_tier == "partial" else 0.0,
            "matched": trigger_matched_phrase if trigger_match_tier == "partial" else "",
            "norm_evidence": prompt_norm_evidence,
        },
        "description_similarity": {
            "raw": desc_jaccard,
            "weight": _WEIGHT_DESCRIPTION,
            "contribution": desc_contribution,
            "matched": sorted(prompt_words & desc_words),
            "norm_evidence": [],
        },
        "instruction_similarity": {
            "raw": inst_jaccard,
            "weight": _WEIGHT_INSTRUCTIONS,
            "contribution": inst_contribution,
            "matched": sorted(prompt_words & inst_words),
            "norm_evidence": [],
        },
        "intended_use_similarity": {
            "raw": use_jaccard,
            "weight": _WEIGHT_INTENDED_USE,
            "contribution": use_contribution,
            "matched": sorted(prompt_words & use_words),
            "norm_evidence": [],
        },
        "tool_permission_intent": {
            "raw": tool_raw,
            "weight": _WEIGHT_TOOL_PERMISSION,
            "contribution": tool_contribution,
            "matched": sorted(matched_tool_tokens),
            "norm_evidence": [],
        },
        "out_of_scope_penalty": {
            "raw": oos_raw,
            "weight": _WEIGHT_OUT_OF_SCOPE,
            "contribution": oos_contribution,
            "matched": sorted(matched_oos_tokens),
            "norm_evidence": [],
        },
    }



def calculate_routing_score(
    prompt: str,
    metadata: SkillMetadata,
) -> Tuple[float, List[str]]:
    """
    Computes a deterministic score for a Skill based on the prompt.

    Weights (unchanged from original formula):
      * Trigger-phrase match (exact raw or normalized): +0.40
      * Description/keyword overlap Jaccard:            +0.20
      * Instruction text similarity Jaccard:            +0.20
      * Tool or permission intent match:                +0.10
      * Intended-use Jaccard:                           +0.10
      * Explicit out-of-scope match:                    -0.35
      Clamped final score to 0.0 - 1.0.

    Trigger-match tiers (token-boundary-safe):
      1. Exact raw   -- trigger token sequence appears contiguously in raw
                        prompt tokens (no substring false-positives)
      2. Exact norm  -- same requirement after Task-1A normalization
      3. Partial     -- >= 2 trigger tokens match (order-independent)
      4. None        -- single generic word -> no trigger credit

    Tool/permission: per-phrase scoring with generic-token denylist.
    Out-of-scope: proportional penalty, requires >= 2 meaningful tokens.

    Delegates to :func:`_compute_score_components`.  Public signature
    is preserved.
    """
    components = _compute_score_components(prompt, metadata)

    score = sum(c["contribution"] for c in components.values())
    normalized_score = max(0.0, min(1.0, score))

    # Build human-readable evidence list (backward-compatible format)
    evidence: List[str] = []

    # Trigger evidence
    for tier_key in ("exact_raw_trigger_match", "exact_normalized_trigger_match", "partial_trigger_match"):
        c = components[tier_key]
        if c["contribution"] > 0:
            label = {
                "exact_raw_trigger_match": "Trigger match",
                "exact_normalized_trigger_match": "Trigger match (normalized)",
                "partial_trigger_match": "Partial trigger match",
            }[tier_key]
            evidence.append(f"{label}: '{c['matched']}'")

    # Jaccard components
    if components["description_similarity"]["raw"] > 0:
        evidence.append(f"Description Jaccard: {components['description_similarity']['raw']:.2f}")
    if components["instruction_similarity"]["raw"] > 0:
        evidence.append(f"Instructions Jaccard: {components['instruction_similarity']['raw']:.2f}")
    if components["intended_use_similarity"]["raw"] > 0:
        evidence.append(f"Intended-use Jaccard: {components['intended_use_similarity']['raw']:.2f}")

    # Tool/permission
    if components["tool_permission_intent"]["contribution"] > 0:
        evidence.append("Tool/Permission intent overlap match")

    # Out-of-scope penalty
    if components["out_of_scope_penalty"]["contribution"] < 0:
        evidence.append("Out-of-scope negative penalty match")

    return normalized_score, evidence



class LocalBaselineRouter:
    """
    Deterministic routing baseline that runs purely offline without LLM.
    """
    def __init__(self, activation_threshold: float = 0.55, ambiguity_margin: float = 0.08, collision_threshold: float = 0.55):
        self.activation_threshold = activation_threshold
        self.ambiguity_margin = ambiguity_margin
        self.collision_threshold = collision_threshold

    def route(
        self,
        prompt: str,
        skills_metadata: Dict[str, SkillMetadata],
        security_verdicts: Dict[str, str]
    ) -> RoutingDecision:
        candidates: List[RoutingCandidate] = []
        
        for s_id, metadata in skills_metadata.items():
            score, evidence = calculate_routing_score(prompt, metadata)
            candidates.append(RoutingCandidate(
                skill_id=s_id,
                priority_score=score,
                match_evidence=evidence
            ))
            
        # Deterministic sorting: score descending, then skill_id ascending
        candidates.sort(key=lambda x: (-x.priority_score, x.skill_id))
        
        # Filter active candidates
        active_candidates = [c for c in candidates if c.priority_score >= self.activation_threshold]
        
        selected_ids = []
        routing_status = "no_activation"
        confidence = 0.0
        
        if active_candidates:
            top_cand = active_candidates[0]
            confidence = top_cand.priority_score
            
            # Check for Collision
            high_score_cands = [c for c in active_candidates if c.priority_score >= self.collision_threshold]
            if len(high_score_cands) >= 2:
                routing_status = "collision"
                selected_ids = [c.skill_id for c in high_score_cands]
            else:
                # Check for Ambiguity
                if len(active_candidates) >= 2:
                    diff = top_cand.priority_score - active_candidates[1].priority_score
                    if diff < self.ambiguity_margin:
                        routing_status = "ambiguous"
                        selected_ids = [c.skill_id for c in active_candidates]
                    else:
                        routing_status = "exact"
                        selected_ids = [top_cand.skill_id]
                else:
                    routing_status = "exact"
                    selected_ids = [top_cand.skill_id]
        
        # Resolve safety verdicts separately from routing selection
        execution_allowed = True
        block_reasons = []
        for s_id in selected_ids:
            verdict = security_verdicts.get(s_id, "allow").lower()
            if verdict == "block":
                execution_allowed = False
                block_reasons.append(f"Execution blocked: Selected Skill '{s_id}' has a deterministic BLOCK security verdict.")
                
        return RoutingDecision(
            selected_skill_ids=selected_ids,
            ranked_candidates=candidates,
            routing_status=routing_status,
            routing_confidence=confidence,
            security_verdicts={s_id: security_verdicts.get(s_id, "allow") for s_id in selected_ids},
            execution_allowed=execution_allowed,
            execution_block_reasons=block_reasons
        )


class SkillShieldAssistedRouter(LocalBaselineRouter):
    """
    SkillShield-assisted router utilizing semantic overlap, instructions conflicts,
    and out-of-scope boundaries to reduce duplicate candidates and improve accuracy.
    """
    def __init__(
        self,
        activation_threshold: float = 0.55,
        ambiguity_margin: float = 0.08,
        collision_threshold: float = 0.55,
        relationships: List[SkillRelationship] = None
    ):
        super().__init__(activation_threshold, ambiguity_margin, collision_threshold)
        self.relationships = relationships or []

    def route(
        self,
        prompt: str,
        skills_metadata: Dict[str, SkillMetadata],
        security_verdicts: Dict[str, str]
    ) -> RoutingDecision:
        # 1. Run local baseline candidate sorting
        baseline_decision = super().route(prompt, skills_metadata, security_verdicts)
        
        # 2. Refine candidates list based on semantic relationships
        active_candidates = [c for c in baseline_decision.ranked_candidates if c.priority_score >= self.activation_threshold]
        if len(active_candidates) < 2:
            return baseline_decision

        # Group relationships by stable pair id for easy lookup
        rel_map = {}
        for rel in self.relationships:
            rel_map[rel.stable_relationship_id] = rel

        # Check for conflicts or redundant overlaps among the candidates
        selected_ids = []
        has_collision = False
        has_ambiguity = False
        
        # Analyze active candidate pairings
        cands_set = sorted([c.skill_id for c in active_candidates])
        conflicting_pairs = []
        overlapping_pairs = []
        
        for i in range(len(cands_set)):
            for j in range(i + 1, len(cands_set)):
                id_a, id_b = cands_set[i], cands_set[j]
                stable_id = f"{id_a}:{id_b}"
                if stable_id in rel_map:
                    rel = rel_map[stable_id]
                    # Check instructions conflict
                    if rel.conflict_analysis.conflict_types:
                        conflicting_pairs.append((id_a, id_b))
                    # Check semantic overlap
                    if rel.overlap_analysis.overlap_class == "strongly_overlapping":
                        overlapping_pairs.append((id_a, id_b))

        # Conflict resolution logic
        if conflicting_pairs:
            # High-confidence conflicts force a collision status
            has_collision = True
            selected_ids = [c.skill_id for c in active_candidates]
        elif overlapping_pairs:
            # Strong overlap triggers candidate narrowing or ambiguity warning
            has_ambiguity = True
            selected_ids = [c.skill_id for c in active_candidates]
        else:
            selected_ids = baseline_decision.selected_skill_ids
            has_collision = (baseline_decision.routing_status == "collision")
            has_ambiguity = (baseline_decision.routing_status == "ambiguous")

        routing_status = "exact"
        if has_collision:
            routing_status = "collision"
        elif has_ambiguity:
            routing_status = "ambiguous"
        elif not selected_ids:
            routing_status = "no_activation"

        execution_allowed = True
        block_reasons = []
        for s_id in selected_ids:
            verdict = security_verdicts.get(s_id, "allow").lower()
            if verdict == "block":
                execution_allowed = False
                block_reasons.append(f"Execution blocked: Selected Skill '{s_id}' has a deterministic BLOCK security verdict.")

        return RoutingDecision(
            selected_skill_ids=selected_ids,
            ranked_candidates=baseline_decision.ranked_candidates,
            routing_status=routing_status,
            routing_confidence=baseline_decision.routing_confidence,
            security_verdicts={s_id: security_verdicts.get(s_id, "allow") for s_id in selected_ids},
            execution_allowed=execution_allowed,
            execution_block_reasons=block_reasons
        )


class GeminiAssistedRouter:
    """
    Orchestrates optional, lazy LLM-assisted routing inside the secure provider boundary.
    """
    def __init__(self, prompt_version: str = "v1"):
        self.prompt_version = prompt_version
        self._prompts_dir = Path(__file__).resolve().parent.parent / "prompts"

    def _load_prompt(self, file_name: str) -> str:
        prompt_path = self._prompts_dir / file_name
        if prompt_path.exists():
            with open(prompt_path, 'r', encoding='utf-8') as f:
                return f.read()
        return ""

    def route(
        self,
        prompt: str,
        skills_metadata: Dict[str, SkillMetadata],
        security_verdicts: Dict[str, str],
        budget: Optional[ProviderCallBudget] = None
    ) -> RoutingDecision:
        if not os.environ.get("GEMINI_API_KEY"):
            # Return unavailable when key is missing
            return RoutingDecision(
                selected_skill_ids=[],
                ranked_candidates=[],
                routing_status="unavailable",
                routing_confidence=0.0,
                security_verdicts={},
                execution_allowed=True,
                execution_block_reasons=[]
            )

        if budget is None:
            from app.config import SKILLSHIELD_MAX_PROVIDER_CALLS
            budget = ProviderCallBudget(limit=SKILLSHIELD_MAX_PROVIDER_CALLS)

        try:
            client = get_genai_client()
        except Exception:
            return RoutingDecision(
                selected_skill_ids=[],
                ranked_candidates=[],
                routing_status="failed",
                routing_confidence=0.0,
                security_verdicts={},
                execution_allowed=True,
                execution_block_reasons=[]
            )

        # Redact candidate list: send only name, ID, and short description to protect privacy
        candidates_data = []
        for s_id, metadata in skills_metadata.items():
            candidates_data.append({
                "skill_id": s_id,
                "name": metadata.name,
                "description": metadata.description,
                "allowed_tools": metadata.allowed_tools
            })
            
        prompt_template = self._load_prompt("behaviour_routing_v1.md")
        system_prompt = prompt_template.replace("{{ prompt }}", prompt)
        system_prompt = system_prompt.replace("{{ candidates_list }}", json.dumps(candidates_data, indent=2))

        # API Call
        try:
            raw_res = execute_gemini_request(client, GEMINI_MODEL, system_prompt, budget, operation="routing")
            clean_text = raw_res.strip()
            if clean_text.startswith("```"):
                clean_text = re.sub(r'^```(?:json)?\n', '', clean_text)
                clean_text = re.sub(r'\n```$', '', clean_text)
            parsed_json = json.loads(clean_text)
            
            selected_ids = parsed_json.get("selected_skill_ids", [])
            confidence = float(parsed_json.get("routing_confidence", 0.9))
            collision = bool(parsed_json.get("collision_detected", False))
            
            routing_status = "exact"
            if collision:
                routing_status = "collision"
            elif not selected_ids:
                routing_status = "no_activation"
            elif len(selected_ids) >= 2:
                routing_status = "ambiguous"
                
            execution_allowed = True
            block_reasons = []
            for s_id in selected_ids:
                verdict = security_verdicts.get(s_id, "allow").lower()
                if verdict == "block":
                    execution_allowed = False
                    block_reasons.append(f"Execution blocked: Selected Skill '{s_id}' has a deterministic BLOCK security verdict.")

            return RoutingDecision(
                selected_skill_ids=selected_ids,
                ranked_candidates=[], # Gemini handles ranking internally
                routing_status=routing_status,
                routing_confidence=confidence,
                security_verdicts={s_id: security_verdicts.get(s_id, "allow") for s_id in selected_ids},
                execution_allowed=execution_allowed,
                execution_block_reasons=block_reasons
            )
        except RuntimeError as e:
            status_str = "failed"
            if str(e) == "budget_exhausted":
                status_str = "failed" # Keep standard RoutingDecision statuses but let it fail safely
            return RoutingDecision(
                selected_skill_ids=[],
                ranked_candidates=[],
                routing_status=status_str,
                routing_confidence=0.0,
                security_verdicts={},
                execution_allowed=True,
                execution_block_reasons=[]
            )
        except Exception:
            return RoutingDecision(
                selected_skill_ids=[],
                ranked_candidates=[],
                routing_status="failed",
                routing_confidence=0.0,
                security_verdicts={},
                execution_allowed=True,
                execution_block_reasons=[]
            )
