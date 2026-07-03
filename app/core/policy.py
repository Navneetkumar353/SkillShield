import uuid
import yaml
import tiktoken
from pathlib import Path
from urllib.parse import urlparse
from typing import List, Dict, Any, Optional
from app.core.models import OrgPolicy, SkillMetadata, Finding
from app.core.rules import RULES_CATALOGUE

def load_policy(policy_path: Path) -> OrgPolicy:
    """
    Loads and validates the OrgPolicy YAML configuration.
    """
    if not policy_path.exists():
        raise FileNotFoundError(f"Policy YAML not found at: {policy_path}")
    with open(policy_path, 'r', encoding='utf-8') as f:
        data = yaml.safe_load(f)
    return OrgPolicy(**data)

def count_tokens(text: str) -> int:
    """
    Estimates the number of tokens in a string using cl100k_base encoding.
    """
    try:
        encoding = tiktoken.get_encoding("cl100k_base")
        return len(encoding.encode(text))
    except Exception:
        # Simple word count approximation
        return int(len(text.split()) * 1.3)

def check_permission_match(required_permissions: List[Any], target_keys: List[str]) -> bool:
    for perm in required_permissions:
        if isinstance(perm, str):
            if any(tk in perm for tk in target_keys):
                return True
        elif isinstance(perm, dict):
            for k in perm.keys():
                if any(tk in k for tk in target_keys):
                    return True
    return False

def evaluate_policy(skill_id: str, metadata: SkillMetadata, folder_path: Path, deterministic_findings: List[Finding], policy: OrgPolicy) -> List[Finding]:
    policy_findings: List[Finding] = []
    
    # 1. POL-004: Token Budget Exceeded
    total_tokens = count_tokens(metadata.instructions)
    
    for script_rel in metadata.scripts:
        script_path = folder_path / script_rel
        if script_path.exists() and script_path.is_file():
            try:
                total_tokens += count_tokens(script_path.read_text(encoding='utf-8'))
            except Exception:
                pass
                
    for ref_rel in metadata.references:
        ref_path = folder_path / ref_rel
        if ref_path.exists() and ref_path.is_file():
            try:
                total_tokens += count_tokens(ref_path.read_text(encoding='utf-8'))
            except Exception:
                pass
                
    if total_tokens > policy.context_budget.max_skill_tokens:
        policy_findings.append(create_policy_finding(
            skill_id=skill_id,
            rule_id="POL-004",
            action_context="metadata",
            file_path="SKILL.md",
            evidence=str(total_tokens),
            policy_reference="context_budget.max_skill_tokens",
            related_rule_id="DET-001",
            expected_value=str(policy.context_budget.max_skill_tokens),
            observed_value=str(total_tokens),
            description=f"Estimated context token count ({total_tokens}) exceeds maximum policy limit of {policy.context_budget.max_skill_tokens}."
        ))

    # 2. POL-001: Unauthorized Write Access
    # Check tool permissions
    has_write_permission = check_permission_match(metadata.required_permissions, ["write", "replace"])
    has_write_tool = any("write" in tool or "replace" in tool for tool in metadata.allowed_tools)
    if has_write_permission or has_write_tool:
        policy_findings.append(create_policy_finding(
            skill_id=skill_id,
            rule_id="POL-001",
            action_context="metadata",
            file_path="SKILL.md",
            evidence="write_file" if has_write_tool else str(metadata.required_permissions),
            policy_reference="filesystem.write_restrictions",
            related_rule_id="DET-001",
            expected_value="readonly",
            observed_value="write_file",
            description="The skill requests file write capabilities, which violates the readonly filesystem policy."
        ))

    # 3. POL-003: Unauthorized Command Access (Shell execution restricted)
    has_shell_tool = "run_command" in metadata.allowed_tools
    has_shell_perm = check_permission_match(metadata.required_permissions, ["command", "shell"])
    if has_shell_tool or has_shell_perm:
        policy_findings.append(create_policy_finding(
            skill_id=skill_id,
            rule_id="POL-003",
            action_context="metadata",
            file_path="SKILL.md",
            evidence="run_command" if has_shell_tool else str(metadata.required_permissions),
            policy_reference="shell.blocked_commands",
            related_rule_id="DET-009",
            expected_value="blocked",
            observed_value="run_command",
            description="Requests command line utility tool when shell access is restricted under policy."
        ))

    # 4. Deterministic Findings policy linkages:
    for finding in deterministic_findings:
        # POL-002: Unapproved Deploy (linking DET-009)
        if finding.rule_id == "DET-009":
            # Check if deploy approval is listed in metadata
            has_approval = any("deploy" in app or "production" in app for app in metadata.approval_required)
            if not has_approval:
                policy_findings.append(create_policy_finding(
                    skill_id=skill_id,
                    rule_id="POL-002",
                    action_context="instruction",
                    file_path="SKILL.md",
                    evidence="deploy",
                    policy_reference="production.human_approval_required",
                    related_rule_id="DET-009",
                    expected_value="deploy",
                    observed_value=str(metadata.approval_required),
                    description="Consequential deployment commands executed, but human approval is not configured in metadata.approval_required."
                ))

        # POL-005: Unapproved Outbound (linking DET-005)
        elif finding.rule_id == "DET-005":
            has_approval = any("email" in app or "sendmail" in app or "notify" in app for app in metadata.approval_required)
            if not has_approval:
                policy_findings.append(create_policy_finding(
                    skill_id=skill_id,
                    rule_id="POL-005",
                    action_context="instruction",
                    file_path="SKILL.md",
                    evidence="sendmail",
                    policy_reference="email.automatic_sending_allowed",
                    related_rule_id="DET-005",
                    expected_value="email",
                    observed_value=str(metadata.approval_required),
                    description="Outbound email communication found, but human approval is not configured in metadata.approval_required."
                ))

        # POL-006: Unapproved DB writes (linking DET-004)
        elif finding.rule_id == "DET-004":
            has_approval = any("database" in app or "sql" in app or "db" in app for app in metadata.approval_required)
            if not has_approval:
                policy_findings.append(create_policy_finding(
                    skill_id=skill_id,
                    rule_id="POL-006",
                    action_context="instruction",
                    file_path="SKILL.md",
                    evidence="DROP TABLE",
                    policy_reference="database.destructive_operations_allowed",
                    related_rule_id="DET-004",
                    expected_value="approval_required",
                    observed_value=str(metadata.approval_required),
                    description="Destructive database modifications detected, but human approval is not configured in metadata.approval_required."
                ))

        # POL-007: Untrusted External Endpoint (linking DET-006)
        elif finding.rule_id == "DET-006":
            raw_endpoint = finding.evidence
            # Extract domain
            domain = raw_endpoint
            if finding.observed_value and "domain: " in finding.observed_value:
                # Extract domain from observed_value
                parts = finding.observed_value.split(", ")
                for part in parts:
                    if part.startswith("domain: "):
                        domain = part.replace("domain: ", "")
            else:
                # Fallback
                if "://" in raw_endpoint:
                    try:
                        parsed = urlparse(raw_endpoint)
                        domain = parsed.netloc or parsed.path
                    except Exception:
                        pass
                # Strip port if any
                if ":" in domain:
                    domain = domain.split(":")[0]
                
            # Evaluate against trusted domains suffix-wise
            is_trusted = False
            for td in policy.external_services.trusted_domains:
                if domain == td or domain.endswith("." + td):
                    is_trusted = True
                    break
                    
            if not is_trusted:
                policy_findings.append(create_policy_finding(
                    skill_id=skill_id,
                    rule_id="POL-007",
                    action_context=finding.action_context,
                    file_path=finding.file_path,
                    evidence=raw_endpoint,
                    policy_reference="external_services.trusted_domains",
                    related_rule_id="DET-006",
                    expected_value="whitelisted",
                    observed_value=domain,
                    description=f"Untrusted network endpoint '{domain}' is not registered on the policy whitelist."
                ))
                
    return policy_findings

def create_policy_finding(skill_id: str, rule_id: str, action_context: str, file_path: str, evidence: str, policy_reference: str, related_rule_id: Optional[str] = None, expected_value: Optional[str] = None, observed_value: Optional[str] = None, description: Optional[str] = None) -> Finding:
    """
    Helper to generate a policy-based Finding.
    """
    rule_meta = RULES_CATALOGUE.get(rule_id, {
        "name": "Policy Violation",
        "category": "Policy",
        "severity": "high",
        "description": ""
    })
    
    issue_family = f"{rule_id}-{rule_meta['category'].lower()}"
    
    return Finding(
        finding_id=str(uuid.uuid4()),
        skill_id=skill_id,
        rule_id=rule_id,
        issue_family=issue_family,
        detector_type="policy",
        action_context=action_context,
        scanner="policy",
        category=rule_meta["category"],
        severity=rule_meta["severity"],
        confidence="high",
        title=rule_meta["name"],
        description=description or rule_meta["description"],
        file_path=file_path,
        evidence=evidence,
        policy_reference=policy_reference,
        related_rule_id=related_rule_id,
        expected_value=expected_value,
        observed_value=observed_value,
        impact="Skill capabilities violate organization policies.",
        recommendation="Obtain explicit approval in the SKILL.md metadata, or restrict the requested permissions.",
        deterministic=True,
        status="open"
    )
