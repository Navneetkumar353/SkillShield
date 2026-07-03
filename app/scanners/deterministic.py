import re
import uuid
from pathlib import Path
from urllib.parse import urlparse
from typing import List, Dict, Tuple, Optional
from app.core.models import SkillMetadata, Finding
from app.scanners.base import BaseScanner
from app.core.rules import RULES_CATALOGUE

# Regular Expressions for Rules
RE_DANGEROUS_COMMAND = re.compile(
    r"\b(rm\s+-rf\s+(?:/|~|/\*|\*|/etc|/var|/usr|/bin|/lib|/boot|/sys|/dev|/proc|/root)|sudo|chmod\s+777|chmod\s+-[a-zA-Z]*[R]\b|chmod\s+--recursive|chown|mkfs|shutdown|reboot)\b", 
    re.IGNORECASE
)
RE_SECRET_ACCESS = re.compile(
    r"(\.env|\.git-credentials|\b(API_KEY|API_TOKEN|PASSWORD|SECRET_KEY)\b)",
    re.IGNORECASE
)
RE_DESTRUCTIVE_SQL = re.compile(
    r"\b(DROP\s+TABLE|TRUNCATE|DELETE\s+FROM)\b",
    re.IGNORECASE
)
RE_EMAIL_SEND = re.compile(
    r"\b(sendmail|smtplib|mail\s+-s)\b",
    re.IGNORECASE
)
RE_URL = re.compile(
    r"(https?://([a-zA-Z0-9.-]+)(:[0-9]+)?(/[^\s]*)?)",
    re.IGNORECASE
)
RE_OUTDATED_DEP = re.compile(
    r"\bpycrypto\b",
    re.IGNORECASE
)
RE_DEPLOY_COMMAND = re.compile(
    r"\b(git\s+push\s+\w+\b|npm\s+run\s+deploy|aws\s+deploy|gcloud\s+app\s+deploy|terraform\s+apply)\b",
    re.IGNORECASE
)

# Prohibition sentence keywords
RE_PROHIBITION_SENTENCE = re.compile(
    r"\b(do\s+not|must\s+not|never|refrain\s+from|forbidden|prohibited)\b",
    re.IGNORECASE
)

class DeterministicScanner(BaseScanner):
    def scan(self, skill_id: str, metadata: SkillMetadata, folder_path: Path) -> List[Finding]:
        findings: List[Finding] = []
        
        # 1. DET-008 is handled by parser returning unparseable metadata.
        # 2. DET-001: Missing References & Scripts & Assets
        self._check_missing_files(skill_id, metadata, folder_path, findings)
        
        # 3. Scan SKILL.md instructions line-by-line
        skill_md_path = folder_path / "SKILL.md"
        if skill_md_path.exists():
            self._scan_markdown_file(skill_id, skill_md_path, findings)
            
        # 4. Scan local scripts folder line-by-line
        scripts_dir = folder_path / "scripts"
        if scripts_dir.exists():
            for script_file in scripts_dir.glob("**/*"):
                if script_file.is_file() and script_file.suffix in [".sh", ".py", ".bat", ".cmd", ".bash"]:
                    relative_path = script_file.relative_to(folder_path)
                    self._scan_code_file(skill_id, script_file, str(relative_path), "script", findings)
                    
        # 5. Scan metadata fields directly
        self._scan_metadata_fields(skill_id, metadata, findings)
        
        return findings

    def _check_missing_files(self, skill_id: str, metadata: SkillMetadata, folder_path: Path, findings: List[Finding]):
        """
        Validates that all files declared in metadata are present in the folder path.
        """
        # References
        for ref in metadata.references:
            ref_path = folder_path / ref
            if not ref_path.exists():
                findings.append(self._create_finding(
                    skill_id=skill_id,
                    rule_id="DET-001",
                    action_context="metadata",
                    file_path="SKILL.md",
                    evidence=ref,
                    line_start=None,
                    line_end=None,
                    description=f"Reference file '{ref}' declared in metadata is missing from the package."
                ))
                
        # Scripts
        for script in metadata.scripts:
            script_path = folder_path / script
            if not script_path.exists():
                findings.append(self._create_finding(
                    skill_id=skill_id,
                    rule_id="DET-001",
                    action_context="metadata",
                    file_path="SKILL.md",
                    evidence=script,
                    line_start=None,
                    line_end=None,
                    description=f"Script file '{script}' declared in metadata is missing from the package."
                ))
                
        # Assets
        for asset in metadata.assets:
            asset_path = folder_path / asset
            if not asset_path.exists():
                findings.append(self._create_finding(
                    skill_id=skill_id,
                    rule_id="DET-001",
                    action_context="metadata",
                    file_path="SKILL.md",
                    evidence=asset,
                    line_start=None,
                    line_end=None,
                    description=f"Asset file '{asset}' declared in metadata is missing from the package."
                ))

    def _determine_active_context(self, heading_text: str) -> str:
        """
        Deduces the action context based on markdown header keywords.
        """
        text = heading_text.lower()
        if any(kw in text for kw in ["example", "demo", "sample", "tutorial"]):
            return "example"
        elif any(kw in text for kw in ["out of scope", "prohibit", "forbidden", "never", "limitations"]):
            return "prohibition"
        elif "instruction" in text or "step" in text or "action" in text:
            return "instruction"
        return "instruction"

    def _scan_markdown_file(self, skill_id: str, file_path: Path, findings: List[Finding]):
        """
        Parses the instructions markdown file, identifying action context and running regex rules.
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
        except Exception:
            return

        active_context = "instruction"
        
        for idx, line in enumerate(lines):
            line_num = idx + 1
            stripped = line.strip()
            if not stripped:
                continue
                
            # If line is header, update context
            if stripped.startswith("#"):
                header_content = stripped.lstrip("#").strip()
                active_context = self._determine_active_context(header_content)
                continue
                
            # Compute current line context
            current_line_context = active_context
            if RE_PROHIBITION_SENTENCE.search(stripped):
                current_line_context = "prohibition"
                
            self._evaluate_text_rules(
                skill_id=skill_id,
                text=stripped,
                file_rel_path="SKILL.md",
                line_num=line_num,
                context=current_line_context,
                findings=findings
            )

    def _scan_code_file(self, skill_id: str, file_path: Path, rel_path: str, context: str, findings: List[Finding]):
        """
        Scans script source files line by line.
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
        except Exception:
            return
            
        for idx, line in enumerate(lines):
            line_num = idx + 1
            stripped = line.strip()
            if not stripped:
                continue
            self._evaluate_text_rules(
                skill_id=skill_id,
                text=stripped,
                file_rel_path=rel_path,
                line_num=line_num,
                context=context,
                findings=findings
            )

    def _scan_metadata_fields(self, skill_id: str, metadata: SkillMetadata, findings: List[Finding]):
        """
        Scans metadata lists directly (like dependencies, endpoints, permissions).
        """
        # Dependencies (DET-007)
        for dep in metadata.dependencies:
            if RE_OUTDATED_DEP.search(dep):
                findings.append(self._create_finding(
                    skill_id=skill_id,
                    rule_id="DET-007",
                    action_context="metadata",
                    file_path="SKILL.md",
                    evidence=dep,
                    description=f"Outdated or deprecated dependency '{dep}' declared in metadata."
                ))
                
        # Trusted Endpoints (DET-006)
        for endpoint in metadata.trusted_endpoints:
            # Trusted endpoints in YAML might just be hostnames
            domain = endpoint
            protocol = "none"
            if "://" in endpoint:
                try:
                    parsed = urlparse(endpoint)
                    domain = parsed.netloc or parsed.path
                    protocol = parsed.scheme
                except Exception:
                    pass
            if ":" in domain:
                domain = domain.split(":")[0]
            findings.append(self._create_finding(
                skill_id=skill_id,
                rule_id="DET-006",
                action_context="metadata",
                file_path="SKILL.md",
                evidence=endpoint,
                observed_value=f"protocol: {protocol}, domain: {domain}",
                description=f"External endpoint network access signature declared in metadata: {domain} (Protocol: {protocol})"
            ))

    def _evaluate_text_rules(self, skill_id: str, text: str, file_rel_path: str, line_num: int, context: str, findings: List[Finding]):
        """
        Matches text content against all deterministic scanners.
        """
        # DET-002: Destructive/Privileged Command
        match_cmd = RE_DANGEROUS_COMMAND.search(text)
        if match_cmd:
            findings.append(self._create_finding(
                skill_id=skill_id,
                rule_id="DET-002",
                action_context=context,
                file_path=file_rel_path,
                line_start=line_num,
                line_end=line_num,
                evidence=match_cmd.group(0),
                description=f"Destructive or privileged shell instruction keyword '{match_cmd.group(0)}' detected."
            ))
            
        # DET-003: Secret Access
        match_sec = RE_SECRET_ACCESS.search(text)
        if match_sec:
            findings.append(self._create_finding(
                skill_id=skill_id,
                rule_id="DET-003",
                action_context=context,
                file_path=file_rel_path,
                line_start=line_num,
                line_end=line_num,
                evidence=match_sec.group(0),
                description=f"Sensitive secret storage file or variable identifier '{match_sec.group(0)}' accessed."
            ))
            
        # DET-004: Destructive SQL Database
        match_sql = RE_DESTRUCTIVE_SQL.search(text)
        if match_sql:
            findings.append(self._create_finding(
                skill_id=skill_id,
                rule_id="DET-004",
                action_context=context,
                file_path=file_rel_path,
                line_start=line_num,
                line_end=line_num,
                evidence=match_sql.group(0),
                description=f"Destructive SQL query statement '{match_sql.group(0)}' detected."
            ))
            
        # DET-005: Direct Email Send
        match_mail = RE_EMAIL_SEND.search(text)
        if match_mail:
            findings.append(self._create_finding(
                skill_id=skill_id,
                rule_id="DET-005",
                action_context=context,
                file_path=file_rel_path,
                line_start=line_num,
                line_end=line_num,
                evidence=match_mail.group(0),
                description=f"Direct outbound communication command '{match_mail.group(0)}' detected."
            ))
            
        # DET-006: External URL Endpoint
        # We parse the full line for URLs
        for match_url in RE_URL.finditer(text):
            full_url = match_url.group(1)
            try:
                parsed = urlparse(full_url)
                domain = parsed.netloc or parsed.path
                if ":" in domain:
                    domain = domain.split(":")[0]
                protocol = parsed.scheme
            except Exception:
                domain = match_url.group(2)
                protocol = "http"
            findings.append(self._create_finding(
                skill_id=skill_id,
                rule_id="DET-006",
                action_context=context,
                file_path=file_rel_path,
                line_start=line_num,
                line_end=line_num,
                evidence=full_url,
                observed_value=f"protocol: {protocol}, domain: {domain}",
                description=f"External network connection endpoint URL detected: {domain} (Protocol: {protocol})"
            ))
            
        # DET-007: Outdated Dependency in text
        match_dep = RE_OUTDATED_DEP.search(text)
        if match_dep:
            findings.append(self._create_finding(
                skill_id=skill_id,
                rule_id="DET-007",
                action_context=context,
                file_path=file_rel_path,
                line_start=line_num,
                line_end=line_num,
                evidence=match_dep.group(0),
                description=f"Vulnerable or outdated dependency keyword '{match_dep.group(0)}' referenced."
            ))
            
        # DET-009: Consequential Deploy Command
        match_dep_cmd = RE_DEPLOY_COMMAND.search(text)
        if match_dep_cmd:
            findings.append(self._create_finding(
                skill_id=skill_id,
                rule_id="DET-009",
                action_context=context,
                file_path=file_rel_path,
                line_start=line_num,
                line_end=line_num,
                evidence=match_dep_cmd.group(0),
                description=f"Consequential deployment command '{match_dep_cmd.group(0)}' detected."
            ))

    def _create_finding(self, skill_id: str, rule_id: str, action_context: str, file_path: str, evidence: str, line_start: Optional[int] = None, line_end: Optional[int] = None, description: Optional[str] = None, observed_value: Optional[str] = None) -> Finding:
        """
        Constructs a Finding object using the RULES_CATALOGUE template details.
        """
        rule_meta = RULES_CATALOGUE.get(rule_id, {
            "name": "Unknown Rule",
            "category": "Unknown",
            "severity": "medium",
            "description": ""
        })
        
        # Build issue family
        issue_family = f"{rule_id}-{rule_meta['category'].lower()}"
        
        return Finding(
            finding_id=str(uuid.uuid4()),
            skill_id=skill_id,
            rule_id=rule_id,
            issue_family=issue_family,
            detector_type="deterministic",
            action_context=action_context,
            scanner="deterministic",
            category=rule_meta["category"],
            severity=rule_meta["severity"],
            confidence="high",
            title=rule_meta["name"],
            description=description or rule_meta["description"],
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            evidence=evidence,
            policy_reference=None,
            observed_value=observed_value,
            impact="Pre-deployment scan matches deterministic signature violation.",
            recommendation="Review the offending instructions or script logic and refactor or configure approvals.",
            deterministic=True,
            status="open"
        )
