import os
import re
import yaml
import tiktoken
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Any, Set

from app.core.models import (
    SkillMetadata,
    OrgPolicy,
    ContextComponent,
    ContextBudgetAnalysis,
    PackageContextAnalysis
)

def get_approx_token_count(text: str) -> int:
    """
    Estimates token count using the cl100k_base encoding as a consistent approximate tokenizer.
    """
    if not text:
        return 0
    try:
        encoding = tiktoken.get_encoding("cl100k_base")
        return len(encoding.encode(text))
    except Exception:
        # Simple fallback estimate (approx 4 chars per token)
        return max(1, len(text) // 4)

def split_instructions_and_examples(instructions_text: str) -> Tuple[str, str]:
    """
    Splits the main instructions from example blocks to avoid double counting.
    Looks for headers like "# Examples" or "## Example" case-insensitively.
    """
    if not instructions_text:
        return "", ""
    pattern = re.compile(r'^#+\s*(?:example|examples)\b.*$', re.IGNORECASE | re.MULTILINE)
    match = pattern.search(instructions_text)
    if match:
        start_index = match.start()
        main_instr = instructions_text[:start_index].strip()
        examples_str = instructions_text[start_index:].strip()
        return main_instr, examples_str
    return instructions_text, ""

def is_binary_file(file_path: Path) -> bool:
    """
    Verifies if a file is a binary or unsupported non-text format based on extension.
    """
    binary_extensions = {
        '.png', '.jpg', '.jpeg', '.gif', '.webp', '.pdf', '.zip', '.tar', '.gz',
        '.db', '.sqlite', '.exe', '.bin', '.pcap', '.mp3', '.mp4', '.o', '.pyc'
    }
    return file_path.suffix.lower() in binary_extensions

def analyze_skill_context(
    skill_id: str,
    metadata: SkillMetadata,
    skill_folder: Path,
    all_skills_metadata: Dict[str, SkillMetadata],
    policy: OrgPolicy,
    global_counted_references: Set[str]
) -> ContextBudgetAnalysis:
    """
    Estimates context footprint of a single Skill while avoiding component double-counting.
    """
    components: List[ContextComponent] = []
    
    # Policy Threshold Values (with default fallbacks)
    policy_cb = getattr(policy, "context_budget", None)
    max_skill_tokens = getattr(policy_cb, "max_skill_tokens", 12000)
    
    # Retrieve configurable thresholds (default values if missing in policy schema)
    threshold_low = 2000
    threshold_moderate = 8000
    threshold_high = 12000
    
    # Read the raw SKILL.md file to get the exact frontmatter and instructions split
    skill_md_path = skill_folder / "SKILL.md"
    raw_frontmatter = ""
    raw_instructions = ""
    if skill_md_path.exists():
        try:
            content = skill_md_path.read_text(encoding='utf-8')
            parts = content.split("---")
            if len(parts) >= 3:
                raw_frontmatter = parts[1]
                raw_instructions = "---".join(parts[2:]).strip()
        except Exception:
            pass

    # 1. YAML Frontmatter excluding the description field
    yaml_tokens = 0
    processing_status = "tokenized"
    if raw_frontmatter:
        try:
            yaml_dict = yaml.safe_load(raw_frontmatter)
            if isinstance(yaml_dict, dict):
                # Exclude the description to avoid double counting
                yaml_dict.pop("description", None)
                cleaned_yaml_str = yaml.dump(yaml_dict)
                yaml_tokens = get_approx_token_count(cleaned_yaml_str)
            else:
                yaml_tokens = get_approx_token_count(raw_frontmatter)
        except Exception:
            yaml_tokens = get_approx_token_count(raw_frontmatter)
            processing_status = "error"
    else:
        # Fallback to reconstructing from metadata if raw file read failed
        metadata_dict = metadata.model_dump()
        metadata_dict.pop("description", None)
        try:
            cleaned_yaml_str = yaml.dump(metadata_dict)
            yaml_tokens = get_approx_token_count(cleaned_yaml_str)
        except Exception:
            processing_status = "error"

    components.append(ContextComponent(
        component_id=f"{skill_id}_frontmatter",
        component_type="yaml_metadata",
        file_path="SKILL.md",
        token_count=yaml_tokens,
        load_mode="always_loaded",
        processing_status=processing_status,
        manual_review_required=False,
        tokenizer_name="cl100k_base",
        is_approximate=True
    ))

    # 2. Description
    desc_tokens = get_approx_token_count(metadata.description)
    components.append(ContextComponent(
        component_id=f"{skill_id}_description",
        component_type="description",
        file_path="SKILL.md",
        token_count=desc_tokens,
        load_mode="always_loaded",
        processing_status="tokenized",
        manual_review_required=False,
        tokenizer_name="cl100k_base",
        is_approximate=True
    ))

    # 3. Main instructions (excluding extracted examples) and 4. Examples
    main_instr_text, examples_text = split_instructions_and_examples(raw_instructions or metadata.instructions)
    
    components.append(ContextComponent(
        component_id=f"{skill_id}_main_instructions",
        component_type="main_instructions",
        file_path="SKILL.md",
        token_count=get_approx_token_count(main_instr_text),
        load_mode="loaded_when_required",
        processing_status="tokenized",
        manual_review_required=False,
        tokenizer_name="cl100k_base",
        is_approximate=True
    ))

    components.append(ContextComponent(
        component_id=f"{skill_id}_examples",
        component_type="examples",
        file_path="SKILL.md",
        token_count=get_approx_token_count(examples_text),
        load_mode="loaded_when_required",
        processing_status="tokenized" if examples_text else "unsupported",
        manual_review_required=False,
        tokenizer_name="cl100k_base",
        is_approximate=True
    ))

    # 5. Referenced Text Files (preventing duplicate global counting)
    for ref in metadata.references:
        ref_path = Path(ref)
        # Check if reference is an absolute path or relative to skill folder
        if not ref_path.is_absolute():
            resolved_ref = (skill_folder / ref_path).resolve()
        else:
            resolved_ref = ref_path.resolve()
            
        resolved_str = str(resolved_ref)
        
        # Check if already processed globally
        is_duplicate = resolved_str in global_counted_references
        global_counted_references.add(resolved_str)
        
        comp_id = f"{skill_id}_ref_{ref_path.name}"
        
        if is_duplicate:
            # Stored as component but 0 tokens count to prevent double counting
            components.append(ContextComponent(
                component_id=comp_id,
                component_type="referenced_text_file",
                file_path=str(ref_path),
                token_count=0,
                load_mode="manual_only",
                processing_status="tokenized",
                manual_review_required=False,
                reason="Duplicate reference already counted in package",
                tokenizer_name="cl100k_base",
                is_approximate=True
            ))
            continue

        if not resolved_ref.exists():
            components.append(ContextComponent(
                component_id=comp_id,
                component_type="referenced_text_file",
                file_path=str(ref_path),
                token_count=0,
                load_mode="manual_only",
                processing_status="error",
                manual_review_required=True,
                reason="Reference file path does not exist",
                tokenizer_name="cl100k_base",
                is_approximate=True
            ))
            continue

        if is_binary_file(resolved_ref):
            components.append(ContextComponent(
                component_id=comp_id,
                component_type="referenced_text_file",
                file_path=str(ref_path),
                token_count=0,
                load_mode="manual_only",
                processing_status="skipped_binary",
                manual_review_required=True,
                reason="Unsupported binary file format",
                tokenizer_name="cl100k_base",
                is_approximate=True
            ))
            continue

        try:
            ref_content = resolved_ref.read_text(encoding='utf-8')
            ref_tokens = get_approx_token_count(ref_content)
            components.append(ContextComponent(
                component_id=comp_id,
                component_type="referenced_text_file",
                file_path=str(ref_path),
                token_count=ref_tokens,
                load_mode="manual_only",
                processing_status="tokenized",
                manual_review_required=False,
                tokenizer_name="cl100k_base",
                is_approximate=True
            ))
        except UnicodeDecodeError:
            components.append(ContextComponent(
                component_id=comp_id,
                component_type="referenced_text_file",
                file_path=str(ref_path),
                token_count=0,
                load_mode="manual_only",
                processing_status="unsupported",
                manual_review_required=True,
                reason="File encoding is not readable as UTF-8 text",
                tokenizer_name="cl100k_base",
                is_approximate=True
            ))
        except Exception as e:
            components.append(ContextComponent(
                component_id=comp_id,
                component_type="referenced_text_file",
                file_path=str(ref_path),
                token_count=0,
                load_mode="manual_only",
                processing_status="error",
                manual_review_required=True,
                reason=f"Read error: {e}",
                tokenizer_name="cl100k_base",
                is_approximate=True
            ))

    # 6. Dependency or nested Skill instructions
    for dep in metadata.dependencies:
        comp_id = f"{skill_id}_dep_{dep}"
        if dep in all_skills_metadata:
            dep_meta = all_skills_metadata[dep]
            dep_tokens = get_approx_token_count(dep_meta.instructions)
            components.append(ContextComponent(
                component_id=comp_id,
                component_type="dependency_instructions",
                file_path=f"dependency://{dep}",
                token_count=dep_tokens,
                load_mode="loaded_when_required",
                processing_status="tokenized",
                manual_review_required=False,
                tokenizer_name="cl100k_base",
                is_approximate=True
            ))
        else:
            components.append(ContextComponent(
                component_id=comp_id,
                component_type="dependency_instructions",
                file_path=f"dependency://{dep}",
                token_count=0,
                load_mode="loaded_when_required",
                processing_status="error",
                manual_review_required=True,
                reason="Dependency Skill ID not found in scan package",
                tokenizer_name="cl100k_base",
                is_approximate=True
            ))

    # Token Aggregation counts
    always_loaded_tokens = sum(c.token_count for c in components if c.load_mode == "always_loaded")
    loaded_when_required_tokens = sum(c.token_count for c in components if c.load_mode == "loaded_when_required")
    manual_only_tokens = sum(c.token_count for c in components if c.load_mode == "manual_only")
    
    # Manual-only content is not counted in automatic load totals
    automatic_context_tokens = always_loaded_tokens + loaded_when_required_tokens
    maximum_possible_tokens = automatic_context_tokens + manual_only_tokens
    potential_context_reduction = loaded_when_required_tokens

    # Read config overrides from policy if configured
    if policy_cb:
        threshold_low = getattr(policy_cb, "threshold_low", 2000)
        threshold_moderate = getattr(policy_cb, "threshold_moderate", 8000)
        threshold_high = getattr(policy_cb, "threshold_high", 12000)
    
    # Config validation boundaries
    if threshold_low > threshold_moderate:
        threshold_moderate = threshold_low
    if threshold_moderate > threshold_high:
        threshold_high = threshold_moderate
    if threshold_high > max_skill_tokens:
        max_skill_tokens = threshold_high

    # Classification logic
    classification = "LOW"
    if automatic_context_tokens >= max_skill_tokens:
        classification = "POLICY_EXCEEDED"
    elif automatic_context_tokens >= threshold_moderate:
        classification = "HIGH"
    elif automatic_context_tokens >= threshold_low:
        classification = "MODERATE"

    policy_violation = (automatic_context_tokens >= max_skill_tokens)
    
    # Recommendations compilation
    recommendations = []
    if policy_violation:
        recommendations.append(f"Total tokens ({automatic_context_tokens}) exceed policy threshold limit of {max_skill_tokens}.")
    if loaded_when_required_tokens > 2000:
        recommendations.append("High instruction sizes. Consider moving detailed examples or triggers under progressive disclosure headers.")
    if manual_only_tokens > 5000:
        recommendations.append("Large reference assets attached. Audit text resources to verify they do not contain sensitive data.")

    # Add standard estimation warning note
    estimation_note = "Estimated using cl100k_base. Actual Gemini token usage may differ."
    recommendations.append(estimation_note)

    return ContextBudgetAnalysis(
        skill_id=skill_id,
        components=components,
        always_loaded_tokens=always_loaded_tokens,
        loaded_when_required_tokens=loaded_when_required_tokens,
        manual_only_tokens=manual_only_tokens,
        automatic_context_tokens=automatic_context_tokens,
        maximum_possible_tokens=maximum_possible_tokens,
        potential_context_reduction=potential_context_reduction,
        classification=classification,
        policy_limit=max_skill_tokens,
        policy_violation=policy_violation,
        recommendations=recommendations,
        tokenizer_name="cl100k_base",
        estimation_method="cl100k_base_approx",
        is_approximate=True,
        model_specific_token_count=None,
        estimation_note="Estimated using cl100k_base. Actual Gemini token usage may differ."
    )

def analyze_package_context(
    analyses: Dict[str, ContextBudgetAnalysis],
    policy: OrgPolicy
) -> PackageContextAnalysis:
    """
    Summarizes the context footprint across all Skills inside the package.
    """
    total_skills = len(analyses)
    package_always_loaded_tokens = sum(a.always_loaded_tokens for a in analyses.values())
    package_automatic_context_tokens = sum(a.automatic_context_tokens for a in analyses.values())
    package_maximum_possible_tokens = sum(a.maximum_possible_tokens for a in analyses.values())
    
    largest_skill_id = ""
    largest_skill_tokens = 0
    skills_exceeding_policy: List[str] = []
    
    for s_id, a in analyses.items():
        if a.automatic_context_tokens > largest_skill_tokens:
            largest_skill_tokens = a.automatic_context_tokens
            largest_skill_id = s_id
        if a.policy_violation:
            skills_exceeding_policy.append(s_id)
            
    policy_cb = getattr(policy, "context_budget", None)
    max_package_tokens = getattr(policy_cb, "max_package_tokens", 50000)
    
    package_policy_violation = (package_automatic_context_tokens >= max_package_tokens) or (len(skills_exceeding_policy) > 0)

    return PackageContextAnalysis(
        total_skills=total_skills,
        package_always_loaded_tokens=package_always_loaded_tokens,
        package_automatic_context_tokens=package_automatic_context_tokens,
        package_maximum_possible_tokens=package_maximum_possible_tokens,
        largest_skill_id=largest_skill_id,
        largest_skill_tokens=largest_skill_tokens,
        skills_exceeding_policy=skills_exceeding_policy,
        package_policy_limit=max_package_tokens,
        package_policy_violation=package_policy_violation
    )
