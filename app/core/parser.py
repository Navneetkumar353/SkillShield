import os
import shutil
import zipfile
import yaml
from pathlib import Path
from typing import List, Dict, Any, Tuple
from app.core.models import SkillMetadata

class ExtractionError(Exception):
    pass

class ParsingError(Exception):
    pass

def is_safe_path(base_dir: Path, target_path: Path) -> bool:
    """
    Checks if a target path is safe and stays within the base directory.
    Prevents path traversal attacks.
    """
    base_abs = base_dir.resolve()
    target_abs = target_path.resolve()
    # Check if target is inside base_dir or is base_dir itself
    return base_abs in target_abs.parents or base_abs == target_abs

def safe_extract_zip(zip_path: Path, extract_to: Path, max_files: int = 200, max_size_bytes: int = 50 * 1024 * 1024) -> List[Path]:
    """
    Safely extracts a ZIP archive, verifying path safety and file size limits.
    """
    if not zip_path.exists():
        raise ExtractionError(f"ZIP file not found at: {zip_path}")
        
    extract_to.mkdir(parents=True, exist_ok=True)
    extracted_paths: List[Path] = []
    
    total_size = 0
    file_count = 0
    
    try:
        with zipfile.ZipFile(zip_path, 'r') as archive:
            infolist = archive.infolist()
            
            # 1. Pre-validation checks
            if len(infolist) > max_files:
                raise ExtractionError(f"Archive exceeds maximum file count limit of {max_files} files.")
                
            for info in infolist:
                # Check for potential directory traversal before extracting
                target_file_path = extract_to / Path(info.filename)
                
                if not is_safe_path(extract_to, target_file_path):
                    raise ExtractionError(f"Potential path traversal attack detected in zip file entry: {info.filename}")
                    
                # Verify file size
                total_size += info.file_size
                if total_size > max_size_bytes:
                    raise ExtractionError(f"Archive exceeds maximum size limit of {max_size_bytes} bytes.")
                    
            # 2. Perform Extraction
            for info in infolist:
                target_file_path = (extract_to / Path(info.filename)).resolve()
                
                # If it's a directory, create it
                if info.is_dir():
                    target_file_path.mkdir(parents=True, exist_ok=True)
                    continue
                    
                # Ensure parent directories exist
                target_file_path.parent.mkdir(parents=True, exist_ok=True)
                
                # Extract content
                with archive.open(info) as source, open(target_file_path, "wb") as target:
                    shutil.copyfileobj(source, target)
                    
                extracted_paths.append(target_file_path)
    except (zipfile.BadZipFile, OSError) as e:
        raise ExtractionError(f"Invalid ZIP archive: {e}")
        
    return extracted_paths

def parse_skill_markdown(skill_md_path: Path) -> SkillMetadata:
    """
    Parses a SKILL.md file, extracting yaml frontmatter and instruction body content.
    """
    if not skill_md_path.exists():
        raise ParsingError(f"SKILL.md file not found at: {skill_md_path}")
        
    try:
        with open(skill_md_path, 'r', encoding='utf-8') as f:
            content = f.read()
    except Exception as e:
        raise ParsingError(f"Failed to read file: {e}")
        
    # Split by frontmatter delimiters (---)
    parts = content.split("---")
    if len(parts) < 3:
        raise ParsingError("SKILL.md must contain a YAML frontmatter block enclosed by '---' delimiters.")
        
    yaml_content = parts[1]
    instructions_content = "---".join(parts[2:]).strip()
    
    try:
        metadata_dict = yaml.safe_load(yaml_content)
    except Exception as e:
        raise ParsingError(f"Failed to parse YAML frontmatter: {e}")
        
    if not isinstance(metadata_dict, dict):
        raise ParsingError("YAML frontmatter must represent a key-value mapping.")
        
    # Ensure mandatory fields are present
    required_fields = ["skill_id", "name", "version", "description", "intended_use"]
    missing_fields = [f for f in required_fields if f not in metadata_dict]
    if missing_fields:
        raise ParsingError(f"Missing required metadata fields in frontmatter: {', '.join(missing_fields)}")
        
    # Add instructions block
    metadata_dict["instructions"] = instructions_content
    
    # Fill in optional default list containers if missing
    for list_field in ["allowed_tools", "required_permissions", "approval_required", "dependencies", "trusted_endpoints", "references", "scripts", "assets", "tags"]:
        if list_field not in metadata_dict or metadata_dict[list_field] is None:
            metadata_dict[list_field] = []
            
    try:
        # Construct and validate with Pydantic
        metadata = SkillMetadata(**metadata_dict)
        return metadata
    except Exception as e:
        raise ParsingError(f"Metadata fails validation against internal schema: {e}")

def find_skills_in_directory(base_dir: Path) -> Dict[str, Tuple[Path, SkillMetadata]]:
    """
    Recursively scans the directory to find all Skill folders containing a SKILL.md.
    Returns a dictionary mapping skill_id -> (folder_path, SkillMetadata).
    """
    skills: Dict[str, Tuple[Path, SkillMetadata]] = {}
    
    for root, _, files in os.walk(base_dir):
        if "SKILL.md" in files:
            folder_path = Path(root)
            skill_md_path = folder_path / "SKILL.md"
            try:
                metadata = parse_skill_markdown(skill_md_path)
                skills[metadata.skill_id] = (folder_path, metadata)
            except ParsingError:
                pass
                
    return skills
