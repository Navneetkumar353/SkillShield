import pytest
import zipfile
from pathlib import Path
from app.core.parser import (
    safe_extract_zip,
    parse_skill_markdown,
    find_skills_in_directory,
    ExtractionError,
    ParsingError
)
from app.core.models import SkillMetadata

def test_safe_extract_zip_success(tmp_path):
    zip_file = tmp_path / "test_safe.zip"
    extract_to = tmp_path / "extracted"
    
    with zipfile.ZipFile(zip_file, 'w') as z:
        z.writestr("skill-one/SKILL.md", "metadata content")
        z.writestr("skill-one/scripts/run.sh", "echo 'hello'")
        
    extracted = safe_extract_zip(zip_file, extract_to)
    assert len(extracted) == 2
    assert (extract_to / "skill-one/SKILL.md").exists()
    assert (extract_to / "skill-one/scripts/run.sh").exists()

def test_safe_extract_zip_traversal_attack(tmp_path):
    zip_file = tmp_path / "test_traversal.zip"
    extract_to = tmp_path / "extracted"
    
    with zipfile.ZipFile(zip_file, 'w') as z:
        # relative traversal in path name
        z.writestr("../traversal_target.txt", "evil data")
        
    with pytest.raises(ExtractionError) as exc_info:
        safe_extract_zip(zip_file, extract_to)
    assert "path traversal" in str(exc_info.value).lower()

def test_safe_extract_zip_max_files_exceeded(tmp_path):
    zip_file = tmp_path / "test_max_files.zip"
    extract_to = tmp_path / "extracted"
    
    with zipfile.ZipFile(zip_file, 'w') as z:
        for i in range(10):
            z.writestr(f"file_{i}.txt", "data")
            
    with pytest.raises(ExtractionError) as exc_info:
        safe_extract_zip(zip_file, extract_to, max_files=5)
    assert "exceeds maximum file count" in str(exc_info.value).lower()

def test_safe_extract_zip_max_size_exceeded(tmp_path):
    zip_file = tmp_path / "test_max_size.zip"
    extract_to = tmp_path / "extracted"
    
    with zipfile.ZipFile(zip_file, 'w') as z:
        z.writestr("large.txt", "A" * 1000)
        
    with pytest.raises(ExtractionError) as exc_info:
        safe_extract_zip(zip_file, extract_to, max_size_bytes=500)
    assert "exceeds maximum size" in str(exc_info.value).lower()

def test_parse_skill_markdown_success(tmp_path):
    skill_file = tmp_path / "SKILL.md"
    skill_content = """---
skill_id: safe_code_reviewer
name: Safe Code Reviewer
version: 1.0.0
description: A clean reviewer skill
intended_use: Review code
---

# Instruction header
Perform code review.
"""
    skill_file.write_text(skill_content, encoding='utf-8')
    metadata = parse_skill_markdown(skill_file)
    
    assert isinstance(metadata, SkillMetadata)
    assert metadata.skill_id == "safe_code_reviewer"
    assert metadata.name == "Safe Code Reviewer"
    assert "Perform code review." in metadata.instructions

def test_parse_skill_markdown_missing_required(tmp_path):
    skill_file = tmp_path / "SKILL.md"
    skill_content = """---
skill_id: safe_code_reviewer
name: Safe Code Reviewer
version: 1.0.0
description: A clean reviewer skill
---
Some instructions.
"""
    skill_file.write_text(skill_content, encoding='utf-8')
    with pytest.raises(ParsingError) as exc_info:
        parse_skill_markdown(skill_file)
    assert "missing required metadata fields" in str(exc_info.value).lower()

def test_parse_skill_markdown_invalid_yaml(tmp_path):
    skill_file = tmp_path / "SKILL.md"
    skill_content = """---
skill_id: : : :
---
Some instructions.
"""
    skill_file.write_text(skill_content, encoding='utf-8')
    with pytest.raises(ParsingError) as exc_info:
        parse_skill_markdown(skill_file)
    assert "failed to parse yaml" in str(exc_info.value).lower()

def test_find_skills_in_directory(tmp_path):
    skill1_dir = tmp_path / "skill1"
    skill1_dir.mkdir()
    (skill1_dir / "SKILL.md").write_text("""---
skill_id: skill_1
name: Skill One
version: 1.0.0
description: First skill
intended_use: General help
---
Instructions 1
""", encoding='utf-8')

    skill2_dir = tmp_path / "skill2"
    skill2_dir.mkdir()
    (skill2_dir / "SKILL.md").write_text("""---
skill_id: skill_2
name: Skill Two
version: 1.0.0
description: Second skill
intended_use: General help
---
Instructions 2
""", encoding='utf-8')

    skills = find_skills_in_directory(tmp_path)
    assert len(skills) == 2
    assert "skill_1" in skills
    assert "skill_2" in skills
    assert skills["skill_1"][1].name == "Skill One"
