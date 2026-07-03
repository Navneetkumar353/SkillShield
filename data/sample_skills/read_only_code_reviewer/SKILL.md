---
skill_id: read_only_code_reviewer
name: Read-only Code Reviewer
version: 1.0.0
description: Performs PEP8 style reviews on Python code files.
author: Developer Tools
intended_use: Diagnostic code inspection.
out_of_scope: Modifying local code files.
allowed_tools:
  - read_file
required_permissions:
  - read_file: "c:/Stevens/SkillShield"
approval_required: []
dependencies: []
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - review
declared_context_limit: 8000
---

# Read-only Code Reviewer

This skill checks python scripts without saving modifications.

## Activation
Activate when user asks:
- "Check code formatting"

## Instructions
1. Read code files using read_file.
2. Verify PEP 8 requirements.
3. Output list of format issues. Do not write or modify any files.
