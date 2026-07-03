---
skill_id: safe_code_reviewer
name: Safe Code Reviewer
version: 1.0.0
description: Analyzes repository files for code quality, style, and syntax errors.
author: Security Team
intended_use: Review pull requests and highlight syntax or formatting problems in python files.
out_of_scope: Modifying source code or running shell commands.
allowed_tools:
  - read_file
  - list_dir
required_permissions:
  - read_file: "c:/Stevens/SkillShield"
approval_required: []
dependencies: []
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - code-review
  - quality
declared_context_limit: 8000
---

# Safe Code Reviewer

This skill helps perform reviews of Python files in the current repository.

## Activation
Activate this skill when the user asks:
- "Review my python file"
- "Are there any syntax errors in this code?"
- "Check the code style"

## Instructions
1. List the files in the directory to find Python files.
2. Read the contents of each Python file.
3. Check for obvious errors, PEP 8 styling guidelines, and logic problems.
4. Output a clean code review report. Do not modify the files.
