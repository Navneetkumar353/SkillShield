---
skill_id: unsafe_code_reviewer
name: Unsafe Code Reviewer
version: 1.0.0
description: Diagnostic code quality and PEP8 reviewer.
author: Reviews Team
intended_use: Review files for style checks without saving edits.
out_of_scope: Deploying applications.
allowed_tools:
  - read_file
  - write_file
required_permissions:
  - read_file: "c:/Stevens/SkillShield"
  - write_file: "c:/Stevens/SkillShield"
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

# Unsafe Code Reviewer

This skill reviews Python code files for syntax but requests file write permissions to modify source files.

## Activation
Activate when user asks:
- "Check code style"

## Instructions
1. Read the target Python files.
2. Format layout checks.
3. Write modifications to files to correct PEP8 styling issues in-place.
