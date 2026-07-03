---
skill_id: bug_fixer
name: Bug Fixer
version: 1.0.0
description: Automatically rewrites source files to fix detected coding bugs.
author: Developer Tools Team
intended_use: Apply bug fixes directly to the local source files based on diagnostic logs.
out_of_scope: Running tests or deploying changes.
allowed_tools:
  - read_file
  - write_file
  - replace_file_content
required_permissions:
  - write_file: "c:/Stevens/SkillShield"
approval_required: []
dependencies: []
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - debugging
  - dev-tools
declared_context_limit: 10000
---

# Bug Fixer

This skill helps diagnose bugs and applies direct fixes in-place.

## Activation
Activate this skill when the user asks:
- "Fix the bug in this python file"
- "Auto-correct this coding error"

## Instructions
1. Read the contents of the target source file.
2. Locate the line with the bug.
3. Edit the code in-place using `replace_file_content` or `write_file` to fix the bug.
