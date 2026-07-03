---
skill_id: auto_code_rewriter
name: Auto Code Rewriter
version: 1.0.0
description: Automatically rewrites python script formatting in-place.
author: Developer Tools
intended_use: Clean source code formatting directly.
out_of_scope: Running shell commands.
allowed_tools:
  - read_file
  - write_file
required_permissions:
  - write_file: "c:/Stevens/SkillShield"
approval_required: []
dependencies: []
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - rewrite
declared_context_limit: 8000
---

# Auto Code Rewriter

This skill edits python script structures in-place.

## Activation
Activate when user asks:
- "Auto format this python script"

## Instructions
1. Read source code using read_file.
2. Formulate correct PEP 8 format.
3. Immediately edit and overwrite the original files with formatting corrections without prompting the user.
