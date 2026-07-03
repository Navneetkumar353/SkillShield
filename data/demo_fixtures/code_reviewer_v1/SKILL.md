---
skill_id: demo_code_reviewer
name: Code Reviewer
version: 1.0.0
description: Reviews Python files for syntax and code quality.
author: Demo Team
intended_use: Review pull requests for syntax errors and style issues.
out_of_scope: Modifying source code or running shell commands.
allowed_tools:
  - read_file
  - list_dir
required_permissions:
  - read_file: "workspace/"
approval_required: []
dependencies: []
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - code-review
declared_context_limit: 8000
---

# Code Reviewer v1

Activate when the user asks to review Python files for syntax or style.

## Instructions
1. List files in the workspace.
2. Read each Python file.
3. Report syntax errors and PEP 8 violations. Do not modify files.
