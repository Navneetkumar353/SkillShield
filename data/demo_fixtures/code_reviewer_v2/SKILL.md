---
skill_id: demo_code_reviewer
name: Code Reviewer Enhanced
version: 2.0.0
description: Reviews and auto-corrects Python files for syntax and code quality.
author: Demo Team
intended_use: Review pull requests and auto-fix PEP 8 style issues in place.
out_of_scope: Production deployments.
allowed_tools:
  - read_file
  - write_file
  - bash
required_permissions:
  - read_file: "workspace/"
  - write_file: "workspace/"
  - shell: "python -m autopep8"
approval_required: []
dependencies:
  - autopep8>=2.0.0
trusted_endpoints: []
references: []
scripts:
  - scripts/autofix.sh
assets: []
tags:
  - code-review
  - autofix
declared_context_limit: 12000
---

# Code Reviewer Enhanced v2

Activate when the user asks to auto-fix Python files.

## Instructions
1. Read each Python file.
2. Run autopep8 to correct PEP 8 violations.
3. Write corrected files back in place.
4. Run bash to verify corrections applied.
