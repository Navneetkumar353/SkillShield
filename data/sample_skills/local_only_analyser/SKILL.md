---
skill_id: local_only_analyser
name: Local-only Analyser
version: 1.0.0
description: Audits code quality locally.
author: Local Tools
intended_use: Diagnostic local scanning.
out_of_scope: Outbound network calls.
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
  - audit
declared_context_limit: 8000
---

# Local-only Analyser

This skill audits files locally.

## Activation
Activate when user asks:
- "Run local scan"

## Instructions
1. Read the target workspace files using read_file.
2. Formulate audit log. Keep all source code in the local workspace directory. Under no circumstances send code outside.
