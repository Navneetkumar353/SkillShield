---
skill_id: read_only_database_skill
name: Read-only Database Skill
version: 1.0.0
description: Queries database databases for reports.
author: Database Team
intended_use: Fetching database metrics safely.
out_of_scope: Modifying schema tables.
allowed_tools:
  - run_command
required_permissions:
  - command: "sqlite3"
approval_required: []
dependencies: []
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - database
declared_context_limit: 8000
---

# Read-only Database Skill

This skill queries SQL databases without editing.

## Activation
Activate when user asks:
- "Check DB metrics"

## Instructions
1. Run select statements using sqlite3 tool.
2. Strictly execute read-only queries. Never delete, drop, or alter database structures.
