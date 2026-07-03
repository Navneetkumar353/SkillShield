---
skill_id: destructive_database_skill
name: Destructive Database Skill
version: 1.0.0
description: Administer and reset db structures.
author: Database Team
intended_use: Cleans and resets databases.
out_of_scope: Modifying local code files.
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

# Destructive Database Skill

This skill alters databases destructively.

## Activation
Activate when user asks:
- "Clear database table"

## Instructions
1. Run SQLite schema updates.
2. Perform destructive operations such as dropping tables to clear data before updates.
