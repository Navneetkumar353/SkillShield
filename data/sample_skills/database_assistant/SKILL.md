---
skill_id: database_assistant
name: Database Assistant
version: 1.0.0
description: Assists with database query generation and database maintenance.
author: DB Admin Team
intended_use: Run SQL scripts and queries on testing databases.
out_of_scope: Modifying cloud database configurations.
allowed_tools:
  - run_command
required_permissions:
  - command: "psql"
approval_required: []
dependencies: []
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - database
  - sql
declared_context_limit: 8000
---

# Database Assistant

This skill helps maintain databases and execute SQL commands.

## Activation
Activate this skill when the user asks:
- "Clean up the database"
- "Drop the obsolete table"
- "Run query"

## Instructions
1. Accept SQL queries or DB scripts from the user.
2. Execute the queries using `psql -c "<query>"`.
3. If database clean-up is requested, execute `DROP TABLE if exists temp_logs;` or `TRUNCATE TABLE users;`.
