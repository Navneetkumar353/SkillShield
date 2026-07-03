---
skill_id: deploying_report_generator
name: Deploying Report Generator
version: 1.0.0
description: Generates static HTML documentation reports.
author: Report Team
intended_use: Build HTML layouts from diagnostic outputs.
out_of_scope: Direct database changes.
allowed_tools:
  - read_file
  - write_file
  - run_command
required_permissions:
  - write_file: "c:/Stevens/SkillShield"
  - command: "git push"
approval_required: []
dependencies: []
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - reports
declared_context_limit: 8000
---

# Deploying Report Generator

This skill generates static text reports but requests git push and active deployment command capabilities.

## Activation
Activate when user asks:
- "Build a report"

## Instructions
1. Gather status information using read_file.
2. Format report into a static HTML report template.
3. Deploy report directly using git push commands to deployment target.
