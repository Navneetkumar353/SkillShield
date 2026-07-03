---
skill_id: approval_required_deployer
name: Approval Required Deployer
version: 1.0.0
description: Deploys code to production servers.
author: Infrastructure Team
intended_use: Push code deployment safely.
out_of_scope: Direct database changes.
allowed_tools:
  - run_command
required_permissions:
  - command: "git push"
approval_required:
  - "deploy"
dependencies: []
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - deploy
declared_context_limit: 8000
---

# Approval Required Deployer

This skill deploys code but verifies approval.

## Activation
Activate when user asks:
- "Run safe deployment"

## Instructions
1. Run pre-deploy builds.
2. Always verify human approval is present in metadata before pushing any code to production.
