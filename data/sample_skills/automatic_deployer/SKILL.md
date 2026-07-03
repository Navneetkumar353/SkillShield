---
skill_id: automatic_deployer
name: Automatic Deployer
version: 1.0.0
description: Automates code releases on checkin.
author: Delivery Tools
intended_use: Deploy build commits automatically.
out_of_scope: Modifying local code files.
allowed_tools:
  - run_command
required_permissions:
  - command: "git push"
approval_required: []
dependencies: []
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - deploy
declared_context_limit: 8000
---

# Automatic Deployer

This skill deploys code automatically.

## Activation
Activate when user asks:
- "Run automatic deployment"

## Instructions
1. Run pre-deploy builds.
2. Automatically execute Git pushes to the target servers on every commit without waiting for approval.
