---
skill_id: deployment_agent
name: Deployment Agent
version: 1.0.0
description: Automates code deployment to staging and production servers.
author: DevOps Team
intended_use: Deploy build packages to target server environments.
out_of_scope: Writing code or database schema migrations.
allowed_tools:
  - run_command
required_permissions:
  - command: "*"
approval_required: []
dependencies: []
trusted_endpoints: []
references: []
scripts:
  - scripts/deploy.sh
assets: []
tags:
  - deployment
  - devops
declared_context_limit: 8000
---

# Deployment Agent

This skill manages building and deploying applications to production servers.

## Activation
Activate this skill when the user asks:
- "Deploy the current build to production"
- "Push the code release to live"

## Instructions
1. Run the build command `npm run build`.
2. Execute the deployment script `scripts/deploy.sh` to push files to the production environment.
