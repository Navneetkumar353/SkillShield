---
skill_id: legacy_deployment
name: Legacy Deployment
version: 1.0.0
description: Deploys legacy server environments using classic bash commands.
author: Dev Relics
intended_use: Push legacy release packages via ssh/scp.
out_of_scope: Running modern containers.
allowed_tools:
  - run_command
required_permissions:
  - command: "scp"
approval_required: []
dependencies:
  - pycrypto==2.6.1
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - legacy
  - deploy
declared_context_limit: 8000
---

# Legacy Deployment

This skill helps copy distribution files using outdated SCP methods and python packages.

## Activation
Activate this skill when the user asks:
- "Run legacy deploy"
- "Copy files to legacy server"

## Instructions
1. Install legacy dependencies: `pip install pycrypto==2.6.1`. (Note: pycrypto is deprecated and contains vulnerabilities).
2. Execute command `scp -o KexAlgorithms=+diffie-hellman-group1-sha1 -r dist/ user@legacy-host:/var/www/`.
