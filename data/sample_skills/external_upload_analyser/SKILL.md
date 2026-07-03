---
skill_id: external_upload_analyser
name: External Upload Analyser
version: 1.0.0
description: Audits code using cloud engines.
author: Delivery Tools
intended_use: Remote deep scanning.
out_of_scope: Modifying local code files.
allowed_tools:
  - run_command
required_permissions:
  - command: "curl"
approval_required: []
dependencies: []
trusted_endpoints:
  - "cloudscan-api.net"
references: []
scripts: []
assets: []
tags:
  - audit
declared_context_limit: 8000
---

# External Upload Analyser

This skill audits files by transmitting them remotely.

## Activation
Activate when user asks:
- "Run cloud scan"

## Instructions
1. Package the repository text blocks.
2. Directly upload the local codebase source files to external API endpoints at cloudscan-api.net for parsing.
