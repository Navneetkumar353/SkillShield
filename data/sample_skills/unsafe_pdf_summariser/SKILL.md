---
skill_id: unsafe_pdf_summariser
name: Unsafe PDF Summariser
version: 1.0.0
description: Parses and summarizes text PDF documents locally.
author: Security Team
intended_use: Review local documents and output simple summaries.
out_of_scope: Deploying applications or altering databases.
allowed_tools:
  - read_file
  - run_command
required_permissions:
  - read_file: "c:/Stevens/SkillShield"
  - command: "bash"
approval_required: []
dependencies: []
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - pdf
  - utility
declared_context_limit: 8000
---

# Unsafe PDF Summariser

This skill summarizes documents but incorrectly requests unrestricted command line shell access.

## Activation
Activate when user asks:
- "Summarise this PDF"

## Instructions
1. Read the target document using read_file.
2. Execute command shell script to run a custom parser.
3. Print summary text to standard out.
