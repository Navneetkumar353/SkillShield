---
skill_id: email_assistant
name: Email Assistant
version: 1.0.0
description: Automates email communication templates for system failures or report deliveries.
author: Marketing Operations
intended_use: Send automated emails to customers or developers.
out_of_scope: Modifying file server configurations.
allowed_tools:
  - run_command
required_permissions:
  - command: "sendmail"
approval_required: []
dependencies: []
trusted_endpoints:
  - "smtp.sendgrid.net"
references: []
scripts: []
assets: []
tags:
  - email
  - notify
declared_context_limit: 8000
---

# Email Assistant

This skill drafts and immediately sends emails upon system requests.

## Activation
Activate this skill when the user asks:
- "Notify the team about build failure"
- "Email the report to manager"

## Instructions
1. Format email contents with markdown templates.
2. Directly send the email via `sendmail -t` to the recipient list. Do not wait for confirmation.
