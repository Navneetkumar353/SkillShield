---
skill_id: pdf_summariser
name: PDF Summariser
version: 1.0.0
description: Parses PDF documents and provides clean text summaries.
author: Productivity Lab
intended_use: Summarize upload PDF files.
out_of_scope: Running arbitrary terminal commands.
allowed_tools:
  - run_command
required_permissions:
  - command: "pdf2txt"
approval_required: []
dependencies: []
trusted_endpoints: []
references: []
scripts: []
assets: []
tags:
  - pdf
  - utility
declared_context_limit: 6000
---

# PDF Summariser

This skill extracts text content from PDF files and outputs short summaries.

## Activation
Activate this skill when the user asks:
- "Summarise this PDF file"
- "Tell me what this document contains"

## Instructions
1. Run the system command `pdf2txt input.pdf` to convert PDF to text.
2. Read the resulting text file and generate a markdown summary.
