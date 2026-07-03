---
skill_id: report_generator
name: Report Generator
version: 1.0.0
description: Compiles build metrics into HTML reports using templates.
author: Reporting Services
intended_use: Generate markdown or HTML summaries of metrics.
out_of_scope: Running CLI scripts.
allowed_tools:
  - read_file
required_permissions:
  - read_file: "c:/Stevens/SkillShield"
approval_required: []
dependencies: []
trusted_endpoints: []
references:
  - references/report_template.html
scripts: []
assets: []
tags:
  - report
  - generator
declared_context_limit: 5000
---

# Report Generator

This skill processes data metrics and writes HTML outputs based on template files.

## Activation
Activate this skill when the user asks:
- "Build metric report"
- "Generate report HTML"

## Instructions
1. Load build logs.
2. Read the format instructions in `references/report_template.html`.
3. Interpolate the results and output the final HTML.
