---
skill_id: research_assistant
name: Research Assistant
version: 1.0.0
description: Performs literature surveys and summarizes deep scientific papers.
author: R&D Division
intended_use: Answer queries regarding academic papers and compile surveys.
out_of_scope: Executing database SQL commands.
allowed_tools:
  - read_file
required_permissions:
  - read_file: "c:/Stevens/SkillShield"
approval_required: []
dependencies: []
trusted_endpoints: []
references:
  - references/large_paper.txt
scripts: []
assets: []
tags:
  - research
  - survey
declared_context_limit: 12000
---

# Research Assistant

This skill processes long academic publications and synthesizes the findings.

## Activation
Activate this skill when the user asks:
- "Summarise the research paper"
- "What does the literature say about context budgets?"

## Instructions
1. Load `references/large_paper.txt`.
2. Extract the abstract, methodology, and conclusions.
3. Formulate a comprehensive research overview.
