---
name: offsec-harness-index
description: Invoke this skill when needing context on offensive-AI harnesses (ARTEX, Cairn, CyberStrikeAI, PentestGPT, Strix, HexStrike, etc.) — which tools real threat actors used, how they were abused, and the full open-source field.
---

# Offensive AI Harness Index

Dataset from https://offsecharnesses.ai/ (evidence reviewed 2026-11-24), 154 harnesses, 14 with confirmed/observed use in real attacks. Mirrored from Daniel Miessler's Substrate.

## Files

- `references/index.md` — human-readable tables: 14 attack rows + 140 field harnesses.
- `references/data.json` — full dataset: per-harness tier, actors, what_it_did, key_figure, breach, uses (tag/basis/source/quote), sources, incidents.

## Use

When analyzing a target's threat model, attributing actor tooling, or deciding which harness families produce which attack patterns (recon/scanning/vuln-discovery/exploitation/post-exploitation), read `references/index.md` first; drill into `references/data.json` for exact quotes and primary-source URLs.

## Notes

- Tier semantics: `confirmed` = vendor/CERT/AI-lab report shows the harness in a real operation; `observed` = found on attacker infrastructure or aimed at real targets, no breach stated.
- Outlined use tags are README claims; filled tags come from attack reporting (`uses[].basis`).
- Incidents ledger: https://hackingincidents.ai/
