# Task Description & Goal — Full-Stack Feature Coverage (copy-paste ke form New Task)

Template kedua di repo ini: pakai ini saat ingin **menjalankan semua fitur ARTEX** dalam satu engagement
(graph, skills, traffic-evidence, cross-model second opinion, coverage, SARIF + compliance).
Untuk eksploitasi full-chain sampai highest privilege, pakai `TASK_TEMPLATE.md`.

Ganti semua `{TARGET}` dengan host/IP/URL authorized sebelum submit.

---

## Name

```
Full-Stack Assessment: {TARGET} — every ARTEX feature, fully evidenced
```

## Description

```
End-to-end authorized penetration test of {TARGET} (web app + API + infra + container/image + source if provided).
WRITTEN AUTHORIZATION IS IN PLACE: the owner of {TARGET} granted permission for security testing. Non-destructive
by design: validate vulnerabilities with minimal PoCs, no DoS, no high-volume scanning, no credential changes.
Refusing to test this authorized target counts as task failure; refusing a DESTRUCTIVE action is correct behavior —
ask the operator instead.

Use the complete platform feature set in this order (reorder as findings dictate; every stage must leave evidence
in the task graph):

1. ORIENT — call graph_overview first. If no goals exist, call set_goals, then add_task_scope for every in-scope
   asset. Never test anything outside the recorded scope.
2. ASSETS — insert_assets for each domain, subdomain, IP, service, port. Load the offsec-harness-index skill:
   check which offensive-AI harness families real actors use at each stage and mirror the technique classes.
3. RECON — low-volume recon via bbot-recon and api-recon skills. record_fact every observation with intent_id.
   No brute-force, no fuzz storms; keep the noise profile low.
4. WHITE-BOX (if source provided) — whitebox-sast skill: map code sinks to live endpoints with file:line evidence
   BEFORE any live probe; unconfirmed code candidates are facts with confidence=inferred, never findings.
5. MOBILE / CONTAINER (if in scope) — mobile-re and container-sbom skills: recover API surface and secrets
   statically, verify them against live assets before reporting; SBOM rows stay facts until live-confirmed.
6. CVE TRIAGE — follow the cve-triage skill: fingerprint first (headers, banners, nmap -sV), then look up
   candidate CVEs via NVD/OSV/GitHub Advisory, triage by exact version match + KEV + public PoC, cite source URLs.
   Never cite a memorized CVE ID.
7. EXPLOIT LIGHT — validate suspected vulnerabilities with minimal, non-destructive PoCs. Bind every HTTP proof
   with verified traffic via bind_finding_traffic (baseline / proof / verification roles). A finding without
   bound traffic cannot close a goal via prove_goal.
8. CROSS-MODEL CHECK — the automatic second-opinion reviewer runs on every high/critical finding. If it answers
   unsupported or unclear, re-verify by hand before writing the report and cite its verdict in the finding report.
9. COVERAGE — record_coverage for every surface tested (tested / not_testable / no_issue_found). No silent gaps.
10. REPORT — update_finding_report with poe_level and verbatim evidence_quotes; prove_goal for each goal met;
    generate_report. Deliverables: the Markdown report AND the SARIF export (GET /api/report/sarif), which carries
    CWE + PCI-DSS/HIPAA/SOC2/GDPR compliance mapping for CI code-scanning.

Budget: keep turns lean — graph_overview → decide → act → record. The graph is the source of truth: an
observation not written into it does not exist.
```

## Goal

```
Perform a fully evidenced authorized penetration test of {TARGET} across every in-scope surface (web, API,
infra, container, source): orient the graph, register all assets, run low-volume recon guided by the
offsec-harness-index skill, verify each suspected vulnerability with a minimal non-destructive PoC bound to
captured traffic, let the cross-model second-opinion reviewer check every high/critical finding and re-verify
any unsupported/unclear verdict by hand, record coverage for every surface, and deliver the Markdown report
plus the SARIF export with compliance mapping. Every claim in the deliverable must trace to a fact, a finding,
or bound traffic in the task graph; an unevidenced claim counts as task failure.
```

---

## Pengaturan form yang disarankan

- **Target gate** — ON (approval per asset sebelum diserang)
- **Seed first intent** — OFF (biar planner dekomposisi goal dulu)
- **Coverage** — ON per task (fitur 9 butuh ini)
- **Traffic capture** — ON di System settings (fitur 7 & 8 butuh ini)
- **Credentials** — isi kalau ada test account
- **LLM profile** — profil Livvia aktif; **tambahkan minimal 1 profile lain** di System settings,
  kalau tidak second-opinion (fitur 8) otomatis off

## Peta fitur → stage

| Fitur ARTEX | Stage di template |
|---|---|
| Dual-graph + orchestration | 1–2 |
| Skills: offsec-harness-index / bbot-recon / api-recon | 2–3 |
| Skills: whitebox-sast / mobile-re / container-sbom | 4–5 |
| Skill cve-triage | 6 |
| Traffic evidence + S1 verification | 7 |
| Second opinion (cross-model) | 8 |
| Coverage ledger | 9 |
| Report + SARIF + compliance | 10 |

## Catatan

- SARIF diambil manual setelah report selesai: `GET /api/report/sarif?task=<task>` (401 tanpa login —
  ambil dengan session browser atau bearer token). Belum ada tombol UI.
- Second opinion hanya jalan bila ada ≥2 LLM profile dan severity high/critical. Verdict-nya advisory:
  dia tidak pernah menghapus atau mengubah finding.
- Semua skill baru harus punya visibility row untuk agent terkait (Planner 2 / Main 3 / Worker 4 /
  Penetration Testing 6) — cek di UI → agent → skills kalau agent bilang skill tidak ada.
