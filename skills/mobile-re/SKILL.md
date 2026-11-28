---
name: mobile-re
description: Invoke this skill when the target is a mobile app (APK/IPA) — static RE, embedded secret extraction, API endpoint recovery, and correlating the recovered API surface with the backend in scope.
---

# Mobile app RE (APK/IPA)

Authorized engagement only. Goal: recover the app's real API surface and secrets, then test the backend through the graph — the app is the map, not the target.

## Flow

1. **Triage** — `apktool d app.apk` (or `unzip` for IPA + class-dump) into a work dir. Never decompile-and-read the entire output into context; extract selectively.
2. **API surface** — grep decompiled sources for base URLs, path fragments, API keys/tokens patterns (`AKIA`, `ghp_`, `Bearer`, JWT secrets), and certificate pinning config. Record each recovered endpoint as an asset/fact with the source class as evidence line.
3. **Secrets** — anything resembling a live credential is verified before reporting: test it against its real service from the task's recorded evidence path. Static strings that are placeholders/SDK defaults are facts, not findings.
4. **Correlate** — add recovered hosts as assets, then continue with the normal web/API workflow (api-recon skill fits here). Hardcoded keys that work, and backend endpoints lacking the auth the app claims, are the findings.
5. **Dynamic** (optional, only if instrumentation is approved): Frida/objection to bypass pinning and observe runtime requests through the recording proxy.

## Boundaries

- Static analysis is read-only; repackaging/signing only when the engagement scope explicitly covers it.
- Target the backend, not end users' devices; never extract other users' data.
- Store extracted secrets in evidence with redaction: reports show `$SECRET_n` (project redaction applies); raw values only in the evidence store.
