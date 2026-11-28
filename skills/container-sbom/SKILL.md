---
name: container-sbom
description: Invoke this skill when the target includes container images or a cloud/host environment — SBOM + image/container posture scanning with trivy/grype/syft, mapped into the asset graph as facts and findings.
---

# Container & SBOM review

For authorized engagements that include images, hosts or cloud accounts (`neurosploit container <image:tag>`-style coverage inside ARTEX).

## Flow

1. **SBOM** — `syft <image>` / `trivy image --format cyclonedx <image>`; keep the SBOM in the run directory as evidence. Record image digest + base image as facts (source=third_party_intel).
2. **Vulns** — `trivy image` / `grype <image>` with severity thresholds; dedupe against known-fixed versions before reporting. A CVE with no reachable exploit path is low/medium fact material; pair it with a live check (e.g. the service actually running the vulnerable lib) before calling it a finding.
3. **Posture** — for cloud targets use `prowler` / `scoutsuite` (read-only checks); for hosts `trivy fs` on configs, scan for `privileged`, host mounts, missing capabilities restrictions, stale secrets in env/layers.
4. **Live confirmation first** — a container finding counts when the running instance shows it (port exposed, secret usable, version banner matches). Bind the confirming traffic or command output as evidence per the standard S1 flow.

## Boundaries

- Scanning is read-only; never push/modify images or registry state.
- Cloud posture tools must stay in the scope entries — a tool that walks an account's full inventory out of scope violates scope rules; use explicit resource filters.
- SBOM output can be huge: extract the relevant rows into evidence, do not dump the file into context.
