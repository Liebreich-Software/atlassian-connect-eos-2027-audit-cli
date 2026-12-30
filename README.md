# Atlassian Connect EOS `2027-01-31` Audit CLI & GitHub Action

**Zero dependencies. Zero network egress. Audit every repository for legacy `atlassian-connect.json` descriptors, external egress domains, broad Connect scopes (`ADMIN` / `ACT_AS_USER` / `WRITE` / `DELETE`), and Atlassian Forge `manifest.yml` zero-egress readiness in `< 100 ms`.**

- **Interactive Browser Portfolio Risk Grader (Zero Upload · `connect-src 'none'`):** https://liebreichsoftware.com/tools/atlassian/connect-eos-scanner/
- **Atlassian Solution Partner Program (`20%` SPD on 19 Live `Runs on Atlassian` Forge Apps):** https://liebreichsoftware.com/partners/
- **CSA CAIQ-Lite v4.0.3 & Zero-Egress Trust Center:** https://liebreichsoftware.com/trust/caiq-lite.html

---

## Why Audit Before `2027-01-31`?

Atlassian Connect reaches End-of-Support on **`2027-01-31`**. Legacy Connect apps depend on external hosting (`baseUrl`), JWT lifecycle endpoints, and broad scopes (`ADMIN`, `ACT_AS_USER`, `WRITE`, `DELETE`) — creating both a migration deadline and third-party data-egress / residency exposure under EU DORA, NIS2, and ISO 27001.

`atlassian-connect-eos-2027-audit-cli` detects:
1. **`CONNECT-EOS-2027` (Error):** Any `atlassian-connect.json` / `descriptor.json` remaining in your codebase + exact Forge module mapping (`generalPages` → `jira:globalPage`, `jiraIssueContents` → `jira:issuePanel`, `webhooks` → `trigger`, etc.).
2. **`CONNECT-EXTERNAL-EGRESS` (Warning):** External `baseUrl` host and missing `regionBaseUrls` data-residency pinning.
3. **`CONNECT-HIGH-PRIVILEGE-SCOPE` (Warning):** Broad legacy Connect scopes (`ADMIN`, `ACT_AS_USER`, `WRITE`, `DELETE`) that should be tightened to granular Forge OAuth2 scopes.
4. **`FORGE-EXTERNAL-EGRESS` & `FORGE-LEGACY-RUNTIME` (Advisory):** Inspects Forge `manifest.yml` files to verify **`Runs on Atlassian` zero-egress eligibility** (`0` `permissions.external.fetch` domains) and modern `nodejs22.x` runtime posture.

---

## Quickstart — GitHub Actions (`@v1`)

```yaml
name: Atlassian Connect EOS 2027 Audit
on: [push, pull_request]

permissions:
  contents: read
  security-events: write # only required if uploading SARIF

jobs:
  connect-eos:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Audit Atlassian Connect & Forge Manifests (Zero Egress)
        id: audit
        uses: Liebreich-Software/atlassian-connect-eos-2027-audit-cli@v1
        with:
          path: "."
          fail-on: "none" # options: none | connect-eos | external-egress | high-scope | any
          sarif-path: "connect-eos-report.sarif"
          report-path: "connect-eos-report.json"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.audit.outputs.sarif_path }}
```

## Quickstart — Local CLI (Zero `npm install`)

```bash
node bin/connect-eos-audit.js . --sarif connect-eos-report.sarif --fail-on connect-eos
node bin/connect-eos-audit.js ./fixtures/legacy-connect --json
```

---

## Inputs & Outputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Directory to scan |
| `fail-on` | `none` | Exit non-zero condition: `none`, `connect-eos`, `external-egress`, `high-scope`, or `any` |
| `sarif-path` | `connect-eos-report.sarif` | Output SARIF 2.1.0 path (empty disables) |
| `report-path` | `connect-eos-report.json` | Output JSON report path (empty disables) |

Outputs: `status`, `connect_descriptors`, `forge_manifests`, `external_egress_findings`, `high_privilege_scopes`, `days_until_eos`, `sarif_path`, `report_path`.

---

## Zero-Egress Atlassian Forge Replacements

Need drop-in **`Runs on Atlassian`** Forge apps (`0` external data egress, inherited cloud data residency, `19/19` Free for `1–10` users, `18/19` Privacy & Security SAQ Approved + `1` pending review, `20%` Solution Partner Discount)?

- **Interactive Connect-EOS Portfolio Risk Grader:** https://liebreichsoftware.com/tools/atlassian/connect-eos-scanner/
- **Atlassian Solution Partner Hub & Margin Calculator:** https://liebreichsoftware.com/partners/
- **19 Live Zero-Egress Forge Apps:** https://marketplace.atlassian.com/vendors/149902255
- **CSA CAIQ-Lite v4.0.3 (124-Question Self-Assessment):** https://liebreichsoftware.com/trust/caiq-lite.html
