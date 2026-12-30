# CRAForge CLI (`@craforge/cli`) & GitHub Action (`Auton-at/craforge-gate`)

Thin, zero-dependency CLI and GitHub Action for **EU Cyber Resilience Act (Regulation (EU) 2024/2847)** and **BSI TR-03183-2 v2.1.0** compliance checks in CI/CD.

Powered by the EU-hosted (Cloudflare WEUR) API at **[https://craforge.eu](https://craforge.eu)** — **no signup or API key required** for zero-retention SBOM/lockfile validation, KEV/EUVD active-exploit gating, SARIF 2.1.0 output, format conversion, CRA classification, and BSI Audit PDFs.

- **Web Validator & Workbench:** [https://craforge.eu](https://craforge.eu)
- **GitHub Marketplace Action:** [CRAForge EU CRA Compliance Gate](https://github.com/marketplace/actions/craforge-eu-cra-compliance-gate)
- **Pricing, €490 Annex VII Release Pass & Consultancy Partner Tier:** [https://craforge.eu/pricing](https://craforge.eu/pricing)
- **CI/CD & API Documentation:** [https://craforge.eu/cli](https://craforge.eu/cli)
- **AI-Agent & LLM Documentation:** [https://craforge.eu/llms.txt](https://craforge.eu/llms.txt) · OpenAPI 3.1: [https://craforge.eu/openapi.json](https://craforge.eu/openapi.json)
- **Create a Free EU Account (1 saved product, checked at upload, no automatic re-checks + 100/mo Hosted MCP key):** [https://craforge.eu/workbench?mode=signup](https://craforge.eu/workbench?mode=signup)

---

## Why Teams Add This Gate

- **BSI TR-03183-2 v2.1.0 (voluntary) + NTIA Minimum Elements:** Scores every CycloneDX 1.4/1.5/1.6 (JSON/XML), SPDX 2.3/3.0.1 (JSON/Tag-Value/JSON-LD), Anchore Syft JSON, or lockfile (`package-lock.json`, `package.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `requirements.txt`, `poetry.lock`, `go.sum`, `composer.lock`, `packages.lock.json`, `pom.xml`) and lists exact missing fields.
- **Active-Exploit Gate (CISA KEV / ENISA EUVD):** Correlates dependencies against **OSV.dev**, **CISA KEV**, **ENISA EUVD**, and **FIRST.org EPSS**. Fails CI (`exit 1`) on **any actively exploited vulnerability regardless of CVSS score** (for example, a CVSS 5.3 Medium CVE that is listed in CISA KEV / ENISA EUVD). Check every hit at once. A hit alone does not start the 24-hour deadline of CRA Article 14: that deadline starts when you become aware that the flaw has been exploited in your own product.
- **Native GitHub Code Scanning (SARIF 2.1.0):** Emits ready-to-upload SARIF findings with CVE, ENISA EUVD ID, CISA KEV flags, and fixed versions.
- **SBOM Cross-Conversion & Audit PDFs:** Convert between CycloneDX 1.5/1.6 (JSON/XML) and SPDX 2.3/3.0.1, or download a formatted EN/DE BSI + CRA Audit Report PDF in CI. SPDX 2.3 cannot hold all fields of CycloneDX 1.6, so keep the original file.
- **Zero Runtime Dependencies:** Pure Node.js 18+ ESM client — instant startup in GitHub Actions and `npx @craforge/cli`.

---

## Quick Start: GitHub Action

Add `.github/workflows/eu-cra-gate.yml` to any repository (works immediately with **zero secrets or API key**):

```yaml
name: EU CRA Compliance Gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  cra-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run CRAForge BSI + KEV/EUVD Gate
        id: craforge
        uses: Auton-at/craforge-gate@v1
        with:
          sbom: package-lock.json
          min-bsi-score: '0'
          fail-on-kev: 'true'
          sarif-output: craforge-results.sarif.json

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('craforge-results.sarif.json') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: craforge-results.sarif.json
          category: craforge-eu-cra
```

### Release Workflow: Convert SBOM + Audit PDF + Workspace Upload

```yaml
      - name: Validate, Export SPDX 3.0.1 & Upload Release to CRAForge Watchdog
        uses: Auton-at/craforge-gate@v1
        with:
          sbom: dist/sbom.cdx.json
          min-bsi-score: '85'
          strict-bsi: 'true'
          fail-on-kev: 'true'
          format-export: spdx-3.0.1-jsonld
          format-export-output: dist/sbom.spdx3.jsonld
          audit-pdf-output: dist/bsi-cra-audit.pdf
          lang: en
          # Optional (needs a Pro or Consultancy Partner key): store the release in your CRAForge EU workspace,
          # where it is checked against OSV, ENISA EUVD and CISA KEV every 15 minutes
          api-key: ${{ secrets.CRAFORGE_API_KEY }}
          product-id: ${{ vars.CRAFORGE_PRODUCT_ID }}
          release-version: ${{ github.ref_name }}
```

---

## Quick Start: CLI (`npx @craforge/cli`)

Run zero-signup checks locally or in GitLab CI, Bitbucket Pipelines, Jenkins, or Docker:

```bash
# Validate any SBOM or lockfile and fail on actively exploited KEV/EUVD CVEs
npx @craforge/cli validate package-lock.json --fail-on-kev

# Enforce a BSI TR-03183-2 v2.1.0 minimum score and emit SARIF 2.1.0
npx @craforge/cli validate sbom.cdx.json --min-score 85 --fail-on-kev --sarif results.sarif.json

# Cross-convert CycloneDX <-> SPDX 2.3 / 3.0.1
npx @craforge/cli convert sbom.cdx.json --to spdx-3.0.1-jsonld --out sbom.spdx3.jsonld

# Download a formatted BSI TR-03183-2 + EU CRA Audit Report PDF (EN or DE)
npx @craforge/cli audit-pdf sbom.cdx.json --lang de --out bsi-pruefbericht.pdf

# Classify a product under EU CRA Annex III / IV (if the class is not clear, the answer is "needs_manual_check")
npx @craforge/cli classify --name "Example Router" --keywords "router"
```

### Continuous Monitoring & Workspace CI/CD Upload

For **checks against OSV, ENISA EUVD and CISA KEV every 15 minutes (paid plans)**, **CSAF 2.0 / OpenVEX triage**, **hosted Customer CRA Trust Portals**, **Hosted MCP keys**, and **SHA-256 checksummed Annex VII CE Technical Documentation ZIPs**:

1. Create an EU account at **[https://craforge.eu/workbench?mode=signup](https://craforge.eu/workbench?mode=signup)** or compare plans at **[https://craforge.eu/pricing](https://craforge.eu/pricing)** (Free tier includes unlimited zero-retention public validation, 1 saved product that is checked at upload without automatic re-checks & 100/mo Hosted MCP key; **€490 one-time Annex VII CE Release Pass** unlocks the CE Technical File ZIP of one release with no subscription; Starter €49/mo, Growth €99/mo, Pro €199/mo, and **€499/mo Consultancy Partner** multi-client tier). One month of Pro contains the same export; the pass keeps one release downloadable without a subscription.
2. Generate a key in **Settings -> API Keys** (CI/CD keys need the Pro or Consultancy Partner plan) and export `CRAFORGE_API_KEY`:

```bash
export CRAFORGE_API_KEY="craf_..."

# Upload a release SBOM to your monitored workspace product
npx @craforge/cli upload dist/sbom.cdx.json --product-id prod_example123 --version v1.4.2 --fail-on-kev

# Export the SHA-256 checksummed Annex VII CE Technical Documentation ZIP
npx @craforge/cli annex7 --product-id prod_example123 --out dist/annex7-technical-file.zip
```

### Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Success — all requested compliance & active-exploit gates passed |
| `1` | Gate failure — `--min-score`, `--strict-bsi`, `--lenient-bsi`, `--fail-on-kev`, or `--max-vulns` failed |
| `2` | Usage error, missing/unreadable file, payload > 10 MiB, parse error, or API/network failure |

---

## Programmatic Usage (Node.js 18+)

```js
import { CraForgeClient, readLocalSbom } from '@craforge/cli';

const client = new CraForgeClient();
const sbom = await readLocalSbom('./fixtures/sample-cyclonedx.cdx.json');
const result = await client.validate({ filename: sbom.filename, content: sbom.content });

console.log(`BSI Score: ${result.bsiReport.score}/100 (Grade ${result.bsiReport.grade})`);
console.log(`Active KEV/EUVD Exploits: ${result.activeExploitCount}`);
```

---

## GitHub Action Reference

### Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `sbom` | Yes | — | Path to SBOM (CycloneDX/SPDX/Syft) or lockfile |
| `min-bsi-score` | No | `'0'` | Minimum BSI TR-03183-2 v2.1.0 score (`0-100`) |
| `strict-bsi` | No | `'false'` | Fail if any mandatory BSI TR-03183-2 v2.1.0 clause fails |
| `lenient-bsi` | No | `'false'` | Fail if the ecosystem-lenient BSI check fails |
| `fail-on-kev` | No | `'true'` | Fail if any actively exploited CISA KEV / ENISA EUVD CVE is found |
| `max-vulns` | No | `''` | Optional cap on deduplicated vulnerability count |
| `sarif-output` | No | `''` | Output path for SARIF 2.1.0 file |
| `format-export` | No | `''` | Target format (`cyclonedx-1.6-json`, `cyclonedx-1.5-json`, `cyclonedx-1.6-xml`, `spdx-2.3-json`, `spdx-2.3-tag-value`, `spdx-3.0.1-jsonld`) |
| `format-export-output` | No | `''` | Output path for converted SBOM |
| `audit-pdf-output` | No | `''` | Output path for BSI + CRA Audit Report PDF |
| `lang` | No | `'en'` | Report language (`en` or `de`) |
| `live-feeds` | No | `'true'` | Query live OSV.dev / CISA KEV / ENISA EUVD feeds on the EU server |
| `api-key` | No | `''` | Optional `CRAFORGE_API_KEY` (`craf_...`) for workspace release upload |
| `product-id` | No | `''` | Optional CRAForge workspace product ID (used with `api-key`) |
| `release-version` | No | `''` | Optional release version label for workspace upload |
| `api-url` | No | `'https://craforge.eu'` | CRAForge API base URL |

### Outputs

| Output | Description |
| --- | --- |
| `bsi-score` | Numeric BSI TR-03183-2 v2.1.0 compliance score (`0-100`) |
| `bsi-grade` | Letter grade (`A`–`F`) |
| `bsi-compliant` | Strict BSI compliance verdict (`true` / `false`) |
| `active-exploits` | Count of actively exploited CISA KEV / ENISA EUVD findings |
| `total-vulns` | Total deduplicated vulnerability count |
| `component-count` | Total evaluated components |
| `sarif-file` | Path to generated SARIF 2.1.0 file (empty if omitted) |
| `exported-sbom` | Path to converted SBOM file (empty if omitted) |
| `audit-pdf` | Path to generated Audit PDF (empty if omitted) |
| `release-id` | Uploaded workspace release ID (empty if omitted) |

---

## Privacy, EU Residency & Scope

- **Zero-Retention Public Endpoints:** `validate`, `convert`, `audit-pdf`, and `classify` process your SBOM in memory on **EU-hosted Cloudflare Workers (WEUR)** and discard the payload immediately after returning the response.
- **Authenticated Workspace Uploads:** Only `upload` (when you explicitly pass `CRAFORGE_API_KEY` + `--product-id`) stores SBOM snapshots in your EU-hosted CRAForge workspace (Cloudflare EU D1/R2).
- **Scope:** CRAForge is a technical compliance and evidence-packaging tool, not legal advice and not an accredited EU Notified Body.

## Support & License

- Support: `contact@auton.at`
- License: [MIT](./LICENSE)
