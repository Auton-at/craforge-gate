import path from 'node:path';
import { CLI_VERSION } from './client.mjs';

/**
 * @param {Record<string, any>} finding
 * @returns {'error' | 'warning' | 'note'}
 */
function sarifLevel(finding) {
  if (finding.activelyExploited || finding.severity === 'CRITICAL' || finding.severity === 'HIGH') {
    return 'error';
  }
  if (finding.severity === 'MEDIUM') {
    return 'warning';
  }
  return 'note';
}

/**
 * @param {Record<string, any>} finding
 * @returns {string}
 */
function sarifSecuritySeverity(finding) {
  if (typeof finding.cvssScore === 'number' && Number.isFinite(finding.cvssScore)) {
    return finding.cvssScore.toFixed(1);
  }
  if (finding.activelyExploited) return '9.0';
  switch (finding.severity) {
    case 'CRITICAL':
      return '9.5';
    case 'HIGH':
      return '7.5';
    case 'MEDIUM':
      return '5.3';
    case 'LOW':
      return '3.1';
    default:
      return '4.0';
  }
}

/**
 * Transform a public `/api/public/validate` JSON response into a GitHub Code Scanning
 * compatible SARIF 2.1.0 document.
 *
 * @param {Record<string, any>} validateResponse
 * @param {{ artifactUri: string; toolVersion?: string }} options
 * @returns {Record<string, unknown>}
 */
export function buildSarifFromValidateResponse(validateResponse, options) {
  const version = options.toolVersion || CLI_VERSION;
  const normalizedUri = String(options.artifactUri || validateResponse.filename || 'sbom.json')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');

  const findings = Array.isArray(validateResponse.vulnerabilities) ? validateResponse.vulnerabilities : [];
  const rules = [];
  const seenRuleIds = new Set();
  const results = [];

  for (const finding of findings) {
    const ruleId = String(finding.canonicalId || finding.cveIds?.[0] || 'CRAFORGE-VULN');
    const cveIds = Array.isArray(finding.cveIds) ? finding.cveIds : [];
    const osvIds = Array.isArray(finding.osvIds) ? finding.osvIds : [];
    const affected = Array.isArray(finding.affectedComponents) ? finding.affectedComponents : [];
    const fixedVersions = Array.isArray(finding.fixedVersions) ? finding.fixedVersions : [];
    const references = Array.isArray(finding.references) ? finding.references : [];
    const euvdId = finding.euvdEntry?.id || null;
    const primaryCve = ruleId.startsWith('CVE-') ? ruleId : cveIds[0] || ruleId;

    const compList = affected
      .map((c) => c.purl || `${c.name || 'unknown'}${c.version ? `@${c.version}` : ''}`)
      .join(', ');

    const summary =
      (typeof finding.summary === 'string' && finding.summary.trim()) ||
      `Vulnerability ${ruleId} affecting ${compList || 'SBOM component'}`;

    const tags = ['security', 'eu-cra', 'sbom'];
    if (finding.activelyExploited) tags.push('active-exploit', 'cra-article-14-24h');
    if (finding.inCisaKev) tags.push('cisa-kev');
    if (finding.inEnisaEuvd) tags.push('enisa-euvd');

    const helpLines = [
      `Canonical ID: ${ruleId}`,
      cveIds.length > 0 ? `CVE(s): ${cveIds.join(', ')}` : '',
      euvdId ? `ENISA EUVD: ${euvdId}` : '',
      osvIds.length > 0 ? `OSV IDs: ${osvIds.join(', ')}` : '',
      `Severity: ${finding.severity || 'UNKNOWN'}${
        typeof finding.cvssScore === 'number' ? ` (CVSS ${finding.cvssScore})` : ''
      }`,
      typeof finding.epssPercent === 'number' ? `EPSS: ${finding.epssPercent.toFixed(2)}%` : '',
      `Actively Exploited (CISA KEV / ENISA EUVD): ${
        finding.activelyExploited ? 'YES. Check now: the 24-hour deadline (CRA Art. 14) starts when you become aware that the flaw has been exploited in your product, not with this hit.' : 'NO'
      }`,
      fixedVersions.length > 0
        ? `Fixed versions: ${fixedVersions.join(', ')}`
        : 'Fixed versions: See upstream advisory',
      compList ? `Affected components: ${compList}` : '',
    ].filter(Boolean);

    const primaryHelpUri =
      references[0] ||
      (primaryCve.startsWith('CVE-')
        ? `https://nvd.nist.gov/vuln/detail/${primaryCve}`
        : `https://osv.dev/vulnerability/${encodeURIComponent(osvIds[0] || ruleId)}`);

    if (!seenRuleIds.has(ruleId)) {
      seenRuleIds.add(ruleId);
      rules.push({
        id: ruleId,
        name: ruleId.replace(/[^A-Za-z0-9]/g, '_'),
        shortDescription: {
          text: `${ruleId}${euvdId ? ` / ${euvdId}` : ''}${
            finding.activelyExploited ? ' [ACTIVE EXPLOIT - CHECK NOW]' : ''
          }`,
        },
        fullDescription: {
          text: summary,
        },
        helpUri: primaryHelpUri,
        help: {
          text: helpLines.join('\n'),
          markdown: helpLines.map((l) => `- ${l}`).join('\n'),
        },
        defaultConfiguration: {
          level: sarifLevel(finding),
        },
        properties: {
          tags,
          precision: 'high',
          'security-severity': sarifSecuritySeverity(finding),
          activelyExploited: Boolean(finding.activelyExploited),
          inCisaKev: Boolean(finding.inCisaKev),
          inEnisaEuvd: Boolean(finding.inEnisaEuvd),
          euvdId,
        },
      });
    }

    const exploitBadge = finding.activelyExploited
      ? ` [ACTIVELY EXPLOITED — CHECK NOW${euvdId ? ` | ${euvdId}` : ''}${
          finding.inCisaKev ? ' | CISA KEV' : ''
        }]`
      : '';
    const fixNote = fixedVersions.length > 0 ? ` Fix: upgrade to ${fixedVersions.join(', ')}.` : '';

    results.push({
      ruleId,
      level: sarifLevel(finding),
      message: {
        text: `${ruleId}${exploitBadge}: ${summary}${compList ? ` Affected: ${compList}.` : ''}${fixNote}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: normalizedUri || path.basename(options.artifactUri || 'sbom.json'),
            },
            region: {
              startLine: 1,
            },
          },
        },
      ],
      partialFingerprints: {
        craforgeFindingKey: `${ruleId}|${compList}`,
      },
      properties: {
        canonicalId: ruleId,
        cveIds,
        osvIds,
        euvdId,
        cvssScore: finding.cvssScore ?? null,
        epssPercent: finding.epssPercent ?? null,
        severity: finding.severity ?? 'UNKNOWN',
        activelyExploited: Boolean(finding.activelyExploited),
        inCisaKev: Boolean(finding.inCisaKev),
        inEnisaEuvd: Boolean(finding.inEnisaEuvd),
        fixedVersions,
        affectedComponents: affected.map((c) => c.purl || c.packageQuery || c.name),
      },
    });
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'CRAForge',
            fullName: 'CRAForge EU Cyber Resilience Act SBOM & Article 14 Vulnerability Watchdog',
            version,
            informationUri: 'https://craforge.eu',
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: new Date().toISOString(),
          },
        ],
        results,
      },
    ],
  };
}
