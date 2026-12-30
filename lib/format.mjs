/**
 * Escape arbitrary text for safe insertion into GitHub-flavored Markdown tables.
 * @param {unknown} value
 * @returns {string}
 */
export function escapeMd(value) {
  return String(value ?? '')
    .replace(/\r?\n/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`');
}

/**
 * Escape text placed inside backtick inline code spans in Markdown.
 * @param {unknown} value
 * @returns {string}
 */
export function escapeCode(value) {
  return String(value ?? '')
    .replace(/\r?\n/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'");
}

/**
 * Format a clean, scannable terminal report for `craforge validate`.
 * @param {Record<string, any>} data
 * @param {{ gateFailures: string[]; sarifFile?: string; outFile?: string }} meta
 * @returns {string}
 */
export function formatValidateTerminal(data, meta) {
  const bsi = data.bsiReport || {};
  const ntiaScore = bsi.ntiaMinimumElements?.score ?? 0;
  const activeCount = Number(data.activeExploitCount ?? 0);
  const totalVulns = Number(data.totalVulnCount ?? 0);
  const passed = meta.gateFailures.length === 0;

  const lines = [
    '',
    `CRAForge EU CRA Compliance Check — ${passed ? 'PASS (the limits you set; not proof of CRA conformity)' : 'FAIL'}`,
    '------------------------------------------------------------',
    `File:             ${data.filename ?? 'unknown'} (${data.format ?? 'unknown'}${data.specVersion ? ` v${data.specVersion}` : ''})`,
    `Components:       ${data.componentCount ?? 0} evaluated (${data.feedMode ?? 'live+curated'}, zero-retention EU)`,
    `BSI TR-03183-2:   ${bsi.score ?? 0}/100 (Grade ${bsi.grade ?? 'F'}) | Strict: ${bsi.overallCompliant ? 'YES' : 'NO'} | Lenient: ${bsi.ecosystemLenientCompliant ? 'YES' : 'NO'}`,
    `NTIA Minimum:     ${ntiaScore}%`,
    `Vulnerabilities:  ${totalVulns} deduplicated (OSV / CISA KEV / ENISA EUVD)`,
    `Active Exploits:  ${activeCount}${activeCount > 0 ? '  [CHECK NOW: the 24-hour deadline (CRA Art. 14) starts when you become aware that the flaw has been exploited in your product, not with this hit]' : '  (Clear)'}`,
  ];

  if (Array.isArray(data.activeExploits) && data.activeExploits.length > 0) {
    lines.push('');
    lines.push('Actively Exploited Findings (CISA KEV / ENISA EUVD):');
    for (const f of data.activeExploits.slice(0, 10)) {
      const id = f.canonicalId || f.cveIds?.[0] || 'UNKNOWN';
      const euvd = f.euvdEntry?.id ? ` / ${f.euvdEntry.id}` : '';
      const cvss = typeof f.cvssScore === 'number' ? `CVSS ${f.cvssScore}` : f.severity || 'UNKNOWN';
      const comps = (f.affectedComponents || [])
        .map((c) => `${c.name}${c.version ? `@${c.version}` : ''}`)
        .slice(0, 3)
        .join(', ');
      const fix = (f.fixedVersions || []).slice(0, 2).join(', ');
      lines.push(`  - ${id}${euvd} (${cvss}) -> ${comps || 'component'}${fix ? ` [fix: ${fix}]` : ''}`);
    }
  }

  if (Array.isArray(bsi.missingFields) && bsi.missingFields.length > 0) {
    lines.push('');
    lines.push(`Top BSI TR-03183-2 Gaps (${bsi.missingFields.length} total):`);
    for (const gap of bsi.missingFields.slice(0, 5)) {
      const label = typeof gap === 'string' ? gap : gap.message || gap.field || gap.clauseId || JSON.stringify(gap);
      lines.push(`  - ${label}`);
    }
  }

  if (meta.sarifFile) lines.push(`SARIF 2.1.0:      ${meta.sarifFile}`);
  if (meta.outFile) lines.push(`JSON Report:      ${meta.outFile}`);

  if (meta.gateFailures.length > 0) {
    lines.push('');
    lines.push('Gate Violations:');
    for (const failure of meta.gateFailures) {
      lines.push(`  [FAIL] ${failure}`);
    }
  }

  lines.push('');
  lines.push(
    'Upgrade: Checks against OSV, ENISA EUVD and CISA KEV every 15 minutes, CSAF 2.0 / OpenVEX triage, €490 one-time Annex VII CE Release Pass & Consultancy plans -> https://craforge.eu/pricing',
  );
  lines.push('');
  return lines.join('\n');
}

/**
 * Render GitHub Job Step Summary Markdown for `Auton-at/craforge-gate`.
 * @param {{
 *   sbomPath: string;
 *   validateResult: Record<string, any> | null;
 *   gateFailures: string[];
 *   gatePassed: boolean;
 *   sarifFile?: string;
 *   exportedSbom?: string;
 *   auditPdf?: string;
 *   releaseId?: string;
 * }} params
 * @returns {string}
 */
export function formatGithubStepSummary(params) {
  const val = params.validateResult || {};
  const bsi = val.bsiReport || {};
  const score = bsi.score ?? 0;
  const grade = bsi.grade ?? 'F';
  const activeCount = Number(val.activeExploitCount ?? 0);
  const totalVulns = Number(val.totalVulnCount ?? 0);

  const lines = [
    '## CRAForge EU Cyber Resilience Act (CRA) Compliance Gate',
    '',
    `**Verdict:** ${params.gatePassed ? 'PASS (the limits you set; not proof of CRA conformity)' : 'FAIL'} | **Input:** \`${escapeCode(params.sbomPath)}\``,
    '',
    '| Metric | Result |',
    '| --- | --- |',
    `| Detected Format | \`${escapeCode(val.format ?? 'unknown')}\` (spec \`${escapeCode(val.specVersion ?? '-')}\`) |`,
    `| Components Evaluated | ${val.componentCount ?? 0} |`,
    `| BSI TR-03183-2 v2.1.0 Score | **${score}/100 (Grade ${escapeMd(grade)})** |`,
    `| BSI Strict / Lenient Compliant | ${bsi.overallCompliant ? 'YES' : 'NO'} / ${bsi.ecosystemLenientCompliant ? 'YES' : 'NO'} |`,
    `| NTIA Minimum Elements | ${bsi.ntiaMinimumElements?.score ?? 0}% |`,
    `| Deduplicated Vulnerabilities | ${totalVulns} |`,
    `| Active Exploits (CISA KEV / ENISA EUVD) | **${activeCount}** ${activeCount > 0 ? '(check now)' : '(Clear)'} |`,
  ];

  if (params.sarifFile) lines.push(`| SARIF 2.1.0 Output | \`${escapeCode(params.sarifFile)}\` |`);
  if (params.exportedSbom) lines.push(`| Exported SBOM | \`${escapeCode(params.exportedSbom)}\` |`);
  if (params.auditPdf) lines.push(`| BSI + CRA Audit PDF | \`${escapeCode(params.auditPdf)}\` |`);
  if (params.releaseId) lines.push(`| CRAForge Workspace Release | \`${escapeCode(params.releaseId)}\` |`);
  lines.push('');

  const activeFindings = Array.isArray(val.activeExploits) ? val.activeExploits : [];
  if (activeFindings.length > 0) {
    lines.push('### Actively Exploited Vulnerabilities (CISA KEV / ENISA EUVD): Check Now');
    lines.push('');
    lines.push(
      'Check every hit at once. A hit alone does not start the 24-hour deadline of CRA Article 14: that deadline starts when you become aware that the flaw has been exploited in your own product.',
    );
    lines.push('');
    lines.push('| CVE | ENISA EUVD | CVSS | EPSS | CISA KEV | Affected Components | Fixed Versions |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- |');
    for (const f of activeFindings) {
      const cve = escapeCode(f.canonicalId ?? f.cveIds?.[0] ?? 'UNKNOWN');
      const euvd = escapeCode(f.euvdEntry?.id ?? '-');
      const cvss = escapeMd(typeof f.cvssScore === 'number' ? String(f.cvssScore) : '-');
      const epss = escapeMd(typeof f.epssPercent === 'number' ? `${f.epssPercent.toFixed(2)}%` : '-');
      const kev = escapeMd(f.inCisaKev ? f.kevEntry?.dateAdded ?? 'YES' : 'NO');
      const comps = escapeMd(
        (f.affectedComponents ?? []).map((c) => `${c.name}@${c.version ?? '?'}`).join(', '),
      );
      const fixes = escapeMd((f.fixedVersions ?? []).slice(0, 4).join(', ') || '-');
      lines.push(`| \`${cve}\` | \`${euvd}\` | ${cvss} | ${epss} | ${kev} | ${comps} | ${fixes} |`);
    }
    lines.push('');
  }

  if (params.gateFailures.length > 0) {
    lines.push('### Gate Violations');
    lines.push('');
    for (const failure of params.gateFailures) {
      lines.push(`- ${escapeMd(failure)}`);
    }
    lines.push('');
  }

  lines.push(
    '> Powered by [CRAForge](https://craforge.eu) — Need checks against OSV, ENISA EUVD and CISA KEV every 15 minutes, CSAF 2.0 / OpenVEX triage, or a **€490 one-time Annex VII CE Release Pass**? See [plans & free account](https://craforge.eu/pricing) ([llms.txt](https://craforge.eu/llms.txt)).',
  );
  lines.push('');
  return lines.join('\n');
}
