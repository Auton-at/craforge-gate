import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { formatGithubStepSummary } from './format.mjs';

/**
 * Format a single GitHub Actions output key/value safely (including multi-line values).
 * @param {string} key
 * @param {unknown} rawVal
 * @returns {string}
 */
export function formatGhOutput(key, rawVal) {
  const val = String(rawVal ?? '');
  if (!/[\r\n]/.test(val)) {
    return `${key}=${val}`;
  }
  let delim = `CRAFORGE_EOF_${crypto.randomBytes(8).toString('hex')}`;
  while (val.includes(delim)) {
    delim = `CRAFORGE_EOF_${crypto.randomBytes(8).toString('hex')}`;
  }
  return `${key}<<${delim}\n${val}\n${delim}`;
}

/**
 * Read JSON file safely, returning null if absent or invalid.
 * @param {string | undefined} p
 */
function readJsonSafe(p) {
  if (!p || !fs.existsSync(p)) return null;
  try {
    return JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch {
    return null;
  }
}

/**
 * Write GitHub Actions outputs and step summary from environment variables set by action.yml.
 * @param {NodeJS.ProcessEnv} [env]
 */
export function emitActionOutputsAndSummary(env = process.env) {
  const val = readJsonSafe(env.CRAFORGE_VALIDATE_JSON);
  const upload = readJsonSafe(env.CRAFORGE_UPLOAD_JSON);

  const bsi = val?.bsiReport || {};
  const bsiScore = bsi.score ?? 0;
  const bsiGrade = bsi.grade ?? 'F';
  const bsiCompliant = Boolean(bsi.overallCompliant);
  const activeExploits = Number(val?.activeExploitCount ?? 0);
  const totalVulns = Number(val?.totalVulnCount ?? 0);
  const componentCount = Number(val?.componentCount ?? 0);
  const sarifFile = val?.sarifFile && fs.existsSync(val.sarifFile) ? val.sarifFile : '';
  const exportedSbom = env.CRAFORGE_EXPORT_FILE && fs.existsSync(env.CRAFORGE_EXPORT_FILE) ? env.CRAFORGE_EXPORT_FILE : '';
  const auditPdf = env.CRAFORGE_PDF_FILE && fs.existsSync(env.CRAFORGE_PDF_FILE) ? env.CRAFORGE_PDF_FILE : '';
  const releaseId = upload?.release?.id ? String(upload.release.id) : '';

  if (env.GITHUB_OUTPUT) {
    const outLines = [
      formatGhOutput('bsi-score', bsiScore),
      formatGhOutput('bsi-grade', bsiGrade),
      formatGhOutput('bsi-compliant', bsiCompliant ? 'true' : 'false'),
      formatGhOutput('active-exploits', activeExploits),
      formatGhOutput('total-vulns', totalVulns),
      formatGhOutput('component-count', componentCount),
      formatGhOutput('sarif-file', sarifFile),
      formatGhOutput('exported-sbom', exportedSbom),
      formatGhOutput('audit-pdf', auditPdf),
      formatGhOutput('release-id', releaseId),
    ];
    fs.appendFileSync(env.GITHUB_OUTPUT, `${outLines.join('\n')}\n`, 'utf8');
  }

  const valExit = Number(env.CRAFORGE_VALIDATE_EXIT || '0');
  const expExit = Number(env.CRAFORGE_EXPORT_EXIT || '0');
  const pdfExit = Number(env.CRAFORGE_PDF_EXIT || '0');
  const upExit = Number(env.CRAFORGE_UPLOAD_EXIT || '0');
  const gatePassed = valExit === 0 && expExit === 0 && pdfExit === 0 && upExit === 0;
  const gateFailures = [
    ...(Array.isArray(val?.gateFailures) ? val.gateFailures : []),
    ...(Array.isArray(upload?.gateFailures) ? upload.gateFailures : []),
  ];

  if (env.GITHUB_STEP_SUMMARY) {
    const md = formatGithubStepSummary({
      sbomPath: env.INPUT_SBOM || val?.filename || 'sbom',
      validateResult: val,
      gateFailures,
      gatePassed,
      sarifFile: sarifFile || undefined,
      exportedSbom: exportedSbom || undefined,
      auditPdf: auditPdf || undefined,
      releaseId: releaseId || undefined,
    });
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `${md}\n`, 'utf8');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  emitActionOutputsAndSummary();
}
