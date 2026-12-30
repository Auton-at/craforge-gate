import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import {
  CLI_VERSION,
  CraForgeApiError,
  CraForgeClient,
  CraForgeInputError,
  DEFAULT_API_URL,
  readLocalSbom,
} from './client.mjs';
import { formatValidateTerminal } from './format.mjs';
import { buildSarifFromValidateResponse } from './sarif.mjs';

const MAIN_HELP = `CRAForge CLI v${CLI_VERSION} — EU Cyber Resilience Act (Regulation (EU) 2024/2847) Thin Client

Calls the EU-hosted zero-retention API at ${DEFAULT_API_URL} (zero signup required for
validate, convert, audit-pdf, and classify).

Usage:
  craforge <command> [options]

Commands (Zero-Signup Free EU API):
  validate  <file>             Validate SBOM/lockfile (BSI TR-03183-2 v2.1.0, NTIA, OSV, KEV, EUVD)
  convert   <file> --to <fmt>  Cross-convert between CycloneDX 1.5/1.6 (JSON/XML) & SPDX 2.3/3.0.1
  audit-pdf <file> --out <pdf> Generate a BSI TR-03183-2 + EU CRA Audit Report PDF (EN or DE)
  classify  --name <n> ...     Classify a product under EU CRA Annex III / IV categories
  health                       Verify EU API reachability and region

Commands (Authenticated Workspace CI/CD — requires CRAFORGE_API_KEY):
  upload    <file> --product-id <id>   Upload release SBOM to CRAForge EU workspace watchdog
  annex7    --product-id <id> --out <z> Export SHA-256 checksummed Annex VII CE Technical File ZIP

Global Options:
  --api-url <url>              Override API base URL (env: CRAFORGE_API_URL, default: ${DEFAULT_API_URL})
  --api-key <key>              Workspace API key (env: CRAFORGE_API_KEY)
  --lang <en|de>               Report language (default: en)
  --timeout <ms>               HTTP timeout in milliseconds (default: 30000)
  --json                       Print machine-readable JSON to stdout
  -h, --help                   Show help for CLI or a specific command
  -v, --version                Print CLI version

Exit Codes:
  0  Success / all requested compliance & KEV gates passed
  1  Compliance gate failure (--min-score, --strict-bsi, --lenient-bsi, --fail-on-kev, --max-vulns)
  2  CLI usage, file I/O, input parse, or network/API error

Docs & Free MCP Key: https://craforge.eu/cli  |  https://craforge.eu/llms.txt
`;

const COMMAND_HELP = {
  validate: `Usage: craforge validate <file> [options]

Validate any CycloneDX 1.4/1.5/1.6 (JSON/XML), SPDX 2.3/3.0.1, Syft JSON, or lockfile
(package-lock.json, package.json, pnpm-lock.yaml, yarn.lock, Cargo.lock, requirements.txt,
poetry.lock, go.sum, composer.lock, packages.lock.json, pom.xml) via https://craforge.eu.

Options:
  --min-score <0-100>    Fail (exit 1) if BSI TR-03183-2 v2.1.0 score is below threshold
  --strict-bsi           Fail (exit 1) if strict BSI TR-03183-2 v2.1.0 check fails
  --lenient-bsi          Fail (exit 1) if ecosystem-lenient BSI check fails
  --fail-on-kev          Fail (exit 1) if ANY CISA KEV / ENISA EUVD active exploit is found
  --no-fail-on-kev       Do not fail on active exploits (report only)
  --max-vulns <n>        Fail (exit 1) if deduplicated vulnerability count exceeds <n>
  --sarif <path>         Write SARIF 2.1.0 report for GitHub Code Scanning
  --out <path>           Write full JSON response + gate evaluation to <path>
  --no-live-feeds        Use curated offline feed snapshot on server
  --lang <en|de>         Output language (default: en)
  --json                 Emit JSON output to stdout
`,
  convert: `Usage: craforge convert <file> --to <format> [options]

Supported --to formats (aliases accepted):
  cyclonedx-1.6-json (cyclonedx-1.6), cyclonedx-1.5-json (cyclonedx-1.5),
  cyclonedx-1.6-xml (cyclonedx-xml), spdx-2.3-json (spdx-2.3),
  spdx-2.3-tag-value (spdx-tv), spdx-3.0.1-jsonld (spdx-3.0.1)

Options:
  --to <format>          Target SBOM format (required)
  --out <path>           Write converted SBOM to file (prints to stdout if omitted)
  --compact              Minify JSON output
  --json                 Emit full API JSON response
`,
  'audit-pdf': `Usage: craforge audit-pdf <file> [--out <report.pdf>] [options]

Options:
  --out <path>           Output PDF path (defaults to <filename>-bsi-cra-audit.pdf)
  --lang <en|de>         Report language (default: en)
  --no-live-feeds        Use curated offline feed snapshot on server
  --json                 Emit JSON metadata (path, bytes, contentType) to stdout
`,
  classify: `Usage: craforge classify --name <product> --keywords <k1,k2,...> [options]

Options:
  --name <name>          Product name (required)
  --version <ver>        Product version (default: 1.0.0)
  --keywords <list>      Comma-separated words for what the whole product is for (e.g. "router").
                         Built-in parts do not count.
  --description <text>   Optional product description
  --harmonised           Fully applies EU harmonised standards for this law (none was listed on 24 December 2026)
  --oss-non-commercial   Non-commercial open-source software outside CRA scope
  --saas-only            Pure remote SaaS (no distributed client/device)
  --json                 Emit JSON response
`,
  upload: `Usage: craforge upload <file> --product-id <id> [options]

Requires CRAFORGE_API_KEY (Bearer craf_..., available on Pro plan for CI/CD release ingestion).

Options:
  --product-id <id>      CRAForge product ID (env: CRAFORGE_PRODUCT_ID, required)
  --version <ver>        Release version label (e.g. v1.4.2)
  --min-score <0-100>    Fail (exit 1) if uploaded release BSI score is below threshold
  --fail-on-kev          Fail (exit 1) if active CISA KEV / ENISA EUVD exploits are found
  --out <path>           Write release API JSON response to <path>
  --no-live-feeds        Use curated offline feed snapshot
  --json                 Emit JSON response
`,
  annex7: `Usage: craforge annex7 --product-id <id> [--out <annex7.zip>] [options]

Requires CRAFORGE_API_KEY (Bearer craf_...).

Options:
  --product-id <id>      CRAForge product ID (env: CRAFORGE_PRODUCT_ID, required)
  --release-id <id>      Specific release ID (defaults to latest release)
  --out <path>           Output ZIP file path
  --lang <en|de>         Document language (default: en)
  --json                 Emit JSON metadata to stdout
`,
  health: `Usage: craforge health [--api-url <url>] [--json]\n`,
};

/**
 * Simple deterministic argument parser supporting `--key val`, `--key=val`, booleans, and positionals.
 * @param {string[]} argv
 * @param {Set<string>} valueFlags
 */
export function parseArgs(argv, valueFlags) {
  /** @type {string[]} */
  const positionals = [];
  /** @type {Record<string, string | boolean>} */
  const flags = {};

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx !== -1) {
        const key = token.slice(2, eqIdx);
        const val = token.slice(eqIdx + 1);
        flags[key] = val;
        continue;
      }
      const key = token.slice(2);
      if (valueFlags.has(key)) {
        const next = argv[i + 1];
        if (next === undefined || next.startsWith('--')) {
          throw new CraForgeInputError(`Option --${key} requires a value.`);
        }
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else if (token === '-h') {
      flags.help = true;
    } else if (token === '-v') {
      flags.version = true;
    } else {
      positionals.push(token);
    }
  }

  return { positionals, flags };
}

/**
 * Write UTF-8 or binary content, creating parent directories automatically.
 * @param {string} outPath
 * @param {string | Uint8Array} data
 */
async function writeFileEnsured(outPath, data) {
  const dir = path.dirname(path.resolve(outPath));
  await mkdir(dir, { recursive: true });
  await writeFile(outPath, data);
}

/**
 * Parse a strict non-negative number flag.
 * @param {string | boolean | undefined} raw
 * @param {string} flagName
 * @param {number} [max]
 * @returns {number | undefined}
 */
function parseNumberFlag(raw, flagName, max) {
  if (raw === undefined || raw === false) return undefined;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0 || (max !== undefined && n > max)) {
    throw new CraForgeInputError(
      `Invalid value for --${flagName}: "${raw}" (expected number${max !== undefined ? ` between 0 and ${max}` : ' >= 0'}).`,
    );
  }
  return n;
}

/**
 * Evaluate compliance gate rules against a validate API payload.
 * @param {Record<string, any>} data
 * @param {{ minScore?: number; strictBsi?: boolean; lenientBsi?: boolean; failOnKev?: boolean; maxVulns?: number }} rules
 * @returns {string[]}
 */
export function evaluateValidateGates(data, rules) {
  /** @type {string[]} */
  const failures = [];
  const bsi = data.bsiReport || {};
  const score = Number(bsi.score ?? 0);
  const activeExploitCount = Number(data.activeExploitCount ?? 0);
  const totalVulnCount = Number(data.totalVulnCount ?? 0);

  if (rules.minScore !== undefined && rules.minScore > 0 && score < rules.minScore) {
    failures.push(
      `BSI TR-03183-2 v2.1.0 score ${score}/100 (Grade ${bsi.grade ?? 'F'}) is below required minimum ${rules.minScore}/100.`,
    );
  }
  if (rules.strictBsi && !bsi.overallCompliant) {
    const failedCount = Array.isArray(bsi.failedClauseIds) ? bsi.failedClauseIds.length : 0;
    failures.push(
      `Strict BSI TR-03183-2 v2.1.0 compliance failed (${failedCount} failed mandatory clause${failedCount === 1 ? '' : 's'}).`,
    );
  }
  if (rules.lenientBsi && !bsi.ecosystemLenientCompliant) {
    failures.push('Ecosystem-lenient BSI TR-03183-2 v2.1.0 compliance check failed.');
  }
  if (rules.failOnKev && activeExploitCount > 0) {
    const cves = (Array.isArray(data.activeExploits) ? data.activeExploits : [])
      .map((f) => f.canonicalId || f.cveIds?.[0])
      .filter(Boolean)
      .slice(0, 5)
      .join(', ');
    failures.push(
      `${activeExploitCount} actively exploited CISA KEV / ENISA EUVD vulnerability finding${activeExploitCount === 1 ? '' : 's'} detected (${cves || 'see report'}) — check at once: the 24-hour deadline (CRA Art. 14) starts when you become aware that the flaw has been exploited in your product, not with this hit.`,
    );
  }
  if (rules.maxVulns !== undefined && totalVulnCount > rules.maxVulns) {
    failures.push(
      `Total deduplicated vulnerabilities (${totalVulnCount}) exceeded --max-vulns threshold (${rules.maxVulns}).`,
    );
  }
  return failures;
}

const NOT_COVERED = 'not covered, by your own statement';

/**
 * Text for the "3rd-Party" line of `craforge classify`. The API also answers `false` when the class is
 * unclear, when the product is outside the scope, or when a Class I product is stated to apply harmonised
 * standards in full: the text must say so instead of a plain "self-assessment permitted".
 * @param {Record<string, any>} cls
 * @returns {string}
 */
function thirdPartyText(cls) {
  if (cls.needsManualCheck) return 'Not determined (needs a manual check)';
  if (cls.outOfScope) return `No (${NOT_COVERED})`;
  if (cls.thirdPartyAssessmentRequired) {
    return cls.category === 'critical'
      ? 'Yes (Notified Body required)'
      : 'Yes (Notified Body required; open source with public technical documentation may self-assess, Art. 32(5))';
  }
  if (cls.category === 'important_class_i') {
    return 'No (Self-assessment / Module A permitted only if harmonised standards are fully applied, as you stated; none was listed on 24 December 2026)';
  }
  return 'No (Self-assessment / Module A permitted)';
}

const VALUE_FLAGS = new Set([
  'api-url',
  'api-key',
  'lang',
  'timeout',
  'min-score',
  'max-vulns',
  'sarif',
  'out',
  'to',
  'name',
  'version',
  'keywords',
  'description',
  'product-id',
  'release-id',
]);

/**
 * Execute the CLI with an argument array and injectable streams/client options.
 * @param {string[]} argv
 * @param {{ stdout?: NodeJS.WritableStream; stderr?: NodeJS.WritableStream; extraHeaders?: Record<string, string> }} [io]
 * @returns {Promise<number>}
 */
export async function runCli(argv, io = {}) {
  const stdout = io.stdout || process.stdout;
  const stderr = io.stderr || process.stderr;

  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h') {
    stdout.write(MAIN_HELP);
    return 0;
  }
  if (argv[0] === '--version' || argv[0] === '-v') {
    stdout.write(`@craforge/cli ${CLI_VERSION}\n`);
    return 0;
  }

  const command = argv[0];
  const rest = argv.slice(1);
  if (!(command in COMMAND_HELP)) {
    throw new CraForgeInputError(
      `Unknown command "${command}". Run "craforge --help" to list available commands.`,
    );
  }

  const { positionals, flags } = parseArgs(rest, VALUE_FLAGS);
  if (flags.help) {
    stdout.write(COMMAND_HELP[command]);
    return 0;
  }

  const lang = String(flags.lang || 'en').toLowerCase() === 'de' ? 'de' : 'en';
  const timeoutMs = parseNumberFlag(flags.timeout, 'timeout');
  const client = new CraForgeClient({
    apiUrl: typeof flags['api-url'] === 'string' ? flags['api-url'] : undefined,
    apiKey: typeof flags['api-key'] === 'string' ? flags['api-key'] : undefined,
    timeoutMs,
    extraHeaders: io.extraHeaders,
  });
  const jsonMode = Boolean(flags.json);

  if (command === 'health') {
    const res = await client.health();
    if (jsonMode) {
      stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      stdout.write(
        `CRAForge EU API OK — service=${res.service ?? 'craforge'} version=${res.version ?? '?'} region=${res.region ?? 'WEUR'} (${client.apiUrl})\n`,
      );
    }
    return 0;
  }

  if (command === 'validate') {
    const filePath = positionals[0];
    if (!filePath) {
      throw new CraForgeInputError('Missing required <file> argument. Example: craforge validate package-lock.json');
    }
    const sbom = await readLocalSbom(filePath);
    const minScore = parseNumberFlag(flags['min-score'], 'min-score', 100);
    const maxVulns = parseNumberFlag(flags['max-vulns'], 'max-vulns');
    const strictBsi = Boolean(flags['strict-bsi']);
    const lenientBsi = Boolean(flags['lenient-bsi']);
    const failOnKev = flags['no-fail-on-kev'] ? false : Boolean(flags['fail-on-kev']);
    const liveFeeds = !flags['no-live-feeds'];

    const data = await client.validate({
      filename: sbom.filename,
      content: sbom.content,
      liveFeeds,
      lang,
    });

    const gateFailures = evaluateValidateGates(data, {
      minScore,
      strictBsi,
      lenientBsi,
      failOnKev,
      maxVulns,
    });

    const sarifOut = typeof flags.sarif === 'string' ? flags.sarif : undefined;
    if (sarifOut) {
      const sarifDoc = buildSarifFromValidateResponse(data, { artifactUri: filePath });
      await writeFileEnsured(sarifOut, `${JSON.stringify(sarifDoc, null, 2)}\n`);
    }

    const combinedOut = {
      ...data,
      gatePassed: gateFailures.length === 0,
      gateFailures,
      ...(sarifOut ? { sarifFile: sarifOut } : {}),
    };

    const outPath = typeof flags.out === 'string' ? flags.out : undefined;
    if (outPath) {
      await writeFileEnsured(outPath, `${JSON.stringify(combinedOut, null, 2)}\n`);
    }

    if (jsonMode) {
      stdout.write(`${JSON.stringify(combinedOut, null, 2)}\n`);
    } else {
      stdout.write(
        formatValidateTerminal(data, {
          gateFailures,
          sarifFile: sarifOut,
          outFile: outPath,
        }),
      );
    }
    return gateFailures.length > 0 ? 1 : 0;
  }

  if (command === 'convert') {
    const filePath = positionals[0];
    const target = typeof flags.to === 'string' ? flags.to : '';
    if (!filePath) {
      throw new CraForgeInputError('Missing required <file> argument. Example: craforge convert sbom.json --to spdx-3.0.1');
    }
    if (!target) {
      throw new CraForgeInputError('Missing required --to <format> option.');
    }
    const sbom = await readLocalSbom(filePath);
    const data = await client.convert({
      filename: sbom.filename,
      content: sbom.content,
      targetFormat: target,
      pretty: !flags.compact,
      lang,
    });

    const outPath = typeof flags.out === 'string' ? flags.out : undefined;
    if (outPath) {
      await writeFileEnsured(outPath, String(data.output ?? ''));
    }

    if (jsonMode) {
      stdout.write(`${JSON.stringify(outPath ? { ...data, writtenTo: outPath } : data, null, 2)}\n`);
    } else if (outPath) {
      stdout.write(
        `Converted ${data.sourceFormat} -> ${data.targetFormat} (${data.componentCount ?? 0} components) -> ${outPath}\n`,
      );
    } else {
      stdout.write(`${String(data.output ?? '')}\n`);
    }
    return 0;
  }

  if (command === 'audit-pdf') {
    const filePath = positionals[0];
    if (!filePath) {
      throw new CraForgeInputError('Missing required <file> argument. Example: craforge audit-pdf sbom.json --out audit.pdf');
    }
    const sbom = await readLocalSbom(filePath);
    const pdf = await client.auditPdf({
      filename: sbom.filename,
      content: sbom.content,
      liveFeeds: !flags['no-live-feeds'],
      lang,
    });
    const outPath = typeof flags.out === 'string' ? flags.out : pdf.filename;
    await writeFileEnsured(outPath, pdf.bytes);
    if (jsonMode) {
      stdout.write(
        `${JSON.stringify({ ok: true, outPath, bytes: pdf.bytes.byteLength, contentType: pdf.contentType }, null, 2)}\n`,
      );
    } else {
      stdout.write(`Saved BSI TR-03183-2 + EU CRA Audit PDF (${pdf.bytes.byteLength} bytes) -> ${outPath}\n`);
    }
    return 0;
  }

  if (command === 'classify') {
    const productName = typeof flags.name === 'string' ? flags.name.trim() : positionals[0] || '';
    if (!productName) {
      throw new CraForgeInputError('Missing required --name <product> option.');
    }
    const rawKeywords = typeof flags.keywords === 'string' ? flags.keywords : '';
    const productTypeKeywords = rawKeywords
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const data = await client.classify({
      productName,
      productVersion: typeof flags.version === 'string' ? flags.version : '1.0.0',
      productTypeKeywords,
      description: typeof flags.description === 'string' ? flags.description : undefined,
      usesHarmonisedStandards: Boolean(flags.harmonised),
      isOpenSourceNonCommercial: Boolean(flags['oss-non-commercial']),
      isSaasRemoteDataProcessingOnly: Boolean(flags['saas-only']),
    });

    if (jsonMode) {
      stdout.write(`${JSON.stringify(data, null, 2)}\n`);
    } else {
      const cls = data.classification || {};
      stdout.write(
        [
          `Product:     ${productName}`,
          `CRA Class:   ${cls.category ?? 'unknown'}${cls.outOfScope ? ` (${NOT_COVERED})` : ''}`,
          cls.legalBasis ? `Legal Basis: ${cls.legalBasis}` : '',
          cls.matchedRule ? `Matched:     ${cls.matchedRule}` : '',
          cls.noteEn ? `Note:        ${cls.noteEn}` : '',
          cls.conformityModules ? `Assessment:  ${cls.conformityModules}` : '',
          typeof cls.thirdPartyAssessmentRequired === 'boolean' ? `3rd-Party:   ${thirdPartyText(cls)}` : '',
          cls.keyDeadlines && cls.outOfScope ? `Deadlines:   none (${NOT_COVERED})` : '',
          cls.keyDeadlines && !cls.outOfScope
            ? `Deadlines:   Art. 14 Reporting ${cls.keyDeadlines.article14ReportingInForce ?? '2026-09-11'} | Full CRA ${cls.keyDeadlines.fullCraComplianceDeadline ?? '2027-12-11'}`
            : '',
          'Full EU CRA Annex VII workbench: https://craforge.eu',
        ]
          .filter(Boolean)
          .join('\n') + '\n',
      );
    }
    return 0;
  }

  if (command === 'upload') {
    const filePath = positionals[0];
    if (!filePath) {
      throw new CraForgeInputError('Missing required <file> argument. Example: craforge upload sbom.json --product-id prod_123');
    }
    const productId =
      (typeof flags['product-id'] === 'string' ? flags['product-id'] : process.env.CRAFORGE_PRODUCT_ID) || '';
    const sbom = await readLocalSbom(filePath);
    const data = await client.uploadRelease({
      productId,
      filename: sbom.filename,
      content: sbom.content,
      version: typeof flags.version === 'string' ? flags.version : undefined,
      liveFeeds: !flags['no-live-feeds'],
      lang,
    });

    const minScore = parseNumberFlag(flags['min-score'], 'min-score', 100);
    const failOnKev = Boolean(flags['fail-on-kev']);
    const rel = data.release || {};
    /** @type {string[]} */
    const gateFailures = [];
    if (minScore !== undefined && minScore > 0 && Number(rel.bsiScore ?? 0) < minScore) {
      gateFailures.push(
        `Uploaded release BSI score ${rel.bsiScore ?? 0}/100 is below required minimum ${minScore}/100.`,
      );
    }
    if (failOnKev && Number(rel.unmitigatedKevCount ?? rel.activeKevCount ?? 0) > 0) {
      gateFailures.push(
        `Uploaded release has ${rel.unmitigatedKevCount ?? rel.activeKevCount} unmitigated active KEV/EUVD exploit(s).`,
      );
    }

    const outPath = typeof flags.out === 'string' ? flags.out : undefined;
    const combined = { ...data, gatePassed: gateFailures.length === 0, gateFailures };
    if (outPath) {
      await writeFileEnsured(outPath, `${JSON.stringify(combined, null, 2)}\n`);
    }

    if (jsonMode) {
      stdout.write(`${JSON.stringify(combined, null, 2)}\n`);
    } else {
      stdout.write(
        `Uploaded release ${rel.id ?? '?'} (v${rel.version ?? '?'}) -> BSI ${rel.bsiScore ?? 0}/100 (Grade ${rel.bsiGrade ?? 'F'}), Active KEV: ${rel.activeKevCount ?? 0}, New KEV/EUVD hits to check: ${data.newIncidentsCount ?? 0}\n`,
      );
      for (const f of gateFailures) {
        stderr.write(`[FAIL] ${f}\n`);
      }
    }
    return gateFailures.length > 0 ? 1 : 0;
  }

  if (command === 'annex7') {
    const productId =
      (typeof flags['product-id'] === 'string' ? flags['product-id'] : process.env.CRAFORGE_PRODUCT_ID) || '';
    const zip = await client.exportAnnex7({
      productId,
      releaseId: typeof flags['release-id'] === 'string' ? flags['release-id'] : undefined,
      lang,
    });
    const outPath = typeof flags.out === 'string' ? flags.out : zip.filename;
    await writeFileEnsured(outPath, zip.bytes);
    if (jsonMode) {
      stdout.write(
        `${JSON.stringify({ ok: true, outPath, bytes: zip.bytes.byteLength, contentType: zip.contentType }, null, 2)}\n`,
      );
    } else {
      stdout.write(`Saved Annex VII CE Technical Documentation ZIP (${zip.bytes.byteLength} bytes) -> ${outPath}\n`);
    }
    return 0;
  }

  throw new CraForgeInputError(`Unhandled command "${command}".`);
}

/**
 * Process entrypoint wrapper translating typed errors into clean stderr output + exit code 2.
 * @param {string[]} argv
 */
export async function main(argv = process.argv.slice(2)) {
  try {
    const code = await runCli(argv);
    process.exitCode = code;
  } catch (err) {
    if (err instanceof CraForgeInputError) {
      process.stderr.write(`ERROR: ${err.message}\n`);
      process.exitCode = 2;
      return;
    }
    if (err instanceof CraForgeApiError) {
      const hint =
        err.status === 401 || err.status === 402 || err.status === 403
          ? ' (Check CRAFORGE_API_KEY or plan settings at https://craforge.eu)'
          : '';
      process.stderr.write(`API ERROR (${err.status || 'network'}): ${err.message}${hint}\n`);
      process.exitCode = 2;
      return;
    }
    process.stderr.write(`ERROR: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 2;
  }
}
