import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { emitActionOutputsAndSummary, formatGhOutput } from '../lib/action-summary.mjs';
import { runCli } from '../lib/cli.mjs';
import { CraForgeApiError, CraForgeInputError, resolveTargetFormat } from '../lib/client.mjs';
import { buildSarifFromValidateResponse } from '../lib/sarif.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const SAMPLE_CDX = path.join(REPO_ROOT, 'fixtures', 'sample-cyclonedx.cdx.json');

function createBufferStream() {
  let text = '';
  return {
    stream: {
      write(chunk) {
        text += String(chunk);
        return true;
      },
    },
    getText() {
      return text;
    },
  };
}

/**
 * Start an ephemeral localhost HTTP mock server mirroring https://craforge.eu public + CI endpoints.
 */
async function withMockServer(fn) {
  const requests = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const rawBody = Buffer.concat(chunks).toString('utf8');
    let jsonBody = null;
    try {
      jsonBody = rawBody ? JSON.parse(rawBody) : null;
    } catch {
      jsonBody = null;
    }
    requests.push({
      method: req.method,
      url: req.url,
      headers: req.headers,
      body: jsonBody,
    });

    if (req.method === 'GET' && req.url === '/api/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, service: 'craforge', version: '2.39.0', region: 'WEUR' }));
      return;
    }

    if (req.method === 'POST' && req.url === '/api/public/validate') {
      const hasKev = String(jsonBody?.content || '').includes('vulnerable-kev-pkg');
      const score = hasKev ? 45 : 96;
      const grade = hasKev ? 'D' : 'A';
      const activeExploits = hasKev
        ? [
            {
              canonicalId: 'CVE-2025-31125',
              cveIds: ['CVE-2025-31125'],
              osvIds: ['GHSA-4r4m-qw57-chr8'],
              severity: 'MEDIUM',
              cvssScore: 5.3,
              epssPercent: 18.4,
              inCisaKev: true,
              inEnisaEuvd: true,
              activelyExploited: true,
              kevEntry: { dateAdded: '2025-04-02' },
              euvdEntry: { id: 'EUVD-2025-8866' },
              summary: 'Example actively exploited vulnerability for unit test',
              fixedVersions: ['6.2.4'],
              references: ['https://nvd.nist.gov/vuln/detail/CVE-2025-31125'],
              affectedComponents: [
                {
                  name: 'vulnerable-kev-pkg',
                  version: '6.2.0',
                  purl: 'pkg:npm/vulnerable-kev-pkg@6.2.0',
                },
              ],
            },
          ]
        : [];
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          filename: jsonBody?.filename || 'sbom.json',
          format: 'cyclonedx-json',
          specVersion: '1.6',
          componentCount: 2,
          feedMode: jsonBody?.liveFeeds === false ? 'curated-offline' : 'live+curated',
          zeroRetention: true,
          bsiReport: {
            score,
            grade,
            overallCompliant: !hasKev,
            ecosystemLenientCompliant: !hasKev,
            failedClauseIds: hasKev ? ['BSI-5.2.3'] : [],
            missingFields: hasKev ? ['Missing SHA-512 hash on component'] : [],
            ntiaMinimumElements: { score: hasKev ? 71 : 100 },
          },
          vulnerabilities: activeExploits,
          activeExploits,
          activeExploitCount: activeExploits.length,
          totalVulnCount: activeExploits.length,
        }),
      );
      return;
    }

    if (req.method === 'POST' && req.url === '/api/public/convert') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          sourceFormat: 'cyclonedx-json',
          targetFormat: jsonBody?.targetFormat,
          filename: 'converted.spdx.json',
          mimeType: 'application/ld+json',
          sha256: '0000000000000000000000000000000000000000000000000000000000000000',
          componentCount: 2,
          output: JSON.stringify({ '@context': 'https://spdx.org/rdf/3.0.1/spdx-context.jsonld' }),
        }),
      );
      return;
    }

    if (req.method === 'POST' && req.url === '/api/public/audit-pdf') {
      res.writeHead(200, {
        'Content-Type': 'application/pdf',
        'Content-Disposition': 'attachment; filename="sample-bsi-cra-audit.pdf"',
      });
      res.end(Buffer.from('%PDF-1.4\n%Mock CRAForge Audit PDF\n%%EOF\n'));
      return;
    }

    if (req.method === 'POST' && req.url === '/api/public/cra-classify') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (jsonBody?.usesHarmonisedStandards) {
        const classification = { category: 'important_class_i', thirdPartyAssessmentRequired: false };
        res.end(JSON.stringify({ ok: true, classification }));
        return;
      }
      if (jsonBody?.productName === 'Unclear Example' || jsonBody?.isOpenSourceNonCommercial) {
        const unclear = !jsonBody.isOpenSourceNonCommercial;
        res.end(
          JSON.stringify({
            ok: true,
            classification: {
              category: unclear ? 'needs_manual_check' : 'default',
              ...(unclear ? { needsManualCheck: true, candidates: [] } : { outOfScope: 'non_commercial_open_source' }),
              noteEn: 'Example note from the service.',
              thirdPartyAssessmentRequired: false,
              keyDeadlines: { article14ReportingInForce: '2026-09-11', fullCraComplianceDeadline: '2027-12-11' },
            },
          }),
        );
        return;
      }
      res.end(
        JSON.stringify({
          ok: true,
          classification: {
            category: 'important_class_ii',
            legalBasis: 'Regulation (EU) 2024/2847 Annex III Class II & Art. 32(3)',
            matchedRule: 'Matched Annex III Class II keyword: "firewall"',
            conformityModules: 'Module B+C OR Module H',
            thirdPartyAssessmentRequired: true,
            keyDeadlines: {
              article14ReportingInForce: '2026-09-11',
              fullCraComplianceDeadline: '2027-12-11',
            },
          },
        }),
      );
      return;
    }

    if (req.method === 'POST' && req.url === '/api/products/prod_demo_1/releases') {
      if (req.headers.authorization !== 'Bearer craf_test_token_123') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'Unauthorized API key' }));
        return;
      }
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          newIncidentsCount: 0,
          release: {
            id: 'rel_demo_42',
            version: jsonBody?.version || '1.0.0',
            bsiScore: 96,
            bsiGrade: 'A',
            activeKevCount: 0,
            unmitigatedKevCount: 0,
          },
        }),
      );
      return;
    }

    if (req.method === 'POST' && req.url === '/api/products/prod_demo_1/annex7/export') {
      if (req.headers.authorization !== 'Bearer craf_test_token_123') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'Unauthorized API key' }));
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'application/zip',
        'Content-Disposition': 'attachment; filename="annex7-prod_demo_1.zip"',
      });
      res.end(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0x00]));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'Not found' }));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    await fn({ baseUrl, requests });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

describe('@craforge/cli unit & mock server tests', () => {
  it('prints help and version with exit code 0', async () => {
    const out = createBufferStream();
    assert.equal(await runCli(['--help'], { stdout: out.stream }), 0);
    assert.match(out.getText(), /https:\/\/craforge\.eu/);
    assert.match(out.getText(), /validate/);

    const ver = createBufferStream();
    assert.equal(await runCli(['--version'], { stdout: ver.stream }), 0);
    assert.match(ver.getText(), /@craforge\/cli 1\.0\.2/);
  });

  it('rejects unknown commands and unsupported formats cleanly', async () => {
    await assert.rejects(() => runCli(['unknown-cmd']), CraForgeInputError);
    assert.throws(() => resolveTargetFormat('yaml-invalid'), CraForgeInputError);
    assert.equal(resolveTargetFormat('spdx-3.0.1'), 'spdx-3.0.1-jsonld');
    assert.equal(resolveTargetFormat('cyclonedx-xml'), 'cyclonedx-1.6-xml');
  });

  it('validates clean SBOM (exit 0), writes SARIF 2.1.0, and fails KEV/score gates (exit 1)', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'craforge-cli-test-'));
    try {
      await withMockServer(async ({ baseUrl }) => {
        const sarifPath = path.join(tmpDir, 'out.sarif.json');
        const jsonPath = path.join(tmpDir, 'out.json');
        const out = createBufferStream();

        const exitClean = await runCli(
          [
            'validate',
            SAMPLE_CDX,
            '--api-url',
            baseUrl,
            '--min-score',
            '90',
            '--strict-bsi',
            '--fail-on-kev',
            '--sarif',
            sarifPath,
            '--out',
            jsonPath,
          ],
          { stdout: out.stream },
        );
        assert.equal(exitClean, 0);
        assert.match(out.getText(), /PASS/);
        assert.match(out.getText(), /96\/100/);
        assert.match(out.getText(), /https:\/\/craforge\.eu\/pricing/);

        const sarif = JSON.parse(await fs.readFile(sarifPath, 'utf8'));
        assert.equal(sarif.version, '2.1.0');
        assert.equal(sarif.runs[0].tool.driver.name, 'CRAForge');

        // Vulnerable KEV SBOM must exit 1 with --fail-on-kev and emit KEV rule in SARIF
        const vulnFile = path.join(tmpDir, 'vuln.cdx.json');
        await fs.writeFile(vulnFile, JSON.stringify({ name: 'vulnerable-kev-pkg' }), 'utf8');
        const vulnSarif = path.join(tmpDir, 'vuln.sarif.json');
        const outFail = createBufferStream();

        const exitFail = await runCli(
          [
            'validate',
            vulnFile,
            '--api-url',
            baseUrl,
            '--min-score',
            '80',
            '--fail-on-kev',
            '--sarif',
            vulnSarif,
          ],
          { stdout: outFail.stream },
        );
        assert.equal(exitFail, 1);
        assert.match(outFail.getText(), /FAIL/);
        assert.match(outFail.getText(), /CVE-2025-31125/);
        assert.match(outFail.getText(), /EUVD-2025-8866/);

        const parsedVulnSarif = JSON.parse(await fs.readFile(vulnSarif, 'utf8'));
        assert.equal(parsedVulnSarif.runs[0].results.length, 1);
        assert.equal(parsedVulnSarif.runs[0].results[0].ruleId, 'CVE-2025-31125');
        assert.equal(parsedVulnSarif.runs[0].results[0].level, 'error');
      });
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('supports convert, audit-pdf, classify, health, upload, and annex7 against mock API', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'craforge-cli-ops-'));
    try {
      await withMockServer(async ({ baseUrl }) => {
        // health
        const hOut = createBufferStream();
        assert.equal(await runCli(['health', '--api-url', baseUrl], { stdout: hOut.stream }), 0);
        assert.match(hOut.getText(), /WEUR/);

        // convert
        const convPath = path.join(tmpDir, 'converted.spdx3.jsonld');
        const cOut = createBufferStream();
        assert.equal(
          await runCli(
            ['convert', SAMPLE_CDX, '--to', 'spdx-3.0.1', '--out', convPath, '--api-url', baseUrl],
            { stdout: cOut.stream },
          ),
          0,
        );
        const convText = await fs.readFile(convPath, 'utf8');
        assert.match(convText, /spdx\.org\/rdf\/3\.0\.1/);

        // audit-pdf
        const pdfPath = path.join(tmpDir, 'audit.pdf');
        const pOut = createBufferStream();
        assert.equal(
          await runCli(['audit-pdf', SAMPLE_CDX, '--out', pdfPath, '--api-url', baseUrl], {
            stdout: pOut.stream,
          }),
          0,
        );
        const pdfHead = (await fs.readFile(pdfPath)).subarray(0, 5).toString('utf8');
        assert.equal(pdfHead, '%PDF-');

        // classify
        const clsOut = createBufferStream();
        assert.equal(
          await runCli(
            ['classify', '--name', 'Example Router', '--keywords', 'router,firewall', '--api-url', baseUrl],
            { stdout: clsOut.stream },
          ),
          0,
        );
        assert.match(clsOut.getText(), /important_class_ii/);

        // upload with valid key
        const upOut = createBufferStream();
        assert.equal(
          await runCli(
            [
              'upload',
              SAMPLE_CDX,
              '--product-id',
              'prod_demo_1',
              '--version',
              '1.0.0',
              '--api-key',
              'craf_test_token_123',
              '--api-url',
              baseUrl,
            ],
            { stdout: upOut.stream },
          ),
          0,
        );
        assert.match(upOut.getText(), /rel_demo_42/);
        assert.match(upOut.getText(), /New KEV\/EUVD hits to check: 0/);

        // upload with bad key rejects with CraForgeApiError (401)
        await assert.rejects(
          () =>
            runCli([
              'upload',
              SAMPLE_CDX,
              '--product-id',
              'prod_demo_1',
              '--api-key',
              'craf_wrong',
              '--api-url',
              baseUrl,
            ]),
          (err) => err instanceof CraForgeApiError && err.status === 401,
        );

        // annex7 download
        const zipPath = path.join(tmpDir, 'annex7.zip');
        const zOut = createBufferStream();
        assert.equal(
          await runCli(
            [
              'annex7',
              '--product-id',
              'prod_demo_1',
              '--out',
              zipPath,
              '--api-key',
              'craf_test_token_123',
              '--api-url',
              baseUrl,
            ],
            { stdout: zOut.stream },
          ),
          0,
        );
        const zipMagic = await fs.readFile(zipPath);
        assert.equal(zipMagic[0], 0x50);
        assert.equal(zipMagic[1], 0x4b);
      });
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('escapes action outputs and step summary Markdown safely and checks action.yml security hygiene', async () => {
    assert.equal(formatGhOutput('score', 95), 'score=95');
    const multi = formatGhOutput('msg', 'line1\nline2');
    assert.match(multi, /^msg<<CRAFORGE_EOF_[0-9a-f]{16}\nline1\nline2\nCRAFORGE_EOF_[0-9a-f]{16}$/);

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'craforge-action-sum-'));
    try {
      const valJson = path.join(tmpDir, 'val.json');
      const ghOut = path.join(tmpDir, 'gh-out.txt');
      const ghSum = path.join(tmpDir, 'gh-sum.md');
      await fs.writeFile(
        valJson,
        JSON.stringify({
          filename: 'evil`|<img>.json',
          format: 'cyclonedx-json',
          specVersion: '1.6',
          componentCount: 3,
          activeExploitCount: 0,
          totalVulnCount: 0,
          bsiReport: { score: 92, grade: 'A', overallCompliant: true, ecosystemLenientCompliant: true, ntiaMinimumElements: { score: 100 } },
          activeExploits: [],
          gateFailures: [],
        }),
        'utf8',
      );

      emitActionOutputsAndSummary({
        CRAFORGE_VALIDATE_JSON: valJson,
        CRAFORGE_VALIDATE_EXIT: '0',
        CRAFORGE_EXPORT_EXIT: '0',
        CRAFORGE_PDF_EXIT: '0',
        CRAFORGE_UPLOAD_EXIT: '0',
        INPUT_SBOM: 'evil`|<img>.json',
        GITHUB_OUTPUT: ghOut,
        GITHUB_STEP_SUMMARY: ghSum,
      });

      const outText = await fs.readFile(ghOut, 'utf8');
      assert.match(outText, /bsi-score=92/);
      assert.match(outText, /bsi-grade=A/);
      assert.match(outText, /bsi-compliant=true/);

      const sumText = await fs.readFile(ghSum, 'utf8');
      assert.match(sumText, /\*\*Verdict:\*\* PASS/);
      assert.match(sumText, /https:\/\/craforge\.eu\/pricing/);
      assert.doesNotMatch(sumText, /<img>/);
      assert.match(sumText, /&lt;img&gt;/);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }

    // Verify action.yml meets GitHub Marketplace <= 125 char description limit and avoids ${{ inputs.* }} inside run:
    const actionYml = await fs.readFile(path.join(REPO_ROOT, 'action.yml'), 'utf8');
    const descMatch = /^description:\s*'([^']+)'/m.exec(actionYml);
    assert.ok(descMatch, 'action.yml must have a single-quoted description');
    assert.ok(
      descMatch[1].length <= 125,
      `GitHub Marketplace requires description <= 125 chars (got ${descMatch[1].length})`,
    );
    const runBlock = actionYml.split(/^\s*run:\s*\|/m)[1] || '';
    assert.doesNotMatch(
      runBlock,
      /\$\{\{\s*inputs\./,
      'action.yml run block must pass inputs via env: instead of interpolating ${{ inputs.* }} directly',
    );
  });

  it('says "check now" on a KEV/EUVD hit and never that the hit starts the Article 14 deadline', async () => {
    const deadline =
      /the 24-hour deadline \(CRA Art\. 14\) starts when you become aware that the flaw has been exploited in your product, not with this hit/;
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'craforge-cli-words-'));
    try {
      await withMockServer(async ({ baseUrl }) => {
        const vulnFile = path.join(tmpDir, 'vuln.cdx.json');
        await fs.writeFile(vulnFile, JSON.stringify({ name: 'vulnerable-kev-pkg' }), 'utf8');
        const jsonPath = path.join(tmpDir, 'vuln.json');
        const sarifPath = path.join(tmpDir, 'vuln.sarif.json');

        // Report only: the hit does not fail the build, the sentence must still be there
        const report = createBufferStream();
        assert.equal(
          await runCli(['validate', vulnFile, '--api-url', baseUrl, '--no-fail-on-kev'], { stdout: report.stream }),
          0,
        );
        assert.match(report.getText(), /Active Exploits:\s+1 {2}\[CHECK NOW: /);
        assert.match(report.getText(), /— PASS \(the limits you set; not proof of CRA conformity\)/);
        assert.match(report.getText(), deadline);

        const gate = createBufferStream();
        assert.equal(
          await runCli(
            ['validate', vulnFile, '--api-url', baseUrl, '--fail-on-kev', '--out', jsonPath, '--sarif', sarifPath],
            { stdout: gate.stream },
          ),
          1,
        );
        assert.match(gate.getText(), /\[FAIL\] 1 actively exploited CISA KEV \/ ENISA EUVD vulnerability finding detected/);

        const ghSum = path.join(tmpDir, 'gh-sum.md');
        emitActionOutputsAndSummary({
          CRAFORGE_VALIDATE_JSON: jsonPath,
          CRAFORGE_VALIDATE_EXIT: '1',
          INPUT_SBOM: 'vuln.cdx.json',
          GITHUB_STEP_SUMMARY: ghSum,
        });
        const summary = await fs.readFile(ghSum, 'utf8');
        assert.match(summary, /A hit alone does not start the 24-hour deadline of CRA Article 14/);
        assert.match(summary, /you become aware that the flaw has been exploited in your own product/);

        const sarif = JSON.parse(await fs.readFile(sarifPath, 'utf8'));
        const rule = sarif.runs[0].tool.driver.rules[0];
        assert.match(rule.help.text, deadline);
        assert.match(sarif.runs[0].results[0].message.text, /^CVE-2025-31125 \[ACTIVELY EXPLOITED — CHECK NOW \| EUVD-2025-8866 \| CISA KEV\]: /);
        // Labels are read by build chains and code scanning filters: they stay as they were in 1.0.0
        assert.deepEqual(rule.properties.tags, [
          'security',
          'eu-cra',
          'sbom',
          'active-exploit',
          'cra-article-14-24h',
          'cisa-kev',
          'enisa-euvd',
        ]);
      });
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('never presents an unclear or out-of-scope product as "self-assessment permitted"', async () => {
    await withMockServer(async ({ baseUrl }) => {
      const unclear = createBufferStream();
      assert.equal(
        await runCli(['classify', '--name', 'Unclear Example', '--api-url', baseUrl], { stdout: unclear.stream }),
        0,
      );
      assert.match(unclear.getText(), /3rd-Party: {3}Not determined \(needs a manual check\)/);

      const outside = createBufferStream();
      assert.equal(
        await runCli(['classify', '--name', 'Example Library', '--oss-non-commercial', '--api-url', baseUrl], {
          stdout: outside.stream,
        }),
        0,
      );
      assert.match(outside.getText(), /CRA Class: {3}default \(not covered, by your own statement\)/);
      assert.match(outside.getText(), /3rd-Party: {3}No \(not covered, by your own statement\)/);
      assert.match(outside.getText(), /Deadlines: {3}none \(not covered, by your own statement\)/);
      assert.match(unclear.getText(), /Deadlines: {3}Art\. 14 Reporting 2026-09-11 \| Full CRA 2027-12-11/);
      for (const text of [unclear.getText(), outside.getText()]) {
        assert.match(text, /Note: {8}Example note from the service\./);
        assert.doesNotMatch(text, /Module A permitted/);
      }

      const stated = createBufferStream();
      assert.equal(
        await runCli(['classify', '--name', 'Example App', '--harmonised', '--api-url', baseUrl], { stdout: stated.stream }),
        0,
      );
      assert.match(stated.getText(), /permitted only if harmonised standards are fully applied, as you stated; none was listed/);
    });
  });

  it('keeps withdrawn claims and old addresses out of every published text', async () => {
    const withdrawn = [
      /lossless/i,
      /early.warning trigger/i,
      /art(\.|icle) 14 (24h|24-hour) (watchdog|early)/i,
      /24-hour (EU CRA )?article 14/i,
      /continuous (15-min )?(EU CRA )?art(\.|icle) 14|continuous art/i,
      /1 monitored product/i,
      /free API/i,
      /@craforge\.eu/i,
      /hello@auton\.at/i,
    ];
    const libFiles = (await fs.readdir(path.join(REPO_ROOT, 'lib'))).map((f) => path.join('lib', f));
    for (const file of ['README.md', 'SECURITY.md', 'action.yml', 'package.json', ...libFiles]) {
      const text = await fs.readFile(path.join(REPO_ROOT, file), 'utf8');
      for (const pattern of withdrawn) assert.doesNotMatch(text, pattern, `${file} contains a withdrawn text`);
    }
    for (const file of ['README.md', 'SECURITY.md', 'package.json']) {
      assert.match(await fs.readFile(path.join(REPO_ROOT, file), 'utf8'), /contact@auton\.at/);
    }
  });

  it('builds valid SARIF 2.1.0 from API response without deduplication collisions', () => {
    const sarif = buildSarifFromValidateResponse(
      {
        filename: 'package-lock.json',
        vulnerabilities: [
          {
            canonicalId: 'CVE-2026-4800',
            cveIds: ['CVE-2026-4800'],
            osvIds: ['GHSA-example'],
            severity: 'HIGH',
            cvssScore: 8.1,
            inCisaKev: false,
            inEnisaEuvd: true,
            activelyExploited: false,
            euvdEntry: { id: 'EUVD-2026-17610' },
            summary: 'Example vulnerability',
            fixedVersions: ['4.18.0'],
            affectedComponents: [{ name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' }],
          },
        ],
      },
      { artifactUri: './package-lock.json' },
    );
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.rules.length, 1);
    assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'package-lock.json');
  });
});

describe('live smoke test against https://craforge.eu (CRAFORGE_LIVE_SMOKE=1)', { skip: process.env.CRAFORGE_LIVE_SMOKE !== '1' }, () => {
  it('validates fixtures/sample-cyclonedx.cdx.json live with exit 0 and gates high threshold with exit 1', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'craforge-live-smoke-'));
    try {
      const sarifPath = path.join(tmpDir, 'live.sarif.json');
      const out = createBufferStream();
      const exit0 = await runCli(
        ['validate', SAMPLE_CDX, '--fail-on-kev', '--sarif', sarifPath],
        { stdout: out.stream },
      );
      assert.equal(exit0, 0);
      assert.match(out.getText(), /PASS/);
      assert.match(out.getText(), /BSI TR-03183-2:/);

      const sarif = JSON.parse(await fs.readFile(sarifPath, 'utf8'));
      assert.equal(sarif.version, '2.1.0');

      // Threshold 100 on minimal package-lock.json must exit 1 cleanly
      const lockFile = path.join(tmpDir, 'package-lock.json');
      await fs.writeFile(
        lockFile,
        JSON.stringify({
          name: 'example-app',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: {
            '': { name: 'example-app', version: '1.0.0' },
            'node_modules/lodash': { version: '4.17.20' },
          },
        }),
        'utf8',
      );
      const outFail = createBufferStream();
      const exit1 = await runCli(
        ['validate', lockFile, '--min-score', '95', '--no-fail-on-kev'],
        { stdout: outFail.stream },
      );
      assert.equal(exit1, 1);
      assert.match(outFail.getText(), /FAIL/);
      assert.match(outFail.getText(), /below required minimum 95\/100/);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
