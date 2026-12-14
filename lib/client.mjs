import { readFile } from 'node:fs/promises';
import path from 'node:path';

export const DEFAULT_API_URL = 'https://craforge.eu';
export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
export const CLI_VERSION = '1.0.1';

export const TARGET_FORMAT_ALIASES = Object.freeze({
  'cyclonedx-1.6': 'cyclonedx-1.6-json',
  'cyclonedx-1.6-json': 'cyclonedx-1.6-json',
  'cdx-1.6': 'cyclonedx-1.6-json',
  'cyclonedx-1.5': 'cyclonedx-1.5-json',
  'cyclonedx-1.5-json': 'cyclonedx-1.5-json',
  'cdx-1.5': 'cyclonedx-1.5-json',
  'cyclonedx-xml': 'cyclonedx-1.6-xml',
  'cyclonedx-1.6-xml': 'cyclonedx-1.6-xml',
  'cdx-xml': 'cyclonedx-1.6-xml',
  'spdx-2.3': 'spdx-2.3-json',
  'spdx-2.3-json': 'spdx-2.3-json',
  'spdx-tv': 'spdx-2.3-tag-value',
  'spdx-2.3-tag-value': 'spdx-2.3-tag-value',
  'spdx-tag-value': 'spdx-2.3-tag-value',
  'spdx-3.0.1': 'spdx-3.0.1-jsonld',
  'spdx-3.0.1-jsonld': 'spdx-3.0.1-jsonld',
  'spdx-3': 'spdx-3.0.1-jsonld',
});

export class CraForgeApiError extends Error {
  /**
   * @param {string} message
   * @param {number} status
   * @param {string | undefined} [code]
   * @param {unknown} [body]
   */
  constructor(message, status, code, body) {
    super(message);
    this.name = 'CraForgeApiError';
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

export class CraForgeInputError extends Error {
  /**
   * @param {string} message
   */
  constructor(message) {
    super(message);
    this.name = 'CraForgeInputError';
  }
}

/**
 * Normalize an SBOM export target format string (accepts both short aliases and canonical API strings).
 * @param {string} raw
 * @returns {string}
 */
export function resolveTargetFormat(raw) {
  const key = String(raw ?? '').trim().toLowerCase();
  const mapped = TARGET_FORMAT_ALIASES[key];
  if (!mapped) {
    const supported = [
      'cyclonedx-1.6-json',
      'cyclonedx-1.5-json',
      'cyclonedx-1.6-xml',
      'spdx-2.3-json',
      'spdx-2.3-tag-value',
      'spdx-3.0.1-jsonld',
    ];
    throw new CraForgeInputError(
      `Unsupported target format "${raw}". Supported formats: ${supported.join(', ')}.`,
    );
  }
  return mapped;
}

/**
 * Read a local SBOM/lockfile safely with a 10 MiB size ceiling matching the public EU endpoint.
 * @param {string} filePath
 * @returns {Promise<{ filename: string; content: string; bytes: number }>}
 */
export async function readLocalSbom(filePath) {
  let rawBuffer;
  try {
    rawBuffer = await readFile(filePath);
  } catch (err) {
    const code = err && typeof err === 'object' && 'code' in err ? err.code : '';
    if (code === 'ENOENT') {
      throw new CraForgeInputError(`File not found: ${filePath}`);
    }
    throw new CraForgeInputError(
      `Unable to read file "${filePath}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (rawBuffer.byteLength === 0) {
    throw new CraForgeInputError(`File is empty: ${filePath}`);
  }
  if (rawBuffer.byteLength > MAX_UPLOAD_BYTES) {
    throw new CraForgeInputError(
      `File "${filePath}" exceeds the 10 MiB API upload limit (${rawBuffer.byteLength} bytes).`,
    );
  }
  return {
    filename: path.basename(filePath),
    content: rawBuffer.toString('utf8'),
    bytes: rawBuffer.byteLength,
  };
}

/**
 * Thin HTTP client for the hosted EU CRAForge API (https://craforge.eu).
 * Zero runtime dependencies; works on Node.js 18+.
 */
export class CraForgeClient {
  /**
   * @param {{ apiUrl?: string; apiKey?: string; timeoutMs?: number; userAgent?: string; extraHeaders?: Record<string, string> }} [options]
   */
  constructor(options = {}) {
    const rawUrl = (options.apiUrl || process.env.CRAFORGE_API_URL || DEFAULT_API_URL).trim();
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      throw new CraForgeInputError(`Invalid CRAForge API URL: "${rawUrl}"`);
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new CraForgeInputError(`API URL must use https:// or http:// (got "${parsed.protocol}")`);
    }
    this.apiUrl = parsed.origin + parsed.pathname.replace(/\/+$/, '');
    this.apiKey = (options.apiKey ?? process.env.CRAFORGE_API_KEY ?? '').trim() || undefined;
    this.timeoutMs = Number.isFinite(options.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : 30_000;
    this.userAgent = options.userAgent || `@craforge/cli/${CLI_VERSION} (+https://github.com/Auton-at/craforge-gate)`;
    this.extraHeaders = options.extraHeaders ? { ...options.extraHeaders } : {};
  }

  /**
   * @param {string} endpointPath
   * @param {{ method?: string; body?: unknown; auth?: boolean; accept?: string; timeoutMs?: number }} [opts]
   */
  async _request(endpointPath, opts = {}) {
    const url = `${this.apiUrl}${endpointPath}`;
    const method = opts.method ?? 'GET';
    const headers = {
      'User-Agent': this.userAgent,
      Accept: opts.accept ?? 'application/json',
      ...this.extraHeaders,
    };

    if (opts.auth) {
      if (!this.apiKey) {
        throw new CraForgeInputError(
          'This command requires a CRAForge API key. Set CRAFORGE_API_KEY or pass --api-key (get a key in Settings at https://craforge.eu).',
        );
      }
      headers.Authorization = `Bearer ${this.apiKey}`;
    }

    let bodyStr;
    if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      bodyStr = JSON.stringify(opts.body);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? this.timeoutMs);

    let res;
    try {
      res = await fetch(url, {
        method,
        headers,
        body: bodyStr,
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      if (err && typeof err === 'object' && 'name' in err && err.name === 'AbortError') {
        throw new CraForgeApiError(`Request timed out after ${opts.timeoutMs ?? this.timeoutMs} ms (${url})`, 504, 'TIMEOUT');
      }
      throw new CraForgeApiError(
        `Network error calling ${url}: ${err instanceof Error ? err.message : String(err)}`,
        0,
        'NETWORK_ERROR',
      );
    }
    clearTimeout(timer);

    if (!res.ok) {
      let parsedErr = null;
      let errMsg = `HTTP ${res.status} from ${endpointPath}`;
      let errCode;
      const ct = (res.headers.get('content-type') ?? '').toLowerCase();
      if (ct.includes('application/json')) {
        parsedErr = await res.json().catch(() => null);
        if (parsedErr && typeof parsedErr.error === 'string') {
          errMsg = parsedErr.error;
        }
        if (parsedErr && typeof parsedErr.code === 'string') {
          errCode = parsedErr.code;
        }
      } else {
        const text = await res.text().catch(() => '');
        if (text.trim()) errMsg = `${errMsg}: ${text.trim().slice(0, 240)}`;
      }
      throw new CraForgeApiError(errMsg, res.status, errCode, parsedErr);
    }

    return res;
  }

  /**
   * Check EU API availability and version.
   */
  async health() {
    const res = await this._request('/api/health', { method: 'GET' });
    return res.json();
  }

  /**
   * Zero-retention public validation against BSI TR-03183-2 v2.1.0, NTIA Minimum Elements,
   * OSV.dev, CISA KEV, and ENISA EUVD.
   * @param {{ filename: string; content: string; liveFeeds?: boolean; lang?: 'en' | 'de' }} payload
   */
  async validate(payload) {
    const res = await this._request('/api/public/validate', {
      method: 'POST',
      body: {
        filename: payload.filename,
        content: payload.content,
        liveFeeds: payload.liveFeeds !== false,
        lang: payload.lang ?? 'en',
      },
    });
    return res.json();
  }

  /**
   * Zero-retention public cross-conversion between CycloneDX 1.5/1.6 (JSON/XML) and SPDX 2.3/3.0.1.
   * @param {{ filename: string; content: string; targetFormat: string; pretty?: boolean; lang?: 'en' | 'de' }} payload
   */
  async convert(payload) {
    const targetFormat = resolveTargetFormat(payload.targetFormat);
    const res = await this._request('/api/public/convert', {
      method: 'POST',
      body: {
        filename: payload.filename,
        content: payload.content,
        targetFormat,
        pretty: payload.pretty !== false,
        lang: payload.lang ?? 'en',
      },
    });
    return res.json();
  }

  /**
   * Zero-retention public BSI TR-03183-2 + EU CRA Audit Report PDF download.
   * @param {{ filename: string; content: string; liveFeeds?: boolean; lang?: 'en' | 'de' }} payload
   * @returns {Promise<{ bytes: Uint8Array; filename: string; contentType: string }>}
   */
  async auditPdf(payload) {
    const res = await this._request('/api/public/audit-pdf', {
      method: 'POST',
      accept: 'application/pdf, application/json',
      body: {
        filename: payload.filename,
        content: payload.content,
        liveFeeds: payload.liveFeeds !== false,
        lang: payload.lang ?? 'en',
      },
    });
    const arrBuf = await res.arrayBuffer();
    const disp = res.headers.get('content-disposition') ?? '';
    const match = /filename="?([^";\r\n]+)"?/i.exec(disp);
    const suggestedName = match ? match[1] : `${payload.filename.replace(/[^a-zA-Z0-9._-]/g, '_')}-bsi-cra-audit.pdf`;
    return {
      bytes: new Uint8Array(arrBuf),
      filename: suggestedName,
      contentType: res.headers.get('content-type') ?? 'application/pdf',
    };
  }

  /**
   * Public EU CRA Annex III / IV product category classifier.
   * @param {{
   *   productName: string;
   *   productVersion?: string;
   *   productTypeKeywords: string[];
   *   description?: string;
   *   usesHarmonisedStandards?: boolean;
   *   isOpenSourceNonCommercial?: boolean;
   *   isSaasRemoteDataProcessingOnly?: boolean;
   * }} payload
   */
  async classify(payload) {
    const res = await this._request('/api/public/cra-classify', {
      method: 'POST',
      body: payload,
    });
    return res.json();
  }

  /**
   * Authenticated: Upload an SBOM release to a monitored CRAForge EU workspace product.
   * Requires a CI/CD API key (`CRAFORGE_API_KEY`, Bearer `craf_...`).
   * @param {{ productId: string; filename: string; content: string; version?: string; liveFeeds?: boolean; lang?: 'en' | 'de' }} payload
   */
  async uploadRelease(payload) {
    if (!payload.productId || !payload.productId.trim()) {
      throw new CraForgeInputError('Missing required productId (--product-id or CRAFORGE_PRODUCT_ID).');
    }
    const id = encodeURIComponent(payload.productId.trim());
    const res = await this._request(`/api/products/${id}/releases`, {
      method: 'POST',
      auth: true,
      body: {
        filename: payload.filename,
        content: payload.content,
        ...(payload.version ? { version: payload.version } : {}),
        liveFeeds: payload.liveFeeds !== false,
        lang: payload.lang ?? 'en',
      },
    });
    return res.json();
  }

  /**
   * Authenticated: Export SHA-256 checksummed Annex VII CE Technical Documentation ZIP.
   * Requires a CI/CD API key (`CRAFORGE_API_KEY`, Bearer `craf_...`).
   * @param {{ productId: string; releaseId?: string; lang?: 'en' | 'de' }} payload
   * @returns {Promise<{ bytes: Uint8Array; filename: string; contentType: string }>}
   */
  async exportAnnex7(payload) {
    if (!payload.productId || !payload.productId.trim()) {
      throw new CraForgeInputError('Missing required productId (--product-id or CRAFORGE_PRODUCT_ID).');
    }
    const id = encodeURIComponent(payload.productId.trim());
    const res = await this._request(`/api/products/${id}/annex7/export`, {
      method: 'POST',
      auth: true,
      accept: 'application/zip, application/json',
      timeoutMs: Math.max(this.timeoutMs, 60_000),
      body: {
        lang: payload.lang ?? 'en',
        ...(payload.releaseId ? { releaseId: payload.releaseId } : {}),
      },
    });
    const arrBuf = await res.arrayBuffer();
    const disp = res.headers.get('content-disposition') ?? '';
    const match = /filename="?([^";\r\n]+)"?/i.exec(disp);
    const suggestedName = match ? match[1] : `annex7-technical-file-${payload.productId.trim()}.zip`;
    return {
      bytes: new Uint8Array(arrBuf),
      filename: suggestedName,
      contentType: res.headers.get('content-type') ?? 'application/zip',
    };
  }
}
