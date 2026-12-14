export const DEFAULT_API_URL: string;
export const MAX_UPLOAD_BYTES: number;
export const CLI_VERSION: string;

export class CraForgeApiError extends Error {
  status: number;
  code?: string;
  body?: unknown;
  constructor(message: string, status: number, code?: string, body?: unknown);
}

export class CraForgeInputError extends Error {
  constructor(message: string);
}

export type SbomTargetFormat =
  | 'cyclonedx-1.6-json'
  | 'cyclonedx-1.5-json'
  | 'cyclonedx-1.6-xml'
  | 'spdx-2.3-json'
  | 'spdx-2.3-tag-value'
  | 'spdx-3.0.1-jsonld';

export interface CraForgeClientOptions {
  apiUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
  userAgent?: string;
  extraHeaders?: Record<string, string>;
}

export interface ValidatePayload {
  filename: string;
  content: string;
  liveFeeds?: boolean;
  lang?: 'en' | 'de';
}

export interface ConvertPayload {
  filename: string;
  content: string;
  targetFormat: SbomTargetFormat | string;
  pretty?: boolean;
  lang?: 'en' | 'de';
}

export interface ClassifyPayload {
  productName: string;
  productVersion?: string;
  productTypeKeywords: string[];
  description?: string;
  usesHarmonisedStandards?: boolean;
  isOpenSourceNonCommercial?: boolean;
  isSaasRemoteDataProcessingOnly?: boolean;
}

export interface UploadReleasePayload {
  productId: string;
  filename: string;
  content: string;
  version?: string;
  liveFeeds?: boolean;
  lang?: 'en' | 'de';
}

export interface ExportAnnex7Payload {
  productId: string;
  releaseId?: string;
  lang?: 'en' | 'de';
}

export function resolveTargetFormat(raw: string): SbomTargetFormat;
export function readLocalSbom(filePath: string): Promise<{ filename: string; content: string; bytes: number }>;

export class CraForgeClient {
  apiUrl: string;
  apiKey?: string;
  timeoutMs: number;
  userAgent: string;
  constructor(options?: CraForgeClientOptions);
  health(): Promise<Record<string, unknown>>;
  validate(payload: ValidatePayload): Promise<Record<string, unknown>>;
  convert(payload: ConvertPayload): Promise<Record<string, unknown>>;
  auditPdf(payload: ValidatePayload): Promise<{ bytes: Uint8Array; filename: string; contentType: string }>;
  classify(payload: ClassifyPayload): Promise<Record<string, unknown>>;
  uploadRelease(payload: UploadReleasePayload): Promise<Record<string, unknown>>;
  exportAnnex7(payload: ExportAnnex7Payload): Promise<{ bytes: Uint8Array; filename: string; contentType: string }>;
}
