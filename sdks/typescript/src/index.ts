export type ArixErrorCode =
  | "RATE_LIMITED"
  | "SSRF_BLOCKED"
  | "ROBOTS_DISALLOWED"
  | "CHALLENGE_FAILED"
  | "TIMEOUT"
  | "INVALID_API_KEY"
  | "BAD_REQUEST"
  | "NOT_FOUND"
  | "INTERNAL_ERROR"
  | "NETWORK_ERROR";

export interface ArixErrorOptions {
  code?: ArixErrorCode | string;
  statusCode?: number;
  retryable?: boolean;
  retryAfterMs?: number;
  details?: Record<string, unknown>;
}

export class ArixError extends Error {
  public readonly code: ArixErrorCode | string;
  public readonly statusCode?: number;
  public readonly retryable: boolean;
  public readonly retryAfterMs?: number;
  public readonly details?: Record<string, unknown>;

  constructor(message: string, options: ArixErrorOptions = {}) {
    super(message);
    this.name = "ArixError";
    this.code = options.code ?? "INTERNAL_ERROR";
    this.statusCode = options.statusCode;
    this.retryable = Boolean(options.retryable);
    this.retryAfterMs = options.retryAfterMs;
    this.details = options.details;
  }
}

export interface ArixClientOptions {
  apiKey?: string;
  baseUrl?: string;
  timeoutMs?: number;
  maxRetries?: number;
  backoffBaseMs?: number;
  backoffFactor?: number;
  aiMinimal?: boolean;
  fetchImpl?: typeof fetch;
}

export interface AiMinimalItem {
  url: string;
  content: string;
}

export interface RenderOptions {
  wait_until?: "commit" | "load" | "domcontentloaded" | "networkidle";
  wait_for_selector?: string | null;
  scroll_steps?: number;
  timeout_ms?: number;
  cookies?: Array<Record<string, unknown>>;
  block_assets?: boolean;
}

export interface SearchAndExtractParams {
  query: string;
  count?: number;
  deep?: boolean;
  mode?: "auto" | "deep" | "gov" | "doc" | "live";
  content_type?: "mixed" | "web" | "news" | "doc" | "gov";
  extract_mode?: "markdown" | "css_schema" | "auto_structured" | "llm_schema";
  fields?: Record<string, string>;
  schema?: Record<string, unknown>;
  redact_pii?: boolean;
  sanitize_prompt_injection?: boolean;
  domain_allowlist?: string[];
  domain_denylist?: string[];
  ai_minimal?: boolean;
  verbose?: boolean;
  stream?: boolean;
}

export interface ExtractParams {
  urls: string[];
  extract_mode?: "markdown" | "css_schema" | "auto_structured" | "llm_schema";
  fields?: Record<string, string>;
  schema?: Record<string, unknown>;
  render_options?: RenderOptions;
  redact_pii?: boolean;
  sanitize_prompt_injection?: boolean;
  ai_minimal?: boolean;
  verbose?: boolean;
}

export interface MapParams {
  url: string;
  max_urls?: number;
  include_patterns?: string[];
  exclude_patterns?: string[];
  include_subdomains?: boolean;
  respect_robots?: boolean;
  shallow_bfs?: boolean;
}

export interface MapResponse {
  ok: boolean;
  seed_url: string;
  total_discovered: number;
  sitemaps_used?: string[];
  duration_ms?: number;
  urls: string[];
}

export interface CrawlParams {
  url: string;
  async?: boolean;
  stream?: boolean;
  webhook_url?: string;
  webhook_secret?: string;
  max_pages?: number;
  max_depth?: number;
  max_bytes?: number;
  max_wall_time_secs?: number;
  delta_mode?: boolean;
  ai_minimal?: boolean;
}

export interface CrawlEvent {
  event: "start" | "page" | "skipped" | "error" | "done" | string;
  url?: string;
  depth?: number;
  page?: AiMinimalItem | Record<string, unknown>;
  error?: Record<string, unknown>;
  summary?: Record<string, unknown>;
}

export interface CrawlJob {
  ok: boolean;
  job_id: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled" | "already_finished" | string;
  url?: string;
  status_url?: string;
  pages_crawled?: number;
  pages_queued?: number;
  bytes_downloaded?: number;
  pages?: Array<AiMinimalItem | Record<string, unknown>>;
  error?: Record<string, unknown> | null;
}

export interface CompressParams {
  text: string;
  budget_ms?: number;
  tokenizer?: "cl100k_base" | "o200k_base";
}

export interface CompressResponse {
  ok: boolean;
  compressed_payload?: string;
  compressed_text?: string;
  compression: Record<string, unknown>;
}

export interface DecompressParams {
  payload: string;
  expected_blake3?: string;
}

export interface DecompressResponse {
  ok: boolean;
  text: string;
  blake3_hex: string;
  verified: boolean;
}

export interface UsageResponse {
  ok: boolean;
  email: string;
  plan: string;
  quota: Record<string, unknown>;
  analytics: Record<string, unknown>;
  keys: Array<Record<string, unknown>>;
}

const DEFAULT_BASE_URL = "https://api.arix.dev";
const RETRYABLE_STATUSES = new Set([429, 503]);

function defaultCodeForStatus(status: number): ArixErrorCode {
  if (status === 429) return "RATE_LIMITED";
  if (status === 401) return "INVALID_API_KEY";
  if (status === 404) return "NOT_FOUND";
  if (status === 400) return "BAD_REQUEST";
  if (status === 408 || status === 504) return "TIMEOUT";
  return "INTERNAL_ERROR";
}

function parseRetryAfterMs(headers: Headers): number | undefined {
  const raw = headers.get("retry-after");
  if (!raw) return undefined;
  const secs = Number(raw.trim());
  if (Number.isFinite(secs) && secs >= 0) {
    return Math.round(secs * 1000);
  }
  return undefined;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function buildErrorFromResponse(res: Response): Promise<ArixError> {
  let code: ArixErrorCode | string = defaultCodeForStatus(res.status);
  let message = `HTTP ${res.status}`;
  let retryable = RETRYABLE_STATUSES.has(res.status) || res.status >= 500;
  let details: Record<string, unknown> | undefined;
  const retryAfterMs = parseRetryAfterMs(res.headers);

  const text = await res.text().catch(() => "");
  if (text) {
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const errObj = parsed.error as Record<string, unknown> | string | undefined;
      if (errObj && typeof errObj === "object") {
        if (typeof errObj.code === "string") code = errObj.code;
        if (typeof errObj.message === "string") message = errObj.message;
        if (typeof errObj.retryable === "boolean") retryable = errObj.retryable;
        if (errObj.details && typeof errObj.details === "object") {
          details = errObj.details as Record<string, unknown>;
        }
      } else if (typeof errObj === "string") {
        message = errObj;
      } else if (typeof parsed.message === "string") {
        message = parsed.message;
      }
    } catch {
      message = text.slice(0, 300);
    }
  }

  return new ArixError(message, {
    code,
    statusCode: res.status,
    retryable,
    retryAfterMs,
    details,
  });
}

function cleanObject<T extends Record<string, unknown>>(obj: T): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}

export class ArixClient {
  public readonly apiKey: string;
  public readonly baseUrl: string;
  public readonly timeoutMs: number;
  public readonly maxRetries: number;
  public readonly backoffBaseMs: number;
  public readonly backoffFactor: number;
  public readonly aiMinimal?: boolean;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ArixClientOptions = {}) {
    const envKey =
      typeof process !== "undefined" && process.env ? process.env.ARIX_API_KEY ?? "" : "";
    const envBase =
      typeof process !== "undefined" && process.env ? process.env.ARIX_BASE_URL ?? "" : "";

    this.apiKey = options.apiKey ?? envKey;
    this.baseUrl = (options.baseUrl ?? (envBase || DEFAULT_BASE_URL)).replace(/\/+$/, "");
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.maxRetries = Math.max(0, options.maxRetries ?? 3);
    this.backoffBaseMs = Math.max(0, options.backoffBaseMs ?? 250);
    this.backoffFactor = Math.max(1, options.backoffFactor ?? 2);
    this.aiMinimal = options.aiMinimal;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    if (typeof this.fetchImpl !== "function") {
      throw new ArixError("Global fetch is unavailable; pass fetchImpl or use Node 18+", {
        code: "INTERNAL_ERROR",
      });
    }
  }

  private buildHeaders(accept = "application/json"): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: accept,
      "Content-Type": "application/json",
      "User-Agent": "arix-ts-sdk/4.0.0",
    };
    if (this.apiKey) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    }
    if (this.aiMinimal === true) {
      headers["x-arix-mode"] = "ai";
    } else if (this.aiMinimal === false) {
      headers["x-arix-mode"] = "full";
    }
    return headers;
  }

  private computeBackoffMs(attempt: number, retryAfterMs?: number): number {
    if (retryAfterMs !== undefined) return Math.min(retryAfterMs, 30_000);
    return Math.min(this.backoffBaseMs * Math.pow(this.backoffFactor, attempt), 30_000);
  }

  private async fetchWithRetry(
    method: string,
    path: string,
    body?: Record<string, unknown>,
    accept = "application/json"
  ): Promise<Response> {
    const url = `${this.baseUrl}${path}`;
    const headers = this.buildHeaders(accept);
    const payload = body !== undefined ? JSON.stringify(cleanObject(body)) : undefined;

    let lastError: ArixError | undefined;
    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const res = await this.fetchImpl(url, {
          method,
          headers,
          body: payload,
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (RETRYABLE_STATUSES.has(res.status) && attempt < this.maxRetries) {
          const err = await buildErrorFromResponse(res);
          await sleep(this.computeBackoffMs(attempt, err.retryAfterMs));
          continue;
        }
        if (!res.ok) {
          throw await buildErrorFromResponse(res);
        }
        return res;
      } catch (err: unknown) {
        clearTimeout(timer);
        if (err instanceof ArixError) {
          lastError = err;
          if (err.retryable && attempt < this.maxRetries) {
            await sleep(this.computeBackoffMs(attempt, err.retryAfterMs));
            continue;
          }
          throw err;
        }
        const isAbort = err instanceof Error && err.name === "AbortError";
        const wrapped = new ArixError(err instanceof Error ? err.message : String(err), {
          code: isAbort ? "TIMEOUT" : "NETWORK_ERROR",
          retryable: true,
        });
        lastError = wrapped;
        if (attempt < this.maxRetries) {
          await sleep(this.computeBackoffMs(attempt));
          continue;
        }
        throw wrapped;
      }
    }
    throw lastError ?? new ArixError("Request failed", { code: "INTERNAL_ERROR" });
  }

  public async searchAndExtract<T = AiMinimalItem[] | Record<string, unknown>>(
    params: SearchAndExtractParams
  ): Promise<T> {
    const res = await this.fetchWithRetry("POST", "/v1/search-and-extract", {
      ai_minimal: this.aiMinimal,
      ...params,
    });
    return (await res.json()) as T;
  }

  public async extract<T = AiMinimalItem[] | Record<string, unknown>>(
    params: ExtractParams
  ): Promise<T> {
    const res = await this.fetchWithRetry("POST", "/v1/extract", {
      ai_minimal: this.aiMinimal,
      ...params,
    });
    return (await res.json()) as T;
  }

  public async map(params: MapParams): Promise<MapResponse> {
    const res = await this.fetchWithRetry("POST", "/v1/map", { ...params });
    return (await res.json()) as MapResponse;
  }

  public async crawl<T = CrawlJob | AiMinimalItem[] | Record<string, unknown>>(
    params: CrawlParams
  ): Promise<T> {
    const res = await this.fetchWithRetry("POST", "/v1/crawl", {
      ai_minimal: this.aiMinimal,
      ...params,
    });
    return (await res.json()) as T;
  }

  public async *crawlStream(params: Omit<CrawlParams, "async" | "stream">): AsyncGenerator<CrawlEvent> {
    const res = await this.fetchWithRetry(
      "POST",
      "/v1/crawl",
      { ai_minimal: this.aiMinimal, ...params, async: false, stream: true },
      "application/x-ndjson"
    );
    if (!res.body) {
      const text = await res.text();
      for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (trimmed) yield JSON.parse(trimmed) as CrawlEvent;
      }
      return;
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let idx: number;
        while ((idx = buffer.indexOf("\n")) !== -1) {
          const line = buffer.slice(0, idx).trim();
          buffer = buffer.slice(idx + 1);
          if (line) {
            yield JSON.parse(line) as CrawlEvent;
          }
        }
      }
      const tail = (buffer + decoder.decode()).trim();
      if (tail) {
        yield JSON.parse(tail) as CrawlEvent;
      }
    } finally {
      reader.releaseLock();
    }
  }

  public async getCrawlJob(jobId: string): Promise<CrawlJob> {
    const res = await this.fetchWithRetry("GET", `/v1/crawl/${encodeURIComponent(jobId)}`);
    return (await res.json()) as CrawlJob;
  }

  public async cancelCrawlJob(jobId: string): Promise<CrawlJob> {
    const res = await this.fetchWithRetry("DELETE", `/v1/crawl/${encodeURIComponent(jobId)}`);
    return (await res.json()) as CrawlJob;
  }

  public async compress(params: CompressParams): Promise<CompressResponse> {
    const res = await this.fetchWithRetry("POST", "/v1/compress", { ...params });
    return (await res.json()) as CompressResponse;
  }

  public async decompress(params: DecompressParams): Promise<DecompressResponse> {
    const res = await this.fetchWithRetry("POST", "/v1/decompress", { ...params });
    return (await res.json()) as DecompressResponse;
  }

  public async usage(): Promise<UsageResponse> {
    const res = await this.fetchWithRetry("GET", "/v1/usage");
    return (await res.json()) as UsageResponse;
  }
}

export { createArixVercelTools } from "./vercel-ai.js";
