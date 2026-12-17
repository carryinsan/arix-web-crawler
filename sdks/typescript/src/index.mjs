/**
 * Zero-dependency Node 18+ / ESM runtime-ready Arix Enterprise SDK.
 * Matches `src/index.ts` and `src/vercel-ai.ts` 1-to-1 without requiring a build step.
 */

const DEFAULT_BASE_URL = "https://api.arix.dev";
const RETRYABLE_STATUSES = new Set([429, 503]);

export class ArixError extends Error {
  constructor(message, options = {}) {
    super(message);
    this.name = "ArixError";
    this.code = options.code ?? "INTERNAL_ERROR";
    this.statusCode = options.statusCode;
    this.retryable = Boolean(options.retryable);
    this.retryAfterMs = options.retryAfterMs;
    this.details = options.details;
  }
}

function defaultCodeForStatus(status) {
  if (status === 429) return "RATE_LIMITED";
  if (status === 401) return "INVALID_API_KEY";
  if (status === 404) return "NOT_FOUND";
  if (status === 400) return "BAD_REQUEST";
  if (status === 408 || status === 504) return "TIMEOUT";
  return "INTERNAL_ERROR";
}

function parseRetryAfterMs(headers) {
  const raw = headers.get("retry-after");
  if (!raw) return undefined;
  const secs = Number(raw.trim());
  if (Number.isFinite(secs) && secs >= 0) {
    return Math.round(secs * 1000);
  }
  return undefined;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function buildErrorFromResponse(res) {
  let code = defaultCodeForStatus(res.status);
  let message = `HTTP ${res.status}`;
  let retryable = RETRYABLE_STATUSES.has(res.status) || res.status >= 500;
  let details;
  const retryAfterMs = parseRetryAfterMs(res.headers);

  const text = await res.text().catch(() => "");
  if (text) {
    try {
      const parsed = JSON.parse(text);
      const errObj = parsed?.error;
      if (errObj && typeof errObj === "object") {
        if (typeof errObj.code === "string") code = errObj.code;
        if (typeof errObj.message === "string") message = errObj.message;
        if (typeof errObj.retryable === "boolean") retryable = errObj.retryable;
        if (errObj.details && typeof errObj.details === "object") {
          details = errObj.details;
        }
      } else if (typeof errObj === "string") {
        message = errObj;
      } else if (typeof parsed?.message === "string") {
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

function cleanObject(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}

export class ArixClient {
  constructor(options = {}) {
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

  _buildHeaders(accept = "application/json") {
    const headers = {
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

  _computeBackoffMs(attempt, retryAfterMs) {
    if (retryAfterMs !== undefined) return Math.min(retryAfterMs, 30_000);
    return Math.min(this.backoffBaseMs * Math.pow(this.backoffFactor, attempt), 30_000);
  }

  async _fetchWithRetry(method, path, body, accept = "application/json") {
    const url = `${this.baseUrl}${path}`;
    const headers = this._buildHeaders(accept);
    const payload = body !== undefined ? JSON.stringify(cleanObject(body)) : undefined;

    let lastError;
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
          await sleep(this._computeBackoffMs(attempt, err.retryAfterMs));
          continue;
        }
        if (!res.ok) {
          throw await buildErrorFromResponse(res);
        }
        return res;
      } catch (err) {
        clearTimeout(timer);
        if (err instanceof ArixError) {
          lastError = err;
          if (err.retryable && attempt < this.maxRetries) {
            await sleep(this._computeBackoffMs(attempt, err.retryAfterMs));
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
          await sleep(this._computeBackoffMs(attempt));
          continue;
        }
        throw wrapped;
      }
    }
    throw lastError ?? new ArixError("Request failed", { code: "INTERNAL_ERROR" });
  }

  async searchAndExtract(params) {
    const res = await this._fetchWithRetry("POST", "/v1/search-and-extract", {
      ai_minimal: this.aiMinimal,
      ...params,
    });
    return res.json();
  }

  async extract(params) {
    const res = await this._fetchWithRetry("POST", "/v1/extract", {
      ai_minimal: this.aiMinimal,
      ...params,
    });
    return res.json();
  }

  async map(params) {
    const res = await this._fetchWithRetry("POST", "/v1/map", { ...params });
    return res.json();
  }

  async crawl(params) {
    const res = await this._fetchWithRetry("POST", "/v1/crawl", {
      ai_minimal: this.aiMinimal,
      ...params,
    });
    return res.json();
  }

  async *crawlStream(params) {
    const res = await this._fetchWithRetry(
      "POST",
      "/v1/crawl",
      { ai_minimal: this.aiMinimal, ...params, async: false, stream: true },
      "application/x-ndjson"
    );
    if (!res.body) {
      const text = await res.text();
      for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (trimmed) yield JSON.parse(trimmed);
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
        let idx;
        while ((idx = buffer.indexOf("\n")) !== -1) {
          const line = buffer.slice(0, idx).trim();
          buffer = buffer.slice(idx + 1);
          if (line) yield JSON.parse(line);
        }
      }
      const tail = (buffer + decoder.decode()).trim();
      if (tail) yield JSON.parse(tail);
    } finally {
      reader.releaseLock();
    }
  }

  async getCrawlJob(jobId) {
    const res = await this._fetchWithRetry("GET", `/v1/crawl/${encodeURIComponent(jobId)}`);
    return res.json();
  }

  async cancelCrawlJob(jobId) {
    const res = await this._fetchWithRetry("DELETE", `/v1/crawl/${encodeURIComponent(jobId)}`);
    return res.json();
  }

  async compress(params) {
    const res = await this._fetchWithRetry("POST", "/v1/compress", { ...params });
    return res.json();
  }

  async decompress(params) {
    const res = await this._fetchWithRetry("POST", "/v1/decompress", { ...params });
    return res.json();
  }

  async usage() {
    const res = await this._fetchWithRetry("GET", "/v1/usage");
    return res.json();
  }
}

export function createArixVercelTools(client) {
  return {
    arixSearch: {
      description:
        "Search the live web and return AI-Minimal [{ url, content }] results compressed for LLM context windows.",
      parameters: {
        type: "object",
        properties: {
          query: { type: "string", description: "Search query string." },
          count: { type: "integer", description: "Number of URLs to return (default 10)." },
          deep: { type: "boolean", description: "Enable deep search up to 180 URLs." },
          redact_pii: { type: "boolean", description: "Redact PII from extracted text." },
          sanitize_prompt_injection: {
            type: "boolean",
            description: "Neutralize prompt-injection directives in untrusted web pages.",
          },
          domain_allowlist: { type: "array", items: { type: "string" } },
          domain_denylist: { type: "array", items: { type: "string" } },
        },
        required: ["query"],
      },
      execute: async (args) => client.searchAndExtract(args),
    },
    arixExtract: {
      description: "Extract clean, token-compressed content from one or more URLs.",
      parameters: {
        type: "object",
        properties: {
          urls: {
            type: "array",
            items: { type: "string" },
            description: "List of URLs to extract.",
          },
          extract_mode: {
            type: "string",
            enum: ["markdown", "css_schema", "auto_structured", "llm_schema"],
          },
          fields: { type: "object", additionalProperties: { type: "string" } },
          redact_pii: { type: "boolean" },
          sanitize_prompt_injection: { type: "boolean" },
        },
        required: ["urls"],
      },
      execute: async (args) => client.extract(args),
    },
    arixMap: {
      description: "Discover URLs on a website using sitemaps and shallow BFS.",
      parameters: {
        type: "object",
        properties: {
          url: { type: "string", description: "Root URL to map." },
          max_urls: { type: "integer" },
          include_subdomains: { type: "boolean" },
          respect_robots: { type: "boolean" },
          include_patterns: { type: "array", items: { type: "string" } },
          exclude_patterns: { type: "array", items: { type: "string" } },
        },
        required: ["url"],
      },
      execute: async (args) => client.map(args),
    },
    arixCrawl: {
      description: "Crawl a website synchronously or asynchronously (async: true returns job_id).",
      parameters: {
        type: "object",
        properties: {
          url: { type: "string", description: "Root URL to crawl." },
          async: { type: "boolean" },
          max_pages: { type: "integer" },
          max_depth: { type: "integer" },
          delta_mode: { type: "boolean" },
        },
        required: ["url"],
      },
      execute: async (args) => client.crawl(args),
    },
  };
}
