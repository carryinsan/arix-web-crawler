import type {
  AiMinimalItem,
  ArixClient,
  CrawlJob,
  CrawlParams,
  ExtractParams,
  MapParams,
  MapResponse,
  SearchAndExtractParams,
} from "./index.js";

export interface VercelAiTool<TParams, TResult> {
  description: string;
  parameters: {
    type: "object";
    properties: Record<string, unknown>;
    required: string[];
  };
  execute: (args: TParams) => Promise<TResult>;
}

export interface ArixVercelTools {
  arixSearch: VercelAiTool<SearchAndExtractParams, AiMinimalItem[] | Record<string, unknown>>;
  arixExtract: VercelAiTool<ExtractParams, AiMinimalItem[] | Record<string, unknown>>;
  arixMap: VercelAiTool<MapParams, MapResponse>;
  arixCrawl: VercelAiTool<CrawlParams, CrawlJob | AiMinimalItem[] | Record<string, unknown>>;
}

/**
 * Creates Vercel AI SDK compatible tool definitions backed by an ArixClient instance.
 */
export function createArixVercelTools(client: ArixClient): ArixVercelTools {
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
