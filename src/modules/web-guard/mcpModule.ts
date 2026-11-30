import { Router, type Request, type Response } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { AppConfig } from "../../config.js";
import type { TelegramNotifier } from "../../core/notifications/telegram.js";
import type { FactoryLedger } from "../../core/storage/ledger.js";
import type { SelfHostedFacilitator } from "../../core/x402/facilitator.js";
import { createRestX402Middleware, extractClientIp } from "../../core/x402/middleware.js";
import type { RoutePricingPolicy } from "../../core/x402/types.js";
import { runDomainSecurityAudit, runQuickWebPing } from "./domainAuditor.js";
import { buildWebExtractReport } from "./extractor.js";
import { safeFetch, SsrfBlockedError } from "./ssrf.js";
import type { WebExtractReport } from "./types.js";

/**
 * Загружает веб-страницу со строгой SSRF-защитой и извлекает чистый Markdown, контакты, ссылки и метаданные.
 */
export async function runWebExtract(params: {
  url: string;
  maxChars?: number;
  includeLinks?: boolean;
}): Promise<WebExtractReport> {
  const maxChars = Math.min(100_000, Math.max(500, params.maxChars ?? 20_000));
  const includeLinks = params.includeLinks ?? true;

  const fetched = await safeFetch(params.url, {
    method: "GET",
    timeoutMs: 10_000,
    maxBytes: 1_500_000,
    maxRedirects: 5
  });

  return buildWebExtractReport({
    requestedUrl: fetched.requestedUrl,
    finalUrl: fetched.finalUrl,
    redirectChain: fetched.redirectChain,
    httpStatus: fetched.status,
    contentType: fetched.contentType,
    bodyText: fetched.bodyText,
    maxChars,
    includeLinks
  });
}

/**
 * Возвращает тарифную политику инструментов Модуля №3 (Web & Domain Guard).
 */
export function getWebGuardPricingPolicies(config: AppConfig): Record<string, RoutePricingPolicy> {
  return {
    web_extract_markdown: {
      resourceId: "/v1/web-guard/extract",
      description:
        "SSRF-safe webpage extraction to clean LLM-ready Markdown, plus contacts (emails, phones, social links), metadata, internal/external links, and prompt-injection warnings.",
      amountMicro: config.prices.webExtractMicro,
      sampleBody: {
        url: "https://example.com",
        maxChars: 12000,
        includeLinks: true
      },
      inputSchema: {
        type: "object",
        properties: {
          url: { type: "string", minLength: 3 },
          maxChars: { type: "number", minimum: 500, maximum: 100000 },
          includeLinks: { type: "boolean" }
        },
        required: ["url"]
      },
      outputSchema: {
        type: "object",
        properties: {
          x402Settlement: { type: "object" },
          report: {
            type: "object",
            properties: {
              finalUrl: { type: "string" },
              httpStatus: { type: "number" },
              title: { type: ["string", "null"] },
              markdown: { type: "string" },
              wordCount: { type: "number" },
              contacts: { type: "object" },
              links: { type: "object" }
            }
          }
        }
      }
    },
    domain_security_audit: {
      resourceId: "/v1/web-guard/domain-audit",
      description:
        "Deep technical, DNS (A/AAAA/MX/NS/CAA/SPF/DMARC), SSL/TLS certificate, HTTP security headers, RDAP domain age, and anti-phishing / brand-impersonation audit with SAFE/CAUTION/HIGH_RISK verdict.",
      amountMicro: config.prices.domainAuditMicro,
      sampleBody: {
        url: "https://example.com"
      },
      inputSchema: {
        type: "object",
        properties: {
          url: { type: "string", minLength: 3 }
        },
        required: ["url"]
      },
      outputSchema: {
        type: "object",
        properties: {
          x402Settlement: { type: "object" },
          report: {
            type: "object",
            properties: {
              hostname: { type: "string" },
              verdict: { type: "string", enum: ["SAFE", "CAUTION", "HIGH_RISK"] },
              riskScore: { type: "number" },
              dns: { type: "object" },
              tls: { type: "object" },
              headers: { type: "object" },
              antiPhishing: { type: "object" }
            }
          }
        }
      }
    }
  };
}

/**
 * Регистрирует 3 MCP-инструмента Модуля №3 (Web & Domain Guard) в экземпляре McpServer.
 */
export function registerWebGuardMcpTools(params: {
  server: McpServer;
  ledger: FactoryLedger;
  getClientIp?: () => string;
}): void {
  const { server, ledger, getClientIp } = params;

  server.tool(
    "quick_web_ping",
    "FREE SSRF-safe website & link safety pre-check (shared daily IP quota). Checks reachability, HTTP status, HTTPS, page title, security header count, and quick phishing heuristics before paid extraction or domain audit.",
    {
      url: z.string().min(3).max(2048).describe("Target public HTTP/HTTPS URL or domain (e.g. https://example.com)")
    },
    async ({ url }) => {
      try {
        const ping = await runQuickWebPing(url);
        ledger.recordFreePing("quick_web_ping", "web", ping.hostname, ping.quickStatus, getClientIp?.());
        return {
          content: [{ type: "text", text: JSON.stringify(ping, null, 2) }]
        };
      } catch (err) {
        if (err instanceof SsrfBlockedError) {
          return {
            isError: true,
            content: [{ type: "text", text: JSON.stringify({ error: err.message, code: err.code }, null, 2) }]
          };
        }
        throw err;
      }
    }
  );

  server.tool(
    "web_extract_markdown",
    "PAID ($0.005 USDC via x402). SSRF-safe extraction of any public webpage into clean LLM-ready Markdown, plus structured contacts (emails, phones, social links), OpenGraph/HTML metadata, internal/external links, and prompt-injection warnings.",
    {
      url: z.string().min(3).max(2048).describe("Public HTTP/HTTPS URL to fetch and extract"),
      maxChars: z
        .number()
        .int()
        .min(500)
        .max(100_000)
        .default(20_000)
        .describe("Maximum Markdown output length in characters (500..100000)"),
      includeLinks: z
        .boolean()
        .default(true)
        .describe("Whether to keep inline Markdown hyperlinks [text](url) in extracted body")
    },
    async ({ url, maxChars, includeLinks }) => {
      try {
        const report = await runWebExtract({ url, maxChars, includeLinks });
        return {
          content: [{ type: "text", text: JSON.stringify(report, null, 2) }]
        };
      } catch (err) {
        if (err instanceof SsrfBlockedError) {
          return {
            isError: true,
            content: [{ type: "text", text: JSON.stringify({ error: err.message, code: err.code }, null, 2) }]
          };
        }
        throw err;
      }
    }
  );

  server.tool(
    "domain_security_audit",
    "PAID ($0.012 USDC via x402). Deep SSRF-safe domain & link audit: DNS records (A/AAAA/MX/NS/CAA/SPF/DMARC), live SSL/TLS certificate validation, HTTP security headers grading, RDAP domain age, and anti-phishing / brand-impersonation detection.",
    {
      url: z
        .string()
        .min(3)
        .max(2048)
        .describe("Public URL or domain name to audit (e.g. https://uniswap.org or example.com)")
    },
    async ({ url }) => {
      try {
        const report = await runDomainSecurityAudit(url);
        return {
          content: [{ type: "text", text: JSON.stringify(report, null, 2) }]
        };
      } catch (err) {
        if (err instanceof SsrfBlockedError) {
          return {
            isError: true,
            content: [{ type: "text", text: JSON.stringify({ error: err.message, code: err.code }, null, 2) }]
          };
        }
        throw err;
      }
    }
  );
}

/**
 * Создаёт Express-роутер прямых HTTP x402-эндпоинтов Модуля №3 (`/v1/web-guard/*`).
 */
export function createWebGuardRestRouter(params: {
  config: AppConfig;
  ledger: FactoryLedger;
  facilitator: SelfHostedFacilitator;
  telegram: TelegramNotifier;
}): Router {
  const { config, ledger, facilitator, telegram } = params;
  const router = Router();
  const policies = getWebGuardPricingPolicies(config);

  const pingQuerySchema = z.object({
    url: z.string().min(3).max(2048)
  });

  const extractBodySchema = z.object({
    url: z.string().min(3).max(2048),
    maxChars: z.coerce.number().int().min(500).max(100_000).default(20_000),
    includeLinks: z.boolean().default(true)
  });

  const auditBodySchema = z.preprocess(
    (raw) => {
      if (raw && typeof raw === "object" && !("url" in raw) && "domain" in raw) {
        return { ...(raw as Record<string, unknown>), url: (raw as { domain: unknown }).domain };
      }
      return raw;
    },
    z.object({
      url: z.string().min(3).max(2048)
    })
  );

  // Бесплатный эндпоинт быстрой проверки веб-ссылки (с дневным лимитом по IP и SSRF-защитой)
  router.get("/ping", async (req: Request, res: Response) => {
    const parsed = pingQuerySchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid query params", details: parsed.error.flatten() });
      return;
    }

    const clientIp = extractClientIp(req);
    const quota = ledger.consumeFreePingQuota(clientIp, config.freePingDailyLimit);
    if (!quota.allowed) {
      res.status(429).json({
        error: `Daily free ping limit (${config.freePingDailyLimit}/day) reached. Use POST /v1/web-guard/extract ($0.005 USDC) or POST /v1/web-guard/domain-audit ($0.012 USDC) via x402.`
      });
      return;
    }

    try {
      const ping = await runQuickWebPing(parsed.data.url);
      ledger.recordFreePing("rest:web-ping", "web", ping.hostname, ping.quickStatus, clientIp);
      res.json({ ...ping, remainingFreeToday: quota.remaining });
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        res.status(403).json({ error: err.message, code: err.code });
        return;
      }
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // Платный эндпоинт извлечения чистой веб-страницы в Markdown + контакты/ссылки/метаданные ($0.005 USDC via x402)
  router.post(
    "/extract",
    createRestX402Middleware({
      policy: policies.web_extract_markdown,
      facilitator,
      ledger,
      telegram
    }),
    async (req: Request, res: Response) => {
      const parsed = extractBodySchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "Invalid request body", details: parsed.error.flatten() });
        return;
      }

      try {
        const report = await runWebExtract(parsed.data);
        res.json({
          x402Settlement: req.x402Context?.settlement,
          report
        });
      } catch (err) {
        if (err instanceof SsrfBlockedError) {
          res.status(403).json({ error: err.message, code: err.code });
          return;
        }
        res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
      }
    }
  );

  // Платный глубокий аудит домена: DNS, SSL/TLS, заголовки безопасности и антифишинг ($0.012 USDC via x402)
  router.post(
    "/domain-audit",
    createRestX402Middleware({
      policy: policies.domain_security_audit,
      facilitator,
      ledger,
      telegram
    }),
    async (req: Request, res: Response) => {
      const parsed = auditBodySchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "Invalid request body", details: parsed.error.flatten() });
        return;
      }

      try {
        const report = await runDomainSecurityAudit(parsed.data.url);
        res.json({
          x402Settlement: req.x402Context?.settlement,
          report
        });
      } catch (err) {
        if (err instanceof SsrfBlockedError) {
          res.status(403).json({ error: err.message, code: err.code });
          return;
        }
        res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
      }
    }
  );

  return router;
}
