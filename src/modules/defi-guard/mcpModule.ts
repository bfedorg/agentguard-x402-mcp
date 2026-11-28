import { Router, type Request, type Response } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { AppConfig } from "../../config.js";
import type { RpcPool } from "../../core/rpc/pool.js";
import type { FactoryLedger } from "../../core/storage/ledger.js";
import type { TelegramNotifier } from "../../core/notifications/telegram.js";
import type { SelfHostedFacilitator } from "../../core/x402/facilitator.js";
import { createRestX402Middleware, extractClientIp } from "../../core/x402/middleware.js";
import type { RoutePricingPolicy } from "../../core/x402/types.js";
import { scanBaseToken } from "./evmScanner.js";
import { scanSolanaToken } from "./solanaScanner.js";
import type { QuickPingReport, SupportedChain, TokenAuditReport } from "./types.js";

/**
 * Выполняет быстрый или глубокий скан токена в указанной сети.
 */
export async function runTokenScan(params: {
  rpcPool: RpcPool;
  chain: SupportedChain;
  tokenAddress: string;
  tradeAmountUsd?: number;
  quickMode?: boolean;
}): Promise<TokenAuditReport> {
  const amount = params.tradeAmountUsd ?? 500;
  if (params.chain === "base") {
    return scanBaseToken(params.rpcPool, params.tokenAddress, amount, params.quickMode ?? false);
  }
  return scanSolanaToken(params.rpcPool, params.tokenAddress, amount, params.quickMode ?? false);
}

/**
 * Преобразует полный отчёт в облегчённый бесплатный формат для quick_token_ping.
 */
function toQuickPing(report: TokenAuditReport): QuickPingReport {
  let quickStatus: QuickPingReport["quickStatus"] = "OK";
  if (report.verdict === "BLOCK") quickStatus = "DANGER";
  else if (report.verdict === "WARN") quickStatus = "CAUTION";

  return {
    chain: report.chain,
    tokenAddress: report.tokenAddress,
    symbol: report.symbol,
    name: report.name,
    priceUsd: report.market.priceUsd,
    totalLiquidityUsd: report.market.totalLiquidityUsd,
    quickStatus,
    headline: `${report.symbol} on ${report.chain.toUpperCase()}: liquidity $${report.market.totalLiquidityUsd.toLocaleString("en-US")}, status ${quickStatus}`,
    upgradeHint:
      "Call deep_pretrade_audit ($0.015 USDC via x402) for honeypot tax check, holder concentration, bytecode audit, and maxSafeTradeUsd sizing.",
    scannedAt: report.scannedAt
  };
}

/**
 * Возвращает тарифную политику инструментов модуля defi-guard.
 */
export function getDefiGuardPricingPolicies(config: AppConfig): Record<string, RoutePricingPolicy> {
  return {
    deep_pretrade_audit: {
      resourceId: "/v1/defi-guard/audit",
      description:
        "Deep pre-trade security audit (Base ERC-20 / Solana SPL): honeypot & tax check, bytecode/authority inspection, top-holder concentration, AMM slippage & maxSafeTradeUsd.",
      amountMicro: config.prices.deepAuditMicro,
      sampleBody: {
        chain: "base",
        tokenAddress: "0x532f27101965dd16442E59d40670FaF5eBB142E4",
        tradeAmountUsd: 500
      },
      inputSchema: {
        type: "object",
        properties: {
          chain: { type: "string", enum: ["base", "solana"] },
          tokenAddress: { type: "string", minLength: 10 },
          tradeAmountUsd: { type: "number" }
        },
        required: ["chain", "tokenAddress"]
      }
    },
    batch_pool_scan: {
      resourceId: "/v1/defi-guard/batch-scan",
      description:
        "Batch pre-trade audit for up to 10 Base or Solana tokens in a single atomic x402 call.",
      amountMicro: config.prices.batchScanMicro,
      sampleBody: {
        tokens: [
          {
            chain: "base",
            tokenAddress: "0x532f27101965dd16442E59d40670FaF5eBB142E4",
            tradeAmountUsd: 500
          }
        ]
      },
      inputSchema: {
        type: "object",
        properties: {
          tokens: {
            type: "array",
            minItems: 1,
            maxItems: 10,
            items: {
              type: "object",
              properties: {
                chain: { type: "string", enum: ["base", "solana"] },
                tokenAddress: { type: "string", minLength: 10 },
                tradeAmountUsd: { type: "number" }
              },
              required: ["chain", "tokenAddress"]
            }
          }
        },
        required: ["tokens"]
      }
    }
  };
}

/**
 * Регистрирует инструменты модуля DeFi Pre-Trade Firewall в экземпляре McpServer.
 * Важно: описания инструментов написаны на английском языке для максимальной точности вызова западными ИИ-агентами.
 */
export function registerDefiGuardMcpTools(params: {
  server: McpServer;
  rpcPool: RpcPool;
  ledger: FactoryLedger;
  getClientIp?: () => string;
}): void {
  const { server, rpcPool, ledger, getClientIp } = params;

  server.tool(
    "quick_token_ping",
    "FREE pre-check (up to 5/day per IP). Returns token metadata, DEX liquidity USD, price, and high-level OK/CAUTION/DANGER status on Base or Solana before deciding on a paid deep_pretrade_audit.",
    {
      chain: z.enum(["base", "solana"]).describe("Target blockchain network: 'base' or 'solana'"),
      tokenAddress: z.string().min(10).describe("ERC-20 contract address on Base or SPL mint address on Solana")
    },
    async ({ chain, tokenAddress }) => {
      const report = await runTokenScan({
        rpcPool,
        chain,
        tokenAddress,
        tradeAmountUsd: 500,
        quickMode: true
      });
      const ping = toQuickPing(report);
      ledger.recordFreePing("quick_token_ping", chain, tokenAddress, ping.quickStatus, getClientIp?.());
      return {
        content: [{ type: "text", text: JSON.stringify(ping, null, 2) }]
      };
    }
  );

  server.tool(
    "deep_pretrade_audit",
    "PAID ($0.015 USDC via x402). Full pre-trade firewall for Base ERC-20 and Solana SPL tokens: honeypot detection, buy/sell tax, bytecode admin selectors, proxy check, mint/freeze authorities, top-10 holder concentration, price impact, and deterministic ALLOW/WARN/BLOCK verdict with maxSafeTradeUsd.",
    {
      chain: z.enum(["base", "solana"]).describe("Target blockchain network: 'base' or 'solana'"),
      tokenAddress: z.string().min(10).describe("Token contract (Base) or SPL mint (Solana)"),
      tradeAmountUsd: z
        .number()
        .positive()
        .max(10_000_000)
        .default(500)
        .describe("Intended trade size in USD to compute AMM price impact and maxSafeTradeUsd")
    },
    async ({ chain, tokenAddress, tradeAmountUsd }) => {
      const report = await runTokenScan({
        rpcPool,
        chain,
        tokenAddress,
        tradeAmountUsd,
        quickMode: false
      });
      return {
        content: [{ type: "text", text: JSON.stringify(report, null, 2) }]
      };
    }
  );

  server.tool(
    "batch_pool_scan",
    "PAID ($0.05 USDC via x402). Audits up to 10 tokens across Base and Solana in parallel and returns ranked verdicts and safe position limits.",
    {
      tokens: z
        .array(
          z.object({
            chain: z.enum(["base", "solana"]),
            tokenAddress: z.string().min(10),
            tradeAmountUsd: z.number().positive().default(500)
          })
        )
        .min(1)
        .max(10)
        .describe("Array of 1 to 10 tokens to audit in parallel")
    },
    async ({ tokens }) => {
      const settled = await Promise.allSettled(
        tokens.map((item) =>
          runTokenScan({
            rpcPool,
            chain: item.chain,
            tokenAddress: item.tokenAddress,
            tradeAmountUsd: item.tradeAmountUsd,
            quickMode: false
          })
        )
      );

      const results = settled.map((res, idx) => {
        if (res.status === "fulfilled") {
          return res.value;
        }
        return {
          chain: tokens[idx].chain,
          tokenAddress: tokens[idx].tokenAddress,
          verdict: "BLOCK" as const,
          error: res.reason instanceof Error ? res.reason.message : String(res.reason)
        };
      });

      return {
        content: [{ type: "text", text: JSON.stringify({ count: results.length, results }, null, 2) }]
      };
    }
  );
}

/**
 * Создаёт Express-роутер прямых HTTP x402-эндпоинтов `/v1/defi-guard/*`
 * для автономных ботов и сканеров каталога x402scan.
 */
export function createDefiGuardRestRouter(params: {
  config: AppConfig;
  rpcPool: RpcPool;
  ledger: FactoryLedger;
  facilitator: SelfHostedFacilitator;
  telegram: TelegramNotifier;
}): Router {
  const { config, rpcPool, ledger, facilitator, telegram } = params;
  const router = Router();
  const policies = getDefiGuardPricingPolicies(config);

  const pingQuerySchema = z.object({
    chain: z.enum(["base", "solana"]),
    tokenAddress: z.string().min(10)
  });

  const auditBodySchema = z.object({
    chain: z.enum(["base", "solana"]),
    tokenAddress: z.string().min(10),
    tradeAmountUsd: z.coerce.number().positive().max(10_000_000).default(500)
  });

  const batchBodySchema = z.object({
    tokens: z
      .array(
        z.object({
          chain: z.enum(["base", "solana"]),
          tokenAddress: z.string().min(10),
          tradeAmountUsd: z.coerce.number().positive().default(500)
        })
      )
      .min(1)
      .max(10)
  });

  // Бесплатный эндпоинт с дневным лимитом по IP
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
        error: `Daily free ping limit (${config.freePingDailyLimit}/day) reached. Use POST /v1/defi-guard/audit via x402 ($0.015 USDC).`
      });
      return;
    }

    try {
      const report = await runTokenScan({
        rpcPool,
        chain: parsed.data.chain,
        tokenAddress: parsed.data.tokenAddress,
        tradeAmountUsd: 500,
        quickMode: true
      });
      const ping = toQuickPing(report);
      ledger.recordFreePing("rest:ping", parsed.data.chain, parsed.data.tokenAddress, ping.quickStatus, clientIp);
      res.json({ ...ping, remainingFreeToday: quota.remaining });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // Платный глубокий аудит ($0.015 USDC via x402)
  router.post(
    "/audit",
    createRestX402Middleware({
      policy: policies.deep_pretrade_audit,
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
        const report = await runTokenScan({
          rpcPool,
          chain: parsed.data.chain,
          tokenAddress: parsed.data.tokenAddress,
          tradeAmountUsd: parsed.data.tradeAmountUsd,
          quickMode: false
        });
        res.json({
          x402Settlement: req.x402Context?.settlement,
          report
        });
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
      }
    }
  );

  // Платный пакетный скан до 10 токенов ($0.05 USDC via x402)
  router.post(
    "/batch-scan",
    createRestX402Middleware({
      policy: policies.batch_pool_scan,
      facilitator,
      ledger,
      telegram
    }),
    async (req: Request, res: Response) => {
      const parsed = batchBodySchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "Invalid request body", details: parsed.error.flatten() });
        return;
      }

      const settled = await Promise.allSettled(
        parsed.data.tokens.map((item) =>
          runTokenScan({
            rpcPool,
            chain: item.chain,
            tokenAddress: item.tokenAddress,
            tradeAmountUsd: item.tradeAmountUsd,
            quickMode: false
          })
        )
      );

      const results = settled.map((item, idx) =>
        item.status === "fulfilled"
          ? item.value
          : {
              chain: parsed.data.tokens[idx].chain,
              tokenAddress: parsed.data.tokens[idx].tokenAddress,
              verdict: "BLOCK",
              error: item.reason instanceof Error ? item.reason.message : String(item.reason)
            }
      );

      res.json({
        x402Settlement: req.x402Context?.settlement,
        count: results.length,
        results
      });
    }
  );

  return router;
}
