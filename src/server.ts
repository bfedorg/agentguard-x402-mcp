import { initIpv4FirstNetworking } from "./core/networkInit.js";
initIpv4FirstNetworking();

import cors from "cors";
import express, { type Express, type Request, type Response } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { loadConfig, type AppConfig } from "./config.js";
import { TelegramNotifier } from "./core/notifications/telegram.js";
import { RpcPool } from "./core/rpc/pool.js";
import { FactoryLedger } from "./core/storage/ledger.js";
import { SelfHostedFacilitator } from "./core/x402/facilitator.js";
import { createMcpX402Middleware, extractClientIp } from "./core/x402/middleware.js";
import { buildLlmsTxt, buildOpenApiSpec, FAVICON_SVG } from "./core/x402/openapi.js";
import type { X402PaymentPayload } from "./core/x402/types.js";
import { createAdminRouter } from "./dashboard/adminRouter.js";
import {
  createDefiGuardRestRouter,
  getDefiGuardPricingPolicies,
  registerDefiGuardMcpTools
} from "./modules/defi-guard/mcpModule.js";

export interface FactoryAppContext {
  app: Express;
  config: AppConfig;
  rpcPool: RpcPool;
  ledger: FactoryLedger;
  facilitator: SelfHostedFacilitator;
  telegram: TelegramNotifier;
}

/**
 * Собирает Express-приложение модульной Фабрики MCP + x402
 * со всеми маршрутами (MCP Streamable HTTP, REST x402, Self-Hosted Facilitator, админка).
 */
export function createFactoryApp(configOverrides?: Partial<Record<string, string>>): FactoryAppContext {
  const config = loadConfig(configOverrides);
  const rpcPool = new RpcPool(config);
  const ledger = new FactoryLedger(config.ledgerPath);
  const telegram = new TelegramNotifier(config);
  const facilitator = new SelfHostedFacilitator(config, rpcPool, ledger, telegram);
  const pricingPolicies = getDefiGuardPricingPolicies(config);

  const app = express();
  app.set("trust proxy", 1);
  app.use(
    cors({
      exposedHeaders: ["Payment-Required", "X-Payment-Required", "Payment-Response", "Mcp-Session-Id"]
    })
  );
  app.use(express.json({ limit: "1mb" }));

  // 1. Базовая проверка здоровья для Docker, Caddy и сканеров каталогов
  app.get("/health", (_req: Request, res: Response) => {
    res.json({
      status: "ok",
      service: "agentguard-x402-mcp-factory",
      version: "1.0.0",
      settlementMode: config.settlementMode,
      networks: [config.evmNetwork.caip2, config.solanaNetwork.caip2],
      modules: ["defi-guard"],
      timestamp: new Date().toISOString()
    });
  });

  // 2. Публичные документы обнаружения для x402scan, AgentCash и автономных агентов
  app.get("/openapi.json", (req: Request, res: Response) => {
    const hostHeader = req.get("host");
    const isLocalConfig =
      config.publicUrl.includes("localhost") ||
      config.publicUrl.includes("127.0.0.1") ||
      config.publicUrl.endsWith(":0");
    const overrideOrigin =
      isLocalConfig && hostHeader ? `${req.protocol}://${hostHeader}` : undefined;
    res.json(buildOpenApiSpec(config, overrideOrigin));
  });

  app.get("/llms.txt", (_req: Request, res: Response) => {
    res.type("text/plain; charset=utf-8").send(buildLlmsTxt(config));
  });

  app.get(["/favicon.ico", "/favicon.svg"], (_req: Request, res: Response) => {
    res.type("image/svg+xml").send(FAVICON_SVG);
  });

  app.get(["/.well-known/x402", "/.well-known/x402.json"], (_req: Request, res: Response) => {
    res.json({
      x402Version: 2,
      name: "AgentGuard DeFi Pre-Trade Firewall",
      description:
        "Autonomous pre-trade token security, honeypot simulation, authority & liquidity firewall for Base and Solana AI agents.",
      facilitator: facilitator.shouldUsePayAi("evm")
        ? {
            mode: "payai_free",
            url: config.publicFacilitatorUrl
          }
        : {
            mode: "self-hosted",
            verifyUrl: `${config.publicUrl}/facilitator/verify`,
            settleUrl: `${config.publicUrl}/facilitator/settle`
          },
      openapiUrl: `${config.publicUrl}/openapi.json`,
      mcpEndpoint: `${config.publicUrl}/mcp`,
      resources: [
        {
          path: "/v1/defi-guard/ping",
          method: "GET",
          priceUsdc: "0",
          freeLimitPerDayIp: config.freePingDailyLimit,
          description: "Quick token metadata & DEX liquidity pre-check (Base / Solana)."
        },
        {
          path: "/v1/defi-guard/audit",
          method: "POST",
          priceUsdc: (config.prices.deepAuditMicro / 1_000_000).toFixed(4),
          amountMicro: String(config.prices.deepAuditMicro),
          networks: [config.evmNetwork.caip2, config.solanaNetwork.caip2],
          description: pricingPolicies.deep_pretrade_audit.description
        },
        {
          path: "/v1/defi-guard/batch-scan",
          method: "POST",
          priceUsdc: (config.prices.batchScanMicro / 1_000_000).toFixed(4),
          amountMicro: String(config.prices.batchScanMicro),
          networks: [config.evmNetwork.caip2, config.solanaNetwork.caip2],
          description: pricingPolicies.batch_pool_scan.description
        }
      ]
    });
  });

  // 3. Внутренние/совместимые эндпоинты встроенного Self-Hosted Facilitator
  app.post("/facilitator/verify", async (req: Request, res: Response) => {
    const body = req.body as { paymentPayload?: X402PaymentPayload; requiredAmountMicro?: number };
    if (!body.paymentPayload || !body.requiredAmountMicro) {
      res.status(400).json({ valid: false, reason: "Missing paymentPayload or requiredAmountMicro" });
      return;
    }
    const result = await facilitator.verifyPayment(body.paymentPayload, Number(body.requiredAmountMicro));
    res.status(result.valid ? 200 : 402).json(result);
  });

  app.post("/facilitator/settle", async (req: Request, res: Response) => {
    const body = req.body as { paymentPayload?: X402PaymentPayload; requiredAmountMicro?: number };
    if (!body.paymentPayload || !body.requiredAmountMicro) {
      res.status(400).json({ valid: false, settled: false, reason: "Missing paymentPayload or requiredAmountMicro" });
      return;
    }
    const result = await facilitator.verifyAndSettle(body.paymentPayload, Number(body.requiredAmountMicro));
    res.status(result.settled ? 200 : 402).json(result);
  });

  // 4. Прямые REST x402-маршруты модуля DeFi Guard
  app.use(
    "/v1/defi-guard",
    createDefiGuardRestRouter({
      config,
      rpcPool,
      ledger,
      facilitator,
      telegram
    })
  );

  // 5. Единый MCP Streamable HTTP транспорт (включая избирательный x402-перехват платных tools/call)
  const mcpX402Gate = createMcpX402Middleware({
    config,
    paidTools: pricingPolicies,
    freeTools: new Set(["quick_token_ping"]),
    facilitator,
    ledger,
    telegram
  });

  app.all("/mcp", mcpX402Gate, async (req: Request, res: Response) => {
    try {
      const server = new McpServer({
        name: "agentguard-x402-mcp",
        version: "1.0.0"
      });

      registerDefiGuardMcpTools({
        server,
        rpcPool,
        ledger,
        getClientIp: () => extractClientIp(req)
      });

      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined
      });

      res.on("close", () => {
        void transport.close();
        void server.close();
      });

      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      console.error("MCP transport error:", err);
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: "2.0",
          error: {
            code: -32603,
            message: err instanceof Error ? err.message : "Internal MCP server error"
          },
          id: null
        });
      }
    }
  });

  // 6. Закрытая русскоязычная веб-панель управления владельца
  app.use(
    "/admin",
    createAdminRouter({
      config,
      rpcPool,
      ledger,
      facilitator
    })
  );

  // Дружелюбная англоязычная визитка на корневом URL (для разработчиков и роботов каталогов)
  app.get("/", (_req: Request, res: Response) => {
    res.json({
      name: "AgentGuard DeFi Pre-Trade Firewall (MCP + x402)",
      status: "online",
      mcpEndpoint: `${config.publicUrl}/mcp`,
      x402Manifest: `${config.publicUrl}/.well-known/x402`,
      health: `${config.publicUrl}/health`,
      supportedNetworks: ["Base (eip155:8453)", "Solana (solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp)"],
      tools: [
        { name: "quick_token_ping", price: "FREE (5/day per IP)" },
        { name: "deep_pretrade_audit", price: "$0.015 USDC via x402" },
        { name: "batch_pool_scan", price: "$0.050 USDC via x402" }
      ]
    });
  });

  return { app, config, rpcPool, ledger, facilitator, telegram };
}

/**
 * Запускает HTTP-сервер только при прямом старте файла (не мешает импорту в автотестах).
 */
const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith("server.ts") || process.argv[1].endsWith("server.js"));

if (isDirectRun) {
  const ctx = createFactoryApp();
  ctx.app.listen(ctx.config.port, () => {
    console.log(
      `🚀 Фабрика MCP + x402 запущена: http://0.0.0.0:${ctx.config.port} (режим: ${ctx.config.settlementMode})`
    );
    console.log(`📡 MCP URL: ${ctx.config.publicUrl}/mcp`);
    console.log(`🛡️ Русская админка: http://localhost:${ctx.config.port}/admin?token=${ctx.config.adminToken}`);
  });
}
