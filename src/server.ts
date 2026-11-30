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
import {
  createWalletGuardRestRouter,
  getWalletGuardPricingPolicies,
  registerWalletGuardMcpTools
} from "./modules/wallet-guard/mcpModule.js";
import {
  createWebGuardRestRouter,
  getWebGuardPricingPolicies,
  registerWebGuardMcpTools
} from "./modules/web-guard/mcpModule.js";

function resolvePublicOrigin(req: Request, config: AppConfig): string {
  const hostHeader = req.get("host");
  const isLocalConfig =
    config.publicUrl.includes("localhost") ||
    config.publicUrl.includes("127.0.0.1") ||
    config.publicUrl.endsWith(":0");
  const raw = isLocalConfig && hostHeader ? `${req.protocol}://${hostHeader}` : config.publicUrl;
  return raw.replace(/\/+$/, "");
}

function renderLandingHtml(config: AppConfig, originOverride?: string): string {
  const origin = (originOverride || config.publicUrl).replace(/\/+$/, "");
  const mcpUrl = `${origin}/mcp`;
  const mcpSnippet = JSON.stringify(
    { mcpServers: { agentguard: { type: "http", url: mcpUrl } } },
    null,
    2
  );
  const npxSnippet = JSON.stringify(
    {
      mcpServers: {
        agentguard: {
          command: "npx",
          args: ["-y", "agentguard-x402-mcp"],
          env: {
            AGENTGUARD_URL: origin,
            X402_MAX_USDC_PER_CALL: "0.05"
          }
        }
      }
    },
    null,
    2
  );
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>AgentGuard — DeFi, Wallet &amp; Web Security Suite (MCP + x402)</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <style>
    :root { --bg:#080c14; --card:#101725; --bd:#223049; --txt:#e5edf7; --mut:#8fa2bc; --ac:#38bdf8; --gn:#22c55e; }
    * { box-sizing:border-box; }
    body { margin:0; padding:32px 18px; background:var(--bg); color:var(--txt); font-family:system-ui,-apple-system,sans-serif; line-height:1.5; }
    .wrap { max-width:960px; margin:0 auto; }
    .hero { background:var(--card); border:1px solid var(--bd); border-radius:16px; padding:26px; margin-bottom:20px; }
    h1 { margin:0 0 8px 0; font-size:28px; }
    p { margin:0 0 12px 0; color:var(--mut); }
    .pills { display:flex; flex-wrap:wrap; gap:8px; margin-top:14px; }
    .pill { background:#162235; border:1px solid var(--bd); border-radius:999px; padding:5px 12px; font-size:12px; color:var(--txt); }
    .card { background:var(--card); border:1px solid var(--bd); border-radius:14px; padding:20px; margin-bottom:18px; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--bd); }
    th { color:var(--mut); font-weight:600; }
    code, pre { background:#060910; border:1px solid var(--bd); border-radius:8px; font-family:ui-monospace,monospace; }
    code { padding:2px 6px; font-size:12px; }
    pre { padding:14px; overflow:auto; font-size:12px; margin:10px 0; }
    button { background:var(--ac); color:#05101c; border:none; border-radius:8px; padding:8px 14px; font-weight:700; cursor:pointer; }
    a { color:var(--ac); text-decoration:none; }
    a:hover { text-decoration:underline; }
  </style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <h1>🛡️ AgentGuard DeFi, Wallet &amp; Web Security Suite</h1>
    <p>Autonomous pre-trade honeypot scanner, counterparty KYW wallet profiler, DEX allowance firewall, and SSRF-safe webpage-to-Markdown + DNS/TLS/anti-phishing auditor for AI agents — pay-per-call in USDC via <code>x402 v2</code> or <code>MCP Streamable HTTP</code>.</p>
    <div class="pills">
      <span class="pill" style="color:var(--gn)">● Online v1.3.1</span>
      <span class="pill">Base (eip155:8453) USDC</span>
      <span class="pill">Solana Mainnet SPL USDC</span>
      <span class="pill">3 Modules · 9 Tools</span>
      <span class="pill">No API Keys Required</span>
    </div>
  </div>

  <div class="card">
    <h2 style="margin-top:0">🔌 Connect Remote MCP Client (Cursor / Claude / AgentKit)</h2>
    <p><strong>Option 1 (Recommended — Zero Install):</strong> Remote Streamable HTTP endpoint: <code>${mcpUrl}</code></p>
    <pre id="cfg">${mcpSnippet}</pre>
    <button onclick="navigator.clipboard.writeText(document.getElementById('cfg').textContent);this.textContent='Copied!'">Copy Remote MCP Config</button>
    <p style="margin-top:14px"><strong>Option 2 (Local Stdio Bridge via npm):</strong> Optional <code>X402_CLIENT_PRIVATE_KEY</code> auto-signs Base USDC payments:</p>
    <pre id="cfg-npx">${npxSnippet}</pre>
  </div>

  <div class="card">
    <h2 style="margin-top:0">⚡ Available Tools &amp; x402 Pricing</h2>
    <table>
      <thead><tr><th>Module / Tool</th><th>HTTP Endpoint</th><th>Price (USDC)</th><th>Capabilities</th></tr></thead>
      <tbody>
        <tr><td><code>quick_token_ping</code></td><td><code>GET /v1/defi-guard/ping</code></td><td style="color:var(--gn)">FREE (5/day)</td><td>Token metadata, DEX liquidity USD &amp; quick status</td></tr>
        <tr><td><code>deep_pretrade_audit</code></td><td><code>POST /v1/defi-guard/audit</code></td><td>$${(config.prices.deepAuditMicro / 1_000_000).toFixed(3)}</td><td>Bytecode selectors, proxy, honeypot/tax, holder concentration &amp; maxSafeTradeUsd</td></tr>
        <tr><td><code>batch_pool_scan</code></td><td><code>POST /v1/defi-guard/batch-scan</code></td><td>$${(config.prices.batchScanMicro / 1_000_000).toFixed(3)}</td><td>Parallel pre-trade security audit for up to 10 tokens</td></tr>
        <tr><td><code>quick_wallet_ping</code></td><td><code>GET /v1/wallet-guard/ping</code></td><td style="color:var(--gn)">FREE (5/day)</td><td>Wallet ETH/SOL + USDC balances &amp; whale tier (SHRIMP..WHALE)</td></tr>
        <tr><td><code>counterparty_wallet_profile</code></td><td><code>POST /v1/wallet-guard/profile</code></td><td>$${(config.prices.walletProfileMicro / 1_000_000).toFixed(3)}</td><td>GoPlus sanctions/phishing/drainer check, tx history &amp; SAFE/HIGH_RISK verdict</td></tr>
        <tr><td><code>wallet_approvals_audit</code></td><td><code>POST /v1/wallet-guard/approvals-audit</code></td><td>$${(config.prices.approvalsAuditMicro / 1_000_000).toFixed(3)}</td><td>Full risk profile + unlimited DEX allowance audit (Permit2, Aerodrome, 1inch, 0x)</td></tr>
        <tr><td><code>quick_web_ping</code></td><td><code>GET /v1/web-guard/ping</code></td><td style="color:var(--gn)">FREE (5/day)</td><td>SSRF-safe reachability, HTTPS check, page title &amp; phishing pre-check</td></tr>
        <tr><td><code>web_extract_markdown</code></td><td><code>POST /v1/web-guard/extract</code></td><td>$${(config.prices.webExtractMicro / 1_000_000).toFixed(3)}</td><td>Clean LLM-ready Markdown, contacts (emails/phones/socials), links &amp; metadata</td></tr>
        <tr><td><code>domain_security_audit</code></td><td><code>POST /v1/web-guard/domain-audit</code></td><td>$${(config.prices.domainAuditMicro / 1_000_000).toFixed(3)}</td><td>DNS (SPF/DMARC/CAA), live SSL/TLS cert, HTTP security headers &amp; anti-phishing audit</td></tr>
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2 style="margin-top:0">📡 Machine-Readable Discovery</h2>
    <p>
      <a href="/openapi.json">OpenAPI 3.1 Spec</a> ·
      <a href="/.well-known/x402">x402 Manifest</a> ·
      <a href="/.well-known/mcp.json">MCP Discovery JSON</a> ·
      <a href="/.well-known/agent.json">A2A Agent Card</a> ·
      <a href="/llms.txt">llms.txt</a> ·
      <a href="/health">Health Check</a> ·
      <a href="https://www.x402scan.com/server/2690bc6e-2eb8-441c-bbc1-ddb2f2cc5d95" target="_blank" rel="noopener">x402scan Listing</a> ·
      <a href="https://glama.ai/mcp/servers/bfedorg/agentguard-x402-mcp" target="_blank" rel="noopener">Glama Listing</a>
    </p>
  </div>
</div>
</body>
</html>`;
}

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
  const pricingPolicies = {
    ...getDefiGuardPricingPolicies(config),
    ...getWalletGuardPricingPolicies(config),
    ...getWebGuardPricingPolicies(config)
  };

  const app = express();
  app.set("trust proxy", 1);
  app.use(
    cors({
      exposedHeaders: [
        "Payment-Required",
        "X-Payment-Required",
        "Payment-Response",
        "X-Payment-Response",
        "Mcp-Session-Id"
      ]
    })
  );
  app.use(express.json({ limit: "1mb" }));

  // 1. Базовая проверка здоровья для Docker, Caddy и сканеров каталогов
  app.get("/health", (_req: Request, res: Response) => {
    res.json({
      status: "ok",
      service: "agentguard-x402-mcp-factory",
      version: "1.3.1",
      settlementMode: config.settlementMode,
      networks: [config.evmNetwork.caip2, config.solanaNetwork.caip2],
      modules: ["defi-guard", "wallet-guard", "web-guard"],
      timestamp: new Date().toISOString()
    });
  });

  // 2. Публичные документы обнаружения для x402scan, AgentCash и автономных агентов
  app.get("/openapi.json", (req: Request, res: Response) => {
    res.json(buildOpenApiSpec(config, resolvePublicOrigin(req, config)));
  });

  app.get("/llms.txt", (_req: Request, res: Response) => {
    res.type("text/plain; charset=utf-8").send(buildLlmsTxt(config));
  });

  app.get(["/favicon.ico", "/favicon.svg"], (_req: Request, res: Response) => {
    res.type("image/svg+xml").send(FAVICON_SVG);
  });

  app.get(["/.well-known/x402", "/.well-known/x402.json"], (req: Request, res: Response) => {
    const origin = resolvePublicOrigin(req, config);
    res.json({
      x402Version: 2,
      name: "AgentGuard Security, Wallet & Web Intelligence Suite",
      description:
        "Autonomous pre-trade token security, counterparty wallet & DEX approval audit (Base & Solana), plus SSRF-safe webpage-to-Markdown extraction and DNS/TLS/anti-phishing domain audit.",
      facilitator: facilitator.shouldUsePayAi("evm")
        ? {
            mode: "payai_free",
            url: config.publicFacilitatorUrl
          }
        : {
            mode: "self-hosted",
            verifyUrl: `${origin}/facilitator/verify`,
            settleUrl: `${origin}/facilitator/settle`
          },
      openapiUrl: `${origin}/openapi.json`,
      mcpEndpoint: `${origin}/mcp`,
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
        },
        {
          path: "/v1/wallet-guard/ping",
          method: "GET",
          priceUsdc: "0",
          freeLimitPerDayIp: config.freePingDailyLimit,
          description: "Quick wallet balance & whale tier pre-check (Base / Solana)."
        },
        {
          path: "/v1/wallet-guard/profile",
          method: "POST",
          priceUsdc: (config.prices.walletProfileMicro / 1_000_000).toFixed(4),
          amountMicro: String(config.prices.walletProfileMicro),
          networks: [config.evmNetwork.caip2, config.solanaNetwork.caip2],
          description: pricingPolicies.counterparty_wallet_profile.description
        },
        {
          path: "/v1/wallet-guard/approvals-audit",
          method: "POST",
          priceUsdc: (config.prices.approvalsAuditMicro / 1_000_000).toFixed(4),
          amountMicro: String(config.prices.approvalsAuditMicro),
          networks: [config.evmNetwork.caip2, config.solanaNetwork.caip2],
          description: pricingPolicies.wallet_approvals_audit.description
        },
        {
          path: "/v1/web-guard/ping",
          method: "GET",
          priceUsdc: "0",
          freeLimitPerDayIp: config.freePingDailyLimit,
          description: "SSRF-safe quick website reachability, HTTPS, and anti-phishing pre-check."
        },
        {
          path: "/v1/web-guard/extract",
          method: "POST",
          priceUsdc: (config.prices.webExtractMicro / 1_000_000).toFixed(4),
          amountMicro: String(config.prices.webExtractMicro),
          networks: [config.evmNetwork.caip2, config.solanaNetwork.caip2],
          description: pricingPolicies.web_extract_markdown.description
        },
        {
          path: "/v1/web-guard/domain-audit",
          method: "POST",
          priceUsdc: (config.prices.domainAuditMicro / 1_000_000).toFixed(4),
          amountMicro: String(config.prices.domainAuditMicro),
          networks: [config.evmNetwork.caip2, config.solanaNetwork.caip2],
          description: pricingPolicies.domain_security_audit.description
        }
      ]
    });
  });

  // Стандартный манифест обнаружения удалённого MCP-сервера
  app.get("/.well-known/mcp.json", (req: Request, res: Response) => {
    const origin = resolvePublicOrigin(req, config);
    res.json({
      mcpVersion: "2025-03-26",
      name: "io.github.bfedorg/agentguard-x402-mcp",
      title: "AgentGuard Security, Wallet & Web Intelligence Suite",
      version: "1.3.1",
      description:
        "Autonomous pre-trade token security, counterparty KYW wallet intelligence, DEX approval firewall (Base & Solana), plus SSRF-safe webpage-to-Markdown and DNS/TLS/anti-phishing audits.",
      remotes: [{ type: "streamable-http", url: `${origin}/mcp` }],
      openapiUrl: `${origin}/openapi.json`,
      x402ManifestUrl: `${origin}/.well-known/x402`,
      tools: [
        { name: "quick_token_ping", pricing: "free" },
        { name: "deep_pretrade_audit", pricing: "x402", amountMicroUsdc: String(config.prices.deepAuditMicro) },
        { name: "batch_pool_scan", pricing: "x402", amountMicroUsdc: String(config.prices.batchScanMicro) },
        { name: "quick_wallet_ping", pricing: "free" },
        { name: "counterparty_wallet_profile", pricing: "x402", amountMicroUsdc: String(config.prices.walletProfileMicro) },
        { name: "wallet_approvals_audit", pricing: "x402", amountMicroUsdc: String(config.prices.approvalsAuditMicro) },
        { name: "quick_web_ping", pricing: "free" },
        { name: "web_extract_markdown", pricing: "x402", amountMicroUsdc: String(config.prices.webExtractMicro) },
        { name: "domain_security_audit", pricing: "x402", amountMicroUsdc: String(config.prices.domainAuditMicro) }
      ]
    });
  });

  // Карточка автономного агента стандарта A2A (/.well-known/agent.json и /.well-known/agent-card.json)
  app.get(["/.well-known/agent.json", "/.well-known/agent-card.json"], (req: Request, res: Response) => {
    const origin = resolvePublicOrigin(req, config);
    res.json({
      name: "AgentGuard Security, Wallet & Web Intelligence Suite",
      description:
        "Autonomous pre-trade token security, counterparty KYW wallet intelligence, DEX approval firewall (Base & Solana), plus SSRF-safe webpage-to-Markdown and DNS/TLS/anti-phishing audits via x402 USDC.",
      url: origin,
      version: "1.3.1",
      documentationUrl: `${origin}/llms.txt`,
      capabilities: {
        streaming: false,
        pushNotifications: false
      },
      authentication: {
        schemes: ["none", "x402"]
      },
      defaultInputModes: ["application/json"],
      defaultOutputModes: ["application/json"],
      skills: [
        {
          id: "quick_token_ping",
          name: "Quick Token Ping",
          description: "Free DEX liquidity, price USD and quick safety status for Base ERC-20 / Solana SPL tokens."
        },
        {
          id: "deep_pretrade_audit",
          name: "Deep Pre-Trade Audit ($0.015 USDC)",
          description: pricingPolicies.deep_pretrade_audit.description
        },
        {
          id: "batch_pool_scan",
          name: "Batch Pool Scan ($0.050 USDC)",
          description: pricingPolicies.batch_pool_scan.description
        },
        {
          id: "quick_wallet_ping",
          name: "Quick Wallet Ping",
          description: "Free ETH/SOL and USDC balance check with whale tier classification."
        },
        {
          id: "counterparty_wallet_profile",
          name: "Counterparty Wallet Profile ($0.010 USDC)",
          description: pricingPolicies.counterparty_wallet_profile.description
        },
        {
          id: "wallet_approvals_audit",
          name: "Wallet Approvals Audit ($0.020 USDC)",
          description: pricingPolicies.wallet_approvals_audit.description
        },
        {
          id: "quick_web_ping",
          name: "Quick Web Link Ping",
          description: "Free SSRF-safe website reachability, HTTPS check, and quick anti-phishing status."
        },
        {
          id: "web_extract_markdown",
          name: "Web Extract to Markdown ($0.005 USDC)",
          description: pricingPolicies.web_extract_markdown.description
        },
        {
          id: "domain_security_audit",
          name: "Domain Security & Anti-Phishing Audit ($0.012 USDC)",
          description: pricingPolicies.domain_security_audit.description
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

  // 4. Прямые REST x402-маршруты модулей DeFi Guard, WalletGuard и Web & Domain Guard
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
  app.use(
    "/v1/wallet-guard",
    createWalletGuardRestRouter({
      config,
      rpcPool,
      ledger,
      facilitator,
      telegram
    })
  );
  app.use(
    "/v1/web-guard",
    createWebGuardRestRouter({
      config,
      ledger,
      facilitator,
      telegram
    })
  );

  // 5. Единый MCP Streamable HTTP транспорт (включая избирательный x402-перехват платных tools/call)
  const mcpX402Gate = createMcpX402Middleware({
    config,
    paidTools: pricingPolicies,
    freeTools: new Set(["quick_token_ping", "quick_wallet_ping", "quick_web_ping"]),
    facilitator,
    ledger,
    telegram
  });

  app.all("/mcp", mcpX402Gate, async (req: Request, res: Response) => {
    try {
      const server = new McpServer({
        name: "agentguard-x402-mcp",
        version: "1.3.1"
      });

      registerDefiGuardMcpTools({
        server,
        rpcPool,
        ledger,
        getClientIp: () => extractClientIp(req)
      });
      registerWalletGuardMcpTools({
        server,
        rpcPool,
        ledger,
        getClientIp: () => extractClientIp(req)
      });
      registerWebGuardMcpTools({
        server,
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

  // Визитка разработчика на корневом URL: HTML для браузеров и JSON для ботов/CLI
  app.get("/", (req: Request, res: Response) => {
    const origin = resolvePublicOrigin(req, config);
    if (req.accepts(["html", "json"]) === "html") {
      res.type("html").send(renderLandingHtml(config, origin));
      return;
    }
    res.json({
      name: "AgentGuard Security, Wallet & Web Intelligence Suite (MCP + x402)",
      version: "1.3.1",
      status: "online",
      mcpEndpoint: `${origin}/mcp`,
      openapiUrl: `${origin}/openapi.json`,
      x402Manifest: `${origin}/.well-known/x402`,
      health: `${origin}/health`,
      supportedNetworks: ["Base (eip155:8453)", "Solana (solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp)"],
      tools: [
        { name: "quick_token_ping", price: "FREE (5/day per IP)" },
        { name: "deep_pretrade_audit", price: "$0.015 USDC via x402" },
        { name: "batch_pool_scan", price: "$0.050 USDC via x402" },
        { name: "quick_wallet_ping", price: "FREE (5/day per IP)" },
        { name: "counterparty_wallet_profile", price: "$0.010 USDC via x402" },
        { name: "wallet_approvals_audit", price: "$0.020 USDC via x402" },
        { name: "quick_web_ping", price: "FREE (5/day per IP)" },
        { name: "web_extract_markdown", price: "$0.005 USDC via x402" },
        { name: "domain_security_audit", price: "$0.012 USDC via x402" }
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
