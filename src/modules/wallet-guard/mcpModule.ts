import { Router, type Request, type Response } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { AppConfig } from "../../config.js";
import type { TelegramNotifier } from "../../core/notifications/telegram.js";
import type { RpcPool } from "../../core/rpc/pool.js";
import type { FactoryLedger } from "../../core/storage/ledger.js";
import type { SelfHostedFacilitator } from "../../core/x402/facilitator.js";
import { createRestX402Middleware, extractClientIp } from "../../core/x402/middleware.js";
import type { RoutePricingPolicy } from "../../core/x402/types.js";
import type { SupportedChain } from "../defi-guard/types.js";
import {
  scanBaseWallet,
  scanSolanaWallet,
  toQuickWalletPing,
  type WalletAuditReport
} from "./scanner.js";

/**
 * Выполняет профилирование или аудит разрешений кошелька в сети Base или Solana.
 */
export async function runWalletScan(params: {
  rpcPool: RpcPool;
  chain: SupportedChain;
  walletAddress: string;
  quickMode?: boolean;
  includeApprovals?: boolean;
}): Promise<WalletAuditReport> {
  if (params.chain === "base") {
    return scanBaseWallet(params.rpcPool, params.walletAddress, {
      quickMode: params.quickMode,
      includeApprovals: params.includeApprovals
    });
  }
  return scanSolanaWallet(params.rpcPool, params.walletAddress, {
    quickMode: params.quickMode,
    includeApprovals: params.includeApprovals
  });
}

/**
 * Возвращает тарифную политику инструментов Модуля №2 (WalletGuard).
 */
export function getWalletGuardPricingPolicies(config: AppConfig): Record<string, RoutePricingPolicy> {
  const walletInputSchema = {
    type: "object",
    properties: {
      chain: { type: "string", enum: ["base", "solana"] },
      walletAddress: { type: "string", minLength: 10 }
    },
    required: ["chain", "walletAddress"]
  };

  const walletOutputSchema = {
    type: "object",
    properties: {
      x402Settlement: { type: "object" },
      report: {
        type: "object",
        properties: {
          verdict: { type: "string", enum: ["SAFE", "CAUTION", "HIGH_RISK"] },
          riskScore: { type: "number" },
          whaleTier: { type: "string", enum: ["SHRIMP", "DOLPHIN", "SHARK", "WHALE"] },
          estimatedPortfolioUsd: { type: "number" },
          unlimitedApprovalsCount: { type: "number" }
        }
      }
    }
  };

  return {
    counterparty_wallet_profile: {
      resourceId: "/v1/wallet-guard/profile",
      description:
        "Counterparty & whale wallet risk profile (Base / Solana): ETH/SOL & USDC balances, whale tier, sanctions/phishing intelligence (GoPlus) & SAFE/CAUTION/HIGH_RISK verdict.",
      amountMicro: config.prices.walletProfileMicro,
      sampleBody: {
        chain: "base",
        walletAddress: "0x4200000000000000000000000000000000000006"
      },
      inputSchema: walletInputSchema,
      outputSchema: walletOutputSchema
    },
    wallet_approvals_audit: {
      resourceId: "/v1/wallet-guard/approvals-audit",
      description:
        "Deep wallet risk + unlimited DEX allowance audit (Uniswap Permit2, Universal Router, Aerodrome, 1inch, 0x on Base; SPL delegates on Solana).",
      amountMicro: config.prices.approvalsAuditMicro,
      sampleBody: {
        chain: "base",
        walletAddress: "0x4200000000000000000000000000000000000006"
      },
      inputSchema: walletInputSchema,
      outputSchema: walletOutputSchema
    }
  };
}

/**
 * Регистрирует 3 MCP-инструмента Модуля №2 WalletGuard (для AI-агентов и каталогов).
 */
export function registerWalletGuardMcpTools(params: {
  server: McpServer;
  rpcPool: RpcPool;
  ledger: FactoryLedger;
  getClientIp?: () => string;
}): void {
  const { server, rpcPool, ledger, getClientIp } = params;

  server.tool(
    "quick_wallet_ping",
    "FREE wallet pre-check (shared daily IP quota). Returns ETH/SOL + USDC balances, whale tier (SHRIMP/DOLPHIN/SHARK/WHALE), and high-level OK/CAUTION/DANGER status on Base or Solana.",
    {
      chain: z.enum(["base", "solana"]).describe("Target blockchain network: 'base' or 'solana'"),
      walletAddress: z.string().min(10).describe("Wallet address on Base (0x...) or Solana (base58)")
    },
    async ({ chain, walletAddress }) => {
      const report = await runWalletScan({
        rpcPool,
        chain,
        walletAddress,
        quickMode: true,
        includeApprovals: false
      });
      const ping = toQuickWalletPing(report);
      ledger.recordFreePing("quick_wallet_ping", chain, walletAddress, ping.quickStatus, getClientIp?.());
      return {
        content: [{ type: "text", text: JSON.stringify(ping, null, 2) }]
      };
    }
  );

  server.tool(
    "counterparty_wallet_profile",
    "PAID ($0.010 USDC via x402). Counterparty KYW / whale intelligence on Base and Solana: balances, tx activity, sanctions/phishing/drainer checks (GoPlus), and SAFE/CAUTION/HIGH_RISK verdict.",
    {
      chain: z.enum(["base", "solana"]).describe("Target blockchain network: 'base' or 'solana'"),
      walletAddress: z.string().min(10).describe("Counterparty wallet address on Base or Solana")
    },
    async ({ chain, walletAddress }) => {
      const report = await runWalletScan({
        rpcPool,
        chain,
        walletAddress,
        quickMode: false,
        includeApprovals: false
      });
      return {
        content: [{ type: "text", text: JSON.stringify(report, null, 2) }]
      };
    }
  );

  server.tool(
    "wallet_approvals_audit",
    "PAID ($0.020 USDC via x402). Full wallet security audit + unlimited ERC-20 DEX allowance scan across Uniswap Permit2, Universal Router, Aerodrome, 1inch & 0x (Base) or SPL delegates (Solana).",
    {
      chain: z.enum(["base", "solana"]).describe("Target blockchain network: 'base' or 'solana'"),
      walletAddress: z.string().min(10).describe("Wallet address to audit for unlimited spender approvals")
    },
    async ({ chain, walletAddress }) => {
      const report = await runWalletScan({
        rpcPool,
        chain,
        walletAddress,
        quickMode: false,
        includeApprovals: true
      });
      return {
        content: [{ type: "text", text: JSON.stringify(report, null, 2) }]
      };
    }
  );
}

/**
 * Создаёт Express-роутер прямых HTTP x402-маршрутов Модуля №2 (`/v1/wallet-guard/*`).
 */
export function createWalletGuardRestRouter(params: {
  config: AppConfig;
  rpcPool: RpcPool;
  ledger: FactoryLedger;
  facilitator: SelfHostedFacilitator;
  telegram: TelegramNotifier;
}): Router {
  const { config, rpcPool, ledger, facilitator, telegram } = params;
  const router = Router();
  const policies = getWalletGuardPricingPolicies(config);

  const walletSchema = z.object({
    chain: z.enum(["base", "solana"]),
    walletAddress: z.string().min(10)
  });

  // Бесплатный эндпоинт быстрой проверки кошелька
  router.get("/ping", async (req: Request, res: Response) => {
    const parsed = walletSchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid query params", details: parsed.error.flatten() });
      return;
    }

    const clientIp = extractClientIp(req);
    const quota = ledger.consumeFreePingQuota(clientIp, config.freePingDailyLimit);
    if (!quota.allowed) {
      res.status(429).json({
        error: `Daily free ping limit (${config.freePingDailyLimit}/day) reached. Use POST /v1/wallet-guard/profile via x402 ($0.010 USDC).`
      });
      return;
    }

    try {
      const report = await runWalletScan({
        rpcPool,
        chain: parsed.data.chain,
        walletAddress: parsed.data.walletAddress,
        quickMode: true,
        includeApprovals: false
      });
      const ping = toQuickWalletPing(report);
      ledger.recordFreePing("rest:wallet-ping", parsed.data.chain, parsed.data.walletAddress, ping.quickStatus, clientIp);
      res.json({ ...ping, remainingFreeToday: quota.remaining });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // Общий обработчик платных POST-маршрутов профилирования и аудита апрувов
  const registerPaidRoute = (pathSuffix: string, policy: RoutePricingPolicy, includeApprovals: boolean): void => {
    router.post(
      pathSuffix,
      createRestX402Middleware({
        policy,
        facilitator,
        ledger,
        telegram
      }),
      async (req: Request, res: Response) => {
        const parsed = walletSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({ error: "Invalid request body", details: parsed.error.flatten() });
          return;
        }

        try {
          const report = await runWalletScan({
            rpcPool,
            chain: parsed.data.chain,
            walletAddress: parsed.data.walletAddress,
            quickMode: false,
            includeApprovals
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
  };

  registerPaidRoute("/profile", policies.counterparty_wallet_profile, false);
  registerPaidRoute("/approvals-audit", policies.wallet_approvals_audit, true);

  return router;
}
