#!/usr/bin/env node
import { initIpv4FirstNetworking } from "../core/networkInit.js";
initIpv4FirstNetworking();

import { randomBytes } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { privateKeyToAccount } from "viem/accounts";
import { z } from "zod";
import type { X402ChallengeBody, X402PaymentRequirement } from "../core/x402/types.js";

/** Локальные параметры EVM-сетей Base для автономной подписи EIP-3009 без импорта dotenv/config. */
const BASE_CHAIN_CONSTANTS = {
  baseMainnet: {
    caip2: "eip155:8453",
    chainId: 8453,
    eip712Name: "USD Coin",
    eip712Version: "2"
  },
  baseSepolia: {
    caip2: "eip155:84532",
    chainId: 84532,
    eip712Name: "USDC",
    eip712Version: "2"
  }
} as const;

/**
 * Локальный Stdio-мост (`npx -y agentguard-x402-mcp`) для Cursor и Claude Desktop.
 * Проксирует вызовы на облачный сервер, а при получении HTTP 402 и наличии валидного
 * X402_CLIENT_PRIVATE_KEY автоматически подписывает микроплатёж Base USDC (EIP-3009)
 * с защитным лимитом X402_MAX_USDC_PER_CALL.
 */

const REMOTE_BASE_URL = (process.env.AGENTGUARD_URL || "https://agentguard-x402-mcp.onrender.com").replace(/\/+$/, "");
const CLIENT_PRIVATE_KEY = (process.env.X402_CLIENT_PRIVATE_KEY || "").trim();
const RAW_MAX_USDC = Number(process.env.X402_MAX_USDC_PER_CALL || "0.05");
const MAX_USDC_PER_CALL = Number.isFinite(RAW_MAX_USDC) && RAW_MAX_USDC > 0 ? RAW_MAX_USDC : 0.05;

function parseOptionalClientAccount(rawKey: string): {
  account: ReturnType<typeof privateKeyToAccount> | null;
  warning?: string;
} {
  if (!rawKey) return { account: null };
  const normalized = rawKey.startsWith("0x") ? rawKey : `0x${rawKey}`;
  if (!/^0x[0-9a-fA-F]{64}$/.test(normalized)) {
    return {
      account: null,
      warning:
        "X402_CLIENT_PRIVATE_KEY is not a valid 32-byte hex key — running in free/read-only mode until a valid key is provided."
    };
  }
  try {
    return { account: privateKeyToAccount(normalized as `0x${string}`) };
  } catch (err) {
    return {
      account: null,
      warning: `Invalid X402_CLIENT_PRIVATE_KEY (${err instanceof Error ? err.message : String(err)}) — running in free/read-only mode.`
    };
  }
}

const { account: clientAccount, warning: clientKeyWarning } = parseOptionalClientAccount(CLIENT_PRIVATE_KEY);
if (clientKeyWarning) {
  console.error(`[agentguard-x402-mcp] ${clientKeyWarning}`);
}

async function signBaseEip3009(req: X402PaymentRequirement): Promise<string> {
  if (!clientAccount) {
    throw new Error("X402_CLIENT_PRIVATE_KEY is not set in local MCP client env");
  }

  const amountUsdc = Number(req.amount) / 1_000_000;
  if (amountUsdc > MAX_USDC_PER_CALL) {
    throw new Error(
      `Payment $${amountUsdc} USDC exceeds local safety cap X402_MAX_USDC_PER_CALL=$${MAX_USDC_PER_CALL}`
    );
  }

  const isSepolia = req.network === BASE_CHAIN_CONSTANTS.baseSepolia.caip2;
  const chainCfg = isSepolia ? BASE_CHAIN_CONSTANTS.baseSepolia : BASE_CHAIN_CONSTANTS.baseMainnet;

  const now = Math.floor(Date.now() / 1000);
  const validAfter = BigInt(now - 30);
  const validBefore = BigInt(now + (req.maxTimeoutSeconds || 90));
  const nonce = `0x${randomBytes(32).toString("hex")}` as `0x${string}`;

  const signature = await clientAccount.signTypedData({
    domain: {
      name: String(req.extra?.name || chainCfg.eip712Name),
      version: String(req.extra?.version || chainCfg.eip712Version),
      chainId: chainCfg.chainId,
      verifyingContract: req.asset as `0x${string}`
    },
    types: {
      TransferWithAuthorization: [
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" }
      ]
    },
    primaryType: "TransferWithAuthorization",
    message: {
      from: clientAccount.address,
      to: req.payTo as `0x${string}`,
      value: BigInt(req.amount),
      validAfter,
      validBefore,
      nonce
    }
  });

  const payload = {
    x402Version: 2,
    accepted: req,
    payload: {
      signature,
      authorization: {
        from: clientAccount.address,
        to: req.payTo,
        value: req.amount,
        validAfter: validAfter.toString(),
        validBefore: validBefore.toString(),
        nonce
      }
    }
  };

  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
}

async function readJsonSafe(res: Response): Promise<unknown> {
  const text = await res.text();
  if (!text) return { status: res.status };
  try {
    return JSON.parse(text);
  } catch {
    return { status: res.status, rawBody: text.slice(0, 600) };
  }
}

interface RemoteCallResult {
  data: unknown;
  isError: boolean;
}

function toMcpToolResult(res: RemoteCallResult) {
  return {
    ...(res.isError ? { isError: true } : {}),
    content: [{ type: "text" as const, text: JSON.stringify(res.data, null, 2) }]
  };
}

async function callRemoteWithX402(path: string, method: "GET" | "POST", body?: unknown): Promise<RemoteCallResult> {
  const url = `${REMOTE_BASE_URL}${path}`;
  const init: RequestInit = {
    method,
    headers: { "Content-Type": "application/json" },
    body: method === "POST" ? JSON.stringify(body ?? {}) : undefined,
    signal: AbortSignal.timeout(45_000)
  };

  const firstRes = await fetch(url, init);
  if (firstRes.status !== 402) {
    return {
      data: await readJsonSafe(firstRes),
      isError: firstRes.status >= 400
    };
  }

  const challenge = (await readJsonSafe(firstRes)) as X402ChallengeBody;
  if (!clientAccount) {
    return {
      isError: true,
      data: {
        paymentRequired: true,
        message:
          "This endpoint requires an x402 micropayment in USDC. Set a valid 64-hex X402_CLIENT_PRIVATE_KEY in your MCP client config for automatic Base USDC signing.",
        ...(clientKeyWarning ? { keyWarning: clientKeyWarning } : {}),
        challenge
      }
    };
  }

  const evmOption = challenge.accepts?.find((a) => a.network.startsWith("eip155:"));
  if (!evmOption) {
    throw new Error("No EVM Base payment requirement offered by remote server");
  }

  const paymentHeader = await signBaseEip3009(evmOption);
  const retryRes = await fetch(url, {
    ...init,
    signal: AbortSignal.timeout(45_000),
    headers: {
      "Content-Type": "application/json",
      "PAYMENT-SIGNATURE": paymentHeader
    }
  });

  return {
    data: await readJsonSafe(retryRes),
    isError: retryRes.status >= 400
  };
}

async function main(): Promise<void> {
  const server = new McpServer({
    name: "agentguard-x402-mcp",
    version: "1.3.1"
  });

  server.tool(
    "quick_token_ping",
    "FREE pre-check for Base or Solana tokens via AgentGuard cloud.",
    {
      chain: z.enum(["base", "solana"]),
      tokenAddress: z.string().min(10)
    },
    async ({ chain, tokenAddress }) => {
      const res = await callRemoteWithX402(
        `/v1/defi-guard/ping?chain=${encodeURIComponent(chain)}&tokenAddress=${encodeURIComponent(tokenAddress)}`,
        "GET"
      );
      return toMcpToolResult(res);
    }
  );

  server.tool(
    "deep_pretrade_audit",
    "PAID ($0.015 USDC via x402). Deep Base/Solana token security audit with automatic local EIP-3009 signing if X402_CLIENT_PRIVATE_KEY is configured.",
    {
      chain: z.enum(["base", "solana"]),
      tokenAddress: z.string().min(10),
      tradeAmountUsd: z.number().positive().max(10_000_000).default(500)
    },
    async ({ chain, tokenAddress, tradeAmountUsd }) => {
      const res = await callRemoteWithX402("/v1/defi-guard/audit", "POST", {
        chain,
        tokenAddress,
        tradeAmountUsd
      });
      return toMcpToolResult(res);
    }
  );

  server.tool(
    "batch_pool_scan",
    "PAID ($0.05 USDC via x402). Batch audit up to 10 Base/Solana tokens.",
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
    },
    async ({ tokens }) => {
      const res = await callRemoteWithX402("/v1/defi-guard/batch-scan", "POST", { tokens });
      return toMcpToolResult(res);
    }
  );

  server.tool(
    "quick_wallet_ping",
    "FREE wallet pre-check for Base or Solana (balances and whale tier).",
    {
      chain: z.enum(["base", "solana"]),
      walletAddress: z.string().min(10)
    },
    async ({ chain, walletAddress }) => {
      const res = await callRemoteWithX402(
        `/v1/wallet-guard/ping?chain=${encodeURIComponent(chain)}&walletAddress=${encodeURIComponent(walletAddress)}`,
        "GET"
      );
      return toMcpToolResult(res);
    }
  );

  server.tool(
    "counterparty_wallet_profile",
    "PAID ($0.010 USDC via x402). Counterparty KYW / whale profile and sanctions/phishing checks.",
    {
      chain: z.enum(["base", "solana"]),
      walletAddress: z.string().min(10)
    },
    async ({ chain, walletAddress }) => {
      const res = await callRemoteWithX402("/v1/wallet-guard/profile", "POST", {
        chain,
        walletAddress
      });
      return toMcpToolResult(res);
    }
  );

  server.tool(
    "wallet_approvals_audit",
    "PAID ($0.020 USDC via x402). Wallet risk profile and unlimited DEX allowance / SPL delegate audit.",
    {
      chain: z.enum(["base", "solana"]),
      walletAddress: z.string().min(10)
    },
    async ({ chain, walletAddress }) => {
      const res = await callRemoteWithX402("/v1/wallet-guard/approvals-audit", "POST", {
        chain,
        walletAddress
      });
      return toMcpToolResult(res);
    }
  );

  server.tool(
    "quick_web_ping",
    "FREE SSRF-safe website & link reachability, HTTPS, and quick anti-phishing pre-check.",
    {
      url: z.string().min(3).max(2048)
    },
    async ({ url }) => {
      const res = await callRemoteWithX402(
        `/v1/web-guard/ping?url=${encodeURIComponent(url)}`,
        "GET"
      );
      return toMcpToolResult(res);
    }
  );

  server.tool(
    "web_extract_markdown",
    "PAID ($0.005 USDC via x402). SSRF-safe webpage extraction to clean Markdown + contacts, links & metadata.",
    {
      url: z.string().min(3).max(2048),
      maxChars: z.number().int().min(500).max(100_000).default(20_000),
      includeLinks: z.boolean().default(true)
    },
    async ({ url, maxChars, includeLinks }) => {
      const res = await callRemoteWithX402("/v1/web-guard/extract", "POST", {
        url,
        maxChars,
        includeLinks
      });
      return toMcpToolResult(res);
    }
  );

  server.tool(
    "domain_security_audit",
    "PAID ($0.012 USDC via x402). Deep DNS (SPF/DMARC/CAA), live SSL/TLS cert, HTTP security headers & anti-phishing audit.",
    {
      url: z.string().min(3).max(2048)
    },
    async ({ url }) => {
      const res = await callRemoteWithX402("/v1/web-guard/domain-audit", "POST", {
        url
      });
      return toMcpToolResult(res);
    }
  );

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("agentguard-mcp bridge failed:", err);
  process.exit(1);
});
