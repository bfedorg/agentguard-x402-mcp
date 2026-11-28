#!/usr/bin/env node
import { initIpv4FirstNetworking } from "../core/networkInit.js";
initIpv4FirstNetworking();

import { randomBytes } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { privateKeyToAccount } from "viem/accounts";
import { z } from "zod";
import { CHAIN_CONSTANTS } from "../config.js";
import type { X402ChallengeBody, X402PaymentRequirement } from "../core/x402/types.js";

/**
 * Локальный Stdio-мост (`npx agentguard-mcp`) для Cursor и Claude Desktop.
 * Проксирует вызовы на облачный сервер, а при получении HTTP 402 и наличии
 * X402_CLIENT_PRIVATE_KEY автоматически подписывает микроплатёж Base USDC (EIP-3009)
 * с защитным лимитом X402_MAX_USDC_PER_CALL.
 */

const REMOTE_BASE_URL = (process.env.AGENTGUARD_URL || "https://agentguard-x402-mcp.onrender.com").replace(/\/+$/, "");
const CLIENT_PRIVATE_KEY = (process.env.X402_CLIENT_PRIVATE_KEY || "").trim();
const MAX_USDC_PER_CALL = Number(process.env.X402_MAX_USDC_PER_CALL || "0.05");

const clientAccount = CLIENT_PRIVATE_KEY
  ? privateKeyToAccount(
      (CLIENT_PRIVATE_KEY.startsWith("0x") ? CLIENT_PRIVATE_KEY : `0x${CLIENT_PRIVATE_KEY}`) as `0x${string}`
    )
  : null;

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

  const isSepolia = req.network === CHAIN_CONSTANTS.baseSepolia.caip2;
  const chainCfg = isSepolia ? CHAIN_CONSTANTS.baseSepolia : CHAIN_CONSTANTS.baseMainnet;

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

async function callRemoteWithX402(path: string, method: "GET" | "POST", body?: unknown): Promise<unknown> {
  const url = `${REMOTE_BASE_URL}${path}`;
  const init: RequestInit = {
    method,
    headers: { "Content-Type": "application/json" },
    body: method === "POST" ? JSON.stringify(body ?? {}) : undefined,
    signal: AbortSignal.timeout(25_000)
  };

  const firstRes = await fetch(url, init);
  if (firstRes.status !== 402) {
    return firstRes.json();
  }

  const challenge = (await firstRes.json()) as X402ChallengeBody;
  if (!clientAccount) {
    return {
      paymentRequired: true,
      message:
        "This endpoint requires an x402 micropayment in USDC. Set X402_CLIENT_PRIVATE_KEY in your MCP client config for automatic Base USDC signing.",
      challenge
    };
  }

  const evmOption = challenge.accepts.find((a) => a.network.startsWith("eip155:"));
  if (!evmOption) {
    throw new Error("No EVM Base payment requirement offered by remote server");
  }

  const paymentHeader = await signBaseEip3009(evmOption);
  const retryRes = await fetch(url, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      "PAYMENT-SIGNATURE": paymentHeader
    }
  });

  return retryRes.json();
}

async function main(): Promise<void> {
  const server = new McpServer({
    name: "agentguard-mcp-bridge",
    version: "1.1.0"
  });

  server.tool(
    "quick_token_ping",
    "FREE pre-check for Base or Solana tokens via AgentGuard cloud.",
    {
      chain: z.enum(["base", "solana"]),
      tokenAddress: z.string().min(10)
    },
    async ({ chain, tokenAddress }) => {
      const data = await callRemoteWithX402(
        `/v1/defi-guard/ping?chain=${encodeURIComponent(chain)}&tokenAddress=${encodeURIComponent(tokenAddress)}`,
        "GET"
      );
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  );

  server.tool(
    "deep_pretrade_audit",
    "PAID ($0.015 USDC via x402). Deep Base/Solana token security audit with automatic local EIP-3009 signing if X402_CLIENT_PRIVATE_KEY is configured.",
    {
      chain: z.enum(["base", "solana"]),
      tokenAddress: z.string().min(10),
      tradeAmountUsd: z.number().positive().default(500)
    },
    async ({ chain, tokenAddress, tradeAmountUsd }) => {
      const data = await callRemoteWithX402("/v1/defi-guard/audit", "POST", {
        chain,
        tokenAddress,
        tradeAmountUsd
      });
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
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
      const data = await callRemoteWithX402("/v1/defi-guard/batch-scan", "POST", { tokens });
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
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
      const data = await callRemoteWithX402(
        `/v1/wallet-guard/ping?chain=${encodeURIComponent(chain)}&walletAddress=${encodeURIComponent(walletAddress)}`,
        "GET"
      );
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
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
      const data = await callRemoteWithX402("/v1/wallet-guard/profile", "POST", {
        chain,
        walletAddress
      });
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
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
      const data = await callRemoteWithX402("/v1/wallet-guard/approvals-audit", "POST", {
        chain,
        walletAddress
      });
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  );

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("agentguard-mcp bridge failed:", err);
  process.exit(1);
});
