import { initIpv4FirstNetworking } from "../src/core/networkInit.js";
initIpv4FirstNetworking();

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { CHAIN_CONSTANTS } from "../src/config.js";
import type { X402ChallengeBody, X402PaymentRequirement } from "../src/core/x402/types.js";
import { createFactoryApp } from "../src/server.js";

/**
 * Подписывает настоящую авторизацию EIP-3009 TransferWithAuthorization (Base Mainnet USDC)
 * в формате x402 v1 (сеть `base`) или официальном формате x402 v2 SDK (`accepted` без верхнеуровневого `network`).
 */
async function buildSignedEip3009Header(
  signer: ReturnType<typeof privateKeyToAccount>,
  challenge: X402ChallengeBody,
  req: X402PaymentRequirement,
  mode: "v1-alias" | "v2-sdk"
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const validAfter = BigInt(now - 30);
  const validBefore = BigInt(now + 120);
  const nonce = `0x${randomBytes(32).toString("hex")}` as `0x${string}`;

  const signature = await signer.signTypedData({
    domain: {
      name: CHAIN_CONSTANTS.baseMainnet.eip712Name,
      version: CHAIN_CONSTANTS.baseMainnet.eip712Version,
      chainId: CHAIN_CONSTANTS.baseMainnet.chainId,
      verifyingContract: CHAIN_CONSTANTS.baseMainnet.usdcAddress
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
      from: signer.address,
      to: req.payTo as `0x${string}`,
      value: BigInt(req.amount),
      validAfter,
      validBefore,
      nonce
    }
  });

  const authorization = {
    from: signer.address,
    to: req.payTo,
    value: req.amount,
    validAfter: validAfter.toString(),
    validBefore: validBefore.toString(),
    nonce
  };

  const payload =
    mode === "v1-alias"
      ? {
          x402Version: 1,
          scheme: "exact",
          network: "base",
          payload: { signature, authorization }
        }
      : {
          x402Version: 2,
          accepted: req,
          resource: challenge.resource,
          extensions: challenge.extensions,
          payload: { signature, authorization }
        };

  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
}

async function runE2E(): Promise<void> {
  const merchantAccount = privateKeyToAccount(generatePrivateKey());
  const buyerAccount = privateKeyToAccount(generatePrivateKey());
  const tempLedgerPath = path.join(os.tmpdir(), `x402-e2e-ledger-${Date.now()}.json`);
  const adminToken = "e2e-secret-admin-token";

  const ctx = createFactoryApp({
    PORT: "0",
    PUBLIC_URL: "http://127.0.0.1:0",
    X402_SETTLEMENT_MODE: "verify_only",
    USE_TESTNET: "false",
    MERCHANT_EVM_ADDRESS: merchantAccount.address,
    MERCHANT_SOLANA_ADDRESS: "11111111111111111111111111111111",
    ADMIN_TOKEN: adminToken,
    LEDGER_PATH: tempLedgerPath,
    FREE_PING_DAILY_LIMIT: "10"
  });

  const server = await new Promise<ReturnType<typeof ctx.app.listen>>((resolve) => {
    const s = ctx.app.listen(0, "127.0.0.1", () => resolve(s));
  });

  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  console.log(`🧪 Тестовый сервер поднят: ${baseUrl}`);

  try {
    // 1. Проверка /health, /.well-known/x402, /.well-known/mcp.json, /.well-known/agent.json, /openapi.json, HTML-витрины и /llms.txt
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200, "GET /health должен вернуть 200");
    const healthJson = (await healthRes.json()) as { status: string; version: string; modules: string[] };
    assert.equal(healthJson.status, "ok");
    assert.equal(healthJson.version, "1.2.0");
    assert.ok(healthJson.modules.includes("defi-guard"));
    assert.ok(healthJson.modules.includes("wallet-guard"));

    const homeHtmlRes = await fetch(`${baseUrl}/`, { headers: { Accept: "text/html" } });
    assert.equal(homeHtmlRes.status, 200);
    assert.ok((homeHtmlRes.headers.get("content-type") ?? "").includes("text/html"));

    const manifestRes = await fetch(`${baseUrl}/.well-known/x402`);
    assert.equal(manifestRes.status, 200, "GET /.well-known/x402 должен вернуть 200");
    const manifestJson = (await manifestRes.json()) as { x402Version: number; resources: unknown[] };
    assert.equal(manifestJson.x402Version, 2);
    assert.equal(manifestJson.resources.length, 6);

    const mcpManifestRes = await fetch(`${baseUrl}/.well-known/mcp.json`);
    assert.equal(mcpManifestRes.status, 200, "GET /.well-known/mcp.json должен вернуть 200");
    const mcpManifestJson = (await mcpManifestRes.json()) as { version: string; tools: unknown[] };
    assert.equal(mcpManifestJson.version, "1.2.0");
    assert.equal(mcpManifestJson.tools.length, 6);

    const agentCardRes = await fetch(`${baseUrl}/.well-known/agent.json`);
    assert.equal(agentCardRes.status, 200, "GET /.well-known/agent.json должен вернуть 200");
    const agentCardJson = (await agentCardRes.json()) as { version: string; skills: unknown[] };
    assert.equal(agentCardJson.version, "1.2.0");
    assert.equal(agentCardJson.skills.length, 6);

    const openApiRes = await fetch(`${baseUrl}/openapi.json`);
    assert.equal(openApiRes.status, 200, "GET /openapi.json должен вернуть 200");
    const openApiJson = (await openApiRes.json()) as {
      openapi: string;
      info: { version: string; "x-guidance"?: string; contact?: { email?: string } };
      paths: Record<string, Record<string, { security?: unknown[]; "x-payment-info"?: unknown }>>;
    };
    assert.equal(openApiJson.openapi, "3.1.0");
    assert.equal(openApiJson.info.version, "1.2.0");
    assert.ok(openApiJson.info["x-guidance"], "В OpenAPI обязателен info.x-guidance");
    assert.deepEqual(openApiJson.paths["/v1/defi-guard/ping"]?.get?.security, []);
    assert.deepEqual(openApiJson.paths["/v1/wallet-guard/ping"]?.get?.security, []);
    assert.ok(openApiJson.paths["/v1/defi-guard/audit"]?.post?.["x-payment-info"]);
    assert.ok(openApiJson.paths["/v1/defi-guard/batch-scan"]?.post?.["x-payment-info"]);
    assert.ok(openApiJson.paths["/v1/wallet-guard/profile"]?.post?.["x-payment-info"]);
    assert.ok(openApiJson.paths["/v1/wallet-guard/approvals-audit"]?.post?.["x-payment-info"]);

    const llmsRes = await fetch(`${baseUrl}/llms.txt`);
    assert.equal(llmsRes.status, 200, "GET /llms.txt должен вернуть 200");
    console.log("✅ Шаг 1: HTML-витрина, /health, /.well-known/(x402,mcp.json,agent.json), /openapi.json (6 маршрутов) и /llms.txt прошли");

    // 2. Подключение настоящего клиента @modelcontextprotocol/sdk к /mcp + listTools()
    const mcpClient = new Client({ name: "e2e-test-client", version: "1.2.0" });
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`));
    await mcpClient.connect(transport);

    const toolsList = await mcpClient.listTools();
    const toolNames = toolsList.tools.map((t) => t.name);
    for (const expected of [
      "quick_token_ping",
      "deep_pretrade_audit",
      "batch_pool_scan",
      "quick_wallet_ping",
      "counterparty_wallet_profile",
      "wallet_approvals_audit"
    ]) {
      assert.ok(toolNames.includes(expected), `В списке MCP должен быть ${expected}`);
    }
    assert.equal(toolNames.length, 6, "Ожидалось ровно 6 MCP-инструментов");
    console.log(`✅ Шаг 2: Настоящий MCP-клиент получил все 6 инструментов: ${toolNames.join(", ")}`);

    // 3. Живые ончейн-проверки quick_token_ping (BRETT, BONK) и quick_wallet_ping (Base)
    const basePingRes = await mcpClient.callTool({
      name: "quick_token_ping",
      arguments: {
        chain: "base",
        tokenAddress: "0x532f27101965dd16442E59d40670FaF5eBB142E4" // BRETT на Base
      }
    });
    const baseText = (basePingRes.content as Array<{ type: string; text: string }>)[0]?.text ?? "{}";
    const baseParsed = JSON.parse(baseText) as { chain: string; symbol: string; totalLiquidityUsd: number };
    assert.equal(baseParsed.chain, "base");
    assert.ok(baseParsed.symbol && baseParsed.symbol !== "UNKNOWN", `Ожидался символ токена Base, получено: ${baseParsed.symbol}`);
    console.log(`✅ Шаг 3a: Живой Base RPC/DexScreener скан BRETT: symbol=${baseParsed.symbol}, ликвидность=$${baseParsed.totalLiquidityUsd}`);

    const solPingRes = await mcpClient.callTool({
      name: "quick_token_ping",
      arguments: {
        chain: "solana",
        tokenAddress: "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263" // BONK на Solana
      }
    });
    const solText = (solPingRes.content as Array<{ type: string; text: string }>)[0]?.text ?? "{}";
    const solParsed = JSON.parse(solText) as { chain: string; symbol: string; totalLiquidityUsd: number };
    assert.equal(solParsed.chain, "solana");
    assert.ok(solParsed.totalLiquidityUsd >= 0);
    console.log(`✅ Шаг 3b: Живой Solana RPC/DexScreener скан BONK: symbol=${solParsed.symbol}, ликвидность=$${solParsed.totalLiquidityUsd}`);

    const walletPingRes = await mcpClient.callTool({
      name: "quick_wallet_ping",
      arguments: {
        chain: "base",
        walletAddress: "0x4200000000000000000000000000000000000006"
      }
    });
    const walletText = (walletPingRes.content as Array<{ type: string; text: string }>)[0]?.text ?? "{}";
    const walletParsed = JSON.parse(walletText) as {
      chain: string;
      whaleTier: string;
      estimatedPortfolioUsd: number;
      isSmartContract: boolean;
    };
    assert.equal(walletParsed.chain, "base");
    assert.equal(walletParsed.isSmartContract, true);
    assert.ok(walletParsed.estimatedPortfolioUsd >= 0);
    console.log(`✅ Шаг 3c: Живой Base RPC скан кошелька (Модуль №2): tier=${walletParsed.whaleTier}, usd=$${walletParsed.estimatedPortfolioUsd}`);

    await mcpClient.close();

    // 4. Проверка HTTP 402 на платных маршрутах и на платном MCP deep_pretrade_audit
    const unpaidRestRes = await fetch(`${baseUrl}/v1/defi-guard/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chain: "base",
        tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        tradeAmountUsd: 1000
      })
    });
    assert.equal(unpaidRestRes.status, 402, "Неоплаченный /audit обязан вернуть HTTP 402");
    assert.ok(unpaidRestRes.headers.get("payment-required"), "Обязателен заголовок Payment-Required");
    const challenge = (await unpaidRestRes.json()) as X402ChallengeBody;
    assert.equal(challenge.x402Version, 2);
    assert.equal(challenge.accepts[0]?.network, "eip155:8453");
    assert.equal(challenge.accepts[0]?.amount, "15000");

    const unpaidWalletRes = await fetch(`${baseUrl}/v1/wallet-guard/profile`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chain: "base",
        walletAddress: "0x4200000000000000000000000000000000000006"
      })
    });
    assert.equal(unpaidWalletRes.status, 402, "Неоплаченный /wallet-guard/profile обязан вернуть HTTP 402");
    const walletChallenge = (await unpaidWalletRes.json()) as X402ChallengeBody;
    assert.equal(walletChallenge.accepts[0]?.amount, "10000");

    const unpaidMcpRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream"
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 77,
        method: "tools/call",
        params: {
          name: "deep_pretrade_audit",
          arguments: {
            chain: "base",
            tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            tradeAmountUsd: 1000
          }
        }
      })
    });
    assert.equal(unpaidMcpRes.status, 402, "Неоплаченный MCP tools/call deep_pretrade_audit обязан вернуть HTTP 402");
    console.log("✅ Шаг 4: REST (оба модуля) и платный MCP без оплаты вернули строгий HTTP 402 + Payment-Required");

    // 5a. Криптографическая подпись EIP-3009 в формате x402 v1 (`X-PAYMENT` + алиас `"network": "base"`)
    const xPaymentV1Header = await buildSignedEip3009Header(buyerAccount, challenge, challenge.accepts[0], "v1-alias");

    const paidRestV1Res = await fetch(`${baseUrl}/v1/defi-guard/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PAYMENT": xPaymentV1Header
      },
      body: JSON.stringify({
        chain: "base",
        tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        tradeAmountUsd: 1000
      })
    });
    assert.equal(paidRestV1Res.status, 200, "Оплаченный в формате x402 v1 запрос должен вернуть 200 OK");
    assert.ok(paidRestV1Res.headers.get("x-payment-response"), "Обязателен заголовок X-Payment-Response");
    const paidJson = (await paidRestV1Res.json()) as {
      x402Settlement: { valid: boolean; settled: boolean; payer: string };
      report: { verdict: string; symbol: string; riskScore: number; maxSafeTradeUsd: number };
    };
    assert.equal(paidJson.x402Settlement.valid, true);
    assert.equal(paidJson.x402Settlement.settled, true);
    assert.equal(paidJson.x402Settlement.payer.toLowerCase(), buyerAccount.address.toLowerCase());
    assert.equal(paidJson.report.verdict, "ALLOW");
    console.log(
      `✅ Шаг 5a: Формат x402 v1 (X-PAYMENT + network="base") прошёл! Токен=${paidJson.report.symbol}, вердикт=${paidJson.report.verdict}`
    );

    // 5b. Криптографическая подпись в официальном формате x402 v2 SDK (`PAYMENT-SIGNATURE` + `accepted` без верхнего `network`)
    const paymentV2Header = await buildSignedEip3009Header(
      buyerAccount,
      walletChallenge,
      walletChallenge.accepts[0],
      "v2-sdk"
    );
    const paidWalletV2Res = await fetch(`${baseUrl}/v1/wallet-guard/profile`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": paymentV2Header
      },
      body: JSON.stringify({
        chain: "base",
        walletAddress: "0x4200000000000000000000000000000000000006"
      })
    });
    assert.equal(paidWalletV2Res.status, 200, "Оплаченный в формате x402 v2 SDK запрос должен вернуть 200 OK");
    assert.ok(paidWalletV2Res.headers.get("payment-response"), "Обязателен заголовок Payment-Response");
    const paidWalletJson = (await paidWalletV2Res.json()) as {
      x402Settlement: { valid: boolean; settled: boolean };
      report: { chain: string; verdict: string; whaleTier: string };
    };
    assert.equal(paidWalletJson.x402Settlement.settled, true);
    assert.equal(paidWalletJson.report.chain, "base");
    console.log(
      `✅ Шаг 5b: Официальный формат x402 v2 (PAYMENT-SIGNATURE + accepted) прошёл! Кошелёк=${paidWalletJson.report.whaleTier}, вердикт=${paidWalletJson.report.verdict}`
    );

    // 5c. Попытка повторного использования того же nonce (replay) обязана быть заблокирована
    const replayRes = await fetch(`${baseUrl}/v1/defi-guard/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PAYMENT": xPaymentV1Header
      },
      body: JSON.stringify({
        chain: "base",
        tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        tradeAmountUsd: 1000
      })
    });
    assert.equal(replayRes.status, 402, "Повторное использование того же nonce (replay) должно отклоняться 402");
    console.log("✅ Шаг 5c: Replay-атака с тем же nonce успешно заблокирована");

    // 6. Проверка админского API статистики (оба модуля: $0.015 + $0.010 = $0.025 USDC)
    const statsRes = await fetch(`${baseUrl}/admin/api/stats?token=${encodeURIComponent(adminToken)}`);
    assert.equal(statsRes.status, 200);
    const statsJson = (await statsRes.json()) as {
      ledger: {
        totalRevenueUsdc: number;
        stats: { totalPaidCalls: number; totalReplayBlocked: number; totalFreePings: number };
      };
    };
    assert.equal(statsJson.ledger.stats.totalPaidCalls, 2);
    assert.equal(statsJson.ledger.stats.totalReplayBlocked, 1);
    assert.ok(statsJson.ledger.totalRevenueUsdc >= 0.025);
    console.log(
      `✅ Шаг 6: Админка отразила доход $${statsJson.ledger.totalRevenueUsdc} USDC, paidCalls=${statsJson.ledger.stats.totalPaidCalls}, replayBlocked=${statsJson.ledger.stats.totalReplayBlocked}`
    );

    console.log("\n🎉 ВСЕ СКВОЗНЫЕ ТЕСТЫ ПРОШЛИ УСПЕШНО!");
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (fs.existsSync(tempLedgerPath)) {
      fs.unlinkSync(tempLedgerPath);
    }
  }
}

runE2E().catch((err) => {
  console.error("❌ E2E тест провален:", err);
  process.exit(1);
});
