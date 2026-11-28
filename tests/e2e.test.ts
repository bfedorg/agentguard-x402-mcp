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
 * для сквозной проверки криптографического конвейера x402.
 */
async function buildSignedEip3009Header(
  signer: ReturnType<typeof privateKeyToAccount>,
  req: X402PaymentRequirement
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

  const payload = {
    x402Version: 2,
    scheme: "exact",
    network: req.network,
    payload: {
      signature,
      authorization: {
        from: signer.address,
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
    // 1. Проверка /health и /.well-known/x402
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200, "GET /health должен вернуть 200");
    const healthJson = (await healthRes.json()) as { status: string; modules: string[] };
    assert.equal(healthJson.status, "ok");
    assert.ok(healthJson.modules.includes("defi-guard"));

    const manifestRes = await fetch(`${baseUrl}/.well-known/x402`);
    assert.equal(manifestRes.status, 200, "GET /.well-known/x402 должен вернуть 200");
    const manifestJson = (await manifestRes.json()) as { x402Version: number; resources: unknown[] };
    assert.equal(manifestJson.x402Version, 2);
    assert.ok(manifestJson.resources.length >= 3);

    const openApiRes = await fetch(`${baseUrl}/openapi.json`);
    assert.equal(openApiRes.status, 200, "GET /openapi.json должен вернуть 200");
    const openApiJson = (await openApiRes.json()) as {
      openapi: string;
      info: { "x-guidance"?: string; contact?: { email?: string } };
      paths: Record<string, Record<string, { security?: unknown[]; "x-payment-info"?: unknown }>>;
    };
    assert.equal(openApiJson.openapi, "3.1.0");
    assert.ok(openApiJson.info["x-guidance"], "В OpenAPI обязателен info.x-guidance");
    assert.deepEqual(openApiJson.paths["/v1/defi-guard/ping"]?.get?.security, []);
    assert.ok(openApiJson.paths["/v1/defi-guard/audit"]?.post?.["x-payment-info"]);
    assert.ok(openApiJson.paths["/v1/defi-guard/batch-scan"]?.post?.["x-payment-info"]);

    const llmsRes = await fetch(`${baseUrl}/llms.txt`);
    assert.equal(llmsRes.status, 200, "GET /llms.txt должен вернуть 200");
    console.log("✅ Шаг 1: /health, /.well-known/x402, /openapi.json (3.1.0) и /llms.txt прошли");

    // 2. Подключение настоящего клиента @modelcontextprotocol/sdk к /mcp + listTools()
    const mcpClient = new Client({ name: "e2e-test-client", version: "1.0.0" });
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`));
    await mcpClient.connect(transport);

    const toolsList = await mcpClient.listTools();
    const toolNames = toolsList.tools.map((t) => t.name);
    assert.ok(toolNames.includes("quick_token_ping"), "В списке MCP должен быть quick_token_ping");
    assert.ok(toolNames.includes("deep_pretrade_audit"), "В списке MCP должен быть deep_pretrade_audit");
    assert.ok(toolNames.includes("batch_pool_scan"), "В списке MCP должен быть batch_pool_scan");
    console.log(`✅ Шаг 2: Настоящий MCP-клиент получил инструменты: ${toolNames.join(", ")}`);

    // 3. Живые ончейн-проверки quick_token_ping на Base (BRETT) и Solana (BONK)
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

    await mcpClient.close();

    // 4. Проверка HTTP 402 на платном REST /v1/defi-guard/audit и на платном MCP deep_pretrade_audit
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
    console.log("✅ Шаг 4: И REST, и платный MCP без оплаты вернули строгий HTTP 402 + Payment-Required");

    // 5. Криптографическая подпись EIP-3009 и повторный платный запрос + блокировка replay-атаки
    const xPaymentHeader = await buildSignedEip3009Header(buyerAccount, challenge.accepts[0]);

    const paidRestRes = await fetch(`${baseUrl}/v1/defi-guard/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PAYMENT": xPaymentHeader
      },
      body: JSON.stringify({
        chain: "base",
        tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        tradeAmountUsd: 1000
      })
    });
    assert.equal(paidRestRes.status, 200, "Оплаченный с валидной подписью EIP-3009 запрос должен вернуть 200 OK");
    const paidJson = (await paidRestRes.json()) as {
      x402Settlement: { valid: boolean; settled: boolean; payer: string };
      report: { verdict: string; symbol: string; riskScore: number; maxSafeTradeUsd: number };
    };
    assert.equal(paidJson.x402Settlement.valid, true);
    assert.equal(paidJson.x402Settlement.settled, true);
    assert.equal(paidJson.x402Settlement.payer.toLowerCase(), buyerAccount.address.toLowerCase());
    assert.equal(paidJson.report.verdict, "ALLOW");
    console.log(
      `✅ Шаг 5a: Реальная EIP-3009 подпись прошла! Токен=${paidJson.report.symbol}, вердикт=${paidJson.report.verdict}, maxSafeTradeUsd=$${paidJson.report.maxSafeTradeUsd}`
    );

    // Попытка повторного использования того же nonce (replay) обязана быть заблокирована
    const replayRes = await fetch(`${baseUrl}/v1/defi-guard/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PAYMENT": xPaymentHeader
      },
      body: JSON.stringify({
        chain: "base",
        tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        tradeAmountUsd: 1000
      })
    });
    assert.equal(replayRes.status, 402, "Повторное использование того же nonce (replay) должно отклоняться 402");
    console.log("✅ Шаг 5b: Replay-атака с тем же nonce успешно заблокирована");

    // 6. Проверка админского API статистики и встроенного тестера токенов
    const statsRes = await fetch(`${baseUrl}/admin/api/stats?token=${encodeURIComponent(adminToken)}`);
    assert.equal(statsRes.status, 200);
    const statsJson = (await statsRes.json()) as {
      ledger: {
        totalRevenueUsdc: number;
        stats: { totalPaidCalls: number; totalReplayBlocked: number; totalFreePings: number };
      };
    };
    assert.equal(statsJson.ledger.stats.totalPaidCalls, 1);
    assert.equal(statsJson.ledger.stats.totalReplayBlocked, 1);
    assert.ok(statsJson.ledger.totalRevenueUsdc >= 0.015);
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
