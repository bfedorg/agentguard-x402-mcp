import type { NextFunction, Request, Response } from "express";
import type { AppConfig } from "../../config.js";
import type { FactoryLedger } from "../storage/ledger.js";
import type { TelegramNotifier } from "../notifications/telegram.js";
import type { SelfHostedFacilitator } from "./facilitator.js";
import type { RoutePricingPolicy, SettlementResult } from "./types.js";

export interface PaidRequestContext {
  toolName: string;
  settlement?: SettlementResult;
}

declare global {
  namespace Express {
    interface Request {
      x402Context?: PaidRequestContext;
    }
  }
}

/** Извлекает клиентский IP с учётом прокси-сервера Caddy/Nginx. */
export function extractClientIp(req: Request): string {
  const forwarded = req.header("x-forwarded-for");
  if (forwarded) {
    return forwarded.split(",")[0].trim();
  }
  return req.ip || req.socket.remoteAddress || "unknown";
}

/** Извлекает заголовок с платёжной нагрузкой x402 v1 (`X-PAYMENT`) или v2 (`PAYMENT-SIGNATURE`). */
function readPaymentHeader(req: Request): string | undefined {
  return req.header("payment-signature") || req.header("x-payment") || undefined;
}

/**
 * Отправляет стандартный HTTP 402 Payment Required ответ с Base64 заголовком `Payment-Required`.
 */
function send402(
  res: Response,
  facilitator: SelfHostedFacilitator,
  policy: RoutePricingPolicy,
  errorReason?: string
): void {
  const { body, paymentRequiredHeader } = facilitator.buildChallenge(policy, errorReason);
  res
    .status(402)
    .setHeader("Payment-Required", paymentRequiredHeader)
    .setHeader("X-Payment-Required", paymentRequiredHeader)
    .json(body);
}

/**
 * Прикрепляет квитанцию об успешном расчёте в форматах x402 v2 (`Payment-Response`) и v1 (`X-Payment-Response`).
 */
function attachPaymentResponseHeaders(
  res: Response,
  settlement: SettlementResult,
  fallbackNetwork: string
): void {
  if (!settlement.txHash) return;
  const receiptB64 = Buffer.from(
    JSON.stringify({
      success: true,
      transaction: settlement.txHash,
      network: settlement.network ?? fallbackNetwork,
      payer: settlement.payer
    }),
    "utf8"
  ).toString("base64");
  res.setHeader("Payment-Response", receiptB64);
  res.setHeader("X-Payment-Response", receiptB64);
}

/**
 * Middleware для защиты прямых REST-эндпоинтов через x402.
 */
export function createRestX402Middleware(params: {
  policy: RoutePricingPolicy;
  facilitator: SelfHostedFacilitator;
  ledger: FactoryLedger;
  telegram: TelegramNotifier;
}) {
  const { policy, facilitator, ledger, telegram } = params;

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const clientIp = extractClientIp(req);
    const rawPayment = readPaymentHeader(req);

    if (!rawPayment) {
      ledger.recordChallenge402(policy.resourceId, policy.amountMicro, clientIp);
      send402(res, facilitator, policy);
      return;
    }

    const decoded = facilitator.decodePaymentHeader(rawPayment);
    if (!decoded) {
      ledger.recordPaymentError(policy.resourceId, "Некорректный формат заголовка X-PAYMENT / PAYMENT-SIGNATURE");
      send402(res, facilitator, policy, "Malformed X-PAYMENT / PAYMENT-SIGNATURE header");
      return;
    }

    const settlement = await facilitator.verifyAndSettle(decoded, policy.amountMicro, policy);
    if (!settlement.valid || !settlement.settled) {
      if (settlement.reason?.includes("replay") && settlement.nonceKey) {
        ledger.recordReplayBlocked(policy.resourceId, settlement.nonceKey, settlement.payer);
      } else {
        ledger.recordPaymentError(policy.resourceId, settlement.reason ?? "Payment verification failed", settlement.payer);
      }
      send402(res, facilitator, policy, settlement.reason ?? "Payment rejected");
      return;
    }

    ledger.recordPaidSettlement({
      tool: policy.resourceId,
      network: settlement.network ?? decoded.network,
      amountMicro: settlement.amountMicro ?? policy.amountMicro,
      nonceKey: settlement.nonceKey ?? `${decoded.network}:${Date.now()}`,
      payer: settlement.payer ?? "unknown",
      txHash: settlement.txHash
    });

    attachPaymentResponseHeaders(res, settlement, decoded.network);

    void telegram.notifyPaymentReceived({
      tool: policy.resourceId,
      amountMicro: settlement.amountMicro ?? policy.amountMicro,
      network: settlement.network ?? decoded.network,
      payer: settlement.payer ?? "unknown",
      txHash: settlement.txHash
    });

    req.x402Context = {
      toolName: policy.resourceId,
      settlement
    };
    next();
  };
}

/**
 * Middleware для MCP-эндпоинта (`/mcp`): пропускает бесплатные вызовы (initialize, tools/list, quick_token_ping)
 * и перехватывает платные tools/call (deep_pretrade_audit, batch_pool_scan) до запуска обработчика.
 */
export function createMcpX402Middleware(params: {
  config: AppConfig;
  paidTools: Record<string, RoutePricingPolicy>;
  freeTools: Set<string>;
  facilitator: SelfHostedFacilitator;
  ledger: FactoryLedger;
  telegram: TelegramNotifier;
}) {
  const { config, paidTools, freeTools, facilitator, ledger, telegram } = params;

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    if (req.method !== "POST" || !req.body || typeof req.body !== "object") {
      next();
      return;
    }

    const rpc = req.body as { method?: string; params?: { name?: string; arguments?: Record<string, unknown> } };
    if (rpc.method !== "tools/call") {
      next();
      return;
    }

    const toolName = rpc.params?.name ?? "";
    const clientIp = extractClientIp(req);

    if (freeTools.has(toolName)) {
      const quota = ledger.consumeFreePingQuota(clientIp, config.freePingDailyLimit);
      if (!quota.allowed) {
        // При исчерпании бесплатного дневного лимита возвращаем 429 JSON-RPC с подсказкой платных x402-маршрутов
        res.status(429).json({
          jsonrpc: "2.0",
          error: {
            code: -32005,
            message: `Daily free ping limit (${config.freePingDailyLimit}/day) reached for IP. Use paid x402 tools (deep_pretrade_audit, counterparty_wallet_profile, web_extract_markdown, domain_security_audit) for unlimited calls.`
          },
          id: (req.body as { id?: unknown }).id ?? null
        });
        return;
      }
      req.x402Context = { toolName };
      next();
      return;
    }

    const policy = paidTools[toolName];
    if (!policy) {
      next();
      return;
    }

    const rawPayment = readPaymentHeader(req);
    if (!rawPayment) {
      ledger.recordChallenge402(toolName, policy.amountMicro, clientIp);
      send402(res, facilitator, policy);
      return;
    }

    const decoded = facilitator.decodePaymentHeader(rawPayment);
    if (!decoded) {
      ledger.recordPaymentError(toolName, "Некорректный формат X-PAYMENT / PAYMENT-SIGNATURE в MCP-вызове");
      send402(res, facilitator, policy, "Malformed X-PAYMENT / PAYMENT-SIGNATURE header");
      return;
    }

    const settlement = await facilitator.verifyAndSettle(decoded, policy.amountMicro, policy);
    if (!settlement.valid || !settlement.settled) {
      if (settlement.reason?.includes("replay") && settlement.nonceKey) {
        ledger.recordReplayBlocked(toolName, settlement.nonceKey, settlement.payer);
      } else {
        ledger.recordPaymentError(toolName, settlement.reason ?? "Payment verification failed", settlement.payer);
      }
      send402(res, facilitator, policy, settlement.reason ?? "Payment rejected");
      return;
    }

    const args = rpc.params?.arguments ?? {};
    ledger.recordPaidSettlement({
      tool: toolName,
      network: settlement.network ?? decoded.network,
      amountMicro: settlement.amountMicro ?? policy.amountMicro,
      nonceKey: settlement.nonceKey ?? `${decoded.network}:${Date.now()}`,
      payer: settlement.payer ?? "unknown",
      txHash: settlement.txHash,
      chainTarget:
        typeof args.chain === "string" ? args.chain : typeof args.url === "string" ? "web" : undefined,
      tokenAddress:
        typeof args.tokenAddress === "string"
          ? args.tokenAddress
          : typeof args.walletAddress === "string"
            ? args.walletAddress
            : typeof args.url === "string"
              ? args.url.slice(0, 120)
              : undefined
    });

    attachPaymentResponseHeaders(res, settlement, decoded.network);

    void telegram.notifyPaymentReceived({
      tool: toolName,
      amountMicro: settlement.amountMicro ?? policy.amountMicro,
      network: settlement.network ?? decoded.network,
      payer: settlement.payer ?? "unknown",
      txHash: settlement.txHash
    });

    req.x402Context = { toolName, settlement };
    next();
  };
}
