import {
  Keypair,
  PublicKey,
  Transaction,
  VersionedTransaction
} from "@solana/web3.js";
import {
  createWalletClient,
  http,
  parseSignature,
  verifyTypedData,
  formatEther,
  type Hex
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base, baseSepolia } from "viem/chains";
import type { AppConfig } from "../../config.js";
import type { RpcPool } from "../rpc/pool.js";
import type { FactoryLedger } from "../storage/ledger.js";
import type { TelegramNotifier } from "../notifications/telegram.js";
import type {
  EvmExactPaymentPayload,
  RoutePricingPolicy,
  SettlementResult,
  SolanaExactPaymentPayload,
  VerificationResult,
  X402ChallengeBody,
  X402PaymentPayload,
  X402PaymentRequirement
} from "./types.js";

const USDC_EIP3009_ABI = [
  {
    name: "authorizationState",
    type: "function",
    stateMutability: "view",
    inputs: [
      { name: "authorizer", type: "address" },
      { name: "nonce", type: "bytes32" }
    ],
    outputs: [{ name: "", type: "bool" }]
  },
  {
    name: "balanceOf",
    type: "function",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "uint256" }]
  },
  {
    name: "transferWithAuthorization",
    type: "function",
    stateMutability: "nonpayable",
    inputs: [
      { name: "from", type: "address" },
      { name: "to", type: "address" },
      { name: "value", type: "uint256" },
      { name: "validAfter", type: "uint256" },
      { name: "validBefore", type: "uint256" },
      { name: "nonce", type: "bytes32" },
      { name: "v", type: "uint8" },
      { name: "r", type: "bytes32" },
      { name: "s", type: "bytes32" }
    ],
    outputs: []
  }
] as const;

const EIP3009_TYPES = {
  TransferWithAuthorization: [
    { name: "from", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "validAfter", type: "uint256" },
    { name: "validBefore", type: "uint256" },
    { name: "nonce", type: "bytes32" }
  ]
} as const;

/** Белый список программ Solana, разрешённых внутри оплаченных x402-транзакций для защиты релейера. */
const SOLANA_ALLOWED_PROGRAM_IDS = new Set([
  "ComputeBudget111111111111111111111111111111",
  "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
  "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
]);

const SOLANA_TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const SOLANA_ATA_PROGRAM_ID = new PublicKey("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
/** Публичный адрес gas-спонсора PayAI Network для Solana Mainnet (проверено через /supported). */
const PAYAI_SOLANA_FEE_PAYER = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww";

export interface RelayerGasStatus {
  evm: {
    configured: boolean;
    address?: string;
    balanceEth?: string;
    lowGas: boolean;
  };
  solana: {
    configured: boolean;
    address?: string;
    balanceSol?: string;
    lowGas: boolean;
  };
}

/**
 * Автономный Self-Hosted x402 Facilitator без KYC и сторонних посредников.
 * Проверяет криптографические подписи Base EIP-3009 и Solana SPL USDC и отправляет расчёты в сеть.
 */
export class SelfHostedFacilitator {
  private readonly config: AppConfig;
  private readonly rpcPool: RpcPool;
  private readonly ledger: FactoryLedger;
  private readonly telegram: TelegramNotifier;
  private readonly evmAccount: ReturnType<typeof privateKeyToAccount> | null = null;
  private readonly solanaKeypair: Keypair | null = null;

  constructor(
    config: AppConfig,
    rpcPool: RpcPool,
    ledger: FactoryLedger,
    telegram: TelegramNotifier
  ) {
    this.config = config;
    this.rpcPool = rpcPool;
    this.ledger = ledger;
    this.telegram = telegram;

    if (config.relayerEvmPrivateKey) {
      const normalized = config.relayerEvmPrivateKey.startsWith("0x")
        ? (config.relayerEvmPrivateKey as Hex)
        : (`0x${config.relayerEvmPrivateKey}` as Hex);
      this.evmAccount = privateKeyToAccount(normalized);
    }

    if (config.relayerSolanaPrivateKey) {
      this.solanaKeypair = SelfHostedFacilitator.parseSolanaKeypair(config.relayerSolanaPrivateKey);
    }
  }

  private static parseSolanaKeypair(raw: string): Keypair | null {
    try {
      if (raw.startsWith("[")) {
        const arr = JSON.parse(raw) as number[];
        return Keypair.fromSecretKey(Uint8Array.from(arr));
      }
      // Поддержка hex или base64 секрета длиной 64 байта
      const hexClean = raw.startsWith("0x") ? raw.slice(2) : raw;
      if (/^[0-9a-fA-F]{128}$/.test(hexClean)) {
        return Keypair.fromSecretKey(Uint8Array.from(Buffer.from(hexClean, "hex")));
      }
      const b64 = Buffer.from(raw, "base64");
      if (b64.length === 64) {
        return Keypair.fromSecretKey(Uint8Array.from(b64));
      }
      return null;
    } catch {
      return null;
    }
  }

  /**
   * Определяет, должен ли расчёт по сети идти через бесплатный публичный узел PayAI (без затрат на газ со стороны владельца).
   */
  public shouldUsePayAi(chain: "evm" | "solana"): boolean {
    if (this.config.settlementMode === "payai_free") return true;
    if (this.config.settlementMode !== "verify_only") {
      return chain === "evm" ? !this.evmAccount : !this.solanaKeypair;
    }
    return false;
  }

  private buildBaseRequirement(policy: RoutePricingPolicy): X402PaymentRequirement {
    return {
      scheme: "exact",
      network: this.config.evmNetwork.caip2,
      amount: String(policy.amountMicro),
      asset: this.config.evmNetwork.usdcAddress,
      payTo: this.config.merchantEvmAddress,
      maxTimeoutSeconds: 90,
      resource: `${this.config.publicUrl}${policy.resourceId}`,
      description: policy.description,
      mimeType: "application/json",
      extra: {
        name: this.config.evmNetwork.eip712Name,
        version: this.config.evmNetwork.eip712Version
      }
    };
  }

  private buildSolanaRequirement(policy: RoutePricingPolicy): X402PaymentRequirement {
    const feePayer = this.solanaKeypair
      ? this.solanaKeypair.publicKey.toBase58()
      : this.shouldUsePayAi("solana")
        ? PAYAI_SOLANA_FEE_PAYER
        : undefined;

    return {
      scheme: "exact",
      network: this.config.solanaNetwork.caip2,
      amount: String(policy.amountMicro),
      asset: this.config.solanaNetwork.usdcMint,
      payTo: this.config.merchantSolanaAddress,
      maxTimeoutSeconds: 90,
      resource: `${this.config.publicUrl}${policy.resourceId}`,
      description: policy.description,
      mimeType: "application/json",
      extra: feePayer ? { feePayer } : undefined
    };
  }

  /**
   * Формирует требования оплаты (массив accepts), корневой объект resource и extensions.bazaar
   * для строгого соответствия x402 v2 и валидатору x402scan.
   */
  public buildChallenge(
    policy: RoutePricingPolicy,
    errorMessage = "Payment required via x402",
    overrideOrigin?: string
  ): {
    body: X402ChallengeBody;
    paymentRequiredHeader: string;
  } {
    const origin = (overrideOrigin || this.config.publicUrl).replace(/\/+$/, "");
    const resourceUrl = `${origin}${policy.resourceId}`;
    const accepts: X402PaymentRequirement[] = [this.buildBaseRequirement(policy)];

    if (
      this.config.merchantSolanaAddress &&
      this.config.merchantSolanaAddress !== "11111111111111111111111111111111"
    ) {
      accepts.push(this.buildSolanaRequirement(policy));
    }

    const inputBodySchema = policy.inputSchema ?? {
      type: "object",
      properties: {
        chain: { type: "string", enum: ["base", "solana"] },
        tokenAddress: { type: "string" },
        tradeAmountUsd: { type: "number" }
      },
      required: ["chain", "tokenAddress"]
    };

    const outputExampleSchema = policy.outputSchema ?? {
      type: "object",
      properties: {
        x402Settlement: { type: "object" },
        report: {
          type: "object",
          properties: {
            verdict: { type: "string", enum: ["ALLOW", "WARN", "BLOCK"] },
            riskScore: { type: "number" },
            maxSafeTradeUsd: { type: "number" }
          }
        }
      }
    };

    const sampleInput = policy.sampleBody ?? {
      chain: "base",
      tokenAddress: "0x532f27101965dd16442E59d40670FaF5eBB142E4",
      tradeAmountUsd: 500
    };

    const usePayAiMode = this.shouldUsePayAi("evm") && this.shouldUsePayAi("solana");
    const body: X402ChallengeBody = {
      x402Version: 2,
      error: errorMessage,
      resource: {
        url: resourceUrl,
        description: policy.description,
        mimeType: "application/json"
      },
      accepts,
      extensions: {
        bazaar: {
          info: {
            input: {
              type: "http",
              method: "POST",
              bodyType: "json",
              body: sampleInput
            },
            output: {
              type: "json",
              example: outputExampleSchema
            }
          },
          schema: {
            $schema: "https://json-schema.org/draft/2020-12/schema",
            type: "object",
            properties: {
              input: {
                type: "object",
                properties: {
                  type: { type: "string", const: "http" },
                  method: { type: "string", enum: ["POST"] },
                  bodyType: { type: "string", enum: ["json"] },
                  body: inputBodySchema
                },
                required: ["type", "method", "bodyType", "body"]
              },
              output: {
                type: "object",
                properties: {
                  type: { type: "string", const: "json" },
                  example: outputExampleSchema
                },
                required: ["type", "example"]
              }
            },
            required: ["input", "output"]
          }
        }
      },
      facilitator: {
        url: usePayAiMode ? this.config.publicFacilitatorUrl : `${origin}/facilitator`,
        mode: usePayAiMode ? "payai_free" : "self-hosted"
      }
    };

    const paymentRequiredHeader = Buffer.from(JSON.stringify(body), "utf8").toString("base64");
    return { body, paymentRequiredHeader };
  }

  /**
   * Нормализует устаревшие алиасы сетей x402 v1 (`base`, `solana`) к формату CAIP-2.
   */
  private normalizeNetworkId(raw: string): string {
    const cleaned = raw.trim();
    const lower = cleaned.toLowerCase();
    if (lower === "base") return "eip155:8453";
    if (lower === "base-sepolia") return "eip155:84532";
    if (lower === "solana" || lower === "solana-mainnet" || lower === "solana-mainnet-beta") {
      return "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    }
    return cleaned;
  }

  /**
   * Декодирует заголовок X-PAYMENT (x402 v1) или PAYMENT-SIGNATURE (x402 v2)
   * и приводит структуру к единому нормализованному виду.
   */
  public decodePaymentHeader(rawHeader: string): X402PaymentPayload | null {
    const trimmed = rawHeader.trim();
    if (!trimmed) return null;

    const candidates = [trimmed];
    if (!trimmed.startsWith("{")) {
      try {
        candidates.push(Buffer.from(trimmed, "base64").toString("utf8"));
      } catch {
        // Игнорируем ошибку base64
      }
    }

    for (const candidate of candidates) {
      try {
        const parsed = JSON.parse(candidate) as {
          x402Version?: unknown;
          scheme?: unknown;
          network?: unknown;
          accepted?: X402PaymentRequirement;
          resource?: EvmExactPaymentPayload["resource"];
          extensions?: Record<string, unknown>;
          payload?: unknown;
        };
        if (!parsed || typeof parsed !== "object") continue;

        const rawScheme =
          typeof parsed.scheme === "string"
            ? parsed.scheme
            : typeof parsed.accepted?.scheme === "string"
              ? parsed.accepted.scheme
              : "";
        const rawNetwork =
          typeof parsed.network === "string"
            ? parsed.network
            : typeof parsed.accepted?.network === "string"
              ? parsed.accepted.network
              : "";

        if (!rawScheme || !rawNetwork || !parsed.payload || typeof parsed.payload !== "object") {
          continue;
        }

        return {
          x402Version: typeof parsed.x402Version === "number" ? parsed.x402Version : parsed.accepted ? 2 : 1,
          scheme: rawScheme as "exact",
          network: this.normalizeNetworkId(rawNetwork),
          accepted: parsed.accepted,
          resource: parsed.resource,
          extensions: parsed.extensions,
          payload: parsed.payload
        } as X402PaymentPayload;
      } catch {
        // Пробуем следующий вариант
      }
    }
    return null;
  }

  /**
   * Выполняет полную криптографическую и бизнес-проверку платежа без отправки ончейн.
   */
  public async verifyPayment(
    payment: X402PaymentPayload,
    requiredAmountMicro: number
  ): Promise<VerificationResult> {
    if (payment.scheme !== "exact") {
      return { valid: false, reason: `Unsupported payment scheme: ${String(payment.scheme)}` };
    }

    if (payment.network === this.config.evmNetwork.caip2) {
      return this.verifyEvmPayment(payment as EvmExactPaymentPayload, requiredAmountMicro);
    }

    if (payment.network === this.config.solanaNetwork.caip2) {
      return this.verifySolanaPayment(payment as SolanaExactPaymentPayload, requiredAmountMicro);
    }

    return { valid: false, reason: `Unsupported payment network: ${payment.network}` };
  }

  private async verifyEvmPayment(
    payment: EvmExactPaymentPayload,
    requiredAmountMicro: number
  ): Promise<VerificationResult> {
    const auth = payment.payload?.authorization;
    const signature = payment.payload?.signature;

    if (!auth || !signature) {
      return { valid: false, reason: "Missing EIP-3009 authorization or signature" };
    }

    if (auth.to.toLowerCase() !== this.config.merchantEvmAddress.toLowerCase()) {
      return {
        valid: false,
        reason: `Recipient mismatch: expected ${this.config.merchantEvmAddress}, got ${auth.to}`
      };
    }

    let valueBig: bigint;
    let validAfterBig: bigint;
    let validBeforeBig: bigint;
    try {
      valueBig = BigInt(auth.value);
      validAfterBig = BigInt(auth.validAfter);
      validBeforeBig = BigInt(auth.validBefore);
    } catch {
      return { valid: false, reason: "Invalid numeric fields in EIP-3009 authorization" };
    }

    if (valueBig < BigInt(requiredAmountMicro)) {
      return {
        valid: false,
        reason: `Insufficient payment amount: expected >= ${requiredAmountMicro}, got ${auth.value}`
      };
    }

    const nowSec = BigInt(Math.floor(Date.now() / 1000));
    if (validAfterBig > nowSec + 30n) {
      return { valid: false, reason: "Authorization is not valid yet (validAfter in future)" };
    }
    if (validBeforeBig <= nowSec + 5n) {
      return { valid: false, reason: "Authorization expired (validBefore passed)" };
    }

    const nonceKey = `evm:${auth.from.toLowerCase()}:${auth.nonce.toLowerCase()}`;
    if (this.ledger.isNonceUsed(nonceKey)) {
      return {
        valid: false,
        reason: "Nonce already used (replay blocked)",
        payer: auth.from,
        nonceKey
      };
    }

    const sigValid = await verifyTypedData({
      address: auth.from,
      domain: {
        name: this.config.evmNetwork.eip712Name,
        version: this.config.evmNetwork.eip712Version,
        chainId: this.config.evmNetwork.chainId,
        verifyingContract: this.config.evmNetwork.usdcAddress
      },
      types: EIP3009_TYPES,
      primaryType: "TransferWithAuthorization",
      message: {
        from: auth.from,
        to: auth.to,
        value: valueBig,
        validAfter: validAfterBig,
        validBefore: validBeforeBig,
        nonce: auth.nonce
      },
      signature
    });

    if (!sigValid) {
      return { valid: false, reason: "Invalid EIP-712 TransferWithAuthorization signature" };
    }

    if (this.config.settlementMode !== "verify_only") {
      try {
        const [alreadyUsedOnChain, balance] = await this.rpcPool.withBase(async (client) => {
          return Promise.all([
            client.readContract({
              address: this.config.evmNetwork.usdcAddress,
              abi: USDC_EIP3009_ABI,
              functionName: "authorizationState",
              args: [auth.from, auth.nonce]
            }),
            client.readContract({
              address: this.config.evmNetwork.usdcAddress,
              abi: USDC_EIP3009_ABI,
              functionName: "balanceOf",
              args: [auth.from]
            })
          ]);
        });

        if (alreadyUsedOnChain) {
          return {
            valid: false,
            reason: "Authorization nonce already spent on-chain",
            payer: auth.from,
            nonceKey
          };
        }
        if (balance < valueBig) {
          return {
            valid: false,
            reason: `Insufficient USDC balance on Base for ${auth.from}`,
            payer: auth.from
          };
        }
      } catch (err) {
        return {
          valid: false,
          reason: `On-chain Base verification error: ${err instanceof Error ? err.message : String(err)}`
        };
      }
    }

    return {
      valid: true,
      payer: auth.from,
      network: payment.network,
      amountMicro: Number(valueBig),
      nonceKey
    };
  }

  private async verifySolanaPayment(
    payment: SolanaExactPaymentPayload,
    requiredAmountMicro: number
  ): Promise<VerificationResult> {
    const rawTx = payment.payload?.transaction;
    if (!rawTx) {
      return { valid: false, reason: "Missing Solana serialized transaction" };
    }

    let merchantOwner: PublicKey;
    let usdcMint: PublicKey;
    try {
      merchantOwner = new PublicKey(this.config.merchantSolanaAddress);
      usdcMint = new PublicKey(this.config.solanaNetwork.usdcMint);
    } catch {
      return { valid: false, reason: "Invalid merchant Solana configuration" };
    }

    const expectedMerchantAta = PublicKey.findProgramAddressSync(
      [merchantOwner.toBuffer(), new PublicKey(SOLANA_TOKEN_PROGRAM_ID).toBuffer(), usdcMint.toBuffer()],
      SOLANA_ATA_PROGRAM_ID
    )[0];

    try {
      const txBuffer = Buffer.from(rawTx, "base64");
      let accountKeys: PublicKey[] = [];
      let instructions: Array<{ programId: PublicKey; data: Uint8Array; keys: PublicKey[] }> = [];
      let txSignatureKey = "";

      try {
        const legacyTx = Transaction.from(txBuffer);
        const msg = legacyTx.compileMessage();
        accountKeys = msg.accountKeys;
        instructions = legacyTx.instructions.map((ix) => ({
          programId: ix.programId,
          data: ix.data,
          keys: ix.keys.map((k) => k.pubkey)
        }));
        txSignatureKey = `sol:${Buffer.from(legacyTx.serializeMessage()).toString("base64").slice(0, 48)}`;
      } catch {
        const vTx = VersionedTransaction.deserialize(txBuffer);
        const staticKeys = vTx.message.staticAccountKeys;
        accountKeys = staticKeys;
        instructions = vTx.message.compiledInstructions.map((ix) => ({
          programId: staticKeys[ix.programIdIndex],
          data: ix.data,
          keys: ix.accountKeyIndexes.map((idx) => staticKeys[idx])
        }));
        txSignatureKey = `sol:${Buffer.from(vTx.message.serialize()).toString("base64").slice(0, 48)}`;
      }

      if (this.ledger.isNonceUsed(txSignatureKey)) {
        return { valid: false, reason: "Solana transaction already settled (replay blocked)", nonceKey: txSignatureKey };
      }

      // Жёсткий белый список программ, чтобы исключить произвольные инструкции за счёт газа релейера
      for (const ix of instructions) {
        if (!SOLANA_ALLOWED_PROGRAM_IDS.has(ix.programId.toBase58())) {
          return {
            valid: false,
            reason: `Disallowed Solana program in x402 transaction: ${ix.programId.toBase58()}`
          };
        }
      }

      // Ищем инструкцию SPL Token Transfer (opcode 3) или TransferChecked (opcode 12) на ATA получателя
      let transferAmount = 0n;
      let matched = false;

      for (const ix of instructions) {
        if (ix.programId.toBase58() !== SOLANA_TOKEN_PROGRAM_ID) continue;
        const opcode = ix.data[0];
        if (opcode === 3 && ix.data.length >= 9 && ix.keys.length >= 3) {
          const dest = ix.keys[1];
          if (dest.equals(expectedMerchantAta)) {
            transferAmount = Buffer.from(ix.data).readBigUInt64LE(1);
            matched = true;
          }
        } else if (opcode === 12 && ix.data.length >= 10 && ix.keys.length >= 4) {
          const mint = ix.keys[1];
          const dest = ix.keys[2];
          const decimals = ix.data[9];
          if (mint.equals(usdcMint) && dest.equals(expectedMerchantAta) && decimals === 6) {
            transferAmount = Buffer.from(ix.data).readBigUInt64LE(1);
            matched = true;
          }
        }
      }

      if (!matched) {
        return {
          valid: false,
          reason: `No valid USDC transfer to merchant ATA (${expectedMerchantAta.toBase58()}) found`
        };
      }

      if (transferAmount < BigInt(requiredAmountMicro)) {
        return {
          valid: false,
          reason: `Insufficient Solana USDC amount: expected >= ${requiredAmountMicro}, got ${transferAmount}`
        };
      }

      const payer = accountKeys[0]?.toBase58() ?? "solana-payer";
      return {
        valid: true,
        payer,
        network: payment.network,
        amountMicro: Number(transferAmount),
        nonceKey: txSignatureKey
      };
    } catch (err) {
      return {
        valid: false,
        reason: `Malformed Solana transaction: ${err instanceof Error ? err.message : String(err)}`
      };
    }
  }

  /**
   * Делегирует ончейн-расчёт бесплатному публичному узлу PayAI (до 1 000 tx/мес без газа).
   */
  private async settleViaPayAi(
    payment: X402PaymentPayload,
    requirement: X402PaymentRequirement
  ): Promise<{ success: boolean; txHash?: string; reason?: string }> {
    try {
      const body = {
        x402Version: 2,
        paymentPayload: {
          x402Version: 2,
          accepted: payment.accepted ?? requirement,
          payload: payment.payload,
          resource: payment.resource ?? {
            url: requirement.resource ?? this.config.publicUrl,
            description: requirement.description ?? "AgentGuard x402 API",
            mimeType: requirement.mimeType ?? "application/json"
          },
          extensions: payment.extensions ?? {}
        },
        paymentRequirements: requirement
      };

      const res = await fetch(`${this.config.publicFacilitatorUrl}/settle`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(25_000)
      });

      const json = (await res.json()) as {
        success?: boolean;
        transaction?: string;
        errorReason?: string;
        error?: string;
        message?: string;
      };

      if (!res.ok || !json.success) {
        return {
          success: false,
          reason:
            json.errorReason ||
            json.error ||
            json.message ||
            `PayAI facilitator returned HTTP ${res.status}`
        };
      }

      return { success: true, txHash: json.transaction };
    } catch (err) {
      return {
        success: false,
        reason: `PayAI network error: ${err instanceof Error ? err.message : String(err)}`
      };
    }
  }

  /**
   * Проверяет и рассчитывает платёж (payai_free — через бесплатный газовый спонсор PayAI,
   * mainnet_live — через свой релейер на VPS, verify_only — криптографическая проверка без газа).
   */
  public async verifyAndSettle(
    payment: X402PaymentPayload,
    requiredAmountMicro: number,
    policy?: RoutePricingPolicy
  ): Promise<SettlementResult> {
    const verified = await this.verifyPayment(payment, requiredAmountMicro);
    if (!verified.valid) {
      return {
        ...verified,
        settled: false,
        settlementMode: this.config.settlementMode
      };
    }

    if (this.config.settlementMode === "verify_only") {
      return {
        ...verified,
        settled: true,
        settlementMode: "verify_only",
        txHash: `verify-only:${verified.nonceKey?.slice(-16) ?? "ok"}`
      };
    }

    const effectivePolicy: RoutePricingPolicy = policy ?? {
      resourceId: "/v1/defi-guard/audit",
      description: "AgentGuard DeFi Pre-Trade Audit",
      amountMicro: requiredAmountMicro
    };

    if (payment.network === this.config.evmNetwork.caip2) {
      if (this.shouldUsePayAi("evm")) {
        const payAiRes = await this.settleViaPayAi(payment, this.buildBaseRequirement(effectivePolicy));
        if (!payAiRes.success) {
          return {
            valid: false,
            settled: false,
            settlementMode: "payai_free",
            payer: verified.payer,
            reason: payAiRes.reason ?? "PayAI EVM settlement rejected"
          };
        }
        return {
          ...verified,
          settled: true,
          settlementMode: "payai_free",
          txHash: payAiRes.txHash
        };
      }

      if (!this.evmAccount) {
        return {
          valid: false,
          settled: false,
          settlementMode: "mainnet_live",
          reason: "RELAYER_EVM_PRIVATE_KEY is not configured on server for mainnet_live settlement"
        };
      }

      const evmPayload = payment as EvmExactPaymentPayload;
      const auth = evmPayload.payload.authorization;
      const sig = parseSignature(evmPayload.payload.signature);
      const vVal = Number(sig.v ?? (sig.yParity === 0 ? 27 : 28));

      try {
        const txHash = await this.rpcPool.withBase(async (_client, rpcUrl) => {
          const walletClient = createWalletClient({
            account: this.evmAccount!,
            chain: this.config.useTestnet ? baseSepolia : base,
            transport: http(rpcUrl, { timeout: 15_000 })
          });

          const hash = await walletClient.writeContract({
            address: this.config.evmNetwork.usdcAddress,
            abi: USDC_EIP3009_ABI,
            functionName: "transferWithAuthorization",
            args: [
              auth.from,
              auth.to,
              BigInt(auth.value),
              BigInt(auth.validAfter),
              BigInt(auth.validBefore),
              auth.nonce,
              vVal,
              sig.r,
              sig.s
            ]
          });
          return hash;
        });

        await this.rpcPool.withBase((client) =>
          client.waitForTransactionReceipt({ hash: txHash, timeout: 25_000 })
        );

        // Фоновая проверка остатка газа после расчёта
        void this.getRelayerGasStatus(true);

        return {
          ...verified,
          settled: true,
          settlementMode: "mainnet_live",
          txHash
        };
      } catch (err) {
        return {
          valid: false,
          settled: false,
          settlementMode: "mainnet_live",
          payer: verified.payer,
          reason: `Base settlement failed: ${err instanceof Error ? err.message : String(err)}`
        };
      }
    }

    if (payment.network === this.config.solanaNetwork.caip2) {
      if (this.shouldUsePayAi("solana")) {
        const payAiRes = await this.settleViaPayAi(payment, this.buildSolanaRequirement(effectivePolicy));
        if (!payAiRes.success) {
          return {
            valid: false,
            settled: false,
            settlementMode: "payai_free",
            payer: verified.payer,
            reason: payAiRes.reason ?? "PayAI Solana settlement rejected"
          };
        }
        return {
          ...verified,
          settled: true,
          settlementMode: "payai_free",
          txHash: payAiRes.txHash
        };
      }

      const solPayload = payment as SolanaExactPaymentPayload;
      try {
        const rawBytes = Buffer.from(solPayload.payload.transaction, "base64");
        let signedBytes: Uint8Array = rawBytes;

        if (this.solanaKeypair) {
          try {
            const tx = Transaction.from(rawBytes);
            if (tx.feePayer?.equals(this.solanaKeypair.publicKey)) {
              tx.partialSign(this.solanaKeypair);
            }
            signedBytes = tx.serialize();
          } catch {
            const vTx = VersionedTransaction.deserialize(rawBytes);
            const feePayerKey = vTx.message.staticAccountKeys[0];
            if (feePayerKey?.equals(this.solanaKeypair.publicKey)) {
              vTx.sign([this.solanaKeypair]);
            }
            signedBytes = vTx.serialize();
          }
        }

        const sig = await this.rpcPool.withSolana(async (conn) => {
          const txid = await conn.sendRawTransaction(signedBytes, {
            skipPreflight: false,
            maxRetries: 3
          });
          await conn.confirmTransaction(txid, "confirmed");
          return txid;
        });

        void this.getRelayerGasStatus(true);

        return {
          ...verified,
          settled: true,
          settlementMode: "mainnet_live",
          txHash: sig
        };
      } catch (err) {
        return {
          valid: false,
          settled: false,
          settlementMode: "mainnet_live",
          payer: verified.payer,
          reason: `Solana settlement failed: ${err instanceof Error ? err.message : String(err)}`
        };
      }
    }

    return {
      valid: false,
      settled: false,
      settlementMode: this.config.settlementMode,
      reason: "Unsupported network during settlement"
    };
  }

  /**
   * Проверяет баланс нативных монет для оплаты газа на кошельках релейера Base и Solana.
   */
  public async getRelayerGasStatus(alertIfLow = false): Promise<RelayerGasStatus> {
    const result: RelayerGasStatus = {
      evm: { configured: Boolean(this.evmAccount), lowGas: false },
      solana: { configured: Boolean(this.solanaKeypair), lowGas: false }
    };

    if (this.evmAccount) {
      result.evm.address = this.evmAccount.address;
      try {
        const balWei = await this.rpcPool.withBase((c) =>
          c.getBalance({ address: this.evmAccount!.address })
        );
        const balEthNum = Number(formatEther(balWei));
        result.evm.balanceEth = balEthNum.toFixed(6);
        result.evm.lowGas = balEthNum < this.config.gasAlertThresholds.eth;
        if (alertIfLow && result.evm.lowGas) {
          void this.telegram.notifyLowGas("Base (ETH)", `${result.evm.balanceEth} ETH`);
        }
      } catch {
        result.evm.balanceEth = "ошибка RPC";
      }
    }

    if (this.solanaKeypair) {
      result.solana.address = this.solanaKeypair.publicKey.toBase58();
      try {
        const lamports = await this.rpcPool.withSolana((c) =>
          c.getBalance(this.solanaKeypair!.publicKey)
        );
        const solNum = lamports / 1_000_000_000;
        result.solana.balanceSol = solNum.toFixed(6);
        result.solana.lowGas = solNum < this.config.gasAlertThresholds.sol;
        if (alertIfLow && result.solana.lowGas) {
          void this.telegram.notifyLowGas("Solana (SOL)", `${result.solana.balanceSol} SOL`);
        }
      } catch {
        result.solana.balanceSol = "ошибка RPC";
      }
    }

    return result;
  }
}
