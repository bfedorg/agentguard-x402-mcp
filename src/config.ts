import "dotenv/config";
import { z } from "zod";

/**
 * Константы контрактов USDC и идентификаторов сетей (CAIP-2) для протокола x402.
 */
export const CHAIN_CONSTANTS = {
  baseMainnet: {
    caip2: "eip155:8453",
    chainId: 8453,
    usdcAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" as const,
    eip712Name: "USD Coin",
    eip712Version: "2",
    defaultRpcs: [
      "https://mainnet.base.org",
      "https://base-rpc.publicnode.com",
      "https://base.drpc.org"
    ]
  },
  baseSepolia: {
    caip2: "eip155:84532",
    chainId: 84532,
    usdcAddress: "0x036CbD53842c5426634e7929541eC2318f3dCF7e" as const,
    eip712Name: "USDC",
    eip712Version: "2",
    defaultRpcs: [
      "https://sepolia.base.org",
      "https://base-sepolia-rpc.publicnode.com"
    ]
  },
  solanaMainnet: {
    caip2: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    usdcMint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    defaultRpcs: [
      "https://api.mainnet-beta.solana.com",
      "https://solana-rpc.publicnode.com"
    ]
  }
} as const;

const envSchema = z.object({
  PORT: z.coerce.number().int().nonnegative().default(3402),
  PUBLIC_URL: z.string().url().default("http://localhost:3402"),
  X402_SETTLEMENT_MODE: z.enum(["payai_free", "mainnet_live", "verify_only"]).default("payai_free"),
  PUBLIC_FACILITATOR_URL: z.string().url().default("https://facilitator.payai.network"),
  USE_TESTNET: z
    .string()
    .optional()
    .transform((v) => v === "true"),
  MERCHANT_EVM_ADDRESS: z
    .string()
    .regex(/^0x[a-fA-F0-9]{40}$/)
    .default("0x0000000000000000000000000000000000000000"),
  MERCHANT_SOLANA_ADDRESS: z
    .string()
    .min(32)
    .max(44)
    .default("11111111111111111111111111111111"),
  RELAYER_EVM_PRIVATE_KEY: z.string().optional().default(""),
  RELAYER_SOLANA_PRIVATE_KEY: z.string().optional().default(""),
  ADMIN_TOKEN: z.string().min(4).default("dev-admin-token"),
  DOMAIN: z.string().default("localhost"),
  PRICE_DEEP_AUDIT_MICRO: z.coerce.number().int().positive().default(15000),
  PRICE_BATCH_SCAN_MICRO: z.coerce.number().int().positive().default(50000),
  PRICE_WALLET_PROFILE_MICRO: z.coerce.number().int().positive().default(10000),
  PRICE_APPROVALS_AUDIT_MICRO: z.coerce.number().int().positive().default(20000),
  PRICE_WEB_EXTRACT_MICRO: z.coerce.number().int().positive().default(5000),
  PRICE_DOMAIN_AUDIT_MICRO: z.coerce.number().int().positive().default(12000),
  FREE_PING_DAILY_LIMIT: z.coerce.number().int().positive().default(5),
  MIN_GAS_ALERT_ETH: z.coerce.number().nonnegative().default(0.0002),
  MIN_GAS_ALERT_SOL: z.coerce.number().nonnegative().default(0.005),
  TELEGRAM_BOT_TOKEN: z.string().optional().default(""),
  TELEGRAM_CHAT_ID: z.string().optional().default(""),
  BASE_RPC_URLS: z.string().optional().default(""),
  SOLANA_RPC_URLS: z.string().optional().default(""),
  LEDGER_PATH: z.string().default("./data/ledger.json")
});

export interface AppConfig {
  port: number;
  publicUrl: string;
  settlementMode: "payai_free" | "mainnet_live" | "verify_only";
  publicFacilitatorUrl: string;
  useTestnet: boolean;
  merchantEvmAddress: `0x${string}`;
  merchantSolanaAddress: string;
  relayerEvmPrivateKey: string;
  relayerSolanaPrivateKey: string;
  adminToken: string;
  domain: string;
  prices: {
    deepAuditMicro: number;
    batchScanMicro: number;
    walletProfileMicro: number;
    approvalsAuditMicro: number;
    webExtractMicro: number;
    domainAuditMicro: number;
  };
  freePingDailyLimit: number;
  gasAlertThresholds: {
    eth: number;
    sol: number;
  };
  telegram: {
    botToken: string;
    chatId: string;
  };
  baseRpcs: string[];
  solanaRpcs: string[];
  ledgerPath: string;
  evmNetwork: typeof CHAIN_CONSTANTS.baseMainnet | typeof CHAIN_CONSTANTS.baseSepolia;
  solanaNetwork: typeof CHAIN_CONSTANTS.solanaMainnet;
}

/**
 * Разбирает строку со списком RPC-URL через запятую или возвращает резервный список.
 */
function parseRpcList(raw: string, fallback: readonly string[]): string[] {
  const custom = raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.startsWith("http://") || s.startsWith("https://"));
  return custom.length > 0 ? custom : [...fallback];
}

/**
 * Загружает и валидирует конфигурацию приложения из переменных окружения.
 */
export function loadConfig(overrides?: Partial<Record<string, string>>): AppConfig {
  const effectivePublicUrl =
    overrides?.PUBLIC_URL ??
    process.env.PUBLIC_URL ??
    process.env.RENDER_EXTERNAL_URL;

  const parsed = envSchema.parse({
    ...process.env,
    ...(effectivePublicUrl ? { PUBLIC_URL: effectivePublicUrl } : {}),
    ...overrides
  });

  const evmNetwork = parsed.USE_TESTNET
    ? CHAIN_CONSTANTS.baseSepolia
    : CHAIN_CONSTANTS.baseMainnet;

  return {
    port: parsed.PORT,
    publicUrl: parsed.PUBLIC_URL.replace(/\/+$/, ""),
    settlementMode: parsed.X402_SETTLEMENT_MODE,
    publicFacilitatorUrl: parsed.PUBLIC_FACILITATOR_URL.replace(/\/+$/, ""),
    useTestnet: parsed.USE_TESTNET,
    merchantEvmAddress: parsed.MERCHANT_EVM_ADDRESS as `0x${string}`,
    merchantSolanaAddress: parsed.MERCHANT_SOLANA_ADDRESS,
    relayerEvmPrivateKey: parsed.RELAYER_EVM_PRIVATE_KEY.trim(),
    relayerSolanaPrivateKey: parsed.RELAYER_SOLANA_PRIVATE_KEY.trim(),
    adminToken: parsed.ADMIN_TOKEN,
    domain: parsed.DOMAIN,
    prices: {
      deepAuditMicro: parsed.PRICE_DEEP_AUDIT_MICRO,
      batchScanMicro: parsed.PRICE_BATCH_SCAN_MICRO,
      walletProfileMicro: parsed.PRICE_WALLET_PROFILE_MICRO,
      approvalsAuditMicro: parsed.PRICE_APPROVALS_AUDIT_MICRO,
      webExtractMicro: parsed.PRICE_WEB_EXTRACT_MICRO,
      domainAuditMicro: parsed.PRICE_DOMAIN_AUDIT_MICRO
    },
    freePingDailyLimit: parsed.FREE_PING_DAILY_LIMIT,
    gasAlertThresholds: {
      eth: parsed.MIN_GAS_ALERT_ETH,
      sol: parsed.MIN_GAS_ALERT_SOL
    },
    telegram: {
      botToken: parsed.TELEGRAM_BOT_TOKEN.trim(),
      chatId: parsed.TELEGRAM_CHAT_ID.trim()
    },
    baseRpcs: parseRpcList(parsed.BASE_RPC_URLS, evmNetwork.defaultRpcs),
    solanaRpcs: parseRpcList(parsed.SOLANA_RPC_URLS, CHAIN_CONSTANTS.solanaMainnet.defaultRpcs),
    ledgerPath: parsed.LEDGER_PATH,
    evmNetwork,
    solanaNetwork: CHAIN_CONSTANTS.solanaMainnet
  };
}
