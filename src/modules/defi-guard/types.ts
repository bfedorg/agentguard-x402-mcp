export type SupportedChain = "base" | "solana";

export type RiskSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type SecurityVerdict = "ALLOW" | "WARN" | "BLOCK";

export interface RiskFlag {
  code: string;
  severity: RiskSeverity;
  title: string;
  detail: string;
  scorePenalty: number;
}

export interface LiquidityPoolSummary {
  dexId: string;
  pairAddress: string;
  quoteSymbol: string;
  liquidityUsd: number;
  volume24hUsd: number;
  priceUsd?: number;
  buys24h?: number;
  sells24h?: number;
}

export interface TokenAuditReport {
  chain: SupportedChain;
  tokenAddress: string;
  symbol: string;
  name: string;
  decimals: number | null;
  verdict: SecurityVerdict;
  riskScore: number; // 0 = максимально безопасно, 100 = критический скам/honeypot
  tradeAmountUsd: number;
  estimatedPriceImpactPct: number | null;
  maxSafeTradeUsd: number;
  onChain: {
    contractVerifiedOrStandard: boolean;
    isProxy: boolean;
    ownerRenouncedOrZero: boolean | null;
    mintableOrActiveMintAuth: boolean | null;
    freezableOrBlacklist: boolean | null;
    honeypotDetected: boolean | null;
    buyTaxPct: number | null;
    sellTaxPct: number | null;
    top1HolderPct: number | null;
    top5HoldersPct: number | null;
    top10HoldersPct: number | null;
    detectedBytecodeSelectors?: string[];
  };
  market: {
    priceUsd: number | null;
    totalLiquidityUsd: number;
    volume24hUsd: number;
    fdvUsd: number | null;
    topPools: LiquidityPoolSummary[];
  };
  flags: RiskFlag[];
  llmSummary: string;
  sourcesUsed: string[];
  scannedAt: string;
}

export interface QuickPingReport {
  chain: SupportedChain;
  tokenAddress: string;
  symbol: string;
  name: string;
  priceUsd: number | null;
  totalLiquidityUsd: number;
  quickStatus: "OK" | "CAUTION" | "DANGER";
  headline: string;
  upgradeHint: string;
  scannedAt: string;
}
