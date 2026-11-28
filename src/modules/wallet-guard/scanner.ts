import { PublicKey } from "@solana/web3.js";
import { formatEther, formatUnits, isAddress, type Address } from "viem";
import type { RpcPool } from "../../core/rpc/pool.js";
import type { RiskFlag, SupportedChain } from "../defi-guard/types.js";

export type WalletVerdict = "SAFE" | "CAUTION" | "HIGH_RISK";
export type WhaleTier = "SHRIMP" | "DOLPHIN" | "SHARK" | "WHALE";

export interface WalletApprovalItem {
  tokenSymbol: string;
  tokenAddress: string;
  spenderName: string;
  spenderAddress: string;
  allowanceFormatted: string;
  isUnlimited: boolean;
}

export interface WalletAuditReport {
  chain: SupportedChain;
  walletAddress: string;
  isSmartContract: boolean;
  verdict: WalletVerdict;
  riskScore: number;
  whaleTier: WhaleTier;
  estimatedPortfolioUsd: number;
  nativeSymbol: "ETH" | "SOL";
  nativeBalance: number;
  usdcBalance: number;
  txCountOrRecentSignatures: number;
  recentFailureRatePct?: number;
  securityChecks: {
    source: string;
    sanctioned: boolean | null;
    phishing: boolean | null;
    honeypotRelated: boolean | null;
    stealingAttack: boolean | null;
    cybercrime: boolean | null;
    moneyLaundering: boolean | null;
    mixerUsage: boolean | null;
    blacklistDoubt: boolean | null;
  };
  unlimitedApprovalsCount: number;
  approvals: WalletApprovalItem[];
  flags: RiskFlag[];
  llmSummary: string;
  sourcesUsed: string[];
  scannedAt: string;
}

export interface QuickWalletPingReport {
  chain: SupportedChain;
  walletAddress: string;
  isSmartContract: boolean;
  whaleTier: WhaleTier;
  nativeSymbol: "ETH" | "SOL";
  nativeBalance: number;
  usdcBalance: number;
  estimatedPortfolioUsd: number;
  quickStatus: "OK" | "CAUTION" | "DANGER";
  headline: string;
  upgradeHint: string;
  scannedAt: string;
}

const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" as const;
const WETH_BASE = "0x4200000000000000000000000000000000000006" as const;
const SOLANA_USDC_MINT = new PublicKey("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");

const UNLIMITED_ALLOWANCE_THRESHOLD = 2n ** 128n;

const BASE_ROUTERS = [
  { name: "Uniswap Permit2", address: "0x000000000022D473030F116dDEE9F6B43aC78BA3" },
  { name: "Uniswap Universal Router", address: "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD" },
  { name: "Aerodrome Router", address: "0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43" },
  { name: "1inch Router v6", address: "0x111111125421cA6dc452d289314280a0f8842A65" },
  { name: "0x Exchange Proxy", address: "0xDef1C0ded9bec7F1a1670819833240f027b25EfF" }
] as const;

const ERC20_READ_ABI = [
  {
    name: "balanceOf",
    type: "function",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "uint256" }]
  },
  {
    name: "allowance",
    type: "function",
    stateMutability: "view",
    inputs: [
      { name: "owner", type: "address" },
      { name: "spender", type: "address" }
    ],
    outputs: [{ name: "", type: "uint256" }]
  }
] as const;

function classifyWhaleTier(portfolioUsd: number): WhaleTier {
  if (portfolioUsd >= 250_000) return "WHALE";
  if (portfolioUsd >= 25_000) return "SHARK";
  if (portfolioUsd >= 1_000) return "DOLPHIN";
  return "SHRIMP";
}

function verdictFromScore(score: number, hasCritical: boolean): WalletVerdict {
  if (hasCritical || score >= 60) return "HIGH_RISK";
  if (score >= 25) return "CAUTION";
  return "SAFE";
}

function isGoPlusFlagActive(value: unknown): boolean | null {
  if (value === "1" || value === 1 || value === true) return true;
  if (value === "0" || value === 0 || value === false) return false;
  return null;
}

async function fetchGoPlusBaseAddressSecurity(walletAddress: string): Promise<Record<string, unknown> | null> {
  try {
    const res = await fetch(
      `https://api.gopluslabs.io/api/v1/address_security/${encodeURIComponent(walletAddress)}?chain_id=8453`,
      { signal: AbortSignal.timeout(6_000) }
    );
    if (!res.ok) return null;
    const json = (await res.json()) as { code?: number; result?: Record<string, unknown> | null };
    if (json.code !== 1 || !json.result) return null;
    return json.result;
  } catch {
    return null;
  }
}

/**
 * Преобразует полный аудит кошелька в облегчённый бесплатный ответ quick_wallet_ping.
 */
export function toQuickWalletPing(report: WalletAuditReport): QuickWalletPingReport {
  let quickStatus: QuickWalletPingReport["quickStatus"] = "OK";
  if (report.verdict === "HIGH_RISK") quickStatus = "DANGER";
  else if (report.verdict === "CAUTION") quickStatus = "CAUTION";

  return {
    chain: report.chain,
    walletAddress: report.walletAddress,
    isSmartContract: report.isSmartContract,
    whaleTier: report.whaleTier,
    nativeSymbol: report.nativeSymbol,
    nativeBalance: report.nativeBalance,
    usdcBalance: report.usdcBalance,
    estimatedPortfolioUsd: report.estimatedPortfolioUsd,
    quickStatus,
    headline: `${report.chain.toUpperCase()} ${report.whaleTier} wallet: ~$${report.estimatedPortfolioUsd.toLocaleString("en-US")} (${report.usdcBalance.toFixed(2)} USDC + ${report.nativeBalance.toFixed(4)} ${report.nativeSymbol}), status ${quickStatus}`,
    upgradeHint:
      "Call counterparty_wallet_profile ($0.010 USDC via x402) for sanctions/phishing checks or wallet_approvals_audit ($0.020 USDC) for unlimited DEX allowance scan.",
    scannedAt: report.scannedAt
  };
}

/**
 * Сканирует кошелёк контрагента в сети Base: балансы ETH/USDC, активность, угрозы GoPlus и опасные апрувы DEX.
 */
export async function scanBaseWallet(
  rpcPool: RpcPool,
  walletAddress: string,
  options: { quickMode?: boolean; includeApprovals?: boolean } = {}
): Promise<WalletAuditReport> {
  const cleaned = walletAddress.trim();
  if (!isAddress(cleaned)) {
    throw new Error(`Invalid Base EVM wallet address: ${walletAddress}`);
  }
  const address = cleaned as Address;
  const quickMode = options.quickMode ?? false;
  const includeApprovals = options.includeApprovals ?? false;

  const sourcesUsed = ["Base RPC"];
  const flags: RiskFlag[] = [];
  const approvals: WalletApprovalItem[] = [];

  const [rpcData, goPlusResult] = await Promise.all([
    rpcPool.withBase(async (client) => {
      const [ethWei, usdcRaw, txCount, bytecode] = await Promise.all([
        client.getBalance({ address }),
        client.readContract({
          address: USDC_BASE,
          abi: ERC20_READ_ABI,
          functionName: "balanceOf",
          args: [address]
        }),
        client.getTransactionCount({ address }),
        client.getCode({ address })
      ]);

      let rawAllowances: Array<{
        tokenSymbol: string;
        tokenAddress: Address;
        decimals: number;
        spenderName: string;
        spenderAddress: Address;
        value: bigint;
      }> = [];

      if (includeApprovals) {
        const tokens = [
          { symbol: "USDC", address: USDC_BASE, decimals: 6 },
          { symbol: "WETH", address: WETH_BASE, decimals: 18 }
        ] as const;

        const queries = tokens.flatMap((token) =>
          BASE_ROUTERS.map(async (router) => {
            const value = await client.readContract({
              address: token.address,
              abi: ERC20_READ_ABI,
              functionName: "allowance",
              args: [address, router.address]
            });
            return {
              tokenSymbol: token.symbol,
              tokenAddress: token.address,
              decimals: token.decimals,
              spenderName: router.name,
              spenderAddress: router.address,
              value
            };
          })
        );
        rawAllowances = await Promise.all(queries);
      }

      return { ethWei, usdcRaw, txCount, bytecode, rawAllowances };
    }),
    quickMode ? Promise.resolve(null) : fetchGoPlusBaseAddressSecurity(address)
  ]);

  const isSmartContract = Boolean(rpcData.bytecode && rpcData.bytecode !== "0x");
  const nativeBalance = Number(Number(formatEther(rpcData.ethWei)).toFixed(6));
  const usdcBalance = Number(Number(formatUnits(rpcData.usdcRaw, 6)).toFixed(2));
  const estimatedPortfolioUsd = Number((usdcBalance + nativeBalance * 2500).toFixed(2));
  const whaleTier = classifyWhaleTier(estimatedPortfolioUsd);

  const securityChecks: WalletAuditReport["securityChecks"] = {
    source: goPlusResult ? "GoPlus Address Security (Base 8453)" : "Base RPC only",
    sanctioned: goPlusResult ? isGoPlusFlagActive(goPlusResult.sanctioned) : null,
    phishing: goPlusResult ? isGoPlusFlagActive(goPlusResult.phishing_activities) : null,
    honeypotRelated: goPlusResult ? isGoPlusFlagActive(goPlusResult.honeypot_related_address) : null,
    stealingAttack: goPlusResult ? isGoPlusFlagActive(goPlusResult.stealing_attack) : null,
    cybercrime: goPlusResult ? isGoPlusFlagActive(goPlusResult.cybercrime) : null,
    moneyLaundering: goPlusResult ? isGoPlusFlagActive(goPlusResult.money_laundering) : null,
    mixerUsage: goPlusResult ? isGoPlusFlagActive(goPlusResult.mixer) : null,
    blacklistDoubt: goPlusResult ? isGoPlusFlagActive(goPlusResult.blacklist_doubt) : null
  };

  let riskScore = 0;
  let hasCritical = false;

  if (goPlusResult) {
    sourcesUsed.push("GoPlus Address Security");
    const threatChecks: Array<{
      active: boolean | null;
      code: string;
      severity: RiskFlag["severity"];
      title: string;
      detail: string;
      penalty: number;
    }> = [
      {
        active: securityChecks.sanctioned,
        code: "SANCTIONED_ADDRESS",
        severity: "CRITICAL",
        title: "Sanctioned wallet address",
        detail: "Address appears on regulatory sanctions watchlists.",
        penalty: 100
      },
      {
        active: securityChecks.stealingAttack,
        code: "STEALING_ATTACK_ACTOR",
        severity: "CRITICAL",
        title: "Linked to theft / drainer attack",
        detail: "Address is flagged for stealing funds or wallet drainer activity.",
        penalty: 90
      },
      {
        active: securityChecks.phishing,
        code: "PHISHING_ACTIVITIES",
        severity: "CRITICAL",
        title: "Flagged for phishing",
        detail: "Address is associated with known phishing campaigns.",
        penalty: 85
      },
      {
        active: securityChecks.honeypotRelated,
        code: "HONEYPOT_DEPLOYER_OR_RELATED",
        severity: "HIGH",
        title: "Honeypot-related address",
        detail: "Address is linked to creating or operating honeypot tokens.",
        penalty: 70
      },
      {
        active: securityChecks.cybercrime,
        code: "CYBERCRIME_FLAG",
        severity: "HIGH",
        title: "Cybercrime intelligence flag",
        detail: "Address is linked to reported on-chain cybercrime.",
        penalty: 70
      },
      {
        active: securityChecks.moneyLaundering,
        code: "AML_HIGH_RISK",
        severity: "HIGH",
        title: "Money laundering association",
        detail: "Address is flagged for illicit fund laundering flows.",
        penalty: 60
      },
      {
        active: securityChecks.blacklistDoubt,
        code: "BLACKLIST_DOUBT",
        severity: "MEDIUM",
        title: "Suspicious blacklist report",
        detail: "Address appears in community suspicious-address reports.",
        penalty: 30
      },
      {
        active: securityChecks.mixerUsage,
        code: "MIXER_INTERACTION",
        severity: "MEDIUM",
        title: "Crypto mixer exposure",
        detail: "Address has interacted with mixing/obfuscation contracts.",
        penalty: 25
      }
    ];

    let anyThreat = false;
    for (const check of threatChecks) {
      if (check.active) {
        anyThreat = true;
        if (check.severity === "CRITICAL") hasCritical = true;
        riskScore += check.penalty;
        flags.push({
          code: check.code,
          severity: check.severity,
          title: check.title,
          detail: check.detail,
          scorePenalty: check.penalty
        });
      }
    }

    if (!anyThreat) {
      flags.push({
        code: "GOPLUS_CLEAN",
        severity: "INFO",
        title: "No sanctions or phishing flags in GoPlus",
        detail: "GoPlus Base address intelligence returned zero threat flags.",
        scorePenalty: 0
      });
    }
  } else if (!quickMode) {
    flags.push({
      code: "GOPLUS_UNAVAILABLE",
      severity: "INFO",
      title: "GoPlus address oracle did not respond",
      detail: "Proceeded with direct Base RPC state and allowance checks.",
      scorePenalty: 0
    });
  }

  if (rpcData.txCount === 0 && nativeBalance === 0 && usdcBalance === 0) {
    riskScore += 25;
    flags.push({
      code: "FRESH_EMPTY_WALLET",
      severity: "MEDIUM",
      title: "Brand-new wallet with zero activity",
      detail: "0 nonce, 0 ETH, and 0 USDC on Base — verify counterparty identity before settling OTC.",
      scorePenalty: 25
    });
  }

  let unlimitedApprovalsCount = 0;
  for (const item of rpcData.rawAllowances) {
    if (item.value === 0n) continue;
    const isUnlimited = item.value >= UNLIMITED_ALLOWANCE_THRESHOLD;
    if (isUnlimited) unlimitedApprovalsCount += 1;
    approvals.push({
      tokenSymbol: item.tokenSymbol,
      tokenAddress: item.tokenAddress,
      spenderName: item.spenderName,
      spenderAddress: item.spenderAddress,
      allowanceFormatted: isUnlimited
        ? "UNLIMITED"
        : Number(formatUnits(item.value, item.decimals)).toFixed(4),
      isUnlimited
    });
  }

  if (includeApprovals && unlimitedApprovalsCount > 0) {
    const penalty = Math.min(35, unlimitedApprovalsCount * 15);
    riskScore += penalty;
    flags.push({
      code: "UNLIMITED_TOKEN_APPROVALS",
      severity: unlimitedApprovalsCount >= 2 ? "HIGH" : "MEDIUM",
      title: `${unlimitedApprovalsCount} unlimited ERC-20 allowance(s) detected`,
      detail: `Active unlimited approvals found on Base DEX routers (${approvals
        .filter((a) => a.isUnlimited)
        .map((a) => `${a.tokenSymbol}->${a.spenderName}`)
        .join(", ")}). Consider revoking unused approvals.`,
      scorePenalty: penalty
    });
  }

  const clampedScore = Math.min(100, riskScore);
  const verdict = verdictFromScore(clampedScore, hasCritical);

  return {
    chain: "base",
    walletAddress: address,
    isSmartContract,
    verdict,
    riskScore: clampedScore,
    whaleTier,
    estimatedPortfolioUsd,
    nativeSymbol: "ETH",
    nativeBalance,
    usdcBalance,
    txCountOrRecentSignatures: rpcData.txCount,
    securityChecks,
    unlimitedApprovalsCount,
    approvals,
    flags,
    llmSummary: `Base wallet ${address} (${whaleTier}, ~$${estimatedPortfolioUsd.toLocaleString("en-US")}, ${rpcData.txCount} txs) scored ${clampedScore}/100 -> ${verdict}.`,
    sourcesUsed,
    scannedAt: new Date().toISOString()
  };
}

/**
 * Сканирует кошелёк в сети Solana: балансы SOL/USDC, делегированные права SPL и историю недавних сбоев.
 */
export async function scanSolanaWallet(
  rpcPool: RpcPool,
  walletAddress: string,
  options: { quickMode?: boolean; includeApprovals?: boolean } = {}
): Promise<WalletAuditReport> {
  const cleaned = walletAddress.trim();
  let pubkey: PublicKey;
  try {
    pubkey = new PublicKey(cleaned);
  } catch {
    throw new Error(`Invalid Solana wallet address: ${walletAddress}`);
  }

  const quickMode = options.quickMode ?? false;
  const includeApprovals = options.includeApprovals ?? false;
  const flags: RiskFlag[] = [];
  const approvals: WalletApprovalItem[] = [];

  const rpcData = await rpcPool.withSolana(async (conn) => {
    const [lamports, accInfo, usdcAccounts, signatures] = await Promise.all([
      conn.getBalance(pubkey),
      conn.getAccountInfo(pubkey),
      conn.getTokenAccountsByOwner(pubkey, { mint: SOLANA_USDC_MINT }),
      quickMode ? Promise.resolve([]) : conn.getSignaturesForAddress(pubkey, { limit: 10 })
    ]);
    return { lamports, accInfo, usdcAccounts, signatures };
  });

  const isSmartContract = Boolean(rpcData.accInfo?.executable);
  const nativeBalance = Number((rpcData.lamports / 1_000_000_000).toFixed(6));

  let usdcRawSum = 0n;
  let unlimitedApprovalsCount = 0;

  for (const item of rpcData.usdcAccounts.value) {
    const buf = Buffer.from(item.account.data);
    if (buf.length < 72) continue;
    const rawAmount = buf.readBigUInt64LE(64);
    usdcRawSum += rawAmount;

    if (includeApprovals && buf.length >= 129) {
      const delegateOption = buf.readUInt32LE(72);
      if (delegateOption === 1) {
        const delegateKey = new PublicKey(buf.subarray(76, 108)).toBase58();
        const delegatedAmount = buf.readBigUInt64LE(121);
        const isUnlimited =
          delegatedAmount >= UNLIMITED_ALLOWANCE_THRESHOLD ||
          (rawAmount > 0n && delegatedAmount >= rawAmount);
        if (isUnlimited) unlimitedApprovalsCount += 1;
        approvals.push({
          tokenSymbol: "USDC",
          tokenAddress: SOLANA_USDC_MINT.toBase58(),
          spenderName: "SPL Token Delegate",
          spenderAddress: delegateKey,
          allowanceFormatted: isUnlimited
            ? "UNLIMITED_OR_FULL_BALANCE"
            : (Number(delegatedAmount) / 1_000_000).toFixed(2),
          isUnlimited
        });
      }
    }
  }

  const usdcBalance = Number((Number(usdcRawSum) / 1_000_000).toFixed(2));
  const estimatedPortfolioUsd = Number((usdcBalance + nativeBalance * 150).toFixed(2));
  const whaleTier = classifyWhaleTier(estimatedPortfolioUsd);

  const txCount = rpcData.signatures.length;
  const failedTxs = rpcData.signatures.filter((s) => s.err !== null).length;
  const recentFailureRatePct =
    !quickMode && txCount > 0 ? Number(((failedTxs / txCount) * 100).toFixed(1)) : undefined;

  let riskScore = 0;
  if (!quickMode && txCount === 0 && nativeBalance === 0 && usdcBalance === 0) {
    riskScore += 25;
    flags.push({
      code: "FRESH_EMPTY_WALLET",
      severity: "MEDIUM",
      title: "Inactive empty Solana address",
      detail: "0 SOL, 0 USDC, and no recent transaction signatures found.",
      scorePenalty: 25
    });
  }

  if (recentFailureRatePct !== undefined && recentFailureRatePct >= 50) {
    riskScore += 20;
    flags.push({
      code: "HIGH_TX_FAILURE_RATE",
      severity: "LOW",
      title: "High recent Solana tx failure rate",
      detail: `${failedTxs} of last ${txCount} transactions failed (${recentFailureRatePct}%), typical of aggressive sniper/MEV bots.`,
      scorePenalty: 20
    });
  }

  if (includeApprovals && approvals.length > 0) {
    const penalty = Math.min(35, Math.max(15, unlimitedApprovalsCount * 15));
    riskScore += penalty;
    flags.push({
      code: "SPL_DELEGATE_ACTIVE",
      severity: unlimitedApprovalsCount > 0 ? "HIGH" : "MEDIUM",
      title: "Active SPL USDC token delegate detected",
      detail: `A third-party delegate can transfer USDC from ${approvals.length} token account(s).`,
      scorePenalty: penalty
    });
  }

  if (flags.length === 0) {
    flags.push({
      code: "SOLANA_WALLET_NORMAL",
      severity: "INFO",
      title: "Normal Solana wallet profile",
      detail: "Balances and recent transaction history show no anomaly flags.",
      scorePenalty: 0
    });
  }

  const clampedScore = Math.min(100, riskScore);
  const verdict = verdictFromScore(clampedScore, false);

  return {
    chain: "solana",
    walletAddress: pubkey.toBase58(),
    isSmartContract,
    verdict,
    riskScore: clampedScore,
    whaleTier,
    estimatedPortfolioUsd,
    nativeSymbol: "SOL",
    nativeBalance,
    usdcBalance,
    txCountOrRecentSignatures: txCount,
    recentFailureRatePct,
    securityChecks: {
      source: "Solana Mainnet RPC",
      sanctioned: null,
      phishing: null,
      honeypotRelated: null,
      stealingAttack: null,
      cybercrime: null,
      moneyLaundering: null,
      mixerUsage: null,
      blacklistDoubt: null
    },
    unlimitedApprovalsCount,
    approvals,
    flags,
    llmSummary: `Solana wallet ${pubkey.toBase58()} (${whaleTier}, ~$${estimatedPortfolioUsd.toLocaleString("en-US")}) scored ${clampedScore}/100 -> ${verdict}.`,
    sourcesUsed: ["Solana Mainnet RPC"],
    scannedAt: new Date().toISOString()
  };
}
