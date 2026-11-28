import { PublicKey } from "@solana/web3.js";
import type { RpcPool } from "../../core/rpc/pool.js";
import { fetchDexScreenerData, fetchGoPlusSolana } from "./externalApis.js";
import type { RiskFlag, TokenAuditReport } from "./types.js";
import { estimateAmmPriceImpactPct, evaluateVerdict } from "./verdict.js";

/** Известные канонические токены Solana (USDC, Wrapped SOL), у которых authority управляются эмитентом. */
const SOLANA_KNOWN_BLUECHIPS = new Set([
  "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", // Solana USDC
  "So11111111111111111111111111111111111111112", // Wrapped SOL
  "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB" // USDT
]);

interface ParsedMintInfo {
  decimals: number;
  mintAuthority: string | null;
  freezeAuthority: string | null;
  supplyRaw: string;
  uiSupply: number;
}

/**
 * Проводит ончейн- и рыночный аудит SPL-токена в сети Solana:
 * проверяет активные mintAuthority/freezeAuthority, концентрацию ТОП-1/5/10 держателей и ликвидность пулов.
 */
export async function scanSolanaToken(
  rpcPool: RpcPool,
  tokenAddress: string,
  tradeAmountUsd = 500,
  quickMode = false
): Promise<TokenAuditReport> {
  let mintPubkey: PublicKey;
  try {
    mintPubkey = new PublicKey(tokenAddress.trim());
  } catch {
    throw new Error(`Invalid Solana SPL mint address: ${tokenAddress}`);
  }

  const mintStr = mintPubkey.toBase58();
  const isKnownBluechip = SOLANA_KNOWN_BLUECHIPS.has(mintStr);
  const sourcesUsed: string[] = ["solana-rpc"];
  const flags: RiskFlag[] = [];

  // 1. Читаем parsed-информацию о минте напрямую через Solana RPC
  const mintInfo = await rpcPool.withSolana<ParsedMintInfo>(async (conn) => {
    const accountInfo = await conn.getParsedAccountInfo(mintPubkey, "confirmed");
    if (!accountInfo.value) {
      throw new Error(`Solana mint account not found: ${mintStr}`);
    }
    const parsedData = accountInfo.value.data as {
      parsed?: {
        type?: string;
        info?: {
          decimals?: number;
          mintAuthority?: string | null;
          freezeAuthority?: string | null;
          supply?: string;
        };
      };
    };
    const info = parsedData?.parsed?.info;
    if (!info) {
      throw new Error(`Address ${mintStr} is not a valid SPL Token Mint`);
    }
    const decimals = Number(info.decimals ?? 0);
    const supplyRaw = String(info.supply ?? "0");
    const uiSupply = Number(supplyRaw) / 10 ** decimals;
    return {
      decimals,
      mintAuthority: info.mintAuthority ?? null,
      freezeAuthority: info.freezeAuthority ?? null,
      supplyRaw,
      uiSupply
    };
  });

  // 2. В глубоком режиме дополнительно получаем ТОП-20 держателей и данные GoPlus
  const [largestHolders, dexData, goPlusData] = await Promise.all([
    quickMode
      ? Promise.resolve(null)
      : rpcPool
          .withSolana(async (conn) => {
            const resp = await conn.getTokenLargestAccounts(mintPubkey, "confirmed");
            return resp.value;
          })
          .catch(() => null),
    fetchDexScreenerData("solana", mintStr),
    quickMode ? Promise.resolve(null) : fetchGoPlusSolana(mintStr)
  ]);

  if (dexData) sourcesUsed.push("dexscreener");
  if (goPlusData) sourcesUsed.push("goplus-solana");

  let top1Pct: number | null = null;
  let top5Pct: number | null = null;
  let top10Pct: number | null = null;

  if (largestHolders && largestHolders.length > 0 && mintInfo.uiSupply > 0) {
    const pcts = largestHolders.map((h) => {
      const uiAmt = h.uiAmount ?? Number(h.amount) / 10 ** mintInfo.decimals;
      return (uiAmt / mintInfo.uiSupply) * 100;
    });
    top1Pct = Number(pcts[0].toFixed(2));
    top5Pct = Number(pcts.slice(0, 5).reduce((a, b) => a + b, 0).toFixed(2));
    top10Pct = Number(pcts.slice(0, 10).reduce((a, b) => a + b, 0).toFixed(2));
  } else if (goPlusData) {
    top1Pct = goPlusData.top1HolderPct;
    top10Pct = goPlusData.top10HoldersPct;
  }

  const activeMint = mintInfo.mintAuthority !== null;
  const activeFreeze = mintInfo.freezeAuthority !== null;

  if (!isKnownBluechip) {
    if (activeMint) {
      flags.push({
        code: "ACTIVE_MINT_AUTHORITY",
        severity: "CRITICAL",
        title: "Active Mint Authority",
        detail: `Authority ${mintInfo.mintAuthority} can mint unlimited tokens and dump the pool.`,
        scorePenalty: 70
      });
    }

    if (activeFreeze) {
      flags.push({
        code: "ACTIVE_FREEZE_AUTHORITY",
        severity: "CRITICAL",
        title: "Active Freeze Authority",
        detail: `Authority ${mintInfo.freezeAuthority} can freeze buyer token accounts (honeypot vector).`,
        scorePenalty: 85
      });
    }

    if (goPlusData?.nonTransferable) {
      flags.push({
        code: "NON_TRANSFERABLE_TOKEN",
        severity: "CRITICAL",
        title: "Token-2022 Non-Transferable Flag",
        detail: "Tokens cannot be transferred or sold after purchase.",
        scorePenalty: 95
      });
    }

    if (top10Pct !== null && top10Pct > 65) {
      flags.push({
        code: "TOP10_CONCENTRATION",
        severity: "HIGH",
        title: `High Top-10 Holder Concentration (${top10Pct}%)`,
        detail: "Top 10 accounts control over 65% of circulating supply (note: may include LP vaults).",
        scorePenalty: 25
      });
    } else if (top1Pct !== null && top1Pct > 30) {
      flags.push({
        code: "TOP1_CONCENTRATION",
        severity: "MEDIUM",
        title: `Large Top-1 Account (${top1Pct}%)`,
        detail: "Largest token account holds over 30% of supply; verify whether it is an AMM pool vault.",
        scorePenalty: 15
      });
    }
  } else {
    flags.push({
      code: "VERIFIED_SOLANA_BLUECHIP",
      severity: "INFO",
      title: "Canonical Solana Ecosystem Asset",
      detail: "Token matches verified Solana USDC/WSOL/USDT mint address.",
      scorePenalty: 0
    });
  }

  const totalLiquidityUsd = dexData?.totalLiquidityUsd ?? 0;
  const topPoolLiquidity = dexData?.topPools[0]?.liquidityUsd ?? totalLiquidityUsd;
  const priceImpact = estimateAmmPriceImpactPct(tradeAmountUsd, topPoolLiquidity);

  if (!isKnownBluechip && totalLiquidityUsd < 10_000) {
    flags.push({
      code: "THIN_LIQUIDITY",
      severity: totalLiquidityUsd < 1_500 ? "CRITICAL" : "HIGH",
      title: `Thin Solana Pool Liquidity ($${totalLiquidityUsd})`,
      detail: "Low DEX liquidity increases slippage and rug-pull risk.",
      scorePenalty: totalLiquidityUsd < 1_500 ? 65 : 28
    });
  } else if (priceImpact !== null && priceImpact > 10) {
    flags.push({
      code: "HIGH_PRICE_IMPACT",
      severity: "HIGH",
      title: `High Price Impact (${priceImpact}%)`,
      detail: `Executing $${tradeAmountUsd} creates ~${priceImpact}% pool slippage.`,
      scorePenalty: 25
    });
  }

  const { riskScore, verdict, maxSafeTradeUsd } = evaluateVerdict({
    flags,
    totalLiquidityUsd,
    tradeAmountUsd,
    estimatedPriceImpactPct: priceImpact,
    honeypotDetected: isKnownBluechip ? false : (goPlusData?.nonTransferable ?? activeFreeze)
  });

  const symbol = dexData?.symbol ?? (isKnownBluechip ? "BLUECHIP" : "SPL");
  const name = dexData?.name ?? `SPL Token ${mintStr.slice(0, 6)}`;

  const llmSummary =
    `[SOLANA] ${symbol} (${mintStr}) -> Verdict: ${verdict} (Risk ${riskScore}/100). ` +
    `MintAuth: ${activeMint ? "ACTIVE" : "revoked"}, FreezeAuth: ${activeFreeze ? "ACTIVE" : "revoked"}. ` +
    `Liquidity: $${totalLiquidityUsd.toLocaleString("en-US")}. ` +
    `Max safe single trade: $${maxSafeTradeUsd}.`;

  return {
    chain: "solana",
    tokenAddress: mintStr,
    symbol,
    name,
    decimals: mintInfo.decimals,
    verdict,
    riskScore,
    tradeAmountUsd,
    estimatedPriceImpactPct: priceImpact,
    maxSafeTradeUsd: isKnownBluechip ? Math.max(maxSafeTradeUsd, 50_000) : maxSafeTradeUsd,
    onChain: {
      contractVerifiedOrStandard: true,
      isProxy: false,
      ownerRenouncedOrZero: !activeMint && !activeFreeze,
      mintableOrActiveMintAuth: activeMint,
      freezableOrBlacklist: activeFreeze,
      honeypotDetected: isKnownBluechip ? false : Boolean(goPlusData?.nonTransferable || activeFreeze),
      buyTaxPct: 0,
      sellTaxPct: 0,
      top1HolderPct: top1Pct,
      top5HoldersPct: top5Pct,
      top10HoldersPct: top10Pct
    },
    market: {
      priceUsd: dexData?.priceUsd ?? null,
      totalLiquidityUsd,
      volume24hUsd: dexData?.volume24hUsd ?? 0,
      fdvUsd: dexData?.fdvUsd ?? null,
      topPools: dexData?.topPools ?? []
    },
    flags,
    llmSummary,
    sourcesUsed,
    scannedAt: new Date().toISOString()
  };
}
