import { isAddress, parseAbi, zeroAddress, type Hex } from "viem";
import type { RpcPool } from "../../core/rpc/pool.js";
import { fetchDexScreenerData, fetchGoPlusEvm } from "./externalApis.js";
import type { RiskFlag, TokenAuditReport } from "./types.js";
import { estimateAmmPriceImpactPct, evaluateVerdict } from "./verdict.js";

const ERC20_PROBE_ABI = parseAbi([
  "function symbol() view returns (string)",
  "function name() view returns (string)",
  "function decimals() view returns (uint8)",
  "function totalSupply() view returns (uint256)",
  "function owner() view returns (address)"
]);

/** Слот реализации прокси EIP-1967: bytes32(uint256(keccak256('eip1967.proxy.implementation')) - 1) */
const EIP1967_IMPL_SLOT: Hex =
  "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

/** Известные 4-байтовые селекторы потенциально опасных админских функций в EVM-байткоде. */
const SUSPICIOUS_SELECTORS: Array<{
  selector: string;
  label: string;
  severity: RiskFlag["severity"];
  penalty: number;
}> = [
  { selector: "40c10f19", label: "mint(address,uint256)", severity: "HIGH", penalty: 20 },
  { selector: "f9f92be4", label: "blacklist(address)", severity: "HIGH", penalty: 25 },
  { selector: "0ecb93c0", label: "addBlackList(address)", severity: "HIGH", penalty: 25 },
  { selector: "8456cb59", label: "pause()", severity: "MEDIUM", penalty: 15 },
  { selector: "69fe0e2d", label: "setFee(uint256)", severity: "MEDIUM", penalty: 12 },
  { selector: "8a8c523c", label: "enableTrading()", severity: "LOW", penalty: 5 },
  { selector: "ec28438a", label: "setMaxTxAmount(uint256)", severity: "MEDIUM", penalty: 10 }
];

/** Известные легитимные контракты Base (USDC, WETH), для которых наличие admin/mint/blacklist ожидаемо по архитектуре эмитента. */
const BASE_KNOWN_BLUECHIPS = new Set([
  "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", // Base USDC (Circle)
  "0x4200000000000000000000000000000000000006", // WETH on Base
  "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf" // cbBTC
]);

/**
 * Проводит глубокий ончейн- и рыночный аудит ERC-20 токена в сети Base (eip155:8453).
 */
export async function scanBaseToken(
  rpcPool: RpcPool,
  tokenAddress: string,
  tradeAmountUsd = 500,
  quickMode = false
): Promise<TokenAuditReport> {
  if (!isAddress(tokenAddress)) {
    throw new Error(`Invalid Base EVM token address: ${tokenAddress}`);
  }

  const checksumAddr = tokenAddress as `0x${string}`;
  const lowerAddr = checksumAddr.toLowerCase();
  const isKnownBluechip = BASE_KNOWN_BLUECHIPS.has(lowerAddr);
  const sourcesUsed: string[] = ["base-rpc"];
  const flags: RiskFlag[] = [];

  // 1. Ончейн-чтение метаданных, байткода, прокси-слота и owner()
  const onChainRaw = await rpcPool.withBase(async (client) => {
    const bytecode = await client.getCode({ address: checksumAddr });
    if (!bytecode || bytecode === "0x") {
      throw new Error(`Address ${checksumAddr} has no deployed contract bytecode on Base`);
    }

    const [symbolRes, nameRes, decimalsRes, ownerRes, implSlotRes] = await Promise.allSettled([
      client.readContract({ address: checksumAddr, abi: ERC20_PROBE_ABI, functionName: "symbol" }),
      client.readContract({ address: checksumAddr, abi: ERC20_PROBE_ABI, functionName: "name" }),
      client.readContract({ address: checksumAddr, abi: ERC20_PROBE_ABI, functionName: "decimals" }),
      client.readContract({ address: checksumAddr, abi: ERC20_PROBE_ABI, functionName: "owner" }),
      client.getStorageAt({ address: checksumAddr, slot: EIP1967_IMPL_SLOT })
    ]);

    return {
      bytecode,
      symbol: symbolRes.status === "fulfilled" ? String(symbolRes.value) : "UNKNOWN",
      name: nameRes.status === "fulfilled" ? String(nameRes.value) : "Unknown Token",
      decimals: decimalsRes.status === "fulfilled" ? Number(decimalsRes.value) : null,
      owner: ownerRes.status === "fulfilled" ? (ownerRes.value as `0x${string}`) : null,
      implSlot: implSlotRes.status === "fulfilled" ? implSlotRes.value : undefined
    };
  });

  // 2. Параллельно опрашиваем DexScreener (и в глубоком режиме — GoPlus)
  const [dexData, goPlusData] = await Promise.all([
    fetchDexScreenerData("base", checksumAddr),
    quickMode ? Promise.resolve(null) : fetchGoPlusEvm(checksumAddr)
  ]);

  if (dexData) sourcesUsed.push("dexscreener");
  if (goPlusData) sourcesUsed.push("goplus-security");

  // 3. Анализ байткода на прокси и опасные селекторы
  const cleanCode = onChainRaw.bytecode.toLowerCase().replace(/^0x/, "");
  const isEip1167 = cleanCode.startsWith("363d3d373d3d3d363d73");
  const hasImplSlot = Boolean(
    onChainRaw.implSlot &&
      onChainRaw.implSlot !== "0x0000000000000000000000000000000000000000000000000000000000000000"
  );
  const isProxy = Boolean(isEip1167 || hasImplSlot || goPlusData?.isProxy);

  const detectedSelectors: string[] = [];
  for (const sig of SUSPICIOUS_SELECTORS) {
    if (cleanCode.includes(sig.selector)) {
      detectedSelectors.push(sig.label);
      if (!isKnownBluechip && !quickMode) {
        flags.push({
          code: `BYTECODE_${sig.selector.toUpperCase()}`,
          severity: sig.severity,
          title: `Detected function selector ${sig.label}`,
          detail: `Contract bytecode contains 4-byte selector 0x${sig.selector} (${sig.label}).`,
          scorePenalty: sig.penalty
        });
      }
    }
  }

  const ownerRenounced =
    onChainRaw.owner !== null ? onChainRaw.owner.toLowerCase() === zeroAddress : null;

  if (!isKnownBluechip) {
    if (isProxy) {
      flags.push({
        code: "UPGRADEABLE_PROXY",
        severity: "HIGH",
        title: "Upgradeable Proxy Contract",
        detail: "Contract uses proxy delegation (EIP-1967/EIP-1167); token logic may be altered by admin.",
        scorePenalty: 25
      });
    }

    if (ownerRenounced === false) {
      flags.push({
        code: "ACTIVE_OWNER",
        severity: "MEDIUM",
        title: "Ownership Not Renounced",
        detail: `Active contract owner detected: ${onChainRaw.owner}`,
        scorePenalty: 12
      });
    }

    if (goPlusData?.isHoneypot === true) {
      flags.push({
        code: "HONEYPOT_CONFIRMED",
        severity: "CRITICAL",
        title: "Honeypot Detected",
        detail: "Simulated swap indicates buyers cannot sell this token.",
        scorePenalty: 95
      });
    }

    if (goPlusData?.sellTaxPct !== null && goPlusData?.sellTaxPct !== undefined) {
      if (goPlusData.sellTaxPct >= 50) {
        flags.push({
          code: "EXTREME_SELL_TAX",
          severity: "CRITICAL",
          title: `Extreme Sell Tax (${goPlusData.sellTaxPct}%)`,
          detail: "Selling incurs 50%+ tax, effectively trapping liquidity.",
          scorePenalty: 80
        });
      } else if (goPlusData.sellTaxPct >= 10) {
        flags.push({
          code: "HIGH_SELL_TAX",
          severity: "HIGH",
          title: `Elevated Sell Tax (${goPlusData.sellTaxPct}%)`,
          detail: "Sell tax exceeds 10% threshold.",
          scorePenalty: 25
        });
      }
    }

    if (goPlusData?.buyTaxPct !== null && goPlusData?.buyTaxPct !== undefined && goPlusData.buyTaxPct >= 10) {
      flags.push({
        code: "HIGH_BUY_TAX",
        severity: "HIGH",
        title: `Elevated Buy Tax (${goPlusData.buyTaxPct}%)`,
        detail: "Buy tax exceeds 10% threshold.",
        scorePenalty: 20
      });
    }

    if (goPlusData?.top1HolderPct !== null && goPlusData?.top1HolderPct !== undefined && goPlusData.top1HolderPct > 25) {
      flags.push({
        code: "WHALE_CONCENTRATION",
        severity: "HIGH",
        title: `High Top-1 Holder Concentration (${goPlusData.top1HolderPct}%)`,
        detail: "Single non-pool address holds over 25% of token supply.",
        scorePenalty: 20
      });
    }
  } else {
    flags.push({
      code: "VERIFIED_BLUECHIP",
      severity: "INFO",
      title: "Recognized Base Bluechip Asset",
      detail: "Token matches canonical Base ecosystem registry (USDC/WETH/cbBTC).",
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
      title: `Thin Liquidity ($${totalLiquidityUsd})`,
      detail: "Available DEX pool liquidity is critically low for automated execution.",
      scorePenalty: totalLiquidityUsd < 1_500 ? 70 : 30
    });
  } else if (priceImpact !== null && priceImpact > 10) {
    flags.push({
      code: "HIGH_PRICE_IMPACT",
      severity: "HIGH",
      title: `High Slippage / Price Impact (${priceImpact}%)`,
      detail: `Executing $${tradeAmountUsd} would move pool price by ~${priceImpact}%.`,
      scorePenalty: 25
    });
  }

  const { riskScore, verdict, maxSafeTradeUsd } = evaluateVerdict({
    flags,
    totalLiquidityUsd,
    tradeAmountUsd,
    estimatedPriceImpactPct: priceImpact,
    honeypotDetected: isKnownBluechip ? false : (goPlusData?.isHoneypot ?? null)
  });

  const symbol = onChainRaw.symbol !== "UNKNOWN" ? onChainRaw.symbol : (dexData?.symbol ?? "UNKNOWN");
  const name = onChainRaw.name !== "Unknown Token" ? onChainRaw.name : (dexData?.name ?? "Unknown Token");

  const llmSummary =
    `[BASE] ${symbol} (${checksumAddr}) -> Verdict: ${verdict} (Risk ${riskScore}/100). ` +
    `Liquidity: $${totalLiquidityUsd.toLocaleString("en-US")}. ` +
    `Max safe single trade: $${maxSafeTradeUsd}. ` +
    (flags.length > 0
      ? `Flags: ${flags.map((f) => `${f.severity}:${f.code}`).join(", ")}.`
      : "No critical smart-contract flags detected.");

  return {
    chain: "base",
    tokenAddress: checksumAddr,
    symbol,
    name,
    decimals: onChainRaw.decimals,
    verdict,
    riskScore,
    tradeAmountUsd,
    estimatedPriceImpactPct: priceImpact,
    maxSafeTradeUsd: isKnownBluechip ? Math.max(maxSafeTradeUsd, 50_000) : maxSafeTradeUsd,
    onChain: {
      contractVerifiedOrStandard: goPlusData?.isOpenSource ?? true,
      isProxy,
      ownerRenouncedOrZero: ownerRenounced,
      mintableOrActiveMintAuth: goPlusData?.isMintable ?? detectedSelectors.some((s) => s.startsWith("mint")),
      freezableOrBlacklist: goPlusData?.isBlacklisted ?? detectedSelectors.some((s) => s.toLowerCase().includes("blacklist")),
      honeypotDetected: isKnownBluechip ? false : (goPlusData?.isHoneypot ?? null),
      buyTaxPct: goPlusData?.buyTaxPct ?? null,
      sellTaxPct: goPlusData?.sellTaxPct ?? null,
      top1HolderPct: goPlusData?.top1HolderPct ?? null,
      top5HoldersPct: null,
      top10HoldersPct: goPlusData?.top10HoldersPct ?? null,
      detectedBytecodeSelectors: detectedSelectors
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
