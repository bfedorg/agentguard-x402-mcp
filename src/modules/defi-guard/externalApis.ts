import type { LiquidityPoolSummary, SupportedChain } from "./types.js";

export interface DexScreenerSummary {
  symbol?: string;
  name?: string;
  priceUsd: number | null;
  totalLiquidityUsd: number;
  volume24hUsd: number;
  fdvUsd: number | null;
  topPools: LiquidityPoolSummary[];
}

export interface GoPlusEvmSecurity {
  isHoneypot: boolean | null;
  buyTaxPct: number | null;
  sellTaxPct: number | null;
  isMintable: boolean | null;
  isProxy: boolean | null;
  canTakeBackOwnership: boolean | null;
  isBlacklisted: boolean | null;
  isOpenSource: boolean | null;
  holderCount: number | null;
  top1HolderPct: number | null;
  top10HoldersPct: number | null;
}

export interface GoPlusSolanaSecurity {
  mintable: boolean | null;
  freezable: boolean | null;
  closable: boolean | null;
  nonTransferable: boolean | null;
  top1HolderPct: number | null;
  top10HoldersPct: number | null;
}

/**
 * Запрашивает данные пулов ликвидности из публичного API DexScreener (без API-ключа).
 */
export async function fetchDexScreenerData(
  chain: SupportedChain,
  tokenAddress: string
): Promise<DexScreenerSummary | null> {
  try {
    const res = await fetch(
      `https://api.dexscreener.com/latest/dex/tokens/${encodeURIComponent(tokenAddress)}`,
      { signal: AbortSignal.timeout(5_000) }
    );
    if (!res.ok) return null;

    const json = (await res.json()) as {
      pairs?: Array<{
        chainId?: string;
        dexId?: string;
        pairAddress?: string;
        baseToken?: { address?: string; symbol?: string; name?: string };
        quoteToken?: { symbol?: string };
        priceUsd?: string;
        liquidity?: { usd?: number };
        volume?: { h24?: number };
        fdv?: number;
        txns?: { h24?: { buys?: number; sells?: number } };
      }>;
    };

    const targetChainId = chain === "base" ? "base" : "solana";
    const pairs = (json.pairs ?? [])
      .filter((p) => p.chainId === targetChainId)
      .sort((a, b) => (b.liquidity?.usd ?? 0) - (a.liquidity?.usd ?? 0));

    if (pairs.length === 0) {
      return {
        priceUsd: null,
        totalLiquidityUsd: 0,
        volume24hUsd: 0,
        fdvUsd: null,
        topPools: []
      };
    }

    const totalLiquidityUsd = pairs.reduce((sum, p) => sum + (p.liquidity?.usd ?? 0), 0);
    const volume24hUsd = pairs.reduce((sum, p) => sum + (p.volume?.h24 ?? 0), 0);
    const primary = pairs[0];
    const parsedPrice = primary.priceUsd ? Number(primary.priceUsd) : null;

    const topPools: LiquidityPoolSummary[] = pairs.slice(0, 5).map((p) => ({
      dexId: p.dexId ?? "unknown",
      pairAddress: p.pairAddress ?? "",
      quoteSymbol: p.quoteToken?.symbol ?? "?",
      liquidityUsd: Number((p.liquidity?.usd ?? 0).toFixed(2)),
      volume24hUsd: Number((p.volume?.h24 ?? 0).toFixed(2)),
      priceUsd: p.priceUsd ? Number(p.priceUsd) : undefined,
      buys24h: p.txns?.h24?.buys,
      sells24h: p.txns?.h24?.sells
    }));

    return {
      symbol: primary.baseToken?.symbol,
      name: primary.baseToken?.name,
      priceUsd: parsedPrice !== null && Number.isFinite(parsedPrice) ? parsedPrice : null,
      totalLiquidityUsd: Number(totalLiquidityUsd.toFixed(2)),
      volume24hUsd: Number(volume24hUsd.toFixed(2)),
      fdvUsd: typeof primary.fdv === "number" ? primary.fdv : null,
      topPools
    };
  } catch {
    return null;
  }
}

function toBoolFlag(val: unknown): boolean | null {
  if (val === "1" || val === 1 || val === true) return true;
  if (val === "0" || val === 0 || val === false) return false;
  return null;
}

function toPct(val: unknown): number | null {
  if (val === undefined || val === null || val === "") return null;
  const num = Number(val);
  if (!Number.isFinite(num)) return null;
  return Number((num * 100).toFixed(2));
}

/**
 * Запрашивает отчёт GoPlus Security для EVM-токена (Base chainId=8453).
 * При таймауте или ошибке возвращает null (включается fallback на анализ байткода).
 */
export async function fetchGoPlusEvm(tokenAddress: string): Promise<GoPlusEvmSecurity | null> {
  try {
    const key = tokenAddress.toLowerCase();
    const res = await fetch(
      `https://api.gopluslabs.io/api/v1/token_security/8453?contract_addresses=${key}`,
      { signal: AbortSignal.timeout(4_500) }
    );
    if (!res.ok) return null;

    const json = (await res.json()) as {
      code?: number;
      result?: Record<string, Record<string, unknown>>;
    };
    const data = json.result?.[key];
    if (!data) return null;

    const holders = Array.isArray(data.holders)
      ? (data.holders as Array<{ percent?: string }>)
      : [];
    const top1 = holders[0]?.percent ? Number(holders[0].percent) * 100 : null;
    const top10 =
      holders.length > 0
        ? holders.slice(0, 10).reduce((s, h) => s + Number(h.percent ?? 0) * 100, 0)
        : null;

    return {
      isHoneypot: toBoolFlag(data.is_honeypot),
      buyTaxPct: toPct(data.buy_tax),
      sellTaxPct: toPct(data.sell_tax),
      isMintable: toBoolFlag(data.is_mintable),
      isProxy: toBoolFlag(data.is_proxy),
      canTakeBackOwnership: toBoolFlag(data.can_take_back_ownership),
      isBlacklisted: toBoolFlag(data.is_blacklisted),
      isOpenSource: toBoolFlag(data.is_open_source),
      holderCount: data.holder_count ? Number(data.holder_count) : null,
      top1HolderPct: top1 !== null && Number.isFinite(top1) ? Number(top1.toFixed(2)) : null,
      top10HoldersPct: top10 !== null && Number.isFinite(top10) ? Number(top10.toFixed(2)) : null
    };
  } catch {
    return null;
  }
}

/**
 * Запрашивает отчёт GoPlus Security для SPL-токена Solana.
 * При таймауте или ошибке возвращает null (работает прямой RPC-анализ минта и держателей).
 */
export async function fetchGoPlusSolana(tokenAddress: string): Promise<GoPlusSolanaSecurity | null> {
  try {
    const res = await fetch(
      `https://api.gopluslabs.io/api/v1/solana/token_security?contract_addresses=${encodeURIComponent(tokenAddress)}`,
      { signal: AbortSignal.timeout(4_500) }
    );
    if (!res.ok) return null;

    const json = (await res.json()) as {
      result?: Record<string, Record<string, unknown>>;
    };
    const data = json.result?.[tokenAddress];
    if (!data) return null;

    const mintableObj = data.mintable as { status?: string } | undefined;
    const freezableObj = data.freezable as { status?: string } | undefined;
    const closableObj = data.closable as { status?: string } | undefined;
    const nonTransObj = data.non_transferable as { status?: string } | undefined;

    const holders = Array.isArray(data.holders)
      ? (data.holders as Array<{ percent?: string }>)
      : [];
    const top1 = holders[0]?.percent ? Number(holders[0].percent) * 100 : null;
    const top10 =
      holders.length > 0
        ? holders.slice(0, 10).reduce((s, h) => s + Number(h.percent ?? 0) * 100, 0)
        : null;

    return {
      mintable: toBoolFlag(mintableObj?.status),
      freezable: toBoolFlag(freezableObj?.status),
      closable: toBoolFlag(closableObj?.status),
      nonTransferable: toBoolFlag(nonTransObj?.status),
      top1HolderPct: top1 !== null && Number.isFinite(top1) ? Number(top1.toFixed(2)) : null,
      top10HoldersPct: top10 !== null && Number.isFinite(top10) ? Number(top10.toFixed(2)) : null
    };
  } catch {
    return null;
  }
}
