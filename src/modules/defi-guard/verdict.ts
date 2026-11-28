import type { RiskFlag, SecurityVerdict } from "./types.js";

/**
 * Вычисляет итоговый риск-скор (0..100), вердикт (ALLOW / WARN / BLOCK)
 * и рекомендуемый максимальный безопасный объём сделки (maxSafeTradeUsd)
 * с учётом ликвидности пула и обнаруженных флагов риска.
 */
export function evaluateVerdict(params: {
  flags: RiskFlag[];
  totalLiquidityUsd: number;
  tradeAmountUsd: number;
  estimatedPriceImpactPct: number | null;
  honeypotDetected: boolean | null;
}): {
  riskScore: number;
  verdict: SecurityVerdict;
  maxSafeTradeUsd: number;
} {
  let rawScore = params.flags.reduce((acc, f) => acc + f.scorePenalty, 0);
  if (params.honeypotDetected === true) {
    rawScore = Math.max(rawScore, 95);
  }

  const riskScore = Math.max(0, Math.min(100, Math.round(rawScore)));
  const hasCritical = params.flags.some((f) => f.severity === "CRITICAL");

  let verdict: SecurityVerdict = "ALLOW";
  if (hasCritical || riskScore >= 65) {
    verdict = "BLOCK";
  } else if (riskScore >= 28 || (params.estimatedPriceImpactPct !== null && params.estimatedPriceImpactPct >= 5)) {
    verdict = "WARN";
  }

  // Максимальный безопасный вход: не более ~2% от ликвидности (если токен чистый),
  // пропорционально снижается при росте риска и обнуляется при BLOCK.
  let maxSafeTradeUsd = 0;
  if (verdict !== "BLOCK" && params.totalLiquidityUsd > 0) {
    const baseCap = params.totalLiquidityUsd * 0.02;
    const riskFactor = Math.max(0.1, 1 - riskScore / 100);
    maxSafeTradeUsd = Number((baseCap * riskFactor).toFixed(2));
  }

  return {
    riskScore,
    verdict,
    maxSafeTradeUsd
  };
}

/**
 * Рассчитывает ориентировочный Price Impact (%) для AMM-пула x*y=k.
 * При отсутствии данных о ликвидности возвращает null.
 */
export function estimateAmmPriceImpactPct(tradeAmountUsd: number, poolLiquidityUsd: number): number | null {
  if (tradeAmountUsd <= 0 || poolLiquidityUsd <= 0) return null;
  // В двустороннем пуле половина ликвидности — резерв котируемого актива
  const quoteReserveUsd = poolLiquidityUsd / 2;
  if (quoteReserveUsd <= 0) return 100;
  const impact = (tradeAmountUsd / (quoteReserveUsd + tradeAmountUsd)) * 100;
  return Number(Math.min(99.99, impact).toFixed(2));
}
