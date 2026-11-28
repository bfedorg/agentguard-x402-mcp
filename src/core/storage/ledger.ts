import fs from "node:fs";
import path from "node:path";

export interface LedgerEvent {
  id: string;
  timestamp: string;
  type: "free_ping" | "challenge_402" | "paid_call" | "replay_blocked" | "payment_error";
  tool: string;
  network?: string;
  chainTarget?: string;
  tokenAddress?: string;
  amountMicro?: number;
  payer?: string;
  txHash?: string;
  verdict?: string;
  ip?: string;
  note?: string;
}

export interface LedgerState {
  version: 1;
  createdAt: string;
  stats: {
    totalFreePings: number;
    totalChallenges402: number;
    totalPaidCalls: number;
    totalReplayBlocked: number;
    totalRevenueMicroUsdc: number;
    revenueByNetworkMicro: Record<string, number>;
    callsByTool: Record<string, number>;
  };
  usedNonces: Record<string, string>;
  dailyFreePingByIp: Record<string, { date: string; count: number }>;
  recentEvents: LedgerEvent[];
}

const MAX_RECENT_EVENTS = 200;
const MAX_STORED_NONCES = 10_000;

/**
 * Персистентное хранилище учёта платежей x402, дневных лимитов и использованных nonce.
 * Выполняет атомарную запись на диск (через временный файл), чтобы не терять данные при рестарте.
 */
export class FactoryLedger {
  private readonly filePath: string;
  private state: LedgerState;

  constructor(filePath: string) {
    this.filePath = path.resolve(filePath);
    this.state = this.loadFromDisk();
  }

  private createEmptyState(): LedgerState {
    return {
      version: 1,
      createdAt: new Date().toISOString(),
      stats: {
        totalFreePings: 0,
        totalChallenges402: 0,
        totalPaidCalls: 0,
        totalReplayBlocked: 0,
        totalRevenueMicroUsdc: 0,
        revenueByNetworkMicro: {},
        callsByTool: {}
      },
      usedNonces: {},
      dailyFreePingByIp: {},
      recentEvents: []
    };
  }

  private loadFromDisk(): LedgerState {
    try {
      if (!fs.existsSync(this.filePath)) {
        return this.createEmptyState();
      }
      const raw = fs.readFileSync(this.filePath, "utf8");
      const parsed = JSON.parse(raw) as Partial<LedgerState>;
      const base = this.createEmptyState();
      return {
        ...base,
        ...parsed,
        stats: {
          ...base.stats,
          ...(parsed.stats ?? {})
        },
        usedNonces: parsed.usedNonces ?? {},
        dailyFreePingByIp: parsed.dailyFreePingByIp ?? {},
        recentEvents: Array.isArray(parsed.recentEvents) ? parsed.recentEvents : []
      };
    } catch {
      return this.createEmptyState();
    }
  }

  private saveToDisk(): void {
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpPath = `${this.filePath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), "utf8");
    fs.renameSync(tmpPath, this.filePath);
  }

  private pushEvent(event: Omit<LedgerEvent, "id" | "timestamp">): void {
    const entry: LedgerEvent = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      timestamp: new Date().toISOString(),
      ...event
    };
    this.state.recentEvents.unshift(entry);
    if (this.state.recentEvents.length > MAX_RECENT_EVENTS) {
      this.state.recentEvents.length = MAX_RECENT_EVENTS;
    }
  }

  /**
   * Проверяет и списывает 1 бесплатный вызов quick_token_ping для указанного IP в текущие сутки UTC.
   */
  public consumeFreePingQuota(ip: string, dailyLimit: number): { allowed: boolean; remaining: number } {
    const today = new Date().toISOString().slice(0, 10);
    // Периодически очищаем устаревшие записи прошлых суток
    for (const [key, val] of Object.entries(this.state.dailyFreePingByIp)) {
      if (val.date !== today) {
        delete this.state.dailyFreePingByIp[key];
      }
    }

    const current = this.state.dailyFreePingByIp[ip] ?? { date: today, count: 0 };
    if (current.count >= dailyLimit) {
      return { allowed: false, remaining: 0 };
    }
    current.count += 1;
    this.state.dailyFreePingByIp[ip] = current;
    this.saveToDisk();
    return { allowed: true, remaining: Math.max(0, dailyLimit - current.count) };
  }

  /**
   * Фиксирует успешный бесплатный пинг в статистике.
   */
  public recordFreePing(tool: string, chainTarget?: string, tokenAddress?: string, verdict?: string, ip?: string): void {
    this.state.stats.totalFreePings += 1;
    this.state.stats.callsByTool[tool] = (this.state.stats.callsByTool[tool] ?? 0) + 1;
    this.pushEvent({
      type: "free_ping",
      tool,
      chainTarget,
      tokenAddress,
      verdict,
      ip
    });
    this.saveToDisk();
  }

  /**
   * Фиксирует выдачу ответа HTTP 402 (запрос оплаты у агента).
   */
  public recordChallenge402(tool: string, amountMicro: number, ip?: string): void {
    this.state.stats.totalChallenges402 += 1;
    this.pushEvent({
      type: "challenge_402",
      tool,
      amountMicro,
      ip
    });
    this.saveToDisk();
  }

  /**
   * Проверяет, использовался ли уже данный nonce/подпись ранее (защита от replay-атак).
   */
  public isNonceUsed(nonceKey: string): boolean {
    return Boolean(this.state.usedNonces[nonceKey]);
  }

  /**
   * Регистрирует попытку повторного использования nonce.
   */
  public recordReplayBlocked(tool: string, nonceKey: string, payer?: string): void {
    this.state.stats.totalReplayBlocked += 1;
    this.pushEvent({
      type: "replay_blocked",
      tool,
      payer,
      note: `Повторный nonce: ${nonceKey.slice(0, 20)}...`
    });
    this.saveToDisk();
  }

  /**
   * Регистрирует ошибку при проверке или проведении платежа.
   */
  public recordPaymentError(tool: string, reason: string, payer?: string): void {
    this.pushEvent({
      type: "payment_error",
      tool,
      payer,
      note: reason
    });
    this.saveToDisk();
  }

  /**
   * Фиксирует использованный nonce и зачисляет доход в статистику после успешной верификации/расчёта.
   */
  public recordPaidSettlement(params: {
    tool: string;
    network: string;
    amountMicro: number;
    nonceKey: string;
    payer: string;
    txHash?: string;
    chainTarget?: string;
    tokenAddress?: string;
    verdict?: string;
  }): void {
    this.state.usedNonces[params.nonceKey] = new Date().toISOString();

    const keys = Object.keys(this.state.usedNonces);
    if (keys.length > MAX_STORED_NONCES) {
      for (const oldKey of keys.slice(0, keys.length - MAX_STORED_NONCES)) {
        delete this.state.usedNonces[oldKey];
      }
    }

    this.state.stats.totalPaidCalls += 1;
    this.state.stats.totalRevenueMicroUsdc += params.amountMicro;
    this.state.stats.revenueByNetworkMicro[params.network] =
      (this.state.stats.revenueByNetworkMicro[params.network] ?? 0) + params.amountMicro;
    this.state.stats.callsByTool[params.tool] =
      (this.state.stats.callsByTool[params.tool] ?? 0) + 1;

    this.pushEvent({
      type: "paid_call",
      tool: params.tool,
      network: params.network,
      amountMicro: params.amountMicro,
      payer: params.payer,
      txHash: params.txHash,
      chainTarget: params.chainTarget,
      tokenAddress: params.tokenAddress,
      verdict: params.verdict
    });
    this.saveToDisk();
  }

  /**
   * Перечитывает состояние с диска (полезно для CLI-утилиты status при работающем отдельном процессе).
   */
  public reload(): LedgerState {
    this.state = this.loadFromDisk();
    return this.state;
  }

  /**
   * Возвращает снимок текущего состояния и вычисленной конверсии.
   */
  public getSnapshot(): LedgerState & { conversionRatePct: number; totalRevenueUsdc: number } {
    const challenges = this.state.stats.totalChallenges402;
    const paid = this.state.stats.totalPaidCalls;
    const conversionRatePct = challenges > 0 ? Number(((paid / challenges) * 100).toFixed(2)) : 0;
    return {
      ...this.state,
      conversionRatePct,
      totalRevenueUsdc: Number((this.state.stats.totalRevenueMicroUsdc / 1_000_000).toFixed(6))
    };
  }
}
