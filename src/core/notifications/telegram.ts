import type { AppConfig } from "../../config.js";

/**
 * Сервис опциональных уведомлений в личный Telegram-бот владельца
 * о новых оплатах в USDC и низком остатке газа на релейере.
 */
export class TelegramNotifier {
  private readonly botToken: string;
  private readonly chatId: string;
  private lastLowGasAlertAt = 0;

  constructor(config: Pick<AppConfig, "telegram">) {
    this.botToken = config.telegram.botToken;
    this.chatId = config.telegram.chatId;
  }

  public isEnabled(): boolean {
    return Boolean(this.botToken && this.chatId);
  }

  public async sendMessage(text: string): Promise<void> {
    if (!this.isEnabled()) return;
    try {
      await fetch(`https://api.telegram.org/bot${this.botToken}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: this.chatId,
          text,
          parse_mode: "HTML",
          disable_web_page_preview: true
        }),
        signal: AbortSignal.timeout(5_000)
      });
    } catch {
      // Ошибка сети до Telegram не должна ломать обработку платного API-запроса
    }
  }

  public async notifyPaymentReceived(params: {
    tool: string;
    amountMicro: number;
    network: string;
    payer: string;
    txHash?: string;
  }): Promise<void> {
    const usdc = (params.amountMicro / 1_000_000).toFixed(4);
    const shortPayer = `${params.payer.slice(0, 6)}...${params.payer.slice(-4)}`;
    await this.sendMessage(
      `💰 <b>Оплата x402: +$${usdc} USDC</b>\n` +
        `Инструмент: <code>${params.tool}</code>\n` +
        `Сеть: <code>${params.network}</code>\n` +
        `Плательщик: <code>${shortPayer}</code>` +
        (params.txHash ? `\nTx: <code>${params.txHash}</code>` : "")
    );
  }

  public async notifyLowGas(chain: "Base (ETH)" | "Solana (SOL)", balanceStr: string): Promise<void> {
    const now = Date.now();
    // Защита от спама: не чаще раза в 6 часов
    if (now - this.lastLowGasAlertAt < 6 * 3600 * 1000) return;
    this.lastLowGasAlertAt = now;
    await this.sendMessage(
      `⚠️ <b>Низкий баланс газа на релейере (${chain})</b>\n` +
        `Остаток: <code>${balanceStr}</code>\n` +
        `Пополните технический адрес релейера на $1–$2 для бесперебойного приёма USDC.`
    );
  }
}
