import { initIpv4FirstNetworking } from "../core/networkInit.js";
initIpv4FirstNetworking();

import { loadConfig } from "../config.js";
import { TelegramNotifier } from "../core/notifications/telegram.js";
import { RpcPool } from "../core/rpc/pool.js";
import { FactoryLedger } from "../core/storage/ledger.js";
import { SelfHostedFacilitator } from "../core/x402/facilitator.js";

/**
 * Быстрая русскоязычная диагностика Фабрики MCP + x402 для запуска прямо из чата Antigravity.
 * Показывает выручку в USDC, статистику вызовов, остаток газа на релейере и пинг RPC.
 */
async function main(): Promise<void> {
  const config = loadConfig();
  const rpcPool = new RpcPool(config);
  const ledger = new FactoryLedger(config.ledgerPath);
  const telegram = new TelegramNotifier(config);
  const facilitator = new SelfHostedFacilitator(config, rpcPool, ledger, telegram);

  const snap = ledger.getSnapshot();
  const [rpcHealth, gas] = await Promise.all([
    rpcPool.checkAllHealth(),
    facilitator.getRelayerGasStatus(false)
  ]);

  console.log("=========================================================");
  console.log("  🛡️ ОТЧЁТ ФАБРИКИ MCP + x402 (AgentGuard)");
  console.log("=========================================================");
  console.log(`Режим расчётов     : ${config.settlementMode}`);
  console.log(`Публичный URL      : ${config.publicUrl}`);
  console.log(`Кошелёк Base (Cold): ${config.merchantEvmAddress}`);
  console.log(`Кошелёк Sol (Cold) : ${config.merchantSolanaAddress}`);
  console.log("---------------------------------------------------------");
  console.log(`Выручка USDC       : $${snap.totalRevenueUsdc.toFixed(6)} USDC`);
  console.log(`Оплаченных вызовов : ${snap.stats.totalPaidCalls}`);
  console.log(`Запросов 402       : ${snap.stats.totalChallenges402} (конверсия: ${snap.conversionRatePct}%)`);
  console.log(`Бесплатных пингов  : ${snap.stats.totalFreePings}`);
  console.log(`Блокировок replay  : ${snap.stats.totalReplayBlocked}`);
  console.log("---------------------------------------------------------");
  console.log(
    `Газ Base (ETH)     : ${
      gas.evm.configured ? `${gas.evm.balanceEth} ETH (${gas.evm.lowGas ? "МАЛО ГАЗА!" : "OK"})` : "ключ релейера не задан"
    }`
  );
  console.log(
    `Газ Solana (SOL)   : ${
      gas.solana.configured ? `${gas.solana.balanceSol} SOL (${gas.solana.lowGas ? "МАЛО ГАЗА!" : "OK"})` : "ключ релейера не задан"
    }`
  );
  console.log("---------------------------------------------------------");
  console.log("Состояние RPC-пула :");
  for (const node of rpcHealth) {
    const status = node.healthy ? `OK (блок/слот ${node.blockOrSlot}, ${node.latencyMs} мс)` : `СБОЙ (${node.error})`;
    console.log(`  [${node.chain.toUpperCase()}] ${node.url} -> ${status}`);
  }
  console.log("=========================================================");
}

main().catch((err) => {
  console.error("Ошибка проверки статуса:", err);
  process.exit(1);
});
