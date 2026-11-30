import { Router, type NextFunction, type Request, type Response } from "express";
import type { AppConfig } from "../config.js";
import type { RpcPool } from "../core/rpc/pool.js";
import type { FactoryLedger } from "../core/storage/ledger.js";
import type { SelfHostedFacilitator } from "../core/x402/facilitator.js";
import { runTokenScan } from "../modules/defi-guard/mcpModule.js";
import type { SupportedChain } from "../modules/defi-guard/types.js";
import { runDomainSecurityAudit } from "../modules/web-guard/domainAuditor.js";
import { runWebExtract } from "../modules/web-guard/mcpModule.js";
import { SsrfBlockedError } from "../modules/web-guard/ssrf.js";

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

/**
 * Создаёт закрытую русскоязычную веб-панель управления Фабрикой (`/admin?token=...`).
 * Отображает доход в USDC, конверсию HTTP 402 -> оплата, состояние RPC-пула, остаток газа релейера,
 * журнал последних операций и встроенный бесплатный тестер токенов Base / Solana для владельца.
 */
export function createAdminRouter(params: {
  config: AppConfig;
  rpcPool: RpcPool;
  ledger: FactoryLedger;
  facilitator: SelfHostedFacilitator;
}): Router {
  const { config, rpcPool, ledger, facilitator } = params;
  const router = Router();

  const authMiddleware = (req: Request, res: Response, next: NextFunction): void => {
    const token =
      (typeof req.query.token === "string" ? req.query.token : "") ||
      req.header("x-admin-token") ||
      "";
    if (token !== config.adminToken) {
      res.status(401).type("html").send(`
        <!doctype html>
        <html lang="ru">
        <head><meta charset="utf-8"><title>Доступ закрыт — Фабрика MCP x402</title></head>
        <body style="background:#0b0f17;color:#e2e8f0;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0">
          <div style="background:#131a26;border:1px solid #263248;border-radius:14px;padding:28px;max-width:440px">
            <h2 style="margin-top:0">🔒 Закрытая панель управления</h2>
            <p style="color:#94a3b8">Укажите секретный токен в адресной строке: <code>/admin?token=ВАШ_ADMIN_TOKEN</code></p>
          </div>
        </body>
        </html>
      `);
      return;
    }
    next();
  };

  router.use(authMiddleware);

  router.get("/api/stats", async (_req: Request, res: Response) => {
    const [rpcHealth, gasStatus] = await Promise.all([
      rpcPool.checkAllHealth(),
      facilitator.getRelayerGasStatus(false)
    ]);

    res.json({
      serverTime: new Date().toISOString(),
      settlementMode: config.settlementMode,
      useTestnet: config.useTestnet,
      merchantEvmAddress: config.merchantEvmAddress,
      merchantSolanaAddress: config.merchantSolanaAddress,
      pricesUsdc: {
        deepAudit: config.prices.deepAuditMicro / 1_000_000,
        batchScan: config.prices.batchScanMicro / 1_000_000,
        walletProfile: config.prices.walletProfileMicro / 1_000_000,
        approvalsAudit: config.prices.approvalsAuditMicro / 1_000_000,
        webExtract: config.prices.webExtractMicro / 1_000_000,
        domainAudit: config.prices.domainAuditMicro / 1_000_000
      },
      ledger: ledger.getSnapshot(),
      gasStatus,
      rpcHealth
    });
  });

  router.post("/api/test-scan", async (req: Request, res: Response) => {
    const body = req.body as { chain?: string; tokenAddress?: string; tradeAmountUsd?: number };
    const chain: SupportedChain = body.chain === "solana" ? "solana" : "base";
    const tokenAddress = String(body.tokenAddress ?? "").trim();
    const tradeAmountUsd = Number(body.tradeAmountUsd ?? 500);

    if (!tokenAddress) {
      res.status(400).json({ error: "Укажите адрес контракта токена (Base) или минта (Solana)." });
      return;
    }

    try {
      const report = await runTokenScan({
        rpcPool,
        chain,
        tokenAddress,
        tradeAmountUsd: Number.isFinite(tradeAmountUsd) && tradeAmountUsd > 0 ? tradeAmountUsd : 500,
        quickMode: false
      });
      res.json({ ok: true, report });
    } catch (err) {
      res.status(400).json({ ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  });

  // Бесплатный тестер Модуля №3 (извлечение Markdown и аудит домена/DNS/TLS) для владельца
  router.post("/api/test-web", async (req: Request, res: Response) => {
    const body = req.body as { mode?: string; url?: string };
    const mode = body.mode === "extract" ? "extract" : "domain-audit";
    const url = String(body.url ?? "").trim();

    if (!url) {
      res.status(400).json({ ok: false, error: "Укажите публичный URL или домен (например https://example.com)." });
      return;
    }

    try {
      const report =
        mode === "extract"
          ? await runWebExtract({ url, maxChars: 8000, includeLinks: true })
          : await runDomainSecurityAudit(url);
      res.json({ ok: true, mode, report });
    } catch (err) {
      const status = err instanceof SsrfBlockedError ? 403 : 400;
      res.status(status).json({
        ok: false,
        code: err instanceof SsrfBlockedError ? err.code : undefined,
        error: err instanceof Error ? err.message : String(err)
      });
    }
  });

  router.get("/", (req: Request, res: Response) => {
    const token = typeof req.query.token === "string" ? req.query.token : "";
    const snap = ledger.getSnapshot();

    res.type("html").send(`<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Пульт Фабрики MCP + x402 — AgentGuard</title>
  <style>
    :root {
      --bg: #090d14;
      --card: #121926;
      --border: #233046;
      --text: #e5edf7;
      --muted: #8ea0b8;
      --green: #22c55e;
      --yellow: #eab308;
      --red: #ef4444;
      --blue: #38bdf8;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
    }
    .wrap { max-width: 1220px; margin: 0 auto; }
    .header {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 12px; margin-bottom: 20px; padding-bottom: 16px; border-bottom: 1px solid var(--border);
    }
    .badge {
      display: inline-flex; align-items: center; gap: 6px; padding: 6px 12px;
      border-radius: 999px; font-size: 13px; background: #162235; border: 1px solid var(--border);
    }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 20px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 18px; }
    .label { color: var(--muted); font-size: 13px; margin-bottom: 6px; }
    .val { font-size: 26px; font-weight: 700; }
    .sub { color: var(--muted); font-size: 12px; margin-top: 6px; word-break: break-all; }
    .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 20px; }
    @media (max-width: 900px) { .two-col { grid-template-columns: 1fr; } }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 9px 8px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; }
    .ok { color: var(--green); }
    .warn { color: var(--yellow); }
    .err { color: var(--red); }
    input, select, button {
      background: #0c121c; color: var(--text); border: 1px solid var(--border);
      border-radius: 8px; padding: 10px 12px; font-size: 14px;
    }
    button {
      background: #0ea5e9; border-color: #0284c7; color: #06121e; font-weight: 700; cursor: pointer;
    }
    button:hover { background: #38bdf8; }
    .form-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 10px; }
    .form-row input { flex: 1; min-width: 240px; }
    pre {
      background: #080c12; border: 1px solid var(--border); border-radius: 10px;
      padding: 12px; overflow: auto; max-height: 320px; font-size: 12px; color: #cbd5e1;
    }
  </style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1 style="margin:0;font-size:22px">🛡️ Пульт Фабрики MCP + x402 (AgentGuard)</h1>
      <div class="sub">Сетевой контур: Base + Solana | Выручка зачисляется напрямую на ваш холодный кошелёк</div>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap">
      <span class="badge">Режим: <b id="modeBadge">${escapeHtml(config.settlementMode)}</b></span>
      <span class="badge">Сеть: <b>${config.useTestnet ? "Base Sepolia (Testnet)" : "Base + Solana Mainnet"}</b></span>
      <button onclick="refreshAll()" style="padding:6px 14px;font-size:13px">Обновить</button>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <div class="label">Суммарная выручка (USDC)</div>
      <div class="val ok" id="revUsdc">$${snap.totalRevenueUsdc.toFixed(4)}</div>
      <div class="sub">Оплаченных вызовов: <span id="paidCalls">${snap.stats.totalPaidCalls}</span></div>
    </div>
    <div class="card">
      <div class="label">Конверсия «402 → Оплата»</div>
      <div class="val" style="color:var(--blue)" id="convRate">${snap.conversionRatePct}%</div>
      <div class="sub">Запросов 402: <span id="challenges">${snap.stats.totalChallenges402}</span> | Блок повторов: <span id="replays">${snap.stats.totalReplayBlocked}</span></div>
    </div>
    <div class="card">
      <div class="label">Бесплатных пингов (воронка)</div>
      <div class="val" id="freePings">${snap.stats.totalFreePings}</div>
      <div class="sub">Лимит: ${config.freePingDailyLimit}/сутки на IP</div>
    </div>
    <div class="card">
      <div class="label">Газ релейера (Base ETH / Solana SOL)</div>
      <div class="val" id="gasSummary" style="font-size:18px;margin-top:6px">Загрузка...</div>
      <div class="sub" id="gasAddrs">Проверка балансов релейера...</div>
    </div>
  </div>

  <div class="card" style="margin-bottom:20px">
    <h3 style="margin:0 0 6px 0">🔍 Бесплатная проверка токена (тестер владельца)</h3>
    <div class="sub">Проверяет реальный контракт в Base или Solana через живые RPC + DexScreener + GoPlus без списания USDC.</div>
    <div class="form-row">
      <select id="scanChain">
        <option value="base">Base (ERC-20)</option>
        <option value="solana">Solana (SPL)</option>
      </select>
      <input id="scanAddr" placeholder="Адрес токена (например 0x532f27101965dd16442E59d40670FaF5eBB142E4 или DezXAZ...)" />
      <input id="scanUsd" type="number" value="500" style="max-width:130px" title="Сумма сделки USD" />
      <button onclick="runTestScan()">Проверить токен</button>
    </div>
    <div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap">
      <button onclick="fillExample('base','0x532f27101965dd16442E59d40670FaF5eBB142E4')" style="background:#1e293b;color:#cbd5e1;border-color:#334155;font-size:12px;padding:5px 10px">Пример: BRETT (Base)</button>
      <button onclick="fillExample('base','0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913')" style="background:#1e293b;color:#cbd5e1;border-color:#334155;font-size:12px;padding:5px 10px">Пример: USDC (Base)</button>
      <button onclick="fillExample('solana','DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263')" style="background:#1e293b;color:#cbd5e1;border-color:#334155;font-size:12px;padding:5px 10px">Пример: BONK (Solana)</button>
    </div>
    <pre id="scanResult" style="display:none;margin-top:12px"></pre>
  </div>

  <div class="card" style="margin-bottom:20px">
    <h3 style="margin:0 0 6px 0">🌐 Тестер Модуля №3: Web &amp; Domain Guard (Markdown + DNS/TLS/Антифишинг)</h3>
    <div class="sub">Проверяет любую публичную ссылку или домен со строгой защитой от SSRF без списания USDC.</div>
    <div class="form-row">
      <select id="webMode">
        <option value="domain-audit">Аудит домена (DNS / SSL / Заголовки / Антифишинг)</option>
        <option value="extract">Извлечь страницу в Markdown + контакты</option>
      </select>
      <input id="webUrl" placeholder="URL или домен (например https://example.com или https://uniswap.org)" />
      <button onclick="runTestWeb()">Проверить сайт</button>
    </div>
    <div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap">
      <button onclick="fillWebExample('https://example.com')" style="background:#1e293b;color:#cbd5e1;border-color:#334155;font-size:12px;padding:5px 10px">Пример: example.com</button>
      <button onclick="fillWebExample('https://uniswap.org')" style="background:#1e293b;color:#cbd5e1;border-color:#334155;font-size:12px;padding:5px 10px">Пример: uniswap.org</button>
    </div>
    <pre id="webResult" style="display:none;margin-top:12px"></pre>
  </div>

  <div class="two-col">
    <div class="card">
      <h3 style="margin-top:0">📡 Здоровье пула RPC-узлов</h3>
      <table>
        <thead><tr><th>Сеть</th><th>Узел</th><th>Статус</th><th>Пинг</th></tr></thead>
        <tbody id="rpcTable"><tr><td colspan="4" style="color:var(--muted)">Опрос узлов...</td></tr></tbody>
      </table>
    </div>
    <div class="card">
      <h3 style="margin-top:0">💳 Кошельки приёма выручки (Cold)</h3>
      <div class="sub"><b>Base (EVM):</b> ${escapeHtml(config.merchantEvmAddress)}</div>
      <div class="sub" style="margin-top:8px"><b>Solana:</b> ${escapeHtml(config.merchantSolanaAddress)}</div>
      <h3 style="margin-top:18px;margin-bottom:8px">⚡ Тарифы x402 (9 инструментов)</h3>
      <div class="sub">• <b>Модуль №1 (DeFi Guard):</b> <code>quick_token_ping</code> (0 ₽) · <code>deep_pretrade_audit</code> ($${(config.prices.deepAuditMicro / 1_000_000).toFixed(3)}) · <code>batch_pool_scan</code> ($${(config.prices.batchScanMicro / 1_000_000).toFixed(3)})</div>
      <div class="sub" style="margin-top:6px">• <b>Модуль №2 (WalletGuard):</b> <code>quick_wallet_ping</code> (0 ₽) · <code>counterparty_wallet_profile</code> ($${(config.prices.walletProfileMicro / 1_000_000).toFixed(3)}) · <code>wallet_approvals_audit</code> ($${(config.prices.approvalsAuditMicro / 1_000_000).toFixed(3)})</div>
      <div class="sub" style="margin-top:6px">• <b>Модуль №3 (Web &amp; Domain Guard):</b> <code>quick_web_ping</code> (0 ₽) · <code>web_extract_markdown</code> ($${(config.prices.webExtractMicro / 1_000_000).toFixed(3)}) · <code>domain_security_audit</code> ($${(config.prices.domainAuditMicro / 1_000_000).toFixed(3)})</div>
    </div>
  </div>

  <div class="card">
    <h3 style="margin-top:0">📜 Журнал последних событий и оплат</h3>
    <table>
      <thead><tr><th>Время (UTC)</th><th>Тип</th><th>Инструмент</th><th>Сумма</th><th>Плательщик / Детали</th></tr></thead>
      <tbody id="eventsTable"></tbody>
    </table>
  </div>
</div>

<script>
  const ADMIN_TOKEN = ${JSON.stringify(token)};

  // Экранируем HTML-символы перед вставкой данных из сети или журнала в DOM
  function escHtml(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fillExample(chain, addr) {
    document.getElementById('scanChain').value = chain;
    document.getElementById('scanAddr').value = addr;
  }

  function fillWebExample(url) {
    document.getElementById('webUrl').value = url;
  }

  async function runTestWeb() {
    const out = document.getElementById('webResult');
    out.style.display = 'block';
    out.textContent = 'Выполняю безопасную проверку сайта (DNS / TLS / Markdown)...';
    try {
      const res = await fetch('/admin/api/test-web?token=' + encodeURIComponent(ADMIN_TOKEN), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: document.getElementById('webMode').value,
          url: document.getElementById('webUrl').value
        })
      });
      const json = await res.json();
      out.textContent = JSON.stringify(json, null, 2);
    } catch (e) {
      out.textContent = 'Ошибка запроса: ' + String(e);
    }
  }

  async function runTestScan() {
    const out = document.getElementById('scanResult');
    out.style.display = 'block';
    out.textContent = 'Выполняю ончейн-скан и проверку пулов...';
    try {
      const res = await fetch('/admin/api/test-scan?token=' + encodeURIComponent(ADMIN_TOKEN), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chain: document.getElementById('scanChain').value,
          tokenAddress: document.getElementById('scanAddr').value,
          tradeAmountUsd: Number(document.getElementById('scanUsd').value || 500)
        })
      });
      const json = await res.json();
      out.textContent = JSON.stringify(json, null, 2);
    } catch (e) {
      out.textContent = 'Ошибка запроса: ' + String(e);
    }
  }

  async function refreshAll() {
    try {
      const res = await fetch('/admin/api/stats?token=' + encodeURIComponent(ADMIN_TOKEN));
      const data = await res.json();

      document.getElementById('revUsdc').textContent = '$' + Number(data.ledger.totalRevenueUsdc || 0).toFixed(4);
      document.getElementById('paidCalls').textContent = data.ledger.stats.totalPaidCalls;
      document.getElementById('convRate').textContent = data.ledger.conversionRatePct + '%';
      document.getElementById('challenges').textContent = data.ledger.stats.totalChallenges402;
      document.getElementById('replays').textContent = data.ledger.stats.totalReplayBlocked;
      document.getElementById('freePings').textContent = data.ledger.stats.totalFreePings;

      const g = data.gasStatus;
      if (data.settlementMode === 'payai_free') {
        document.getElementById('gasSummary').textContent = 'PayAI Free (газ 0 ₽, спонсор активен ✅)';
        document.getElementById('gasAddrs').textContent =
          'Газ Base и Solana оплачивает бесплатный узел PayAI Network (до 1 000 tx/мес)';
      } else {
        const evmTxt = g.evm.configured ? (g.evm.balanceEth + ' ETH' + (g.evm.lowGas ? ' ⚠️' : ' ✅')) : 'не задан';
        const solTxt = g.solana.configured ? (g.solana.balanceSol + ' SOL' + (g.solana.lowGas ? ' ⚠️' : ' ✅')) : 'не задан';
        document.getElementById('gasSummary').textContent = 'Base: ' + evmTxt + ' | Sol: ' + solTxt;
        document.getElementById('gasAddrs').textContent =
          'EVM релейер: ' + (g.evm.address || '—') + ' | Sol релейер: ' + (g.solana.address || '—');
      }

      const rpcBody = document.getElementById('rpcTable');
      rpcBody.innerHTML = data.rpcHealth.map(n =>
        '<tr><td>' + escHtml(String(n.chain || '').toUpperCase()) + '</td><td>' + escHtml(n.url) + '</td><td class="' +
        (n.healthy ? 'ok' : 'err') + '">' + (n.healthy ? 'OK (блок ' + escHtml(n.blockOrSlot) + ')' : 'СБОЙ') +
        '</td><td>' + escHtml(n.latencyMs) + ' мс</td></tr>'
      ).join('');

      const evBody = document.getElementById('eventsTable');
      const events = data.ledger.recentEvents || [];
      evBody.innerHTML = events.length === 0
        ? '<tr><td colspan="5" style="color:var(--muted)">Событий пока нет — сделайте первый вызов или тестовый скан выше.</td></tr>'
        : events.slice(0, 40).map(ev => {
            const amt = ev.amountMicro ? ('$' + (ev.amountMicro / 1_000_000).toFixed(4) + ' USDC') : 'Бесплатно';
            const detail = [ev.chainTarget, ev.tokenAddress, ev.payer, ev.verdict, ev.note].filter(Boolean).join(' · ');
            const cls = ev.type === 'paid_call' ? 'ok' : (ev.type.includes('error') || ev.type.includes('replay') ? 'err' : '');
            return '<tr><td>' + escHtml(String(ev.timestamp || '').replace('T',' ').slice(0,19)) + '</td><td class="' + cls + '">' + escHtml(ev.type) +
              '</td><td><code>' + escHtml(ev.tool) + '</code></td><td>' + escHtml(amt) + '</td><td>' + escHtml(detail) + '</td></tr>';
          }).join('');
    } catch (e) {
      console.error(e);
    }
  }

  refreshAll();
  setInterval(refreshAll, 20000);
</script>
</body>
</html>`);
  });

  return router;
}
