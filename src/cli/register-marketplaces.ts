import { initIpv4FirstNetworking } from "../core/networkInit.js";
initIpv4FirstNetworking();

import { loadConfig } from "../config.js";
import { getDefiGuardPricingPolicies } from "../modules/defi-guard/mcpModule.js";
import { getWalletGuardPricingPolicies } from "../modules/wallet-guard/mcpModule.js";
import { getWebGuardPricingPolicies } from "../modules/web-guard/mcpModule.js";

interface RouteRegistrationSpec {
  id: string;
  name: string;
  path: string;
  method: "POST";
  category: "Finance" | "Verification" | "Data" | "Tools";
  description: string;
  amountMicro: number;
  sampleBody: Record<string, unknown>;
  sampleFreeUrl: string;
}

/**
 * Автоматически проверяет готовность всех платных x402-маршрутов на живом сервере
 * и регистрирует/обновляет их в каталогах x402scan и PayAPI Market.
 */
async function main(): Promise<void> {
  const isDryRun = process.argv.includes("--dry-run") || process.env.DRY_RUN === "1";
  const originArg = process.argv.find((a) => a.startsWith("--origin="))?.slice("--origin=".length);
  const emailArg = process.argv.find((a) => a.startsWith("--email="))?.slice("--email=".length);

  const config = loadConfig();
  const targetOrigin = (
    originArg ||
    process.env.REGISTER_ORIGIN ||
    (!config.publicUrl.includes("localhost") && !config.publicUrl.includes("127.0.0.1")
      ? config.publicUrl
      : "https://agentguard-x402-mcp.onrender.com")
  ).replace(/\/+$/, "");

  const contactEmail = (emailArg || process.env.CONTACT_EMAIL || "bafed79@gmail.com").trim();

  const defi = getDefiGuardPricingPolicies(config);
  const wallet = getWalletGuardPricingPolicies(config);
  const web = getWebGuardPricingPolicies(config);

  const routes: RouteRegistrationSpec[] = [
    {
      id: "deep_pretrade_audit",
      name: "AgentGuard DeFi Pre-Trade Token Audit",
      path: defi.deep_pretrade_audit.resourceId,
      method: "POST",
      category: "Finance",
      description: defi.deep_pretrade_audit.description,
      amountMicro: defi.deep_pretrade_audit.amountMicro,
      sampleBody: defi.deep_pretrade_audit.sampleBody ?? {},
      sampleFreeUrl: `${targetOrigin}/v1/defi-guard/ping?chain=base&tokenAddress=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`
    },
    {
      id: "batch_pool_scan",
      name: "AgentGuard Batch Token Pool Scan",
      path: defi.batch_pool_scan.resourceId,
      method: "POST",
      category: "Finance",
      description: defi.batch_pool_scan.description,
      amountMicro: defi.batch_pool_scan.amountMicro,
      sampleBody: defi.batch_pool_scan.sampleBody ?? {},
      sampleFreeUrl: `${targetOrigin}/v1/defi-guard/ping?chain=base&tokenAddress=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`
    },
    {
      id: "counterparty_wallet_profile",
      name: "AgentGuard Counterparty Wallet Profile (KYW)",
      path: wallet.counterparty_wallet_profile.resourceId,
      method: "POST",
      category: "Verification",
      description: wallet.counterparty_wallet_profile.description,
      amountMicro: wallet.counterparty_wallet_profile.amountMicro,
      sampleBody: wallet.counterparty_wallet_profile.sampleBody ?? {},
      sampleFreeUrl: `${targetOrigin}/v1/wallet-guard/ping?chain=base&walletAddress=0x4200000000000000000000000000000000000006`
    },
    {
      id: "wallet_approvals_audit",
      name: "AgentGuard DEX Wallet Approvals Audit",
      path: wallet.wallet_approvals_audit.resourceId,
      method: "POST",
      category: "Verification",
      description: wallet.wallet_approvals_audit.description,
      amountMicro: wallet.wallet_approvals_audit.amountMicro,
      sampleBody: wallet.wallet_approvals_audit.sampleBody ?? {},
      sampleFreeUrl: `${targetOrigin}/v1/wallet-guard/ping?chain=base&walletAddress=0x4200000000000000000000000000000000000006`
    },
    {
      id: "web_extract_markdown",
      name: "AgentGuard Web Extract to Clean Markdown",
      path: web.web_extract_markdown.resourceId,
      method: "POST",
      category: "Data",
      description: web.web_extract_markdown.description,
      amountMicro: web.web_extract_markdown.amountMicro,
      sampleBody: web.web_extract_markdown.sampleBody ?? {},
      sampleFreeUrl: `${targetOrigin}/v1/web-guard/ping?url=https%3A%2F%2Fexample.com`
    },
    {
      id: "domain_security_audit",
      name: "AgentGuard Domain, DNS, TLS & Anti-Phishing Audit",
      path: web.domain_security_audit.resourceId,
      method: "POST",
      category: "Verification",
      description: web.domain_security_audit.description,
      amountMicro: web.domain_security_audit.amountMicro,
      sampleBody: web.domain_security_audit.sampleBody ?? {},
      sampleFreeUrl: `${targetOrigin}/v1/web-guard/ping?url=https%3A%2F%2Fexample.com`
    }
  ];

  console.log(`🌐 Целевой сервер: ${targetOrigin} (режим: ${isDryRun ? "DRY-RUN" : "LIVE REGISTRATION"})`);

  // 1. Проверяем живую готовность маршрутов 402 на сервере
  const readyRoutes: RouteRegistrationSpec[] = [];
  const missingRoutes: string[] = [];

  for (const route of routes) {
    const fullUrl = `${targetOrigin}${route.path}`;
    try {
      const res = await fetch(fullUrl, {
        method: route.method,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(route.sampleBody),
        signal: AbortSignal.timeout(12_000)
      });
      if (res.status === 402) {
        const body = (await res.json()) as { accepts?: Array<{ payTo?: string; amount?: string }> };
        const payTo = body.accepts?.[0]?.payTo ?? "?";
        const amount = body.accepts?.[0]?.amount ?? "?";
        console.log(`  ✅ [402 OK] ${route.path} -> amount=${amount} microUSDC, payTo=${payTo}`);
        readyRoutes.push(route);
      } else {
        console.log(`  ⏳ [HTTP ${res.status}] ${route.path} -> маршрут ещё не развёрнут на облаке`);
        missingRoutes.push(route.path);
      }
    } catch (err) {
      console.log(`  ❌ [ERR] ${route.path} -> ${err instanceof Error ? err.message : String(err)}`);
      missingRoutes.push(route.path);
    }
  }

  // 2. Проверка x402scan discovery и обновление origin
  console.log("\n🔎 Проверяю индексацию в x402scan...");
  const checkInput = encodeURIComponent(
    JSON.stringify({ "0": { json: { origin: targetOrigin, bustCache: !isDryRun } } })
  );
  const x402CheckRes = await fetch(
    `https://www.x402scan.com/api/trpc/public.resources.checkDiscovery?batch=1&input=${checkInput}`,
    {
      headers: { "x-trpc-source": "nextjs-react" },
      signal: AbortSignal.timeout(12_000)
    }
  );
  const x402CheckText = await x402CheckRes.text();
  console.log(`  x402scan checkDiscovery HTTP ${x402CheckRes.status}: ${x402CheckText.slice(0, 320)}`);

  if (!isDryRun) {
    if (readyRoutes.length === 0) {
      throw new Error("Ни один платный маршрут 402 не ответил на живом сервере — регистрация отменена.");
    }
    console.log("🚀 Отправляю обновление origin в x402scan (registerFromOrigin)...");
    const regRes = await fetch(
      "https://www.x402scan.com/api/trpc/public.resources.registerFromOrigin?batch=1",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-trpc-source": "nextjs-react"
        },
        body: JSON.stringify({ "0": { json: { origin: targetOrigin } } }),
        signal: AbortSignal.timeout(20_000)
      }
    );
    console.log(`  x402scan registerFromOrigin HTTP ${regRes.status}: ${(await regRes.text()).slice(0, 500)}`);
  }

  // 3. Проверка и регистрация новых маршрутов в PayAPI Market (https://payapi.market/agent/search и /api/agent/submit-listing)
  console.log("\n🔎 Проверяю текущие листинги в PayAPI Market...");
  const forceAll = process.argv.includes("--force");
  const listRes = await fetch(
    `https://payapi.market/agent/search?q=${encodeURIComponent("agentguard")}&verified_only=false`,
    { signal: AbortSignal.timeout(10_000) }
  );
  const listJson = (await listRes.json().catch(() => ({}))) as {
    results?: Array<{ name?: string; base_url?: string; payment_verified?: boolean }>;
  };
  const targetHost = new URL(targetOrigin).hostname;
  const existingOnPayApi = (listJson.results ?? []).filter((r) =>
    String(r.base_url ?? "").includes(targetHost)
  );
  const existingUrls = new Set(existingOnPayApi.map((r) => String(r.base_url ?? "").replace(/\/+$/, "")));
  console.log(`  Найдено записей AgentGuard на PayAPI Market: ${existingOnPayApi.length}`);
  for (const item of existingOnPayApi) {
    console.log(`    • ${item.base_url} (verified=${Boolean(item.payment_verified)})`);
  }

  const routesToSubmit = (isDryRun ? routes : readyRoutes).filter(
    (route) => forceAll || !existingUrls.has(`${targetOrigin}${route.path}`)
  );

  if (routesToSubmit.length === 0) {
    console.log("  ✅ Все доступные маршруты уже присутствуют на PayAPI Market.");
  }

  for (const route of routesToSubmit) {
    const routeUrl = `${targetOrigin}${route.path}`;
    const payload = {
      url: routeUrl,
      method: route.method,
      name: route.name,
      description: route.description,
      price: Number((route.amountMicro / 1_000_000).toFixed(6)),
      payTo: config.merchantEvmAddress,
      contact_email: contactEmail,
      category: route.category,
      sample_input: JSON.stringify(route.sampleBody)
    };

    if (isDryRun) {
      console.log(`  🧪 [DRY-RUN PayAPI] ${route.path} ($${payload.price.toFixed(3)} USDC, ${route.category})`);
      continue;
    }

    const subRes = await fetch("https://payapi.market/api/agent/submit-listing", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(15_000)
    });
    const subText = await subRes.text();
    console.log(`  📤 [PayAPI ${subRes.status}] ${route.path} -> ${subText.slice(0, 300)}`);
  }

  if (missingRoutes.length > 0) {
    console.log(
      `\nℹ️ Маршруты ещё не развёрнуты на ${targetOrigin}: ${missingRoutes.join(", ")}. ` +
        `После push на GitHub и деплоя Render повторите: npm.cmd run factory:register-routes`
    );
  } else {
    console.log("\n🎉 Все 6 платных маршрутов (3 модуля) обработаны!");
  }
}

main().catch((err) => {
  console.error("❌ Ошибка register-marketplaces:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
