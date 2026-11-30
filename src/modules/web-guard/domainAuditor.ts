import dns from "node:dns";
import net from "node:net";
import tls from "node:tls";
import { domainToUnicode } from "node:url";
import type { RiskFlag } from "../defi-guard/types.js";
import { decodeHtmlEntities, detectContentSecurityWarnings } from "./extractor.js";
import {
  createPinnedLookup,
  parseAndValidateTargetUrl,
  resolveAndValidatePublicHost,
  safeFetch,
  type ResolvedHostAddress
} from "./ssrf.js";
import type {
  DnsAuditSummary,
  DomainAuditReport,
  QuickWebPingReport,
  SecurityHeadersAudit,
  TlsAuditSummary,
  WebSafetyVerdict
} from "./types.js";

const MULTI_PART_TLDS = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "net.uk",
  "com.au",
  "net.au",
  "org.au",
  "com.br",
  "net.br",
  "org.br",
  "co.jp",
  "co.kr",
  "com.sg",
  "com.tr",
  "co.in",
  "com.mx",
  "co.nz",
  "org.nz",
  "co.za",
  "org.za",
  "com.cn",
  "net.cn",
  "org.cn",
  "com.hk",
  "com.tw",
  "com.co",
  "com.ar",
  "com.pe",
  "com.es",
  "com.pl",
  "com.ru",
  "org.ru",
  "net.ru",
  "com.ua",
  "co.id",
  "co.th",
  "com.vn",
  "com.my",
  "com.ph",
  "com.ng",
  "com.eg",
  "com.sa",
  "com.ae"
]);

const SUSPICIOUS_TLDS = new Set([
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "zip",
  "mov",
  "top",
  "click",
  "loan",
  "work",
  "icu",
  "buzz",
  "xyz",
  "rest",
  "cam"
]);

const PROTECTED_BRANDS: Array<{ brand: string; officialDomains: string[] }> = [
  { brand: "uniswap", officialDomains: ["uniswap.org", "uniswap.io"] },
  { brand: "metamask", officialDomains: ["metamask.io", "consensys.io"] },
  { brand: "coinbase", officialDomains: ["coinbase.com", "base.org"] },
  { brand: "binance", officialDomains: ["binance.com", "binance.us"] },
  { brand: "phantom", officialDomains: ["phantom.app", "phantom.com"] },
  { brand: "ledger", officialDomains: ["ledger.com"] },
  { brand: "trezor", officialDomains: ["trezor.io"] },
  { brand: "opensea", officialDomains: ["opensea.io"] },
  { brand: "aerodrome", officialDomains: ["aerodrome.finance"] },
  { brand: "aave", officialDomains: ["aave.com"] },
  { brand: "lido", officialDomains: ["lido.fi"] },
  { brand: "jupiter", officialDomains: ["jup.ag"] },
  { brand: "raydium", officialDomains: ["raydium.io"] },
  { brand: "ethereum", officialDomains: ["ethereum.org"] },
  { brand: "solana", officialDomains: ["solana.com"] },
  { brand: "paypal", officialDomains: ["paypal.com"] },
  {
    brand: "google",
    officialDomains: [
      "google.com",
      "googleapis.com",
      "gstatic.com",
      "youtube.com",
      "youtu.be",
      "google-analytics.com",
      "googletagmanager.com"
    ]
  },
  { brand: "microsoft", officialDomains: ["microsoft.com", "live.com", "office.com", "azure.com"] },
  { brand: "apple", officialDomains: ["apple.com", "icloud.com"] },
  { brand: "github", officialDomains: ["github.com", "githubusercontent.com", "github.io"] },
  { brand: "openai", officialDomains: ["openai.com", "chatgpt.com"] },
  { brand: "anthropic", officialDomains: ["anthropic.com", "claude.ai"] },
  { brand: "stripe", officialDomains: ["stripe.com"] },
  { brand: "cloudflare", officialDomains: ["cloudflare.com", "pages.dev", "workers.dev"] }
];

/** Самостоятельные легитимные домены с близким лексическим расстоянием до брендов. */
const DISTINCT_LEGIT_DOMAINS = new Set([
  "gitlab.com",
  "apply.com",
  "apps.com",
  "open.ai",
  "strive.com"
]);

const LURE_KEYWORDS = [
  "airdrop",
  "claim",
  "verify",
  "wallet",
  "login",
  "signin",
  "secure",
  "support",
  "restore",
  "sync",
  "connect",
  "reward",
  "kyc",
  "seed"
];

const SECURITY_HEADER_NAMES = [
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
  "cross-origin-opener-policy"
] as const;

/**
 * Выделяет корневой регистрируемый домен (например app.uniswap.org -> uniswap.org, foo.co.uk -> foo.co.uk).
 */
export function extractRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.+$/, "").replace(/^\[|\]$/g, "");
  if (net.isIP(clean) !== 0) return clean;
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

function normalizeHomoglyphs(input: string, oneReplacement: "l" | "i" = "l"): string {
  return input
    .toLowerCase()
    // Кириллические, греческие и тюркские омоглифы для детекта IDN/Punycode-фишинга
    .replace(/а/g, "a")
    .replace(/е/g, "e")
    .replace(/є/g, "e")
    .replace(/о/g, "o")
    .replace(/р/g, "p")
    .replace(/с/g, "c")
    .replace(/х/g, "x")
    .replace(/у/g, "y")
    .replace(/і/g, "i")
    .replace(/ї/g, "i")
    .replace(/ı/g, "i")
    .replace(/к/g, "k")
    .replace(/м/g, "m")
    .replace(/т/g, "t")
    .replace(/в/g, "b")
    .replace(/н/g, "h")
    .replace(/п/g, "n")
    .replace(/ѕ/g, "s")
    .replace(/ј/g, "j")
    .replace(/α/g, "a")
    .replace(/ο/g, "o")
    .replace(/ε/g, "e")
    .replace(/ρ/g, "p")
    .replace(/τ/g, "t")
    .replace(/ι/g, "i")
    .replace(/ν/g, "v")
    .replace(/κ/g, "k")
    .replace(/χ/g, "x")
    // Типичные ASCII-подмены цифр и символов
    .replace(/0/g, "o")
    .replace(/1/g, oneReplacement)
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .replace(/@/g, "a")
    .replace(/rn/g, "m")
    .replace(/vv/g, "w");
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

const CORE_DOMAIN_TLDS = new Set(["com", "org", "net"]);

const SUBDOMAIN_IMPERSONATION_PREFIXES = new Set([
  "www",
  "app",
  "m",
  "my",
  "web",
  "portal",
  "account",
  "accounts",
  "auth",
  "pay",
  "swap",
  "trade",
  "bridge",
  "stake",
  "wallet",
  "support",
  "security",
  "claim",
  "verify",
  "login",
  "signin"
]);

/** Высокорисковые токены в корневом домене или пути при наличии бренда в поддомене (исключая общие dev/docs слова). */
const ROOT_AND_PATH_PHISHING_TOKENS = new Set([
  "account",
  "accounts",
  "auth",
  "portal",
  "security",
  "pay",
  "swap",
  "bridge",
  "stake",
  "trade",
  "wallet",
  "support",
  "claim",
  "verify",
  "login",
  "signin",
  "airdrop",
  "restore",
  "sync",
  "connect",
  "reward",
  "kyc",
  "seed",
  "update",
  "billing",
  "recovery",
  "recover",
  "unlock",
  "refund"
]);

const DISTINCT_LEGIT_SUBDOMAIN_LABELS = new Set([
  "gitlab",
  "apply",
  "apps",
  "strive",
  "open",
  "apples",
  "stripes",
  "googler"
]);

const MULTI_TENANT_HOSTING_DOMAINS = new Set([
  "github.io",
  "gitlab.io",
  "pages.dev",
  "workers.dev",
  "vercel.app",
  "netlify.app",
  "web.app",
  "firebaseapp.com",
  "herokuapp.com",
  "onrender.com",
  "fly.dev",
  "railway.app",
  "duckdns.org",
  "trycloudflare.com",
  "ngrok-free.app"
]);

function isOfficialBrandDomain(registrableDomain: string, officialDomains: string[]): boolean {
  return officialDomains.some(
    (official) => registrableDomain === official || registrableDomain.endsWith(`.${official}`)
  );
}

function matchesBrandLabel(
  rawLabel: string,
  normL: string,
  normI: string,
  target: string,
  allowTypo: boolean,
  nextTldForWhitelist?: string
): boolean {
  if (normL === target || normI === target) return true;
  if (allowTypo && target.length >= 5) {
    if (nextTldForWhitelist && DISTINCT_LEGIT_DOMAINS.has(`${rawLabel}.${nextTldForWhitelist}`)) {
      return false;
    }
    if (DISTINCT_LEGIT_SUBDOMAIN_LABELS.has(rawLabel)) {
      return false;
    }
    return levenshtein(rawLabel, target) <= 1;
  }
  return false;
}

/**
 * Проверяет подмену официального домена бренда внутри меток поддомена
 * (например, paypal.com.evil-domain.xyz, uniswap.org.scam.top, paypal.com-portal.evil.com, paypal.com.de).
 */
function hasBrandDomainInSubdomain(
  entry: { brand: string; officialDomains: string[] },
  unicodeSubdomainLabels: string[],
  normSubL: string[],
  normSubI: string[],
  normalizedPrimaryL: string,
  normalizedPrimaryI: string
): boolean {
  if (normSubL.length === 0) return false;

  // 1. Полная последовательность меток официального домена внутри поддоменов (paypal.com.evil.xyz, app.uniswap.org.evil.com)
  for (const official of entry.officialDomains) {
    const offParts = official.split(".").filter(Boolean);
    if (offParts.length < 2 || normSubL.length < offParts.length) continue;

    for (let i = 0; i <= normSubL.length - offParts.length; i++) {
      if (
        offParts.every((part, idx) => normSubL[i + idx] === part) ||
        offParts.every((part, idx) => normSubI[i + idx] === part)
      ) {
        return true;
      }

      if (offParts.length === 2 && offParts[0].length >= 5) {
        const subRaw = unicodeSubdomainLabels[i];
        const subTld = normSubL[i + 1];
        const combined = `${subRaw}.${subTld}`;
        if (
          subTld === offParts[1] &&
          !DISTINCT_LEGIT_DOMAINS.has(combined) &&
          levenshtein(subRaw, offParts[0]) <= 1
        ) {
          return true;
        }
      }
    }
  }

  // 2. Смежные пары (метка_i, следующая_метка) — охватывает как соседние поддомены (paypal.com-portal.evil.com),
  // так и границу с корневым доменом (paypal.com.de, paypal.com-portal.com, metamask.io-bridge.evil.com)
  const officialTlds = new Set<string>(CORE_DOMAIN_TLDS);
  const brandPrefixes = new Set<string>([entry.brand]);
  for (const official of entry.officialDomains) {
    const offParts = official.split(".").filter(Boolean);
    if (offParts.length === 2) {
      brandPrefixes.add(offParts[0]);
      officialTlds.add(offParts[1]);
    }
  }

  for (let i = 0; i < normSubL.length; i++) {
    const rawSub = unicodeSubdomainLabels[i];
    const subL = normSubL[i];
    const subI = normSubI[i];
    const nextNormL = i + 1 < normSubL.length ? normSubL[i + 1] : normalizedPrimaryL;
    const nextNormI = i + 1 < normSubI.length ? normSubI[i + 1] : normalizedPrimaryI;

    for (const candidateTld of officialTlds) {
      const nextMatchesTld =
        nextNormL === candidateTld ||
        nextNormI === candidateTld ||
        nextNormL.startsWith(`${candidateTld}-`) ||
        nextNormI.startsWith(`${candidateTld}-`);
      if (!nextMatchesTld) continue;

      for (const prefix of brandPrefixes) {
        if (matchesBrandLabel(rawSub, subL, subI, prefix, true, candidateTld)) {
          return true;
        }
      }
    }
  }

  return false;
}

/**
 * Проводит лексический антифишинг-анализ URL и имени хоста (учётные данные в URL, punycode, омоглифы, тайпсквоттинг).
 */
export function analyzeLexicalAntiPhishing(urlObj: URL): DomainAuditReport["antiPhishing"] {
  const hostname = urlObj.hostname.toLowerCase().replace(/\.+$/, "").replace(/^\[|\]$/g, "");
  const isIpLiteralHost = net.isIP(hostname) !== 0;
  const registrableDomain = extractRegistrableDomain(hostname);
  const labels = isIpLiteralHost ? [] : hostname.split(".").filter(Boolean);
  const tld = labels.length > 0 ? labels[labels.length - 1] : "";
  const subdomainDepth = isIpLiteralHost ? 0 : Math.max(0, labels.length - 2);
  const isPunycodeIdn = labels.some((l) => l.startsWith("xn--")) || /[^\x00-\x7f]/.test(hostname);
  const hasEmbeddedCredentials = Boolean(urlObj.username || urlObj.password);
  const suspiciousTld = Boolean(tld && SUSPICIOUS_TLDS.has(tld));

  let lookalikeBrand: string | null = null;
  if (!isIpLiteralHost && !DISTINCT_LEGIT_DOMAINS.has(registrableDomain)) {
    const unicodeHost = (domainToUnicode(hostname) || hostname).toLowerCase();
    const unicodeRegistrable = extractRegistrableDomain(unicodeHost);
    const primaryLabel = registrableDomain.split(".")[0] ?? "";
    const unicodePrimary = unicodeRegistrable.split(".")[0] ?? primaryLabel;
    const normalizedPrimary = normalizeHomoglyphs(primaryLabel, "l");
    const normalizedPrimaryI = normalizeHomoglyphs(primaryLabel, "i");
    const normalizedUnicodePrimary = normalizeHomoglyphs(unicodePrimary, "l");
    const normalizedUnicodePrimaryI = normalizeHomoglyphs(unicodePrimary, "i");
    const fullLowerHost = normalizeHomoglyphs(unicodeHost, "l");
    const fullLowerHostI = normalizeHomoglyphs(unicodeHost, "i");

    const unicodeLabels = unicodeHost.split(".").filter(Boolean);
    const unicodeRegistrableLabels = unicodeRegistrable.split(".").filter(Boolean);
    const unicodeSubdomainLabels = unicodeLabels.slice(
      0,
      Math.max(0, unicodeLabels.length - unicodeRegistrableLabels.length)
    );
    const normSubL = unicodeSubdomainLabels.map((l) => normalizeHomoglyphs(l, "l"));
    const normSubI = unicodeSubdomainLabels.map((l) => normalizeHomoglyphs(l, "i"));

    const primaryTokens = unicodePrimary.split(/[-_]+/).filter(Boolean);
    const pathTokens = urlObj.pathname.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    const hasPhishingContextToken =
      primaryTokens.some((t) => ROOT_AND_PATH_PHISHING_TOKENS.has(t)) ||
      pathTokens.some((t) => ROOT_AND_PATH_PHISHING_TOKENS.has(t));
    const onMultiTenantHost = MULTI_TENANT_HOSTING_DOMAINS.has(registrableDomain);

    for (const entry of PROTECTED_BRANDS) {
      const isOfficial = isOfficialBrandDomain(registrableDomain, entry.officialDomains);
      const isOfficialMultiTenant = isOfficial && onMultiTenantHost;
      if (isOfficial && !isOfficialMultiTenant) continue;

      // Для платформ вроде github.io / pages.dev / workers.dev не пропускаем фишинг в пользовательских поддоменах
      // (например, github-login.github.io, cloudflare-verify.pages.dev), но сохраняем my-project.github.io и github.github.io
      if (isOfficialMultiTenant) {
        if (
          unicodeSubdomainLabels.length === 0 ||
          (unicodeSubdomainLabels.length === 1 && unicodeSubdomainLabels[0] === entry.brand)
        ) {
          continue;
        }
        if (
          hasBrandDomainInSubdomain(
            entry,
            unicodeSubdomainLabels,
            normSubL,
            normSubI,
            normalizedPrimary,
            normalizedPrimaryI
          )
        ) {
          lookalikeBrand = entry.brand;
          break;
        }
        const subImpersonation = unicodeSubdomainLabels.some((rawSub, idx) => {
          const nL = normSubL[idx];
          const nI = normSubI[idx];
          if (nL === entry.brand || nI === entry.brand) return true;
          const hasHyphenBrand =
            nL.includes(`${entry.brand}-`) ||
            nL.includes(`-${entry.brand}`) ||
            nI.includes(`${entry.brand}-`) ||
            nI.includes(`-${entry.brand}`);
          if (!hasHyphenBrand) return false;
          const subTokens = nL.split(/[-_]+/).filter(Boolean);
          return (
            subTokens.some((t) => ROOT_AND_PATH_PHISHING_TOKENS.has(t) || SUBDOMAIN_IMPERSONATION_PREFIXES.has(t)) ||
            hasPhishingContextToken
          );
        });
        if (subImpersonation) {
          lookalikeBrand = entry.brand;
          break;
        }
        continue;
      }

      // При наличии Punycode/не-ASCII символов проверяем декодированный Unicode-омоглиф
      if (
        isPunycodeIdn &&
        (levenshtein(normalizedUnicodePrimary, entry.brand) <= 1 ||
          levenshtein(normalizedUnicodePrimaryI, entry.brand) <= 1)
      ) {
        lookalikeBrand = entry.brand;
        break;
      }

      if (normalizedPrimaryI === entry.brand) {
        lookalikeBrand = entry.brand;
        break;
      }

      if (entry.brand.length >= 5) {
        const distRaw = levenshtein(primaryLabel, entry.brand);
        const distNorm = Math.min(
          levenshtein(normalizedPrimary, entry.brand),
          levenshtein(normalizedPrimaryI, entry.brand)
        );
        const maxDistRaw = entry.brand.length >= 7 ? 2 : 1;
        if (
          (distRaw > 0 && distRaw <= maxDistRaw && Math.abs(primaryLabel.length - entry.brand.length) <= 1) ||
          distNorm === 0 ||
          (entry.brand.length >= 7 && distNorm <= 1)
        ) {
          lookalikeBrand = entry.brand;
          break;
        }
      }

      // Имперсонация официального домена бренда в поддоменах (paypal.com.evil-domain.xyz, uniswap.org.scam.top, paypal.com.de)
      if (
        hasBrandDomainInSubdomain(
          entry,
          unicodeSubdomainLabels,
          normSubL,
          normSubI,
          normalizedPrimary,
          normalizedPrimaryI
        )
      ) {
        lookalikeBrand = entry.brand;
        break;
      }

      // Одиночный бренд в поддомене (<brand>.evil) опасен при наличии фишинг-признаков,
      // но безопасные поддомены вроде github.example.com не должны давать ложных срабатываний
      const brandIdxNorm = normSubL.findIndex(
        (lbl, idx) => lbl === entry.brand || normSubI[idx] === entry.brand
      );
      if (brandIdxNorm !== -1) {
        const brandExactInRaw = unicodeSubdomainLabels[brandIdxNorm] === entry.brand;
        const hasImpersonationPrefix = normSubL.some(
          (lbl, idx) => idx !== brandIdxNorm && SUBDOMAIN_IMPERSONATION_PREFIXES.has(lbl)
        );
        if (
          !brandExactInRaw ||
          suspiciousTld ||
          unicodeSubdomainLabels.length >= 3 ||
          hasImpersonationPrefix ||
          hasPhishingContextToken ||
          onMultiTenantHost
        ) {
          lookalikeBrand = entry.brand;
          break;
        }
      } else if (entry.brand.length >= 6) {
        const typoIdx = unicodeSubdomainLabels.findIndex(
          (rawSub, idx) =>
            !DISTINCT_LEGIT_SUBDOMAIN_LABELS.has(rawSub) &&
            (levenshtein(rawSub, entry.brand) <= 1 ||
              levenshtein(normSubL[idx], entry.brand) <= 1 ||
              levenshtein(normSubI[idx], entry.brand) <= 1)
        );
        if (typoIdx !== -1) {
          const hasImpersonationPrefix = normSubL.some(
            (lbl, idx) => idx !== typoIdx && SUBDOMAIN_IMPERSONATION_PREFIXES.has(lbl)
          );
          if (
            suspiciousTld ||
            onMultiTenantHost ||
            hasImpersonationPrefix ||
            hasPhishingContextToken ||
            isPunycodeIdn
          ) {
            lookalikeBrand = entry.brand;
            break;
          }
        }
      }

      if (
        fullLowerHost.includes(`${entry.brand}-`) ||
        fullLowerHost.includes(`-${entry.brand}`) ||
        fullLowerHostI.includes(`${entry.brand}-`) ||
        fullLowerHostI.includes(`-${entry.brand}`) ||
        ((fullLowerHost.includes(entry.brand) || fullLowerHostI.includes(entry.brand)) &&
          LURE_KEYWORDS.some((kw) => fullLowerHost.includes(kw) || urlObj.pathname.toLowerCase().includes(kw)))
      ) {
        lookalikeBrand = entry.brand;
        break;
      }
    }
  }

  return {
    hasEmbeddedCredentials,
    isIpLiteralHost,
    isPunycodeIdn,
    lookalikeBrand,
    suspiciousTld,
    subdomainDepth,
    suspiciousContentSignals: []
  };
}

async function withTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise.catch(() => fallback),
      new Promise<T>((resolve) => {
        timer = setTimeout(() => resolve(fallback), ms);
      })
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Запрашивает DNS-записи заданного типа через публичный DoH (dns.google) при сбое локального системного резолвера.
 */
async function queryDohRecords(name: string, typeCode: "A" | "AAAA" | "MX" | "NS" | "TXT"): Promise<string[]> {
  try {
    const res = await safeFetch(
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${typeCode}`,
      { timeoutMs: 2_500, maxBytes: 128_000, maxRedirects: 1 }
    );
    if (res.status !== 200) return [];
    const parsed = JSON.parse(res.bodyText) as {
      Answer?: Array<{ type?: number; data?: string }>;
    };
    const expectedNum =
      typeCode === "A" ? 1 : typeCode === "AAAA" ? 28 : typeCode === "MX" ? 15 : typeCode === "NS" ? 2 : 16;
    return (parsed.Answer ?? [])
      .filter((a) => a.type === expectedNum && typeof a.data === "string")
      .map((a) => a.data!.trim().replace(/^"|"$/g, "").replace(/\.$/, ""));
  } catch {
    return [];
  }
}

/**
 * Выполняет DNS-аудит домена (A, AAAA, MX, NS, CAA, SPF и DMARC) без падения при отсутствии отдельных типов записей.
 */
async function inspectDnsRecords(
  hostname: string,
  registrableDomain: string,
  resolvedIps: ResolvedHostAddress[]
): Promise<DnsAuditSummary> {
  if (net.isIP(hostname) !== 0) {
    return {
      resolvedIps,
      aRecords: resolvedIps.filter((i) => i.family === 4).map((i) => i.address),
      aaaaRecords: resolvedIps.filter((i) => i.family === 6).map((i) => i.address),
      mxRecords: [],
      nsRecords: [],
      caaRecords: [],
      hasSpf: false,
      spfRecord: null,
      hasDmarc: false,
      dmarcRecord: null,
      dmarcPolicy: null
    };
  }

  let [aRecords, aaaaRecords, mxHost, mxRoot, nsHost, nsRoot, txtHost, txtRoot, dmarcTxt, caaHost, caaRoot] =
    await Promise.all([
      withTimeout(dns.promises.resolve4(hostname), 3_000, [] as string[]),
      withTimeout(dns.promises.resolve6(hostname), 3_000, [] as string[]),
      withTimeout(dns.promises.resolveMx(hostname), 3_000, [] as dns.MxRecord[]),
      hostname !== registrableDomain
        ? withTimeout(dns.promises.resolveMx(registrableDomain), 3_000, [] as dns.MxRecord[])
        : Promise.resolve([] as dns.MxRecord[]),
      withTimeout(dns.promises.resolveNs(hostname), 3_000, [] as string[]),
      hostname !== registrableDomain
        ? withTimeout(dns.promises.resolveNs(registrableDomain), 3_000, [] as string[])
        : Promise.resolve([] as string[]),
      withTimeout(dns.promises.resolveTxt(hostname), 3_000, [] as string[][]),
      hostname !== registrableDomain
        ? withTimeout(dns.promises.resolveTxt(registrableDomain), 3_000, [] as string[][])
        : Promise.resolve([] as string[][]),
      withTimeout(dns.promises.resolveTxt(`_dmarc.${registrableDomain}`), 3_000, [] as string[][]),
      withTimeout(dns.promises.resolveCaa(hostname), 3_000, [] as dns.CaaRecord[]),
      hostname !== registrableDomain
        ? withTimeout(dns.promises.resolveCaa(registrableDomain), 3_000, [] as dns.CaaRecord[])
        : Promise.resolve([] as dns.CaaRecord[])
    ]);

  let mxMerged = (mxHost.length > 0 ? mxHost : mxRoot).sort((a, b) => a.priority - b.priority);
  let nsMerged = nsHost.length > 0 ? nsHost : nsRoot;
  const caaMerged = caaHost.length > 0 ? caaHost : caaRoot;

  let flatTxt = [...txtHost, ...txtRoot].map((chunks) => chunks.join(""));
  let spfRecord = flatTxt.find((rec) => rec.toLowerCase().startsWith("v=spf1")) ?? null;

  let flatDmarc = dmarcTxt.map((chunks) => chunks.join(""));
  let dmarcRecord = flatDmarc.find((rec) => rec.toLowerCase().startsWith("v=dmarc1")) ?? null;

  // Если локальный резолвер вернул пустоту или TUN fake-IP (198.18.x.x), добираем реальные записи через DoH
  const looksLikeTunFakeIp =
    aRecords.length > 0 && aRecords.every((ip) => ip.startsWith("198.18.") || ip.startsWith("198.19."));
  if ((nsMerged.length === 0 && mxMerged.length === 0 && !spfRecord && !dmarcRecord) || looksLikeTunFakeIp) {
    const [dohA, dohAaaa, dohNs, dohMx, dohTxt, dohDmarc] = await Promise.all([
      looksLikeTunFakeIp || aRecords.length === 0 ? queryDohRecords(hostname, "A") : Promise.resolve([]),
      aaaaRecords.length === 0 ? queryDohRecords(hostname, "AAAA") : Promise.resolve([]),
      nsMerged.length === 0 ? queryDohRecords(registrableDomain, "NS") : Promise.resolve([]),
      mxMerged.length === 0 ? queryDohRecords(registrableDomain, "MX") : Promise.resolve([]),
      !spfRecord ? queryDohRecords(registrableDomain, "TXT") : Promise.resolve([]),
      !dmarcRecord ? queryDohRecords(`_dmarc.${registrableDomain}`, "TXT") : Promise.resolve([])
    ]);

    if (dohA.length > 0) aRecords = dohA;
    if (dohAaaa.length > 0) aaaaRecords = dohAaaa;
    if (dohNs.length > 0) nsMerged = dohNs;
    if (dohMx.length > 0) {
      mxMerged = dohMx
        .map((line) => {
          const parts = line.split(/\s+/);
          const priority = Number(parts[0]);
          const exchange = parts.slice(1).join(" ").replace(/\.$/, "");
          return Number.isFinite(priority) && exchange ? { priority, exchange } : null;
        })
        .filter((x): x is dns.MxRecord => x !== null)
        .sort((a, b) => a.priority - b.priority);
    }
    if (dohTxt.length > 0) {
      flatTxt = [...flatTxt, ...dohTxt];
      spfRecord = flatTxt.find((rec) => rec.toLowerCase().startsWith("v=spf1")) ?? spfRecord;
    }
    if (dohDmarc.length > 0) {
      flatDmarc = [...flatDmarc, ...dohDmarc];
      dmarcRecord = flatDmarc.find((rec) => rec.toLowerCase().startsWith("v=dmarc1")) ?? dmarcRecord;
    }
  }

  const dmarcMatch = dmarcRecord?.match(/\bp=([a-zA-Z]+)/i);
  const dmarcPolicy = dmarcMatch ? dmarcMatch[1].toLowerCase() : null;

  return {
    resolvedIps,
    aRecords: aRecords.length > 0 ? aRecords : resolvedIps.filter((i) => i.family === 4).map((i) => i.address),
    aaaaRecords:
      aaaaRecords.length > 0 ? aaaaRecords : resolvedIps.filter((i) => i.family === 6).map((i) => i.address),
    mxRecords: mxMerged.slice(0, 10).map((m) => ({ exchange: m.exchange, priority: m.priority })),
    nsRecords: nsMerged.slice(0, 10),
    caaRecords: caaMerged.slice(0, 10).map((c) => ({
      critical: c.critical,
      issue: c.issue,
      issuewild: c.issuewild,
      iodef: c.iodef
    })),
    hasSpf: Boolean(spfRecord),
    spfRecord,
    hasDmarc: Boolean(dmarcRecord),
    dmarcRecord,
    dmarcPolicy
  };
}

/**
 * Проводит прямой TLS-аудит сертификата и протокола на порту 443 с привязкой сокета к проверенному IP (anti-SSRF).
 */
export async function inspectTlsCertificate(
  hostname: string,
  selectedIp: ResolvedHostAddress,
  port = 443
): Promise<TlsAuditSummary> {
  const unbracketed = hostname.replace(/^\[|\]$/g, "");
  return new Promise<TlsAuditSummary>((resolve) => {
    let settled = false;
    const done = (summary: TlsAuditSummary) => {
      if (settled) return;
      settled = true;
      resolve(summary);
    };

    const socket = tls.connect({
      host: unbracketed,
      port,
      servername: net.isIP(unbracketed) === 0 ? unbracketed : undefined,
      rejectUnauthorized: false,
      lookup: createPinnedLookup(selectedIp) as unknown as tls.ConnectionOptions["lookup"]
    });

    socket.setTimeout(5_000, () => {
      socket.destroy();
      done({
        tlsSupported: false,
        protocol: null,
        cipher: null,
        authorized: false,
        authorizationError: "TLS_TIMEOUT",
        hostnameMatchesCert: false,
        selfSigned: false,
        expired: false,
        notYetValid: false,
        daysRemaining: null,
        validFrom: null,
        validTo: null,
        subjectCn: null,
        issuerOrg: null,
        issuerCn: null,
        subjectAltNames: [],
        fingerprint256: null,
        error: "TLS handshake timed out after 5000ms"
      });
    });

    socket.on("secureConnect", () => {
      try {
        const peerCert = socket.getPeerCertificate(false);
        const protocol = socket.getProtocol() ?? null;
        const cipherInfo = socket.getCipher();
        const authError = socket.authorizationError ? String(socket.authorizationError) : null;
        const authorized = socket.authorized;

        const validFromMs = peerCert?.valid_from ? Date.parse(peerCert.valid_from) : Number.NaN;
        const validToMs = peerCert?.valid_to ? Date.parse(peerCert.valid_to) : Number.NaN;
        const nowMs = Date.now();
        const expired = Number.isFinite(validToMs) ? validToMs < nowMs : false;
        const notYetValid = Number.isFinite(validFromMs) ? validFromMs > nowMs : false;
        const daysRemaining = Number.isFinite(validToMs)
          ? Math.floor((validToMs - nowMs) / 86_400_000)
          : null;

        let hostnameMatchesCert = true;
        if (peerCert && peerCert.subject) {
          const identityErr = tls.checkServerIdentity(unbracketed, peerCert);
          hostnameMatchesCert = identityErr === undefined;
        } else {
          hostnameMatchesCert = false;
        }

        const subjectCn = peerCert?.subject?.CN ? String(peerCert.subject.CN) : null;
        const issuerCn = peerCert?.issuer?.CN ? String(peerCert.issuer.CN) : null;
        const issuerOrg = peerCert?.issuer?.O ? String(peerCert.issuer.O) : null;

        const selfSigned =
          authError === "DEPTH_ZERO_SELF_SIGNED_CERT" ||
          authError === "SELF_SIGNED_CERT_IN_CHAIN" ||
          Boolean(subjectCn && issuerCn && subjectCn === issuerCn && !authorized);

        const sanRaw = peerCert?.subjectaltname ?? "";
        const subjectAltNames = sanRaw
          ? sanRaw
              .split(",")
              .map((s) => s.trim().replace(/^DNS:/i, "").replace(/^IP Address:/i, ""))
              .filter(Boolean)
              .slice(0, 20)
          : [];

        socket.end();
        done({
          tlsSupported: true,
          protocol,
          cipher: cipherInfo?.name ?? null,
          authorized,
          authorizationError: authError,
          hostnameMatchesCert,
          selfSigned,
          expired,
          notYetValid,
          daysRemaining,
          validFrom: Number.isFinite(validFromMs) ? new Date(validFromMs).toISOString() : null,
          validTo: Number.isFinite(validToMs) ? new Date(validToMs).toISOString() : null,
          subjectCn,
          issuerOrg,
          issuerCn,
          subjectAltNames,
          fingerprint256: peerCert?.fingerprint256 ?? null
        });
      } catch (err) {
        socket.destroy();
        done({
          tlsSupported: false,
          protocol: null,
          cipher: null,
          authorized: false,
          authorizationError: "TLS_PARSE_ERROR",
          hostnameMatchesCert: false,
          selfSigned: false,
          expired: false,
          notYetValid: false,
          daysRemaining: null,
          validFrom: null,
          validTo: null,
          subjectCn: null,
          issuerOrg: null,
          issuerCn: null,
          subjectAltNames: [],
          fingerprint256: null,
          error: err instanceof Error ? err.message : String(err)
        });
      }
    });

    socket.on("error", (err) => {
      socket.destroy();
      done({
        tlsSupported: false,
        protocol: null,
        cipher: null,
        authorized: false,
        authorizationError: "TLS_CONNECT_FAILED",
        hostnameMatchesCert: false,
        selfSigned: false,
        expired: false,
        notYetValid: false,
        daysRemaining: null,
        validFrom: null,
        validTo: null,
        subjectCn: null,
        issuerOrg: null,
        issuerCn: null,
        subjectAltNames: [],
        fingerprint256: null,
        error: err.message
      });
    });
  });
}

function evaluateSecurityHeaders(
  headers: Record<string, string>,
  httpsEnforced: boolean
): SecurityHeadersAudit {
  const present: Record<string, string> = {};
  const missing: string[] = [];

  for (const name of SECURITY_HEADER_NAMES) {
    const val = headers[name];
    if (val) {
      present[name] = val.slice(0, 300);
    } else {
      missing.push(name);
    }
  }

  let score = 0;
  if (httpsEnforced) score += 20;
  if (present["strict-transport-security"]) score += 20;
  if (present["content-security-policy"]) score += 20;
  if (present["x-frame-options"]) score += 12;
  if (present["x-content-type-options"]?.toLowerCase().includes("nosniff")) score += 12;
  if (present["referrer-policy"]) score += 8;
  if (present["permissions-policy"] || present["cross-origin-opener-policy"]) score += 8;

  return {
    score: Math.min(100, score),
    httpsEnforced,
    present,
    missing,
    serverBanner: headers["server"] ?? null,
    poweredByBanner: headers["x-powered-by"] ?? null
  };
}

/**
 * Запрашивает возраст домена и регистратора из публичного RDAP (без API-ключа, с защитой от SSRF).
 */
async function fetchRdapMetadata(
  registrableDomain: string
): Promise<{ domainAgeDays: number | null; registrar: string | null }> {
  if (net.isIP(registrableDomain) !== 0) {
    return { domainAgeDays: null, registrar: null };
  }
  try {
    const res = await safeFetch(`https://rdap.org/domain/${encodeURIComponent(registrableDomain)}`, {
      timeoutMs: 3_000,
      maxBytes: 256_000,
      maxRedirects: 3
    });
    if (res.status !== 200) return { domainAgeDays: null, registrar: null };
    const json = JSON.parse(res.bodyText) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      entities?: Array<{ roles?: string[]; vcardArray?: unknown[] }>;
    };

    const regEvent = json.events?.find((e) => e.eventAction === "registration" && e.eventDate);
    let domainAgeDays: number | null = null;
    if (regEvent?.eventDate) {
      const regMs = Date.parse(regEvent.eventDate);
      if (Number.isFinite(regMs)) {
        domainAgeDays = Math.max(0, Math.floor((Date.now() - regMs) / 86_400_000));
      }
    }

    let registrar: string | null = null;
    const registrarEnt = json.entities?.find((e) => Array.isArray(e.roles) && e.roles.includes("registrar"));
    if (registrarEnt && Array.isArray(registrarEnt.vcardArray)) {
      const fields = registrarEnt.vcardArray[1];
      if (Array.isArray(fields)) {
        const fnField = fields.find((f) => Array.isArray(f) && f[0] === "fn");
        if (Array.isArray(fnField) && typeof fnField[3] === "string") {
          registrar = fnField[3];
        }
      }
    }
    return { domainAgeDays, registrar };
  } catch {
    return { domainAgeDays: null, registrar: null };
  }
}

/**
 * Быстрая бесплатная проверка доступности, HTTPS и базовой безопасности URL (quick_web_ping).
 */
export async function runQuickWebPing(targetInput: string): Promise<QuickWebPingReport> {
  const parsed = parseAndValidateTargetUrl(targetInput);
  const lexical = analyzeLexicalAntiPhishing(parsed);

  const fetched = await safeFetch(parsed.toString(), {
    method: "GET",
    timeoutMs: 7_000,
    maxBytes: 250_000,
    maxRedirects: 5
  });

  const titleMatch = fetched.bodyText.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeHtmlEntities(titleMatch[1].replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim() : null;
  const finalUrlObj = new URL(fetched.finalUrl);
  const httpsUsed = finalUrlObj.protocol === "https:";
  const headersAudit = evaluateSecurityHeaders(fetched.headers, httpsUsed);

  const warnings: string[] = [];
  let quickStatus: QuickWebPingReport["quickStatus"] = "OK";

  if (lexical.hasEmbeddedCredentials) {
    warnings.push("Embedded username/password credentials in URL (phishing deception pattern).");
    quickStatus = "DANGER";
  }
  if (lexical.lookalikeBrand) {
    warnings.push(`Potential brand impersonation / lookalike domain targeting "${lexical.lookalikeBrand}".`);
    quickStatus = "DANGER";
  }
  if (lexical.isPunycodeIdn) {
    warnings.push("Internationalized Punycode (xn--) hostname detected — verify against homograph phishing.");
    if (quickStatus === "OK") quickStatus = "CAUTION";
  }
  if (lexical.isIpLiteralHost) {
    warnings.push("URL uses a raw IP address instead of a domain name.");
    if (quickStatus === "OK") quickStatus = "CAUTION";
  }
  if (!httpsUsed) {
    warnings.push("Final URL is served over unencrypted HTTP without HTTPS redirect.");
    if (quickStatus === "OK") quickStatus = "CAUTION";
  }
  if (fetched.status >= 400) {
    warnings.push(`Target returned HTTP ${fetched.status}.`);
    if (quickStatus === "OK") quickStatus = "CAUTION";
  }

  return {
    requestedTarget: targetInput.trim(),
    finalUrl: fetched.finalUrl,
    hostname: finalUrlObj.hostname,
    httpStatus: fetched.status,
    httpsUsed,
    redirectCount: fetched.redirectChain.length,
    title,
    contentType: fetched.contentType,
    securityHeadersPresent: Object.keys(headersAudit.present).length,
    quickStatus,
    headline: `${finalUrlObj.hostname} -> HTTP ${fetched.status} (${httpsUsed ? "HTTPS" : "HTTP"}), headers ${Object.keys(headersAudit.present).length}/7, status ${quickStatus}`,
    warnings,
    upgradeHint:
      "Call web_extract_markdown ($0.005 USDC) for clean Markdown + contacts/links or domain_security_audit ($0.012 USDC) for full DNS, TLS cert, headers & anti-phishing audit.",
    scannedAt: new Date().toISOString()
  };
}

/**
 * Проводит глубокий аудит домена или URL: DNS (SPF/DMARC/CAA), SSL/TLS-сертификат,
 * заголовки безопасности HTTP, возраст домена RDAP и антифишинг-проверки.
 */
export async function runDomainSecurityAudit(targetInput: string): Promise<DomainAuditReport> {
  const parsed = parseAndValidateTargetUrl(targetInput);
  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, "").replace(/^\[|\]$/g, "");
  const registrableDomain = extractRegistrableDomain(hostname);

  const { allIps, selectedIp } = await resolveAndValidatePublicHost(hostname);
  const antiPhishing = analyzeLexicalAntiPhishing(parsed);
  const sourcesUsed = ["dns-native", "ssrf-guard"];

  const tlsPort = parsed.protocol === "https:" && parsed.port ? Number(parsed.port) : 443;

  const [dnsSummary, tlsSummary, rdapInfo, httpResult] = await Promise.all([
    inspectDnsRecords(hostname, registrableDomain, allIps),
    inspectTlsCertificate(hostname, selectedIp, tlsPort),
    fetchRdapMetadata(registrableDomain),
    safeFetch(parsed.toString(), {
      method: "GET",
      timeoutMs: 9_000,
      maxBytes: 400_000,
      maxRedirects: 5
    })
      .then((res) => ({ ok: true as const, res }))
      .catch((err) => ({ ok: false as const, error: err instanceof Error ? err.message : String(err) }))
  ]);

  if (tlsSummary.tlsSupported) sourcesUsed.push("tls-handshake");
  if (rdapInfo.domainAgeDays !== null || rdapInfo.registrar) sourcesUsed.push("rdap");

  let finalUrl: string | null = null;
  let httpStatus: number | null = null;
  let redirectChain: string[] = [];
  let rawHeaders: Record<string, string> = {};

  if (httpResult.ok) {
    sourcesUsed.push("http-headers");
    finalUrl = httpResult.res.finalUrl;
    httpStatus = httpResult.res.status;
    redirectChain = httpResult.res.redirectChain;
    rawHeaders = httpResult.res.headers;

    if (httpResult.res.contentType.toLowerCase().includes("html")) {
      const contentWarnings = detectContentSecurityWarnings(
        httpResult.res.bodyText,
        httpResult.res.bodyText.replace(/<[^>]+>/g, " ")
      );
      antiPhishing.suspiciousContentSignals.push(...contentWarnings);

      // Проверяем скрытый meta-refresh редирект на сторонний домен
      const metaRefresh = httpResult.res.bodyText.match(
        /<meta\b[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["'][^"']*url\s*=\s*([^"'\s>]+)/i
      );
      if (metaRefresh) {
        try {
          const destHost = new URL(metaRefresh[1], finalUrl).hostname.toLowerCase();
          if (extractRegistrableDomain(destHost) !== registrableDomain) {
            antiPhishing.suspiciousContentSignals.push(
              `HTML meta-refresh redirects to external domain "${destHost}".`
            );
          }
        } catch {
          // Игнорируем некорректный URL в meta-refresh
        }
      }
    }
  }

  const httpsEnforced = finalUrl ? finalUrl.startsWith("https://") : tlsSummary.tlsSupported;
  const headersAudit = evaluateSecurityHeaders(rawHeaders, httpsEnforced);

  const { flags, riskScore, verdict, llmSummary } = evaluateDomainRisk({
    hostname,
    registrableDomain,
    httpStatus,
    httpsEnforced,
    domainAgeDays: rdapInfo.domainAgeDays,
    dnsSummary,
    tlsSummary,
    headersAudit,
    antiPhishing,
    httpError: httpResult.ok ? null : httpResult.error
  });

  return {
    requestedTarget: targetInput.trim(),
    normalizedUrl: parsed.toString(),
    finalUrl,
    hostname,
    registrableDomain,
    verdict,
    riskScore,
    httpStatus,
    redirectChain,
    domainAgeDays: rdapInfo.domainAgeDays,
    registrar: rdapInfo.registrar,
    dns: dnsSummary,
    tls: tlsSummary,
    headers: headersAudit,
    antiPhishing,
    flags,
    llmSummary,
    sourcesUsed,
    scannedAt: new Date().toISOString()
  };
}

/**
 * Рассчитывает итоговые флаги риска, скоринг (0..100) и вердикт SAFE/CAUTION/HIGH_RISK по результатам проверок домена.
 */
export function evaluateDomainRisk(params: {
  hostname: string;
  registrableDomain: string;
  httpStatus: number | null;
  httpsEnforced: boolean;
  domainAgeDays: number | null;
  dnsSummary: DnsAuditSummary;
  tlsSummary: TlsAuditSummary;
  headersAudit: SecurityHeadersAudit;
  antiPhishing: DomainAuditReport["antiPhishing"];
  httpError?: string | null;
}): {
  flags: RiskFlag[];
  riskScore: number;
  verdict: WebSafetyVerdict;
  llmSummary: string;
} {
  const {
    hostname,
    registrableDomain,
    httpStatus,
    httpsEnforced,
    domainAgeDays,
    dnsSummary,
    tlsSummary,
    headersAudit,
    antiPhishing,
    httpError
  } = params;

  const flags: RiskFlag[] = [];
  let hasCritical = false;

  if (antiPhishing.hasEmbeddedCredentials) {
    hasCritical = true;
    flags.push({
      code: "URL_EMBEDDED_CREDENTIALS",
      severity: "CRITICAL",
      title: "Embedded credentials in URL",
      detail: "URL uses user:pass@host syntax, a classic phishing trick to spoof legitimate domains.",
      scorePenalty: 85
    });
  }

  if (antiPhishing.lookalikeBrand) {
    hasCritical = true;
    flags.push({
      code: "BRAND_IMPERSONATION_SUSPECTED",
      severity: "CRITICAL",
      title: `Suspected brand impersonation (${antiPhishing.lookalikeBrand})`,
      detail: `Hostname "${hostname}" closely resembles or abuses brand "${antiPhishing.lookalikeBrand}" outside its official domains.`,
      scorePenalty: 75
    });
  }

  if (antiPhishing.suspiciousContentSignals.length > 0) {
    const hasSeedAsk = antiPhishing.suspiciousContentSignals.some((s) => s.includes("seed/mnemonic"));
    if (hasSeedAsk) hasCritical = true;
    flags.push({
      code: "SUSPICIOUS_PAGE_CONTENT",
      severity: hasSeedAsk ? "CRITICAL" : "HIGH",
      title: "Suspicious phishing or prompt-injection signals on page",
      detail: antiPhishing.suspiciousContentSignals.join(" "),
      scorePenalty: hasSeedAsk ? 80 : 35
    });
  }

  if (antiPhishing.isPunycodeIdn) {
    flags.push({
      code: "PUNYCODE_IDN_HOST",
      severity: "HIGH",
      title: "Punycode / Internationalized Domain Name",
      detail: `Hostname "${hostname}" uses xn--/non-ASCII encoding, which can mask homograph lookalikes.`,
      scorePenalty: 30
    });
  }

  if (antiPhishing.isIpLiteralHost) {
    flags.push({
      code: "RAW_IP_HOST",
      severity: "HIGH",
      title: "Direct IP host without domain",
      detail: "Service is hosted directly on a raw IP literal instead of an established domain.",
      scorePenalty: 35
    });
  }

  if (antiPhishing.subdomainDepth >= 4) {
    flags.push({
      code: "DEEP_SUBDOMAIN_NESTING",
      severity: "MEDIUM",
      title: `Excessive subdomain depth (${antiPhishing.subdomainDepth})`,
      detail: "Deep subdomain nesting is often used in credential phishing URLs.",
      scorePenalty: 15
    });
  }

  if (antiPhishing.suspiciousTld) {
    flags.push({
      code: "HIGH_ABUSE_TLD",
      severity: "LOW",
      title: "High-abuse TLD",
      detail: `Domain uses a TLD frequently abused in phishing campaigns (${registrableDomain}).`,
      scorePenalty: 10
    });
  }

  if (domainAgeDays !== null && domainAgeDays < 30) {
    flags.push({
      code: "NEWLY_REGISTERED_DOMAIN",
      severity: "HIGH",
      title: `Newly registered domain (${domainAgeDays} days old)`,
      detail: "Domains registered within the last 30 days carry elevated phishing/scam risk.",
      scorePenalty: domainAgeDays < 7 ? 40 : 28
    });
  }

  // Проверки TLS/SSL
  if (!tlsSummary.tlsSupported) {
    flags.push({
      code: "TLS_UNAVAILABLE",
      severity: "HIGH",
      title: "HTTPS / TLS handshake unavailable on port 443",
      detail: tlsSummary.error ?? "Could not negotiate TLS on port 443.",
      scorePenalty: 40
    });
  } else {
    if (tlsSummary.expired) {
      hasCritical = true;
      flags.push({
        code: "TLS_CERT_EXPIRED",
        severity: "CRITICAL",
        title: "Expired SSL/TLS certificate",
        detail: `Certificate expired on ${tlsSummary.validTo}.`,
        scorePenalty: 70
      });
    } else if (tlsSummary.notYetValid) {
      flags.push({
        code: "TLS_CERT_NOT_YET_VALID",
        severity: "HIGH",
        title: "SSL/TLS certificate not yet valid",
        detail: `Certificate validFrom is in the future (${tlsSummary.validFrom}).`,
        scorePenalty: 45
      });
    } else if (tlsSummary.daysRemaining !== null && tlsSummary.daysRemaining <= 14) {
      flags.push({
        code: "TLS_CERT_EXPIRING_SOON",
        severity: "MEDIUM",
        title: `SSL/TLS certificate expires in ${tlsSummary.daysRemaining} day(s)`,
        detail: "Certificate renewal is due soon.",
        scorePenalty: 12
      });
    }

    if (!tlsSummary.hostnameMatchesCert) {
      hasCritical = true;
      flags.push({
        code: "TLS_HOSTNAME_MISMATCH",
        severity: "CRITICAL",
        title: "TLS certificate hostname mismatch",
        detail: `Certificate does not match "${hostname}".`,
        scorePenalty: 70
      });
    }

    if (tlsSummary.selfSigned || !tlsSummary.authorized) {
      hasCritical = true;
      flags.push({
        code: "TLS_UNTRUSTED_CERT",
        severity: "CRITICAL",
        title: "Untrusted or self-signed TLS certificate",
        detail: `TLS validation failed (${tlsSummary.authorizationError ?? "untrusted CA"}).`,
        scorePenalty: 65
      });
    }

    if (tlsSummary.protocol === "TLSv1" || tlsSummary.protocol === "TLSv1.1") {
      flags.push({
        code: "TLS_LEGACY_PROTOCOL",
        severity: "HIGH",
        title: `Deprecated TLS protocol (${tlsSummary.protocol})`,
        detail: "Server negotiated deprecated TLS < 1.2.",
        scorePenalty: 25
      });
    }
  }

  // Проверки HTTP и базовой гигиены заголовков (умеренные веса, чтобы честные сайты не уходили в ложный HIGH_RISK)
  if (httpError) {
    flags.push({
      code: "HTTP_UNREACHABLE",
      severity: "MEDIUM",
      title: "HTTP endpoint unreachable",
      detail: httpError,
      scorePenalty: 20
    });
  } else {
    if (!httpsEnforced) {
      flags.push({
        code: "NO_HTTPS_ENFORCEMENT",
        severity: "HIGH",
        title: "Unencrypted HTTP served without HTTPS redirect",
        detail: "Traffic is not automatically upgraded to HTTPS.",
        scorePenalty: 30
      });
    } else if (headersAudit.score < 45) {
      flags.push({
        code: "WEAK_SECURITY_HEADERS",
        severity: "LOW",
        title: `Minimal HTTP security headers (${headersAudit.score}/100)`,
        detail: `Missing recommended headers: ${headersAudit.missing.slice(0, 4).join(", ")}.`,
        scorePenalty: 10
      });
    }
  }

  if (!dnsSummary.hasDmarc || !dnsSummary.hasSpf) {
    flags.push({
      code: "EMAIL_AUTH_INCOMPLETE",
      severity: "INFO",
      title: "Missing SPF or DMARC email authentication record",
      detail: `SPF=${dnsSummary.hasSpf ? "present" : "missing"}, DMARC=${dnsSummary.hasDmarc ? dnsSummary.dmarcPolicy ?? "present" : "missing"}.`,
      scorePenalty: 4
    });
  }

  const rawScore = flags.reduce((sum, f) => sum + f.scorePenalty, 0);
  const riskScore = Math.max(0, Math.min(100, Math.round(rawScore)));
  let verdict: WebSafetyVerdict = "SAFE";
  if (hasCritical || riskScore >= 60) {
    verdict = "HIGH_RISK";
  } else if (riskScore >= 25) {
    verdict = "CAUTION";
  }

  const llmSummary =
    `[WEB-GUARD] ${hostname} -> Verdict: ${verdict} (Risk ${riskScore}/100). ` +
    `HTTP=${httpStatus ?? "unreachable"}, TLS=${tlsSummary.tlsSupported ? `${tlsSummary.protocol} (${tlsSummary.authorized ? "trusted" : "untrusted"})` : "unavailable"}, ` +
    `Headers=${headersAudit.score}/100, SPF=${dnsSummary.hasSpf}, DMARC=${dnsSummary.hasDmarc}` +
    (domainAgeDays !== null ? `, DomainAge=${domainAgeDays}d.` : ".");

  return { flags, riskScore, verdict, llmSummary };
}
