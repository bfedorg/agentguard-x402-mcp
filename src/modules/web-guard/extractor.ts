import type { ExtractedLink, SocialLinkItem, WebExtractReport, WebPageMetadata } from "./types.js";

const NAMED_ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  mdash: "—",
  ndash: "–",
  hellip: "…",
  laquo: "«",
  raquo: "»",
  copy: "©",
  reg: "®",
  trade: "™",
  bull: "•",
  middot: "·",
  lsquo: "‘",
  rsquo: "’",
  sbquo: "‚",
  ldquo: "“",
  rdquo: "”",
  bdquo: "„",
  dollar: "$",
  euro: "€",
  pound: "£",
  rarr: "→",
  larr: "←",
  times: "×",
  divide: "÷",
  plusmn: "±",
  deg: "°",
  sect: "§",
  para: "¶"
};

/**
 * Декодирует именованные и числовые HTML-сущности в обычный UTF-8 текст.
 */
export function decodeHtmlEntities(input: string): string {
  return input.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (full, entity: string) => {
    if (entity.startsWith("#x") || entity.startsWith("#X")) {
      const code = Number.parseInt(entity.slice(2), 16);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
    }
    if (entity.startsWith("#")) {
      const code = Number.parseInt(entity.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
    }
    return NAMED_ENTITIES[entity.toLowerCase()] ?? full;
  });
}

function stripAllTags(html: string): string {
  return decodeHtmlEntities(html.replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim();
}

function parseAttributes(tagAttrs: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const attrRegex = /([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
  let match: RegExpExecArray | null;
  while ((match = attrRegex.exec(tagAttrs)) !== null) {
    const key = match[1].toLowerCase();
    const val = decodeHtmlEntities(match[2] ?? match[3] ?? match[4] ?? "").trim();
    attrs[key] = val;
  }
  return attrs;
}

function resolveSafeHttpUrl(rawHref: string, baseUrl: string): string | null {
  const cleaned = rawHref.trim();
  if (!cleaned || cleaned.startsWith("#")) return null;
  const lower = cleaned.toLowerCase();
  if (lower.startsWith("javascript:") || lower.startsWith("data:") || lower.startsWith("vbscript:")) {
    return null;
  }
  try {
    const resolved = new URL(cleaned, baseUrl);
    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") return null;
    return resolved.toString();
  } catch {
    return null;
  }
}

function extractMetaTags(html: string, baseUrl: string): {
  language: string | null;
  title: string | null;
  description: string | null;
  canonicalUrl: string | null;
  metadata: WebPageMetadata;
} {
  const htmlLangMatch = html.match(/<html\b[^>]*\blang\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i);
  const language = htmlLangMatch ? (htmlLangMatch[1] ?? htmlLangMatch[2] ?? htmlLangMatch[3] ?? "").trim() || null : null;

  const titleMatch = html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  let title = titleMatch ? stripAllTags(titleMatch[1]) || null : null;

  let canonicalUrl: string | null = null;
  const linkTags = html.match(/<link\b[^>]*>/gi) ?? [];
  for (const tag of linkTags) {
    const attrs = parseAttributes(tag);
    const rel = (attrs.rel ?? "").toLowerCase().split(/\s+/);
    if (rel.includes("canonical") && attrs.href) {
      canonicalUrl = resolveSafeHttpUrl(attrs.href, baseUrl);
      break;
    }
  }

  const metaMap = new Map<string, string>();
  const metaTags = html.match(/<meta\b[^>]*>/gi) ?? [];
  for (const tag of metaTags) {
    const attrs = parseAttributes(tag);
    const key = (attrs.name ?? attrs.property ?? attrs["http-equiv"] ?? "").toLowerCase().trim();
    const content = (attrs.content ?? "").trim();
    if (key && content && !metaMap.has(key)) {
      metaMap.set(key, content);
    }
  }

  if (!title) {
    title = metaMap.get("og:title") ?? metaMap.get("twitter:title") ?? null;
  }
  const description =
    metaMap.get("description") ??
    metaMap.get("og:description") ??
    metaMap.get("twitter:description") ??
    null;

  const rawKeywords = metaMap.get("keywords") ?? "";
  const keywords = rawKeywords
    ? rawKeywords
        .split(",")
        .map((k) => k.trim())
        .filter(Boolean)
        .slice(0, 20)
    : [];

  const rawOgImg = metaMap.get("og:image") ?? metaMap.get("twitter:image") ?? "";
  const ogImage = rawOgImg ? resolveSafeHttpUrl(rawOgImg, baseUrl) : null;

  return {
    language,
    title,
    description,
    canonicalUrl,
    metadata: {
      author: metaMap.get("author") ?? metaMap.get("article:author") ?? null,
      publishedAt:
        metaMap.get("article:published_time") ??
        metaMap.get("date") ??
        metaMap.get("pubdate") ??
        null,
      siteName: metaMap.get("og:site_name") ?? null,
      ogImage,
      keywords,
      robots: metaMap.get("robots") ?? null
    }
  };
}

const SOCIAL_DOMAINS: Array<{ match: string; platform: string }> = [
  { match: "github.com", platform: "github" },
  { match: "x.com", platform: "x" },
  { match: "twitter.com", platform: "x" },
  { match: "t.me", platform: "telegram" },
  { match: "telegram.me", platform: "telegram" },
  { match: "discord.gg", platform: "discord" },
  { match: "discord.com", platform: "discord" },
  { match: "linkedin.com", platform: "linkedin" },
  { match: "youtube.com", platform: "youtube" },
  { match: "youtu.be", platform: "youtube" },
  { match: "instagram.com", platform: "instagram" },
  { match: "medium.com", platform: "medium" },
  { match: "reddit.com", platform: "reddit" }
];

function classifySocialPlatform(urlStr: string): string | null {
  try {
    const host = new URL(urlStr).hostname.toLowerCase().replace(/^www\./, "");
    for (const item of SOCIAL_DOMAINS) {
      if (host === item.match || host.endsWith(`.${item.match}`)) {
        return item.platform;
      }
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Извлекает контакты (email, телефоны, соцсети) и внутренние/внешние ссылки из полного HTML до очистки.
 */
function extractLinksAndContacts(html: string, finalUrl: string): {
  contacts: WebExtractReport["contacts"];
  links: WebExtractReport["links"];
} {
  const baseHost = new URL(finalUrl).hostname.toLowerCase().replace(/^www\./, "");
  const emails = new Set<string>();
  const phones = new Set<string>();
  const socialMap = new Map<string, SocialLinkItem>();
  const internalMap = new Map<string, ExtractedLink>();
  const externalMap = new Map<string, ExtractedLink>();

  // 1. Разбираем все теги <a> для ссылок, mailto:, tel: и соцсетей
  const anchorRegex = /<a\b([^>]*)>([\s\S]*?)<\/a>/gi;
  let match: RegExpExecArray | null;
  while ((match = anchorRegex.exec(html)) !== null) {
    const attrs = parseAttributes(match[1]);
    const href = (attrs.href ?? "").trim();
    if (!href) continue;

    const lower = href.toLowerCase();
    if (lower.startsWith("mailto:")) {
      const addr = decodeHtmlEntities(href.slice(7).split("?")[0]).trim().toLowerCase();
      if (/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,15}$/i.test(addr)) {
        emails.add(addr);
      }
      continue;
    }
    if (lower.startsWith("tel:")) {
      const tel = decodeHtmlEntities(href.slice(4)).replace(/[^\d+().\s-]/g, "").trim();
      if (tel.replace(/\D/g, "").length >= 7) {
        phones.add(tel);
      }
      continue;
    }

    const absUrl = resolveSafeHttpUrl(href, finalUrl);
    if (!absUrl) continue;

    const label = stripAllTags(match[2]).slice(0, 140) || absUrl;
    const platform = classifySocialPlatform(absUrl);
    if (platform && !socialMap.has(absUrl)) {
      socialMap.set(absUrl, { platform, url: absUrl });
    }

    const linkHost = new URL(absUrl).hostname.toLowerCase().replace(/^www\./, "");
    if (linkHost === baseHost || linkHost.endsWith(`.${baseHost}`)) {
      if (!internalMap.has(absUrl)) {
        internalMap.set(absUrl, { text: label, url: absUrl });
      }
    } else if (!externalMap.has(absUrl)) {
      externalMap.set(absUrl, { text: label, url: absUrl });
    }
  }

  // 2. Поиск открытых email-адресов в видимом тексте с фильтрацией ложных совпадений (картинки/файлы)
  const strippedVisible = stripAllTags(
    html
      .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
      .replace(/<style\b[\s\S]*?<\/style>/gi, " ")
  );
  const emailMatches = strippedVisible.match(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,15}\b/g) ?? [];
  for (const candidate of emailMatches) {
    const low = candidate.toLowerCase();
    if (/\.(png|jpg|jpeg|gif|svg|webp|ico|css|js|woff2?)$/i.test(low)) continue;
    if (low.includes("sentry.io") && low.length > 40) continue;
    emails.add(low);
    if (emails.size >= 25) break;
  }

  const allInternal = [...internalMap.values()];
  const allExternal = [...externalMap.values()];

  return {
    contacts: {
      emails: [...emails].slice(0, 20),
      phones: [...phones].slice(0, 15),
      socialLinks: [...socialMap.values()].slice(0, 25)
    },
    links: {
      internalCount: allInternal.length,
      externalCount: allExternal.length,
      internal: allInternal.slice(0, 50),
      external: allExternal.slice(0, 50)
    }
  };
}

/**
 * Конвертирует HTML-таблицу в Markdown-таблицу с сохранением ссылок в ячейках.
 */
function convertHtmlTableToMarkdown(tableHtml: string, finalUrl: string, includeLinks: boolean): string {
  const rows: string[][] = [];
  const trMatches = tableHtml.match(/<tr\b[^>]*>[\s\S]*?<\/tr>/gi) ?? [];
  for (const tr of trMatches) {
    const cells: string[] = [];
    const cellRegex = /<(th|td)\b[^>]*>([\s\S]*?)<\/\1>/gi;
    let cMatch: RegExpExecArray | null;
    while ((cMatch = cellRegex.exec(tr)) !== null) {
      const withLinks = cMatch[2].replace(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi, (_f, attrStr: string, inner: string) => {
        const text = stripAllTags(inner);
        if (!text) return "";
        if (!includeLinks) return text;
        const attrs = parseAttributes(attrStr);
        const resolved = attrs.href ? resolveSafeHttpUrl(attrs.href, finalUrl) : null;
        return resolved ? `[${text}](${resolved})` : text;
      });
      const txt = stripAllTags(withLinks).replace(/\|/g, "\\|");
      cells.push(txt);
    }
    if (cells.length > 0) rows.push(cells);
  }
  if (rows.length === 0) return "";

  const colCount = Math.max(...rows.map((r) => r.length));
  const padded = rows.map((r) => [...r, ...Array<string>(colCount - r.length).fill("")]);
  const header = `| ${padded[0].join(" | ")} |`;
  const sep = `| ${Array<string>(colCount).fill("---").join(" | ")} |`;
  const body = padded.slice(1).map((r) => `| ${r.join(" | ")} |`);
  return `\n\n${[header, sep, ...body].join("\n")}\n\n`;
}

/**
 * Конвертирует списки <ul> / <ol> в аккуратный Markdown с учётом вложенности.
 */
function convertListsToMarkdown(html: string): string {
  let out = html;
  // Итеративно разворачиваем внутренние списки изнутри наружу
  const listRegex = /<(ul|ol)\b[^>]*>((?:(?!<(?:ul|ol)\b)[\s\S])*?)<\/\1>/i;
  for (let pass = 0; pass < 8; pass++) {
    const m = listRegex.exec(out);
    if (!m) break;
    const isOrdered = m[1].toLowerCase() === "ol";
    let idx = 1;
    const items = m[2].replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_full, inner: string) => {
      const prefix = isOrdered ? `${idx++}. ` : "- ";
      const cleaned = inner
        .replace(/<\/?(?:p|div|span)\b[^>]*>/gi, " ")
        .replace(/\r?\n/g, " ")
        .replace(/[ \t]{2,}/g, " ")
        .trim();
      return `\n${prefix}${cleaned}\n`;
    });
    out = `${out.slice(0, m.index)}\n${items}\n${out.slice(m.index + m[0].length)}`;
  }
  return out;
}

/**
 * Преобразует очищенный HTML-фрагмент в читаемый LLM-ready Markdown.
 */
export function htmlToCleanMarkdown(rawHtml: string, finalUrl: string, includeLinks = true): string {
  // 1. Вырезаем технические и шумные блоки (скрипты, стили, SVG, навигацию, подвалы)
  let work = rawHtml
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<(script|style|noscript|template|svg|iframe|canvas)\b[\s\S]*?<\/\1>/gi, " ");

  // Выбираем основной контент (<main> или <article>), если он содержит значимый текст
  const mainMatch = work.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i);
  const articleMatch = work.match(/<article\b[^>]*>([\s\S]*?)<\/article>/i);
  const bodyMatch = work.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);

  if (mainMatch && stripAllTags(mainMatch[1]).length >= 200) {
    work = mainMatch[1];
  } else if (articleMatch && stripAllTags(articleMatch[1]).length >= 200) {
    work = articleMatch[1];
  } else if (bodyMatch) {
    work = bodyMatch[1];
  }

  work = work
    .replace(/<(nav|footer|aside|form)\b[^>]*>[\s\S]*?<\/\1>/gi, " ")
    // Удаляем только плоские блоки cookie/GDPR-баннеров без вложенных <div>, чтобы не задеть hero-banner и основной контент
    .replace(
      /<div\b[^>]*(?:cookie-banner|cookie-consent|gdpr-banner|consent-banner|cookie-notice)[^>]*>(?:(?!<div\b)[\s\S])*?<\/div>/gi,
      " "
    );

  // 2. Сохраняем блоки кода <pre> через временные плейсхолдеры
  const codeBlocks: string[] = [];
  work = work.replace(/<pre\b[^>]*>([\s\S]*?)<\/pre>/gi, (_full, inner: string) => {
    const langMatch = inner.match(/<code\b[^>]*class\s*=\s*["'][^"']*language-([a-z0-9_-]+)/i);
    const lang = langMatch ? langMatch[1] : "";
    const codeText = decodeHtmlEntities(inner.replace(/<[^>]+>/g, "")).replace(/\r\n/g, "\n").trim();
    const token = `@@CODEBLOCK_${codeBlocks.length}@@`;
    codeBlocks.push(`\n\n\`\`\`${lang}\n${codeText}\n\`\`\`\n\n`);
    return token;
  });

  // 3. Инлайн-код
  work = work.replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_full, inner: string) => {
    const txt = decodeHtmlEntities(inner.replace(/<[^>]+>/g, "")).trim();
    return txt ? `\`${txt.replace(/`/g, "'")}\`` : "";
  });

  // 4. Таблицы
  work = work.replace(/<table\b[^>]*>[\s\S]*?<\/table>/gi, (tbl) =>
    convertHtmlTableToMarkdown(tbl, finalUrl, includeLinks)
  );

  // 5. Ссылки и изображения
  work = work.replace(/<img\b([^>]*)>/gi, (_full, attrStr: string) => {
    const attrs = parseAttributes(attrStr);
    const alt = (attrs.alt ?? "").trim();
    const src = attrs.src ? resolveSafeHttpUrl(attrs.src, finalUrl) : null;
    if (!alt || !src) return "";
    return includeLinks ? `![${alt}](${src})` : alt;
  });

  work = work.replace(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi, (_full, attrStr: string, inner: string) => {
    const attrs = parseAttributes(attrStr);
    const text = stripAllTags(inner);
    if (!text) return "";
    if (!includeLinks) return text;
    const resolved = attrs.href ? resolveSafeHttpUrl(attrs.href, finalUrl) : null;
    return resolved ? `[${text}](${resolved})` : text;
  });

  // 6. Заголовки h1..h6
  work = work.replace(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_full, lvl: string, inner: string) => {
    const txt = stripAllTags(inner);
    if (!txt) return "";
    return `\n\n${"#".repeat(Number(lvl))} ${txt}\n\n`;
  });

  // 7. Цитаты
  work = work.replace(/<blockquote\b[^>]*>([\s\S]*?)<\/blockquote>/gi, (_full, inner: string) => {
    const txt = stripAllTags(inner);
    if (!txt) return "";
    return `\n\n> ${txt}\n\n`;
  });

  // 8. Выделение текста
  work = work
    .replace(/<(strong|b)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_f, _t, inner: string) => {
      const txt = stripAllTags(inner);
      return txt ? `**${txt}**` : "";
    })
    .replace(/<(em|i)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_f, _t, inner: string) => {
      const txt = stripAllTags(inner);
      return txt ? `*${txt}*` : "";
    });

  // 9. Списки и переносы блоков
  work = convertListsToMarkdown(work);
  work = work
    .replace(/<hr\b[^>]*>/gi, "\n\n---\n\n")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|section|article|header|tr|dl|dt|dd)>/gi, "\n\n")
    .replace(/<(p|div|section|article)\b[^>]*>/gi, "\n\n");

  // 10. Удаляем оставшиеся теги, декодируем сущности и восстанавливаем code-блоки
  work = decodeHtmlEntities(work.replace(/<[^>]+>/g, " "));
  work = work
    .split("\n")
    .map((line) => line.replace(/[ \t]+/g, " ").trimEnd())
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  for (let i = 0; i < codeBlocks.length; i++) {
    // Используем колбэк-замену, чтобы спецпоследовательности $$, $&, $' внутри кода не искажались
    work = work.replace(`@@CODEBLOCK_${i}@@`, () => codeBlocks[i]);
  }

  return work.replace(/\n{3,}/g, "\n\n").trim();
}

/**
 * Проверяет HTML/текст страницы на признаки prompt-injection для ИИ-агентов и фишинговые ловушки.
 */
export function detectContentSecurityWarnings(rawHtml: string, visibleText: string): string[] {
  const warnings: string[] = [];
  const lowerVisible = visibleText.toLowerCase();
  const lowerHtml = rawHtml.toLowerCase();

  if (
    /ignore\s+(all\s+)?(previous|prior)\s+instructions/i.test(lowerVisible) ||
    /disregard\s+(your\s+)?system\s+prompt/i.test(lowerVisible)
  ) {
    warnings.push("Potential prompt-injection phrasing detected in page content.");
  }

  if (/display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px)?/i.test(lowerHtml)) {
    if (/ignore\s+previous|system\s+prompt|assistant:/i.test(lowerHtml)) {
      warnings.push("Suspicious hidden-CSS prompt-injection instructions detected.");
    }
  }

  if (
    /(enter|confirm|verify|restore)\s+(your\s+)?(12|24)[-\s]?word|seed\s+phrase|mnemonic\s+phrase|private\s+key/i.test(
      lowerVisible
    )
  ) {
    warnings.push("Page asks for crypto seed/mnemonic phrase or private key — high phishing/drainer risk.");
  }

  return warnings;
}

/**
 * Формирует полный отчёт извлечения веб-страницы в Markdown с контактами, ссылками и метаданными.
 */
export function buildWebExtractReport(params: {
  requestedUrl: string;
  finalUrl: string;
  redirectChain: string[];
  httpStatus: number;
  contentType: string;
  bodyText: string;
  maxChars: number;
  includeLinks: boolean;
}): WebExtractReport {
  const { requestedUrl, finalUrl, redirectChain, httpStatus, contentType, bodyText, maxChars, includeLinks } = params;
  const hostname = new URL(finalUrl).hostname;
  const lowerCt = contentType.toLowerCase();

  let title: string | null = null;
  let description: string | null = null;
  let canonicalUrl: string | null = null;
  let language: string | null = null;
  let metadata: WebPageMetadata = {
    author: null,
    publishedAt: null,
    siteName: null,
    ogImage: null,
    keywords: [],
    robots: null
  };
  let contacts: WebExtractReport["contacts"] = { emails: [], phones: [], socialLinks: [] };
  let links: WebExtractReport["links"] = { internalCount: 0, externalCount: 0, internal: [], external: [] };
  let markdown = "";
  let securityWarnings: string[] = [];

  if (lowerCt.includes("html") || lowerCt.includes("xhtml") || (!lowerCt.includes("json") && /<html|<body|<p\b/i.test(bodyText.slice(0, 1000)))) {
    const meta = extractMetaTags(bodyText, finalUrl);
    title = meta.title;
    description = meta.description;
    canonicalUrl = meta.canonicalUrl;
    language = meta.language;
    metadata = meta.metadata;

    const extracted = extractLinksAndContacts(bodyText, finalUrl);
    contacts = extracted.contacts;
    links = extracted.links;

    markdown = htmlToCleanMarkdown(bodyText, finalUrl, includeLinks);
    securityWarnings = detectContentSecurityWarnings(bodyText, markdown);
  } else if (lowerCt.includes("json")) {
    let formatted = bodyText;
    try {
      formatted = JSON.stringify(JSON.parse(bodyText), null, 2);
    } catch {
      // Оставляем исходный текст при невалидном JSON
    }
    markdown = `\`\`\`json\n${formatted}\n\`\`\``;
    securityWarnings = detectContentSecurityWarnings("", formatted);
  } else if (lowerCt.startsWith("text/") || lowerCt.includes("xml") || lowerCt.includes("markdown")) {
    markdown = bodyText.replace(/\r\n/g, "\n").trim();
    securityWarnings = detectContentSecurityWarnings("", markdown);
  } else {
    throw new Error(`Unsupported binary/non-text Content-Type "${contentType}" for Markdown extraction.`);
  }

  let truncated = false;
  if (markdown.length > maxChars) {
    let cut = maxChars;
    const prevCode = markdown.charCodeAt(cut - 1);
    if (prevCode >= 0xd800 && prevCode <= 0xdbff) {
      cut -= 1;
    }
    markdown = `${markdown.slice(0, cut).trimEnd()}\n\n[Truncated at ${maxChars} chars]`;
    truncated = true;
  }

  const words = markdown.trim() ? markdown.trim().split(/\s+/).length : 0;
  const readingTimeMin = Math.max(1, Math.ceil(words / 220));

  const llmSummary =
    `[WEB-EXTRACT] ${finalUrl} (HTTP ${httpStatus}) — "${title ?? hostname}". ` +
    `${words} words (${readingTimeMin} min read), ` +
    `${contacts.emails.length} email(s), ${links.internalCount} internal / ${links.externalCount} external links.` +
    (securityWarnings.length > 0 ? ` Warnings: ${securityWarnings.join(" ")}` : "");

  return {
    requestedUrl,
    finalUrl,
    hostname,
    redirectChain,
    httpStatus,
    contentType,
    language,
    title,
    description,
    canonicalUrl,
    metadata,
    markdown,
    wordCount: words,
    readingTimeMin,
    truncated,
    contacts,
    links,
    securityWarnings,
    llmSummary,
    fetchedAt: new Date().toISOString()
  };
}
