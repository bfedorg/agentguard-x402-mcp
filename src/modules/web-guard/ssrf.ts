import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import zlib from "node:zlib";

/**
 * Специализированное исключение при попытке SSRF-доступа к локальной сети или облачным метаданным.
 */
export class SsrfBlockedError extends Error {
  public readonly code = "SSRF_BLOCKED";
  constructor(message: string) {
    super(message);
    this.name = "SsrfBlockedError";
  }
}

export interface ResolvedHostAddress {
  address: string;
  family: 4 | 6;
}

export interface SafeFetchResult {
  requestedUrl: string;
  finalUrl: string;
  redirectChain: string[];
  status: number;
  headers: Record<string, string>;
  contentType: string;
  bodyText: string;
  bodyBytes: number;
  truncatedBySize: boolean;
  resolvedIps: ResolvedHostAddress[];
  selectedIp: ResolvedHostAddress;
}

export type DnsLookupFn = (hostname: string) => Promise<ResolvedHostAddress[]>;

/** Известные внутренние и metadata-имена хостов, которые нельзя опрашивать даже до DNS. */
const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data"
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".localdomain",
  ".home.arpa",
  ".lan",
  ".intranet",
  ".corp"
];

/**
 * Разбирает IPv4-строку в беззнаковое 32-битное целое число или возвращает null.
 */
function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) return null;
    result = ((result << 8) | num) >>> 0;
  }
  return result;
}

/**
 * Проверяет принадлежность IPv4-адреса к приватным, loopback, link-local, CGNAT или зарезервированным подсетям.
 */
export function isBlockedIpv4(ip: string): boolean {
  const val = parseIpv4ToUint32(ip);
  if (val === null) return true;

  const first = (val >>> 24) & 0xff;
  const second = (val >>> 16) & 0xff;
  const third = (val >>> 8) & 0xff;

  // 0.0.0.0/8 — текущая/неуказанная сеть
  if (first === 0) return true;
  // 10.0.0.0/8 — RFC 1918 частная сеть
  if (first === 10) return true;
  // 100.64.0.0/10 — CGNAT (включая 100.100.100.200 метаданные Alibaba Cloud)
  if (first === 100 && second >= 64 && second <= 127) return true;
  // 127.0.0.0/8 — loopback
  if (first === 127) return true;
  // 169.254.0.0/16 — link-local и Cloud Metadata (AWS/GCP/Azure 169.254.169.254)
  if (first === 169 && second === 254) return true;
  // 172.16.0.0/12 — RFC 1918 частная сеть
  if (first === 172 && second >= 16 && second <= 31) return true;
  // 192.0.0.0/24 — служебные назначения IETF
  if (first === 192 && second === 0 && third === 0) return true;
  // 192.0.2.0/24 — TEST-NET-1
  if (first === 192 && second === 0 && third === 2) return true;
  // 192.168.0.0/16 — RFC 1918 частная сеть
  if (first === 192 && second === 168) return true;
  // 192.88.99.0/24 — устаревший 6to4 relay anycast (RFC 7526)
  if (first === 192 && second === 88 && third === 99) return true;
  // 198.18.0.0/15 — бенчмаркинг
  if (first === 198 && (second === 18 || second === 19)) return true;
  // 198.51.100.0/24 — TEST-NET-2
  if (first === 198 && second === 51 && third === 100) return true;
  // 203.0.113.0/24 — TEST-NET-3
  if (first === 203 && second === 0 && third === 113) return true;
  // 224.0.0.0/4 — multicast и 240.0.0.0/4 — зарезервировано/broadcast
  if (first >= 224) return true;

  return false;
}

/**
 * Разворачивает IPv6-адрес (включая :: и встроенный IPv4 вроде ::ffff:127.0.0.1) в массив из 8 16-битных блоков.
 */
function parseIpv6ToWords(rawIp: string): number[] | null {
  let ip = rawIp.trim().toLowerCase();
  const zoneIdx = ip.indexOf("%");
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);
  if (ip.startsWith("[") && ip.endsWith("]")) ip = ip.slice(1, -1);

  // Обработка встроенного IPv4 в хвосте (например ::ffff:127.0.0.1)
  const lastColon = ip.lastIndexOf(":");
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes(".")) {
    const v4Part = ip.slice(lastColon + 1);
    const v4Int = parseIpv4ToUint32(v4Part);
    if (v4Int === null) return null;
    const hi = ((v4Int >>> 16) & 0xffff).toString(16);
    const lo = (v4Int & 0xffff).toString(16);
    ip = `${ip.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const dblParts = ip.split("::");
  if (dblParts.length > 2) return null;

  const parseGroups = (seg: string): number[] | null => {
    if (!seg) return [];
    const items = seg.split(":");
    const out: number[] = [];
    for (const item of items) {
      if (!/^[0-9a-f]{1,4}$/.test(item)) return null;
      out.push(Number.parseInt(item, 16));
    }
    return out;
  };

  if (dblParts.length === 1) {
    const groups = parseGroups(dblParts[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseGroups(dblParts[0]);
  const right = parseGroups(dblParts[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...Array<number>(missing).fill(0), ...right];
}

/**
 * Проверяет принадлежность IPv6-адреса к loopback, ULA, link-local, multicast, NAT64/6to4/IPv4-mapped приватным диапазонам.
 */
export function isBlockedIpv6(rawIp: string): boolean {
  const words = parseIpv6ToWords(rawIp);
  if (!words) return true;

  const allZeroPrefix6 =
    words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 && words[4] === 0;

  // ::/128 (неуказанный) и ::1/128 (loopback)
  if (allZeroPrefix6 && words[5] === 0 && words[6] === 0 && (words[7] === 0 || words[7] === 1)) {
    return true;
  }

  // ::ffff:0:0/96 (IPv4-mapped) и ::/96 (IPv4-compatible) — проверяем встроенный IPv4
  if (allZeroPrefix6 && (words[5] === 0xffff || words[5] === 0)) {
    const v4 = `${(words[6] >>> 8) & 0xff}.${words[6] & 0xff}.${(words[7] >>> 8) & 0xff}.${words[7] & 0xff}`;
    return isBlockedIpv4(v4);
  }

  // 64:ff9b::/96 (NAT64) и 64:ff9b:1::/48
  if (words[0] === 0x0064 && words[1] === 0xff9b) {
    if (words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0) {
      const v4 = `${(words[6] >>> 8) & 0xff}.${words[6] & 0xff}.${(words[7] >>> 8) & 0xff}.${words[7] & 0xff}`;
      return isBlockedIpv4(v4);
    }
    return true;
  }

  // 2002::/16 (6to4) — биты 16..47 содержат IPv4
  if (words[0] === 0x2002) {
    const v4 = `${(words[1] >>> 8) & 0xff}.${words[1] & 0xff}.${(words[2] >>> 8) & 0xff}.${words[2] & 0xff}`;
    if (isBlockedIpv4(v4)) return true;
  }

  // 100::/64 (discard-only)
  if (words[0] === 0x0100 && words[1] === 0 && words[2] === 0 && words[3] === 0) return true;
  // 2001::/32 (Teredo-туннели, скрывающие IPv4), 2001:2::/48 (бенчмаркинг), 2001:10::/28 (ORCHID)
  if (words[0] === 0x2001 && words[1] === 0x0000) return true;
  if (words[0] === 0x2001 && words[1] === 0x0002 && words[2] === 0x0000) return true;
  if (words[0] === 0x2001 && (words[1] & 0xfff0) === 0x0010) return true;
  // 2001:db8::/32 (документационный диапазон)
  if (words[0] === 0x2001 && words[1] === 0x0db8) return true;
  // fc00::/7 (Unique Local Addresses — включая fd00:ec2::254 метаданные AWS IPv6)
  if ((words[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (link-local) и fec0::/10 (устаревший site-local)
  if ((words[0] & 0xffc0) === 0xfe80 || (words[0] & 0xffc0) === 0xfec0) return true;
  // ff00::/8 (multicast)
  if ((words[0] & 0xff00) === 0xff00) return true;

  return false;
}

/**
 * Проверяет, является ли IPv4 или IPv6 адрес заблокированным для исходящего запроса.
 */
export function isBlockedIpAddress(rawIp: string): boolean {
  const cleaned = rawIp.trim().replace(/^\[|\]$/g, "");
  const ipVersion = net.isIP(cleaned);
  if (ipVersion === 4) return isBlockedIpv4(cleaned);
  if (ipVersion === 6) return isBlockedIpv6(cleaned);
  return true;
}

/**
 * Нормализует входной URL или домен и выполняет первичную SSRF-валидацию схемы и имени хоста.
 */
export function parseAndValidateTargetUrl(rawInput: string): URL {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 2048) {
    throw new SsrfBlockedError("URL must be a non-empty string up to 2048 characters.");
  }
  if (/[\r\n\0]/.test(trimmed)) {
    throw new SsrfBlockedError("URL contains disallowed control characters.");
  }

  // Если схема явно указана (например file://, ftp://, javascript:), проверяем до подстановки https://
  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
  let candidate = trimmed;
  if (!hasExplicitScheme) {
    if (trimmed.startsWith("//")) {
      candidate = `https:${trimmed}`;
    } else {
      candidate = `https://${trimmed}`;
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new SsrfBlockedError(`Malformed URL or domain: ${trimmed}`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfBlockedError(`Disallowed URL scheme "${parsed.protocol}". Only http: and https: are permitted.`);
  }

  if (parsed.port === "0") {
    throw new SsrfBlockedError("Disallowed TCP port 0 in URL.");
  }

  const rawHost = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!rawHost) {
    throw new SsrfBlockedError("URL hostname is empty.");
  }

  if (BLOCKED_HOSTNAMES.has(rawHost) || BLOCKED_HOSTNAME_SUFFIXES.some((s) => rawHost.endsWith(s))) {
    throw new SsrfBlockedError(`SSRF blocked: internal or local hostname "${rawHost}" is forbidden.`);
  }

  const unbracketed = rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
  if (net.isIP(unbracketed) !== 0 && isBlockedIpAddress(unbracketed)) {
    throw new SsrfBlockedError(`SSRF blocked: target IP address "${unbracketed}" is in a private or reserved range.`);
  }

  return parsed;
}

/**
 * Системная функция DNS-резолва всех A/AAAA записей (можно переопределять в модульных тестах).
 */
export async function defaultDnsLookup(hostname: string): Promise<ResolvedHostAddress[]> {
  const unbracketed = hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
  const ipFamily = net.isIP(unbracketed);
  if (ipFamily === 4 || ipFamily === 6) {
    return [{ address: unbracketed, family: ipFamily }];
  }

  const records = await dns.promises.lookup(unbracketed, { all: true, verbatim: false });
  return records
    .filter((r) => r.family === 4 || r.family === 6)
    .map((r) => ({ address: r.address, family: r.family as 4 | 6 }));
}

function isBenchmarkFakeIpV4(ip: string): boolean {
  const val = parseIpv4ToUint32(ip);
  if (val === null) return false;
  const first = (val >>> 24) & 0xff;
  const second = (val >>> 16) & 0xff;
  return first === 198 && (second === 18 || second === 19);
}

function isLocalWindowsTunFakeIpEnabled(): boolean {
  if (process.env.ALLOW_TUN_FAKEIP_DNS === "true") return true;
  if (process.platform !== "win32") return false;
  try {
    const ifaces = os.networkInterfaces();
    return Object.keys(ifaces).some((name) => /tun|tap|clash|mihomo|sing|wintun|v2ray|xray/i.test(name));
  } catch {
    return false;
  }
}

/**
 * Резолвит домен, проверяет ВСЕ возвращённые IP-адреса на отсутствие приватных/metadata подсетей
 * и выбирает приоритетный IPv4 (или IPv6, если IPv4 отсутствует) для пиннинга TCP-соединения.
 */
export async function resolveAndValidatePublicHost(
  hostname: string,
  lookupFn: DnsLookupFn = defaultDnsLookup
): Promise<{ allIps: ResolvedHostAddress[]; selectedIp: ResolvedHostAddress }> {
  const unbracketed = hostname.toLowerCase().replace(/\.+$/, "").replace(/^\[|\]$/g, "");
  if (BLOCKED_HOSTNAMES.has(unbracketed) || BLOCKED_HOSTNAME_SUFFIXES.some((s) => unbracketed.endsWith(s))) {
    throw new SsrfBlockedError(`SSRF blocked: internal hostname "${unbracketed}" is forbidden.`);
  }

  let resolved: ResolvedHostAddress[];
  try {
    resolved = await lookupFn(unbracketed);
  } catch (err) {
    // Ошибка DNS-резолва (ENOTFOUND/таймаут) не является SSRF-атакой (должна отдавать 400, а не 403 SSRF_BLOCKED)
    throw new Error(
      `DNS resolution failed for "${unbracketed}": ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (!resolved || resolved.length === 0) {
    throw new Error(`DNS returned no A/AAAA records for "${unbracketed}".`);
  }

  // Разрешаем fake-IP пул TUN (198.18.0.0/15) только для системного Windows-резолвера и никогда для тестовых lookupFn
  const allowTunFakeIp =
    lookupFn === defaultDnsLookup && net.isIP(unbracketed) === 0 && isLocalWindowsTunFakeIpEnabled();

  // Блокируем хост, если ХОТЯ БЫ ОДНА запись ведёт в приватную/локальную сеть (защита от DNS rebinding)
  for (const rec of resolved) {
    if (isBlockedIpAddress(rec.address)) {
      if (allowTunFakeIp && rec.family === 4 && isBenchmarkFakeIpV4(rec.address)) {
        continue;
      }
      throw new SsrfBlockedError(
        `SSRF blocked: host "${unbracketed}" resolved to private/reserved IP ${rec.address}.`
      );
    }
  }

  const selectedIp = resolved.find((r) => r.family === 4) ?? resolved[0];
  return { allIps: resolved, selectedIp };
}

/**
 * Создаёт custom lookup для http/https/tls, жёстко привязывающий сокет к уже проверенному публичному IP.
 * Полностью исключает TOCTOU DNS-rebinding между проверкой и фактическим TCP-подключением.
 */
export function createPinnedLookup(selected: ResolvedHostAddress) {
  return (
    _hostname: string,
    options: dns.LookupOneOptions | dns.LookupAllOptions | ((err: NodeJS.ErrnoException | null, address: string, family: number) => void),
    callback?: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void
  ): void => {
    if (typeof options === "function") {
      options(null, selected.address, selected.family);
      return;
    }
    if (!callback) return;
    if (options && typeof options === "object" && options.all) {
      callback(null, [{ address: selected.address, family: selected.family }]);
      return;
    }
    callback(null, selected.address, selected.family);
  };
}

export interface RawHttpResponse {
  status: number;
  headers: Record<string, string>;
  bodyBuffer: Buffer;
  truncatedBySize: boolean;
}

export function sendPinnedHttpRequest(params: {
  url: URL;
  selectedIp: ResolvedHostAddress;
  method: "GET" | "HEAD";
  timeoutMs: number;
  maxBytes: number;
  userAgent: string;
}): Promise<RawHttpResponse> {
  const { url, selectedIp, method, timeoutMs, maxBytes, userAgent } = params;
  const isHttps = url.protocol === "https:";
  const lib = isHttps ? https : http;
  const port = url.port ? Number(url.port) : isHttps ? 443 : 80;
  const hostname = url.hostname.replace(/^\[|\]$/g, "");

  return new Promise<RawHttpResponse>((resolve, reject) => {
    let settled = false;
    let decompressStream: NodeJS.ReadWriteStream | null = null;
    let activeReq: http.ClientRequest | null = null;
    let activeRes: http.IncomingMessage | null = null;

    const cleanup = () => {
      clearTimeout(deadlineTimer);
      if (decompressStream) {
        try {
          if (activeRes) activeRes.unpipe(decompressStream);
          (decompressStream as unknown as { destroy?: () => void }).destroy?.();
        } catch {
          // Игнорируем ошибку при закрытии потока декомпрессии
        }
        decompressStream = null;
      }
    };

    const finishOk = (result: RawHttpResponse) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    };

    const finishErr = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    // Жёсткий общий таймаут на весь запрос (защита от Slowloris-ответов, капающих по 1 байту)
    const deadlineTimer = setTimeout(() => {
      const timeoutErr = new Error(`HTTP request timed out after ${timeoutMs}ms`);
      if (activeReq) activeReq.destroy(timeoutErr);
      finishErr(timeoutErr);
    }, timeoutMs);

    const reqOptions: https.RequestOptions = {
      protocol: url.protocol,
      hostname,
      port,
      path: `${url.pathname || "/"}${url.search}`,
      method,
      lookup: createPinnedLookup(selectedIp) as unknown as https.RequestOptions["lookup"],
      headers: {
        "User-Agent": userAgent,
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5",
        "Accept-Encoding": "gzip, deflate, br",
        "Accept-Language": "en-US,en;q=0.9",
        Connection: "close"
      },
      ...(isHttps && net.isIP(hostname) === 0 ? { servername: hostname } : {})
    };

    const req = lib.request(reqOptions, (res) => {
      activeRes = res;
      const status = res.statusCode ?? 0;

      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.headers)) {
        if (v === undefined) continue;
        headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
      }

      // На редиректе с заголовком Location не выкачиваем и не распаковываем тело ответа
      const isRedirect =
        status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
      if (isRedirect && headers["location"]) {
        res.destroy();
        req.destroy();
        finishOk({
          status,
          headers,
          bodyBuffer: Buffer.alloc(0),
          truncatedBySize: false
        });
        return;
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let rawBytes = 0;
      const maxCompressedBytes = Math.max(maxBytes * 4, 6_000_000);
      let truncatedBySize = false;

      res.on("data", (rawChunk: Buffer) => {
        rawBytes += rawChunk.length;
        if (rawBytes > maxCompressedBytes && !truncatedBySize) {
          truncatedBySize = true;
          req.destroy();
          finishOk({
            status,
            headers,
            bodyBuffer: Buffer.concat(chunks),
            truncatedBySize: true
          });
        }
      });

      res.on("error", (err) => {
        if (!truncatedBySize) {
          finishErr(err instanceof Error ? err : new Error(String(err)));
        }
      });

      const encoding = (headers["content-encoding"] ?? "").toLowerCase().trim();
      let stream: NodeJS.ReadableStream = res;
      if (method !== "HEAD" && status !== 204 && status !== 304) {
        if (encoding === "gzip" || encoding === "x-gzip") {
          decompressStream = zlib.createGunzip();
          stream = res.pipe(decompressStream);
        } else if (encoding === "deflate") {
          decompressStream = zlib.createInflate();
          stream = res.pipe(decompressStream);
        } else if (encoding === "br") {
          decompressStream = zlib.createBrotliDecompress();
          stream = res.pipe(decompressStream);
        }
      }

      stream.on("data", (chunk: Buffer) => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        const remaining = maxBytes - totalBytes;
        if (remaining <= 0) {
          truncatedBySize = true;
          req.destroy();
          finishOk({
            status,
            headers,
            bodyBuffer: Buffer.concat(chunks),
            truncatedBySize: true
          });
          return;
        }
        if (buf.length > remaining) {
          chunks.push(buf.subarray(0, remaining));
          totalBytes += remaining;
          truncatedBySize = true;
          req.destroy();
          finishOk({
            status,
            headers,
            bodyBuffer: Buffer.concat(chunks),
            truncatedBySize: true
          });
          return;
        }
        chunks.push(buf);
        totalBytes += buf.length;
      });

      stream.on("end", () => {
        finishOk({
          status,
          headers,
          bodyBuffer: Buffer.concat(chunks),
          truncatedBySize
        });
      });

      stream.on("error", (err) => {
        // Если поток оборвался после намеренного лимита размера, возвращаем накопленный буфер
        if (truncatedBySize) {
          finishOk({
            status,
            headers,
            bodyBuffer: Buffer.concat(chunks),
            truncatedBySize: true
          });
          return;
        }
        finishErr(err instanceof Error ? err : new Error(String(err)));
      });
    });

    activeReq = req;

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`HTTP socket timed out after ${timeoutMs}ms`));
    });

    req.on("error", (err) => {
      if (settled) return;
      finishErr(err instanceof Error ? err : new Error(String(err)));
    });

    req.end();
  });
}

export type TransportRequesterFn = typeof sendPinnedHttpRequest;

/**
 * Выполняет безопасный HTTP/HTTPS-запрос с защитой от SSRF:
 * 1) валидирует URL и запрещает приватные/metadata хосты и схемы;
 * 2) резолвит DNS и проверяет все IP-записи;
 * 3) пиннит TCP-сокет к проверенному публичному IP;
 * 4) вручную отслеживает до 5 редиректов, повторяя полную SSRF-проверку на каждом шаге.
 */
export async function safeFetch(
  rawUrl: string,
  options: {
    method?: "GET" | "HEAD";
    timeoutMs?: number;
    maxBytes?: number;
    maxRedirects?: number;
    lookupFn?: DnsLookupFn;
    requesterFn?: TransportRequesterFn;
  } = {}
): Promise<SafeFetchResult> {
  const method = options.method ?? "GET";
  const timeoutMs = options.timeoutMs ?? 10_000;
  const maxBytes = options.maxBytes ?? 1_500_000;
  const maxRedirects = options.maxRedirects ?? 5;
  const lookupFn = options.lookupFn ?? defaultDnsLookup;
  const requesterFn = options.requesterFn ?? sendPinnedHttpRequest;
  const userAgent = "AgentGuard-WebGuard/1.3 (+https://agentguard-x402-mcp.onrender.com)";

  let currentUrl = parseAndValidateTargetUrl(rawUrl);
  const requestedUrl = currentUrl.toString();
  const redirectChain: string[] = [];
  const deadlineAt = Date.now() + Math.max(timeoutMs * 2, timeoutMs + 5_000);

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const remainingMs = Math.max(1_000, Math.min(timeoutMs, deadlineAt - Date.now()));
    const { allIps, selectedIp } = await resolveAndValidatePublicHost(currentUrl.hostname, lookupFn);

    const rawRes = await requesterFn({
      url: currentUrl,
      selectedIp,
      method,
      timeoutMs: remainingMs,
      maxBytes,
      userAgent
    });

    const isRedirect =
      rawRes.status === 301 ||
      rawRes.status === 302 ||
      rawRes.status === 303 ||
      rawRes.status === 307 ||
      rawRes.status === 308;

    const location = rawRes.headers["location"];
    if (isRedirect && location) {
      if (hop >= maxRedirects) {
        throw new Error(`Exceeded maximum redirect hops (${maxRedirects}) starting from ${requestedUrl}`);
      }
      redirectChain.push(currentUrl.toString());
      let resolvedNext: URL;
      try {
        resolvedNext = new URL(location, currentUrl);
      } catch {
        throw new SsrfBlockedError(`Malformed redirect Location header: ${location}`);
      }
      // Полная SSRF-проверка целевого адреса редиректа (схема, хост, IP-литерал)
      currentUrl = parseAndValidateTargetUrl(resolvedNext.toString());
      continue;
    }

    const contentType = rawRes.headers["content-type"] ?? "application/octet-stream";
    return {
      requestedUrl,
      finalUrl: currentUrl.toString(),
      redirectChain,
      status: rawRes.status,
      headers: rawRes.headers,
      contentType,
      bodyText: rawRes.bodyBuffer.toString("utf8"),
      bodyBytes: rawRes.bodyBuffer.length,
      truncatedBySize: rawRes.truncatedBySize,
      resolvedIps: allIps,
      selectedIp
    };
  }

  throw new Error(`Redirect loop detected for ${requestedUrl}`);
}
