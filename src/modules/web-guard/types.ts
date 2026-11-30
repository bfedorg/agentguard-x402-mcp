import type { RiskFlag } from "../defi-guard/types.js";

export type WebSafetyVerdict = "SAFE" | "CAUTION" | "HIGH_RISK";

export interface ExtractedLink {
  text: string;
  url: string;
}

export interface SocialLinkItem {
  platform: string;
  url: string;
}

export interface WebPageMetadata {
  author: string | null;
  publishedAt: string | null;
  siteName: string | null;
  ogImage: string | null;
  keywords: string[];
  robots: string | null;
}

export interface WebExtractReport {
  requestedUrl: string;
  finalUrl: string;
  hostname: string;
  redirectChain: string[];
  httpStatus: number;
  contentType: string;
  language: string | null;
  title: string | null;
  description: string | null;
  canonicalUrl: string | null;
  metadata: WebPageMetadata;
  markdown: string;
  wordCount: number;
  readingTimeMin: number;
  truncated: boolean;
  contacts: {
    emails: string[];
    phones: string[];
    socialLinks: SocialLinkItem[];
  };
  links: {
    internalCount: number;
    externalCount: number;
    internal: ExtractedLink[];
    external: ExtractedLink[];
  };
  securityWarnings: string[];
  llmSummary: string;
  fetchedAt: string;
}

export interface DnsAuditSummary {
  resolvedIps: Array<{ address: string; family: 4 | 6 }>;
  aRecords: string[];
  aaaaRecords: string[];
  mxRecords: Array<{ exchange: string; priority: number }>;
  nsRecords: string[];
  caaRecords: Array<{ critical?: number; issue?: string; issuewild?: string; iodef?: string }>;
  hasSpf: boolean;
  spfRecord: string | null;
  hasDmarc: boolean;
  dmarcRecord: string | null;
  dmarcPolicy: string | null;
}

export interface TlsAuditSummary {
  tlsSupported: boolean;
  protocol: string | null;
  cipher: string | null;
  authorized: boolean;
  authorizationError: string | null;
  hostnameMatchesCert: boolean;
  selfSigned: boolean;
  expired: boolean;
  notYetValid: boolean;
  daysRemaining: number | null;
  validFrom: string | null;
  validTo: string | null;
  subjectCn: string | null;
  issuerOrg: string | null;
  issuerCn: string | null;
  subjectAltNames: string[];
  fingerprint256: string | null;
  error?: string;
}

export interface SecurityHeadersAudit {
  score: number;
  httpsEnforced: boolean;
  present: Record<string, string>;
  missing: string[];
  serverBanner: string | null;
  poweredByBanner: string | null;
}

export interface DomainAuditReport {
  requestedTarget: string;
  normalizedUrl: string;
  finalUrl: string | null;
  hostname: string;
  registrableDomain: string;
  verdict: WebSafetyVerdict;
  riskScore: number;
  httpStatus: number | null;
  redirectChain: string[];
  domainAgeDays: number | null;
  registrar: string | null;
  dns: DnsAuditSummary;
  tls: TlsAuditSummary;
  headers: SecurityHeadersAudit;
  antiPhishing: {
    hasEmbeddedCredentials: boolean;
    isIpLiteralHost: boolean;
    isPunycodeIdn: boolean;
    lookalikeBrand: string | null;
    suspiciousTld: boolean;
    subdomainDepth: number;
    suspiciousContentSignals: string[];
  };
  flags: RiskFlag[];
  llmSummary: string;
  sourcesUsed: string[];
  scannedAt: string;
}

export interface QuickWebPingReport {
  requestedTarget: string;
  finalUrl: string;
  hostname: string;
  httpStatus: number;
  httpsUsed: boolean;
  redirectCount: number;
  title: string | null;
  contentType: string;
  securityHeadersPresent: number;
  quickStatus: "OK" | "CAUTION" | "DANGER";
  headline: string;
  warnings: string[];
  upgradeHint: string;
  scannedAt: string;
}
