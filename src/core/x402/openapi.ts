import type { AppConfig } from "../../config.js";

/**
 * Минималистичная SVG-иконка щита (отдаётся на /favicon.ico и /favicon.svg с 200 OK).
 */
export const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect width="64" height="64" rx="14" fill="#0b1220"/>
  <path d="M32 10L50 17V31C50 42.5 42.4 51.4 32 54C21.6 51.4 14 42.5 14 31V17L32 10Z" fill="#0ea5e9"/>
  <path d="M27 32L31 36L40 26" stroke="#0b1220" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>
</svg>`;

/**
 * Генерирует спецификацию OpenAPI 3.1.0 с расширениями `x-payment-info` и `x-guidance`,
 * полностью совместимую с валидатором `@agentcash/discovery` и каталогом `x402scan`.
 */
export function buildOpenApiSpec(config: AppConfig, overrideServerUrl?: string): Record<string, unknown> {
  const serverUrl = (overrideServerUrl || config.publicUrl).replace(/\/+$/, "");
  const deepAuditUsd = (config.prices.deepAuditMicro / 1_000_000).toFixed(6);
  const batchScanUsd = (config.prices.batchScanMicro / 1_000_000).toFixed(6);
  const walletProfileUsd = (config.prices.walletProfileMicro / 1_000_000).toFixed(6);
  const approvalsAuditUsd = (config.prices.approvalsAuditMicro / 1_000_000).toFixed(6);
  const webExtractUsd = (config.prices.webExtractMicro / 1_000_000).toFixed(6);
  const domainAuditUsd = (config.prices.domainAuditMicro / 1_000_000).toFixed(6);

  return {
    openapi: "3.1.0",
    info: {
      title: "AgentGuard Security, Wallet & Web Intelligence Suite",
      version: "1.3.1",
      description:
        "Autonomous pre-trade DeFi token security, counterparty KYW wallet & DEX approval firewall (Base & Solana), plus SSRF-safe webpage-to-Markdown extraction and DNS/TLS/anti-phishing domain security audits for AI agents.",
      "x-guidance":
        "Use GET /v1/defi-guard/ping, GET /v1/wallet-guard/ping, or GET /v1/web-guard/ping (free, rate-limited) for quick checks. Paid x402 routes: POST /v1/defi-guard/audit ($0.015), POST /v1/defi-guard/batch-scan ($0.050), POST /v1/wallet-guard/profile ($0.010), POST /v1/wallet-guard/approvals-audit ($0.020), POST /v1/web-guard/extract ($0.005), POST /v1/web-guard/domain-audit ($0.012). Streamable HTTP MCP endpoint is available at /mcp.",
      contact: {
        email: "bafed79@gmail.com"
      }
    },
    servers: [{ url: serverUrl }],
    "x-agentcash-guidance": {
      llmsTxtUrl: `${serverUrl}/llms.txt`
    },
    paths: {
      "/v1/defi-guard/ping": {
        get: {
          operationId: "quickTokenPing",
          summary: "Free pre-check of Base ERC-20 or Solana SPL token liquidity and quick status",
          tags: ["DeFi Security"],
          security: [],
          parameters: [
            {
              name: "chain",
              in: "query",
              required: true,
              description: "Target blockchain network ('base' or 'solana')",
              schema: {
                type: "string",
                enum: ["base", "solana"],
                default: "base"
              }
            },
            {
              name: "tokenAddress",
              in: "query",
              required: true,
              description: "ERC-20 contract address on Base or SPL mint address on Solana",
              schema: {
                type: "string",
                default: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
              }
            }
          ],
          responses: {
            "200": {
              description: "Quick token status and DEX liquidity summary",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      chain: { type: "string", enum: ["base", "solana"] },
                      tokenAddress: { type: "string" },
                      symbol: { type: "string" },
                      name: { type: "string" },
                      priceUsd: { type: ["number", "null"] },
                      totalLiquidityUsd: { type: "number" },
                      quickStatus: { type: "string", enum: ["OK", "CAUTION", "DANGER"] },
                      headline: { type: "string" },
                      scannedAt: { type: "string" }
                    },
                    required: ["chain", "tokenAddress", "symbol", "totalLiquidityUsd", "quickStatus"]
                  }
                }
              }
            }
          }
        }
      },
      "/v1/defi-guard/audit": {
        post: {
          operationId: "deepPretradeAudit",
          summary: "Deep pre-trade security, honeypot, authority, and liquidity audit ($0.015 USDC)",
          tags: ["DeFi Security"],
          security: [],
          "x-payment-info": {
            price: {
              mode: "fixed",
              currency: "USD",
              amount: deepAuditUsd
            },
            protocols: [{ x402: {} }]
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    chain: {
                      type: "string",
                      enum: ["base", "solana"],
                      default: "base",
                      description: "Target blockchain network: 'base' or 'solana'"
                    },
                    tokenAddress: {
                      type: "string",
                      minLength: 10,
                      default: "0x532f27101965dd16442E59d40670FaF5eBB142E4",
                      description: "Base ERC-20 contract address or Solana SPL mint address"
                    },
                    tradeAmountUsd: {
                      type: "number",
                      default: 500,
                      description: "Planned trade size in USD to compute AMM price impact and safe limit"
                    }
                  },
                  required: ["chain", "tokenAddress"]
                }
              }
            }
          },
          responses: {
            "200": {
              description: "Full pre-trade security audit report and ALLOW/WARN/BLOCK verdict",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      x402Settlement: { type: "object" },
                      report: {
                        type: "object",
                        properties: {
                          chain: { type: "string" },
                          tokenAddress: { type: "string" },
                          symbol: { type: "string" },
                          verdict: { type: "string", enum: ["ALLOW", "WARN", "BLOCK"] },
                          riskScore: { type: "number" },
                          maxSafeTradeUsd: { type: "number" },
                          estimatedPriceImpactPct: { type: ["number", "null"] },
                          onChain: { type: "object" },
                          market: { type: "object" },
                          flags: { type: "array", items: { type: "object" } },
                          llmSummary: { type: "string" }
                        },
                        required: ["chain", "tokenAddress", "verdict", "riskScore", "maxSafeTradeUsd"]
                      }
                    },
                    required: ["report"]
                  }
                }
              }
            },
            "402": {
              description: "Payment Required — x402 v2 payment challenge returned in body and Payment-Required header"
            }
          }
        }
      },
      "/v1/defi-guard/batch-scan": {
        post: {
          operationId: "batchPoolScan",
          summary: "Batch pre-trade audit for up to 10 Base or Solana tokens ($0.050 USDC)",
          tags: ["DeFi Security"],
          security: [],
          "x-payment-info": {
            price: {
              mode: "fixed",
              currency: "USD",
              amount: batchScanUsd
            },
            protocols: [{ x402: {} }]
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    tokens: {
                      type: "array",
                      minItems: 1,
                      maxItems: 10,
                      default: [
                        {
                          chain: "base",
                          tokenAddress: "0x532f27101965dd16442E59d40670FaF5eBB142E4",
                          tradeAmountUsd: 500
                        }
                      ],
                      items: {
                        type: "object",
                        properties: {
                          chain: { type: "string", enum: ["base", "solana"], default: "base" },
                          tokenAddress: {
                            type: "string",
                            minLength: 10,
                            default: "0x532f27101965dd16442E59d40670FaF5eBB142E4"
                          },
                          tradeAmountUsd: { type: "number", default: 500 }
                        },
                        required: ["chain", "tokenAddress"]
                      }
                    }
                  },
                  required: ["tokens"]
                }
              }
            }
          },
          responses: {
            "200": {
              description: "Batch pre-trade audit results",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      x402Settlement: { type: "object" },
                      count: { type: "number" },
                      results: { type: "array", items: { type: "object" } }
                    },
                    required: ["count", "results"]
                  }
                }
              }
            },
            "402": {
              description: "Payment Required — x402 v2 payment challenge returned in body and Payment-Required header"
            }
          }
        }
      },
      "/v1/wallet-guard/ping": {
        get: {
          operationId: "quickWalletPing",
          summary: "Free quick wallet balance & whale tier pre-check (Base / Solana)",
          tags: ["Wallet Security"],
          security: [],
          parameters: [
            {
              name: "chain",
              in: "query",
              required: true,
              description: "Target blockchain network ('base' or 'solana')",
              schema: {
                type: "string",
                enum: ["base", "solana"],
                default: "base"
              }
            },
            {
              name: "walletAddress",
              in: "query",
              required: true,
              description: "Wallet address on Base (0x...) or Solana (base58)",
              schema: {
                type: "string",
                default: "0x4200000000000000000000000000000000000006"
              }
            }
          ],
          responses: {
            "200": {
              description: "Quick wallet balance, whale tier and safety status",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      chain: { type: "string", enum: ["base", "solana"] },
                      walletAddress: { type: "string" },
                      whaleTier: { type: "string", enum: ["SHRIMP", "DOLPHIN", "SHARK", "WHALE"] },
                      estimatedPortfolioUsd: { type: "number" },
                      quickStatus: { type: "string", enum: ["OK", "CAUTION", "DANGER"] },
                      scannedAt: { type: "string" }
                    },
                    required: ["chain", "walletAddress", "whaleTier", "estimatedPortfolioUsd", "quickStatus"]
                  }
                }
              }
            }
          }
        }
      },
      "/v1/wallet-guard/profile": buildWalletPostOp(
        "counterpartyWalletProfile",
        "Counterparty wallet risk & whale profile ($0.010 USDC)",
        walletProfileUsd
      ),
      "/v1/wallet-guard/approvals-audit": buildWalletPostOp(
        "walletApprovalsAudit",
        "Deep wallet risk + unlimited DEX approvals audit ($0.020 USDC)",
        approvalsAuditUsd
      ),
      "/v1/web-guard/ping": {
        get: {
          operationId: "quickWebPing",
          summary: "Free SSRF-safe link/domain reachability, HTTPS, and anti-phishing pre-check",
          tags: ["Web & Domain Guard"],
          security: [],
          parameters: [
            {
              name: "url",
              in: "query",
              required: true,
              description: "Public HTTP/HTTPS URL or domain name to check",
              schema: {
                type: "string",
                default: "https://example.com"
              }
            }
          ],
          responses: {
            "200": {
              description: "Quick reachability, HTTPS, headers count, and anti-phishing status",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      requestedTarget: { type: "string" },
                      finalUrl: { type: "string" },
                      hostname: { type: "string" },
                      httpStatus: { type: "number" },
                      httpsUsed: { type: "boolean" },
                      quickStatus: { type: "string", enum: ["OK", "CAUTION", "DANGER"] },
                      headline: { type: "string" },
                      scannedAt: { type: "string" }
                    },
                    required: ["finalUrl", "hostname", "httpStatus", "quickStatus"]
                  }
                }
              }
            }
          }
        }
      },
      "/v1/web-guard/extract": {
        post: {
          operationId: "webExtractMarkdown",
          summary: "SSRF-safe webpage-to-Markdown extraction + contacts, links & metadata ($0.005 USDC)",
          tags: ["Web & Domain Guard"],
          security: [],
          "x-payment-info": {
            price: {
              mode: "fixed",
              currency: "USD",
              amount: webExtractUsd
            },
            protocols: [{ x402: {} }]
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    url: {
                      type: "string",
                      minLength: 3,
                      default: "https://example.com",
                      description: "Public HTTP/HTTPS URL to fetch and extract into clean Markdown"
                    },
                    maxChars: {
                      type: "number",
                      default: 12000,
                      description: "Maximum Markdown length in characters (500..100000)"
                    },
                    includeLinks: {
                      type: "boolean",
                      default: true,
                      description: "Whether to preserve inline Markdown links [text](url)"
                    }
                  },
                  required: ["url"]
                }
              }
            }
          },
          responses: {
            "200": {
              description: "Clean LLM-ready Markdown, contacts, links, and metadata",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      x402Settlement: { type: "object" },
                      report: {
                        type: "object",
                        properties: {
                          finalUrl: { type: "string" },
                          httpStatus: { type: "number" },
                          title: { type: ["string", "null"] },
                          markdown: { type: "string" },
                          wordCount: { type: "number" },
                          contacts: { type: "object" },
                          links: { type: "object" },
                          llmSummary: { type: "string" }
                        },
                        required: ["finalUrl", "httpStatus", "markdown", "wordCount"]
                      }
                    },
                    required: ["report"]
                  }
                }
              }
            },
            "402": {
              description: "Payment Required — x402 v2 payment challenge returned in body and Payment-Required header"
            }
          }
        }
      },
      "/v1/web-guard/domain-audit": {
        post: {
          operationId: "domainSecurityAudit",
          summary: "Deep SSRF-safe DNS, SSL/TLS, security headers & anti-phishing domain audit ($0.012 USDC)",
          tags: ["Web & Domain Guard"],
          security: [],
          "x-payment-info": {
            price: {
              mode: "fixed",
              currency: "USD",
              amount: domainAuditUsd
            },
            protocols: [{ x402: {} }]
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    url: {
                      type: "string",
                      minLength: 3,
                      default: "https://example.com",
                      description: "Public URL or domain name to audit for DNS, TLS, headers, and phishing"
                    }
                  },
                  required: ["url"]
                }
              }
            }
          },
          responses: {
            "200": {
              description: "Technical DNS, TLS, HTTP headers & anti-phishing verdict",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      x402Settlement: { type: "object" },
                      report: {
                        type: "object",
                        properties: {
                          hostname: { type: "string" },
                          verdict: { type: "string", enum: ["SAFE", "CAUTION", "HIGH_RISK"] },
                          riskScore: { type: "number" },
                          dns: { type: "object" },
                          tls: { type: "object" },
                          headers: { type: "object" },
                          antiPhishing: { type: "object" },
                          llmSummary: { type: "string" }
                        },
                        required: ["hostname", "verdict", "riskScore"]
                      }
                    },
                    required: ["report"]
                  }
                }
              }
            },
            "402": {
              description: "Payment Required — x402 v2 payment challenge returned in body and Payment-Required header"
            }
          }
        }
      }
    }
  };
}

function buildWalletPostOp(operationId: string, summary: string, amountUsd: string): Record<string, unknown> {
  return {
    post: {
      operationId,
      summary,
      tags: ["Wallet Security"],
      security: [],
      "x-payment-info": {
        price: {
          mode: "fixed",
          currency: "USD",
          amount: amountUsd
        },
        protocols: [{ x402: {} }]
      },
      requestBody: {
        required: true,
        content: {
          "application/json": {
            schema: {
              type: "object",
              properties: {
                chain: {
                  type: "string",
                  enum: ["base", "solana"],
                  default: "base",
                  description: "Target blockchain network: 'base' or 'solana'"
                },
                walletAddress: {
                  type: "string",
                  minLength: 10,
                  default: "0x4200000000000000000000000000000000000006",
                  description: "Counterparty wallet address on Base (0x...) or Solana (base58)"
                }
              },
              required: ["chain", "walletAddress"]
            }
          }
        }
      },
      responses: {
        "200": {
          description: "Wallet security intelligence and SAFE/CAUTION/HIGH_RISK verdict",
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  x402Settlement: { type: "object" },
                  report: {
                    type: "object",
                    properties: {
                      chain: { type: "string" },
                      walletAddress: { type: "string" },
                      verdict: { type: "string", enum: ["SAFE", "CAUTION", "HIGH_RISK"] },
                      riskScore: { type: "number" },
                      whaleTier: { type: "string", enum: ["SHRIMP", "DOLPHIN", "SHARK", "WHALE"] },
                      estimatedPortfolioUsd: { type: "number" },
                      unlimitedApprovalsCount: { type: "number" },
                      llmSummary: { type: "string" }
                    },
                    required: ["chain", "walletAddress", "verdict", "riskScore", "whaleTier"]
                  }
                },
                required: ["report"]
              }
            }
          }
        },
        "402": {
          description: "Payment Required — x402 v2 payment challenge returned in body and Payment-Required header"
        }
      }
    }
  };
}

/**
 * Формирует файл `/llms.txt` для быстрого понимания API автономными агентами.
 */
export function buildLlmsTxt(config: AppConfig): string {
  return [
    "# AgentGuard Security, Wallet & Web Intelligence Suite",
    "",
    "> Autonomous pre-trade DeFi token security, counterparty wallet & DEX approval audit (Base & Solana), plus SSRF-safe webpage-to-Markdown extraction and DNS/TLS/anti-phishing domain security audits monetized natively with USDC via x402.",
    "",
    "## Endpoints",
    `- OpenAPI Spec: ${config.publicUrl}/openapi.json`,
    `- x402 Manifest: ${config.publicUrl}/.well-known/x402`,
    `- Remote MCP Discovery: ${config.publicUrl}/.well-known/mcp.json`,
    `- A2A Agent Card: ${config.publicUrl}/.well-known/agent.json`,
    `- MCP Streamable HTTP: ${config.publicUrl}/mcp`,
    `- Glama Directory Listing: https://glama.ai/mcp/servers/bfedorg/agentguard-x402-mcp`,
    `- Free Token Ping: GET ${config.publicUrl}/v1/defi-guard/ping?chain=base&tokenAddress=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`,
    `- Paid Token Deep Audit ($0.015 USDC): POST ${config.publicUrl}/v1/defi-guard/audit`,
    `- Paid Batch Token Scan ($0.050 USDC): POST ${config.publicUrl}/v1/defi-guard/batch-scan`,
    `- Free Wallet Ping: GET ${config.publicUrl}/v1/wallet-guard/ping?chain=base&walletAddress=0x4200000000000000000000000000000000000006`,
    `- Paid Counterparty Wallet Profile ($0.010 USDC): POST ${config.publicUrl}/v1/wallet-guard/profile`,
    `- Paid Wallet Approvals Audit ($0.020 USDC): POST ${config.publicUrl}/v1/wallet-guard/approvals-audit`,
    `- Free Web Link Ping: GET ${config.publicUrl}/v1/web-guard/ping?url=https://example.com`,
    `- Paid Webpage-to-Markdown Extract ($0.005 USDC): POST ${config.publicUrl}/v1/web-guard/extract`,
    `- Paid Domain & Anti-Phishing Audit ($0.012 USDC): POST ${config.publicUrl}/v1/web-guard/domain-audit`,
    "",
    "## Supported Payment Networks",
    `- Base Mainnet (${config.evmNetwork.caip2}) USDC EIP-3009`,
    `- Solana Mainnet (${config.solanaNetwork.caip2}) SPL USDC`
  ].join("\n");
}
