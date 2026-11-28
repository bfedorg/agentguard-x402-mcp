# AgentGuard — DeFi Pre-Trade Firewall (MCP + x402)

**Autonomous token security, honeypot, authority & liquidity firewall for AI trading agents on Base and Solana — monetized natively via the `x402` HTTP 402 USDC protocol.**

No API keys, no SaaS accounts, no KYC friction. Agents call `quick_token_ping` for free to test connectivity and upgrade seamlessly to `deep_pretrade_audit` (`$0.015 USDC`) or `batch_pool_scan` (`$0.05 USDC`) via `x402` (`Base EIP-3009` or `Solana SPL USDC`).

## Why Trading Agents Use AgentGuard
- **Base (`eip155:8453`)**: On-chain bytecode selector analysis (`mint`, `blacklist`, `pause`, `setFee`), EIP-1967/EIP-1167 proxy detection, ownership renouncement check, honeypot/tax simulation, AMM price impact & `maxSafeTradeUsd` sizing.
- **Solana (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`)**: Direct mint account inspection (`mintAuthority`, `freezeAuthority`), top-1/5/10 holder concentration via `getTokenLargestAccounts`, Token-2022 transferability check, and DEX pool depth.
- **Dual Transport**:
  - **Streamable HTTP MCP**: `POST /mcp` (for autonomous agents, LangGraph, ElizaOS, AgentKit).
  - **Direct x402 REST**: `GET /v1/defi-guard/ping`, `POST /v1/defi-guard/audit`, `POST /v1/defi-guard/batch-scan`.
  - **Local `npx` Stdio Bridge**: `npx agentguard-x402-mcp` (for Cursor & Claude Desktop with optional local `EIP-3009` auto-signing).

## Pricing (x402 v2)
| Tool / Endpoint | Price | Purpose |
| --- | --- | --- |
| `quick_token_ping` (`GET /v1/defi-guard/ping`) | **Free** (5/day per IP) | Token metadata, DEX liquidity USD, price & OK/CAUTION/DANGER pre-check |
| `deep_pretrade_audit` (`POST /v1/defi-guard/audit`) | **$0.015 USDC** | Full contract/authority audit, honeypot/tax check, holder concentration & `maxSafeTradeUsd` |
| `batch_pool_scan` (`POST /v1/defi-guard/batch-scan`) | **$0.050 USDC** | Parallel audit of up to 10 Base/Solana tokens in one atomic x402 call |

## Quick Start for Cursor / Claude Desktop
```json
{
  "mcpServers": {
    "agentguard": {
      "command": "npx",
      "args": ["-y", "agentguard-x402-mcp"],
      "env": {
        "AGENTGUARD_URL": "https://your-domain.xyz",
        "X402_CLIENT_PRIVATE_KEY": "0x_optional_key_with_small_base_usdc_balance",
        "X402_MAX_USDC_PER_CALL": "0.05"
      }
    }
  }
}
```

## Discovery Manifest
- `GET /.well-known/x402` — x402 v2 resource pricing & self-hosted facilitator metadata
- `GET /health` — Service health & supported networks

## License
MIT
