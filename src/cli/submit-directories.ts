import { initIpv4FirstNetworking } from "../core/networkInit.js";
initIpv4FirstNetworking();

interface DirectoryTarget {
  id: string;
  owner: string;
  repo: string;
  defaultBranch: string;
  starsLabel: string;
  entryLine: string;
  prTitle: string;
  prBody: string;
  patchReadme: (raw: string) => { updated: string; insertedLineIndex: number } | { alreadyPresent: true };
}

const BRANCH_NAME = "add-agentguard-x402-mcp";

function detectEol(text: string): string {
  return text.includes("\r\n") ? "\r\n" : "\n";
}

function findHeadingLine(lines: string[], needle: string, fromLast = false): number {
  if (fromLast) {
    for (let i = lines.length - 1; i >= 0; i--) {
      if (lines[i].includes(needle)) return i;
    }
    return -1;
  }
  return lines.findIndex((l) => l.includes(needle));
}

const TARGETS: DirectoryTarget[] = [
  {
    id: "punkpeye-awesome-mcp",
    owner: "punkpeye",
    repo: "awesome-mcp-servers",
    defaultBranch: "main",
    starsLabel: "98k+ stars",
    entryLine:
      "- [bfedorg/agentguard-x402-mcp](https://github.com/bfedorg/agentguard-x402-mcp) [![bfedorg/agentguard-x402-mcp MCP server](https://glama.ai/mcp/servers/bfedorg/agentguard-x402-mcp/badges/score.svg)](https://glama.ai/mcp/servers/bfedorg/agentguard-x402-mcp) 📇 ☁️ - Pre-trade DeFi honeypot scanner, counterparty KYW wallet profiler, DEX allowance firewall, and SSRF-safe webpage-to-Markdown + domain anti-phishing audit via x402 USDC micropayments (no API key).",
    prTitle: "Add bfedorg/agentguard-x402-mcp under Finance & Fintech",
    prBody: [
      "Adds **AgentGuard DeFi, Wallet & Web Security Suite** (`bfedorg/agentguard-x402-mcp`) under the **Finance & Fintech** section (in alphabetical order).",
      "",
      "### Links & Verification",
      "- Repository: https://github.com/bfedorg/agentguard-x402-mcp (MIT License)",
      "- Glama Server & Score Badge: https://glama.ai/mcp/servers/bfedorg/agentguard-x402-mcp (badge included in our `README.md`)",
      "- Official MCP Registry: https://registry.modelcontextprotocol.io/v0.1/servers/io.github.bfedorg%2Fagentguard-x402-mcp/versions/latest",
      "- x402scan Listing (9 endpoints): https://www.x402scan.com/server/2690bc6e-2eb8-441c-bbc1-ddb2f2cc5d95",
      "- Live Streamable HTTP MCP: `https://agentguard-x402-mcp.onrender.com/mcp` (plus local `npx -y agentguard-x402-mcp` stdio bridge)"
    ].join("\n"),
    patchReadme(raw: string) {
      if (raw.includes("bfedorg/agentguard-x402-mcp")) return { alreadyPresent: true };
      const eol = detectEol(raw);
      const lines = raw.split(/\r?\n/);
      const secStart = findHeadingLine(lines, "Finance & Fintech", true);
      if (secStart < 0) {
        throw new Error("Section 'Finance & Fintech' not found in punkpeye/awesome-mcp-servers README.md");
      }
      let secEnd = lines.length;
      for (let i = secStart + 1; i < lines.length; i++) {
        if (/^#{2,3}\s/.test(lines[i])) {
          secEnd = i;
          break;
        }
      }

      let insertIdx = -1;
      for (let i = secStart + 1; i < secEnd; i++) {
        if (lines[i].startsWith("- [BijectiveLabs/")) {
          insertIdx = i;
          break;
        }
      }
      if (insertIdx < 0) {
        const ourKey = "bfedorg/agentguard-x402-mcp";
        for (let i = secStart + 1; i < secEnd; i++) {
          const m = lines[i].match(/^- \[([^\]]+)\]/);
          if (m && m[1].toLowerCase() > ourKey) {
            insertIdx = i;
            break;
          }
        }
      }
      if (insertIdx < 0) {
        insertIdx = secEnd;
      }

      lines.splice(insertIdx, 0, this.entryLine);
      return { updated: lines.join(eol), insertedLineIndex: insertIdx };
    }
  },
  {
    id: "appcypher-awesome-mcp",
    owner: "appcypher",
    repo: "awesome-mcp-servers",
    defaultBranch: "main",
    starsLabel: "5.8k+ stars",
    entryLine:
      '- <img src="https://agentguard-x402-mcp.onrender.com/favicon.svg" alt="AgentGuard Logo" height="14"/> [AgentGuard](https://github.com/bfedorg/agentguard-x402-mcp) - Autonomous pre-trade DeFi honeypot scanner, counterparty wallet profiler, DEX allowance firewall, and SSRF-safe webpage-to-Markdown + domain anti-phishing audit for AI agents via MCP and x402.',
    prTitle: "Add AgentGuard DeFi, Wallet & Web Security MCP Server under Finance",
    prBody: [
      "Adds **AgentGuard** (`bfedorg/agentguard-x402-mcp`) under **Finance**.",
      "",
      "- **Capabilities**: Pre-trade Base/Solana token honeypot & contract audit, counterparty wallet risk profiling (KYW), unlimited DEX approval firewall (`Permit2`, `Aerodrome`, `1inch`, `0x`, SPL delegates), and SSRF-safe webpage-to-Markdown extraction + DNS/TLS/anti-phishing domain audit.",
      "- **Transports**: Remote Streamable HTTP (`https://agentguard-x402-mcp.onrender.com/mcp`), REST `x402`, and `npx -y agentguard-x402-mcp`.",
      "- **Glama Listing**: https://glama.ai/mcp/servers/bfedorg/agentguard-x402-mcp",
      "- **Official MCP Registry**: https://registry.modelcontextprotocol.io/v0.1/servers/io.github.bfedorg%2Fagentguard-x402-mcp/versions/latest"
    ].join("\n"),
    patchReadme(raw: string) {
      if (raw.includes("bfedorg/agentguard-x402-mcp")) return { alreadyPresent: true };
      const eol = detectEol(raw);
      const lines = raw.split(/\r?\n/);
      const secStart = findHeadingLine(lines, '<a name="finance"></a>Finance', true);
      if (secStart < 0) {
        throw new Error("Section 'Finance' not found in appcypher/awesome-mcp-servers README.md");
      }
      let secEnd = lines.length;
      for (let i = secStart + 1; i < lines.length; i++) {
        if (/^##\s/.test(lines[i])) {
          secEnd = i;
          break;
        }
      }
      let lastItemIdx = -1;
      for (let i = secStart + 1; i < secEnd; i++) {
        if (lines[i].startsWith("- ")) {
          lastItemIdx = i;
        }
      }
      if (lastItemIdx < 0) {
        throw new Error("No list items found in Finance section of appcypher/awesome-mcp-servers");
      }
      const insertIdx = lastItemIdx + 1;
      lines.splice(insertIdx, 0, this.entryLine);
      return { updated: lines.join(eol), insertedLineIndex: insertIdx };
    }
  },
  {
    id: "jaw9c-remote-mcp",
    owner: "jaw9c",
    repo: "awesome-remote-mcp-servers",
    defaultBranch: "main",
    starsLabel: "1.2k+ stars",
    entryLine:
      "| AgentGuard | Security & Web3 | `https://agentguard-x402-mcp.onrender.com/mcp` | Open / x402 USDC | [bfedorg](https://github.com/bfedorg/agentguard-x402-mcp) |",
    prTitle: "Add AgentGuard remote Streamable HTTP MCP server",
    prBody: [
      "Adds **AgentGuard** remote Streamable HTTP MCP server (`https://agentguard-x402-mcp.onrender.com/mcp`) to the Remote MCP Server List in alphabetical order before Airtable.",
      "",
      "- **Free Tier**: `quick_token_ping`, `quick_wallet_ping` & `quick_web_ping` work immediately without authentication or API keys (5 calls/day per IP).",
      "- **Paid Audits**: `x402 v2` micropayments ($0.005–$0.05 USDC on Base / Solana).",
      "- **Discovery**: `/.well-known/mcp.json`, `/openapi.json`, `/.well-known/x402`, `/llms.txt`.",
      "- **Listed on**: [Glama](https://glama.ai/mcp/servers/bfedorg/agentguard-x402-mcp) and [Official MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.bfedorg%2Fagentguard-x402-mcp/versions/latest)."
    ].join("\n"),
    patchReadme(raw: string) {
      if (raw.includes("agentguard-x402-mcp")) return { alreadyPresent: true };
      const eol = detectEol(raw);
      const lines = raw.split(/\r?\n/);
      const secStart = findHeadingLine(lines, "## Remote MCP Server List", false);
      if (secStart < 0) {
        throw new Error("Section '## Remote MCP Server List' not found in jaw9c/awesome-remote-mcp-servers");
      }
      let insertIdx = -1;
      for (let i = secStart + 1; i < lines.length; i++) {
        if (lines[i].startsWith("| Airtable |")) {
          insertIdx = i;
          break;
        }
      }
      if (insertIdx < 0) {
        for (let i = secStart + 1; i < lines.length; i++) {
          if (/^\|[-|]+\|$/.test(lines[i].trim())) {
            insertIdx = i + 1;
            break;
          }
        }
      }
      if (insertIdx < 0) {
        throw new Error("Remote MCP table header/row not found in jaw9c/awesome-remote-mcp-servers");
      }
      lines.splice(insertIdx, 0, this.entryLine);
      return { updated: lines.join(eol), insertedLineIndex: insertIdx };
    }
  },
  {
    id: "xpaysh-awesome-x402",
    owner: "xpaysh",
    repo: "awesome-x402",
    defaultBranch: "main",
    starsLabel: "300+ stars",
    entryLine:
      "- [AgentGuard](https://agentguard-x402-mcp.onrender.com) - Autonomous pre-trade token security, honeypot scanner, counterparty KYW wallet profiler, DEX allowance firewall, and SSRF-safe webpage-to-Markdown + domain anti-phishing audit for AI agents. Free ping tier + $0.005–$0.05 USDC/call via x402 v2 on Base & Solana. Remote Streamable HTTP `POST /mcp` (`https://agentguard-x402-mcp.onrender.com/mcp`) and local `npx` stdio bridge. ([GitHub](https://github.com/bfedorg/agentguard-x402-mcp)) ([MCP registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.bfedorg%2Fagentguard-x402-mcp/versions/latest)) ([x402scan](https://www.x402scan.com/server/2690bc6e-2eb8-441c-bbc1-ddb2f2cc5d95)) ([llms.txt](https://agentguard-x402-mcp.onrender.com/llms.txt))",
    prTitle: "Add AgentGuard DeFi, Wallet & Web Security Suite (MCP + x402 v2)",
    prBody: [
      "Adds **AgentGuard** to the **Model Context Protocol (MCP)** section:",
      "",
      "- **9 Tools across 3 Modules (Base Mainnet + Solana Mainnet SPL USDC)**: `quick_token_ping` (free), `deep_pretrade_audit` ($0.015), `batch_pool_scan` ($0.050), `quick_wallet_ping` (free), `counterparty_wallet_profile` ($0.010), `wallet_approvals_audit` ($0.020), `quick_web_ping` (free), `web_extract_markdown` ($0.005), `domain_security_audit` ($0.012).",
      "- **x402scan Listing**: https://www.x402scan.com/server/2690bc6e-2eb8-441c-bbc1-ddb2f2cc5d95",
      "- **MCP Registry & Glama**: https://glama.ai/mcp/servers/bfedorg/agentguard-x402-mcp",
      "- **Specs**: OpenAPI 3.1 (`/openapi.json`), `/.well-known/x402`, `/.well-known/mcp.json`, `/llms.txt`."
    ].join("\n"),
    patchReadme(raw: string) {
      if (raw.includes("agentguard-x402-mcp")) return { alreadyPresent: true };
      const eol = detectEol(raw);
      const lines = raw.split(/\r?\n/);
      const secStart = findHeadingLine(lines, "### Model Context Protocol (MCP)", false);
      if (secStart < 0) {
        throw new Error("Section '### Model Context Protocol (MCP)' not found in xpaysh/awesome-x402");
      }
      let insertIdx = -1;
      for (let i = secStart + 1; i < lines.length; i++) {
        if (/^#{2,3}\s/.test(lines[i])) break;
        if (lines[i].startsWith("- [")) {
          insertIdx = i;
          break;
        }
      }
      if (insertIdx < 0) {
        throw new Error("No MCP list entry found under Model Context Protocol (MCP) in xpaysh/awesome-x402");
      }
      lines.splice(insertIdx, 0, this.entryLine);
      return { updated: lines.join(eol), insertedLineIndex: insertIdx };
    }
  },
  {
    id: "merit-agentic-commerce",
    owner: "Merit-Systems",
    repo: "awesome-agentic-commerce",
    defaultBranch: "master",
    starsLabel: "150+ stars",
    entryLine:
      "- [AgentGuard DeFi, Wallet & Web Security Suite](https://agentguard-x402-mcp.onrender.com) - Pre-trade token security, counterparty wallet profiling, DEX allowance firewall, and SSRF-safe webpage-to-Markdown + domain anti-phishing audit for AI agents, with x402 pay-per-call USDC endpoints and Streamable HTTP MCP ([GitHub](https://github.com/bfedorg/agentguard-x402-mcp)).",
    prTitle: "Add AgentGuard DeFi, Wallet & Web Security Suite under Example Apps",
    prBody: [
      "Adds **AgentGuard DeFi, Wallet & Web Security Suite** under **Example Apps**.",
      "",
      "- Production live endpoint on Base (`eip155:8453`) & Solana (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`): https://agentguard-x402-mcp.onrender.com",
      "- Verified on x402scan (9 routes): https://www.x402scan.com/server/2690bc6e-2eb8-441c-bbc1-ddb2f2cc5d95",
      "- Glama & Official MCP Registry listed: https://glama.ai/mcp/servers/bfedorg/agentguard-x402-mcp"
    ].join("\n"),
    patchReadme(raw: string) {
      if (raw.includes("agentguard-x402-mcp")) return { alreadyPresent: true };
      const eol = detectEol(raw);
      const lines = raw.split(/\r?\n/);
      const secStart = findHeadingLine(lines, "### Example Apps", false);
      if (secStart < 0) {
        throw new Error("Section '### Example Apps' not found in Merit-Systems/awesome-agentic-commerce");
      }
      let secEnd = lines.length;
      for (let i = secStart + 1; i < lines.length; i++) {
        if (/^#{2,3}\s/.test(lines[i])) {
          secEnd = i;
          break;
        }
      }
      let lastItemIdx = -1;
      for (let i = secStart + 1; i < secEnd; i++) {
        if (lines[i].startsWith("- [")) {
          lastItemIdx = i;
        }
      }
      if (lastItemIdx < 0) {
        throw new Error("No list entries found under ### Example Apps in Merit-Systems/awesome-agentic-commerce");
      }
      const insertIdx = lastItemIdx + 1;
      lines.splice(insertIdx, 0, this.entryLine);
      return { updated: lines.join(eol), insertedLineIndex: insertIdx };
    }
  }
];

async function ghJson<T>(
  token: string | undefined,
  urlPath: string,
  method = "GET",
  body?: unknown
): Promise<{ status: number; data: T }> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "agentguard-directory-submitter"
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";

  const res = await fetch(`https://api.github.com${urlPath}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(25_000)
  });

  const text = await res.text();
  const data = (text ? JSON.parse(text) : {}) as T;
  if (!res.ok) {
    throw new Error(`GitHub API ${method} ${urlPath} -> HTTP ${res.status}: ${text.slice(0, 500)}`);
  }
  return { status: res.status, data };
}

async function fetchRawReadme(owner: string, repo: string, branch: string, token?: string): Promise<string> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github.raw+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "agentguard-directory-submitter"
  };
  if (token) headers.Authorization = `Bearer ${token}`;

  const apiRes = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/README.md?ref=${branch}`, {
    headers,
    signal: AbortSignal.timeout(25_000)
  });
  if (apiRes.ok) {
    return await apiRes.text();
  }

  // Fallback через raw.githubusercontent.com на случай анонимного лимита в --dry-run
  if (!token) {
    const rawRes = await fetch(`https://raw.githubusercontent.com/${owner}/${repo}/${branch}/README.md`, {
      headers: { "User-Agent": "agentguard-directory-submitter" },
      signal: AbortSignal.timeout(25_000)
    });
    if (rawRes.ok) {
      return await rawRes.text();
    }
  }
  throw new Error(`Failed to fetch README.md from ${owner}/${repo}@${branch}: HTTP ${apiRes.status}`);
}

async function waitForForkBranch(
  token: string,
  forkOwner: string,
  repo: string,
  defaultBranch: string
): Promise<void> {
  for (let attempt = 1; attempt <= 10; attempt++) {
    try {
      await ghJson(token, `/repos/${forkOwner}/${repo}/git/ref/heads/${defaultBranch}`);
      return;
    } catch {
      if (attempt === 10) {
        throw new Error(`Fork ${forkOwner}/${repo} did not become ready after 10 attempts`);
      }
      await new Promise((r) => setTimeout(r, 2500));
    }
  }
}

async function submitSingleTarget(token: string, forkOwner: string, target: DirectoryTarget): Promise<void> {
  const existingPrs = await ghJson<Array<{ html_url: string; number: number }>>(
    token,
    `/repos/${target.owner}/${target.repo}/pulls?state=open&head=${encodeURIComponent(`${forkOwner}:${BRANCH_NAME}`)}`
  );
  if (existingPrs.data.length > 0) {
    console.log(`⏭️ [${target.owner}/${target.repo}] PR уже открыт: ${existingPrs.data[0].html_url}`);
    return;
  }

  console.log(`\n🚀 [${target.owner}/${target.repo}] (${target.starsLabel}) создаю/синхронизирую форк...`);
  await ghJson(token, `/repos/${target.owner}/${target.repo}/forks`, "POST", {
    default_branch_only: true
  });
  await waitForForkBranch(token, forkOwner, target.repo, target.defaultBranch);

  // Синхронизируем форк с upstream, если он уже существовал ранее
  try {
    await ghJson(token, `/repos/${forkOwner}/${target.repo}/merge-upstream`, "POST", {
      branch: target.defaultBranch
    });
  } catch {
    // Если ветка уже актуальна, GitHub может вернуть статус или сообщение — не критично
  }

  const raw = await fetchRawReadme(target.owner, target.repo, target.defaultBranch, token);
  const patchResult = target.patchReadme(raw);
  if ("alreadyPresent" in patchResult) {
    console.log(`ℹ️ [${target.owner}/${target.repo}] Наш проект уже присутствует в README.md — пропускаю PR.`);
    return;
  }

  const upstreamRef = await ghJson<{ object: { sha: string } }>(
    token,
    `/repos/${target.owner}/${target.repo}/git/ref/heads/${target.defaultBranch}`
  );
  const parentSha = upstreamRef.data.object.sha;

  const upstreamCommit = await ghJson<{ tree: { sha: string } }>(
    token,
    `/repos/${target.owner}/${target.repo}/git/commits/${parentSha}`
  );

  // Загружаем README через Git Blob API (обязательно для файлов > 1 МБ как punkpeye/awesome-mcp-servers)
  const blobRes = await ghJson<{ sha: string }>(token, `/repos/${forkOwner}/${target.repo}/git/blobs`, "POST", {
    content: patchResult.updated,
    encoding: "utf-8"
  });

  const treeRes = await ghJson<{ sha: string }>(token, `/repos/${forkOwner}/${target.repo}/git/trees`, "POST", {
    base_tree: upstreamCommit.data.tree.sha,
    tree: [
      {
        path: "README.md",
        mode: "100644",
        type: "blob",
        sha: blobRes.data.sha
      }
    ]
  });

  const commitRes = await ghJson<{ sha: string }>(token, `/repos/${forkOwner}/${target.repo}/git/commits`, "POST", {
    message: target.prTitle,
    tree: treeRes.data.sha,
    parents: [parentSha]
  });

  try {
    await ghJson(token, `/repos/${forkOwner}/${target.repo}/git/refs`, "POST", {
      ref: `refs/heads/${BRANCH_NAME}`,
      sha: commitRes.data.sha
    });
  } catch {
    await ghJson(token, `/repos/${forkOwner}/${target.repo}/git/refs/heads/${BRANCH_NAME}`, "PATCH", {
      sha: commitRes.data.sha,
      force: true
    });
  }

  const prRes = await ghJson<{ html_url: string; number: number }>(
    token,
    `/repos/${target.owner}/${target.repo}/pulls`,
    "POST",
    {
      title: target.prTitle,
      head: `${forkOwner}:${BRANCH_NAME}`,
      base: target.defaultBranch,
      body: target.prBody
    }
  );
  console.log(`✅ [${target.owner}/${target.repo}] PR #${prRes.data.number} создан: ${prRes.data.html_url}`);
}

async function runDryRun(): Promise<void> {
  console.log("🧪 Режим --dry-run: проверяю патчи на живых README.md 5 мировых каталогов (без токена GitHub)...");
  for (const target of TARGETS) {
    const raw = await fetchRawReadme(target.owner, target.repo, target.defaultBranch);
    const oldLines = raw.split(/\r?\n/).length;
    const res = target.patchReadme(raw);

    if ("alreadyPresent" in res) {
      console.log(`ℹ️ [${target.owner}/${target.repo}] Уже добавлен в README.md`);
      continue;
    }

    const newLinesArr = res.updated.split(/\r?\n/);
    if (newLinesArr.length !== oldLines + 1) {
      throw new Error(
        `Ожидалось +1 строка в ${target.owner}/${target.repo}, но стало ${newLinesArr.length} вместо ${oldLines + 1}`
      );
    }
    if (!newLinesArr[res.insertedLineIndex].includes("agentguard-x402-mcp")) {
      throw new Error(`Вставленная строка в ${target.owner}/${target.repo} не содержит agentguard-x402-mcp`);
    }

    const ctxStart = Math.max(0, res.insertedLineIndex - 1);
    const ctxEnd = Math.min(newLinesArr.length, res.insertedLineIndex + 2);
    console.log(`\n✅ [${target.owner}/${target.repo}] (${target.starsLabel}, строка #${res.insertedLineIndex + 1}, +1 строка ОК):`);
    for (let i = ctxStart; i < ctxEnd; i++) {
      const prefix = i === res.insertedLineIndex ? "  + " : "    ";
      console.log(`${prefix}${newLinesArr[i].slice(0, 140)}`);
    }
  }
  console.log("\n🎉 Все 5 патчей идеально совпали со структурой живых каталогов GitHub!");
}

async function main(): Promise<void> {
  const isDryRun = process.argv.includes("--dry-run") || process.env.DRY_RUN === "1";
  if (isDryRun) {
    await runDryRun();
    return;
  }

  const token = (process.env.GITHUB_TOKEN || "").trim();
  if (!token) {
    console.error("❌ Для боевой отправки 5 PR нужен GITHUB_TOKEN. Для локальной проверки запустите с --dry-run.");
    process.exit(1);
  }

  const user = await ghJson<{ login: string }>(token, "/user");
  const forkOwner = user.data.login;
  console.log(`👤 Авторизован на GitHub как: ${forkOwner}`);

  for (const target of TARGETS) {
    try {
      await submitSingleTarget(token, forkOwner, target);
    } catch (err) {
      console.error(
        `❌ Ошибка при обработке ${target.owner}/${target.repo}:`,
        err instanceof Error ? err.message : String(err)
      );
    }
  }
}

main().catch((err) => {
  console.error("❌ Сбой submit-directories:", err);
  process.exit(1);
});
