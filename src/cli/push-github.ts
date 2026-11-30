import { initIpv4FirstNetworking } from "../core/networkInit.js";
initIpv4FirstNetworking();

import fs from "node:fs";
import path from "node:path";

const IGNORE_DIRS = new Set(["node_modules", "dist", "data", ".git"]);
const IGNORE_FILES = new Set([".env", "ЗАПУСК_ЗА_15_МИНУТ.md"]);
const INLINE_CONTENT_CHAR_LIMIT = 40_000;

interface ProjectFile {
  relPath: string;
  content: string;
}

/**
 * Рекурсивно собирает все текстовые файлы проекта для загрузки на GitHub без установленного git.exe.
 */
function collectProjectFiles(rootDir: string, currentDir = rootDir): ProjectFile[] {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  const results: ProjectFile[] = [];

  for (const entry of entries) {
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      if (IGNORE_DIRS.has(entry.name)) continue;
      results.push(...collectProjectFiles(rootDir, fullPath));
    } else if (entry.isFile()) {
      if (IGNORE_FILES.has(entry.name) || entry.name.endsWith(".log")) continue;
      const relPath = path.relative(rootDir, fullPath).replaceAll("\\", "/");
      const content = fs.readFileSync(fullPath, "utf8");
      results.push({ relPath, content });
    }
  }
  return results;
}

async function ghRequest<T>(token: string, urlPath: string, method = "GET", body?: unknown): Promise<T> {
  const res = await fetch(`https://api.github.com${urlPath}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "agentguard-x402-uploader",
      ...(body ? { "Content-Type": "application/json" } : {})
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(25_000)
  });

  const text = await res.text();
  const parsed = text ? (JSON.parse(text) as unknown) : {};
  if (!res.ok) {
    throw new Error(`GitHub API ${method} ${urlPath} -> HTTP ${res.status}: ${text}`);
  }
  return parsed as T;
}

async function main(): Promise<void> {
  const token = (process.env.GITHUB_TOKEN || "").trim();
  const repoName = (process.env.GITHUB_REPO || "agentguard-x402-mcp").trim();

  if (!token) {
    console.error("❌ Не задан GITHUB_TOKEN в переменных окружения.");
    process.exit(1);
  }

  const rootDir = path.resolve(import.meta.dirname, "..", "..");

  const user = await ghRequest<{ login: string }>(token, "/user");
  const owner = user.login;
  console.log(`👤 Аккаунт GitHub: ${owner}`);

  // Обновляем maintainers в glama.json под реальный логин владельца
  const glamaPath = path.join(rootDir, "glama.json");
  if (fs.existsSync(glamaPath)) {
    try {
      const glamaJson = JSON.parse(fs.readFileSync(glamaPath, "utf8")) as Record<string, unknown>;
      glamaJson.maintainers = [owner];
      fs.writeFileSync(glamaPath, JSON.stringify(glamaJson, null, 2) + "\n", "utf8");
      console.log(`📝 Обновлён glama.json: maintainers = ["${owner}"]`);
    } catch {
      // Игнорируем ошибку парсинга glama.json
    }
  }

  const files = collectProjectFiles(rootDir);
  console.log(`📦 Собрано файлов для публикации: ${files.length}`);

  let defaultBranch = "main";
  let repoExists = true;
  try {
    const repo = await ghRequest<{ default_branch: string }>(token, `/repos/${owner}/${repoName}`);
    defaultBranch = repo.default_branch || "main";
    console.log(`📁 Репозиторий ${owner}/${repoName} уже существует (ветка: ${defaultBranch})`);
  } catch {
    repoExists = false;
  }

  if (!repoExists) {
    console.log(`🆕 Создаю публичный репозиторий ${owner}/${repoName}...`);
    const created = await ghRequest<{ default_branch: string }>(token, "/user/repos", "POST", {
      name: repoName,
      description: "AgentGuard DeFi Pre-Trade Firewall (MCP + x402 for Base and Solana)",
      private: false,
      auto_init: true
    });
    defaultBranch = created.default_branch || "main";
    await new Promise((r) => setTimeout(r, 2500));
  }

  const ref = await ghRequest<{ object: { sha: string } }>(
    token,
    `/repos/${owner}/${repoName}/git/ref/heads/${defaultBranch}`
  );
  const parentSha = ref.object.sha;

  const treeEntries: Array<{
    path: string;
    mode: "100644";
    type: "blob";
    content?: string;
    sha?: string;
  }> = [];

  for (const f of files) {
    if (f.content.length > INLINE_CONTENT_CHAR_LIMIT) {
      console.log(`⬆️ Загружаю крупный файл через blob API: ${f.relPath} (${f.content.length} симв.)`);
      const blob = await ghRequest<{ sha: string }>(
        token,
        `/repos/${owner}/${repoName}/git/blobs`,
        "POST",
        { content: f.content, encoding: "utf-8" }
      );
      treeEntries.push({
        path: f.relPath,
        mode: "100644",
        type: "blob",
        sha: blob.sha
      });
    } else {
      treeEntries.push({
        path: f.relPath,
        mode: "100644",
        type: "blob",
        content: f.content
      });
    }
  }

  const treeRes = await ghRequest<{ sha: string }>(
    token,
    `/repos/${owner}/${repoName}/git/trees`,
    "POST",
    { tree: treeEntries }
  );

  const commitRes = await ghRequest<{ sha: string }>(
    token,
    `/repos/${owner}/${repoName}/git/commits`,
    "POST",
    {
      message: "Release v1.3.1: Zero-dependency instant npx CLI bundle + Web & Domain Guard",
      tree: treeRes.sha,
      parents: [parentSha]
    }
  );

  await ghRequest(
    token,
    `/repos/${owner}/${repoName}/git/refs/heads/${defaultBranch}`,
    "PATCH",
    { sha: commitRes.sha }
  );

  // Проставляем SEO-метаданные и темы репозитория для индексации в GitHub и MCP-каталогах
  try {
    await ghRequest(token, `/repos/${owner}/${repoName}`, "PATCH", {
      homepage: "https://agentguard-x402-mcp.onrender.com",
      description: "AgentGuard DeFi, Wallet & Web Security Suite — MCP + x402 (Base, Solana, Markdown & Domain Audit)"
    });
    await ghRequest(token, `/repos/${owner}/${repoName}/topics`, "PUT", {
      names: [
        "mcp",
        "mcp-server",
        "model-context-protocol",
        "x402",
        "defi",
        "base",
        "solana",
        "usdc",
        "ai-agents",
        "web-security"
      ]
    });
    console.log("🏷️ Проставлены homepage, описание и 10 SEO-тем репозитория.");
  } catch (metaErr) {
    console.warn(
      "⚠️ Не удалось обновить темы репозитория (возможно, не хватает прав у токена):",
      metaErr instanceof Error ? metaErr.message : String(metaErr)
    );
  }

  console.log(`✅ Успешно опубликовано: https://github.com/${owner}/${repoName}`);
}

main().catch((err) => {
  console.error("❌ Ошибка публикации на GitHub:", err);
  process.exit(1);
});
