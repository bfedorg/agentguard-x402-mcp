import * as esbuild from "esbuild";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Собирает однофайловый автономный CLI-мост `dist/cli/npx-bridge.cjs` без внешних
 * runtime-зависимостей, чтобы `npx -y agentguard-x402-mcp` стартовал за ~1–2 секунды.
 */
async function main() {
  const cliDir = path.dirname(fileURLToPath(import.meta.url));
  const rootDir = path.resolve(cliDir, "..", "..");
  const entryPoint = path.join(cliDir, "npx-bridge.ts");
  const outPath = path.join(rootDir, "dist", "cli", "npx-bridge.cjs");

  const result = await esbuild.build({
    entryPoints: [entryPoint],
    bundle: true,
    platform: "node",
    target: "node20",
    format: "cjs",
    minify: true,
    write: false
  });

  if (result.errors.length > 0 || !result.outputFiles?.[0]) {
    throw new Error(`esbuild не смог собрать npx-bridge.ts: ${JSON.stringify(result.errors)}`);
  }

  const rawCode = result.outputFiles[0].text.replace(/^(?:#!.*\r?\n)+/, "");
  const finalCode = `#!/usr/bin/env node\n${rawCode}`;

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, finalCode, "utf8");
  fs.chmodSync(outPath, 0o755);

  const kb = (Buffer.byteLength(finalCode, "utf8") / 1024).toFixed(1);
  console.log(`⚡ Собран автономный CLI-бандл dist/cli/npx-bridge.cjs (${kb} KB, warnings: ${result.warnings.length})`);
}

main().catch((err) => {
  console.error("❌ Ошибка сборки CLI-бандла:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
