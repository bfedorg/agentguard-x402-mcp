import { initIpv4FirstNetworking } from "../core/networkInit.js";
initIpv4FirstNetworking();

import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const NPM_CMD = process.platform === "win32" ? "npm.cmd" : "npm";

const FORBIDDEN_PACK_PREFIXES = [
  ".env",
  "data/",
  "tests/",
  "src/",
  "scripts/",
  "ЗАПУСК_ЗА_15_МИНУТ.md",
  "Dockerfile",
  "docker-compose.yml",
  "Caddyfile",
  "render.yaml"
];

const REQUIRED_PACK_FILES = [
  "package.json",
  "README.md",
  "LICENSE",
  "dist/cli/npx-bridge.cjs"
];

function buildIsolatedPublishEnv(): NodeJS.ProcessEnv {
  const cleanEnv: NodeJS.ProcessEnv = {};
  for (const [key, val] of Object.entries(process.env)) {
    const low = key.toLowerCase();
    if (
      low === "npm_config_registry" ||
      low === "npm_config_userconfig" ||
      low === "npm_config_globalconfig" ||
      low === "npm_config_token" ||
      low === "npm_config__auth" ||
      low === "npm_config__authtoken" ||
      low === "npm_config_always_auth" ||
      low === "npm_config_dry_run" ||
      low.startsWith("npm_config_//")
    ) {
      continue;
    }
    cleanEnv[key] = val;
  }
  cleanEnv.npm_config_registry = "https://registry.npmjs.org/";
  return cleanEnv;
}

function runNpm(
  args: string[],
  cwd: string,
  env: NodeJS.ProcessEnv = process.env
): { status: number; stdout: string; stderr: string } {
  const isWin = process.platform === "win32";
  const res = isWin
    ? spawnSync("cmd.exe", ["/d", "/s", "/c", NPM_CMD, ...args], {
        cwd,
        encoding: "utf8",
        shell: false,
        env
      })
    : spawnSync(NPM_CMD, args, {
        cwd,
        encoding: "utf8",
        shell: false,
        env
      });
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? ""
  };
}

/**
 * Проверяет чистоту npm-пакета `agentguard-x402-mcp` (bin, shebang, files в npm pack)
 * и при передаче NPM_TOKEN (и отсутствии --dry-run) публикует пакет в публичный реестр npmjs.com.
 */
async function main(): Promise<void> {
  const isDryRun =
    process.argv.includes("--dry-run") ||
    process.env.DRY_RUN === "1" ||
    process.env.npm_config_dry_run === "true";
  const rootDir = path.resolve(import.meta.dirname, "..", "..");
  const pkgPath = path.join(rootDir, "package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
    name: string;
    version: string;
    description?: string;
    bin?: Record<string, string>;
    files?: string[];
    repository?: unknown;
    homepage?: unknown;
    bugs?: unknown;
    author?: unknown;
    keywords?: unknown;
    license?: unknown;
    engines?: unknown;
  };

  console.log(`📦 Проверка npm-пакета ${pkg.name}@${pkg.version}...`);

  if (!pkg.bin || pkg.bin[pkg.name] !== "dist/cli/npx-bridge.cjs") {
    throw new Error(`package.json bin должен содержать "${pkg.name}": "dist/cli/npx-bridge.cjs"`);
  }
  if (!Array.isArray(pkg.files) || !pkg.files.includes("dist/")) {
    throw new Error(`package.json обязан содержать whitelist "files": ["dist/", "README.md", "LICENSE"]`);
  }

  console.log("🔨 Запускаю сборку (npm run build)...");
  const buildRes = runNpm(["run", "build"], rootDir);
  if (buildRes.status !== 0) {
    throw new Error(`Сборка завершилась с ошибкой:\n${buildRes.stderr || buildRes.stdout}`);
  }

  const bridgePath = path.join(rootDir, "dist", "cli", "npx-bridge.cjs");
  if (!fs.existsSync(bridgePath)) {
    throw new Error(`Не найден собранный CLI-бандл: ${bridgePath}`);
  }
  const bridgeRaw = fs.readFileSync(bridgePath, "utf8");
  const bridgeFirstLineRaw = bridgeRaw.split("\n")[0] ?? "";
  if (bridgeFirstLineRaw !== "#!/usr/bin/env node") {
    throw new Error(
      `В dist/cli/npx-bridge.cjs отсутствует корректный Unix LF shebang #!/usr/bin/env node (получено: ${JSON.stringify(bridgeFirstLineRaw)})`
    );
  }
  console.log("✅ Shebang (LF) в dist/cli/npx-bridge.cjs и поля bin/files проверены.");

  const stageDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-npm-stage-"));
  try {
    // Формируем минимальный zero-dependency npm-пакет для мгновенного запуска `npx -y agentguard-x402-mcp`
    const stagePkg = {
      name: pkg.name,
      version: pkg.version,
      description: pkg.description,
      main: "dist/cli/npx-bridge.cjs",
      bin: pkg.bin,
      files: ["dist/cli/npx-bridge.cjs", "README.md", "LICENSE"],
      repository: pkg.repository,
      homepage: pkg.homepage,
      bugs: pkg.bugs,
      author: pkg.author,
      keywords: pkg.keywords,
      license: pkg.license,
      engines: pkg.engines
    };
    fs.writeFileSync(path.join(stageDir, "package.json"), JSON.stringify(stagePkg, null, 2) + "\n", "utf8");
    fs.mkdirSync(path.join(stageDir, "dist", "cli"), { recursive: true });
    fs.copyFileSync(bridgePath, path.join(stageDir, "dist", "cli", "npx-bridge.cjs"));
    fs.copyFileSync(path.join(rootDir, "README.md"), path.join(stageDir, "README.md"));
    fs.copyFileSync(path.join(rootDir, "LICENSE"), path.join(stageDir, "LICENSE"));

    console.log("🧪 Проверяю состав архива через npm pack --dry-run --json (zero-dependency stage)...");
    const packRes = runNpm(["pack", "--dry-run", "--json", "--ignore-scripts"], stageDir);
    if (packRes.status !== 0) {
      throw new Error(`npm pack --dry-run провален:\n${packRes.stderr || packRes.stdout}`);
    }

    const packData = JSON.parse(packRes.stdout) as Array<{
      size: number;
      unpackedSize: number;
      entryCount: number;
      files: Array<{ path: string; size: number }>;
    }>;
    const packedPaths = (packData[0]?.files ?? []).map((f) => f.path);

    if (packedPaths.length !== 4) {
      throw new Error(`Ожидалось ровно 4 файла в npm pack, получено ${packedPaths.length}: ${packedPaths.join(", ")}`);
    }
    for (const required of REQUIRED_PACK_FILES) {
      if (!packedPaths.includes(required)) {
        throw new Error(`В архиве npm pack отсутствует обязательный файл: ${required}`);
      }
    }
    for (const packed of packedPaths) {
      if (FORBIDDEN_PACK_PREFIXES.some((prefix) => packed === prefix || packed.startsWith(prefix))) {
        throw new Error(`Обнаружена утечка лишнего файла в npm pack: ${packed}`);
      }
    }

    console.log(
      `✅ Архив чист: ${packedPaths.length} файлов, ${(packData[0].size / 1024).toFixed(1)} KB gzip / ${(packData[0].unpackedSize / 1024).toFixed(1)} KB unpacked.`
    );

    // Проверяем текущий статус пакета в реестре npmjs.org
    try {
      const regRes = await fetch(`https://registry.npmjs.org/${encodeURIComponent(pkg.name)}`, {
        signal: AbortSignal.timeout(8_000)
      });
      if (regRes.status === 200) {
        const regJson = (await regRes.json().catch(() => ({}))) as {
          versions?: Record<string, unknown>;
        };
        const alreadyHasVersion = Boolean(regJson.versions && pkg.version in regJson.versions);
        console.log(
          `🌐 Статус в registry.npmjs.org/${pkg.name}: HTTP 200 (пакет существует${
            alreadyHasVersion
              ? `, версия ${pkg.version} УЖЕ опубликована — для новой публикации обновите version в package.json`
              : `, версия ${pkg.version} ещё не опубликована`
          })`
        );
      } else {
        console.log(
          `🌐 Статус в registry.npmjs.org/${pkg.name}: HTTP ${regRes.status}${
            regRes.status === 404 ? " (ещё не опубликован — имя свободно)" : ""
          }`
        );
      }
    } catch (err) {
      console.warn("⚠️ Не удалось опросить registry.npmjs.org:", err instanceof Error ? err.message : String(err));
    }

    if (isDryRun) {
      console.log("\n🎉 Режим --dry-run пройден! Для мгновенной публикации выполните в PowerShell:");
      console.log('   $env:NPM_TOKEN="ВАШ_ТОКЕН_NPMJS"; npm.cmd run factory:publish-npm');
      return;
    }

    const readArg = (name: string): string => {
      const eq = process.argv.find((a) => a.startsWith(`--${name}=`));
      if (eq) return eq.slice(`--${name}=`.length);
      const idx = process.argv.indexOf(`--${name}`);
      if (idx >= 0 && process.argv[idx + 1] && !process.argv[idx + 1].startsWith("--")) {
        return process.argv[idx + 1];
      }
      return "";
    };

    const npmToken = (readArg("token") || process.env.NPM_TOKEN || "")
      .trim()
      .replace(/^["']|["']$/g, "");
    const npmOtp = (readArg("otp") || process.env.NPM_OTP || process.env.npm_config_otp || "").trim();
    if (!npmToken) {
      console.error("❌ Не задан NPM_TOKEN. Передайте $env:NPM_TOKEN='npm_...' или запустите с --dry-run.");
      process.exit(1);
    }
    if (/[\r\n]/.test(npmToken) || /[\r\n]/.test(npmOtp)) {
      throw new Error("NPM_TOKEN или NPM_OTP содержит недопустимые символы переноса строки.");
    }

    // Создаём изолированный временный .npmrc во временной папке ОС и очищаем конфликтующие npm_config_* переменные
    const tempNpmrc = path.join(os.tmpdir(), `agentguard-npmrc-${Date.now()}-${randomBytes(6).toString("hex")}.ini`);
    const cleanPublishEnv = buildIsolatedPublishEnv();
    fs.writeFileSync(
      tempNpmrc,
      `registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=${npmToken}\n`,
      {
        encoding: "utf8",
        mode: 0o600
      }
    );

    try {
      const whoamiRes = runNpm(
        ["whoami", "--registry", "https://registry.npmjs.org/", "--userconfig", tempNpmrc],
        stageDir,
        cleanPublishEnv
      );
      if (whoamiRes.status !== 0) {
        throw new Error(`Токен NPM_TOKEN отклонён npm whoami:\n${whoamiRes.stderr || whoamiRes.stdout}`);
      }
      console.log(`👤 Авторизация в npmjs.com успешна: ${whoamiRes.stdout.trim()}`);

      console.log(`🚀 Публикую ${pkg.name}@${pkg.version} (--access public, zero-dependency bundle)...`);
      const pubArgs = [
        "publish",
        "--access",
        "public",
        "--ignore-scripts",
        "--registry",
        "https://registry.npmjs.org/",
        "--userconfig",
        tempNpmrc
      ];
      if (npmOtp) {
        pubArgs.push("--otp", npmOtp);
      }
      const pubRes = runNpm(pubArgs, stageDir, cleanPublishEnv);
      if (pubRes.status !== 0) {
        const errOut = pubRes.stderr || pubRes.stdout;
        const otpHint = errOut.includes("EOTP")
          ? "\n💡 Совет: в npmjs.com включите 'Bypass 2FA on publish' для Granular Access Token либо передайте --otp=КОД_2FA."
          : "";
        throw new Error(`Публикация npm publish не удалась:\n${errOut}${otpHint}`);
      }

      console.log(`✅ Успешно опубликовано: https://www.npmjs.com/package/${pkg.name}`);
      console.log(`👉 Проверка установки: npx.cmd -y ${pkg.name}`);
    } finally {
      if (fs.existsSync(tempNpmrc)) {
        fs.unlinkSync(tempNpmrc);
      }
    }
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("❌ Ошибка publish-npm:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
