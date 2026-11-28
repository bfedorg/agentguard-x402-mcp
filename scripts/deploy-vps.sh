#!/usr/bin/env bash
set -euo pipefail

# Скрипт автоматического развёртывания Фабрики MCP + x402 на чистый Ubuntu 22.04/24.04 VPS.
# Использование: bash scripts/deploy-vps.sh

echo "=========================================================="
echo "  🚀 Установка и запуск Фабрики MCP + x402 (AgentGuard)"
echo "=========================================================="

if [ ! -f ".env" ]; then
  echo "❌ Файл .env не найден! Скопируйте .env.example в .env и заполните кошельки/домен."
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "📦 Устанавливаю Docker и Docker Compose..."
  curl -fsSL https://get.docker.com | sh
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "📦 Устанавливаю docker-compose-plugin..."
  apt-get update -y && apt-get install -y docker-compose-plugin
fi

# Открываем порты 80 и 443 для автоматического HTTPS через Caddy (если активен ufw)
if command -v ufw >/dev/null 2>&1; then
  ufw allow 22/tcp >/dev/null 2>&1 || true
  ufw allow 80/tcp >/dev/null 2>&1 || true
  ufw allow 443/tcp >/dev/null 2>&1 || true
fi

mkdir -p data

echo "🔨 Собираю и запускаю контейнеры..."
docker compose up -d --build

echo "⏳ Жду запуска сервера..."
sleep 4
curl -s http://127.0.0.1:3402/health || true
echo ""
echo "✅ Готово! Контейнеры запущены."
echo "Проверьте статус: docker compose logs -f --tail=50"
