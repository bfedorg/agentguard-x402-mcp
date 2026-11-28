import { Connection } from "@solana/web3.js";
import { createPublicClient, http, type PublicClient } from "viem";
import { base, baseSepolia } from "viem/chains";
import type { AppConfig } from "../../config.js";

export interface RpcNodeStatus {
  url: string;
  chain: "base" | "solana";
  healthy: boolean;
  latencyMs: number;
  blockOrSlot?: number;
  error?: string;
}

/**
 * Отказоустойчивый пул RPC-клиентов с автоматическим переключением (failover)
 * при 429/таймаутах для сетей Base и Solana.
 */
export class RpcPool {
  private readonly baseUrls: string[];
  private readonly solanaUrls: string[];
  private readonly useTestnet: boolean;
  private baseCursor = 0;
  private solanaCursor = 0;

  private readonly evmClients = new Map<string, PublicClient>();
  private readonly solanaConnections = new Map<string, Connection>();

  constructor(config: Pick<AppConfig, "baseRpcs" | "solanaRpcs" | "useTestnet">) {
    this.baseUrls = config.baseRpcs;
    this.solanaUrls = config.solanaRpcs;
    this.useTestnet = config.useTestnet;
  }

  /**
   * Возвращает или лениво создаёт viem PublicClient для указанного EVM RPC URL.
   */
  public getEvmClient(url?: string): PublicClient {
    const targetUrl = url ?? this.baseUrls[this.baseCursor % this.baseUrls.length];
    let client = this.evmClients.get(targetUrl);
    if (!client) {
      client = createPublicClient({
        chain: this.useTestnet ? baseSepolia : base,
        transport: http(targetUrl, { timeout: 8_000, retryCount: 0 })
      }) as PublicClient;
      this.evmClients.set(targetUrl, client);
    }
    return client;
  }

  /**
   * Возвращает или лениво создаёт Solana Connection для указанного RPC URL.
   */
  public getSolanaConnection(url?: string): Connection {
    const targetUrl = url ?? this.solanaUrls[this.solanaCursor % this.solanaUrls.length];
    let conn = this.solanaConnections.get(targetUrl);
    if (!conn) {
      conn = new Connection(targetUrl, {
        commitment: "confirmed",
        confirmTransactionInitialTimeout: 20_000
      });
      this.solanaConnections.set(targetUrl, conn);
    }
    return conn;
  }

  /**
   * Выполняет операцию на Base RPC с последовательным переключением по всем узлам пула при сбоях.
   */
  public async withBase<T>(fn: (client: PublicClient, rpcUrl: string) => Promise<T>): Promise<T> {
    let lastError: unknown;
    const total = this.baseUrls.length;
    for (let attempt = 0; attempt < total; attempt++) {
      const idx = (this.baseCursor + attempt) % total;
      const url = this.baseUrls[idx];
      try {
        const result = await fn(this.getEvmClient(url), url);
        this.baseCursor = idx;
        return result;
      } catch (err) {
        lastError = err;
      }
    }
    throw new Error(
      `All Base RPC endpoints failed (${total}): ${lastError instanceof Error ? lastError.message : String(lastError)}`
    );
  }

  /**
   * Выполняет операцию на Solana RPC с последовательным переключением по всем узлам пула при сбоях.
   */
  public async withSolana<T>(fn: (conn: Connection, rpcUrl: string) => Promise<T>): Promise<T> {
    let lastError: unknown;
    const total = this.solanaUrls.length;
    for (let attempt = 0; attempt < total; attempt++) {
      const idx = (this.solanaCursor + attempt) % total;
      const url = this.solanaUrls[idx];
      try {
        const result = await fn(this.getSolanaConnection(url), url);
        this.solanaCursor = idx;
        return result;
      } catch (err) {
        lastError = err;
      }
    }
    throw new Error(
      `All Solana RPC endpoints failed (${total}): ${lastError instanceof Error ? lastError.message : String(lastError)}`
    );
  }

  /**
   * Проверяет здоровье и пинг всех настроенных узлов Base и Solana для панели администратора.
   */
  public async checkAllHealth(): Promise<RpcNodeStatus[]> {
    const baseChecks = this.baseUrls.map(async (url): Promise<RpcNodeStatus> => {
      const started = Date.now();
      try {
        const block = await this.getEvmClient(url).getBlockNumber();
        return {
          url,
          chain: "base",
          healthy: true,
          latencyMs: Date.now() - started,
          blockOrSlot: Number(block)
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return {
          url,
          chain: "base",
          healthy: false,
          latencyMs: Date.now() - started,
          error: msg.replace(/\s+/g, " ").slice(0, 140)
        };
      }
    });

    const solanaChecks = this.solanaUrls.map(async (url): Promise<RpcNodeStatus> => {
      const started = Date.now();
      try {
        const slot = await this.getSolanaConnection(url).getSlot("confirmed");
        return {
          url,
          chain: "solana",
          healthy: true,
          latencyMs: Date.now() - started,
          blockOrSlot: slot
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return {
          url,
          chain: "solana",
          healthy: false,
          latencyMs: Date.now() - started,
          error: msg.replace(/\s+/g, " ").slice(0, 140)
        };
      }
    });

    return Promise.all([...baseChecks, ...solanaChecks]);
  }
}
