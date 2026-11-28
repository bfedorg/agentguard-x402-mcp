/**
 * Типы данных стандарта x402 v2 (HTTP 402 Payment Required) для Base (EIP-3009) и Solana (SPL).
 */

export interface X402PaymentRequirement {
  scheme: "exact";
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  resource?: string;
  description?: string;
  mimeType?: string;
  extra?: Record<string, unknown>;
}

export interface X402ChallengeBody {
  x402Version: 2;
  error: string;
  resource: {
    url: string;
    description?: string;
    mimeType?: string;
  };
  accepts: X402PaymentRequirement[];
  extensions?: Record<string, unknown>;
  facilitator?: {
    url: string;
    mode: "self-hosted" | "payai_free";
  };
}

export interface EvmAuthorizationPayload {
  from: `0x${string}`;
  to: `0x${string}`;
  value: string;
  validAfter: string;
  validBefore: string;
  nonce: `0x${string}`;
}

export interface X402ResourceDescriptor {
  url: string;
  description?: string;
  mimeType?: string;
}

export interface EvmExactPaymentPayload {
  x402Version: number;
  scheme: "exact";
  network: string;
  accepted?: X402PaymentRequirement;
  resource?: X402ResourceDescriptor;
  extensions?: Record<string, unknown>;
  payload: {
    signature: `0x${string}`;
    authorization: EvmAuthorizationPayload;
  };
}

export interface SolanaExactPaymentPayload {
  x402Version: number;
  scheme: "exact";
  network: string;
  accepted?: X402PaymentRequirement;
  resource?: X402ResourceDescriptor;
  extensions?: Record<string, unknown>;
  payload: {
    /** Сериализованная в base64 частично или полностью подписанная транзакция SPL USDC */
    transaction: string;
  };
}

export type X402PaymentPayload = EvmExactPaymentPayload | SolanaExactPaymentPayload;

export interface VerificationResult {
  valid: boolean;
  reason?: string;
  payer?: string;
  network?: string;
  amountMicro?: number;
  nonceKey?: string;
  txHash?: string;
}

export interface SettlementResult extends VerificationResult {
  settled: boolean;
  settlementMode: "mainnet_live" | "payai_free" | "verify_only";
}

export interface RoutePricingPolicy {
  resourceId: string;
  description: string;
  amountMicro: number;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  sampleBody?: Record<string, unknown>;
}
