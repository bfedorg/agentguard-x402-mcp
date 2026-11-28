import dns from "node:dns";
import net from "node:net";

/**
 * Принудительно включает приоритет IPv4 и отключает Happy Eyeballs (autoSelectFamily),
 * устраняя зависания исходящих fetch/RPC запросов в Node.js на Windows при нерабочем IPv6.
 */
export function initIpv4FirstNetworking(): void {
  try {
    dns.setDefaultResultOrder("ipv4first");
  } catch {
    // Игнорируем на старых версиях Node
  }
  try {
    net.setDefaultAutoSelectFamily(false);
  } catch {
    // Игнорируем, если метод недоступен
  }
}
