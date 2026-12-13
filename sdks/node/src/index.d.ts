export interface DNSBLZone {
  name: string;
  zone: string;
  reference?: string;
}

export interface ScannerConfig {
  timeout_ms?: number;
  concurrency?: number;
  dns_resolver?: string;
  enable_dnssec?: boolean;
  enable_rdap?: boolean;
  enable_reputation?: boolean;
  extra_disposable?: string[];
  dnsbl_zones?: DNSBLZone[];
  libPath?: string;
}

export interface Score {
  value: number;
  category: string;
  confidence: number;
  explanation: string;
  timestamp: string;
}

export interface EmailCheckResult {
  email: string;
  valid: boolean;
  syntax_valid: boolean;
  local_part: string;
  domain: string;
  normalized_email?: string;
  domain_exists: boolean;
  has_mx: boolean;
  is_disposable: boolean;
  is_role_based: boolean;
  is_free_provider: boolean;
  has_plus_address: boolean;
  suspicious: boolean;
  score: Score;
  [key: string]: unknown;
}

export declare class MailSentinelError extends Error {
  code: string;
  constructor(code: string, message: string);
}

export declare function nativeFilename(): string;
export declare function findLibrary(explicitPath?: string): string;

export declare class Scanner {
  constructor(config?: ScannerConfig);
  close(): void;
  [Symbol.dispose](): void;
  version(): string;
  checkEmail(email: string): EmailCheckResult;
  analyzeEmail(email: string): Record<string, unknown>;
  checkDomain(domain: string): Record<string, unknown>;
  analyzeDomain(domain: string): Record<string, unknown>;
  checkIP(ip: string): Record<string, unknown>;
  checkSPF(domain: string): Record<string, unknown>;
  checkDKIM(domain: string, selector: string): Record<string, unknown>;
  checkDMARC(domain: string): Record<string, unknown>;
  checkMX(domain: string): Record<string, unknown>;
  checkReputation(target: string): Record<string, unknown>;
}
