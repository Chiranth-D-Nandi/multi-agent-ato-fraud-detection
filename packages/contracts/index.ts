export type Role =
  | 'login_agent'
  | 'device_agent'
  | 'support_agent'
  | 'transaction_agent'
  | 'promo_agent'
  | 'billing_agent'
  | 'lead_investigator'
  | 'gate'
  | 'analyst';

export interface ContextPack {
  caseId: string;
  role: Role;
  items: ContextItem[];
  rotScore: number;
}

export interface ContextItem {
  kind: 'memory' | 'sql' | 'trace' | 'policy';
  ref: string;
  score: number;
  provenance: string;
}

export interface PromotionDecision {
  memoryId: string;
  verdict: 'promote' | 'quarantine' | 'review';
  voters: string[];
  evidence: string[];
}

export interface DecisionNode {
  id: string;
  kind: 'turn' | 'retrieval' | 'sql' | 'write' | 'tool' | 'denial';
  agent: string;
  parents: string[];
  latencyMs: number;
  tokens: number;
}

export interface BenchmarkRun {
  arm: 'stateless' | 'vector' | 'full';
  seed: number;
  detection: number;
  fp: number;
  p95: number;
  cost: number;
  leakage: number;
}
