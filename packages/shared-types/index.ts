export type Level = 'LOW' | 'HIGH' | 'STRICT';
export type Decision = 'ALLOW' | 'SANITIZE' | 'REQUIRE_REVIEW' | 'BLOCK';
export type Confidence = 'VERIFIED' | 'INFERRED' | 'UNKNOWN';
export interface Source { application: string; confidence: Confidence; label?: string; path?: string }
export interface Policy { schemaVersion: number; id: string; version: number; organizationId: string; scope: string; createdAt: string; effectiveAt: string; expiresAt: string; administratorId: string; applications: Record<string, Level>; labels: Record<string, Decision>; destinations: string[]; unknownSource: Decision; allowSanitization: boolean; allowCloud: boolean; requireLocalAi: boolean; forbiddenKeywords: string[]; blockedDirectories: string[]; patterns: { id: string; pattern: string; category: string; mandatory: boolean; block: boolean }[] }
export interface Evaluation { decision: Decision; codes: string[]; level: Level; findings: { id: string; category: string; start: number; end: number; method: string; rule: string; handling: string }[]; outgoingText: string | null; policyVersion: number; source: Source }
export interface PolicyRow { id: string; draft: string; published: string | null; version: number }
export interface Device { id: string; name: string; group: string; revoked: boolean; lastSeen: string; acknowledgedVersion: number }
export interface Audit { id: number; timestamp: string; deviceId: string; application: string; confidence: string; destination: string; categories: string; policyVersion: number; decision: string }
