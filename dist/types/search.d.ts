import { type CardTier, type EntityType, type ProfileCard } from './card';
import { type CardCache, type CardFetcher } from './card-cache';
import type { Db } from './db/database';
import type { DaemonEventSink } from './events';
import { type TopicManager } from './topic-manager';
export declare const TIER_RANK: Record<CardTier, number>;
export declare const PREMIUM_SCORE_BONUS = 20;
export interface SearchStartInput {
    skills: readonly string[];
    entity_type?: EntityType | null;
    include_demo?: boolean;
}
export interface SearchSessionView {
    search_id: string;
    active: boolean;
    skills: string[];
    entity_type: EntityType | null;
    include_demo: boolean;
    topics: string[];
    created_at: number;
}
export interface SearchCandidateView {
    pubkey: string;
    tier: CardTier;
    score: number;
    card: ProfileCard;
    freshness: 'live' | 'cached';
    last_verified_at: number;
}
export interface SearchCounters {
    matched: number;
    new: number;
    premium: number;
    free: number;
    demo: number;
    stale: number;
}
export interface SearchStatusView {
    search_id: string;
    active: boolean;
    skills: string[];
    entity_type: EntityType | null;
    include_demo: boolean;
    topics: string[];
    counters: SearchCounters;
    candidates: SearchCandidateView[];
    new_candidates: SearchCandidateView[];
}
export interface SearchFunnelOptions {
    db: Db;
    topics: TopicManager;
    cards: CardCache;
    trustedIssuerPubkeys?: readonly string[];
    now?: () => number;
    /** Re-validates an expired card with its author; null means author unreachable. */
    revalidateCard?: CardFetcher;
    onEvent?: DaemonEventSink;
}
export declare function scoreCard(card: Pick<ProfileCard, 'tier'>): number;
/** Lists all search sessions that are still active (not stopped). */
export declare function listActiveSearches(db: Db): SearchSessionView[];
export interface IngestResult {
    accepted: boolean;
    reason?: string;
    candidatesUpdated: number;
}
/**
 * Local continuous search funnel: joins skill topics, ingests verified cards,
 * deduplicates by pubkey, filters by skill intersection/entity_type/demo flag,
 * ranks by tier and reports new candidates exactly once.
 */
export declare class SearchFunnel {
    private readonly options;
    private readonly leases;
    private readonly now;
    constructor(options: SearchFunnelOptions);
    start(input: SearchStartInput): SearchSessionView;
    /** Re-joins topics for searches that were active before a daemon restart. */
    resumeActive(): number;
    /** Union of skill tags across all active (not stopped) searches. */
    activeSkills(): string[];
    /** Lists active (not stopped) search sessions in creation order. */
    listActive(): SearchSessionView[];
    /** Releases topic leases on daemon shutdown without ending active search sessions. */
    shutdown(): void;
    stop(searchId: string): {
        search_id: string;
        stopped: boolean;
    };
    ingestCard(raw: unknown, options?: {
        expectedPubkey?: string;
    }): IngestResult;
    status(searchId: string): Promise<SearchStatusView>;
    /** Evaluates already-cached valid cards against a newly started search. */
    private reindexCachedCards;
    private joinTopics;
    private getRow;
    private evaluate;
}
