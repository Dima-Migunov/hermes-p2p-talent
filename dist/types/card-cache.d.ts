import { type ProfileCard, type CardTier } from './card';
import type { Db } from './db/database';
export interface CachedCard {
    pubkey: string;
    card: ProfileCard;
    tier: CardTier;
    status: string;
    verifiedAt: number;
    expiresAt: number;
    stale: boolean;
}
export type CardFetcher = (pubkey: string) => Promise<ProfileCard | null>;
/**
 * Card cache with TTL: entries past their `ttl_hours` are re-verified with the
 * author before display; unreachable authors make the card stale, which
 * excludes it from current results.
 */
export declare class CardCache {
    private readonly db;
    private readonly now;
    constructor(db: Db, now?: () => number);
    upsert(card: ProfileCard, verifiedAt?: number): CachedCard;
    get(pubkey: string): CachedCard | undefined;
    markStale(pubkey: string): void;
    isExpired(entry: CachedCard, nowMs?: number): boolean;
    /**
     * Re-verifies an expired cached card with its author. Returns the refreshed
     * entry, or the entry flagged stale when the author is unreachable.
     */
    revalidate(pubkey: string, fetchCard: CardFetcher): Promise<CachedCard | undefined>;
    /** Human-facing result set: stale and expired-without-revalidation cards are excluded. */
    currentCards(): CachedCard[];
}
