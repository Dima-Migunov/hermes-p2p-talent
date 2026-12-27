import type { Db } from './db/database';
export interface FeedUpdate {
    pubkey: string;
    path: string;
    published_at: number;
}
export declare function recordFeedItem(db: Db, pubkey: string, filePath: string, publishedAt: number, seenAt?: number): void;
/** Returns posts/showcase items from currently followed authors newer than since_timestamp (ms). */
export declare function getFeedUpdates(db: Db, sinceTimestamp: number): FeedUpdate[];
