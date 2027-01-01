import Corestore from 'corestore';
import { type Db } from './db/database';
import type { FollowTransport } from './follow-transport';
import type { DaemonEventSink } from './events';
export interface SubscriptionRecord {
    pubkey: string;
    drive_key: string;
    encryption_key: string | null;
    followed_at: number;
}
export interface SubscriptionServiceOptions {
    db: Db;
    /** Master key used to encrypt persisted peer drive encryption keys. */
    masterKey: Buffer;
    /** Storage directory for the shared follows Corestore (when store is not injected). */
    followsDir?: string;
    /** Shared Corestore to use instead of opening followsDir. */
    store?: Corestore;
    transport: FollowTransport;
    trustedIssuerPubkeys?: readonly string[];
    now?: () => number;
    debounceMs?: number;
    fileTimeoutMs?: number;
    onEvent?: DaemonEventSink;
}
/**
 * Persists follow/unfollow subscriptions and keeps followed authors'
 * posts/ and showcase/ replicated in the background into the local feed index.
 */
export declare class SubscriptionService {
    private readonly options;
    private store?;
    private ownsStore;
    private storePromise?;
    private readonly active;
    private readonly now;
    private readonly debounceMs;
    private readonly fileTimeoutMs;
    constructor(options: SubscriptionServiceOptions);
    followPeer(targetPubkey: string, targetDriveKey: string, encryptionKey?: string): Promise<SubscriptionRecord>;
    unfollowPeer(targetPubkey: string): Promise<boolean>;
    private decodeSubscription;
    listSubscriptions(): SubscriptionRecord[];
    /** Force a sync of a followed author's posts/showcase and return synced file count. */
    syncNow(pubkey: string): Promise<number>;
    /** Resumes replication for persisted subscriptions (daemon restart). */
    resumeFollows(): Promise<number>;
    close(): Promise<void>;
    private getSubscription;
    private requireVerifiedCard;
    private getStore;
    private startFollow;
    private stopActive;
    private runSync;
    private performSync;
    private listFolder;
}
