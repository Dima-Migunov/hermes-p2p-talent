export interface TopicJoinOptions {
    /** Announce this node in the topic (server side). */
    announce?: boolean;
    /** Look up peers in the topic (client side). Default true. */
    lookup?: boolean;
}
export interface TopicTransport {
    join(topic: Buffer, options: {
        announce: boolean;
        lookup: boolean;
    }): void;
    leave(topic: Buffer): void;
    announce(topic: Buffer): void;
}
export interface TopicLease {
    readonly topic: string;
    release(): void;
}
export declare const ANNOUNCE_REFRESH_MS: number;
/**
 * Reference-counted topic membership shared by searches, own card
 * announcements, server mode, and registry subscription.
 */
export declare class TopicManager {
    private readonly transport;
    private readonly refreshIntervalMs;
    private readonly entries;
    private timer?;
    constructor(transport: TopicTransport, refreshIntervalMs?: number);
    join(topic: Buffer, options?: TopicJoinOptions): TopicLease;
    topics(): string[];
    stop(): void;
    private release;
    private ensureTimer;
    private refresh;
}
