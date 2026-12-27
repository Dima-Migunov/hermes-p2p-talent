import type Hyperswarm from 'hyperswarm';
import type { TopicTransport } from './topic-manager';
/** TopicManager transport backed by a real Hyperswarm instance. */
export declare class SwarmTopicTransport implements TopicTransport {
    private readonly swarm;
    private readonly sessions;
    constructor(swarm: Hyperswarm);
    join(topic: Buffer, options: {
        announce: boolean;
        lookup: boolean;
    }): void;
    leave(topic: Buffer): void;
    announce(topic: Buffer): void;
    close(): Promise<void>;
}
