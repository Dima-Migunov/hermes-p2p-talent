import type Corestore from 'corestore';
import type Hyperdrive from 'hyperdrive';
import type Hyperswarm from 'hyperswarm';
export interface FollowTransportInput {
    pubkey: string;
    driveKey: string;
    drive: Hyperdrive;
    store: Corestore;
}
export interface FollowTransport {
    attach(input: FollowTransportInput): void | Promise<void>;
    detach(input: FollowTransportInput): void | Promise<void>;
}
/**
 * Follows remote portfolio drives over Hyperswarm: joins the drive's
 * discovery topic and replicates the shared follow Corestore on connections.
 */
export interface SwarmFollowTransportOptions {
    /** When false the caller already replicates the store on swarm connections. */
    replicateConnections?: boolean;
}
export declare class SwarmFollowTransport implements FollowTransport {
    private readonly swarm;
    private readonly wiredStores;
    private readonly discoveries;
    private readonly replicateConnections;
    constructor(swarm: Hyperswarm, options?: SwarmFollowTransportOptions);
    attach({ drive, store }: FollowTransportInput): Promise<void>;
    detach({ drive }: FollowTransportInput): Promise<void>;
    close(): Promise<void>;
}
