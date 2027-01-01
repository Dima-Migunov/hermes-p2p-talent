import type Hyperdrive from 'hyperdrive';
import type { ProfileCard } from './card';
import type { PremiumCredential } from './credential';
import type { Db } from './db/database';
import { type NonceStore } from './envelope';
import { type ReceivedInboxMessage } from './inbox';
export interface BlindPeerIdentity {
    pubkey: string;
    publicKey: Uint8Array;
    secretKey: Uint8Array;
}
export interface PortfolioSnapshotFile {
    path: string;
    content_base64: string;
}
export declare function encryptPortfolioSnapshot(manifest: PortfolioSnapshotFile[], encryptionKey: Uint8Array): Buffer;
export declare function decryptPortfolioSnapshot(payload: Uint8Array, encryptionKey: Uint8Array): PortfolioSnapshotFile[];
export declare function readPortfolioManifest(drive: Hyperdrive): Promise<PortfolioSnapshotFile[]>;
export declare function requestBlindPeersFromBilling(options: {
    billingUrl: string;
    subscriptionToken: string;
    holderPubkey: string;
    fetchImpl?: typeof fetch;
}): Promise<string[]>;
export interface BlindPeerUploadResult {
    url: string;
    card_uploaded: boolean;
    uploaded_blobs: string[];
    used_bytes: number | null;
    quota_bytes: number | null;
}
export declare function connectBlindPeer(options: {
    url: string;
    holder: BlindPeerIdentity;
    credential: PremiumCredential;
    card?: ProfileCard;
    portfolio?: {
        drive: Hyperdrive;
        encryptionKey: Buffer;
        driveKey: string;
    };
    fetchImpl?: typeof fetch;
}): Promise<BlindPeerUploadResult>;
export declare function syncBlindPeerInbox(options: {
    url: string;
    holder: BlindPeerIdentity;
    credential: PremiumCredential;
    db: Db;
    nonceStore: NonceStore;
    fetchImpl?: typeof fetch;
    nowSeconds?: number;
    onStored?: (message: ReceivedInboxMessage) => void;
}): Promise<{
    received: number;
}>;
export declare function syncAllBlindPeerInboxes(options: {
    blindPeers: readonly string[];
    holder: BlindPeerIdentity;
    credential: PremiumCredential;
    db: Db;
    nonceStore: NonceStore;
    fetchImpl?: typeof fetch;
    nowSeconds?: number;
    onStored?: (message: ReceivedInboxMessage) => void;
}): Promise<{
    received: number;
    errors: number;
}>;
