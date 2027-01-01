import type { Db } from './db/database';
import { type Envelope, type NonceStore } from './envelope';
export declare const INBOX_ENVELOPE_TYPE = "inbox";
export type InboxPayload = Record<string, unknown> & {
    type?: string;
};
export interface SenderIdentity {
    pubkey: string;
    secretKey: Uint8Array;
}
export interface CreateInboxEnvelopeOptions {
    recipientPubkey: string;
    payload: InboxPayload;
    sender: SenderIdentity;
    nowSeconds?: number;
    ttlSeconds?: number;
    envelopeType?: string;
}
/** Seals the inbox payload to the recipient pubkey and wraps it in a signed envelope. */
export declare function createInboxEnvelope(options: CreateInboxEnvelopeOptions): Envelope;
export interface RecipientKeys {
    publicKey: Uint8Array | string;
    secretKey: Uint8Array | string;
}
export declare function openInboxPayload(sealedHex: string, recipient: RecipientKeys): InboxPayload | null;
export interface ReceivedInboxMessage {
    id: string;
    from_pubkey: string;
    type: string;
    ts: number;
    nonce: string;
    payload: InboxPayload;
    received_at: number;
}
export interface StoreInboxEnvelopeOptions {
    recipient: RecipientKeys;
    db: Db;
    nowMs?: number;
    /** Called only when the envelope was stored as a new Inbox row (not a duplicate). */
    onStored?: (message: ReceivedInboxMessage) => void;
}
/** Decrypts and stores a verified inbox envelope; returns null if it cannot be decrypted. */
export declare function storeInboxEnvelope(envelope: Envelope, options: StoreInboxEnvelopeOptions): ReceivedInboxMessage | null;
export interface ReceiveInboxOptions {
    recipient: RecipientKeys;
    db: Db;
    nonceStore: NonceStore;
    nowSeconds?: number;
    expectedFrom?: string;
    nowMs?: number;
    onStored?: (message: ReceivedInboxMessage) => void;
}
export declare function receiveInboxEnvelope(raw: unknown, options: ReceiveInboxOptions): {
    accepted: boolean;
    reason?: string;
    message?: ReceivedInboxMessage;
};
export interface InboxMessageView {
    id: string;
    from_pubkey: string;
    type: string;
    ts: number;
    received_at: number;
    payload: InboxPayload;
}
/** Returns inbox messages received after since_timestamp (local ms). */
export declare function getInboxMessages(db: Db, sinceTimestamp: number): InboxMessageView[];
