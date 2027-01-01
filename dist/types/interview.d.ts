import type { Db } from './db/database';
import { type Envelope, type NonceStore } from './envelope';
import type { DaemonEventSink } from './events';
export type InterviewState = 'pending_consent' | 'active' | 'declined' | 'closed';
export type InterviewRole = 'initiator' | 'target';
export interface TranscriptMessage {
    direction: 'in' | 'out';
    text: string;
    ts: number;
    reported?: boolean;
}
export interface InterviewSessionView {
    session_id: string;
    peer_pubkey: string;
    state: InterviewState;
    consent: boolean;
    role: InterviewRole;
    created_at: number;
}
export interface InterviewPollResult {
    session_id: string;
    state: InterviewState;
    consent: boolean;
    new_messages: Array<{
        text: string;
        ts: number;
    }>;
}
export interface InterviewSendResult {
    session_id: string;
    state: InterviewState;
    sent: boolean;
    delivered: boolean;
    redacted: boolean;
    text: string;
}
export interface InterviewIdentity {
    pubkey: string;
    publicKey: Uint8Array;
    secretKey: Uint8Array;
}
export interface InterviewServiceOptions {
    db: Db;
    identity: InterviewIdentity;
    nonceStore: NonceStore;
    now?: () => number;
    sendEnvelope?: (targetPubkey: string, envelope: Envelope) => Promise<void> | void;
    onEvent?: DaemonEventSink;
}
export declare const CONTACT_REFUSAL_TEXT = "I cannot share contact details before the owner explicitly consents.";
export declare function containsContactDetails(text: string): boolean;
/** Blocks contact-detail disclosure in candidate messages before owner consent. */
export declare function guardContactDisclosure(text: string, consent: boolean): {
    allowed: boolean;
    text: string;
};
export type InterviewReceiveResult = {
    accepted: boolean;
    reason?: string;
    session_id?: string;
};
/**
 * Agent-to-agent interview state machine: pending_consent -> active -> closed
 * (or declined), transcript persistence, sealed envelopes and privacy guard.
 */
export declare class InterviewService {
    private readonly options;
    private readonly now;
    constructor(options: InterviewServiceOptions);
    /** Creates a pending_consent session and returns immediately without waiting for delivery. */
    openInterview(targetPubkey: string): Promise<InterviewSessionView>;
    /** Records the local owner's consent on a target-side session and notifies the recruiter. */
    recordOwnerConsent(sessionId: string, granted: boolean): Promise<InterviewSessionView>;
    sendMessage(sessionId: string, message: string): Promise<InterviewSendResult>;
    poll(sessionId: string): InterviewPollResult;
    getSession(sessionId: string): InterviewSessionView;
    /** Lists every interview session in creation order. */
    listSessions(): InterviewSessionView[];
    /** Lists target-side sessions awaiting the local owner's consent decision. */
    listPendingConsent(): InterviewSessionView[];
    private toView;
    getTranscript(sessionId: string): TranscriptMessage[];
    /** Processes an already verified envelope (signature, expiry, sender and nonce checked). */
    receiveVerifiedEnvelope(envelope: Envelope): InterviewReceiveResult;
    receiveEnvelope(raw: unknown, options?: {
        expectedFrom?: string;
        nowSeconds?: number;
    }): InterviewReceiveResult;
    private sealEnvelope;
    private trySend;
    private getRow;
    private loadTranscript;
    private saveTranscript;
}
