import { z } from 'zod';
import type { Db } from './db/database';
export declare const ENVELOPE_VERSION = 1;
export declare const ENVELOPE_TTL_SECONDS: number;
export declare const ENVELOPE_CLOCK_SKEW_SECONDS = 300;
export declare const envelopeSchema: z.ZodObject<{
    version: z.ZodNumber;
    type: z.ZodString;
    ts: z.ZodNumber;
    nonce: z.ZodString;
    expires_at: z.ZodNumber;
    from: z.ZodString;
    payload: z.ZodUnknown;
    sig: z.ZodString;
}, z.core.$strip>;
export type Envelope = z.infer<typeof envelopeSchema>;
export declare function envelopeSigningPayload(envelope: Envelope | Record<string, unknown>): Record<string, unknown>;
export interface CreateEnvelopeInput {
    type: string;
    fromPubkey: string;
    fromSecretKey: Uint8Array;
    payload: unknown;
    nowSeconds?: number;
    ttlSeconds?: number;
    nonce?: string;
}
export declare function createEnvelope(input: CreateEnvelopeInput): Envelope;
export interface VerifyEnvelopeOptions {
    nowSeconds?: number;
    expectedFrom?: string;
    clockSkewSeconds?: number;
}
export type EnvelopeVerification = {
    valid: true;
    envelope: Envelope;
} | {
    valid: false;
    reason: string;
};
export declare function verifyEnvelope(raw: unknown, options?: VerifyEnvelopeOptions): EnvelopeVerification;
/** Persists seen envelope nonces to reject replays until their expiry. */
export declare class NonceStore {
    private readonly db;
    constructor(db: Db);
    /** Returns false when the nonce was already seen (replay). */
    checkAndStore(nonce: string, expiresAt: number, nowSeconds?: number): boolean;
    prune(nowSeconds?: number): number;
}
export interface VerifyIncomingOptions extends VerifyEnvelopeOptions {
    nonceStore: NonceStore;
}
/** Verifies signature, expiry, sender and replay protection in one step. */
export declare function verifyIncomingEnvelope(raw: unknown, options: VerifyIncomingOptions): EnvelopeVerification;
