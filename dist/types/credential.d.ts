import { z } from 'zod';
export declare const PREMIUM_TIER = "premium_annual";
export declare const PREMIUM_VALIDITY_SECONDS: number;
export declare const CLOCK_SKEW_SECONDS = 300;
export declare const premiumCredentialSchema: z.ZodObject<{
    tier: z.ZodLiteral<"premium_annual">;
    issued_at: z.ZodNumber;
    expires_at: z.ZodNumber;
    issuer_pubkey: z.ZodString;
    holder_pubkey: z.ZodString;
    signature: z.ZodString;
}, z.core.$strip>;
export type PremiumCredential = z.infer<typeof premiumCredentialSchema>;
export interface CredentialPayload {
    tier: 'premium_annual';
    issued_at: number;
    expires_at: number;
    issuer_pubkey: string;
    holder_pubkey: string;
}
export declare function credentialPayload(credential: PremiumCredential): CredentialPayload;
export interface CreateCredentialInput {
    holderPubkey: string;
    issuerPubkey: string;
    issuerSecretKey: Uint8Array;
    issuedAt?: number;
    expiresAt?: number;
}
export declare function createPremiumCredential(input: CreateCredentialInput): PremiumCredential;
export interface VerifyCredentialOptions {
    trustedIssuerPubkeys: readonly string[];
    holderPubkey?: string;
    now?: number;
}
export type CredentialCheck = {
    valid: true;
    credential: PremiumCredential;
} | {
    valid: false;
    reason: string;
};
export declare function verifyPremiumCredential(raw: unknown, options: VerifyCredentialOptions): CredentialCheck;
export declare const TIER_TAG_LIMITS: {
    readonly free: 5;
    readonly premium_annual: 20;
};
/** Demo tier uses a fixed, predictable skill tag set (see demo-sandbox spec). */
export declare const DEMO_FIXED_TAGS: readonly ["python", "ai-agents", "postgresql", "p2p"];
export type TagLimitedTier = 'demo' | 'free' | 'premium_annual';
export type TagLimitCheck = {
    ok: true;
    skills: string[];
} | {
    ok: false;
    reason: string;
};
export declare function validateTagLimits(tier: TagLimitedTier, skills: readonly string[]): TagLimitCheck;
export declare function isKnownDemoTag(tag: string): boolean;
