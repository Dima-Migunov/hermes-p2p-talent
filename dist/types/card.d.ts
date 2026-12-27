import { z } from 'zod';
export declare const CARD_VERSION = "1.2";
export declare const MIN_CARD_BYTES = 1024;
export declare const MAX_CARD_BYTES = 3072;
export declare const DEFAULT_TTL_HOURS = 72;
export declare const entityTypeSchema: z.ZodEnum<{
    individual: "individual";
    organization: "organization";
}>;
export declare const tierSchema: z.ZodEnum<{
    premium_annual: "premium_annual";
    demo: "demo";
    free: "free";
}>;
export declare const statusSchema: z.ZodEnum<{
    available: "available";
    busy: "busy";
    hiring: "hiring";
}>;
export declare const rateSchema: z.ZodObject<{
    amount: z.ZodNumber;
    currency: z.ZodString;
    unit: z.ZodEnum<{
        hour: "hour";
        project: "project";
        month: "month";
    }>;
}, z.core.$strip>;
export declare const profileSchema: z.ZodObject<{
    name: z.ZodString;
    role_or_focus: z.ZodString;
    summary: z.ZodString;
    skills: z.ZodArray<z.ZodString>;
    team_size: z.ZodNumber;
    rate: z.ZodObject<{
        amount: z.ZodNumber;
        currency: z.ZodString;
        unit: z.ZodEnum<{
            hour: "hour";
            project: "project";
            month: "month";
        }>;
    }, z.core.$strip>;
    work_format: z.ZodArray<z.ZodString>;
}, z.core.$strip>;
export declare const cardSchema: z.ZodObject<{
    version: z.ZodString;
    pubkey: z.ZodString;
    drive_key: z.ZodString;
    entity_type: z.ZodEnum<{
        individual: "individual";
        organization: "organization";
    }>;
    tier: z.ZodEnum<{
        premium_annual: "premium_annual";
        demo: "demo";
        free: "free";
    }>;
    status: z.ZodEnum<{
        available: "available";
        busy: "busy";
        hiring: "hiring";
    }>;
    revision: z.ZodOptional<z.ZodNumber>;
    updated_at: z.ZodNumber;
    ttl_hours: z.ZodNumber;
    profile: z.ZodObject<{
        name: z.ZodString;
        role_or_focus: z.ZodString;
        summary: z.ZodString;
        skills: z.ZodArray<z.ZodString>;
        team_size: z.ZodNumber;
        rate: z.ZodObject<{
            amount: z.ZodNumber;
            currency: z.ZodString;
            unit: z.ZodEnum<{
                hour: "hour";
                project: "project";
                month: "month";
            }>;
        }, z.core.$strip>;
        work_format: z.ZodArray<z.ZodString>;
    }, z.core.$strip>;
    premium_credential: z.ZodOptional<z.ZodObject<{
        tier: z.ZodLiteral<"premium_annual">;
        issued_at: z.ZodNumber;
        expires_at: z.ZodNumber;
        issuer_pubkey: z.ZodString;
        holder_pubkey: z.ZodString;
        signature: z.ZodString;
    }, z.core.$strip>>;
    signature: z.ZodString;
}, z.core.$loose>;
export type EntityType = z.infer<typeof entityTypeSchema>;
export type CardTier = z.infer<typeof tierSchema>;
export type CardStatus = z.infer<typeof statusSchema>;
export type CardRate = z.infer<typeof rateSchema>;
export type CardProfile = z.infer<typeof profileSchema>;
export type ProfileCard = z.infer<typeof cardSchema>;
export declare function cardSigningPayload(card: ProfileCard | Record<string, unknown>): Record<string, unknown>;
export declare function cardSizeBytes(card: unknown): number;
export declare function assertCardSize(card: unknown): number;
export interface CardInput {
    drive_key: string;
    entity_type: EntityType;
    tier?: CardTier;
    status: CardStatus;
    profile: CardProfile;
    ttl_hours?: number;
    updated_at?: number;
    revision?: number;
    premium_credential?: ProfileCard['premium_credential'];
    version?: string;
}
/** Monotonic revision of a card; legacy cards without a revision are revision 0. */
export declare function cardRevision(card: Pick<ProfileCard, 'revision'>): number;
/** Positive when `a` is newer than `b`, negative when older, 0 when equal. */
export declare function compareCardVersion(a: Pick<ProfileCard, 'revision' | 'updated_at'>, b: Pick<ProfileCard, 'revision' | 'updated_at'>): number;
export interface CardSigner {
    pubkey: string;
    secretKey: Uint8Array;
}
export declare function buildSignedCard(input: CardInput, signer: CardSigner, nowSeconds?: number): ProfileCard;
