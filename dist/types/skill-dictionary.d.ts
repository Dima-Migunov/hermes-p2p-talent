export interface RegistryAnnouncement {
    version: 1;
    type: 'skill-tag';
    tag: string;
    issued_at: number;
    pubkey: string;
    signature: string;
}
export interface RegistrySigner {
    pubkey: string;
    secretKey: Uint8Array;
}
export declare function createRegistryAnnouncement(tag: string, signer: RegistrySigner, issuedAt?: number): RegistryAnnouncement;
export type RegistryVerification = {
    valid: true;
    tag: string;
} | {
    valid: false;
    reason: string;
};
export declare function verifyRegistryAnnouncement(raw: unknown, trustedPubkeys: readonly string[]): RegistryVerification;
export interface SkillDictionarySnapshot {
    version: number;
    tags: readonly string[];
}
export declare function loadSkillDictionary(snapshot?: SkillDictionarySnapshot): SkillDictionary;
export declare class SkillDictionary {
    private readonly tags;
    readonly version: number;
    constructor(tags: readonly string[], version?: number);
    list(): string[];
    has(tag: string): boolean;
    add(tag: string): boolean;
    applyAnnouncement(raw: unknown, trustedPubkeys: readonly string[]): {
        accepted: boolean;
        added: boolean;
        tag?: string;
        reason?: string;
    };
}
