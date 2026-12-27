import { type ProfileCard } from './card';
export interface VerifyCardOptions {
    /** Hex pubkey of the connected peer (socket.remotePublicKey). */
    expectedPubkey?: string;
    trustedIssuerPubkeys?: readonly string[];
    nowSeconds?: number;
}
export type CardVerification = {
    valid: true;
    card: ProfileCard;
} | {
    valid: false;
    reason: string;
};
export declare function verifyCard(raw: unknown, options?: VerifyCardOptions): CardVerification;
