import { type ProfileCard } from './card';
export interface CardStore {
    /** Public key of the Hypercore backing the local card Hyperbee. */
    readonly key: Buffer;
    putCard(card: ProfileCard): Promise<void>;
    getCard(): Promise<ProfileCard | undefined>;
    get(key: string): Promise<unknown>;
    close(): Promise<void>;
}
export declare function cardBeeDir(home: string): string;
export declare function openCardStore(home: string): Promise<CardStore>;
