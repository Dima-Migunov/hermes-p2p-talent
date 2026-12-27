import Corestore from 'corestore';
import Hyperdrive from 'hyperdrive';
export declare const PORTFOLIO_LAYOUT: readonly ["avatar.webp", "experience.json", "posts/", "showcase/"];
export interface PortfolioDriveHandle {
    drive: Hyperdrive;
    store: Corestore;
    driveKey: string;
    encryptionKey: Buffer;
    close(): Promise<void>;
}
export declare function portfolioKeyFilePath(home: string): string;
export declare function loadOrCreatePortfolioEncryptionKey(home: string): Buffer;
export declare function openPortfolioDrive(home: string): Promise<PortfolioDriveHandle>;
export declare function normalizePortfolioPath(input: string): string;
export declare function validatePortfolioPath(input: string, content?: Uint8Array): string;
export interface PortfolioFileInput {
    path: string;
    content: string | Uint8Array;
    encoding?: 'utf8' | 'base64';
    /** Publication timestamp in ms used for feed ordering. Defaults to now. */
    published_at?: number;
}
export declare function decodePortfolioFileContent(file: PortfolioFileInput): Buffer;
export interface SyncPortfolioResult {
    drive_key: string;
    updated: string[];
}
export declare function syncPortfolioDrive(handle: Pick<PortfolioDriveHandle, 'drive' | 'driveKey'>, files: readonly PortfolioFileInput[], now?: () => number): Promise<SyncPortfolioResult>;
