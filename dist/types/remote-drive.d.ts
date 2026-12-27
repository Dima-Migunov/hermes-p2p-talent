import Corestore from 'corestore';
import Hyperdrive from 'hyperdrive';
export interface RemoteDriveHandle {
    drive: Hyperdrive;
    store: Corestore;
    driveKey: string;
    close(): Promise<void>;
}
export interface OpenRemoteDriveOptions {
    storageDir: string;
    driveKey: string;
    encryptionKey?: string | Uint8Array;
    /** Wires replication for the opened drive/store (e.g. swarm connection and topic join). */
    attach?: (drive: Hyperdrive, store: Corestore) => void | Promise<void>;
}
export declare function openRemoteDrive(options: OpenRemoteDriveOptions): Promise<RemoteDriveHandle>;
export interface FetchedFile {
    path: string;
    content: string;
    encoding: 'utf8' | 'base64';
}
export declare function encodeFetchedFile(path: string, data: Buffer): FetchedFile;
/** Lazily downloads only the requested paths from a (replicated) remote drive. */
export declare function fetchPortfolioPaths(drive: Hyperdrive, paths: readonly string[], timeoutMs?: number): Promise<FetchedFile[]>;
