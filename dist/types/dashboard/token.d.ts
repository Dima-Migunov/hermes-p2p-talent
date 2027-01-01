/** Stores the dashboard bearer token file (32 random bytes hex, mode 0600). */
export declare class DashboardTokenStore {
    readonly tokenPath: string;
    constructor(tokenPath: string);
    /** Returns the current token, creating or rotating the file when missing or invalid. */
    ensure(): string;
    /** Generates a new random token and persists it with mode 0600. */
    rotate(): string;
    private readExisting;
}
