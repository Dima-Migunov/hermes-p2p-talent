import { z } from 'zod';
export declare const hex64Schema: z.ZodString;
export declare const portfolioFileSchema: z.ZodObject<{
    path: z.ZodString;
    content: z.ZodString;
    encoding: z.ZodOptional<z.ZodEnum<{
        utf8: "utf8";
        base64: "base64";
    }>>;
    published_at: z.ZodOptional<z.ZodNumber>;
}, z.core.$strip>;
export declare const rateInputSchema: z.ZodObject<{
    amount: z.ZodNumber;
    currency: z.ZodString;
    unit: z.ZodEnum<{
        hour: "hour";
        project: "project";
        month: "month";
    }>;
}, z.core.$strip>;
export declare const profileDataSchema: z.ZodObject<{
    name: z.ZodString;
    role_or_focus: z.ZodString;
    summary: z.ZodString;
    skills: z.ZodArray<z.ZodString>;
    team_size: z.ZodOptional<z.ZodNumber>;
    rate: z.ZodOptional<z.ZodObject<{
        amount: z.ZodNumber;
        currency: z.ZodString;
        unit: z.ZodEnum<{
            hour: "hour";
            project: "project";
            month: "month";
        }>;
    }, z.core.$strip>>;
    work_format: z.ZodOptional<z.ZodArray<z.ZodString>>;
    entity_type: z.ZodOptional<z.ZodEnum<{
        individual: "individual";
        organization: "organization";
    }>>;
    status: z.ZodOptional<z.ZodEnum<{
        available: "available";
        busy: "busy";
        hiring: "hiring";
    }>>;
    drive_key: z.ZodOptional<z.ZodString>;
    ttl_hours: z.ZodOptional<z.ZodNumber>;
    updated_at: z.ZodOptional<z.ZodNumber>;
    version: z.ZodOptional<z.ZodString>;
}, z.core.$strip>;
export type ProfileData = z.infer<typeof profileDataSchema>;
export interface ToolDefinition {
    name: string;
    description: string;
    shape: z.ZodRawShape;
}
export declare const TOOL_DEFINITIONS: ToolDefinition[];
export declare const TOOL_NAMES: string[];
export declare function toolInputSchema<T = Record<string, unknown>>(name: string): z.ZodType<T>;
