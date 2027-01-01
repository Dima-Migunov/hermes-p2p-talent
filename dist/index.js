import { createRequire as __createRequire } from 'node:module';
const require = __createRequire(import.meta.url);

// src/version.ts
var VERSION = true ? "0.1.12" : "0.0.0-dev";

// src/identifiers.ts
var APP_NAME = "mcp-p2p-talent";
var DATA_DIR_NAME = ".mcp-p2p-talent";
var APP_PROTOCOL = `${APP_NAME}/1`;
var NETWORK_PREFIX = `${APP_NAME}-v1`;
var PASSPHRASE_ENV = "MCP_P2P_TALENT_PASSPHRASE";
var BACKUP_PASSPHRASE_ENV = "MCP_P2P_TALENT_BACKUP_PASSPHRASE";
var DISABLE_AUTO_WRAPPER_ENV = "MCP_P2P_TALENT_DISABLE_AUTO_WRAPPER";
var LOGIN_TOKEN_ENV = "MCP_P2P_TALENT_TOKEN";
var BILLING_URL_ENV = "MCP_P2P_TALENT_BILLING_URL";
var ISSUER_PUBKEYS_ENV = "MCP_P2P_TALENT_ISSUER_PUBKEYS";
var DASHBOARD_HOST_ENV = "MCP_P2P_TALENT_DASHBOARD_HOST";
var DASHBOARD_PORT_ENV = "MCP_P2P_TALENT_DASHBOARD_PORT";
var DASHBOARD_URL_ENV = "MCP_P2P_TALENT_DASHBOARD_URL";
var DAEMON_SOCKET_ENV = "MCP_P2P_TALENT_DAEMON_SOCKET";
var MCP_COMMAND_ENV = "MCP_P2P_TALENT_MCP_COMMAND";
var MCP_ARGS_ENV = "MCP_P2P_TALENT_MCP_ARGS";
var MCP_ENV_ENV = "MCP_P2P_TALENT_MCP_ENV";
var SYSTEMD_UNIT_NAME = `${APP_NAME}.service`;
var SYSTEMD_CREDENTIAL_NAME = `${APP_NAME}-master`;
var LAUNCHD_LABEL = "com.mcp.p2p.talent.daemon";
var LAUNCHD_PLIST_NAME = `${LAUNCHD_LABEL}.plist`;
var WINDOWS_TASK_NAME = `${APP_NAME}-daemon`;
var WINDOWS_AUTOSTART_SCRIPT = `${APP_NAME}-daemon.cmd`;
var PIPE_NAME = `\\\\.\\pipe\\${APP_NAME}-daemon`;
var KEYRING_SERVICE = APP_NAME;
var KEYRING_LABEL = `${APP_NAME} master key`;
var MASTER_KEY_AAD = `${APP_NAME}:master-key`;
var BACKUP_AAD = `${APP_NAME}:backup`;
var KEYS_BACKUP_AAD = `${APP_NAME}:keys-backup`;
var BACKUP_FORMAT = `${APP_NAME}-backup`;
var KEYS_BACKUP_FORMAT = `${APP_NAME}-keys-backup`;
var BACKUP_FILENAME = `${APP_NAME}-backup.json`;
var KEYS_BACKUP_FILENAME = `${APP_NAME}-keys-backup.json`;
var IMPORT_TEMP_PREFIX = `.${APP_NAME}.import-`;
var PRE_IMPORT_BACKUP_PREFIX = `.${APP_NAME}.pre-import-`;

// src/crypto/canonical.ts
function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new TypeError("canonical JSON does not support non-finite numbers");
    }
    const encoded = JSON.stringify(value);
    if (encoded === void 0) throw new TypeError("canonical JSON does not support undefined");
    return encoded;
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => item === void 0 ? "null" : canonicalJson(item)).join(",")}]`;
  }
  const record = value;
  const keys = Object.keys(record).filter((key) => record[key] !== void 0).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(",")}}`;
}
function toHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}
function fromHex(hex) {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("invalid hex string");
  }
  return Buffer.from(hex, "hex");
}

// src/crypto/sign.ts
import sodium from "sodium-native";
function generateSigningKeypair(seed) {
  const publicKey = Buffer.alloc(sodium.crypto_sign_PUBLICKEYBYTES);
  const secretKey = Buffer.alloc(sodium.crypto_sign_SECRETKEYBYTES);
  if (seed) sodium.crypto_sign_seed_keypair(publicKey, secretKey, seed);
  else sodium.crypto_sign_keypair(publicKey, secretKey);
  return { publicKey, secretKey };
}
function signBytes(message, secretKey) {
  const signature = Buffer.alloc(sodium.crypto_sign_BYTES);
  sodium.crypto_sign_detached(signature, message, secretKey);
  return signature;
}
function verifyBytes(message, signature, publicKey) {
  if (signature.length !== sodium.crypto_sign_BYTES) return false;
  if (publicKey.length !== sodium.crypto_sign_PUBLICKEYBYTES) return false;
  try {
    return sodium.crypto_sign_verify_detached(signature, message, publicKey);
  } catch {
    return false;
  }
}
function signCanonical(value, secretKey) {
  return toHex(signBytes(Buffer.from(canonicalJson(value), "utf8"), secretKey));
}
function verifyCanonical(value, signatureHex, publicKeyHex) {
  try {
    return verifyBytes(
      Buffer.from(canonicalJson(value), "utf8"),
      fromHex(signatureHex),
      fromHex(publicKeyHex)
    );
  } catch {
    return false;
  }
}

// src/crypto/sealed.ts
import sodium2 from "sodium-native";
function toBuffer(value) {
  return typeof value === "string" ? fromHex(value) : Buffer.from(value);
}
function ed25519PublicKeyToCurve25519(publicKey) {
  const input = toBuffer(publicKey);
  if (input.length !== 32) throw new Error("ed25519 public key must be 32 bytes");
  const out = Buffer.alloc(sodium2.crypto_box_PUBLICKEYBYTES);
  try {
    sodium2.crypto_sign_ed25519_pk_to_curve25519(out, input);
  } catch {
    throw new Error("invalid ed25519 public key");
  }
  return out;
}
function ed25519SecretKeyToCurve25519(secretKey) {
  const input = toBuffer(secretKey);
  if (input.length !== 64) throw new Error("ed25519 secret key must be 64 bytes");
  const out = Buffer.alloc(sodium2.crypto_box_SECRETKEYBYTES);
  try {
    sodium2.crypto_sign_ed25519_sk_to_curve25519(out, input);
  } catch {
    throw new Error("invalid ed25519 secret key");
  }
  return out;
}
function sealBox(plaintext, recipientEd25519Pubkey) {
  const data = typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : Buffer.from(plaintext);
  const curvePk = ed25519PublicKeyToCurve25519(recipientEd25519Pubkey);
  const ciphertext = Buffer.alloc(data.length + sodium2.crypto_box_SEALBYTES);
  sodium2.crypto_box_seal(ciphertext, data, curvePk);
  return ciphertext;
}
function openSealedBox(ciphertext, recipientEd25519Pubkey, recipientEd25519SecretKey) {
  const encrypted = toBuffer(ciphertext);
  if (encrypted.length < sodium2.crypto_box_SEALBYTES) return null;
  const curvePk = ed25519PublicKeyToCurve25519(recipientEd25519Pubkey);
  const curveSk = ed25519SecretKeyToCurve25519(recipientEd25519SecretKey);
  const plaintext = Buffer.alloc(encrypted.length - sodium2.crypto_box_SEALBYTES);
  const ok = sodium2.crypto_box_seal_open(plaintext, encrypted, curvePk, curveSk);
  return ok ? plaintext : null;
}

// src/topics.ts
import crypto from "node:crypto";
function normalizeTag(tag) {
  const normalized = tag.trim().toLowerCase();
  if (!normalized) throw new Error("skill tag must not be empty");
  return normalized;
}
function normalizeTags(tags) {
  const seen = /* @__PURE__ */ new Set();
  const normalized = [];
  for (const tag of tags) {
    const value = normalizeTag(tag);
    if (!seen.has(value)) {
      seen.add(value);
      normalized.push(value);
    }
  }
  return normalized;
}
function skillTopic(tag) {
  return crypto.createHash("sha256").update(`${NETWORK_PREFIX}:skill:${normalizeTag(tag)}`, "utf8").digest();
}
function skillTopicHex(tag) {
  return skillTopic(tag).toString("hex");
}
function registryTopic() {
  return crypto.createHash("sha256").update(`${NETWORK_PREFIX}:registry`, "utf8").digest();
}
function registryTopicHex() {
  return registryTopic().toString("hex");
}

// src/card.ts
import { z as z2 } from "zod";

// src/credential.ts
import { z } from "zod";
var PREMIUM_TIER = "premium_annual";
var PREMIUM_VALIDITY_SECONDS = 365 * 24 * 60 * 60;
var CLOCK_SKEW_SECONDS = 300;
var premiumCredentialSchema = z.object({
  tier: z.literal("premium_annual"),
  issued_at: z.number().int(),
  expires_at: z.number().int(),
  issuer_pubkey: z.string().regex(/^[0-9a-f]{64}$/),
  holder_pubkey: z.string().regex(/^[0-9a-f]{64}$/),
  signature: z.string().regex(/^[0-9a-f]{128}$/)
});
function credentialPayload(credential) {
  return {
    tier: credential.tier,
    issued_at: credential.issued_at,
    expires_at: credential.expires_at,
    issuer_pubkey: credential.issuer_pubkey,
    holder_pubkey: credential.holder_pubkey
  };
}
function createPremiumCredential(input) {
  const issuedAt = input.issuedAt ?? Math.floor(Date.now() / 1e3);
  const expiresAt = input.expiresAt ?? issuedAt + PREMIUM_VALIDITY_SECONDS;
  const payload = {
    tier: PREMIUM_TIER,
    issued_at: issuedAt,
    expires_at: expiresAt,
    issuer_pubkey: input.issuerPubkey,
    holder_pubkey: input.holderPubkey
  };
  return { ...payload, signature: signCanonical(payload, input.issuerSecretKey) };
}
function verifyPremiumCredential(raw, options) {
  const parsed = premiumCredentialSchema.safeParse(raw);
  if (!parsed.success) return { valid: false, reason: "invalid_schema" };
  const credential = parsed.data;
  if (options.holderPubkey !== void 0 && credential.holder_pubkey !== options.holderPubkey) {
    return { valid: false, reason: "wrong_holder" };
  }
  if (!options.trustedIssuerPubkeys.includes(credential.issuer_pubkey)) {
    return { valid: false, reason: "untrusted_issuer" };
  }
  const now = options.now ?? Math.floor(Date.now() / 1e3);
  if (credential.expires_at <= now) return { valid: false, reason: "expired" };
  if (credential.issued_at > now + CLOCK_SKEW_SECONDS) {
    return { valid: false, reason: "not_yet_valid" };
  }
  if (credential.expires_at <= credential.issued_at) {
    return { valid: false, reason: "invalid_validity_window" };
  }
  if (!verifyCanonical(credentialPayload(credential), credential.signature, credential.issuer_pubkey)) {
    return { valid: false, reason: "bad_signature" };
  }
  return { valid: true, credential };
}
var TIER_TAG_LIMITS = {
  free: 5,
  premium_annual: 20
};
var DEMO_FIXED_TAGS = ["python", "ai-agents", "postgresql", "p2p"];
function validateTagLimits(tier, skills) {
  let normalized;
  try {
    normalized = normalizeTags(skills);
  } catch {
    return { ok: false, reason: "invalid_skill_tag" };
  }
  if (normalized.length === 0) return { ok: false, reason: "at_least_one_skill_required" };
  if (tier === "demo") {
    const allowed = new Set(DEMO_FIXED_TAGS);
    const invalid = normalized.filter((tag) => !allowed.has(tag));
    if (invalid.length > 0) {
      return { ok: false, reason: "demo tier requires fixed demo tags" };
    }
    return { ok: true, skills: normalized };
  }
  const limit = TIER_TAG_LIMITS[tier];
  if (normalized.length > limit) {
    return { ok: false, reason: `${tier} tier allows at most ${limit} skill tags` };
  }
  return { ok: true, skills: normalized };
}
function isKnownDemoTag(tag) {
  return DEMO_FIXED_TAGS.includes(normalizeTag(tag));
}

// src/card.ts
var CARD_VERSION = "1.2";
var MIN_CARD_BYTES = 1024;
var MAX_CARD_BYTES = 3072;
var DEFAULT_TTL_HOURS = 72;
var entityTypeSchema = z2.enum(["individual", "organization"]);
var tierSchema = z2.enum(["demo", "free", "premium_annual"]);
var statusSchema = z2.enum(["available", "busy", "hiring"]);
var rateSchema = z2.object({
  amount: z2.number().nonnegative(),
  currency: z2.string().min(1),
  unit: z2.enum(["hour", "project", "month"])
});
var profileSchema = z2.object({
  name: z2.string().min(1),
  role_or_focus: z2.string().min(1),
  summary: z2.string(),
  skills: z2.array(z2.string().min(1)),
  team_size: z2.number().int().nonnegative(),
  rate: rateSchema,
  work_format: z2.array(z2.string().min(1))
});
var cardSchema = z2.object({
  version: z2.string().min(1),
  pubkey: z2.string().regex(/^[0-9a-f]{64}$/),
  drive_key: z2.string().regex(/^[0-9a-f]{64}$/),
  entity_type: entityTypeSchema,
  tier: tierSchema,
  status: statusSchema,
  revision: z2.number().int().nonnegative().optional(),
  updated_at: z2.number().int().nonnegative(),
  ttl_hours: z2.number().positive(),
  profile: profileSchema,
  premium_credential: premiumCredentialSchema.optional(),
  signature: z2.string().regex(/^[0-9a-f]{128}$/)
}).loose();
function cardSigningPayload(card) {
  const { signature: _signature, ...payload } = card;
  return payload;
}
function cardSizeBytes(card) {
  return Buffer.byteLength(canonicalJson(card), "utf8");
}
function assertCardSize(card) {
  const bytes = cardSizeBytes(card);
  if (bytes < MIN_CARD_BYTES) {
    throw new Error(`card too small: ${bytes} bytes (minimum ${MIN_CARD_BYTES})`);
  }
  if (bytes > MAX_CARD_BYTES) {
    throw new Error(`card too large: ${bytes} bytes (maximum ${MAX_CARD_BYTES})`);
  }
  return bytes;
}
function cardRevision(card) {
  return card.revision ?? 0;
}
function compareCardVersion(a, b) {
  const revisionDiff = cardRevision(a) - cardRevision(b);
  if (revisionDiff !== 0) return revisionDiff;
  return a.updated_at - b.updated_at;
}
function buildSignedCard(input, signer, nowSeconds = Math.floor(Date.now() / 1e3)) {
  const tier = input.tier ?? "free";
  const limits = validateTagLimits(tier, input.profile.skills);
  if (!limits.ok) throw new Error(limits.reason);
  if (tier === "premium_annual" && !input.premium_credential) {
    throw new Error("premium_annual card requires premium_credential");
  }
  const unsigned = {
    version: input.version ?? CARD_VERSION,
    pubkey: signer.pubkey,
    drive_key: input.drive_key,
    entity_type: input.entity_type,
    tier,
    status: input.status,
    revision: input.revision ?? 1,
    updated_at: input.updated_at ?? nowSeconds,
    ttl_hours: input.ttl_hours ?? DEFAULT_TTL_HOURS,
    profile: { ...input.profile, skills: limits.skills }
  };
  if (input.premium_credential) unsigned.premium_credential = input.premium_credential;
  const signature = signCanonical(unsigned, signer.secretKey);
  const card = cardSchema.parse({ ...unsigned, signature });
  assertCardSize(card);
  return card;
}

// src/card-verify.ts
function verifyCard(raw, options = {}) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { valid: false, reason: "not_an_object" };
  }
  const record = raw;
  const parsed = cardSchema.safeParse(raw);
  if (!parsed.success) return { valid: false, reason: "invalid_schema" };
  const card = parsed.data;
  if (!verifyCanonical(cardSigningPayload(record), card.signature, card.pubkey)) {
    return { valid: false, reason: "bad_signature" };
  }
  if (options.expectedPubkey !== void 0 && card.pubkey !== options.expectedPubkey) {
    return { valid: false, reason: "pubkey_mismatch" };
  }
  const limits = validateTagLimits(card.tier, card.profile.skills);
  if (!limits.ok) return { valid: false, reason: limits.reason };
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1e3);
  if (card.premium_credential) {
    const credential = verifyPremiumCredential(card.premium_credential, {
      trustedIssuerPubkeys: options.trustedIssuerPubkeys ?? [],
      holderPubkey: card.pubkey,
      now
    });
    if (!credential.valid) {
      return { valid: false, reason: `credential_${credential.reason}` };
    }
  } else if (card.tier === "premium_annual") {
    return { valid: false, reason: "missing_credential" };
  }
  return { valid: true, card };
}

// src/envelope.ts
import crypto2 from "node:crypto";
import { z as z3 } from "zod";
var ENVELOPE_VERSION = 1;
var ENVELOPE_TTL_SECONDS = 60 * 60;
var ENVELOPE_CLOCK_SKEW_SECONDS = 300;
var envelopeSchema = z3.object({
  version: z3.number().int(),
  type: z3.string().min(1),
  ts: z3.number().int(),
  nonce: z3.string().regex(/^[0-9a-f]{32}$/),
  expires_at: z3.number().int(),
  from: z3.string().regex(/^[0-9a-f]{64}$/),
  payload: z3.unknown(),
  sig: z3.string().regex(/^[0-9a-f]{128}$/)
});
function envelopeSigningPayload(envelope) {
  const { sig: _sig, ...payload } = envelope;
  return payload;
}
function createEnvelope(input) {
  const ts = input.nowSeconds ?? Math.floor(Date.now() / 1e3);
  const expiresAt = ts + (input.ttlSeconds ?? ENVELOPE_TTL_SECONDS);
  const nonce = input.nonce ?? crypto2.randomBytes(16).toString("hex");
  const unsigned = {
    version: ENVELOPE_VERSION,
    type: input.type,
    ts,
    nonce,
    expires_at: expiresAt,
    from: input.fromPubkey,
    payload: input.payload
  };
  const sig = signCanonical(unsigned, input.fromSecretKey);
  return envelopeSchema.parse({ ...unsigned, sig });
}
function verifyEnvelope(raw, options = {}) {
  const parsed = envelopeSchema.safeParse(raw);
  if (!parsed.success) return { valid: false, reason: "invalid_schema" };
  const envelope = parsed.data;
  if (envelope.version !== ENVELOPE_VERSION) return { valid: false, reason: "unsupported_version" };
  if (options.expectedFrom !== void 0 && envelope.from !== options.expectedFrom) {
    return { valid: false, reason: "unexpected_sender" };
  }
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1e3);
  const skew = options.clockSkewSeconds ?? ENVELOPE_CLOCK_SKEW_SECONDS;
  if (envelope.expires_at <= now) return { valid: false, reason: "expired" };
  if (envelope.ts > now + skew) return { valid: false, reason: "clock_skew" };
  if (!verifyCanonical(envelopeSigningPayload(envelope), envelope.sig, envelope.from)) {
    return { valid: false, reason: "bad_signature" };
  }
  return { valid: true, envelope };
}
var NonceStore = class {
  constructor(db) {
    this.db = db;
  }
  db;
  /** Returns false when the nonce was already seen (replay). */
  checkAndStore(nonce, expiresAt, nowSeconds = Math.floor(Date.now() / 1e3)) {
    const existing = this.db.prepare("SELECT expires_at FROM nonces WHERE nonce = ?").get(nonce);
    if (existing && existing.expires_at > nowSeconds) return false;
    this.db.prepare(
      `INSERT INTO nonces (nonce, expires_at) VALUES (?, ?)
         ON CONFLICT(nonce) DO UPDATE SET expires_at = excluded.expires_at`
    ).run(nonce, expiresAt);
    return true;
  }
  prune(nowSeconds = Math.floor(Date.now() / 1e3)) {
    return this.db.prepare("DELETE FROM nonces WHERE expires_at <= ?").run(nowSeconds).changes;
  }
};
function verifyIncomingEnvelope(raw, options) {
  const verified = verifyEnvelope(raw, options);
  if (!verified.valid) return verified;
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1e3);
  if (!options.nonceStore.checkAndStore(verified.envelope.nonce, verified.envelope.expires_at, now)) {
    return { valid: false, reason: "replay" };
  }
  return verified;
}

// src/inbox.ts
var INBOX_ENVELOPE_TYPE = "inbox";
function createInboxEnvelope(options) {
  const payload = options.payload && typeof options.payload === "object" && !Array.isArray(options.payload) ? options.payload : { message: options.payload };
  const sealed = sealBox(JSON.stringify(payload), options.recipientPubkey);
  return createEnvelope({
    type: options.envelopeType ?? INBOX_ENVELOPE_TYPE,
    fromPubkey: options.sender.pubkey,
    fromSecretKey: options.sender.secretKey,
    payload: sealed.toString("hex"),
    nowSeconds: options.nowSeconds,
    ttlSeconds: options.ttlSeconds
  });
}
function openInboxPayload(sealedHex, recipient) {
  const opened = openSealedBox(sealedHex, recipient.publicKey, recipient.secretKey);
  if (!opened) return null;
  try {
    const parsed = JSON.parse(opened.toString("utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed;
  } catch {
    return null;
  }
}
function storeInboxEnvelope(envelope, options) {
  if (typeof envelope.payload !== "string") return null;
  const payload = openInboxPayload(envelope.payload, options.recipient);
  if (!payload) return null;
  const receivedAt = options.nowMs ?? Date.now();
  const type = typeof payload.type === "string" && payload.type.length > 0 ? payload.type : "message";
  const id = `inbox_${envelope.nonce}`;
  const insert = options.db.prepare(
    `INSERT OR IGNORE INTO inbox (id, from_pubkey, type, ts, nonce, body, received_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(id, envelope.from, type, envelope.ts, envelope.nonce, JSON.stringify(payload), receivedAt);
  const row = options.db.prepare("SELECT received_at FROM inbox WHERE id = ?").get(id);
  const message = {
    id,
    from_pubkey: envelope.from,
    type,
    ts: envelope.ts,
    nonce: envelope.nonce,
    payload,
    received_at: row.received_at
  };
  if (insert.changes > 0) options.onStored?.(message);
  return message;
}
function receiveInboxEnvelope(raw, options) {
  const verified = verifyIncomingEnvelope(raw, {
    nonceStore: options.nonceStore,
    nowSeconds: options.nowSeconds,
    expectedFrom: options.expectedFrom
  });
  if (!verified.valid) return { accepted: false, reason: verified.reason };
  if (verified.envelope.type !== INBOX_ENVELOPE_TYPE) {
    return { accepted: false, reason: "unsupported_type" };
  }
  const message = storeInboxEnvelope(verified.envelope, {
    recipient: options.recipient,
    db: options.db,
    nowMs: options.nowMs,
    onStored: options.onStored
  });
  if (!message) return { accepted: false, reason: "decrypt_failed" };
  return { accepted: true, message };
}
function getInboxMessages(db, sinceTimestamp) {
  if (typeof sinceTimestamp !== "number" || !Number.isFinite(sinceTimestamp)) {
    throw new Error("since_timestamp must be a number");
  }
  const rows = db.prepare(
    `SELECT id, from_pubkey, type, ts, body, received_at
       FROM inbox
       WHERE received_at > ?
       ORDER BY received_at ASC, id ASC`
  ).all(sinceTimestamp);
  return rows.map((row) => {
    let payload;
    try {
      payload = JSON.parse(row.body);
    } catch {
      payload = {};
    }
    return {
      id: row.id,
      from_pubkey: row.from_pubkey,
      type: row.type,
      ts: row.ts,
      received_at: row.received_at,
      payload
    };
  });
}

// src/interview.ts
import crypto3 from "node:crypto";
var CONTACT_REFUSAL_TEXT = "I cannot share contact details before the owner explicitly consents.";
var EMAIL_PATTERN = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i;
function looksLikePhone(text) {
  const candidates = text.match(/\+?\(?\d[\d\s().-]{6,}\d/g) ?? [];
  return candidates.some(
    (candidate) => candidate.replace(/\D/g, "").length >= 7 && !/^\d{4}-\d{2}-\d{2}$/.test(candidate.trim())
  );
}
function containsContactDetails(text) {
  return EMAIL_PATTERN.test(text) || looksLikePhone(text);
}
function guardContactDisclosure(text, consent) {
  if (consent || !containsContactDetails(text)) return { allowed: true, text };
  return { allowed: false, text: CONTACT_REFUSAL_TEXT };
}
var InterviewService = class {
  constructor(options) {
    this.options = options;
    this.now = options.now ?? Date.now;
  }
  options;
  now;
  /** Creates a pending_consent session and returns immediately without waiting for delivery. */
  async openInterview(targetPubkey) {
    if (!/^[0-9a-f]{64}$/.test(targetPubkey)) {
      throw new Error("target_pubkey must be a 64-char hex public key");
    }
    const id = `iv_${crypto3.randomUUID()}`;
    this.options.db.prepare(
      `INSERT INTO interviews (id, peer_pubkey, state, created_at, consent, transcript_json, role)
         VALUES (?, ?, 'pending_consent', ?, 0, '[]', 'initiator')`
    ).run(id, targetPubkey, this.now());
    const envelope = this.sealEnvelope(targetPubkey, "interview_request", {
      kind: "interview_request",
      session_id: id
    });
    void this.trySend(targetPubkey, envelope);
    return this.getSession(id);
  }
  /** Records the local owner's consent on a target-side session and notifies the recruiter. */
  async recordOwnerConsent(sessionId, granted) {
    const row = this.getRow(sessionId);
    if (!row) throw new Error(`interview session not found: ${sessionId}`);
    if (row.role !== "target") {
      throw new Error("only the candidate owner can record consent for this session");
    }
    this.options.db.prepare("UPDATE interviews SET state = ?, consent = ? WHERE id = ?").run(granted ? "active" : "declined", granted ? 1 : 0, sessionId);
    this.options.onEvent?.({
      type: "consent_recorded",
      session_id: sessionId,
      granted
    });
    const envelope = this.sealEnvelope(row.peer_pubkey, "interview_consent", {
      kind: "interview_consent",
      session_id: sessionId,
      granted
    });
    void this.trySend(row.peer_pubkey, envelope);
    return this.getSession(sessionId);
  }
  async sendMessage(sessionId, message) {
    const row = this.getRow(sessionId);
    if (!row) throw new Error(`interview session not found: ${sessionId}`);
    if (row.state === "declined" || row.state === "closed") {
      throw new Error(`interview session is ${row.state}`);
    }
    let text = message;
    let redacted = false;
    if (row.role === "target" && row.consent === 0) {
      const guarded = guardContactDisclosure(message, false);
      if (!guarded.allowed) {
        text = guarded.text;
        redacted = true;
      }
    }
    const transcript = this.loadTranscript(row);
    transcript.push({ direction: "out", text, ts: Math.floor(this.now() / 1e3) });
    this.saveTranscript(sessionId, transcript);
    const envelope = this.sealEnvelope(row.peer_pubkey, "interview_message", {
      kind: "interview_message",
      session_id: sessionId,
      text
    });
    const delivered = await this.trySend(row.peer_pubkey, envelope);
    return { session_id: sessionId, state: row.state, sent: true, delivered, redacted, text };
  }
  poll(sessionId) {
    const row = this.getRow(sessionId);
    if (!row) throw new Error(`interview session not found: ${sessionId}`);
    const transcript = this.loadTranscript(row);
    const newMessages = [];
    let changed = false;
    for (const entry of transcript) {
      if (entry.direction === "in" && entry.reported !== true) {
        newMessages.push({ text: entry.text, ts: entry.ts });
        entry.reported = true;
        changed = true;
      }
    }
    if (changed) this.saveTranscript(sessionId, transcript);
    return {
      session_id: sessionId,
      state: row.state,
      consent: row.consent === 1,
      new_messages: newMessages
    };
  }
  getSession(sessionId) {
    const row = this.getRow(sessionId);
    if (!row) throw new Error(`interview session not found: ${sessionId}`);
    return this.toView(row);
  }
  /** Lists target-side sessions awaiting the local owner's consent decision. */
  listPendingConsent() {
    const rows = this.options.db.prepare(
      "SELECT * FROM interviews WHERE role = 'target' AND state = 'pending_consent' ORDER BY created_at ASC, rowid ASC"
    ).all();
    return rows.map((row) => this.toView(row));
  }
  toView(row) {
    return {
      session_id: row.id,
      peer_pubkey: row.peer_pubkey,
      state: row.state,
      consent: row.consent === 1,
      role: row.role,
      created_at: row.created_at
    };
  }
  getTranscript(sessionId) {
    const row = this.getRow(sessionId);
    if (!row) throw new Error(`interview session not found: ${sessionId}`);
    return this.loadTranscript(row);
  }
  /** Processes an already verified envelope (signature, expiry, sender and nonce checked). */
  receiveVerifiedEnvelope(envelope) {
    if (typeof envelope.payload !== "string") return { accepted: false, reason: "invalid_payload" };
    const opened = openSealedBox(
      envelope.payload,
      this.options.identity.publicKey,
      this.options.identity.secretKey
    );
    if (!opened) return { accepted: false, reason: "decrypt_failed" };
    let wire;
    try {
      const parsed = JSON.parse(opened.toString("utf8"));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return { accepted: false, reason: "invalid_payload" };
      }
      wire = parsed;
    } catch {
      return { accepted: false, reason: "invalid_payload" };
    }
    const sessionId = typeof wire.session_id === "string" ? wire.session_id : "";
    if (!sessionId) return { accepted: false, reason: "invalid_payload" };
    switch (envelope.type) {
      case "interview_request": {
        if (this.getRow(sessionId)) return { accepted: true, session_id: sessionId };
        this.options.db.prepare(
          `INSERT INTO interviews (id, peer_pubkey, state, created_at, consent, transcript_json, role)
             VALUES (?, ?, 'pending_consent', ?, 0, '[]', 'target')`
        ).run(sessionId, envelope.from, this.now());
        this.options.onEvent?.({ type: "consent_request", session_id: sessionId });
        return { accepted: true, session_id: sessionId };
      }
      case "interview_consent": {
        const row = this.getRow(sessionId);
        if (!row || row.peer_pubkey !== envelope.from) {
          return { accepted: false, reason: "unknown_session" };
        }
        const granted = wire.granted === true;
        this.options.db.prepare("UPDATE interviews SET state = ?, consent = ? WHERE id = ?").run(granted ? "active" : "declined", granted ? 1 : 0, sessionId);
        return { accepted: true, session_id: sessionId };
      }
      case "interview_message": {
        const row = this.getRow(sessionId);
        if (!row || row.peer_pubkey !== envelope.from) {
          return { accepted: false, reason: "unknown_session" };
        }
        if (row.state === "declined" || row.state === "closed") {
          return { accepted: false, reason: "session_not_active" };
        }
        const text = typeof wire.text === "string" ? wire.text : "";
        const transcript = this.loadTranscript(row);
        transcript.push({ direction: "in", text, ts: envelope.ts, reported: false });
        this.saveTranscript(sessionId, transcript);
        this.options.onEvent?.({ type: "interview_message", session_id: sessionId });
        return { accepted: true, session_id: sessionId };
      }
      case "interview_close": {
        const row = this.getRow(sessionId);
        if (!row || row.peer_pubkey !== envelope.from) {
          return { accepted: false, reason: "unknown_session" };
        }
        this.options.db.prepare("UPDATE interviews SET state = 'closed' WHERE id = ?").run(sessionId);
        return { accepted: true, session_id: sessionId };
      }
      default:
        return { accepted: false, reason: "unsupported_type" };
    }
  }
  receiveEnvelope(raw, options = {}) {
    const verified = verifyIncomingEnvelope(raw, {
      nonceStore: this.options.nonceStore,
      expectedFrom: options.expectedFrom,
      nowSeconds: options.nowSeconds
    });
    if (!verified.valid) return { accepted: false, reason: verified.reason };
    return this.receiveVerifiedEnvelope(verified.envelope);
  }
  sealEnvelope(targetPubkey, type, wire) {
    const sealed = sealBox(JSON.stringify(wire), targetPubkey);
    return createEnvelope({
      type,
      fromPubkey: this.options.identity.pubkey,
      fromSecretKey: this.options.identity.secretKey,
      payload: sealed.toString("hex"),
      nowSeconds: Math.floor(this.now() / 1e3)
    });
  }
  async trySend(targetPubkey, envelope) {
    if (!this.options.sendEnvelope) return false;
    try {
      await this.options.sendEnvelope(targetPubkey, envelope);
      return true;
    } catch {
      return false;
    }
  }
  getRow(sessionId) {
    return this.options.db.prepare("SELECT * FROM interviews WHERE id = ?").get(sessionId);
  }
  loadTranscript(row) {
    try {
      const parsed = JSON.parse(row.transcript_json);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  saveTranscript(sessionId, transcript) {
    this.options.db.prepare("UPDATE interviews SET transcript_json = ? WHERE id = ?").run(JSON.stringify(transcript), sessionId);
  }
};

// src/card-store.ts
import fs from "node:fs";
import path2 from "node:path";
import Hyperbee from "hyperbee";
import Hypercore from "hypercore";

// src/paths.ts
import os from "node:os";
import path from "node:path";
function mcpP2pTalentDataDir(home = os.homedir()) {
  return path.join(home, DATA_DIR_NAME);
}
function keysDir(home = os.homedir()) {
  return path.join(mcpP2pTalentDataDir(home), "keys");
}
function publicDriveDir(home = os.homedir()) {
  return path.join(mcpP2pTalentDataDir(home), "public_drive");
}
function stateDbPath(home = os.homedir()) {
  return path.join(mcpP2pTalentDataDir(home), "state.sqlite");
}
function configPath(home = os.homedir()) {
  return path.join(mcpP2pTalentDataDir(home), "config.json");
}
function daemonPidPath(home = os.homedir()) {
  return path.join(mcpP2pTalentDataDir(home), "daemon.pid");
}
function dashboardTokenPath(home = os.homedir()) {
  return path.join(mcpP2pTalentDataDir(home), "dashboard.token");
}
function daemonSocketPath(home = os.homedir()) {
  if (process.platform === "win32") return PIPE_NAME;
  return path.join(mcpP2pTalentDataDir(home), "daemon.sock");
}

// src/card-store.ts
function cardBeeDir(home) {
  return path2.join(mcpP2pTalentDataDir(home), "card");
}
async function openCardStore(home) {
  const dir = cardBeeDir(home);
  fs.mkdirSync(dir, { recursive: true, mode: 448 });
  const core = new Hypercore(dir);
  await core.ready();
  const bee = new Hyperbee(core, { keyEncoding: "utf8", valueEncoding: "json" });
  await bee.ready();
  return {
    key: core.key,
    async putCard(card) {
      const parsed = cardSchema.parse(card);
      await bee.put("card", parsed);
    },
    async getCard() {
      const entry = await bee.get("card");
      if (!entry) return void 0;
      return cardSchema.parse(entry.value);
    },
    async get(key) {
      const entry = await bee.get(key);
      return entry?.value;
    },
    async close() {
      await bee.close();
      await core.close();
    }
  };
}

// src/card-cache.ts
function rowToCached(row) {
  return {
    pubkey: row.pubkey,
    card: cardSchema.parse(JSON.parse(row.card_json)),
    tier: row.tier,
    status: row.status,
    verifiedAt: row.verified_at,
    expiresAt: row.expires_at ?? Number.MAX_SAFE_INTEGER,
    stale: row.stale === 1
  };
}
var CardCache = class {
  constructor(db, now = () => Date.now()) {
    this.db = db;
    this.now = now;
  }
  db;
  now;
  upsert(card, verifiedAt = this.now()) {
    const existing = this.get(card.pubkey);
    if (existing && compareCardVersion(card, existing.card) < 0) return existing;
    const expiresAt = verifiedAt + card.ttl_hours * 60 * 60 * 1e3;
    this.db.prepare(
      `INSERT INTO cards (pubkey, card_json, tier, status, verified_at, expires_at, stale)
         VALUES (@pubkey, @card_json, @tier, @status, @verified_at, @expires_at, 0)
         ON CONFLICT(pubkey) DO UPDATE SET
           card_json = excluded.card_json,
           tier = excluded.tier,
           status = excluded.status,
           verified_at = excluded.verified_at,
           expires_at = excluded.expires_at,
           stale = 0`
    ).run({
      pubkey: card.pubkey,
      card_json: JSON.stringify(card),
      tier: card.tier,
      status: card.status,
      verified_at: verifiedAt,
      expires_at: expiresAt
    });
    return {
      pubkey: card.pubkey,
      card,
      tier: card.tier,
      status: card.status,
      verifiedAt,
      expiresAt,
      stale: false
    };
  }
  get(pubkey) {
    const row = this.db.prepare("SELECT * FROM cards WHERE pubkey = ?").get(pubkey);
    return row ? rowToCached(row) : void 0;
  }
  markStale(pubkey) {
    this.db.prepare("UPDATE cards SET stale = 1 WHERE pubkey = ?").run(pubkey);
  }
  isExpired(entry, nowMs = this.now()) {
    return nowMs >= entry.expiresAt;
  }
  /**
   * Re-verifies an expired cached card with its author. Returns the refreshed
   * entry, or the entry flagged stale when the author is unreachable.
   */
  async revalidate(pubkey, fetchCard) {
    const entry = this.get(pubkey);
    if (!entry) return void 0;
    if (!this.isExpired(entry)) return entry;
    let fresh;
    try {
      fresh = await fetchCard(pubkey);
    } catch {
      fresh = null;
    }
    if (!fresh || fresh.pubkey !== pubkey) {
      this.markStale(pubkey);
      return this.get(pubkey);
    }
    return this.upsert(fresh);
  }
  /** Human-facing result set: stale and expired-without-revalidation cards are excluded. */
  currentCards() {
    const nowMs = this.now();
    const rows = this.db.prepare("SELECT * FROM cards WHERE stale = 0 AND expires_at > ?").all(nowMs);
    return rows.map(rowToCached);
  }
};

// src/db/database.ts
import Database from "better-sqlite3";
import fs3 from "node:fs";
import path4 from "node:path";

// src/keystore.ts
import { spawnSync } from "node:child_process";
import crypto4 from "node:crypto";
import fs2 from "node:fs";
import os2 from "node:os";
import path3 from "node:path";
import sodium3 from "sodium-native";
var MASTER_KEY_BYTES = 32;
var KEYSTORE_FILE = "keystore.json";
var SYSTEM_WRAPPER_FILE = "master.cred";
var PASSPHRASE_WRAPPER_FILE = "master.passphrase.json";
var KeystoreLockedError = class extends Error {
  code = "KEYSTORE_LOCKED";
};
var KeystoreAuthError = class extends Error {
  code = "KEYSTORE_AUTH_FAILED";
};
function isKeystoreLockedError(error) {
  return error instanceof KeystoreLockedError;
}
function isKeystoreAuthError(error) {
  return error instanceof KeystoreAuthError;
}
function chmodSafe(target, mode) {
  try {
    fs2.chmodSync(target, mode);
  } catch {
  }
}
function ensureKeysDir(home) {
  const dir = keysDir(home);
  fs2.mkdirSync(dir, { recursive: true, mode: 448 });
  chmodSafe(dir, 448);
  return dir;
}
function writeFileAtomic(target, content) {
  const dir = path3.dirname(target);
  fs2.mkdirSync(dir, { recursive: true, mode: 448 });
  const tmp = path3.join(dir, `.${path3.basename(target)}.${process.pid}.${crypto4.randomBytes(4).toString("hex")}.tmp`);
  try {
    fs2.writeFileSync(tmp, content, { mode: 384 });
    chmodSafe(tmp, 384);
    fs2.renameSync(tmp, target);
  } catch (error) {
    try {
      fs2.rmSync(tmp, { force: true });
    } catch {
    }
    throw error;
  }
  chmodSafe(target, 384);
}
function validateMasterKey(key) {
  if (key.length !== MASTER_KEY_BYTES) throw new Error("invalid master key length");
  return Buffer.from(key);
}
function randomMasterKey() {
  const key = Buffer.alloc(MASTER_KEY_BYTES);
  sodium3.randombytes_buf(key);
  return key;
}
function sealWithMasterKey(key, plaintext, aad) {
  const nonce = Buffer.alloc(sodium3.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  sodium3.randombytes_buf(nonce);
  const message = Buffer.from(plaintext);
  const ciphertext = Buffer.alloc(message.length + sodium3.crypto_aead_xchacha20poly1305_ietf_ABYTES);
  sodium3.crypto_aead_xchacha20poly1305_ietf_encrypt(
    ciphertext,
    message,
    Buffer.from(aad, "utf8"),
    null,
    nonce,
    key
  );
  return { nonce: nonce.toString("hex"), ciphertext: ciphertext.toString("hex") };
}
function openWithMasterKey(key, box, aad) {
  try {
    const nonce = Buffer.from(box.nonce, "hex");
    const ciphertext = Buffer.from(box.ciphertext, "hex");
    if (nonce.length !== sodium3.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) throw new Error("bad nonce");
    if (ciphertext.length < sodium3.crypto_aead_xchacha20poly1305_ietf_ABYTES) throw new Error("bad ciphertext");
    const plaintext = Buffer.alloc(ciphertext.length - sodium3.crypto_aead_xchacha20poly1305_ietf_ABYTES);
    sodium3.crypto_aead_xchacha20poly1305_ietf_decrypt(
      plaintext,
      null,
      ciphertext,
      Buffer.from(aad, "utf8"),
      nonce,
      key
    );
    return plaintext;
  } catch {
    throw new KeystoreAuthError("keystore: authentication failed or data is corrupted");
  }
}
function encryptString(key, plaintext, aad) {
  const box = sealWithMasterKey(key, Buffer.from(plaintext, "utf8"), aad);
  return `enc:v1:${box.nonce}:${box.ciphertext}`;
}
function decryptString(key, stored, aad) {
  if (!stored.startsWith("enc:v1:")) return stored;
  const match = /^enc:v1:([0-9a-f]{48}):([0-9a-f]+)$/i.exec(stored);
  if (!match) throw new KeystoreAuthError("keystore: malformed encrypted value");
  return openWithMasterKey(key, { nonce: match[1], ciphertext: match[2] }, aad).toString("utf8");
}
function isEncryptedString(value) {
  return value.startsWith("enc:v1:");
}
function derivePassphraseKey(passphrase, salt, opslimit, memlimit) {
  const key = Buffer.alloc(32);
  sodium3.crypto_pwhash(
    key,
    Buffer.from(passphrase, "utf8"),
    salt,
    opslimit,
    memlimit,
    sodium3.crypto_pwhash_ALG_ARGON2ID13
  );
  return key;
}
function sealWithPassphrase(passphrase, plaintext, aad) {
  if (passphrase.length === 0) throw new Error("passphrase must not be empty");
  const salt = Buffer.alloc(sodium3.crypto_pwhash_SALTBYTES);
  sodium3.randombytes_buf(salt);
  const testMode = process.env.VITEST === "true" || process.env.NODE_ENV === "test";
  const opslimit = testMode ? sodium3.crypto_pwhash_OPSLIMIT_MIN : sodium3.crypto_pwhash_OPSLIMIT_INTERACTIVE;
  const memlimit = testMode ? sodium3.crypto_pwhash_MEMLIMIT_MIN : sodium3.crypto_pwhash_MEMLIMIT_INTERACTIVE;
  const key = derivePassphraseKey(passphrase, salt, opslimit, memlimit);
  const box = sealWithMasterKey(key, plaintext, aad);
  key.fill(0);
  return {
    kdf: "argon2id",
    salt: salt.toString("hex"),
    opslimit,
    memlimit,
    ...box
  };
}
function openWithPassphrase(passphrase, box, aad) {
  if (box.kdf !== "argon2id") throw new KeystoreAuthError("unsupported key derivation function");
  const salt = Buffer.from(box.salt, "hex");
  if (salt.length !== sodium3.crypto_pwhash_SALTBYTES) throw new KeystoreAuthError("invalid salt");
  const key = derivePassphraseKey(passphrase, salt, box.opslimit, box.memlimit);
  try {
    return openWithMasterKey(key, box, aad);
  } catch {
    throw new KeystoreAuthError("keystore: invalid passphrase or corrupted data");
  } finally {
    key.fill(0);
  }
}
function keystorePath(home) {
  return path3.join(keysDir(home), KEYSTORE_FILE);
}
function readKeystore(home) {
  const file = keystorePath(home);
  if (!fs2.existsSync(file)) return { version: 2, entries: {} };
  const parsed = JSON.parse(fs2.readFileSync(file, "utf8"));
  if (parsed.version !== 2 || typeof parsed.entries !== "object" || parsed.entries === null) {
    throw new Error(`invalid keystore file: ${file}`);
  }
  return parsed;
}
function writeKeystore(home, keystore) {
  ensureKeysDir(home);
  writeFileAtomic(keystorePath(home), `${JSON.stringify(keystore, null, 2)}
`);
}
function readKeystoreEntry(home, name, masterKey) {
  const store = readKeystore(home);
  const box = store.entries[name];
  if (!box) return null;
  return openWithMasterKey(masterKey, box, `keystore:${name}`);
}
function writeKeystoreEntry(home, name, plaintext, masterKey) {
  const store = readKeystore(home);
  store.entries[name] = sealWithMasterKey(masterKey, plaintext, `keystore:${name}`);
  writeKeystore(home, store);
}
function systemWrapperPath(home) {
  return path3.join(keysDir(home), SYSTEM_WRAPPER_FILE);
}
function passphraseWrapperPath(home) {
  return path3.join(keysDir(home), PASSPHRASE_WRAPPER_FILE);
}
function autoWrappersDisabled() {
  return process.env[DISABLE_AUTO_WRAPPER_ENV] === "1";
}
function parseMasterKeyHex(raw) {
  const value = raw.trim();
  if (!/^[0-9a-f]{64}$/i.test(value)) return null;
  return Buffer.from(value, "hex");
}
function storeSystemdWrapper(home, key) {
  if (process.platform === "win32" || process.platform === "darwin") return false;
  ensureKeysDir(home);
  const target = systemWrapperPath(home);
  const tmp = `${target}.${process.pid}.${crypto4.randomBytes(4).toString("hex")}.tmp`;
  try {
    const result = spawnSync(
      "systemd-creds",
      ["encrypt", "--user", `--name=${SYSTEMD_CREDENTIAL_NAME}`, "-", tmp],
      { input: key.toString("hex"), timeout: 5e3 }
    );
    if (result.status !== 0 || !fs2.existsSync(tmp)) throw new Error("systemd-creds encrypt failed");
    chmodSafe(tmp, 384);
    fs2.renameSync(tmp, target);
    chmodSafe(target, 384);
    return true;
  } catch {
    try {
      fs2.rmSync(tmp, { force: true });
    } catch {
    }
    return false;
  }
}
function loadSystemdWrapper(home) {
  const file = systemWrapperPath(home);
  if (process.platform === "win32" || !fs2.existsSync(file)) return null;
  try {
    const result = spawnSync(
      "systemd-creds",
      ["decrypt", "--user", `--name=${SYSTEMD_CREDENTIAL_NAME}`, file, "-"],
      { encoding: "utf8", timeout: 5e3 }
    );
    if (result.status !== 0) return null;
    return parseMasterKeyHex(result.stdout ?? "");
  } catch {
    return null;
  }
}
function keyringAccount(home) {
  const hash = crypto4.createHash("sha256").update(path3.resolve(home)).digest("hex").slice(0, 12);
  return `master-${hash}`;
}
function storeKeyringWrapper(home, key) {
  const account = keyringAccount(home);
  try {
    if (process.platform === "darwin") {
      return spawnSync(
        "security",
        ["add-generic-password", "-U", "-s", KEYRING_SERVICE, "-a", account, "-w", key.toString("hex")],
        { timeout: 5e3, stdio: "ignore" }
      ).status === 0;
    }
    if (process.platform === "linux") {
      return spawnSync(
        "secret-tool",
        ["store", `--label=${KEYRING_LABEL}`, "service", KEYRING_SERVICE, "account", account],
        { input: key.toString("hex"), timeout: 5e3, stdio: ["pipe", "ignore", "ignore"] }
      ).status === 0;
    }
  } catch {
    return false;
  }
  return false;
}
function loadKeyringWrapper(home) {
  const account = keyringAccount(home);
  try {
    if (process.platform === "darwin") {
      const result = spawnSync(
        "security",
        ["find-generic-password", "-s", KEYRING_SERVICE, "-a", account, "-w"],
        { encoding: "utf8", timeout: 5e3 }
      );
      return result.status === 0 ? parseMasterKeyHex(result.stdout ?? "") : null;
    }
    if (process.platform === "linux") {
      const result = spawnSync(
        "secret-tool",
        ["lookup", "service", KEYRING_SERVICE, "account", account],
        { encoding: "utf8", timeout: 5e3 }
      );
      return result.status === 0 ? parseMasterKeyHex(result.stdout ?? "") : null;
    }
  } catch {
    return null;
  }
  return null;
}
function storePassphraseWrapper(home, key, passphrase) {
  ensureKeysDir(home);
  const box = sealWithPassphrase(passphrase, key, MASTER_KEY_AAD);
  writeFileAtomic(
    passphraseWrapperPath(home),
    `${JSON.stringify({ version: 1, ...box }, null, 2)}
`
  );
}
function loadPassphraseWrapper(home, passphrase) {
  const file = passphraseWrapperPath(home);
  if (!fs2.existsSync(file)) throw new KeystoreLockedError("keystore passphrase wrapper not found");
  let parsed;
  try {
    parsed = JSON.parse(fs2.readFileSync(file, "utf8"));
  } catch {
    throw new KeystoreAuthError("keystore: invalid passphrase wrapper");
  }
  const key = openWithPassphrase(passphrase, parsed, MASTER_KEY_AAD);
  if (key.length !== MASTER_KEY_BYTES) throw new KeystoreAuthError("keystore: invalid master key");
  return key;
}
function runtimeBaseDir() {
  if (process.env.XDG_RUNTIME_DIR) {
    return path3.join(process.env.XDG_RUNTIME_DIR, APP_NAME);
  }
  let uid = "user";
  try {
    uid = String(os2.userInfo().uid);
  } catch {
  }
  return path3.join(os2.tmpdir(), `${APP_NAME}-${uid}`);
}
function runtimeMasterKeyPath(home) {
  const hash = crypto4.createHash("sha256").update(path3.resolve(home)).digest("hex").slice(0, 16);
  return path3.join(runtimeBaseDir(), `master-${hash}.key`);
}
function writeRuntimeMasterKey(home, key) {
  const target = runtimeMasterKeyPath(home);
  fs2.mkdirSync(path3.dirname(target), { recursive: true, mode: 448 });
  writeFileAtomic(target, `${key.toString("hex")}
`);
}
function readRuntimeMasterKey(home) {
  const file = runtimeMasterKeyPath(home);
  try {
    return parseMasterKeyHex(fs2.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}
function clearRuntimeMasterKey(home) {
  try {
    fs2.rmSync(runtimeMasterKeyPath(home), { force: true });
  } catch {
  }
}
function tryStoreAutoWrapper(home, key) {
  if (storeSystemdWrapper(home, key)) return "systemd-creds";
  if (storeKeyringWrapper(home, key)) return "keyring";
  return null;
}
function tryLoadAutoWrapper(home) {
  const system = loadSystemdWrapper(home);
  if (system) return { key: system, via: "systemd-creds" };
  const keyring = loadKeyringWrapper(home);
  if (keyring) return { key: keyring, via: "keyring" };
  return null;
}
function resolveMasterKeyInfo(home, options = {}) {
  if (!options.ignoreRuntime) {
    const cached = readRuntimeMasterKey(home);
    if (cached) return { key: cached, via: "runtime" };
  }
  const auto = autoWrappersDisabled() ? null : tryLoadAutoWrapper(home);
  if (auto) {
    if (!options.skipRuntimeCache) writeRuntimeMasterKey(home, auto.key);
    return { key: auto.key, via: auto.via };
  }
  const passphrase = options.passphrase ?? process.env[PASSPHRASE_ENV];
  if (fs2.existsSync(passphraseWrapperPath(home))) {
    if (!passphrase) {
      throw new KeystoreLockedError(
        `keystore is locked: run "${APP_NAME} unlock" or set ${PASSPHRASE_ENV}`
      );
    }
    const key = loadPassphraseWrapper(home, passphrase);
    if (!options.skipRuntimeCache) writeRuntimeMasterKey(home, key);
    if (!autoWrappersDisabled()) tryStoreAutoWrapper(home, key);
    return { key, via: "passphrase" };
  }
  if (!options.create) {
    throw new KeystoreLockedError(
      `keystore is not initialized: run "${APP_NAME} install" or "${APP_NAME} unlock"`
    );
  }
  if (!autoWrappersDisabled()) {
    const key = randomMasterKey();
    const via = tryStoreAutoWrapper(home, key);
    if (via) {
      if (passphrase) storePassphraseWrapper(home, key, passphrase);
      if (!options.skipRuntimeCache) writeRuntimeMasterKey(home, key);
      return { key, via: "created" };
    }
  }
  if (passphrase) {
    const key = randomMasterKey();
    storePassphraseWrapper(home, key, passphrase);
    if (!options.skipRuntimeCache) writeRuntimeMasterKey(home, key);
    return { key, via: "created" };
  }
  throw new KeystoreLockedError(
    `no OS keyring or systemd-creds available; run "${APP_NAME} unlock" or set ${PASSPHRASE_ENV}`
  );
}
function resolveMasterKey(home, options = {}) {
  return resolveMasterKeyInfo(home, options).key;
}
function provisionMasterKey(home, key, passphrase) {
  validateMasterKey(key);
  writeRuntimeMasterKey(home, key);
  const via = autoWrappersDisabled() ? null : tryStoreAutoWrapper(home, key);
  if (via) {
    if (passphrase) storePassphraseWrapper(home, key, passphrase);
    return via;
  }
  if (passphrase) {
    storePassphraseWrapper(home, key, passphrase);
    return "passphrase";
  }
  return null;
}
function wipeKey(key) {
  key.fill(0);
}

// src/db/database.ts
var MIGRATIONS = [
  {
    version: 1,
    sql: `
      CREATE TABLE cards (
        pubkey TEXT PRIMARY KEY,
        card_json TEXT NOT NULL,
        tier TEXT NOT NULL,
        status TEXT NOT NULL,
        verified_at INTEGER NOT NULL,
        expires_at INTEGER,
        stale INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE searches (
        id TEXT PRIMARY KEY,
        skills_json TEXT NOT NULL,
        entity_type TEXT,
        include_demo INTEGER NOT NULL DEFAULT 0,
        topics_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        stopped_at INTEGER
      );

      CREATE TABLE search_candidates (
        search_id TEXT NOT NULL,
        pubkey TEXT NOT NULL,
        matched INTEGER NOT NULL DEFAULT 1,
        score REAL NOT NULL DEFAULT 0,
        first_seen_at INTEGER NOT NULL,
        reported INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (search_id, pubkey)
      );

      CREATE TABLE subscriptions (
        pubkey TEXT PRIMARY KEY,
        drive_key TEXT NOT NULL,
        encryption_key TEXT,
        followed_at INTEGER NOT NULL
      );

      CREATE TABLE feed_items (
        pubkey TEXT NOT NULL,
        path TEXT NOT NULL,
        published_at INTEGER NOT NULL,
        seen_at INTEGER NOT NULL,
        PRIMARY KEY (pubkey, path)
      );

      CREATE TABLE inbox (
        id TEXT PRIMARY KEY,
        from_pubkey TEXT NOT NULL,
        type TEXT NOT NULL,
        ts INTEGER NOT NULL,
        nonce TEXT NOT NULL,
        body TEXT NOT NULL,
        received_at INTEGER NOT NULL,
        read_at INTEGER
      );

      CREATE TABLE interviews (
        id TEXT PRIMARY KEY,
        peer_pubkey TEXT NOT NULL,
        state TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        consent INTEGER NOT NULL DEFAULT 0,
        transcript_json TEXT NOT NULL DEFAULT '[]'
      );

      CREATE TABLE nonces (
        nonce TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE INDEX idx_search_candidates_search ON search_candidates(search_id);
      CREATE INDEX idx_feed_items_published ON feed_items(pubkey, published_at);
      CREATE INDEX idx_inbox_received ON inbox(received_at);
      CREATE INDEX idx_nonces_expires ON nonces(expires_at);
    `
  },
  {
    version: 2,
    sql: `
      ALTER TABLE interviews ADD COLUMN role TEXT NOT NULL DEFAULT 'initiator';
    `
  }
];
var SCHEMA_VERSION = MIGRATIONS[MIGRATIONS.length - 1]?.version ?? 0;
function migrate(db) {
  const current = db.pragma("user_version", { simple: true });
  for (const migration of MIGRATIONS) {
    if (migration.version <= current) continue;
    db.transaction(() => {
      db.exec(migration.sql);
      db.pragma(`user_version = ${migration.version}`);
    })();
  }
}
function openDatabase(file) {
  if (file !== ":memory:") fs3.mkdirSync(path4.dirname(file), { recursive: true });
  const db = new Database(file);
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");
  db.pragma("secure_delete = ON");
  migrate(db);
  return db;
}
var SUBSCRIPTION_KEY_AAD = "subscriptions.encryption_key";
function isSensitiveMetaKey(key) {
  return key === "premium_credential" || key === "subscription_token" || key.startsWith("drive_key:");
}
function metaSecretAad(key) {
  return `meta:${key}`;
}
function readSubscriptionEncryptionKey(masterKey, stored) {
  if (stored === null) return null;
  return decryptString(masterKey, stored, SUBSCRIPTION_KEY_AAD);
}
function encryptSubscriptionEncryptionKey(masterKey, plaintext) {
  return encryptString(masterKey, plaintext, SUBSCRIPTION_KEY_AAD);
}
function migrateSensitiveData(db, masterKey) {
  let changed = 0;
  const metaRows = db.prepare("SELECT key, value FROM meta").all();
  const updateMeta = db.prepare("UPDATE meta SET value = ? WHERE key = ?");
  for (const row of metaRows) {
    if (!isSensitiveMetaKey(row.key) || isEncryptedString(row.value)) continue;
    updateMeta.run(
      encryptString(masterKey, row.value, metaSecretAad(row.key)),
      row.key
    );
    changed += 1;
  }
  const subscriptionRows = db.prepare("SELECT pubkey, encryption_key FROM subscriptions WHERE encryption_key IS NOT NULL").all();
  const updateSub = db.prepare("UPDATE subscriptions SET encryption_key = ? WHERE pubkey = ?");
  for (const row of subscriptionRows) {
    if (isEncryptedString(row.encryption_key)) continue;
    updateSub.run(encryptSubscriptionEncryptionKey(masterKey, row.encryption_key), row.pubkey);
    changed += 1;
  }
  return changed;
}

// src/portfolio.ts
import crypto5 from "node:crypto";
import fs4 from "node:fs";
import path5 from "node:path";
import Corestore from "corestore";
import Hyperdrive from "hyperdrive";
var PORTFOLIO_LAYOUT = ["avatar.webp", "experience.json", "posts/", "showcase/"];
function portfolioKeyFilePath(home) {
  return path5.join(keysDir(home), "portfolio-drive.json");
}
function parsePortfolioEncryptionKey(raw, source) {
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`invalid portfolio key file: ${source}`);
  }
  if (typeof parsed.encryptionKey !== "string" || !/^[0-9a-f]{64}$/i.test(parsed.encryptionKey)) {
    throw new Error(`invalid portfolio encryption key in ${source}`);
  }
  return Buffer.from(parsed.encryptionKey, "hex");
}
function loadOrCreatePortfolioEncryptionKey(home) {
  fs4.mkdirSync(keysDir(home), { recursive: true, mode: 448 });
  const masterKey = resolveMasterKey(home, { create: true });
  const stored = readKeystoreEntry(home, "portfolioDrive", masterKey);
  if (stored) {
    return parsePortfolioEncryptionKey(stored.toString("utf8"), "keystore");
  }
  const legacyFile = portfolioKeyFilePath(home);
  if (fs4.existsSync(legacyFile)) {
    const encryptionKey2 = parsePortfolioEncryptionKey(fs4.readFileSync(legacyFile, "utf8"), legacyFile);
    writeKeystoreEntry(
      home,
      "portfolioDrive",
      Buffer.from(
        `${JSON.stringify({ version: 1, encryptionKey: encryptionKey2.toString("hex") }, null, 2)}
`,
        "utf8"
      ),
      masterKey
    );
    fs4.rmSync(legacyFile, { force: true });
    return encryptionKey2;
  }
  const encryptionKey = crypto5.randomBytes(32);
  writeKeystoreEntry(
    home,
    "portfolioDrive",
    Buffer.from(
      `${JSON.stringify({ version: 1, encryptionKey: encryptionKey.toString("hex") }, null, 2)}
`,
      "utf8"
    ),
    masterKey
  );
  return encryptionKey;
}
async function openPortfolioDrive(home) {
  const encryptionKey = loadOrCreatePortfolioEncryptionKey(home);
  const storageDir = publicDriveDir(home);
  fs4.mkdirSync(storageDir, { recursive: true, mode: 448 });
  const store = new Corestore(storageDir);
  const drive = new Hyperdrive(store, { encryptionKey });
  await drive.ready();
  return {
    drive,
    store,
    driveKey: drive.key.toString("hex"),
    encryptionKey,
    async close() {
      await drive.close();
      await store.close();
    }
  };
}
function normalizePortfolioPath(input) {
  if (typeof input !== "string") throw new Error("invalid layout entry: path must be a string");
  const trimmed = input.trim();
  if (trimmed === "") throw new Error("invalid layout entry: empty path");
  if (trimmed.includes("\\") || trimmed.includes("\0")) {
    throw new Error(`invalid layout entry: ${input}`);
  }
  const withoutLeadingSlash = trimmed.startsWith("/") ? trimmed.slice(1) : trimmed;
  const segments = withoutLeadingSlash.split("/");
  if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) {
    throw new Error(`invalid layout entry: ${input}`);
  }
  return `/${segments.join("/")}`;
}
function validatePortfolioPath(input, content) {
  const normalized = normalizePortfolioPath(input);
  const segments = normalized.slice(1).split("/");
  if (segments.length === 1 && segments[0] === "avatar.webp") return normalized;
  if (segments.length === 1 && segments[0] === "experience.json") {
    if (content) {
      try {
        const parsed = JSON.parse(Buffer.from(content).toString("utf8"));
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("experience.json must be a JSON object");
        }
      } catch {
        throw new Error("experience.json must contain a valid JSON object");
      }
    }
    return normalized;
  }
  if (segments[0] === "posts" && segments.length >= 2 && segments[segments.length - 1].toLowerCase().endsWith(".md")) {
    return normalized;
  }
  if (segments[0] === "showcase" && segments.length === 3 && segments[1].length > 0 && segments[2].length > 0 && /\.[a-z0-9]+$/i.test(segments[2]) && !segments[2].startsWith(".")) {
    return normalized;
  }
  throw new Error(`invalid layout entry: ${input}`);
}
function decodePortfolioFileContent(file) {
  if (typeof file.content !== "string" && !(file.content instanceof Uint8Array)) {
    throw new Error(`invalid file content for ${file.path}`);
  }
  if (file.content instanceof Uint8Array) return Buffer.from(file.content);
  if (file.encoding === "base64") return Buffer.from(file.content, "base64");
  return Buffer.from(file.content, "utf8");
}
async function syncPortfolioDrive(handle, files, now = Date.now) {
  if (!Array.isArray(files) || files.length === 0) {
    throw new Error("files must be a non-empty array");
  }
  const prepared = files.map((file) => {
    if (!file || typeof file !== "object" || typeof file.path !== "string") {
      throw new Error("invalid file entry: path is required");
    }
    const content = decodePortfolioFileContent(file);
    const normalizedPath = validatePortfolioPath(file.path, content);
    const publishedAt = typeof file.published_at === "number" ? file.published_at : now();
    return { path: normalizedPath, content, publishedAt };
  });
  for (const file of prepared) {
    await handle.drive.put(file.path, file.content, {
      metadata: { published_at: file.publishedAt }
    });
  }
  return { drive_key: handle.driveKey, updated: prepared.map((file) => file.path) };
}

// src/remote-drive.ts
import fs5 from "node:fs";
import Corestore2 from "corestore";
import Hyperdrive2 from "hyperdrive";
function toKeyBuffer(value, label) {
  const key = typeof value === "string" ? fromHex(value) : Buffer.from(value);
  if (key.length !== 32) throw new Error(`${label} must be 32 bytes`);
  return key;
}
async function openRemoteDrive(options) {
  const key = toKeyBuffer(options.driveKey, "drive key");
  const encryptionKey = options.encryptionKey === void 0 ? void 0 : toKeyBuffer(options.encryptionKey, "drive encryption key");
  fs5.mkdirSync(options.storageDir, { recursive: true, mode: 448 });
  const store = new Corestore2(options.storageDir);
  const drive = new Hyperdrive2(store, key, encryptionKey ? { encryptionKey } : void 0);
  await drive.ready();
  if (options.attach) await options.attach(drive, store);
  return {
    drive,
    store,
    driveKey: drive.key.toString("hex"),
    async close() {
      await drive.close();
      await store.close();
    }
  };
}
var PLAIN_TEXT_EXTENSIONS = /\.(md|json|txt|ya?ml|csv)$/i;
function encodeFetchedFile(path11, data) {
  if (PLAIN_TEXT_EXTENSIONS.test(path11)) {
    return { path: path11, content: data.toString("utf8"), encoding: "utf8" };
  }
  return { path: path11, content: data.toString("base64"), encoding: "base64" };
}
function withTimeout(promise, timeoutMs, message) {
  let timer;
  return new Promise((resolve, reject) => {
    timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    timer.unref?.();
    promise.then(
      (value) => {
        if (timer) clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        if (timer) clearTimeout(timer);
        reject(error);
      }
    );
  });
}
async function waitForDriveMetadata(drive, timeoutMs) {
  const deadline = Date.now() + Math.min(timeoutMs, 3e3);
  while (drive.core.length === 0 && Date.now() < deadline) {
    try {
      await withTimeout(
        drive.core.update({ wait: true }),
        Math.max(25, Math.min(250, deadline - Date.now())),
        "metadata sync wait"
      );
    } catch {
    }
    if (drive.core.length > 0) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}
async function fetchPortfolioPaths(drive, paths, timeoutMs = 15e3) {
  if (!Array.isArray(paths) || paths.length === 0) {
    throw new Error("paths must be a non-empty array");
  }
  await waitForDriveMetadata(drive, timeoutMs);
  const files = [];
  for (const rawPath of paths) {
    const normalized = normalizePortfolioPath(rawPath);
    const data = await withTimeout(
      drive.get(normalized),
      timeoutMs,
      `timed out fetching ${normalized}`
    );
    if (!data) throw new Error(`file not found: ${normalized}`);
    files.push(encodeFetchedFile(normalized, data));
  }
  return files;
}

// src/feed.ts
function recordFeedItem(db, pubkey, filePath, publishedAt, seenAt = Date.now()) {
  const existing = db.prepare("SELECT 1 FROM feed_items WHERE pubkey = ? AND path = ?").get(pubkey, filePath);
  db.prepare(
    `INSERT INTO feed_items (pubkey, path, published_at, seen_at)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(pubkey, path) DO UPDATE SET
       published_at = excluded.published_at,
       seen_at = excluded.seen_at`
  ).run(pubkey, filePath, publishedAt, seenAt);
  return existing === void 0;
}
function getFeedUpdates(db, sinceTimestamp) {
  if (typeof sinceTimestamp !== "number" || !Number.isFinite(sinceTimestamp)) {
    throw new Error("since_timestamp must be a number");
  }
  const rows = db.prepare(
    `SELECT f.pubkey AS pubkey, f.path AS path, f.published_at AS published_at
       FROM feed_items f
       INNER JOIN subscriptions s ON s.pubkey = f.pubkey
       WHERE f.published_at > ?
       ORDER BY f.published_at ASC, f.pubkey ASC, f.path ASC`
  ).all(sinceTimestamp);
  return rows;
}

// src/search.ts
import crypto6 from "node:crypto";
var TIER_RANK = {
  premium_annual: 3,
  free: 2,
  demo: 1
};
var PREMIUM_SCORE_BONUS = 20;
function parseSearchRow(row) {
  return {
    id: row.id,
    skills: JSON.parse(row.skills_json),
    entityType: row.entity_type ?? null,
    includeDemo: row.include_demo === 1,
    topics: JSON.parse(row.topics_json),
    createdAt: row.created_at
  };
}
function scoreCard(card) {
  return card.tier === "premium_annual" ? PREMIUM_SCORE_BONUS : 0;
}
function listActiveSearches(db) {
  const rows = db.prepare("SELECT * FROM searches WHERE stopped_at IS NULL ORDER BY created_at ASC, rowid ASC").all();
  return rows.map((row) => {
    const session = parseSearchRow(row);
    return {
      search_id: session.id,
      active: true,
      skills: session.skills,
      entity_type: session.entityType,
      include_demo: session.includeDemo,
      topics: session.topics,
      created_at: session.createdAt
    };
  });
}
var SearchFunnel = class {
  constructor(options) {
    this.options = options;
    this.now = options.now ?? Date.now;
  }
  options;
  leases = /* @__PURE__ */ new Map();
  now;
  start(input) {
    const skills = normalizeTags(input.skills ?? []);
    if (skills.length === 0) throw new Error("skills must be a non-empty array");
    const entityType = input.entity_type ?? null;
    if (entityType !== null && entityType !== "individual" && entityType !== "organization") {
      throw new Error("entity_type must be individual or organization");
    }
    const includeDemo = input.include_demo === true;
    const id = `search_${crypto6.randomUUID()}`;
    const topics = [...new Set(skills.map((skill) => skillTopic(skill).toString("hex")))];
    const createdAt = this.now();
    this.options.db.prepare(
      `INSERT INTO searches (id, skills_json, entity_type, include_demo, topics_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      JSON.stringify(skills),
      entityType,
      includeDemo ? 1 : 0,
      JSON.stringify(topics),
      createdAt
    );
    this.leases.set(id, this.joinTopics(topics));
    const session = {
      id,
      skills,
      entityType,
      includeDemo,
      topics,
      createdAt
    };
    this.reindexCachedCards(session);
    return {
      search_id: id,
      active: true,
      skills,
      entity_type: entityType,
      include_demo: includeDemo,
      topics,
      created_at: createdAt
    };
  }
  /** Re-joins topics for searches that were active before a daemon restart. */
  resumeActive() {
    const rows = this.options.db.prepare("SELECT * FROM searches WHERE stopped_at IS NULL").all();
    let resumed = 0;
    for (const row of rows) {
      if (this.leases.has(row.id)) continue;
      const session = parseSearchRow(row);
      this.leases.set(session.id, this.joinTopics(session.topics));
      resumed += 1;
    }
    return resumed;
  }
  /** Union of skill tags across all active (not stopped) searches. */
  activeSkills() {
    const rows = this.options.db.prepare("SELECT skills_json FROM searches WHERE stopped_at IS NULL").all();
    const skills = /* @__PURE__ */ new Set();
    for (const row of rows) {
      try {
        for (const skill of JSON.parse(row.skills_json)) skills.add(skill);
      } catch {
      }
    }
    return [...skills].sort();
  }
  /** Lists active (not stopped) search sessions in creation order. */
  listActive() {
    return listActiveSearches(this.options.db);
  }
  /** Releases topic leases on daemon shutdown without ending active search sessions. */
  shutdown() {
    for (const leases of this.leases.values()) {
      for (const lease of leases) lease.release();
    }
    this.leases.clear();
  }
  stop(searchId) {
    const row = this.getRow(searchId);
    if (!row) throw new Error(`search not found: ${searchId}`);
    if (row.stopped_at === null) {
      this.options.db.prepare("UPDATE searches SET stopped_at = ? WHERE id = ?").run(this.now(), searchId);
    }
    for (const lease of this.leases.get(searchId) ?? []) lease.release();
    this.leases.delete(searchId);
    return { search_id: searchId, stopped: true };
  }
  ingestCard(raw, options = {}) {
    const verified = verifyCard(raw, {
      expectedPubkey: options.expectedPubkey,
      trustedIssuerPubkeys: this.options.trustedIssuerPubkeys ?? [],
      nowSeconds: Math.floor(this.now() / 1e3)
    });
    if (!verified.valid) {
      return { accepted: false, reason: verified.reason, candidatesUpdated: 0 };
    }
    const now = this.now();
    const cached = this.options.cards.upsert(verified.card, now);
    if (cached.stale || compareCardVersion(verified.card, cached.card) < 0) {
      return { accepted: true, candidatesUpdated: 0 };
    }
    const card = cached.card;
    const rows = this.options.db.prepare("SELECT * FROM searches WHERE stopped_at IS NULL").all();
    let candidatesUpdated = 0;
    for (const row of rows) {
      const session = parseSearchRow(row);
      const evaluation = this.evaluate(session, card);
      const existing = this.options.db.prepare("SELECT matched, score, reported FROM search_candidates WHERE search_id = ? AND pubkey = ?").get(session.id, card.pubkey);
      if (evaluation.matched) {
        if (existing) {
          this.options.db.prepare("UPDATE search_candidates SET matched = 1, score = ? WHERE search_id = ? AND pubkey = ?").run(evaluation.score, session.id, card.pubkey);
        } else {
          this.options.db.prepare(
            `INSERT INTO search_candidates (search_id, pubkey, matched, score, first_seen_at, reported)
               VALUES (?, ?, 1, ?, ?, 0)`
          ).run(session.id, card.pubkey, evaluation.score, now);
          this.options.onEvent?.({
            type: "search_candidate",
            search_id: session.id,
            pubkey: card.pubkey
          });
        }
        candidatesUpdated += 1;
      } else if (existing && existing.matched === 1) {
        this.options.db.prepare("UPDATE search_candidates SET matched = 0, score = 0 WHERE search_id = ? AND pubkey = ?").run(session.id, card.pubkey);
      }
    }
    return { accepted: true, candidatesUpdated };
  }
  async status(searchId) {
    const row = this.getRow(searchId);
    if (!row || row.stopped_at !== null) {
      throw new Error(`search is not active: ${searchId}`);
    }
    const session = parseSearchRow(row);
    const candidateRows = this.options.db.prepare("SELECT pubkey, matched, score, reported FROM search_candidates WHERE search_id = ? AND matched = 1").all(searchId);
    const visible = [];
    let stale = 0;
    for (const candidate of candidateRows) {
      let cached = this.options.cards.get(candidate.pubkey);
      if (!cached) continue;
      if (cached.stale) {
        stale += 1;
        continue;
      }
      let live = false;
      if (this.options.revalidateCard) {
        let fresh2;
        try {
          fresh2 = await this.options.revalidateCard(candidate.pubkey);
        } catch {
          fresh2 = null;
        }
        if (fresh2) {
          const verified = verifyCard(fresh2, {
            expectedPubkey: candidate.pubkey,
            trustedIssuerPubkeys: this.options.trustedIssuerPubkeys ?? [],
            nowSeconds: Math.floor(this.now() / 1e3)
          });
          if (verified.valid) {
            cached = this.options.cards.upsert(verified.card, this.now());
            live = compareCardVersion(cached.card, verified.card) >= 0;
          }
        }
      }
      if (!live) {
        if (this.options.cards.isExpired(cached, this.now())) {
          if (this.options.revalidateCard) {
            this.options.cards.markStale(candidate.pubkey);
          }
          stale += 1;
          continue;
        }
      }
      const evaluation = this.evaluate(session, cached.card);
      if (!evaluation.matched) {
        if (live) {
          this.options.db.prepare("UPDATE search_candidates SET matched = 0, score = 0 WHERE search_id = ? AND pubkey = ?").run(searchId, candidate.pubkey);
        }
        continue;
      }
      if (live && (evaluation.score !== candidate.score || candidate.matched !== 1)) {
        this.options.db.prepare("UPDATE search_candidates SET matched = 1, score = ? WHERE search_id = ? AND pubkey = ?").run(evaluation.score, searchId, candidate.pubkey);
      }
      visible.push({
        pubkey: cached.pubkey,
        tier: cached.card.tier,
        score: evaluation.score,
        card: cached.card,
        reported: candidate.reported === 1,
        freshness: live ? "live" : "cached",
        last_verified_at: cached.verifiedAt
      });
    }
    visible.sort(
      (a, b) => TIER_RANK[b.tier] - TIER_RANK[a.tier] || b.score - a.score || b.card.updated_at - a.card.updated_at || a.pubkey.localeCompare(b.pubkey)
    );
    const fresh = visible.filter((candidate) => !candidate.reported);
    if (fresh.length > 0) {
      const mark = this.options.db.prepare(
        "UPDATE search_candidates SET reported = 1 WHERE search_id = ? AND pubkey = ?"
      );
      this.options.db.transaction(() => {
        for (const candidate of fresh) mark.run(searchId, candidate.pubkey);
      })();
    }
    const counters = {
      matched: visible.length,
      new: fresh.length,
      premium: visible.filter((candidate) => candidate.tier === "premium_annual").length,
      free: visible.filter((candidate) => candidate.tier === "free").length,
      demo: visible.filter((candidate) => candidate.tier === "demo").length,
      stale
    };
    return {
      search_id: searchId,
      active: true,
      skills: session.skills,
      entity_type: session.entityType,
      include_demo: session.includeDemo,
      topics: session.topics,
      counters,
      new_candidates: fresh.map((candidate) => ({
        pubkey: candidate.pubkey,
        tier: candidate.tier,
        score: candidate.score,
        card: candidate.card,
        freshness: candidate.freshness,
        last_verified_at: candidate.last_verified_at
      }))
    };
  }
  /** Evaluates already-cached valid cards against a newly started search. */
  reindexCachedCards(session) {
    const rows = this.options.db.prepare("SELECT pubkey, card_json FROM cards WHERE stale = 0").all();
    if (rows.length === 0) return;
    const insert = this.options.db.prepare(
      `INSERT OR IGNORE INTO search_candidates (search_id, pubkey, matched, score, first_seen_at, reported)
       VALUES (?, ?, 1, ?, ?, 0)`
    );
    this.options.db.transaction(() => {
      for (const row of rows) {
        try {
          const card = cardSchema.parse(JSON.parse(row.card_json));
          const evaluation = this.evaluate(session, card);
          if (evaluation.matched) {
            insert.run(session.id, row.pubkey, evaluation.score, session.createdAt);
          }
        } catch {
        }
      }
    })();
  }
  joinTopics(topics) {
    return topics.map(
      (topicHex) => this.options.topics.join(Buffer.from(topicHex, "hex"), { lookup: true, announce: false })
    );
  }
  getRow(searchId) {
    return this.options.db.prepare("SELECT * FROM searches WHERE id = ?").get(searchId);
  }
  evaluate(session, card) {
    if (card.tier === "demo" && !session.includeDemo) return { matched: false, score: 0 };
    if (session.entityType !== null && card.entity_type !== session.entityType) {
      return { matched: false, score: 0 };
    }
    let cardSkills;
    try {
      cardSkills = normalizeTags(card.profile.skills);
    } catch {
      return { matched: false, score: 0 };
    }
    const skillSet = new Set(cardSkills);
    if (!session.skills.every((skill) => skillSet.has(skill))) {
      return { matched: false, score: 0 };
    }
    return { matched: true, score: scoreCard(card) };
  }
};

// src/subscriptions.ts
import Corestore3 from "corestore";
import Hyperdrive3 from "hyperdrive";
var FEED_FOLDERS = ["/posts", "/showcase"];
function withTimeout2(promise, timeoutMs, message) {
  let timer;
  return new Promise((resolve, reject) => {
    timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    timer.unref?.();
    promise.then(
      (value) => {
        if (timer) clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        if (timer) clearTimeout(timer);
        reject(error);
      }
    );
  });
}
var SubscriptionService = class {
  constructor(options) {
    this.options = options;
    this.now = options.now ?? Date.now;
    this.debounceMs = options.debounceMs ?? 75;
    this.fileTimeoutMs = options.fileTimeoutMs ?? 1e4;
  }
  options;
  store;
  ownsStore = false;
  storePromise;
  active = /* @__PURE__ */ new Map();
  now;
  debounceMs;
  fileTimeoutMs;
  async followPeer(targetPubkey, targetDriveKey, encryptionKey) {
    this.requireVerifiedCard(targetPubkey, targetDriveKey);
    const record = {
      pubkey: targetPubkey,
      drive_key: targetDriveKey,
      encryption_key: encryptionKey ?? null,
      followed_at: this.now()
    };
    this.options.db.prepare(
      `INSERT INTO subscriptions (pubkey, drive_key, encryption_key, followed_at)
         VALUES (@pubkey, @drive_key, @encryption_key, @followed_at)
         ON CONFLICT(pubkey) DO UPDATE SET
           drive_key = excluded.drive_key,
           encryption_key = excluded.encryption_key,
           followed_at = excluded.followed_at`
    ).run({
      ...record,
      encryption_key: record.encryption_key ? encryptSubscriptionEncryptionKey(this.options.masterKey, record.encryption_key) : null
    });
    await this.stopActive(targetPubkey);
    await this.startFollow(record);
    return record;
  }
  async unfollowPeer(targetPubkey) {
    await this.stopActive(targetPubkey);
    const result = this.options.db.prepare("DELETE FROM subscriptions WHERE pubkey = ?").run(targetPubkey);
    return result.changes > 0;
  }
  decodeSubscription(row) {
    return {
      ...row,
      encryption_key: readSubscriptionEncryptionKey(this.options.masterKey, row.encryption_key)
    };
  }
  listSubscriptions() {
    const rows = this.options.db.prepare(
      "SELECT pubkey, drive_key, encryption_key, followed_at FROM subscriptions ORDER BY followed_at ASC"
    ).all();
    return rows.map((row) => this.decodeSubscription(row));
  }
  /** Force a sync of a followed author's posts/showcase and return synced file count. */
  async syncNow(pubkey) {
    const record = this.getSubscription(pubkey);
    if (!record) throw new Error(`not following ${pubkey}`);
    if (!this.active.has(pubkey)) await this.startFollow(record);
    const entry = this.active.get(pubkey);
    if (!entry) return 0;
    return this.runSync(entry);
  }
  /** Resumes replication for persisted subscriptions (daemon restart). */
  async resumeFollows() {
    let started = 0;
    for (const record of this.listSubscriptions()) {
      try {
        this.requireVerifiedCard(record.pubkey, record.drive_key);
        await this.startFollow(record);
        started += 1;
      } catch {
      }
    }
    return started;
  }
  async close() {
    for (const pubkey of [...this.active.keys()]) {
      await this.stopActive(pubkey);
    }
    if (this.store && this.ownsStore) {
      await this.store.close();
    }
    this.store = void 0;
    this.storePromise = void 0;
  }
  getSubscription(pubkey) {
    const row = this.options.db.prepare("SELECT pubkey, drive_key, encryption_key, followed_at FROM subscriptions WHERE pubkey = ?").get(pubkey);
    return row ? this.decodeSubscription(row) : void 0;
  }
  requireVerifiedCard(pubkey, driveKey) {
    const row = this.options.db.prepare("SELECT card_json FROM cards WHERE pubkey = ?").get(pubkey);
    if (!row) throw new Error(`unverified peer: no verified card for ${pubkey}`);
    let raw;
    try {
      raw = JSON.parse(row.card_json);
    } catch {
      throw new Error(`unverified peer: invalid cached card for ${pubkey}`);
    }
    const result = verifyCard(raw, {
      expectedPubkey: pubkey,
      trustedIssuerPubkeys: this.options.trustedIssuerPubkeys ?? []
    });
    if (!result.valid) throw new Error(`unverified peer: ${result.reason}`);
    if (result.card.drive_key !== driveKey) {
      throw new Error("drive_key does not match the verified card");
    }
  }
  async getStore() {
    if (this.options.store) return this.options.store;
    if (this.store) return this.store;
    if (!this.storePromise) {
      const dir = this.options.followsDir;
      if (!dir) throw new Error("followsDir or store is required");
      this.storePromise = (async () => {
        const store = new Corestore3(dir);
        await store.ready();
        this.store = store;
        this.ownsStore = true;
        return store;
      })();
    }
    return this.storePromise;
  }
  async startFollow(record) {
    if (this.active.has(record.pubkey)) return;
    const store = await this.getStore();
    const drive = new Hyperdrive3(
      store.session(),
      fromHex(record.drive_key),
      record.encryption_key ? { encryptionKey: fromHex(record.encryption_key) } : void 0
    );
    await drive.ready();
    await this.options.transport.attach({
      pubkey: record.pubkey,
      driveKey: record.drive_key,
      drive,
      store
    });
    const entry = {
      pubkey: record.pubkey,
      driveKey: record.drive_key,
      drive,
      store,
      closed: false,
      stopListeners: () => {
      },
      syncPromise: null
    };
    let timer;
    const scheduleSync = () => {
      if (entry.closed) return;
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = void 0;
        if (entry.closed) return;
        void this.runSync(entry).catch(() => {
        });
      }, this.debounceMs);
      timer.unref?.();
    };
    const onAppend = () => scheduleSync();
    drive.core.on("append", onAppend);
    entry.stopListeners = () => {
      drive.core.off("append", onAppend);
      if (timer) clearTimeout(timer);
      timer = void 0;
    };
    this.active.set(record.pubkey, entry);
    void this.runSync(entry).catch(() => {
    });
  }
  async stopActive(pubkey) {
    const entry = this.active.get(pubkey);
    if (!entry) return;
    entry.closed = true;
    entry.stopListeners();
    this.active.delete(pubkey);
    try {
      await this.options.transport.detach({
        pubkey: entry.pubkey,
        driveKey: entry.driveKey,
        drive: entry.drive,
        store: entry.store
      });
    } catch {
    }
    try {
      await entry.drive.close();
    } catch {
    }
  }
  runSync(entry) {
    if (entry.syncPromise) return entry.syncPromise;
    const task = this.performSync(entry).finally(() => {
      entry.syncPromise = null;
    });
    entry.syncPromise = task;
    return task;
  }
  async performSync(entry) {
    let synced = 0;
    for (const folder of FEED_FOLDERS) {
      if (entry.closed) return synced;
      let paths;
      try {
        paths = await withTimeout2(
          this.listFolder(entry.drive, folder),
          this.fileTimeoutMs,
          `timed out listing ${folder}`
        );
      } catch {
        continue;
      }
      for (const filePath of paths) {
        if (entry.closed) return synced;
        try {
          const metadataEntry = await withTimeout2(
            entry.drive.entry(filePath),
            this.fileTimeoutMs,
            `timed out reading entry ${filePath}`
          );
          const data = await withTimeout2(
            entry.drive.get(filePath),
            this.fileTimeoutMs,
            `timed out reading ${filePath}`
          );
          if (!data) continue;
          const metadata = metadataEntry?.value?.metadata;
          const publishedAt = metadata && typeof metadata.published_at === "number" ? metadata.published_at : this.now();
          const inserted = recordFeedItem(
            this.options.db,
            entry.pubkey,
            filePath,
            publishedAt,
            this.now()
          );
          if (inserted) {
            this.options.onEvent?.({
              type: "feed_item",
              pubkey: entry.pubkey,
              path: filePath
            });
          }
          synced += 1;
        } catch {
        }
      }
    }
    return synced;
  }
  async listFolder(drive, folder) {
    const paths = [];
    for await (const file of drive.list(folder)) {
      if (file && typeof file.key === "string") paths.push(file.key);
    }
    return paths;
  }
};

// src/follow-transport.ts
var SwarmFollowTransport = class {
  constructor(swarm, options = {}) {
    this.swarm = swarm;
    this.replicateConnections = options.replicateConnections !== false;
  }
  swarm;
  wiredStores = /* @__PURE__ */ new WeakSet();
  discoveries = /* @__PURE__ */ new Map();
  replicateConnections;
  async attach({ drive, store }) {
    if (this.replicateConnections && !this.wiredStores.has(store)) {
      this.wiredStores.add(store);
      this.swarm.on("connection", (connection) => {
        try {
          store.replicate(connection);
        } catch {
        }
      });
    }
    const key = drive.key.toString("hex");
    if (this.discoveries.has(key)) return;
    const discovery = this.swarm.join(drive.discoveryKey, { server: false, client: true });
    this.discoveries.set(key, discovery);
  }
  async detach({ drive }) {
    const key = drive.key.toString("hex");
    const discovery = this.discoveries.get(key);
    if (!discovery) return;
    this.discoveries.delete(key);
    await discovery.destroy();
  }
  async close() {
    for (const [key, discovery] of this.discoveries) {
      this.discoveries.delete(key);
      await discovery.destroy();
    }
  }
};

// src/topic-manager.ts
var ANNOUNCE_REFRESH_MS = 10 * 60 * 1e3;
var TopicManager = class {
  constructor(transport, refreshIntervalMs = ANNOUNCE_REFRESH_MS) {
    this.transport = transport;
    this.refreshIntervalMs = refreshIntervalMs;
  }
  transport;
  refreshIntervalMs;
  entries = /* @__PURE__ */ new Map();
  timer;
  join(topic, options = {}) {
    const key = topic.toString("hex");
    const wantAnnounce = options.announce === true;
    const wantLookup = options.lookup ?? true;
    let entry = this.entries.get(key);
    if (!entry) {
      entry = { topic: Buffer.from(topic), total: 0, announce: 0, lookup: 0 };
      this.entries.set(key, entry);
    }
    const wasActive = entry.total > 0;
    const hadAnnounce = entry.announce > 0;
    const hadLookup = entry.lookup > 0;
    entry.total += 1;
    if (wantAnnounce) entry.announce += 1;
    if (wantLookup) entry.lookup += 1;
    const hasAnnounce = entry.announce > 0;
    const hasLookup = entry.lookup > 0;
    if (!wasActive || hasAnnounce !== hadAnnounce || hasLookup !== hadLookup) {
      this.transport.join(entry.topic, { announce: hasAnnounce, lookup: hasLookup });
    }
    this.ensureTimer();
    let released = false;
    return {
      topic: key,
      release: () => {
        if (released) return;
        released = true;
        this.release(key, wantAnnounce, wantLookup);
      }
    };
  }
  topics() {
    return [...this.entries.keys()].sort();
  }
  stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = void 0;
    for (const entry of this.entries.values()) this.transport.leave(entry.topic);
    this.entries.clear();
  }
  release(key, announce, lookup) {
    const entry = this.entries.get(key);
    if (!entry) return;
    const hadAnnounce = entry.announce > 0;
    const hadLookup = entry.lookup > 0;
    entry.total -= 1;
    if (announce) entry.announce -= 1;
    if (lookup) entry.lookup -= 1;
    if (entry.total <= 0) {
      this.entries.delete(key);
      this.transport.leave(entry.topic);
    } else {
      const hasAnnounce = entry.announce > 0;
      const hasLookup = entry.lookup > 0;
      if (hasAnnounce !== hadAnnounce || hasLookup !== hadLookup) {
        this.transport.join(entry.topic, { announce: hasAnnounce, lookup: hasLookup });
      }
    }
    if (this.entries.size === 0 && this.timer) {
      clearInterval(this.timer);
      this.timer = void 0;
    }
  }
  ensureTimer() {
    if (this.timer) return;
    this.timer = setInterval(() => this.refresh(), this.refreshIntervalMs);
    this.timer.unref?.();
  }
  refresh() {
    for (const entry of this.entries.values()) {
      if (entry.announce > 0) this.transport.announce(entry.topic);
    }
  }
};

// src/swarm-transport.ts
var SwarmTopicTransport = class {
  constructor(swarm) {
    this.swarm = swarm;
  }
  swarm;
  sessions = /* @__PURE__ */ new Map();
  join(topic, options) {
    const key = topic.toString("hex");
    const existing = this.sessions.get(key);
    if (existing) {
      if (existing.announce === options.announce && existing.lookup === options.lookup) return;
      void existing.session.destroy();
    }
    const session = this.swarm.join(topic, {
      server: options.announce,
      client: options.lookup
    });
    this.sessions.set(key, { session, announce: options.announce, lookup: options.lookup });
  }
  leave(topic) {
    const key = topic.toString("hex");
    const existing = this.sessions.get(key);
    if (!existing) return;
    this.sessions.delete(key);
    void existing.session.destroy();
  }
  announce(topic) {
    const existing = this.sessions.get(topic.toString("hex"));
    if (existing) void existing.session.refresh().catch(() => {
    });
  }
  async close() {
    for (const [key, entry] of this.sessions) {
      this.sessions.delete(key);
      try {
        await entry.session.destroy();
      } catch {
      }
    }
  }
};

// src/bootstrap.ts
import dns from "node:dns/promises";
import os4 from "node:os";

// src/config.ts
import fs6 from "node:fs";
import os3 from "node:os";
function readConfig(home = os3.homedir()) {
  const file = configPath(home);
  if (!fs6.existsSync(file)) return {};
  try {
    const parsed = JSON.parse(fs6.readFileSync(file, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}
function writeConfig(home, config) {
  const dir = mcpP2pTalentDataDir(home);
  fs6.mkdirSync(dir, { recursive: true, mode: 448 });
  const file = configPath(home);
  fs6.writeFileSync(file, `${JSON.stringify(config, null, 2)}
`, { mode: 384 });
  try {
    fs6.chmodSync(file, 384);
  } catch {
  }
}

// src/bootstrap.ts
var DHT_PORT = 49737;
var PROJECT_BOOTSTRAP_NODES = [
  { host: "bootstrap-1.hermes-p2p.net", port: DHT_PORT },
  { host: "bootstrap-2.hermes-p2p.net", port: DHT_PORT },
  { host: "bootstrap-3.hermes-p2p.net", port: DHT_PORT }
];
var PUBLIC_BOOTSTRAP_NODES = [
  { host: "node1.hyperdht.org", port: DHT_PORT, fallback: true },
  { host: "node2.hyperdht.org", port: DHT_PORT, fallback: true },
  { host: "node3.hyperdht.org", port: DHT_PORT, fallback: true }
];
function defaultBootstrapNodes() {
  return [...PROJECT_BOOTSTRAP_NODES, ...PUBLIC_BOOTSTRAP_NODES].map((node) => ({ ...node }));
}
function sanitizeBootstrapNodes(value) {
  if (!Array.isArray(value)) return [];
  const nodes = [];
  for (const item of value) {
    if (!item || typeof item !== "object") continue;
    const candidate = item;
    if (typeof candidate.host !== "string" || candidate.host.trim() === "") continue;
    if (typeof candidate.port !== "number" || candidate.port <= 0 || candidate.port > 65535) continue;
    nodes.push({
      host: candidate.host.trim(),
      port: candidate.port,
      ...candidate.fallback === true ? { fallback: true } : {}
    });
  }
  return nodes;
}
function loadBootstrapNodes(home = os4.homedir()) {
  const configured = sanitizeBootstrapNodes(readConfig(home).bootstrap);
  return configured.length > 0 ? configured : defaultBootstrapNodes();
}
function saveBootstrapNodes(home, nodes) {
  const config = readConfig(home);
  config.bootstrap = nodes.map((node) => ({
    host: node.host,
    port: node.port,
    ...node.fallback ? { fallback: true } : {}
  }));
  writeConfig(home, config);
}
function addBootstrapNode(nodes, entry) {
  const normalized = {
    host: entry.host.trim(),
    port: entry.port || DHT_PORT,
    ...entry.fallback ? { fallback: true } : {}
  };
  const withoutDuplicate = nodes.filter(
    (node) => !(node.host === normalized.host && node.port === normalized.port)
  );
  const firstFallback = withoutDuplicate.findIndex((node) => node.fallback === true);
  const insertAt = firstFallback === -1 ? withoutDuplicate.length : firstFallback;
  return [
    ...withoutDuplicate.slice(0, insertAt),
    normalized,
    ...withoutDuplicate.slice(insertAt)
  ];
}
async function resolveBootstrapOrder(nodes, reachable) {
  const primary = nodes.filter((node) => !node.fallback);
  const fallback = nodes.filter((node) => node.fallback);
  const primaryFlags = await Promise.all(primary.map((node) => reachable(node)));
  const reachablePrimary = primary.filter((_, index) => primaryFlags[index]);
  if (reachablePrimary.length > 0) return reachablePrimary;
  const fallbackFlags = await Promise.all(fallback.map((node) => reachable(node)));
  return fallback.filter((_, index) => fallbackFlags[index]);
}
async function probeBootstrapNode(node, timeoutMs = 1500) {
  let timer;
  try {
    await Promise.race([
      dns.lookup(node.host),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("bootstrap probe timeout")), timeoutMs);
        timer.unref?.();
      })
    ]);
    return true;
  } catch {
    return false;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// src/skill-dictionary.json
var skill_dictionary_default = {
  version: 1,
  tags: [
    "python",
    "javascript",
    "typescript",
    "nodejs",
    "react",
    "vue",
    "go",
    "rust",
    "java",
    "kotlin",
    "swift",
    "cpp",
    "csharp",
    "php",
    "ruby",
    "sql",
    "postgresql",
    "mysql",
    "mongodb",
    "redis",
    "docker",
    "kubernetes",
    "aws",
    "gcp",
    "azure",
    "devops",
    "linux",
    "git",
    "ai-agents",
    "llm",
    "machine-learning",
    "data-science",
    "p2p",
    "product-management",
    "ux-design",
    "ui-design",
    "mobile",
    "android",
    "ios",
    "qa",
    "security",
    "blockchain",
    "solidity",
    "marketing",
    "sales",
    "hr",
    "finance"
  ]
};

// src/skill-dictionary.ts
function createRegistryAnnouncement(tag, signer, issuedAt = Math.floor(Date.now() / 1e3)) {
  const payload = {
    version: 1,
    type: "skill-tag",
    tag: normalizeTag(tag),
    issued_at: issuedAt,
    pubkey: signer.pubkey
  };
  return { ...payload, signature: signCanonical(payload, signer.secretKey) };
}
function verifyRegistryAnnouncement(raw, trustedPubkeys) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { valid: false, reason: "not_an_object" };
  }
  const announcement = raw;
  if (announcement.version !== 1 || announcement.type !== "skill-tag") {
    return { valid: false, reason: "unsupported_announcement" };
  }
  if (typeof announcement.tag !== "string" || announcement.tag.trim() === "") {
    return { valid: false, reason: "invalid_tag" };
  }
  if (typeof announcement.pubkey !== "string" || typeof announcement.signature !== "string" || announcement.signature === "") {
    return { valid: false, reason: "unsigned" };
  }
  if (typeof announcement.issued_at !== "number" || !Number.isFinite(announcement.issued_at)) {
    return { valid: false, reason: "invalid_issued_at" };
  }
  if (!trustedPubkeys.includes(announcement.pubkey)) {
    return { valid: false, reason: "untrusted_signer" };
  }
  const payload = {
    version: announcement.version,
    type: announcement.type,
    tag: announcement.tag,
    issued_at: announcement.issued_at,
    pubkey: announcement.pubkey
  };
  if (!verifyCanonical(payload, announcement.signature, announcement.pubkey)) {
    return { valid: false, reason: "bad_signature" };
  }
  return { valid: true, tag: normalizeTag(announcement.tag) };
}
function loadSkillDictionary(snapshot = skill_dictionary_default) {
  return new SkillDictionary(snapshot.tags, snapshot.version);
}
var SkillDictionary = class {
  tags = /* @__PURE__ */ new Set();
  version;
  constructor(tags, version = 1) {
    for (const tag of normalizeTags(tags)) this.tags.add(tag);
    this.version = version;
  }
  list() {
    return [...this.tags].sort();
  }
  has(tag) {
    try {
      return this.tags.has(normalizeTag(tag));
    } catch {
      return false;
    }
  }
  add(tag) {
    const normalized = normalizeTag(tag);
    if (this.tags.has(normalized)) return false;
    this.tags.add(normalized);
    return true;
  }
  applyAnnouncement(raw, trustedPubkeys) {
    const verification = verifyRegistryAnnouncement(raw, trustedPubkeys);
    if (!verification.valid) return { accepted: false, added: false, reason: verification.reason };
    const added = this.add(verification.tag);
    return { accepted: true, added, tag: verification.tag };
  }
};

// src/key-sharing.ts
function shareDriveEncryptionKey(encryptionKey, recipientEd25519Pubkey) {
  const key = typeof encryptionKey === "string" ? fromHex(encryptionKey) : Buffer.from(encryptionKey);
  if (key.length !== 32) throw new Error("drive encryption key must be 32 bytes");
  return sealBox(key, recipientEd25519Pubkey).toString("hex");
}
function acceptSharedDriveEncryptionKey(payloadHex, recipient) {
  const opened = openSealedBox(payloadHex, recipient.publicKey, recipient.secretKey);
  if (!opened || opened.length !== 32) return null;
  return opened.toString("hex");
}

// src/keys.ts
import fs7 from "node:fs";
import os5 from "node:os";
import path6 from "node:path";
var KEY_FILE = "identity.json";
var PORTFOLIO_KEY_FILE = "portfolio-drive.json";
var BACKUP_AAD2 = KEYS_BACKUP_AAD;
function chmodSafe2(target, mode) {
  try {
    fs7.chmodSync(target, mode);
  } catch {
  }
}
function parseKeyFile(raw) {
  const parsed = JSON.parse(raw);
  if (typeof parsed.publicKey !== "string" || typeof parsed.secretKey !== "string") {
    throw new Error("invalid key file: missing publicKey/secretKey");
  }
  const publicKey = fromHex(parsed.publicKey);
  const secretKey = fromHex(parsed.secretKey);
  if (publicKey.length !== 32) throw new Error("invalid key file: bad public key length");
  if (secretKey.length !== 64) throw new Error("invalid key file: bad secret key length");
  return { publicKey, secretKey, pubkey: toHex(publicKey) };
}
function serializeIdentity(identity) {
  return `${JSON.stringify(
    {
      version: 1,
      publicKey: toHex(identity.publicKey),
      secretKey: toHex(identity.secretKey)
    },
    null,
    2
  )}
`;
}
function identityFilePath(home = os5.homedir()) {
  return path6.join(keysDir(home), KEY_FILE);
}
function loadOrCreateIdentity(home = os5.homedir()) {
  const dir = keysDir(home);
  fs7.mkdirSync(dir, { recursive: true, mode: 448 });
  chmodSafe2(dir, 448);
  const masterKey = resolveMasterKey(home, { create: true });
  const stored = readKeystoreEntry(home, "identity", masterKey);
  if (stored) {
    return parseKeyFile(stored.toString("utf8"));
  }
  const legacyFile = identityFilePath(home);
  if (fs7.existsSync(legacyFile)) {
    chmodSafe2(legacyFile, 384);
    const identity2 = parseKeyFile(fs7.readFileSync(legacyFile, "utf8"));
    writeKeystoreEntry(home, "identity", Buffer.from(serializeIdentity(identity2), "utf8"), masterKey);
    fs7.rmSync(legacyFile, { force: true });
    return identity2;
  }
  const keypair = generateSigningKeypair();
  const identity = { ...keypair, pubkey: toHex(keypair.publicKey) };
  writeKeystoreEntry(home, "identity", Buffer.from(serializeIdentity(identity), "utf8"), masterKey);
  return identity;
}
function readLegacyPortfolioKey(home) {
  const file = path6.join(keysDir(home), PORTFOLIO_KEY_FILE);
  if (!fs7.existsSync(file)) return null;
  const parsed = JSON.parse(fs7.readFileSync(file, "utf8"));
  if (typeof parsed.encryptionKey !== "string" || !/^[0-9a-f]{64}$/i.test(parsed.encryptionKey)) {
    throw new Error(`invalid portfolio key file: ${file}`);
  }
  return { encryptionKey: parsed.encryptionKey };
}
function exportKeys(home, outputPath, passphrase) {
  if (!fs7.existsSync(identityFilePath(home)) && !fs7.existsSync(path6.join(keysDir(home), "keystore.json"))) {
    throw new Error(
      `no node key found in ${keysDir(home)}; start the daemon or run "${APP_NAME} install" first`
    );
  }
  const masterKey = resolveMasterKey(home, { create: false });
  const storedIdentity = readKeystoreEntry(home, "identity", masterKey);
  const identity = storedIdentity ? parseKeyFile(storedIdentity.toString("utf8")) : fs7.existsSync(identityFilePath(home)) ? parseKeyFile(fs7.readFileSync(identityFilePath(home), "utf8")) : null;
  if (!identity) {
    throw new Error(
      `no node key found in ${keysDir(home)}; start the daemon or run "${APP_NAME} install" first`
    );
  }
  const storedPortfolio = readKeystoreEntry(home, "portfolioDrive", masterKey);
  const portfolioDrive = storedPortfolio ? JSON.parse(storedPortfolio.toString("utf8")) : readLegacyPortfolioKey(home);
  const payload = {
    identity: {
      publicKey: toHex(identity.publicKey),
      secretKey: toHex(identity.secretKey)
    },
    ...portfolioDrive?.encryptionKey ? { portfolioDrive: { encryptionKey: portfolioDrive.encryptionKey } } : {}
  };
  const box = sealWithPassphrase(passphrase, Buffer.from(JSON.stringify(payload), "utf8"), BACKUP_AAD2);
  const backup = JSON.stringify(
    {
      format: KEYS_BACKUP_FORMAT,
      version: 2,
      exported_at: (/* @__PURE__ */ new Date()).toISOString(),
      pubkey: identity.pubkey,
      encryption: box
    },
    null,
    2
  );
  const resolved = path6.resolve(outputPath);
  fs7.mkdirSync(path6.dirname(resolved), { recursive: true });
  fs7.writeFileSync(resolved, `${backup}
`, { mode: 384 });
  chmodSafe2(resolved, 384);
  return { outputPath: resolved, pubkey: identity.pubkey };
}
function openKeysBackup(filePath, passphrase) {
  const raw = JSON.parse(fs7.readFileSync(filePath, "utf8"));
  if (raw.format !== KEYS_BACKUP_FORMAT || raw.version !== 2 || !raw.encryption) {
    throw new Error("unsupported keys backup format");
  }
  const plaintext = openWithPassphrase(passphrase, raw.encryption, BACKUP_AAD2);
  return JSON.parse(plaintext.toString("utf8"));
}

// src/backup.ts
import crypto7 from "node:crypto";
import fs8 from "node:fs";
import path7 from "node:path";
var EXCLUDED_ROOT_FILES = /* @__PURE__ */ new Set(["daemon.sock", "daemon.pid"]);
function chmodSafe3(target, mode) {
  try {
    fs8.chmodSync(target, mode);
  } catch {
  }
}
function collectFiles(root) {
  const files = {};
  const walk = (dir, prefix) => {
    if (!fs8.existsSync(dir)) return;
    for (const entry of fs8.readdirSync(dir, { withFileTypes: true })) {
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (!prefix && EXCLUDED_ROOT_FILES.has(entry.name)) continue;
      const full = path7.join(dir, entry.name);
      const stat = fs8.lstatSync(full);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        walk(full, relative);
        continue;
      }
      if (!stat.isFile()) continue;
      files[relative] = {
        encoding: "base64",
        data: fs8.readFileSync(full).toString("base64"),
        mode: stat.mode & 511
      };
    }
  };
  walk(root, "");
  return files;
}
function writeFileAtomic2(target, content) {
  const dir = path7.dirname(target);
  fs8.mkdirSync(dir, { recursive: true, mode: 448 });
  const tmp = path7.join(dir, `.${path7.basename(target)}.${process.pid}.${crypto7.randomBytes(4).toString("hex")}.tmp`);
  try {
    fs8.writeFileSync(tmp, content, { mode: 384 });
    chmodSafe3(tmp, 384);
    fs8.renameSync(tmp, target);
  } catch (error) {
    try {
      fs8.rmSync(tmp, { force: true });
    } catch {
    }
    throw error;
  }
  chmodSafe3(target, 384);
}
function exportBackup(home, outputPath, passphrase) {
  if (passphrase.length === 0) throw new Error("backup passphrase must not be empty");
  const dataDir = mcpP2pTalentDataDir(home);
  if (!fs8.existsSync(dataDir)) throw new Error(`node data directory not found: ${dataDir}`);
  const masterKey = resolveMasterKey(home, { create: false });
  const createdAt = (/* @__PURE__ */ new Date()).toISOString();
  const files = collectFiles(dataDir);
  const payload = {
    version: 1,
    created_at: createdAt,
    masterKey: masterKey.toString("hex"),
    files
  };
  const box = sealWithPassphrase(
    passphrase,
    Buffer.from(JSON.stringify(payload), "utf8"),
    BACKUP_AAD
  );
  const backup = {
    format: BACKUP_FORMAT,
    version: 1,
    created_at: createdAt,
    encryption: box
  };
  const resolved = path7.resolve(outputPath);
  const content = `${JSON.stringify(backup)}
`;
  writeFileAtomic2(resolved, content);
  return { outputPath: resolved, files: Object.keys(files).sort(), bytes: Buffer.byteLength(content) };
}
function validateRelativePath(relative) {
  if (typeof relative !== "string" || relative.length === 0 || relative.includes("\0") || relative.includes("\\") || relative.startsWith("/") || path7.posix.isAbsolute(relative)) {
    throw new Error(`invalid backup path: ${String(relative)}`);
  }
  const segments = relative.split("/");
  if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) {
    throw new Error(`invalid backup path: ${relative}`);
  }
  return segments.join("/");
}
function importBackup(home, inputPath, passphrase) {
  const parsed = JSON.parse(fs8.readFileSync(inputPath, "utf8"));
  if (parsed.format !== BACKUP_FORMAT || parsed.version !== 1 || !parsed.encryption) {
    throw new Error("unsupported backup format");
  }
  const plaintext = openWithPassphrase(passphrase, parsed.encryption, BACKUP_AAD);
  const payload = JSON.parse(plaintext.toString("utf8"));
  if (payload.version !== 1 || typeof payload.masterKey !== "string" || !payload.files) {
    throw new Error("invalid backup payload");
  }
  const masterKey = validateMasterKey(Buffer.from(payload.masterKey, "hex"));
  const entries = Object.entries(payload.files);
  for (const [relative, entry] of entries) {
    validateRelativePath(relative);
    if (!entry || entry.encoding !== "base64" || typeof entry.data !== "string" || typeof entry.mode !== "number") {
      throw new Error(`invalid backup entry: ${relative}`);
    }
  }
  const dataDir = mcpP2pTalentDataDir(home);
  const tempDir = path7.join(home, `${IMPORT_TEMP_PREFIX}${crypto7.randomBytes(6).toString("hex")}`);
  fs8.mkdirSync(tempDir, { recursive: true, mode: 448 });
  chmodSafe3(tempDir, 448);
  try {
    for (const [relative, entry] of entries) {
      const target = path7.join(tempDir, ...relative.split("/"));
      fs8.mkdirSync(path7.dirname(target), { recursive: true, mode: 448 });
      fs8.writeFileSync(target, Buffer.from(entry.data, "base64"), { mode: entry.mode & 511 });
      chmodSafe3(target, entry.mode & 511);
    }
  } catch (error) {
    fs8.rmSync(tempDir, { recursive: true, force: true });
    throw error;
  }
  let previousBackupPath = null;
  if (fs8.existsSync(dataDir)) {
    previousBackupPath = path7.join(
      home,
      `${PRE_IMPORT_BACKUP_PREFIX}${(/* @__PURE__ */ new Date()).toISOString().replace(/[:.]/g, "-")}`
    );
    fs8.renameSync(dataDir, previousBackupPath);
  }
  try {
    fs8.renameSync(tempDir, dataDir);
  } catch (error) {
    if (previousBackupPath && fs8.existsSync(previousBackupPath)) {
      fs8.renameSync(previousBackupPath, dataDir);
    }
    fs8.rmSync(tempDir, { recursive: true, force: true });
    throw error;
  }
  const via = provisionMasterKey(home, masterKey, passphrase);
  return {
    restoredFiles: entries.map(([relative]) => relative).sort(),
    previousBackupPath,
    masterKeyVia: via
  };
}

// src/login.ts
import { spawn } from "node:child_process";
import crypto8 from "node:crypto";
import http from "node:http";
import os6 from "node:os";
var DEFAULT_BILLING_URL = "https://api.hermes-p2p.net";
function billingUrlFor(home = os6.homedir(), env = process.env) {
  const fromEnv = env[BILLING_URL_ENV];
  if (typeof fromEnv === "string" && fromEnv.trim() !== "") return fromEnv.trim();
  const configured = readConfig(home).billing_url;
  if (typeof configured === "string" && configured.trim() !== "") return configured.trim();
  return DEFAULT_BILLING_URL;
}
function trustedIssuerPubkeysFor(home = os6.homedir(), env = process.env) {
  const configured = readConfig(home).issuer_pubkeys;
  const keys = [];
  if (Array.isArray(configured)) {
    for (const value of configured) {
      if (typeof value === "string" && /^[0-9a-f]{64}$/.test(value) && !keys.includes(value)) {
        keys.push(value);
      }
    }
  }
  const fromEnv = env[ISSUER_PUBKEYS_ENV];
  if (typeof fromEnv === "string") {
    for (const part of fromEnv.split(",")) {
      const value = part.trim();
      if (/^[0-9a-f]{64}$/.test(value) && !keys.includes(value)) keys.push(value);
    }
  }
  return keys;
}
function setMetaValue(db, key, value, masterKey) {
  let stored = value;
  if (isSensitiveMetaKey(key)) {
    if (!masterKey) throw new Error(`master key required to store ${key}`);
    stored = encryptString(masterKey, value, metaSecretAad(key));
  }
  db.prepare(
    `INSERT INTO meta (key, value) VALUES (?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value`
  ).run(key, stored);
}
function deleteMetaValue(db, key) {
  db.prepare("DELETE FROM meta WHERE key = ?").run(key);
}
function getMetaValue(db, key, masterKey) {
  const row = db.prepare("SELECT value FROM meta WHERE key = ?").get(key);
  if (!row) return void 0;
  if (!isSensitiveMetaKey(key) || !isEncryptedString(row.value)) return row.value;
  if (!masterKey) throw new Error(`master key required to read ${key}`);
  return decryptString(masterKey, row.value, metaSecretAad(key));
}
function storeEntitlement(db, entitlement, masterKey) {
  setMetaValue(db, "premium_credential", JSON.stringify(entitlement.premium_credential), masterKey);
  setMetaValue(db, "subscription_token", entitlement.subscription_token, masterKey);
  setMetaValue(db, "blind_peers", JSON.stringify(entitlement.blind_peers));
}
function parseStoredEntitlement(db, masterKey) {
  const credentialRaw = getMetaValue(db, "premium_credential", masterKey);
  const token = getMetaValue(db, "subscription_token", masterKey);
  const peersRaw = getMetaValue(db, "blind_peers");
  if (!credentialRaw || !token) return null;
  try {
    const premium_credential = JSON.parse(credentialRaw);
    const blind_peers = peersRaw ? JSON.parse(peersRaw) : [];
    return {
      premium_credential,
      subscription_token: token,
      blind_peers: Array.isArray(blind_peers) ? blind_peers.filter((value) => typeof value === "string") : []
    };
  } catch {
    return null;
  }
}
async function fetchWithTimeout(fetchImpl, url, init, timeoutMs = 1e4) {
  return fetchImpl(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
}
async function exchangeLoginToken(options) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const response = await fetchWithTimeout(
    fetchImpl,
    `${options.billingUrl.replace(/\/+$/, "")}/api/login/exchange`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: options.token, holder_pubkey: options.holderPubkey })
    }
  );
  if (!response.ok) {
    throw new Error(`login failed: billing API returned ${response.status}`);
  }
  const parsed = await response.json();
  return validateLoginEntitlement(parsed);
}
function validateLoginEntitlement(raw) {
  const premium_credential = raw.premium_credential;
  const subscription_token = raw.subscription_token;
  const blind_peers = raw.blind_peers;
  if (!premium_credential || typeof premium_credential !== "object") {
    throw new Error("login failed: missing premium_credential");
  }
  if (typeof subscription_token !== "string" || subscription_token.length === 0) {
    throw new Error("login failed: missing subscription_token");
  }
  if (!Array.isArray(blind_peers) || blind_peers.some((value) => typeof value !== "string")) {
    throw new Error("login failed: invalid blind_peers list");
  }
  return {
    premium_credential,
    subscription_token,
    blind_peers
  };
}
function verifyLoginCredential(home, identity, entitlement, env = process.env) {
  const trustedIssuerPubkeys = trustedIssuerPubkeysFor(home, env);
  const verification = verifyPremiumCredential(entitlement.premium_credential, {
    trustedIssuerPubkeys,
    holderPubkey: identity.pubkey
  });
  if (!verification.valid) {
    throw new Error(`login failed: credential rejected (${verification.reason})`);
  }
}
async function loginWithToken(options = {}) {
  const home = options.home ?? os6.homedir();
  const env = options.env ?? process.env;
  const token = options.token ?? env[LOGIN_TOKEN_ENV];
  if (!token) throw new Error("no login token provided");
  const identity = loadOrCreateIdentity(home);
  const billingUrl = options.billingUrl ?? billingUrlFor(home, env);
  const entitlement = await exchangeLoginToken({
    billingUrl,
    token,
    holderPubkey: identity.pubkey,
    fetchImpl: options.fetchImpl
  });
  verifyLoginCredential(home, identity, entitlement, env);
  const masterKey = resolveMasterKey(home);
  const db = openDatabase(stateDbPath(home));
  try {
    storeEntitlement(db, entitlement, masterKey);
  } finally {
    db.close();
  }
  return { ...entitlement, mode: "headless", stored: true };
}
function defaultOpenBrowser(url) {
  const command = process.platform === "darwin" ? "open" : process.platform === "win32" ? "cmd" : "xdg-open";
  const args = process.platform === "win32" ? ["/c", "start", "", url] : [url];
  try {
    const child = spawn(command, args, { detached: true, stdio: "ignore" });
    child.on("error", () => {
    });
    child.unref();
  } catch {
  }
}
async function loginWithBrowser(options = {}) {
  const home = options.home ?? os6.homedir();
  const env = options.env ?? process.env;
  const identity = loadOrCreateIdentity(home);
  const billingUrl = (options.billingUrl ?? billingUrlFor(home, env)).replace(/\/+$/, "");
  const timeoutMs = options.timeoutMs ?? 5 * 60 * 1e3;
  const state = crypto8.randomBytes(16).toString("hex");
  let resolveToken = () => {
  };
  let rejectToken = () => {
  };
  const tokenPromise = new Promise((resolve, reject) => {
    resolveToken = resolve;
    rejectToken = reject;
  });
  const callbackServer = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (url.pathname !== "/callback") {
      res.writeHead(404);
      res.end("not found");
      return;
    }
    if (url.searchParams.get("state") !== state) {
      res.writeHead(400);
      res.end("invalid state");
      return;
    }
    const token = url.searchParams.get("token") ?? url.searchParams.get("code");
    if (!token) {
      res.writeHead(400);
      res.end("missing token");
      return;
    }
    res.writeHead(200, { "content-type": "text/html" });
    res.end("<html><body><h1>Login complete</h1><p>You can close this window.</p></body></html>");
    resolveToken(token);
  });
  await new Promise((resolve, reject) => {
    callbackServer.once("error", reject);
    callbackServer.listen(0, "127.0.0.1", () => {
      callbackServer.off("error", reject);
      resolve();
    });
  });
  const address = callbackServer.address();
  const callbackUrl = `http://127.0.0.1:${address.port}/callback`;
  const loginUrl = `${billingUrl}/login?callback=${encodeURIComponent(callbackUrl)}&pubkey=${identity.pubkey}&state=${state}`;
  const timer = setTimeout(() => {
    rejectToken(new Error("login timed out waiting for browser authentication"));
  }, timeoutMs);
  timer.unref?.();
  try {
    await (options.openBrowser ?? defaultOpenBrowser)(loginUrl);
    const token = await tokenPromise;
    clearTimeout(timer);
    const entitlement = await exchangeLoginToken({
      billingUrl,
      token,
      holderPubkey: identity.pubkey,
      fetchImpl: options.fetchImpl
    });
    verifyLoginCredential(home, identity, entitlement, env);
    const masterKey = resolveMasterKey(home);
    const db = openDatabase(stateDbPath(home));
    try {
      storeEntitlement(db, entitlement, masterKey);
    } finally {
      db.close();
    }
    return { ...entitlement, mode: "browser", stored: true };
  } finally {
    clearTimeout(timer);
    await new Promise((resolve) => callbackServer.close(() => resolve()));
  }
}
async function loginNode(options = {}) {
  const env = options.env ?? process.env;
  const token = options.token ?? env[LOGIN_TOKEN_ENV];
  if (token) return loginWithToken({ ...options, env, token });
  return loginWithBrowser({ ...options, env });
}

// src/blind-peer-client.ts
import crypto9 from "node:crypto";
function encryptPortfolioSnapshot(manifest, encryptionKey) {
  if (encryptionKey.length !== 32) throw new Error("drive encryption key must be 32 bytes");
  const iv = crypto9.randomBytes(12);
  const cipher = crypto9.createCipheriv("aes-256-gcm", encryptionKey, iv);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(manifest), "utf8")),
    cipher.final()
  ]);
  return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]);
}
function decryptPortfolioSnapshot(payload, encryptionKey) {
  const data = Buffer.from(payload);
  if (data.length < 28) throw new Error("invalid encrypted snapshot");
  const iv = data.subarray(0, 12);
  const tag = data.subarray(12, 28);
  const ciphertext = data.subarray(28);
  const decipher = crypto9.createDecipheriv("aes-256-gcm", encryptionKey, iv);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  const parsed = JSON.parse(plaintext.toString("utf8"));
  if (!Array.isArray(parsed)) throw new Error("invalid snapshot manifest");
  return parsed;
}
async function readPortfolioManifest(drive) {
  const files = [];
  const paths = [];
  for await (const entry of drive.list("/")) {
    if (typeof entry.key === "string") paths.push(entry.key);
  }
  paths.sort();
  for (const filePath of paths) {
    const data = await drive.get(filePath);
    if (!data) continue;
    files.push({ path: filePath, content_base64: data.toString("base64") });
  }
  return files;
}
async function fetchJson(fetchImpl, url, init, timeoutMs = 15e3) {
  const response = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
  let json;
  try {
    json = await response.json();
  } catch {
    json = {};
  }
  return { status: response.status, ok: response.ok, json };
}
async function requestBlindPeersFromBilling(options) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const result = await fetchJson(
    fetchImpl,
    `${options.billingUrl.replace(/\/+$/, "")}/api/blind-peers`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        subscription_token: options.subscriptionToken,
        holder_pubkey: options.holderPubkey
      })
    }
  );
  if (!result.ok) {
    throw new Error(`billing API rejected subscription token (status ${result.status})`);
  }
  const blindPeers = result.json.blind_peers;
  if (!Array.isArray(blindPeers) || blindPeers.some((value) => typeof value !== "string")) {
    throw new Error("billing API returned an invalid blind_peers list");
  }
  return blindPeers;
}
async function connectBlindPeer(options) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const baseUrl = options.url.replace(/\/+$/, "");
  let cardUploaded = false;
  let uploadedBlobs = [];
  let usedBytes = null;
  let quotaBytes = null;
  if (options.card) {
    const cardResult = await fetchJson(fetchImpl, `${baseUrl}/api/cards`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        holder_pubkey: options.holder.pubkey,
        credential: options.credential,
        card: options.card
      })
    });
    if (!cardResult.ok) {
      throw new Error(
        `blind peer card upload failed (status ${cardResult.status}${typeof cardResult.json.error === "string" ? `: ${cardResult.json.error}` : ""})`
      );
    }
    cardUploaded = true;
  }
  if (options.portfolio) {
    const manifest = await readPortfolioManifest(options.portfolio.drive);
    const snapshot = encryptPortfolioSnapshot(manifest, options.portfolio.encryptionKey);
    const blobId = `drive:${options.portfolio.driveKey}.enc`;
    const blobResult = await fetchJson(fetchImpl, `${baseUrl}/api/blobs`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        holder_pubkey: options.holder.pubkey,
        credential: options.credential,
        blobs: [{ id: blobId, data: snapshot.toString("base64") }]
      })
    });
    if (!blobResult.ok) {
      throw new Error(
        `blind peer blob upload failed (status ${blobResult.status}${typeof blobResult.json.error === "string" ? `: ${blobResult.json.error}` : ""})`
      );
    }
    uploadedBlobs = [blobId];
    usedBytes = typeof blobResult.json.used_bytes === "number" ? blobResult.json.used_bytes : null;
    quotaBytes = typeof blobResult.json.quota_bytes === "number" ? blobResult.json.quota_bytes : null;
  }
  return {
    url: options.url,
    card_uploaded: cardUploaded,
    uploaded_blobs: uploadedBlobs,
    used_bytes: usedBytes,
    quota_bytes: quotaBytes
  };
}
async function syncBlindPeerInbox(options) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const baseUrl = options.url.replace(/\/+$/, "");
  const result = await fetchJson(
    fetchImpl,
    `${baseUrl}/api/inbox/${options.holder.pubkey}/drain`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ credential: options.credential })
    }
  );
  if (!result.ok) {
    throw new Error(`blind peer inbox sync failed (status ${result.status})`);
  }
  const envelopes = Array.isArray(result.json.envelopes) ? result.json.envelopes : [];
  let received = 0;
  for (const raw of envelopes) {
    const verified = verifyIncomingEnvelope(raw, {
      nonceStore: options.nonceStore,
      nowSeconds: options.nowSeconds
    });
    if (!verified.valid) continue;
    if (verified.envelope.type !== INBOX_ENVELOPE_TYPE) continue;
    const stored = storeInboxEnvelope(verified.envelope, {
      recipient: { publicKey: options.holder.publicKey, secretKey: options.holder.secretKey },
      db: options.db,
      onStored: options.onStored
    });
    if (stored) received += 1;
  }
  return { received };
}
async function syncAllBlindPeerInboxes(options) {
  let received = 0;
  let errors = 0;
  for (const url of options.blindPeers) {
    try {
      const result = await syncBlindPeerInbox({
        url,
        holder: options.holder,
        credential: options.credential,
        db: options.db,
        nonceStore: options.nonceStore,
        fetchImpl: options.fetchImpl,
        nowSeconds: options.nowSeconds,
        onStored: options.onStored
      });
      received += result.received;
    } catch {
      errors += 1;
    }
  }
  return { received, errors };
}

// src/ipc/rpc.ts
import fs9 from "node:fs";
import net from "node:net";
import path8 from "node:path";
var DaemonUnavailableError = class extends Error {
  code = "DAEMON_UNAVAILABLE";
  constructor(message) {
    super(message);
    this.name = "DaemonUnavailableError";
  }
};
var RpcError = class extends Error {
  constructor(code, message, data) {
    super(message);
    this.code = code;
    this.data = data;
    this.name = "RpcError";
  }
  code;
  data;
};
function writeResponse(socket, response) {
  if (!socket.destroyed && socket.writable) socket.write(`${JSON.stringify(response)}
`);
}
async function assertSocketFree(socketPath) {
  if (process.platform === "win32") return;
  if (!fs9.existsSync(socketPath)) return;
  const active = await new Promise((resolve) => {
    const probe = net.connect(socketPath);
    probe.once("connect", () => {
      probe.destroy();
      resolve(true);
    });
    probe.once("error", () => resolve(false));
  });
  if (active) throw new Error(`daemon already listening at ${socketPath}`);
  fs9.unlinkSync(socketPath);
}
var RpcServer = class {
  constructor(socketPath) {
    this.socketPath = socketPath;
  }
  socketPath;
  handlers = /* @__PURE__ */ new Map();
  connections = /* @__PURE__ */ new Set();
  server;
  closing = false;
  handle(method, handler) {
    this.handlers.set(method, handler);
    return this;
  }
  async listen() {
    if (process.platform !== "win32") {
      fs9.mkdirSync(path8.dirname(this.socketPath), { recursive: true, mode: 448 });
      await assertSocketFree(this.socketPath);
    }
    const server = net.createServer((socket) => this.onConnection(socket));
    this.server = server;
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.socketPath, () => {
        server.off("error", reject);
        resolve();
      });
    });
    if (process.platform !== "win32") {
      try {
        fs9.chmodSync(this.socketPath, 384);
      } catch {
      }
    }
  }
  async close() {
    if (this.closing) return;
    this.closing = true;
    const server = this.server;
    this.server = void 0;
    for (const socket of this.connections) socket.destroy();
    this.connections.clear();
    if (server) {
      await new Promise((resolve) => server.close(() => resolve()));
    }
    if (process.platform !== "win32" && fs9.existsSync(this.socketPath)) {
      try {
        fs9.unlinkSync(this.socketPath);
      } catch {
      }
    }
  }
  /** Sends a JSON-RPC notification (no id) to every connected client. */
  broadcast(method, params) {
    const payload = `${JSON.stringify({ jsonrpc: "2.0", method, params })}
`;
    for (const socket of this.connections) {
      if (!socket.destroyed && socket.writable) socket.write(payload);
    }
  }
  /** Invokes a registered handler in-process without a socket round trip. */
  async invoke(method, params) {
    const handler = this.handlers.get(method);
    if (!handler) throw new RpcError(-32601, `Method not found: ${method}`);
    return await handler(params);
  }
  onConnection(socket) {
    this.connections.add(socket);
    socket.once("close", () => this.connections.delete(socket));
    let buffer = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      buffer += chunk;
      let newline = buffer.indexOf("\n");
      while (newline >= 0) {
        const line = buffer.slice(0, newline).trim();
        buffer = buffer.slice(newline + 1);
        newline = buffer.indexOf("\n");
        if (line) void this.handleLine(socket, line);
      }
    });
    socket.on("error", () => {
    });
  }
  async handleLine(socket, line) {
    let request;
    try {
      request = JSON.parse(line);
    } catch {
      writeResponse(socket, { jsonrpc: "2.0", error: { code: -32700, message: "Parse error" } });
      return;
    }
    if (!request || request.jsonrpc !== "2.0" || typeof request.method !== "string") {
      writeResponse(socket, {
        jsonrpc: "2.0",
        id: request?.id,
        error: { code: -32600, message: "Invalid Request" }
      });
      return;
    }
    const handler = this.handlers.get(request.method);
    if (!handler) {
      writeResponse(socket, {
        jsonrpc: "2.0",
        id: request.id,
        error: { code: -32601, message: `Method not found: ${request.method}` }
      });
      return;
    }
    try {
      const result = await handler(request.params);
      writeResponse(socket, { jsonrpc: "2.0", id: request.id, result });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      const data = error instanceof RpcError ? { code: error.code, data: error.data } : void 0;
      writeResponse(socket, {
        jsonrpc: "2.0",
        id: request.id,
        error: { code: -32e3, message, ...data ? { data } : {} }
      });
    }
  }
};
var nextRequestId = 1;
var RpcClient = class {
  constructor(socketPath, timeoutMs = 3e4) {
    this.socketPath = socketPath;
    this.timeoutMs = timeoutMs;
  }
  socketPath;
  timeoutMs;
  call(method, params) {
    const id = nextRequestId++;
    return new Promise((resolve, reject) => {
      let settled = false;
      let buffer = "";
      const socket = net.connect(this.socketPath);
      const finish = (error, result) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.destroy();
        if (error) reject(error);
        else resolve(result);
      };
      const timer = setTimeout(() => {
        finish(new Error(`RPC call timed out: ${method}`));
      }, this.timeoutMs);
      timer.unref?.();
      socket.setEncoding("utf8");
      socket.once("error", (error) => {
        if (error.code === "ENOENT" || error.code === "ECONNREFUSED") {
          finish(new DaemonUnavailableError(`daemon unavailable at ${this.socketPath}`));
        } else {
          finish(error);
        }
      });
      socket.once("connect", () => {
        const request = { jsonrpc: "2.0", id, method, params };
        socket.write(`${JSON.stringify(request)}
`);
      });
      socket.on("data", (chunk) => {
        buffer += chunk;
        let newline = buffer.indexOf("\n");
        while (newline >= 0) {
          const line = buffer.slice(0, newline).trim();
          buffer = buffer.slice(newline + 1);
          newline = buffer.indexOf("\n");
          if (!line) continue;
          let message;
          try {
            message = JSON.parse(line);
          } catch {
            continue;
          }
          if (message.id !== id) continue;
          if (message.error) {
            finish(new RpcError(message.error.code, message.error.message, message.error.data));
          } else {
            finish(null, message.result);
          }
          return;
        }
      });
      socket.once("close", () => {
        if (!settled) finish(new DaemonUnavailableError("connection closed before RPC response"));
      });
    });
  }
  /**
   * Opens a persistent connection and invokes `onEvent` for every server
   * notification sent with the `event` method. Returns an unsubscribe function.
   */
  subscribe(onEvent) {
    return new Promise((resolve, reject) => {
      let settled = false;
      let buffer = "";
      const socket = net.connect(this.socketPath);
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        socket.destroy();
        reject(new Error(`RPC subscribe timed out: ${this.socketPath}`));
      }, this.timeoutMs);
      timer.unref?.();
      socket.setEncoding("utf8");
      socket.once("error", (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.destroy();
        if (error.code === "ENOENT" || error.code === "ECONNREFUSED") {
          reject(new DaemonUnavailableError(`daemon unavailable at ${this.socketPath}`));
        } else {
          reject(error);
        }
      });
      socket.once("connect", () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(() => socket.destroy());
      });
      socket.on("data", (chunk) => {
        buffer += chunk;
        let newline = buffer.indexOf("\n");
        while (newline >= 0) {
          const line = buffer.slice(0, newline).trim();
          buffer = buffer.slice(newline + 1);
          newline = buffer.indexOf("\n");
          if (!line) continue;
          let message;
          try {
            message = JSON.parse(line);
          } catch {
            continue;
          }
          if (message.id === void 0 && message.method === "event") {
            onEvent(message.params);
          }
        }
      });
    });
  }
};

// src/daemon/daemon.ts
import crypto12 from "node:crypto";
import fs11 from "node:fs";
import os9 from "node:os";
import path10 from "node:path";
import c from "compact-encoding";
import Corestore4 from "corestore";
import Hypercore2 from "hypercore";
import Hyperdrive4 from "hyperdrive";
import Hyperswarm from "hyperswarm";
import Protomux from "protomux";

// src/dashboard-config.ts
import os7 from "node:os";

// src/mcp-config.ts
function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// src/dashboard-config.ts
var DEFAULT_DASHBOARD_HOST = "127.0.0.1";
var DEFAULT_DASHBOARD_PORT = 0;
function portError(field) {
  return new Error(`${field} must be an integer port between 0 and 65535`);
}
function validateDashboardHost(value, field) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`${field} must be a non-empty string`);
  }
  return value;
}
function validateDashboardUrl(value, field) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`${field} must be a non-empty string`);
  }
  return value;
}
function parseDashboardPort(value, field) {
  if (!/^\d+$/.test(value)) throw portError(field);
  const port = Number(value);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw portError(field);
  return port;
}
function validateDashboardPort(value, field) {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > 65535) {
    throw portError(field);
  }
  return value;
}
function configuredDashboardConfig(home) {
  const config = readConfig(home);
  if (config.dashboard === void 0) return {};
  if (!isRecord(config.dashboard)) throw new Error("dashboard must be an object in config.json");
  const dashboard = config.dashboard;
  const patch = {};
  if (dashboard.host !== void 0) {
    patch.host = validateDashboardHost(dashboard.host, "dashboard.host");
  }
  if (dashboard.port !== void 0) {
    patch.port = validateDashboardPort(dashboard.port, "dashboard.port");
  }
  if (dashboard.url !== void 0) {
    patch.url = validateDashboardUrl(dashboard.url, "dashboard.url");
  }
  return patch;
}
function resolveDashboardConfig(options = {}) {
  const home = options.home ?? os7.homedir();
  const env = options.env ?? process.env;
  const configured = configuredDashboardConfig(home);
  const hostRaw = env[DASHBOARD_HOST_ENV];
  const portRaw = env[DASHBOARD_PORT_ENV];
  const urlRaw = env[DASHBOARD_URL_ENV];
  const host = hostRaw !== void 0 ? validateDashboardHost(hostRaw, DASHBOARD_HOST_ENV) : configured.host ?? DEFAULT_DASHBOARD_HOST;
  const port = portRaw !== void 0 ? parseDashboardPort(portRaw, DASHBOARD_PORT_ENV) : configured.port ?? DEFAULT_DASHBOARD_PORT;
  const url = urlRaw !== void 0 ? validateDashboardUrl(urlRaw, DASHBOARD_URL_ENV) : configured.url;
  const result = { host, port };
  if (url !== void 0) result.url = url;
  return result;
}

// src/dashboard/server.ts
import crypto11 from "node:crypto";
import http2 from "node:http";

// src/dashboard/token.ts
import crypto10 from "node:crypto";
import fs10 from "node:fs";
import path9 from "node:path";
var TOKEN_PATTERN = /^[0-9a-f]{64}$/;
var DashboardTokenStore = class {
  constructor(tokenPath) {
    this.tokenPath = tokenPath;
  }
  tokenPath;
  /** Returns the current token, creating or rotating the file when missing or invalid. */
  ensure() {
    const existing = this.readExisting();
    if (existing) return existing;
    return this.rotate();
  }
  /** Generates a new random token and persists it with mode 0600. */
  rotate() {
    const token = crypto10.randomBytes(32).toString("hex");
    fs10.mkdirSync(path9.dirname(this.tokenPath), { recursive: true, mode: 448 });
    fs10.writeFileSync(this.tokenPath, `${token}
`, { mode: 384 });
    fs10.chmodSync(this.tokenPath, 384);
    return token;
  }
  readExisting() {
    try {
      const value = fs10.readFileSync(this.tokenPath, "utf8").trim();
      return TOKEN_PATTERN.test(value) ? value : void 0;
    } catch {
      return void 0;
    }
  }
};

// src/dashboard/server.ts
var DASHBOARD_HOST = "127.0.0.1";
var DASHBOARD_READ_METHODS = [
  "node_status",
  "get_profile",
  "inbox_get",
  "interview_list_pending",
  "search_list",
  "search_status",
  "get_feed_updates"
];
var DASHBOARD_ACTION_METHODS = ["interview_record_consent", "search_stop"];
var DASHBOARD_ALLOWED_METHODS = /* @__PURE__ */ new Set([
  ...DASHBOARD_READ_METHODS,
  ...DASHBOARD_ACTION_METHODS
]);
var MAX_BODY_BYTES = 64 * 1024;
var DashboardHttpError = class extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
    this.name = "DashboardHttpError";
  }
  status;
};
function sendJson(res, status, body) {
  if (res.headersSent) return;
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store"
  });
  res.end(JSON.stringify(body));
}
function sendHtml(res, status, html) {
  if (res.headersSent) return;
  res.writeHead(status, {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store"
  });
  res.end(html);
}
function errorMessage(error) {
  return error instanceof Error ? error.message : String(error);
}
function isDaemonUnavailable(error) {
  if (error instanceof DaemonUnavailableError) return true;
  if (error && typeof error === "object" && error.code === "DAEMON_UNAVAILABLE") {
    return true;
  }
  return error instanceof Error && /daemon unavailable/i.test(error.message);
}
function isAuthorized(req, tokenStore) {
  const header = req.headers.authorization;
  if (typeof header !== "string" || !header.startsWith("Bearer ")) return false;
  const provided = Buffer.from(header.slice("Bearer ".length).trim(), "utf8");
  const expected = Buffer.from(tokenStore.ensure(), "utf8");
  return provided.length === expected.length && crypto11.timingSafeEqual(provided, expected);
}
async function readJsonBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.byteLength;
    if (size > MAX_BODY_BYTES) throw new DashboardHttpError(413, "request body too large");
    chunks.push(buffer);
  }
  if (size === 0) return {};
  let parsed;
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new DashboardHttpError(400, "invalid JSON body");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new DashboardHttpError(400, "JSON body must be an object");
  }
  return parsed;
}
function parseSince(value) {
  if (value === null || value.trim() === "") return 0;
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) throw new DashboardHttpError(400, "since must be a number");
  return parsed;
}
var DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>P2P Talent Dashboard</title>
<link rel="icon" href="data:,">
<style>
  :root {
    --bg: #f4f6f9;
    --card: #ffffff;
    --border: #dbe1e8;
    --text: #1b2430;
    --muted: #5d6978;
    --accent: #2563eb;
    --danger: #b42318;
    --soft: #f8fafc;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
    background: var(--bg);
    color: var(--text);
  }
  header { background: #0f172a; color: #fff; padding: 20px 24px; }
  header h1 { margin: 0; font-size: 22px; }
  header p { margin: 6px 0 0; color: #cbd5e1; font-size: 14px; }
  header code { color: #e2e8f0; }
  main { max-width: 1120px; margin: 0 auto; padding: 22px; display: grid; gap: 16px; }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px 18px;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.05);
  }
  .card h2 { margin: 0 0 12px; font-size: 16px; }
  .auth { display: grid; gap: 8px; }
  .auth label { font-size: 13px; color: var(--muted); }
  .auth-row { display: flex; flex-wrap: wrap; gap: 8px; }
  input[type="password"] {
    flex: 1 1 320px;
    min-width: 0;
    padding: 9px 11px;
    border: 1px solid var(--border);
    border-radius: 7px;
    font: inherit;
  }
  button {
    padding: 9px 14px;
    border: 0;
    border-radius: 7px;
    background: var(--accent);
    color: #fff;
    font: inherit;
    font-weight: 600;
    cursor: pointer;
  }
  button:hover { filter: brightness(0.95); }
  button:disabled { opacity: 0.55; cursor: default; }
  button.secondary { background: #e8edf5; color: var(--text); }
  button.danger { background: var(--danger); }
  #error {
    display: none;
    margin-top: 4px;
    padding: 9px 11px;
    border: 1px solid #fecdca;
    border-radius: 7px;
    background: #fef3f2;
    color: var(--danger);
    font-size: 14px;
  }
  .summary {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 10px;
  }
  .summary-item {
    padding: 10px 12px;
    border: 1px solid #e2e8f0;
    border-radius: 7px;
    background: var(--soft);
    overflow-wrap: anywhere;
  }
  .summary-label {
    color: var(--muted);
    font-size: 11px;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }
  .summary-value { margin-top: 4px; font-size: 13px; }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
    gap: 16px;
  }
  .row {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    padding: 10px 0;
    border-top: 1px solid #eef2f7;
  }
  .row:first-child { border-top: 0; padding-top: 0; }
  .row-main { min-width: 0; overflow-wrap: anywhere; flex: 1; }
  .row-title { font-weight: 600; font-size: 14px; }
  .row-sub { color: var(--muted); font-size: 12px; margin-top: 3px; }
  .row-actions { display: flex; gap: 6px; flex-shrink: 0; }
  .empty { color: var(--muted); font-size: 14px; margin: 0; }
  .profile-summary { color: var(--muted); font-size: 13px; margin: 12px 0 0; }
  .files { margin-top: 14px; }
  .payload { margin-top: 8px; }
  pre {
    margin: 0;
    padding: 10px 12px;
    max-height: 260px;
    overflow: auto;
    border: 1px solid #e2e8f0;
    border-radius: 7px;
    background: var(--soft);
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .hidden { display: none !important; }
  @media (max-width: 700px) {
    header { padding: 16px; }
    main { padding: 14px; }
    .grid { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<header>
  <h1>P2P Talent Dashboard</h1>
  <p>Paste the bearer token from <code>~/.mcp-p2p-talent/dashboard.token</code> to view node data.</p>
</header>
<main>
  <section class="card">
    <form id="auth-form" class="auth" autocomplete="off">
      <label for="token">Dashboard token</label>
      <div class="auth-row">
        <input id="token" type="password" size="72" placeholder="dashboard token" autocomplete="off" spellcheck="false">
        <button id="load" type="submit">Load dashboard</button>
        <button id="clear" type="button" class="secondary">Clear</button>
      </div>
      <div id="error" role="alert"></div>
    </form>
  </section>
  <div id="dashboard-body" class="hidden">
    <section class="card">
      <h2>Node status</h2>
      <div id="status-summary" class="summary"></div>
    </section>
    <div class="grid">
      <section class="card">
        <h2>Profile</h2>
        <div id="profile"></div>
      </section>
      <section class="card">
        <h2>Inbox</h2>
        <div id="inbox"></div>
      </section>
      <section class="card">
        <h2>Pending consents</h2>
        <div id="interviews"></div>
      </section>
      <section class="card">
        <h2>Search</h2>
        <div id="searches"></div>
      </section>
      <section class="card">
        <h2>Feed</h2>
        <div id="feed"></div>
      </section>
    </div>
  </div>
</main>
<script>
(function () {
  var TOKEN_STORAGE_KEY = 'p2p-talent-dashboard-token';
  var tokenInput = document.getElementById('token');
  var authForm = document.getElementById('auth-form');
  var loadButton = document.getElementById('load');
  var clearButton = document.getElementById('clear');
  var errorBox = document.getElementById('error');
  var body = document.getElementById('dashboard-body');
  var summaryEl = document.getElementById('status-summary');
  var profileEl = document.getElementById('profile');
  var inboxEl = document.getElementById('inbox');
  var interviewsEl = document.getElementById('interviews');
  var searchesEl = document.getElementById('searches');
  var feedEl = document.getElementById('feed');

  function showError(message) {
    errorBox.textContent = message;
    errorBox.style.display = 'block';
  }
  function clearError() {
    errorBox.style.display = 'none';
    errorBox.textContent = '';
  }
  function readStoredToken() {
    try {
      return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || '';
    } catch (error) {
      return '';
    }
  }
  function storeToken(token) {
    try {
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    } catch (error) {}
  }
  function forgetStoredToken() {
    try {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    } catch (error) {}
  }
  function makeElement(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function shorten(value) {
    if (typeof value !== 'string') return '';
    return value.length > 18 ? value.slice(0, 12) + '...' + value.slice(-4) : value;
  }
  function formatTime(value) {
    if (typeof value !== 'number') return String(value);
    try { return new Date(value).toLocaleString(); } catch (error) { return String(value); }
  }
  function emptyState(text) {
    return makeElement('p', 'empty', text);
  }
  function api(path, options) {
    options = options || {};
    var headers = { Authorization: 'Bearer ' + tokenInput.value.trim() };
    if (options.body) headers['Content-Type'] = 'application/json';
    return fetch(path, {
      method: options.method || 'GET',
      headers: headers,
      cache: 'no-store',
      body: options.body
    }).then(function (response) {
      return response.text().then(function (text) {
        var data = null;
        if (text) {
          try { data = JSON.parse(text); } catch (error) { data = text; }
        }
        if (!response.ok) {
          var detail = '';
          if (data && typeof data === 'object') {
            detail = data.error ? String(data.error) : '';
            if (data.message) detail = (detail ? detail + ': ' : '') + String(data.message);
          } else if (typeof data === 'string') {
            detail = data;
          }
          var message;
          if (response.status === 401) {
            message = 'Invalid dashboard token. Paste the token from ~/.mcp-p2p-talent/dashboard.token.';
          } else if (response.status === 503) {
            message = 'Daemon unavailable: ' + (detail || ('HTTP ' + response.status));
          } else {
            message = detail || ('Request failed: HTTP ' + response.status);
          }
          var error = new Error(message);
          error.status = response.status;
          throw error;
        }
        return data;
      });
    });
  }
  function actionButton(label, className, handler) {
    var button = makeElement('button', className, label);
    button.type = 'button';
    button.addEventListener('click', function () {
      button.disabled = true;
      clearError();
      handler().then(function () {
        return loadAll();
      }).then(function () {
        button.disabled = false;
      }, function (error) {
        button.disabled = false;
        showError(error.message);
      });
    });
    return button;
  }
  function renderSummary(status) {
    summaryEl.innerHTML = '';
    var items = [
      ['Pubkey', status && status.pubkey ? status.pubkey : '-'],
      ['Version', status && status.version ? status.version : '-'],
      ['Premium', status && status.premium ? 'yes' : 'no'],
      ['Dashboard URL', status && status.dashboard_url ? status.dashboard_url : '-'],
      ['Topics', status && status.topics ? String(status.topics.length) : '0'],
      ['Peers', status && status.peers ? String(status.peers.length) : '0']
    ];
    items.forEach(function (item) {
      var block = makeElement('div', 'summary-item');
      block.appendChild(makeElement('div', 'summary-label', item[0]));
      block.appendChild(makeElement('div', 'summary-value', item[1]));
      summaryEl.appendChild(block);
    });
  }
  function renderProfile(profile) {
    profileEl.innerHTML = '';
    if (!profile || !profile.card) {
      profileEl.appendChild(emptyState('No published profile card yet.'));
    } else {
      var card = profile.card;
      var grid = makeElement('div', 'summary');
      var fields = [
        ['Name', card.profile.name],
        ['Role', card.profile.role_or_focus],
        ['Status', card.status],
        ['Tier', card.tier],
        ['Entity', card.entity_type],
        ['Skills', (card.profile.skills || []).join(', ')]
      ];
      fields.forEach(function (field) {
        var block = makeElement('div', 'summary-item');
        block.appendChild(makeElement('div', 'summary-label', field[0]));
        block.appendChild(makeElement('div', 'summary-value', field[1] || '-'));
        grid.appendChild(block);
      });
      profileEl.appendChild(grid);
      if (card.profile.summary) {
        profileEl.appendChild(makeElement('p', 'profile-summary', card.profile.summary));
      }
    }
    var files = profile && profile.files ? profile.files : [];
    var filesBlock = makeElement('div', 'files');
    filesBlock.appendChild(makeElement('div', 'summary-label', 'Portfolio files (' + files.length + ')'));
    if (!files.length) {
      filesBlock.appendChild(emptyState('No portfolio files.'));
    } else {
      files.forEach(function (file) {
        filesBlock.appendChild(
          makeElement('div', 'row-sub', file.path + ' (' + file.size + ' bytes)')
        );
      });
    }
    profileEl.appendChild(filesBlock);
  }
  function renderInbox(result) {
    inboxEl.innerHTML = '';
    var messages = result && result.messages ? result.messages : [];
    if (!messages.length) {
      inboxEl.appendChild(emptyState('No Inbox messages.'));
      return;
    }
    messages.forEach(function (message) {
      var row = makeElement('div', 'row');
      var main = makeElement('div', 'row-main');
      main.appendChild(
        makeElement(
          'div',
          'row-title',
          (message.type || 'message') + ' from ' + shorten(message.from_pubkey)
        )
      );
      main.appendChild(makeElement('div', 'row-sub', 'Received: ' + formatTime(message.received_at)));
      main.appendChild(makeElement('pre', 'payload', JSON.stringify(message.payload, null, 2)));
      row.appendChild(main);
      inboxEl.appendChild(row);
    });
  }
  function renderFeed(result) {
    feedEl.innerHTML = '';
    var updates = result && result.updates ? result.updates : [];
    if (!updates.length) {
      feedEl.appendChild(emptyState('No feed updates.'));
      return;
    }
    updates.forEach(function (update) {
      var row = makeElement('div', 'row');
      var main = makeElement('div', 'row-main');
      main.appendChild(makeElement('div', 'row-title', update.path));
      main.appendChild(
        makeElement(
          'div',
          'row-sub',
          formatTime(update.published_at) + ' - ' + shorten(update.pubkey)
        )
      );
      row.appendChild(main);
      feedEl.appendChild(row);
    });
  }
  function renderInterviews(result) {
    interviewsEl.innerHTML = '';
    var sessions = result && result.sessions ? result.sessions : [];
    if (!sessions.length) {
      interviewsEl.appendChild(emptyState('No pending interview consents.'));
      return;
    }
    sessions.forEach(function (session) {
      var row = makeElement('div', 'row');
      var main = makeElement('div', 'row-main');
      main.appendChild(makeElement('div', 'row-title', session.session_id));
      main.appendChild(
        makeElement(
          'div',
          'row-sub',
          'Peer: ' + shorten(session.peer_pubkey) + ' - state: ' + session.state
        )
      );
      row.appendChild(main);
      var actions = makeElement('div', 'row-actions');
      actions.appendChild(
        actionButton('Grant', '', function () {
          return api('/api/consent', {
            method: 'POST',
            body: JSON.stringify({ session_id: session.session_id, granted: true })
          });
        })
      );
      actions.appendChild(
        actionButton('Deny', 'danger', function () {
          return api('/api/consent', {
            method: 'POST',
            body: JSON.stringify({ session_id: session.session_id, granted: false })
          });
        })
      );
      row.appendChild(actions);
      interviewsEl.appendChild(row);
    });
  }
  function renderSearches(result) {
    searchesEl.innerHTML = '';
    var searches = result && result.searches ? result.searches : [];
    if (!searches.length) {
      searchesEl.appendChild(emptyState('No active searches.'));
      return;
    }
    searches.forEach(function (search) {
      var row = makeElement('div', 'row');
      var main = makeElement('div', 'row-main');
      main.appendChild(makeElement('div', 'row-title', search.search_id));
      main.appendChild(
        makeElement(
          'div',
          'row-sub',
          'Skills: ' + (search.skills || []).join(', ') +
            ' - entity: ' + (search.entity_type || 'any') +
            ' - demo: ' + (search.include_demo ? 'yes' : 'no')
        )
      );
      var details = makeElement('pre', 'payload search-details hidden', 'Loading details...');
      main.appendChild(details);
      row.appendChild(main);
      var actions = makeElement('div', 'row-actions');
      actions.appendChild(
        actionButton('Stop', 'danger', function () {
          return api('/api/search/stop', {
            method: 'POST',
            body: JSON.stringify({ search_id: search.search_id })
          });
        })
      );
      row.appendChild(actions);
      searchesEl.appendChild(row);
      api('/api/search/' + encodeURIComponent(search.search_id))
        .then(function (status) {
          details.textContent = JSON.stringify(status, null, 2);
          details.classList.remove('hidden');
        })
        .catch(function (error) {
          details.textContent = error.message;
          details.classList.remove('hidden');
        });
    });
  }
  function loadAll() {
    clearError();
    var token = tokenInput.value.trim();
    if (!token) {
      showError('Enter the dashboard token from ~/.mcp-p2p-talent/dashboard.token.');
      body.classList.add('hidden');
      return Promise.resolve();
    }
    loadButton.disabled = true;
    return Promise.all([
      api('/api/status'),
      api('/api/profile'),
      api('/api/inbox'),
      api('/api/feed'),
      api('/api/interviews'),
      api('/api/search')
    ]).then(function (results) {
      storeToken(token);
      renderSummary(results[0]);
      renderProfile(results[1]);
      renderInbox(results[2]);
      renderFeed(results[3]);
      renderInterviews(results[4]);
      renderSearches(results[5]);
      body.classList.remove('hidden');
    }).catch(function (error) {
      showError(error.message);
      if (error.status === 401) {
        forgetStoredToken();
        body.classList.add('hidden');
        tokenInput.focus();
      }
    }).then(function () {
      loadButton.disabled = false;
    }, function () {
      loadButton.disabled = false;
    });
  }
  authForm.addEventListener('submit', function (event) {
    event.preventDefault();
    loadAll();
  });
  clearButton.addEventListener('click', function () {
    tokenInput.value = '';
    forgetStoredToken();
    body.classList.add('hidden');
    clearError();
    tokenInput.focus();
  });
  var storedToken = readStoredToken();
  if (storedToken) {
    tokenInput.value = storedToken;
    loadAll();
  } else {
    tokenInput.focus();
  }
})();
</script>
</body>
</html>`;
async function handleRequest(req, res, tokenStore, invoke) {
  const method = req.method ?? "GET";
  const url = new URL(req.url ?? "/", "http://127.0.0.1");
  const pathname = url.pathname;
  if (method === "GET" && pathname === "/") {
    sendHtml(res, 200, DASHBOARD_HTML);
    return;
  }
  if (method === "GET" && pathname === "/favicon.ico") {
    if (!res.headersSent) {
      res.writeHead(204, { "cache-control": "no-store" });
      res.end();
    }
    return;
  }
  if (!isAuthorized(req, tokenStore)) {
    sendJson(res, 401, { error: "unauthorized" });
    return;
  }
  const respond = async (run) => {
    try {
      const data = await run();
      sendJson(res, 200, data);
    } catch (error) {
      if (isDaemonUnavailable(error)) {
        sendJson(res, 503, { error: "daemon unavailable", message: errorMessage(error) });
      } else if (error instanceof DashboardHttpError) {
        sendJson(res, error.status, { error: error.message });
      } else {
        sendJson(res, 500, { error: errorMessage(error) });
      }
    }
  };
  if (method === "GET") {
    if (pathname === "/api/status") {
      await respond(() => invoke("node_status"));
      return;
    }
    if (pathname === "/api/profile") {
      await respond(() => invoke("get_profile", {}));
      return;
    }
    if (pathname === "/api/inbox") {
      let since;
      try {
        since = parseSince(url.searchParams.get("since"));
      } catch (error) {
        sendJson(res, 400, { error: errorMessage(error) });
        return;
      }
      await respond(() => invoke("inbox_get", { since_timestamp: since }));
      return;
    }
    if (pathname === "/api/interviews") {
      await respond(() => invoke("interview_list_pending", {}));
      return;
    }
    if (pathname === "/api/search") {
      await respond(() => invoke("search_list"));
      return;
    }
    if (pathname.startsWith("/api/search/")) {
      const searchId = decodeURIComponent(pathname.slice("/api/search/".length));
      if (!searchId) {
        sendJson(res, 400, { error: "search_id is required" });
        return;
      }
      await respond(() => invoke("search_status", { search_id: searchId }));
      return;
    }
    if (pathname === "/api/feed") {
      let since;
      try {
        since = parseSince(url.searchParams.get("since"));
      } catch (error) {
        sendJson(res, 400, { error: errorMessage(error) });
        return;
      }
      await respond(() => invoke("get_feed_updates", { since_timestamp: since }));
      return;
    }
    sendJson(res, 404, { error: "not found" });
    return;
  }
  if (method === "POST") {
    if (pathname === "/api/consent") {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (error) {
        const status = error instanceof DashboardHttpError ? error.status : 400;
        sendJson(res, status, { error: errorMessage(error) });
        return;
      }
      const sessionId = body.session_id;
      const granted = body.granted;
      if (typeof sessionId !== "string" || sessionId.length === 0 || typeof granted !== "boolean") {
        sendJson(res, 400, { error: "session_id (string) and granted (boolean) are required" });
        return;
      }
      await respond(
        () => invoke("interview_record_consent", { session_id: sessionId, granted })
      );
      return;
    }
    if (pathname === "/api/search/stop") {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (error) {
        const status = error instanceof DashboardHttpError ? error.status : 400;
        sendJson(res, status, { error: errorMessage(error) });
        return;
      }
      const searchId = body.search_id;
      if (typeof searchId !== "string" || searchId.length === 0) {
        sendJson(res, 400, { error: "search_id (string) is required" });
        return;
      }
      await respond(() => invoke("search_stop", { search_id: searchId }));
      return;
    }
    sendJson(res, 404, { error: "not found" });
    return;
  }
  sendJson(res, 405, { error: "method not allowed" });
}
async function startDashboardServer(options) {
  const host = validateDashboardHost(options.host ?? DASHBOARD_HOST, "dashboard.host");
  const tokenStore = options.tokenStore ?? new DashboardTokenStore(dashboardTokenPath(options.home));
  tokenStore.ensure();
  const port = validateDashboardPort(options.port ?? 0, "dashboard.port");
  const invoke = async (method, params) => {
    if (!DASHBOARD_ALLOWED_METHODS.has(method)) {
      throw new DashboardHttpError(403, `method not allowed in the dashboard: ${method}`);
    }
    return await options.dispatch(method, params);
  };
  const server = http2.createServer((req, res) => {
    void handleRequest(req, res, tokenStore, invoke).catch((error) => {
      sendJson(res, 500, { error: errorMessage(error) });
    });
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.off("error", reject);
      resolve();
    });
  });
  const address = server.address();
  return {
    url: `http://${host}:${address.port}`,
    port: address.port,
    tokenPath: tokenStore.tokenPath,
    close: () => new Promise((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    })
  };
}

// src/daemon-config.ts
import os8 from "node:os";
function validateDaemonSocket(value, field) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`${field} must be a non-empty string`);
  }
  return value;
}
function configuredDaemonSocket(home) {
  const config = readConfig(home);
  if (config.daemon === void 0) return void 0;
  if (!isRecord(config.daemon)) throw new Error("daemon must be an object in config.json");
  if (config.daemon.socket === void 0) return void 0;
  return validateDaemonSocket(config.daemon.socket, "daemon.socket");
}
function resolveDaemonSocketPath(options = {}) {
  const home = options.home ?? os8.homedir();
  const env = options.env ?? process.env;
  const configured = configuredDaemonSocket(home);
  const override = env[DAEMON_SOCKET_ENV];
  if (override !== void 0) return validateDaemonSocket(override, DAEMON_SOCKET_ENV);
  return configured ?? daemonSocketPath(home);
}

// src/tools.ts
import { z as z4 } from "zod";
var hex64Schema = z4.string().regex(/^[0-9a-f]{64}$/);
var portfolioFileSchema = z4.object({
  path: z4.string().min(1),
  content: z4.string(),
  encoding: z4.enum(["utf8", "base64"]).optional(),
  published_at: z4.number().optional()
});
var rateInputSchema = z4.object({
  amount: z4.number().nonnegative(),
  currency: z4.string().min(1),
  unit: z4.enum(["hour", "project", "month"])
});
var profileDataSchema = z4.object({
  name: z4.string().min(1),
  role_or_focus: z4.string().min(1),
  summary: z4.string(),
  skills: z4.array(z4.string().min(1)).min(1),
  team_size: z4.number().int().nonnegative().optional(),
  rate: rateInputSchema.optional(),
  work_format: z4.array(z4.string().min(1)).optional(),
  entity_type: z4.enum(["individual", "organization"]).optional(),
  status: z4.enum(["available", "busy", "hiring"]).optional(),
  drive_key: hex64Schema.optional(),
  ttl_hours: z4.number().positive().optional(),
  updated_at: z4.number().int().nonnegative().optional(),
  version: z4.string().min(1).optional()
});
var TOOL_DEFINITIONS = [
  {
    name: "node_status",
    description: "Return node pubkey, subscribed topics, connected peers, version and Premium status.",
    shape: {}
  },
  {
    name: "get_profile",
    description: "Return the node's own published profile card and portfolio file list (optionally with file contents).",
    shape: { include_content: z4.boolean().optional() }
  },
  {
    name: "publish_card",
    description: "Build and sign the node profile card, store it in Hyperbee and announce it in skill topics.",
    shape: { profile_data: profileDataSchema }
  },
  {
    name: "sync_portfolio_drive",
    description: "Create or update portfolio files (avatar, experience, posts, showcase) in the encrypted public drive.",
    shape: { files: z4.array(portfolioFileSchema).min(1) }
  },
  {
    name: "search_start",
    description: "Join skill topics and start a continuous search session; returns search_id.",
    shape: {
      skills: z4.array(z4.string().min(1)).min(1),
      entity_type: z4.enum(["individual", "organization"]).optional(),
      include_demo: z4.boolean().optional()
    }
  },
  {
    name: "search_status",
    description: "Return funnel counters and new candidates for an active search.",
    shape: { search_id: z4.string().min(1) }
  },
  {
    name: "search_stop",
    description: "Stop a search session and leave its topics.",
    shape: { search_id: z4.string().min(1) }
  },
  {
    name: "fetch_portfolio",
    description: "Lazily fetch requested portfolio files from a target drive.",
    shape: { target_drive_key: hex64Schema, paths: z4.array(z4.string().min(1)).min(1) }
  },
  {
    name: "follow_peer",
    description: "Follow a verified author and replicate their posts and showcase in the background.",
    shape: { target_pubkey: hex64Schema, target_drive_key: hex64Schema }
  },
  {
    name: "unfollow_peer",
    description: "Stop following an author and syncing their publications.",
    shape: { target_pubkey: hex64Schema }
  },
  {
    name: "get_feed_updates",
    description: "Return publications from followed authors after since_timestamp (ms).",
    shape: { since_timestamp: z4.number() }
  },
  {
    name: "interview_open",
    description: "Open an asynchronous encrypted interview session with a target peer; returns session_id immediately.",
    shape: { target_pubkey: hex64Schema }
  },
  {
    name: "interview_send",
    description: "Send a message in an interview session.",
    shape: { session_id: z4.string().min(1), message: z4.string() }
  },
  {
    name: "interview_poll",
    description: "Poll an interview session for new replies and status.",
    shape: { session_id: z4.string().min(1) }
  },
  {
    name: "interview_record_consent",
    description: "Record the candidate owner consent decision (granted true or false) for a pending interview session owned by this node.",
    shape: { session_id: z4.string().min(1), granted: z4.boolean() }
  },
  {
    name: "inbox_get",
    description: "Read local Inbox messages received after since_timestamp (ms).",
    shape: { since_timestamp: z4.number() }
  },
  {
    name: "connect_blind_peer",
    description: "Connect to Blind Peers using a subscription token for 24/7 encrypted replication.",
    shape: { subscription_token: z4.string().min(1) }
  }
];
var TOOL_NAMES = TOOL_DEFINITIONS.map((tool) => tool.name);
function toolInputSchema(name) {
  const tool = TOOL_DEFINITIONS.find((definition) => definition.name === name);
  if (!tool) throw new Error(`unknown tool: ${name}`);
  return z4.object(tool.shape);
}

// src/daemon/status.ts
function buildNodeStatus(input) {
  return {
    pubkey: input.pubkey,
    topics: [...new Set(input.topics)].sort(),
    peers: [...new Set(input.peers)].sort(),
    version: input.version ?? VERSION,
    premium: input.premium,
    ...input.dashboardUrl ? { dashboard_url: input.dashboardUrl } : {}
  };
}

// src/daemon/daemon.ts
var Daemon = class {
  home;
  socketPath;
  version;
  explicitSocketPath;
  env;
  identity;
  db;
  masterKey;
  rpc;
  started = false;
  dashboardToken;
  dashboard;
  dashboardUrl;
  cardsCache;
  nonceStore;
  interviewService;
  trustedIssuerPubkeys = [];
  // Lazy network/runtime state.
  storagePromise;
  networkPromise;
  corestore;
  swarm;
  topicTransport;
  topicManager;
  searchFunnel;
  portfolioDrive;
  portfolioDriveKey;
  portfolioEncryptionKey;
  portfolioDiscovery;
  cardStore;
  profileCard;
  cardLeases = /* @__PURE__ */ new Map();
  blindSyncPromise;
  blindSyncDirty = false;
  blindSyncTimer;
  blindSyncFailures = 0;
  peers = /* @__PURE__ */ new Map();
  pendingCardRequests = /* @__PURE__ */ new Map();
  pendingDriveKeyRequests = /* @__PURE__ */ new Map();
  subscriptionService;
  demoRequested = false;
  constructor(options = {}) {
    this.home = options.home ?? os9.homedir();
    this.explicitSocketPath = options.socketPath;
    this.socketPath = options.socketPath ?? daemonSocketPath(this.home);
    this.version = options.version ?? VERSION;
    this.env = options.env ?? process.env;
  }
  async start() {
    if (this.started) return;
    const dashboardConfig = resolveDashboardConfig({ home: this.home, env: this.env });
    this.socketPath = this.explicitSocketPath ?? resolveDaemonSocketPath({ home: this.home, env: this.env });
    this.masterKey = resolveMasterKey(this.home, { create: true });
    this.identity = loadOrCreateIdentity(this.home);
    this.db = openDatabase(stateDbPath(this.home));
    if (migrateSensitiveData(this.db, this.masterKey) > 0) {
      this.db.exec("VACUUM");
    }
    this.cardsCache = new CardCache(this.db);
    this.nonceStore = new NonceStore(this.db);
    this.interviewService = new InterviewService({
      db: this.db,
      identity: {
        pubkey: this.identity.pubkey,
        publicKey: this.identity.publicKey,
        secretKey: this.identity.secretKey
      },
      nonceStore: this.nonceStore,
      sendEnvelope: (targetPubkey, envelope) => this.sendEnvelopeToPeer(targetPubkey, envelope),
      onEvent: (event) => this.emitEvent(event)
    });
    this.trustedIssuerPubkeys = this.loadTrustedIssuerPubkeys();
    const rpc = new RpcServer(this.socketPath);
    this.registerHandlers(rpc);
    try {
      await rpc.listen();
    } catch (error) {
      this.db.close();
      throw error;
    }
    this.rpc = rpc;
    this.started = true;
    this.dashboardToken = new DashboardTokenStore(dashboardTokenPath(this.home));
    this.dashboardToken.ensure();
    try {
      this.dashboard = await startDashboardServer({
        home: this.home,
        dispatch: (method, params) => rpc.invoke(method, params),
        tokenStore: this.dashboardToken,
        host: dashboardConfig.host,
        port: dashboardConfig.port
      });
      this.dashboardUrl = dashboardConfig.url ?? this.dashboard.url;
    } catch (error) {
      this.started = false;
      this.rpc = void 0;
      await rpc.close().catch(() => {
      });
      this.db.close();
      throw error;
    }
    const pidFile = daemonPidPath(this.home);
    try {
      fs11.mkdirSync(path10.dirname(pidFile), { recursive: true, mode: 448 });
      fs11.writeFileSync(pidFile, `${process.pid}
`, { mode: 384 });
    } catch {
    }
    const card = await this.getOwnCard();
    if (card) this.profileCard = card;
    const stored = parseStoredEntitlement(this.db, this.masterKey);
    if (stored && stored.blind_peers.length > 0) {
      void this.syncBlindPeerInbox().catch(() => {
      });
    }
    if (getMetaValue(this.db, "blind_sync_pending") === "1") {
      this.scheduleBlindPeerRetry();
    }
  }
  async stop() {
    if (!this.started) return;
    this.started = false;
    this.networkPromise = void 0;
    if (this.blindSyncTimer) {
      clearTimeout(this.blindSyncTimer);
      this.blindSyncTimer = void 0;
    }
    this.searchFunnel?.shutdown();
    this.searchFunnel = void 0;
    await this.subscriptionService?.close().catch(() => {
    });
    this.subscriptionService = void 0;
    for (const pending of this.pendingDriveKeyRequests.values()) {
      clearTimeout(pending.timer);
      pending.resolve(null);
    }
    this.pendingDriveKeyRequests.clear();
    for (const lease of this.cardLeases.values()) lease.release();
    this.cardLeases.clear();
    for (const pending of this.pendingCardRequests.values()) {
      clearTimeout(pending.timer);
      pending.resolve(null);
    }
    this.pendingCardRequests.clear();
    for (const peer of this.peers.values()) {
      try {
        peer.channel?.close();
      } catch {
      }
    }
    this.peers.clear();
    if (this.portfolioDiscovery) {
      try {
        await this.portfolioDiscovery.destroy();
      } catch {
      }
      this.portfolioDiscovery = void 0;
    }
    if (this.topicTransport) {
      await this.topicTransport.close().catch(() => {
      });
      this.topicTransport = void 0;
    }
    this.topicManager = void 0;
    if (this.swarm) {
      await this.swarm.destroy().catch(() => {
      });
      this.swarm = void 0;
    }
    if (this.cardStore) {
      await this.cardStore.close().catch(() => {
      });
      this.cardStore = void 0;
    }
    if (this.portfolioDrive) {
      await this.portfolioDrive.close().catch(() => {
      });
      this.portfolioDrive = void 0;
    }
    if (this.corestore) {
      await this.corestore.close().catch(() => {
      });
      this.corestore = void 0;
    }
    this.portfolioEncryptionKey = void 0;
    if (this.dashboard) {
      await this.dashboard.close().catch(() => {
      });
      this.dashboard = void 0;
    }
    this.dashboardUrl = void 0;
    await this.rpc?.close();
    this.rpc = void 0;
    try {
      fs11.rmSync(daemonPidPath(this.home), { force: true });
    } catch {
    }
    this.db.close();
  }
  nodeStatus() {
    return buildNodeStatus({
      pubkey: this.identity.pubkey,
      topics: this.topicManager?.topics() ?? [],
      peers: [...this.peers.keys()],
      version: this.version,
      premium: this.isPremium(),
      dashboardUrl: this.dashboardUrl
    });
  }
  isPremium() {
    const credential = this.getStoredPremiumCredential();
    if (!credential) return false;
    return verifyPremiumCredential(credential, {
      trustedIssuerPubkeys: this.trustedIssuerPubkeys,
      holderPubkey: this.identity.pubkey
    }).valid;
  }
  emitEvent(event) {
    this.rpc?.broadcast("event", event);
  }
  emitInboxStored(message) {
    this.emitEvent({
      type: "inbox_message",
      id: message.id,
      from_pubkey: message.from_pubkey
    });
  }
  loadTrustedIssuerPubkeys() {
    return trustedIssuerPubkeysFor(this.home);
  }
  getStoredPremiumCredential() {
    const raw = getMetaValue(this.db, "premium_credential", this.masterKey);
    if (!raw) return void 0;
    try {
      return JSON.parse(raw);
    } catch {
      return void 0;
    }
  }
  registerHandlers(rpc) {
    rpc.handle("node_status", () => this.nodeStatus());
    rpc.handle("get_profile", (params) => this.handleGetProfile(params));
    rpc.handle("search_start", (params) => this.handleSearchStart(params));
    rpc.handle("search_status", (params) => this.handleSearchStatus(params));
    rpc.handle("search_list", () => this.handleSearchList());
    rpc.handle("search_stop", (params) => this.handleSearchStop(params));
    rpc.handle("publish_card", (params) => this.handlePublishCard(params));
    rpc.handle("sync_portfolio_drive", (params) => this.handleSyncPortfolioDrive(params));
    rpc.handle("inbox_get", (params) => this.handleInboxGet(params));
    rpc.handle("inbox_send", (params) => this.handleInboxSend(params));
    rpc.handle("interview_open", (params) => this.handleInterviewOpen(params));
    rpc.handle("interview_send", (params) => this.handleInterviewSend(params));
    rpc.handle("interview_poll", (params) => this.handleInterviewPoll(params));
    rpc.handle("interview_record_consent", (params) => this.handleInterviewRecordConsent(params));
    rpc.handle("interview_list_pending", () => this.handleInterviewListPending());
    rpc.handle("connect_blind_peer", (params) => this.handleConnectBlindPeer(params));
    rpc.handle("fetch_portfolio", (params) => this.handleFetchPortfolio(params));
    rpc.handle("follow_peer", (params) => this.handleFollowPeer(params));
    rpc.handle("unfollow_peer", (params) => this.handleUnfollowPeer(params));
    rpc.handle("get_feed_updates", (params) => this.handleGetFeedUpdates(params));
  }
  async handleGetProfile(params) {
    const { include_content } = toolInputSchema(
      "get_profile"
    ).parse(params);
    await this.ensureStorage();
    const card = await this.getOwnCard();
    const files = [];
    if (this.portfolioDrive) {
      const paths = [];
      for await (const entry of this.portfolioDrive.list("/")) {
        if (typeof entry.key === "string") paths.push(entry.key);
      }
      paths.sort();
      for (const filePath of paths) {
        const entry = await this.portfolioDrive.entry(filePath);
        const metadata = entry?.value.metadata;
        const size = entry?.value.blob?.byteLength ?? 0;
        const item = {
          path: filePath,
          size,
          ...typeof metadata?.published_at === "number" ? { published_at: metadata.published_at } : {}
        };
        if (include_content === true) {
          const data = await this.portfolioDrive.get(filePath);
          if (data) {
            const encoded = encodeFetchedFile(filePath, data);
            item.content = encoded.content;
            item.encoding = encoded.encoding;
          }
        }
        files.push(item);
      }
    }
    return {
      pubkey: this.identity.pubkey,
      card: card ?? null,
      drive_key: this.portfolioDriveKey ?? null,
      files
    };
  }
  async handleFetchPortfolio(params) {
    const { target_drive_key, paths } = toolInputSchema("fetch_portfolio").parse(params);
    await this.ensureNetwork();
    const encryptionKey = target_drive_key === this.portfolioDriveKey && this.portfolioEncryptionKey ? this.portfolioEncryptionKey.toString("hex") : await this.ensureDriveKey(target_drive_key);
    if (!encryptionKey) {
      throw new Error("drive encryption key is not available; the author must be online and connected");
    }
    const driveKeyBuf = fromHex(target_drive_key);
    const discoveryKey = Hypercore2.discoveryKey(driveKeyBuf);
    const discovery = this.swarm.join(discoveryKey, { server: false, client: true });
    const drive = new Hyperdrive4(this.corestore.session(), driveKeyBuf, {
      encryptionKey: fromHex(encryptionKey)
    });
    try {
      await drive.ready();
      const files = await fetchPortfolioPaths(drive, paths, 15e3);
      return { files };
    } finally {
      await drive.close().catch(() => {
      });
      await Promise.resolve(discovery.destroy()).catch(() => {
      });
    }
  }
  async handleFollowPeer(params) {
    const { target_pubkey, target_drive_key } = toolInputSchema("follow_peer").parse(params);
    await this.ensureNetwork();
    const encryptionKey = await this.ensureDriveKey(target_drive_key);
    if (!encryptionKey) {
      throw new Error("drive encryption key is not available; the author must be online and connected");
    }
    return this.subscriptionService.followPeer(target_pubkey, target_drive_key, encryptionKey);
  }
  async handleUnfollowPeer(params) {
    const { target_pubkey } = toolInputSchema("unfollow_peer").parse(
      params
    );
    await this.ensureNetwork();
    const unfollowed = await this.subscriptionService.unfollowPeer(target_pubkey);
    return { pubkey: target_pubkey, unfollowed };
  }
  async handleGetFeedUpdates(params) {
    const { since_timestamp } = toolInputSchema(
      "get_feed_updates"
    ).parse(params);
    return { updates: getFeedUpdates(this.db, since_timestamp) };
  }
  async handleConnectBlindPeer(params) {
    const { subscription_token } = toolInputSchema(
      "connect_blind_peer"
    ).parse(params);
    const stored = parseStoredEntitlement(this.db, this.masterKey);
    if (!stored) throw new Error(`Premium credential required: run "${APP_NAME} login" first`);
    const verification = verifyPremiumCredential(stored.premium_credential, {
      trustedIssuerPubkeys: this.trustedIssuerPubkeys,
      holderPubkey: this.identity.pubkey
    });
    if (!verification.valid) {
      throw new Error(`Premium credential is not valid: ${verification.reason}`);
    }
    const billingUrl = billingUrlFor(this.home);
    const blindPeers = await requestBlindPeersFromBilling({
      billingUrl,
      subscriptionToken: subscription_token,
      holderPubkey: this.identity.pubkey
    });
    setMetaValue(this.db, "blind_peers", JSON.stringify(blindPeers));
    await this.ensureNetwork();
    const holder = {
      pubkey: this.identity.pubkey,
      publicKey: this.identity.publicKey,
      secretKey: this.identity.secretKey
    };
    const card = await this.getOwnCard();
    const uploads = [];
    for (const url of blindPeers) {
      uploads.push(
        await connectBlindPeer({
          url,
          holder,
          credential: verification.credential,
          card,
          portfolio: this.portfolioDrive && this.portfolioEncryptionKey && this.portfolioDriveKey ? {
            drive: this.portfolioDrive,
            encryptionKey: this.portfolioEncryptionKey,
            driveKey: this.portfolioDriveKey
          } : void 0
        })
      );
    }
    const inbox = await syncAllBlindPeerInboxes({
      blindPeers,
      holder,
      credential: verification.credential,
      db: this.db,
      nonceStore: this.nonceStore,
      onStored: (message) => this.emitInboxStored(message)
    });
    deleteMetaValue(this.db, "blind_sync_pending");
    this.blindSyncFailures = 0;
    return { blind_peers: blindPeers, uploads, inbox_received: inbox.received };
  }
  scheduleBlindPeerRetry() {
    if (this.blindSyncTimer) return;
    const delay = Math.min(6e4, 5e3 * 2 ** Math.min(this.blindSyncFailures, 4));
    this.blindSyncFailures += 1;
    this.blindSyncTimer = setTimeout(() => {
      this.blindSyncTimer = void 0;
      void this.triggerBlindPeerSync().catch(() => {
      });
    }, delay);
    this.blindSyncTimer.unref?.();
  }
  triggerBlindPeerSync() {
    this.blindSyncDirty = true;
    if (!this.blindSyncPromise) {
      this.blindSyncPromise = (async () => {
        let result = null;
        while (this.blindSyncDirty) {
          this.blindSyncDirty = false;
          result = await this.syncBlindPeersIfConfigured();
        }
        return result;
      })().finally(() => {
        this.blindSyncPromise = void 0;
      });
    }
    return this.blindSyncPromise;
  }
  async syncBlindPeersIfConfigured() {
    const stored = parseStoredEntitlement(this.db, this.masterKey);
    if (!stored || stored.blind_peers.length === 0) return null;
    const verification = verifyPremiumCredential(stored.premium_credential, {
      trustedIssuerPubkeys: this.trustedIssuerPubkeys,
      holderPubkey: this.identity.pubkey
    });
    if (!verification.valid) return null;
    let card;
    let portfolio;
    try {
      await this.ensureNetwork();
      card = await this.getOwnCard();
      if (this.portfolioDrive && this.portfolioEncryptionKey && this.portfolioDriveKey) {
        portfolio = {
          drive: this.portfolioDrive,
          encryptionKey: this.portfolioEncryptionKey,
          driveKey: this.portfolioDriveKey
        };
      }
    } catch (error) {
      setMetaValue(this.db, "blind_sync_pending", "1");
      this.scheduleBlindPeerRetry();
      return {
        synced_urls: [],
        errors: [error instanceof Error ? error.message : String(error)]
      };
    }
    const holder = {
      pubkey: this.identity.pubkey,
      publicKey: this.identity.publicKey,
      secretKey: this.identity.secretKey
    };
    const synced = [];
    const errors = [];
    for (const url of stored.blind_peers) {
      try {
        await connectBlindPeer({
          url,
          holder,
          credential: verification.credential,
          card,
          portfolio
        });
        synced.push(url);
      } catch (error) {
        errors.push(`${url}: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    if (errors.length > 0) {
      setMetaValue(this.db, "blind_sync_pending", "1");
      this.scheduleBlindPeerRetry();
    } else {
      deleteMetaValue(this.db, "blind_sync_pending");
      this.blindSyncFailures = 0;
    }
    return { synced_urls: synced, errors };
  }
  async syncBlindPeerInbox() {
    const stored = parseStoredEntitlement(this.db, this.masterKey);
    if (!stored || stored.blind_peers.length === 0) return { received: 0, errors: 0 };
    const verification = verifyPremiumCredential(stored.premium_credential, {
      trustedIssuerPubkeys: this.trustedIssuerPubkeys,
      holderPubkey: this.identity.pubkey
    });
    if (!verification.valid) return { received: 0, errors: 0 };
    return syncAllBlindPeerInboxes({
      blindPeers: stored.blind_peers,
      holder: {
        pubkey: this.identity.pubkey,
        publicKey: this.identity.publicKey,
        secretKey: this.identity.secretKey
      },
      credential: verification.credential,
      db: this.db,
      nonceStore: this.nonceStore,
      onStored: (message) => this.emitInboxStored(message)
    });
  }
  async handleInboxGet(params) {
    const { since_timestamp } = toolInputSchema("inbox_get").parse(
      params
    );
    return { messages: getInboxMessages(this.db, since_timestamp) };
  }
  async handleInboxSend(params) {
    const input = params;
    if (typeof input?.target_pubkey !== "string" || !/^[0-9a-f]{64}$/.test(input.target_pubkey)) {
      throw new Error("target_pubkey must be a 64-char hex public key");
    }
    const payload = input.payload && typeof input.payload === "object" && !Array.isArray(input.payload) ? input.payload : {};
    const type = typeof input.type === "string" && input.type.length > 0 ? input.type : "message";
    const envelope = createInboxEnvelope({
      recipientPubkey: input.target_pubkey,
      payload: { ...payload, type },
      sender: { pubkey: this.identity.pubkey, secretKey: this.identity.secretKey }
    });
    this.sendEnvelopeToPeer(input.target_pubkey, envelope);
    return { delivered: true, envelope };
  }
  async handleInterviewOpen(params) {
    const { target_pubkey } = toolInputSchema("interview_open").parse(
      params
    );
    return this.interviewService.openInterview(target_pubkey);
  }
  async handleInterviewSend(params) {
    const { session_id, message } = toolInputSchema(
      "interview_send"
    ).parse(params);
    return this.interviewService.sendMessage(session_id, message);
  }
  async handleInterviewPoll(params) {
    const { session_id } = toolInputSchema("interview_poll").parse(params);
    return this.interviewService.poll(session_id);
  }
  async handleInterviewRecordConsent(params) {
    const input = params;
    if (typeof input?.session_id !== "string" || typeof input.granted !== "boolean") {
      throw new Error("session_id and granted are required");
    }
    return this.interviewService.recordOwnerConsent(input.session_id, input.granted);
  }
  handleInterviewListPending() {
    return { sessions: this.interviewService.listPendingConsent() };
  }
  async handleSearchStart(params) {
    const input = toolInputSchema("search_start").parse(params);
    await this.ensureNetwork();
    const session = this.searchFunnel.start(input);
    if (input.include_demo === true) this.demoRequested = true;
    this.broadcastCardRequest(this.demoRequested);
    return session;
  }
  activeSkills() {
    return this.searchFunnel?.activeSkills() ?? [];
  }
  broadcastCardRequest(includeDemo) {
    const skills = this.activeSkills();
    for (const peer of this.peers.values()) {
      this.sendAppMessage(peer, {
        type: "card_request",
        request_id: crypto12.randomUUID(),
        include_demo: includeDemo,
        skills
      });
    }
  }
  async handleSearchStatus(params) {
    const { search_id } = toolInputSchema("search_status").parse(params);
    if (!this.searchFunnel) throw new Error(`search is not active: ${search_id}`);
    return this.searchFunnel.status(search_id);
  }
  handleSearchList() {
    return { searches: listActiveSearches(this.db) };
  }
  async handleSearchStop(params) {
    const { search_id } = toolInputSchema("search_stop").parse(params);
    await this.ensureNetwork();
    return this.searchFunnel.stop(search_id);
  }
  async handleSyncPortfolioDrive(params) {
    const { files } = toolInputSchema(
      "sync_portfolio_drive"
    ).parse(params);
    await this.ensureNetwork();
    const result = await syncPortfolioDrive(
      { drive: this.portfolioDrive, driveKey: this.portfolioDriveKey },
      files
    );
    this.announcePortfolioDrive();
    const blindSync = await this.triggerBlindPeerSync();
    return blindSync ? { ...result, blind_peer_sync: blindSync } : result;
  }
  async handlePublishCard(params) {
    const { profile_data } = toolInputSchema(
      "publish_card"
    ).parse(params);
    await this.ensureNetwork();
    const driveKey = profile_data.drive_key ?? this.portfolioDriveKey;
    let tier = "free";
    let premiumCredential;
    const stored = this.getStoredPremiumCredential();
    if (stored) {
      const verified = verifyPremiumCredential(stored, {
        trustedIssuerPubkeys: this.trustedIssuerPubkeys,
        holderPubkey: this.identity.pubkey
      });
      if (verified.valid) {
        tier = "premium_annual";
        premiumCredential = verified.credential;
      }
    }
    const previous = await this.getOwnCard();
    const nowSeconds = Math.floor(Date.now() / 1e3);
    const updatedAt = Math.max(
      profile_data.updated_at ?? nowSeconds,
      (previous?.updated_at ?? 0) + 1
    );
    const input = {
      drive_key: driveKey,
      entity_type: profile_data.entity_type ?? "individual",
      tier,
      status: profile_data.status ?? "available",
      ttl_hours: profile_data.ttl_hours,
      updated_at: updatedAt,
      revision: (previous?.revision ?? 0) + 1,
      version: profile_data.version,
      premium_credential: premiumCredential,
      profile: {
        name: profile_data.name,
        role_or_focus: profile_data.role_or_focus,
        summary: profile_data.summary,
        skills: profile_data.skills,
        team_size: profile_data.team_size ?? 0,
        rate: profile_data.rate ?? { amount: 0, currency: "USD", unit: "hour" },
        work_format: profile_data.work_format ?? ["remote"]
      }
    };
    const card = buildSignedCard(input, {
      pubkey: this.identity.pubkey,
      secretKey: this.identity.secretKey
    });
    const store = await this.ensureCardStore();
    await store.putCard(card);
    this.profileCard = card;
    const skills = new Set(card.profile.skills);
    for (const [tag, lease] of this.cardLeases) {
      if (!skills.has(tag)) {
        lease.release();
        this.cardLeases.delete(tag);
      }
    }
    const topics = [];
    for (const tag of skills) {
      const topic = skillTopic(tag);
      if (!this.cardLeases.has(tag)) {
        this.cardLeases.set(tag, this.topicManager.join(topic, { announce: true, lookup: true }));
      }
      topics.push(topic.toString("hex"));
    }
    this.announcePortfolioDrive();
    for (const peer of this.peers.values()) {
      this.sendAppMessage(peer, { type: "cards", own_card: card });
    }
    const blindSync = await this.triggerBlindPeerSync();
    return {
      pubkey: this.identity.pubkey,
      drive_key: driveKey,
      card,
      topics,
      ...blindSync ? { blind_peer_sync: blindSync } : {}
    };
  }
  announcePortfolioDrive() {
    if (this.portfolioDiscovery || !this.swarm || !this.portfolioDrive) return;
    this.portfolioDiscovery = this.swarm.join(this.portfolioDrive.discoveryKey, {
      server: true,
      client: true
    });
  }
  ensureStorage() {
    if (!this.storagePromise) {
      this.storagePromise = this.setupStorage().catch((error) => {
        this.storagePromise = void 0;
        throw error;
      });
    }
    return this.storagePromise;
  }
  async setupStorage() {
    fs11.mkdirSync(publicDriveDir(this.home), { recursive: true, mode: 448 });
    const store = new Corestore4(publicDriveDir(this.home));
    await store.ready();
    this.corestore = store;
    const encryptionKey = loadOrCreatePortfolioEncryptionKey(this.home);
    this.portfolioEncryptionKey = encryptionKey;
    const drive = new Hyperdrive4(store.session(), { encryptionKey });
    await drive.ready();
    this.portfolioDrive = drive;
    this.portfolioDriveKey = drive.key.toString("hex");
  }
  ensureNetwork() {
    if (!this.networkPromise) {
      this.networkPromise = this.setupNetwork().catch((error) => {
        this.networkPromise = void 0;
        throw error;
      });
    }
    return this.networkPromise;
  }
  async setupNetwork() {
    const configured = loadBootstrapNodes(this.home);
    const reachable = await resolveBootstrapOrder(
      configured,
      (node) => probeBootstrapNode(node)
    );
    const bootstrap = (reachable.length > 0 ? reachable : configured).map(({ host, port }) => ({
      host,
      port
    }));
    await this.ensureStorage();
    const store = this.corestore;
    const swarm = new Hyperswarm({
      keyPair: { publicKey: this.identity.publicKey, secretKey: this.identity.secretKey },
      bootstrap
    });
    this.swarm = swarm;
    swarm.on("connection", (connection, info) => {
      this.onSwarmConnection(connection, info);
    });
    const transport = new SwarmTopicTransport(swarm);
    this.topicTransport = transport;
    const topics = new TopicManager(transport);
    this.topicManager = topics;
    this.searchFunnel = new SearchFunnel({
      db: this.db,
      topics,
      cards: this.cardsCache,
      trustedIssuerPubkeys: this.trustedIssuerPubkeys,
      revalidateCard: (pubkey) => this.requestCardFromPeer(pubkey),
      onEvent: (event) => this.emitEvent(event)
    });
    this.searchFunnel.resumeActive();
    this.subscriptionService = new SubscriptionService({
      db: this.db,
      masterKey: this.masterKey,
      store,
      transport: new SwarmFollowTransport(swarm, { replicateConnections: false }),
      trustedIssuerPubkeys: this.trustedIssuerPubkeys,
      onEvent: (event) => this.emitEvent(event)
    });
    void this.subscriptionService.resumeFollows().catch(() => {
    });
  }
  async ensureDriveKey(driveKey, timeoutMs = 8e3) {
    const cached = getMetaValue(this.db, `drive_key:${driveKey}`, this.masterKey);
    if (cached && /^[0-9a-f]{64}$/.test(cached)) return cached;
    if (this.peers.size === 0) return null;
    return new Promise((resolve) => {
      const requestId = crypto12.randomUUID();
      const timer = setTimeout(() => {
        this.pendingDriveKeyRequests.delete(requestId);
        resolve(null);
      }, timeoutMs);
      timer.unref?.();
      this.pendingDriveKeyRequests.set(requestId, { driveKey, resolve, timer });
      let sent = false;
      for (const peer of this.peers.values()) {
        if (this.sendAppMessage(peer, {
          type: "drive_key_request",
          request_id: requestId,
          drive_key: driveKey
        })) {
          sent = true;
        }
      }
      if (!sent) {
        clearTimeout(timer);
        this.pendingDriveKeyRequests.delete(requestId);
        resolve(null);
      }
    });
  }
  async ensureCardStore() {
    if (!this.cardStore) this.cardStore = await openCardStore(this.home);
    return this.cardStore;
  }
  async getOwnCard() {
    if (this.profileCard) return this.profileCard;
    try {
      const store = await this.ensureCardStore();
      this.profileCard = await store.getCard();
    } catch {
      this.profileCard = void 0;
    }
    return this.profileCard;
  }
  onSwarmConnection(connection, info) {
    const pubkey = info.publicKey.toString("hex");
    try {
      this.corestore?.replicate(connection);
    } catch {
    }
    const peer = { pubkey, connection, opened: false };
    try {
      const mux = Protomux.from(connection);
      const channel = mux.createChannel({
        protocol: APP_PROTOCOL,
        onopen: () => {
          peer.opened = true;
          this.sendAppMessage(peer, {
            type: "card_request",
            request_id: crypto12.randomUUID(),
            include_demo: this.demoRequested,
            skills: this.activeSkills()
          });
        },
        onclose: () => {
          peer.opened = false;
        }
      });
      if (!channel) return;
      peer.channel = channel;
      peer.message = channel.addMessage({
        encoding: c.string,
        onmessage: (raw) => {
          void this.handleAppMessage(pubkey, String(raw)).catch(() => {
          });
        }
      });
      channel.open();
    } catch {
      return;
    }
    this.peers.set(pubkey, peer);
    connection.once("close", () => {
      if (this.peers.get(pubkey) === peer) this.peers.delete(pubkey);
      peer.opened = false;
    });
  }
  sendAppMessage(peer, payload) {
    if (!peer || !peer.opened || !peer.message) return false;
    try {
      peer.message.send(JSON.stringify(payload));
      return true;
    } catch {
      return false;
    }
  }
  async handleAppMessage(pubkey, raw) {
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== "object") return;
    const message = parsed;
    const peer = this.peers.get(pubkey);
    if (message.type === "card_request") {
      const card = await this.getOwnCard();
      this.sendAppMessage(peer, {
        type: "cards",
        request_id: message.request_id,
        own_card: card
      });
      return;
    }
    if (message.type === "cards") {
      if (typeof message.request_id === "string") {
        const pending = this.pendingCardRequests.get(message.request_id);
        if (pending && pending.pubkey === pubkey) {
          this.pendingCardRequests.delete(message.request_id);
          clearTimeout(pending.timer);
          let card = null;
          if (message.own_card !== void 0) {
            const verified = verifyCard(message.own_card, {
              expectedPubkey: pubkey,
              trustedIssuerPubkeys: this.trustedIssuerPubkeys
            });
            if (verified.valid) card = verified.card;
          }
          pending.resolve(card);
        }
      }
      if (message.own_card !== void 0) this.ingestRemoteCard(pubkey, message.own_card, true);
      if (Array.isArray(message.hosted_cards)) {
        for (const card of message.hosted_cards) this.ingestRemoteCard(pubkey, card, false);
      }
      return;
    }
    if (message.type === "drive_key_request") {
      if (typeof message.drive_key === "string" && message.drive_key === this.portfolioDriveKey && this.portfolioEncryptionKey && typeof message.request_id === "string") {
        const payload = shareDriveEncryptionKey(this.portfolioEncryptionKey, pubkey);
        this.sendAppMessage(peer, {
          type: "drive_key_response",
          request_id: message.request_id,
          drive_key: message.drive_key,
          payload
        });
      }
      return;
    }
    if (message.type === "drive_key_response") {
      if (typeof message.request_id === "string" && typeof message.drive_key === "string" && typeof message.payload === "string") {
        const pending = this.pendingDriveKeyRequests.get(message.request_id);
        if (pending && pending.driveKey === message.drive_key) {
          this.pendingDriveKeyRequests.delete(message.request_id);
          clearTimeout(pending.timer);
          const accepted = acceptSharedDriveEncryptionKey(message.payload, {
            publicKey: this.identity.publicKey,
            secretKey: this.identity.secretKey
          });
          if (accepted) {
            setMetaValue(this.db, `drive_key:${pending.driveKey}`, accepted, this.masterKey);
          }
          pending.resolve(accepted);
        }
      }
      return;
    }
    if (message.type === "envelope") {
      const verified = verifyIncomingEnvelope(message.envelope, {
        nonceStore: this.nonceStore
      });
      if (!verified.valid) return;
      const envelope = verified.envelope;
      if (envelope.type === INBOX_ENVELOPE_TYPE) {
        storeInboxEnvelope(envelope, {
          recipient: {
            publicKey: this.identity.publicKey,
            secretKey: this.identity.secretKey
          },
          db: this.db,
          onStored: (message2) => this.emitInboxStored(message2)
        });
        return;
      }
      if (envelope.type.startsWith("interview_")) {
        this.interviewService?.receiveVerifiedEnvelope(envelope);
      }
    }
  }
  sendEnvelopeToPeer(targetPubkey, envelope) {
    const direct = this.peers.get(targetPubkey);
    if (direct?.opened && this.sendAppMessage(direct, { type: "envelope", envelope })) return;
    let delivered = false;
    for (const peer of this.peers.values()) {
      if (peer.pubkey === targetPubkey) continue;
      if (this.sendAppMessage(peer, { type: "envelope", envelope })) delivered = true;
    }
    if (!delivered) throw new Error(`peer not connected: ${targetPubkey}`);
  }
  ingestRemoteCard(remotePubkey, raw, bindToSocket) {
    const expectedPubkey = bindToSocket ? remotePubkey : void 0;
    const verified = verifyCard(raw, {
      expectedPubkey,
      trustedIssuerPubkeys: this.trustedIssuerPubkeys
    });
    if (!verified.valid) return;
    if (!bindToSocket && verified.card.tier === "free") return;
    this.searchFunnel?.ingestCard(raw, { expectedPubkey });
  }
  requestCardFromPeer(pubkey) {
    const peer = this.peers.get(pubkey);
    if (!peer || !peer.opened) return Promise.resolve(null);
    return new Promise((resolve) => {
      const requestId = crypto12.randomUUID();
      const timer = setTimeout(() => {
        this.pendingCardRequests.delete(requestId);
        resolve(null);
      }, 5e3);
      timer.unref?.();
      this.pendingCardRequests.set(requestId, { pubkey, resolve, timer });
      const sent = this.sendAppMessage(peer, { type: "card_request", request_id: requestId });
      if (!sent) {
        clearTimeout(timer);
        this.pendingCardRequests.delete(requestId);
        resolve(null);
      }
    });
  }
};

// src/daemon/lifecycle.ts
async function startDaemon(options = {}) {
  const daemon = new Daemon(options);
  await daemon.start();
  return { daemon, stop: () => daemon.stop() };
}
export {
  ANNOUNCE_REFRESH_MS,
  APP_NAME,
  APP_PROTOCOL,
  BACKUP_AAD,
  BACKUP_FILENAME,
  BACKUP_FORMAT,
  BACKUP_PASSPHRASE_ENV,
  BILLING_URL_ENV,
  CARD_VERSION,
  CLOCK_SKEW_SECONDS,
  CONTACT_REFUSAL_TEXT,
  CardCache,
  DAEMON_SOCKET_ENV,
  DASHBOARD_HOST_ENV,
  DASHBOARD_PORT_ENV,
  DASHBOARD_URL_ENV,
  DATA_DIR_NAME,
  DEFAULT_BILLING_URL,
  DEFAULT_TTL_HOURS,
  DEMO_FIXED_TAGS,
  DHT_PORT,
  DISABLE_AUTO_WRAPPER_ENV,
  Daemon,
  DaemonUnavailableError,
  ENVELOPE_CLOCK_SKEW_SECONDS,
  ENVELOPE_TTL_SECONDS,
  ENVELOPE_VERSION,
  IMPORT_TEMP_PREFIX,
  INBOX_ENVELOPE_TYPE,
  ISSUER_PUBKEYS_ENV,
  InterviewService,
  KEYRING_LABEL,
  KEYRING_SERVICE,
  KEYS_BACKUP_AAD,
  KEYS_BACKUP_FILENAME,
  KEYS_BACKUP_FORMAT,
  KeystoreAuthError,
  KeystoreLockedError,
  LAUNCHD_LABEL,
  LAUNCHD_PLIST_NAME,
  LOGIN_TOKEN_ENV,
  MASTER_KEY_AAD,
  MASTER_KEY_BYTES,
  MAX_CARD_BYTES,
  MCP_ARGS_ENV,
  MCP_COMMAND_ENV,
  MCP_ENV_ENV,
  MIN_CARD_BYTES,
  NETWORK_PREFIX,
  NonceStore,
  PASSPHRASE_ENV,
  PIPE_NAME,
  PORTFOLIO_LAYOUT,
  PREMIUM_SCORE_BONUS,
  PREMIUM_TIER,
  PREMIUM_VALIDITY_SECONDS,
  PRE_IMPORT_BACKUP_PREFIX,
  PROJECT_BOOTSTRAP_NODES,
  PUBLIC_BOOTSTRAP_NODES,
  RpcClient,
  RpcError,
  RpcServer,
  SCHEMA_VERSION,
  SUBSCRIPTION_KEY_AAD,
  SYSTEMD_CREDENTIAL_NAME,
  SYSTEMD_UNIT_NAME,
  SearchFunnel,
  SkillDictionary,
  SubscriptionService,
  SwarmFollowTransport,
  SwarmTopicTransport,
  TIER_RANK,
  TIER_TAG_LIMITS,
  TopicManager,
  VERSION,
  WINDOWS_AUTOSTART_SCRIPT,
  WINDOWS_TASK_NAME,
  acceptSharedDriveEncryptionKey,
  addBootstrapNode,
  assertCardSize,
  billingUrlFor,
  buildSignedCard,
  canonicalJson,
  cardBeeDir,
  cardRevision,
  cardSchema,
  cardSigningPayload,
  cardSizeBytes,
  clearRuntimeMasterKey,
  compareCardVersion,
  configPath,
  connectBlindPeer,
  containsContactDetails,
  createEnvelope,
  createInboxEnvelope,
  createPremiumCredential,
  createRegistryAnnouncement,
  credentialPayload,
  daemonPidPath,
  daemonSocketPath,
  dashboardTokenPath,
  decodePortfolioFileContent,
  decryptPortfolioSnapshot,
  decryptString,
  defaultBootstrapNodes,
  defaultOpenBrowser,
  deleteMetaValue,
  ed25519PublicKeyToCurve25519,
  ed25519SecretKeyToCurve25519,
  encodeFetchedFile,
  encryptPortfolioSnapshot,
  encryptString,
  encryptSubscriptionEncryptionKey,
  entityTypeSchema,
  envelopeSchema,
  envelopeSigningPayload,
  exchangeLoginToken,
  exportBackup,
  exportKeys,
  fetchPortfolioPaths,
  fromHex,
  generateSigningKeypair,
  getFeedUpdates,
  getInboxMessages,
  getMetaValue,
  guardContactDisclosure,
  identityFilePath,
  importBackup,
  isEncryptedString,
  isKeystoreAuthError,
  isKeystoreLockedError,
  isKnownDemoTag,
  isSensitiveMetaKey,
  keysDir,
  keystorePath,
  listActiveSearches,
  loadBootstrapNodes,
  loadOrCreateIdentity,
  loadOrCreatePortfolioEncryptionKey,
  loadPassphraseWrapper,
  loadSkillDictionary,
  loginNode,
  loginWithBrowser,
  loginWithToken,
  mcpP2pTalentDataDir,
  metaSecretAad,
  migrate,
  migrateSensitiveData,
  normalizePortfolioPath,
  normalizeTag,
  normalizeTags,
  openCardStore,
  openDatabase,
  openInboxPayload,
  openKeysBackup,
  openPortfolioDrive,
  openRemoteDrive,
  openSealedBox,
  openWithMasterKey,
  openWithPassphrase,
  parseStoredEntitlement,
  passphraseWrapperPath,
  portfolioKeyFilePath,
  premiumCredentialSchema,
  probeBootstrapNode,
  profileSchema,
  provisionMasterKey,
  publicDriveDir,
  randomMasterKey,
  rateSchema,
  readKeystoreEntry,
  readPortfolioManifest,
  readRuntimeMasterKey,
  readSubscriptionEncryptionKey,
  receiveInboxEnvelope,
  recordFeedItem,
  registryTopic,
  registryTopicHex,
  requestBlindPeersFromBilling,
  resolveBootstrapOrder,
  resolveMasterKey,
  resolveMasterKeyInfo,
  runtimeMasterKeyPath,
  saveBootstrapNodes,
  scoreCard,
  sealBox,
  sealWithMasterKey,
  sealWithPassphrase,
  setMetaValue,
  shareDriveEncryptionKey,
  signBytes,
  signCanonical,
  skillTopic,
  skillTopicHex,
  startDaemon,
  stateDbPath,
  statusSchema,
  storeEntitlement,
  storeInboxEnvelope,
  storePassphraseWrapper,
  syncAllBlindPeerInboxes,
  syncBlindPeerInbox,
  syncPortfolioDrive,
  systemWrapperPath,
  tierSchema,
  toHex,
  trustedIssuerPubkeysFor,
  validateLoginEntitlement,
  validateMasterKey,
  validatePortfolioPath,
  validateTagLimits,
  verifyBytes,
  verifyCanonical,
  verifyCard,
  verifyEnvelope,
  verifyIncomingEnvelope,
  verifyPremiumCredential,
  verifyRegistryAnnouncement,
  wipeKey,
  writeKeystoreEntry,
  writeRuntimeMasterKey
};
