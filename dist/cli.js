#!/usr/bin/env node
import { createRequire as __createRequire } from 'node:module';
const require = __createRequire(import.meta.url);

// src/cli.ts
import { Command } from "commander";
import os13 from "node:os";
import path10 from "node:path";
import { fileURLToPath } from "node:url";

// src/backup.ts
import crypto2 from "node:crypto";
import fs2 from "node:fs";
import path3 from "node:path";

// src/keystore.ts
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os2 from "node:os";
import path2 from "node:path";
import sodium from "sodium-native";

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

// src/paths.ts
import os from "node:os";
import path from "node:path";
function mcpP2pTalentDataDir(home = os.homedir()) {
  return path.join(home, DATA_DIR_NAME);
}
function keysDir(home = os.homedir()) {
  return path.join(mcpP2pTalentDataDir(home), "keys");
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
function daemonSocketPath(home = os.homedir()) {
  if (process.platform === "win32") return PIPE_NAME;
  return path.join(mcpP2pTalentDataDir(home), "daemon.sock");
}

// src/keystore.ts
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
    fs.chmodSync(target, mode);
  } catch {
  }
}
function ensureKeysDir(home) {
  const dir = keysDir(home);
  fs.mkdirSync(dir, { recursive: true, mode: 448 });
  chmodSafe(dir, 448);
  return dir;
}
function writeFileAtomic(target, content) {
  const dir = path2.dirname(target);
  fs.mkdirSync(dir, { recursive: true, mode: 448 });
  const tmp = path2.join(dir, `.${path2.basename(target)}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`);
  try {
    fs.writeFileSync(tmp, content, { mode: 384 });
    chmodSafe(tmp, 384);
    fs.renameSync(tmp, target);
  } catch (error) {
    try {
      fs.rmSync(tmp, { force: true });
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
  sodium.randombytes_buf(key);
  return key;
}
function sealWithMasterKey(key, plaintext, aad) {
  const nonce = Buffer.alloc(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  sodium.randombytes_buf(nonce);
  const message = Buffer.from(plaintext);
  const ciphertext = Buffer.alloc(message.length + sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES);
  sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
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
    if (nonce.length !== sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) throw new Error("bad nonce");
    if (ciphertext.length < sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES) throw new Error("bad ciphertext");
    const plaintext = Buffer.alloc(ciphertext.length - sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES);
    sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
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
function derivePassphraseKey(passphrase, salt, opslimit, memlimit) {
  const key = Buffer.alloc(32);
  sodium.crypto_pwhash(
    key,
    Buffer.from(passphrase, "utf8"),
    salt,
    opslimit,
    memlimit,
    sodium.crypto_pwhash_ALG_ARGON2ID13
  );
  return key;
}
function sealWithPassphrase(passphrase, plaintext, aad) {
  if (passphrase.length === 0) throw new Error("passphrase must not be empty");
  const salt = Buffer.alloc(sodium.crypto_pwhash_SALTBYTES);
  sodium.randombytes_buf(salt);
  const testMode = process.env.VITEST === "true" || process.env.NODE_ENV === "test";
  const opslimit = testMode ? sodium.crypto_pwhash_OPSLIMIT_MIN : sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE;
  const memlimit = testMode ? sodium.crypto_pwhash_MEMLIMIT_MIN : sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE;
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
  if (salt.length !== sodium.crypto_pwhash_SALTBYTES) throw new KeystoreAuthError("invalid salt");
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
  return path2.join(keysDir(home), KEYSTORE_FILE);
}
function readKeystore(home) {
  const file = keystorePath(home);
  if (!fs.existsSync(file)) return { version: 2, entries: {} };
  const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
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
  return path2.join(keysDir(home), SYSTEM_WRAPPER_FILE);
}
function passphraseWrapperPath(home) {
  return path2.join(keysDir(home), PASSPHRASE_WRAPPER_FILE);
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
  const tmp = `${target}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    const result = spawnSync(
      "systemd-creds",
      ["encrypt", "--user", `--name=${SYSTEMD_CREDENTIAL_NAME}`, "-", tmp],
      { input: key.toString("hex"), timeout: 5e3 }
    );
    if (result.status !== 0 || !fs.existsSync(tmp)) throw new Error("systemd-creds encrypt failed");
    chmodSafe(tmp, 384);
    fs.renameSync(tmp, target);
    chmodSafe(target, 384);
    return true;
  } catch {
    try {
      fs.rmSync(tmp, { force: true });
    } catch {
    }
    return false;
  }
}
function loadSystemdWrapper(home) {
  const file = systemWrapperPath(home);
  if (process.platform === "win32" || !fs.existsSync(file)) return null;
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
  const hash = crypto.createHash("sha256").update(path2.resolve(home)).digest("hex").slice(0, 12);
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
  if (!fs.existsSync(file)) throw new KeystoreLockedError("keystore passphrase wrapper not found");
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw new KeystoreAuthError("keystore: invalid passphrase wrapper");
  }
  const key = openWithPassphrase(passphrase, parsed, MASTER_KEY_AAD);
  if (key.length !== MASTER_KEY_BYTES) throw new KeystoreAuthError("keystore: invalid master key");
  return key;
}
function runtimeBaseDir() {
  if (process.env.XDG_RUNTIME_DIR) {
    return path2.join(process.env.XDG_RUNTIME_DIR, APP_NAME);
  }
  let uid = "user";
  try {
    uid = String(os2.userInfo().uid);
  } catch {
  }
  return path2.join(os2.tmpdir(), `${APP_NAME}-${uid}`);
}
function runtimeMasterKeyPath(home) {
  const hash = crypto.createHash("sha256").update(path2.resolve(home)).digest("hex").slice(0, 16);
  return path2.join(runtimeBaseDir(), `master-${hash}.key`);
}
function writeRuntimeMasterKey(home, key) {
  const target = runtimeMasterKeyPath(home);
  fs.mkdirSync(path2.dirname(target), { recursive: true, mode: 448 });
  writeFileAtomic(target, `${key.toString("hex")}
`);
}
function readRuntimeMasterKey(home) {
  const file = runtimeMasterKeyPath(home);
  try {
    return parseMasterKeyHex(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}
function clearRuntimeMasterKey(home) {
  try {
    fs.rmSync(runtimeMasterKeyPath(home), { force: true });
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
  if (fs.existsSync(passphraseWrapperPath(home))) {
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

// src/backup.ts
var EXCLUDED_ROOT_FILES = /* @__PURE__ */ new Set(["daemon.sock", "daemon.pid"]);
function chmodSafe2(target, mode) {
  try {
    fs2.chmodSync(target, mode);
  } catch {
  }
}
function collectFiles(root) {
  const files = {};
  const walk = (dir, prefix) => {
    if (!fs2.existsSync(dir)) return;
    for (const entry of fs2.readdirSync(dir, { withFileTypes: true })) {
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (!prefix && EXCLUDED_ROOT_FILES.has(entry.name)) continue;
      const full = path3.join(dir, entry.name);
      const stat = fs2.lstatSync(full);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        walk(full, relative);
        continue;
      }
      if (!stat.isFile()) continue;
      files[relative] = {
        encoding: "base64",
        data: fs2.readFileSync(full).toString("base64"),
        mode: stat.mode & 511
      };
    }
  };
  walk(root, "");
  return files;
}
function writeFileAtomic2(target, content) {
  const dir = path3.dirname(target);
  fs2.mkdirSync(dir, { recursive: true, mode: 448 });
  const tmp = path3.join(dir, `.${path3.basename(target)}.${process.pid}.${crypto2.randomBytes(4).toString("hex")}.tmp`);
  try {
    fs2.writeFileSync(tmp, content, { mode: 384 });
    chmodSafe2(tmp, 384);
    fs2.renameSync(tmp, target);
  } catch (error) {
    try {
      fs2.rmSync(tmp, { force: true });
    } catch {
    }
    throw error;
  }
  chmodSafe2(target, 384);
}
function exportBackup(home, outputPath, passphrase) {
  if (passphrase.length === 0) throw new Error("backup passphrase must not be empty");
  const dataDir = mcpP2pTalentDataDir(home);
  if (!fs2.existsSync(dataDir)) throw new Error(`node data directory not found: ${dataDir}`);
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
  const resolved = path3.resolve(outputPath);
  const content = `${JSON.stringify(backup)}
`;
  writeFileAtomic2(resolved, content);
  return { outputPath: resolved, files: Object.keys(files).sort(), bytes: Buffer.byteLength(content) };
}
function validateRelativePath(relative) {
  if (typeof relative !== "string" || relative.length === 0 || relative.includes("\0") || relative.includes("\\") || relative.startsWith("/") || path3.posix.isAbsolute(relative)) {
    throw new Error(`invalid backup path: ${String(relative)}`);
  }
  const segments = relative.split("/");
  if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) {
    throw new Error(`invalid backup path: ${relative}`);
  }
  return segments.join("/");
}
function importBackup(home, inputPath, passphrase) {
  const parsed = JSON.parse(fs2.readFileSync(inputPath, "utf8"));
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
  const tempDir = path3.join(home, `${IMPORT_TEMP_PREFIX}${crypto2.randomBytes(6).toString("hex")}`);
  fs2.mkdirSync(tempDir, { recursive: true, mode: 448 });
  chmodSafe2(tempDir, 448);
  try {
    for (const [relative, entry] of entries) {
      const target = path3.join(tempDir, ...relative.split("/"));
      fs2.mkdirSync(path3.dirname(target), { recursive: true, mode: 448 });
      fs2.writeFileSync(target, Buffer.from(entry.data, "base64"), { mode: entry.mode & 511 });
      chmodSafe2(target, entry.mode & 511);
    }
  } catch (error) {
    fs2.rmSync(tempDir, { recursive: true, force: true });
    throw error;
  }
  let previousBackupPath = null;
  if (fs2.existsSync(dataDir)) {
    previousBackupPath = path3.join(
      home,
      `${PRE_IMPORT_BACKUP_PREFIX}${(/* @__PURE__ */ new Date()).toISOString().replace(/[:.]/g, "-")}`
    );
    fs2.renameSync(dataDir, previousBackupPath);
  }
  try {
    fs2.renameSync(tempDir, dataDir);
  } catch (error) {
    if (previousBackupPath && fs2.existsSync(previousBackupPath)) {
      fs2.renameSync(previousBackupPath, dataDir);
    }
    fs2.rmSync(tempDir, { recursive: true, force: true });
    throw error;
  }
  const via = provisionMasterKey(home, masterKey, passphrase);
  return {
    restoredFiles: entries.map(([relative]) => relative).sort(),
    previousBackupPath,
    masterKeyVia: via
  };
}

// src/install/autostart.ts
import { spawnSync as spawnSync2 } from "node:child_process";
import fs3 from "node:fs";
import path4 from "node:path";
function xmlEscape(value) {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function autostartPath(home, platform = process.platform) {
  if (platform === "darwin") {
    return path4.join(home, "Library", "LaunchAgents", LAUNCHD_PLIST_NAME);
  }
  if (platform === "win32") {
    return path4.join(mcpP2pTalentDataDir(home), "autostart", WINDOWS_AUTOSTART_SCRIPT);
  }
  return path4.join(home, ".config", "systemd", "user", SYSTEMD_UNIT_NAME);
}
function systemdUnit(nodePath, daemonEntry) {
  return `[Unit]
Description=MCP P2P Talent daemon
After=network-online.target

[Service]
Type=simple
ExecStart="${nodePath}" "${daemonEntry}"
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`;
}
function launchdPlist(nodePath, daemonEntry) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${xmlEscape(nodePath)}</string>
    <string>${xmlEscape(daemonEntry)}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
`;
}
function windowsAutostartScript(nodePath, daemonEntry) {
  return `@echo off\r
"${nodePath}" "${daemonEntry}"\r
`;
}
function runQuiet(command, args, home, timeout = 2e3) {
  try {
    const result = spawnSync2(command, args, {
      env: {
        ...process.env,
        HOME: home,
        XDG_CONFIG_HOME: path4.join(home, ".config"),
        XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR ?? path4.join(home, "run")
      },
      stdio: "ignore",
      timeout
    });
    return result.status === 0;
  } catch {
    return false;
  }
}
async function installAutostart(home, daemonEntry, options = {}) {
  const platform = options.platform ?? process.platform;
  const nodePath = process.execPath;
  const target = autostartPath(home, platform);
  fs3.mkdirSync(path4.dirname(target), { recursive: true });
  let content;
  if (platform === "darwin") content = launchdPlist(nodePath, daemonEntry);
  else if (platform === "win32") content = windowsAutostartScript(nodePath, daemonEntry);
  else content = systemdUnit(nodePath, daemonEntry);
  fs3.writeFileSync(target, content, platform === "win32" ? void 0 : { mode: 420 });
  let activated = false;
  if (options.activate !== false) {
    if (platform === "darwin") {
      activated = runQuiet("launchctl", ["load", "-w", target], home);
    } else if (platform === "win32") {
      activated = runQuiet(
        "schtasks",
        ["/Create", "/TN", WINDOWS_TASK_NAME, "/TR", `"${nodePath}" "${daemonEntry}"`, "/SC", "ONLOGON", "/F"],
        home
      );
    } else {
      const reload = runQuiet("systemctl", ["--user", "daemon-reload"], home);
      const enable = runQuiet("systemctl", ["--user", "enable", SYSTEMD_UNIT_NAME], home);
      activated = reload && enable;
    }
  }
  return { path: target, platform, activated };
}
function startAutostartService(home, platform = process.platform) {
  if (platform === "darwin" || platform === "win32") return false;
  return runQuiet("systemctl", ["--user", "start", SYSTEMD_UNIT_NAME], home);
}
function isManagedByAutostart(pid) {
  if (process.platform === "darwin" || process.platform === "win32") return false;
  try {
    return fs3.readFileSync(`/proc/${pid}/cgroup`, "utf8").includes(SYSTEMD_UNIT_NAME);
  } catch {
    return false;
  }
}
async function removeAutostart(home, options = {}) {
  const platform = options.platform ?? process.platform;
  const target = autostartPath(home, platform);
  let removed = false;
  if (fs3.existsSync(target)) {
    fs3.rmSync(target, { force: true });
    removed = true;
  }
  if (platform === "darwin") {
    runQuiet("launchctl", ["unload", "-w", target], home);
  } else if (platform === "win32") {
    runQuiet("schtasks", ["/Delete", "/TN", WINDOWS_TASK_NAME, "/F"], home);
  } else {
    runQuiet("systemctl", ["--user", "disable", SYSTEMD_UNIT_NAME], home);
    runQuiet("systemctl", ["--user", "daemon-reload"], home);
  }
  return { removed, path: target };
}

// src/install/daemon-control.ts
import { spawn } from "node:child_process";
import fs5 from "node:fs";
import os6 from "node:os";

// src/daemon-config.ts
import os5 from "node:os";

// src/config.ts
import fs4 from "node:fs";
import os3 from "node:os";
function readConfig(home = os3.homedir()) {
  const file = configPath(home);
  if (!fs4.existsSync(file)) return {};
  try {
    const parsed = JSON.parse(fs4.readFileSync(file, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}
function writeConfig(home, config) {
  const dir = mcpP2pTalentDataDir(home);
  fs4.mkdirSync(dir, { recursive: true, mode: 448 });
  const file = configPath(home);
  fs4.writeFileSync(file, `${JSON.stringify(config, null, 2)}
`, { mode: 384 });
  try {
    fs4.chmodSync(file, 384);
  } catch {
  }
}

// src/mcp-config.ts
import os4 from "node:os";
import path5 from "node:path";
function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function validateMcpCommand(value, field) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`${field} must be a non-empty string`);
  }
  return value;
}
function validateMcpArgs(value, field) {
  if (!Array.isArray(value)) throw new Error(`${field} must be an array of strings`);
  const args = [];
  for (const item of value) {
    if (typeof item !== "string") throw new Error(`${field} must be an array of strings`);
    args.push(item);
  }
  return args;
}
function validateMcpEnv(value, field) {
  if (!isRecord(value)) throw new Error(`${field} must be an object with string values`);
  const entries = [];
  for (const [key, item] of Object.entries(value)) {
    if (typeof item !== "string") {
      throw new Error(`${field} must be an object with string values`);
    }
    entries.push([key, item]);
  }
  return Object.fromEntries(entries);
}
function validateMcpParams(patch) {
  const result = {};
  if (patch.command !== void 0) {
    result.command = validateMcpCommand(patch.command, "mcp.command");
  }
  if (patch.args !== void 0) {
    result.args = validateMcpArgs(patch.args, "mcp.args");
  }
  if (patch.env !== void 0) {
    result.env = validateMcpEnv(patch.env, "mcp.env");
  }
  return result;
}
function parseMcpInstallFlags(flags) {
  const patch = {};
  if (flags.mcpCommand !== void 0) {
    patch.command = validateMcpCommand(flags.mcpCommand, "--mcp-command");
  }
  if (flags.mcpArg !== void 0) {
    patch.args = validateMcpArgs(flags.mcpArg, "--mcp-arg");
  }
  if (flags.mcpEnv !== void 0) {
    const entries = [];
    for (const pair of flags.mcpEnv) {
      const index = pair.indexOf("=");
      if (index === -1) throw new Error("--mcp-env must be KEY=VALUE");
      const key = pair.slice(0, index);
      if (key.trim() === "") throw new Error("--mcp-env requires a non-empty KEY");
      entries.push([key, pair.slice(index + 1)]);
    }
    patch.env = Object.fromEntries(entries);
  }
  return patch;
}
function saveMcpParams(home, patch) {
  const validated = validateMcpParams(patch);
  if (validated.command === void 0 && validated.args === void 0 && validated.env === void 0) {
    return;
  }
  const config = readConfig(home);
  let existing = {};
  if (config.mcp !== void 0) {
    if (!isRecord(config.mcp)) throw new Error("mcp must be an object in config.json");
    existing = config.mcp;
  }
  const mcp = { ...existing };
  if (validated.command !== void 0) mcp.command = validated.command;
  if (validated.args !== void 0) mcp.args = validated.args;
  if (validated.env !== void 0) mcp.env = validated.env;
  config.mcp = mcp;
  writeConfig(home, config);
}
function parseJsonOverride(value, name) {
  try {
    return JSON.parse(value);
  } catch {
    throw new Error(`${name} is not valid JSON`);
  }
}
function configuredMcpParams(home) {
  const config = readConfig(home);
  if (config.mcp === void 0) return {};
  if (!isRecord(config.mcp)) throw new Error("mcp must be an object in config.json");
  const mcp = config.mcp;
  const params = {};
  if (mcp.command !== void 0) {
    params.command = validateMcpCommand(mcp.command, "mcp.command");
  }
  if (mcp.args !== void 0) {
    params.args = validateMcpArgs(mcp.args, "mcp.args");
  }
  if (mcp.env !== void 0) {
    params.env = validateMcpEnv(mcp.env, "mcp.env");
  }
  return params;
}
function defaultMcpServerEntry(distDir2) {
  return {
    command: process.execPath,
    args: [path5.join(distDir2, "p2p-talent-bridge.js")]
  };
}
function resolveMcpServerEntry(options) {
  const home = options.home ?? os4.homedir();
  const env = options.env ?? process.env;
  const configured = configuredMcpParams(home);
  const commandOverride = env[MCP_COMMAND_ENV];
  const argsOverride = env[MCP_ARGS_ENV];
  const envOverride = env[MCP_ENV_ENV];
  const defaults = defaultMcpServerEntry(options.distDir);
  const command = commandOverride !== void 0 ? validateMcpCommand(commandOverride, MCP_COMMAND_ENV) : configured.command ?? defaults.command;
  const args = argsOverride !== void 0 ? validateMcpArgs(parseJsonOverride(argsOverride, MCP_ARGS_ENV), MCP_ARGS_ENV) : configured.args ?? defaults.args;
  const envMap = envOverride !== void 0 ? validateMcpEnv(parseJsonOverride(envOverride, MCP_ENV_ENV), MCP_ENV_ENV) : configured.env;
  const entry = { command, args };
  if (envMap && Object.keys(envMap).length > 0) entry.env = envMap;
  return entry;
}

// src/daemon-config.ts
function validateDaemonSocket(value, field) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`${field} must be a non-empty string`);
  }
  return value;
}
function validateDaemonConfig(patch) {
  const result = {};
  if (patch.socket !== void 0) {
    result.socket = validateDaemonSocket(patch.socket, "daemon.socket");
  }
  return result;
}
function parseDaemonSocketFlag(value) {
  return validateDaemonSocket(value, "--daemon-socket");
}
function saveDaemonSocket(home, socket) {
  const validated = validateDaemonSocket(socket, "daemon.socket");
  const config = readConfig(home);
  let existing = {};
  if (config.daemon !== void 0) {
    if (!isRecord(config.daemon)) throw new Error("daemon must be an object in config.json");
    existing = config.daemon;
  }
  config.daemon = { ...existing, socket: validated };
  writeConfig(home, config);
}
function configuredDaemonSocket(home) {
  const config = readConfig(home);
  if (config.daemon === void 0) return void 0;
  if (!isRecord(config.daemon)) throw new Error("daemon must be an object in config.json");
  if (config.daemon.socket === void 0) return void 0;
  return validateDaemonSocket(config.daemon.socket, "daemon.socket");
}
function resolveDaemonSocketPath(options = {}) {
  const home = options.home ?? os5.homedir();
  const env = options.env ?? process.env;
  const configured = configuredDaemonSocket(home);
  const override = env[DAEMON_SOCKET_ENV];
  if (override !== void 0) return validateDaemonSocket(override, DAEMON_SOCKET_ENV);
  return configured ?? daemonSocketPath(home);
}

// src/ipc/rpc.ts
import net from "node:net";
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

// src/install/daemon-control.ts
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
function readDaemonPid(home = os6.homedir()) {
  try {
    const raw = fs5.readFileSync(daemonPidPath(home), "utf8").trim();
    const pid = Number.parseInt(raw, 10);
    return Number.isFinite(pid) && pid > 0 ? pid : null;
  } catch {
    return null;
  }
}
function isProcessAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === "EPERM";
  }
}
async function isDaemonRunning(home = os6.homedir()) {
  const socketPath = resolveDaemonSocketPath({ home });
  try {
    await new RpcClient(socketPath, 1e3).call("node_status");
    return true;
  } catch {
    return false;
  }
}
async function waitForDaemon(home = os6.homedir(), timeoutMs = 1e4) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await isDaemonRunning(home)) return;
    await sleep(100);
  }
  throw new Error("daemon did not become ready before timeout");
}
function startDaemonDetached(home, daemonEntry) {
  const child = spawn(process.execPath, [daemonEntry], {
    detached: true,
    stdio: "ignore",
    env: { ...process.env, HOME: home, USERPROFILE: home }
  });
  child.unref();
  return child.pid ?? 0;
}
async function stopDaemon(home = os6.homedir(), timeoutMs = 5e3) {
  const pid = readDaemonPid(home);
  if (pid !== null && isProcessAlive(pid)) {
    try {
      process.kill(pid, "SIGTERM");
    } catch {
    }
    const deadline2 = Date.now() + timeoutMs;
    while (Date.now() < deadline2 && isProcessAlive(pid)) await sleep(50);
    if (isProcessAlive(pid)) {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
      }
      const killDeadline = Date.now() + 2e3;
      while (Date.now() < killDeadline && isProcessAlive(pid)) await sleep(50);
    }
  }
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!await isDaemonRunning(home)) return pid !== null;
    await sleep(50);
  }
  return false;
}

// src/install/install.ts
import fs7 from "node:fs";
import os8 from "node:os";
import path7 from "node:path";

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
function saveBootstrapNodes(home, nodes) {
  const config = readConfig(home);
  config.bootstrap = nodes.map((node) => ({
    host: node.host,
    port: node.port,
    ...node.fallback ? { fallback: true } : {}
  }));
  writeConfig(home, config);
}

// src/dashboard-config.ts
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
function validateDashboardConfig(patch) {
  const result = {};
  if (patch.host !== void 0) {
    result.host = validateDashboardHost(patch.host, "dashboard.host");
  }
  if (patch.port !== void 0) {
    result.port = validateDashboardPort(patch.port, "dashboard.port");
  }
  if (patch.url !== void 0) {
    result.url = validateDashboardUrl(patch.url, "dashboard.url");
  }
  return result;
}
function parseDashboardInstallFlags(flags) {
  const patch = {};
  if (flags.dashboardHost !== void 0) {
    patch.host = validateDashboardHost(flags.dashboardHost, "--dashboard-host");
  }
  if (flags.dashboardPort !== void 0) {
    patch.port = parseDashboardPort(flags.dashboardPort, "--dashboard-port");
  }
  if (flags.dashboardUrl !== void 0) {
    patch.url = validateDashboardUrl(flags.dashboardUrl, "--dashboard-url");
  }
  return patch;
}
function saveDashboardConfig(home, patch) {
  const validated = validateDashboardConfig(patch);
  if (validated.host === void 0 && validated.port === void 0 && validated.url === void 0) {
    return;
  }
  const config = readConfig(home);
  let existing = {};
  if (config.dashboard !== void 0) {
    if (!isRecord(config.dashboard)) throw new Error("dashboard must be an object in config.json");
    existing = config.dashboard;
  }
  const dashboard = { ...existing };
  if (validated.host !== void 0) dashboard.host = validated.host;
  if (validated.port !== void 0) dashboard.port = validated.port;
  if (validated.url !== void 0) dashboard.url = validated.url;
  config.dashboard = dashboard;
  writeConfig(home, config);
}

// src/keys.ts
import fs6 from "node:fs";
import os7 from "node:os";
import path6 from "node:path";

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
import sodium2 from "sodium-native";
function generateSigningKeypair(seed) {
  const publicKey = Buffer.alloc(sodium2.crypto_sign_PUBLICKEYBYTES);
  const secretKey = Buffer.alloc(sodium2.crypto_sign_SECRETKEYBYTES);
  if (seed) sodium2.crypto_sign_seed_keypair(publicKey, secretKey, seed);
  else sodium2.crypto_sign_keypair(publicKey, secretKey);
  return { publicKey, secretKey };
}
function verifyBytes(message, signature, publicKey) {
  if (signature.length !== sodium2.crypto_sign_BYTES) return false;
  if (publicKey.length !== sodium2.crypto_sign_PUBLICKEYBYTES) return false;
  try {
    return sodium2.crypto_sign_verify_detached(signature, message, publicKey);
  } catch {
    return false;
  }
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

// src/keys.ts
var KEY_FILE = "identity.json";
var PORTFOLIO_KEY_FILE = "portfolio-drive.json";
var BACKUP_AAD2 = KEYS_BACKUP_AAD;
function chmodSafe3(target, mode) {
  try {
    fs6.chmodSync(target, mode);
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
function identityFilePath(home = os7.homedir()) {
  return path6.join(keysDir(home), KEY_FILE);
}
function loadOrCreateIdentity(home = os7.homedir()) {
  const dir = keysDir(home);
  fs6.mkdirSync(dir, { recursive: true, mode: 448 });
  chmodSafe3(dir, 448);
  const masterKey = resolveMasterKey(home, { create: true });
  const stored = readKeystoreEntry(home, "identity", masterKey);
  if (stored) {
    return parseKeyFile(stored.toString("utf8"));
  }
  const legacyFile = identityFilePath(home);
  if (fs6.existsSync(legacyFile)) {
    chmodSafe3(legacyFile, 384);
    const identity2 = parseKeyFile(fs6.readFileSync(legacyFile, "utf8"));
    writeKeystoreEntry(home, "identity", Buffer.from(serializeIdentity(identity2), "utf8"), masterKey);
    fs6.rmSync(legacyFile, { force: true });
    return identity2;
  }
  const keypair = generateSigningKeypair();
  const identity = { ...keypair, pubkey: toHex(keypair.publicKey) };
  writeKeystoreEntry(home, "identity", Buffer.from(serializeIdentity(identity), "utf8"), masterKey);
  return identity;
}
function readLegacyPortfolioKey(home) {
  const file = path6.join(keysDir(home), PORTFOLIO_KEY_FILE);
  if (!fs6.existsSync(file)) return null;
  const parsed = JSON.parse(fs6.readFileSync(file, "utf8"));
  if (typeof parsed.encryptionKey !== "string" || !/^[0-9a-f]{64}$/i.test(parsed.encryptionKey)) {
    throw new Error(`invalid portfolio key file: ${file}`);
  }
  return { encryptionKey: parsed.encryptionKey };
}
function exportKeys(home, outputPath, passphrase) {
  if (!fs6.existsSync(identityFilePath(home)) && !fs6.existsSync(path6.join(keysDir(home), "keystore.json"))) {
    throw new Error(
      `no node key found in ${keysDir(home)}; start the daemon or run "${APP_NAME} install" first`
    );
  }
  const masterKey = resolveMasterKey(home, { create: false });
  const storedIdentity = readKeystoreEntry(home, "identity", masterKey);
  const identity = storedIdentity ? parseKeyFile(storedIdentity.toString("utf8")) : fs6.existsSync(identityFilePath(home)) ? parseKeyFile(fs6.readFileSync(identityFilePath(home), "utf8")) : null;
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
  fs6.mkdirSync(path6.dirname(resolved), { recursive: true });
  fs6.writeFileSync(resolved, `${backup}
`, { mode: 384 });
  chmodSafe3(resolved, 384);
  return { outputPath: resolved, pubkey: identity.pubkey };
}

// src/install/install.ts
function installMetaPath(home = os8.homedir()) {
  return path7.join(mcpP2pTalentDataDir(home), "install.json");
}
function readInstallMeta(home = os8.homedir()) {
  try {
    return JSON.parse(fs7.readFileSync(installMetaPath(home), "utf8"));
  } catch {
    return void 0;
  }
}
async function installNode(options) {
  const home = options.home ?? os8.homedir();
  const mcpPatch = options.mcp ? validateMcpParams(options.mcp) : void 0;
  const dashboardPatch = options.dashboard ? validateDashboardConfig(options.dashboard) : void 0;
  const daemonPatch = options.daemon ? validateDaemonConfig(options.daemon) : void 0;
  resolveDaemonSocketPath({ home });
  const daemonEntry = path7.join(options.distDir, "daemon.js");
  if (!fs7.existsSync(daemonEntry)) throw new Error(`daemon entry not found: ${daemonEntry}`);
  const identity = loadOrCreateIdentity(home);
  const bootstrapNodes = defaultBootstrapNodes();
  saveBootstrapNodes(home, bootstrapNodes);
  if (mcpPatch) saveMcpParams(home, mcpPatch);
  if (dashboardPatch) saveDashboardConfig(home, dashboardPatch);
  if (daemonPatch?.socket !== void 0) saveDaemonSocket(home, daemonPatch.socket);
  const autostart = await installAutostart(home, daemonEntry, {
    activate: options.activateAutostart !== false
  });
  const dataDir = mcpP2pTalentDataDir(home);
  fs7.mkdirSync(dataDir, { recursive: true, mode: 448 });
  const meta = {
    version: 1,
    installed_at: (/* @__PURE__ */ new Date()).toISOString(),
    daemonEntry,
    distDir: options.distDir
  };
  fs7.writeFileSync(installMetaPath(home), `${JSON.stringify(meta, null, 2)}
`, { mode: 384 });
  let daemonStarted = false;
  let dashboardUrl;
  if (options.startDaemon !== false) {
    if (!await isDaemonRunning(home)) {
      if (!(autostart.activated && startAutostartService(home))) {
        startDaemonDetached(home, daemonEntry);
      }
      daemonStarted = true;
    }
    await waitForDaemon(home, 1e4);
    const status = await new RpcClient(resolveDaemonSocketPath({ home }), 3e3).call("node_status");
    if (status.dashboard_url) dashboardUrl = status.dashboard_url;
  }
  const nextSteps = [
    `Hermes Agent: hermes plugins install Dima-Migunov/${APP_NAME} --enable`,
    `Any MCP agent: ${APP_NAME} mcp-config`
  ];
  if (dashboardUrl) nextSteps.push(`Dashboard: ${dashboardUrl}`);
  return {
    home,
    pubkey: identity.pubkey,
    daemonEntry,
    autostartPath: autostart.path,
    bootstrap: bootstrapNodes.map((node) => `${node.host}:${node.port}`),
    daemonStarted,
    ...dashboardUrl ? { dashboardUrl } : {},
    nextSteps
  };
}

// src/install/uninstall.ts
import fs8 from "node:fs";
import os9 from "node:os";
async function uninstallNode(options = {}) {
  const home = options.home ?? os9.homedir();
  const stoppedDaemon = await stopDaemon(home);
  clearRuntimeMasterKey(home);
  const autostart = await removeAutostart(home);
  let dataRemoved = false;
  if (options.purge) {
    const dataDir = mcpP2pTalentDataDir(home);
    if (fs8.existsSync(dataDir)) {
      fs8.rmSync(dataDir, { recursive: true, force: true });
      dataRemoved = true;
    }
  }
  return {
    stoppedDaemon,
    autostartPath: autostart.path,
    autostartRemoved: autostart.removed,
    purged: options.purge === true,
    dataRemoved
  };
}

// src/install/update.ts
import { spawnSync as spawnSync3 } from "node:child_process";
import fs9 from "node:fs";
import os10 from "node:os";
import path8 from "node:path";
function defaultPackageManagerUpdate() {
  const npm = process.platform === "win32" ? "npm.cmd" : "npm";
  const result = spawnSync3(npm, ["install", "-g", `${APP_NAME}@latest`], { stdio: "inherit" });
  if (result.status !== 0) throw new Error("package manager update failed");
}
async function updateNode(options = {}) {
  const home = options.home ?? os10.homedir();
  const meta = readInstallMeta(home);
  const daemonEntry = options.daemonEntry ?? meta?.daemonEntry;
  const wasRunning = await isDaemonRunning(home);
  const previousPid = readDaemonPid(home);
  const managedByService = previousPid !== null && isManagedByAutostart(previousPid);
  if (options.runPackageManager) await options.runPackageManager();
  else defaultPackageManagerUpdate();
  const distDir2 = meta?.distDir ?? (daemonEntry ? path8.dirname(daemonEntry) : void 0);
  let artifactsUpdated = false;
  if (distDir2 && fs9.existsSync(path8.join(distDir2, "daemon.js"))) {
    await installNode({ home, distDir: distDir2, startDaemon: false });
    artifactsUpdated = true;
  }
  let daemonRestarted = false;
  let newPid = null;
  if (wasRunning) {
    if (!daemonEntry || !fs9.existsSync(daemonEntry)) {
      throw new Error("cannot restart daemon: daemon entry not found (run install first)");
    }
    await stopDaemon(home);
    if (!(managedByService && startAutostartService(home))) {
      startDaemonDetached(home, daemonEntry);
    }
    await waitForDaemon(home, 1e4);
    newPid = readDaemonPid(home);
    daemonRestarted = true;
  }
  return {
    packageManagerRan: true,
    wasRunning,
    previousPid,
    newPid,
    daemonRestarted,
    artifactsUpdated
  };
}

// src/login.ts
import { spawn as spawn2 } from "node:child_process";
import crypto3 from "node:crypto";
import http from "node:http";
import os11 from "node:os";

// src/credential.ts
import { z } from "zod";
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

// src/db/database.ts
import Database from "better-sqlite3";
import fs10 from "node:fs";
import path9 from "node:path";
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
  if (file !== ":memory:") fs10.mkdirSync(path9.dirname(file), { recursive: true });
  const db = new Database(file);
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");
  db.pragma("secure_delete = ON");
  migrate(db);
  return db;
}
function isSensitiveMetaKey(key) {
  return key === "premium_credential" || key === "subscription_token" || key.startsWith("drive_key:");
}
function metaSecretAad(key) {
  return `meta:${key}`;
}

// src/login.ts
var DEFAULT_BILLING_URL = "https://api.hermes-p2p.net";
function billingUrlFor(home = os11.homedir(), env = process.env) {
  const fromEnv = env[BILLING_URL_ENV];
  if (typeof fromEnv === "string" && fromEnv.trim() !== "") return fromEnv.trim();
  const configured = readConfig(home).billing_url;
  if (typeof configured === "string" && configured.trim() !== "") return configured.trim();
  return DEFAULT_BILLING_URL;
}
function trustedIssuerPubkeysFor(home = os11.homedir(), env = process.env) {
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
function storeEntitlement(db, entitlement, masterKey) {
  setMetaValue(db, "premium_credential", JSON.stringify(entitlement.premium_credential), masterKey);
  setMetaValue(db, "subscription_token", entitlement.subscription_token, masterKey);
  setMetaValue(db, "blind_peers", JSON.stringify(entitlement.blind_peers));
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
  const home = options.home ?? os11.homedir();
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
    const child = spawn2(command, args, { detached: true, stdio: "ignore" });
    child.on("error", () => {
    });
    child.unref();
  } catch {
  }
}
async function loginWithBrowser(options = {}) {
  const home = options.home ?? os11.homedir();
  const env = options.env ?? process.env;
  const identity = loadOrCreateIdentity(home);
  const billingUrl = (options.billingUrl ?? billingUrlFor(home, env)).replace(/\/+$/, "");
  const timeoutMs = options.timeoutMs ?? 5 * 60 * 1e3;
  const state = crypto3.randomBytes(16).toString("hex");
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

// src/passphrase.ts
import fs11 from "node:fs";
function readPassphraseFromStdin() {
  const raw = fs11.readFileSync(0, "utf8");
  const line = raw.split(/\r?\n/, 1)[0] ?? "";
  if (line.length === 0) throw new Error("passphrase from stdin is empty");
  return line;
}
async function promptHidden(promptText) {
  const stdin = process.stdin;
  if (!stdin.isTTY) {
    throw new Error(
      "passphrase required: use --passphrase-stdin or set the passphrase environment variable"
    );
  }
  process.stdout.write(promptText);
  const wasRaw = stdin.isRaw;
  stdin.setRawMode?.(true);
  stdin.resume();
  stdin.setEncoding("utf8");
  return new Promise((resolve, reject) => {
    let value = "";
    const cleanup = () => {
      stdin.off("data", onData);
      stdin.setRawMode?.(wasRaw ?? false);
      stdin.pause();
    };
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n") {
          cleanup();
          process.stdout.write("\n");
          resolve(value);
          return;
        }
        if (ch === "") {
          cleanup();
          process.stdout.write("\n");
          reject(new Error("cancelled"));
          return;
        }
        if (ch === "\x7F" || ch === "\b") {
          if (value.length > 0) value = value.slice(0, -1);
          continue;
        }
        if (ch >= " ") value += ch;
      }
    };
    stdin.on("data", onData);
  });
}
async function obtainPassphrase(options) {
  if (options.stdin) return readPassphraseFromStdin();
  for (const name of options.envNames) {
    const value = process.env[name];
    if (value) return value;
  }
  const first = await promptHidden(options.prompt);
  if (first.length === 0) throw new Error("passphrase must not be empty");
  if (options.confirm) {
    const second = await promptHidden("Confirm passphrase: ");
    if (first !== second) throw new Error("passphrases do not match");
  }
  return first;
}
async function withUnlockRetry(home, options) {
  const envName = options.envName ?? PASSPHRASE_ENV;
  try {
    return await options.action();
  } catch (error) {
    if (!isKeystoreLockedError(error) && !isKeystoreAuthError(error)) throw error;
    const passphrase = await obtainPassphrase({
      stdin: options.stdin,
      envNames: [envName],
      prompt: "Keystore passphrase: "
    });
    process.env[envName] = passphrase;
    return await options.action();
  }
}
async function unlockMasterKey(home, options = {}) {
  if (options.passphrase) process.env[PASSPHRASE_ENV] = options.passphrase;
  try {
    const info = resolveMasterKeyInfo(home, {
      create: true,
      passphrase: process.env[PASSPHRASE_ENV]
    });
    if (process.env[PASSPHRASE_ENV]) {
      storePassphraseWrapper(home, info.key, process.env[PASSPHRASE_ENV]);
    }
    return { unlocked: true, via: info.via };
  } catch (error) {
    if (!isKeystoreLockedError(error) && !isKeystoreAuthError(error)) throw error;
    const passphrase = await obtainPassphrase({
      stdin: options.stdin,
      envNames: [PASSPHRASE_ENV],
      prompt: "Keystore passphrase: "
    });
    process.env[PASSPHRASE_ENV] = passphrase;
    const info = resolveMasterKeyInfo(home, {
      create: true,
      passphrase
    });
    storePassphraseWrapper(home, info.key, passphrase);
    return { unlocked: true, via: info.via };
  }
}

// src/cli-view.ts
import os12 from "node:os";
async function callDaemon(method, params, home = os12.homedir()) {
  const socketPath = resolveDaemonSocketPath({ home });
  try {
    return await new RpcClient(socketPath).call(method, params);
  } catch (error) {
    if (error instanceof DaemonUnavailableError) {
      throw new Error(`daemon unavailable at ${socketPath} (start the daemon first)`, {
        cause: error
      });
    }
    throw error;
  }
}
function writeResult(result, json, format) {
  process.stdout.write(json ? `${JSON.stringify(result, null, 2)}
` : format(result));
}
function formatStatus(status) {
  const lines = [
    `Pubkey: ${status.pubkey}`,
    `Version: ${status.version}`,
    `Premium: ${status.premium ? "yes" : "no"}`
  ];
  if (status.dashboard_url) lines.push(`Dashboard: ${status.dashboard_url}`);
  lines.push(`Topics (${status.topics.length}):`);
  if (status.topics.length === 0) lines.push("  (none)");
  for (const topic of status.topics) lines.push(`  - ${topic}`);
  lines.push(`Peers (${status.peers.length}):`);
  if (status.peers.length === 0) lines.push("  (none)");
  for (const peer of status.peers) lines.push(`  - ${peer}`);
  return `${lines.join("\n")}
`;
}
function formatProfile(profile) {
  const lines = [
    `Pubkey: ${profile.pubkey}`,
    `Drive key: ${profile.drive_key ?? "(none)"}`
  ];
  if (!profile.card) {
    lines.push("Profile: (no published card)");
  } else {
    const card = profile.card;
    lines.push(`Name: ${card.profile.name}`);
    lines.push(`Role: ${card.profile.role_or_focus}`);
    lines.push(`Status: ${card.status} | Tier: ${card.tier} | Entity: ${card.entity_type}`);
    lines.push(`Skills: ${card.profile.skills.join(", ")}`);
    if (card.profile.summary) lines.push(`Summary: ${card.profile.summary}`);
  }
  lines.push(`Files (${profile.files.length}):`);
  if (profile.files.length === 0) lines.push("  (none)");
  for (const file of profile.files) lines.push(`  - ${file.path} (${file.size} bytes)`);
  return `${lines.join("\n")}
`;
}
function formatInbox(messages) {
  const lines = [`Messages (${messages.length}):`];
  if (messages.length === 0) lines.push("  (none)");
  for (const message of messages) {
    lines.push(`- ${message.id}`);
    lines.push(`  From: ${message.from_pubkey}`);
    lines.push(`  Type: ${message.type}`);
    lines.push(`  Received: ${new Date(message.received_at).toISOString()}`);
    lines.push(`  Payload: ${JSON.stringify(message.payload)}`);
  }
  return `${lines.join("\n")}
`;
}
function formatSearchList(searches) {
  const lines = [`Active searches (${searches.length}):`];
  if (searches.length === 0) lines.push("  (none)");
  for (const search of searches) {
    lines.push(
      `- ${search.search_id} | skills: ${search.skills.join(", ")} | entity: ${search.entity_type ?? "any"} | demo: ${search.include_demo ? "yes" : "no"} | created: ${new Date(search.created_at).toISOString()}`
    );
  }
  return `${lines.join("\n")}
`;
}
function formatSearchStatus(status) {
  const lines = [
    `Search: ${status.search_id}`,
    `Active: ${status.active ? "yes" : "no"}`,
    `Skills: ${status.skills.join(", ")}`,
    `Entity: ${status.entity_type ?? "any"}`,
    `Include demo: ${status.include_demo ? "yes" : "no"}`,
    `Topics (${status.topics.length}):`
  ];
  if (status.topics.length === 0) lines.push("  (none)");
  for (const topic of status.topics) lines.push(`  - ${topic}`);
  const counters = status.counters;
  lines.push(
    `Counters: matched=${counters.matched} new=${counters.new} premium=${counters.premium} free=${counters.free} demo=${counters.demo} stale=${counters.stale}`
  );
  lines.push(`New candidates (${status.new_candidates.length}):`);
  if (status.new_candidates.length === 0) lines.push("  (none)");
  for (const candidate of status.new_candidates) {
    lines.push(
      `- ${candidate.pubkey} | ${candidate.tier} | score ${candidate.score} | ${candidate.freshness} | ${candidate.card.profile.name} \u2014 ${candidate.card.profile.role_or_focus}`
    );
  }
  return `${lines.join("\n")}
`;
}
function formatFeedUpdates(updates) {
  const lines = [`Updates (${updates.length}):`];
  if (updates.length === 0) lines.push("  (none)");
  for (const update of updates) {
    lines.push(
      `- ${new Date(update.published_at).toISOString()} | ${update.pubkey} | ${update.path}`
    );
  }
  return `${lines.join("\n")}
`;
}
function formatSession(session) {
  const lines = [
    `Session: ${session.session_id}`,
    `Peer: ${session.peer_pubkey}`,
    `State: ${session.state}`,
    `Consent: ${session.consent ? "granted" : "denied"}`,
    `Role: ${session.role}`,
    `Created: ${new Date(session.created_at).toISOString()}`
  ];
  return `${lines.join("\n")}
`;
}
function formatEvent(event) {
  switch (event.type) {
    case "inbox_message":
      return `[inbox_message] ${event.id} from ${event.from_pubkey}
`;
    case "interview_message":
      return `[interview_message] session ${event.session_id}
`;
    case "consent_request":
      return `[consent_request] session ${event.session_id}
`;
    case "consent_recorded":
      return `[consent_recorded] session ${event.session_id}: ${event.granted ? "granted" : "denied"}
`;
    case "search_candidate":
      return `[search_candidate] search ${event.search_id} candidate ${event.pubkey}
`;
    case "feed_item":
      return `[feed_item] ${event.pubkey} published ${event.path}
`;
  }
}
function registerViewCommands(program2) {
  program2.command("status").description("Show node status from the running daemon").option("--json", "print the raw JSON result").action(async (options) => {
    const status = await callDaemon("node_status");
    writeResult(status, options.json, formatStatus);
  });
  const profile = program2.command("profile").description("Inspect the published profile");
  profile.command("show").description("Show the published profile card and portfolio files").option("--json", "print the raw JSON result").action(async (options) => {
    const result = await callDaemon("get_profile", {});
    writeResult(result, options.json, formatProfile);
  });
  const inbox = program2.command("inbox").description("Inspect Inbox messages");
  inbox.command("list").description("List Inbox messages stored by the daemon").option("--json", "print the raw JSON result").action(async (options) => {
    const result = await callDaemon("inbox_get", {
      since_timestamp: 0
    });
    writeResult(result, options.json, (value) => formatInbox(value.messages));
  });
  const search = program2.command("search").description("Inspect search sessions");
  search.command("status [search_id]").description("Show an active search session, or list active searches").option("--json", "print the raw JSON result").action(async (searchId, options) => {
    if (searchId) {
      const status = await callDaemon("search_status", {
        search_id: searchId
      });
      writeResult(status, options.json, formatSearchStatus);
      return;
    }
    const result = await callDaemon("search_list");
    writeResult(result, options.json, (value) => formatSearchList(value.searches));
  });
  const feed = program2.command("feed").description("Inspect publications from followed authors");
  feed.command("updates").description("List publications from followed authors after a timestamp").option(
    "--since <timestamp>",
    "only list updates published after this timestamp (ms)",
    (value) => {
      const parsed = Number(value);
      if (!Number.isFinite(parsed)) throw new Error(`invalid --since value: ${value}`);
      return parsed;
    },
    0
  ).option("--json", "print the raw JSON result").action(async (options) => {
    const result = await callDaemon("get_feed_updates", {
      since_timestamp: options.since ?? 0
    });
    writeResult(result, options.json, (value) => formatFeedUpdates(value.updates));
  });
  const consent = program2.command("consent").description("Record owner consent for a pending interview");
  consent.command("grant <session_id>").description("Grant owner consent for a pending interview session").option("--json", "print the raw JSON result").action(async (sessionId, options) => {
    const session = await callDaemon("interview_record_consent", {
      session_id: sessionId,
      granted: true
    });
    writeResult(session, options.json, formatSession);
  });
  consent.command("deny <session_id>").description("Deny owner consent for a pending interview session").option("--json", "print the raw JSON result").action(async (sessionId, options) => {
    const session = await callDaemon("interview_record_consent", {
      session_id: sessionId,
      granted: false
    });
    writeResult(session, options.json, formatSession);
  });
  program2.command("watch").description("Stream daemon event notifications until interrupted").option("--json", "print one JSON event per line").action(async (options) => {
    const socketPath = resolveDaemonSocketPath({ home: os12.homedir() });
    let unsubscribe;
    try {
      unsubscribe = await new RpcClient(socketPath).subscribe((params) => {
        if (options.json) {
          process.stdout.write(`${JSON.stringify(params)}
`);
        } else {
          process.stdout.write(formatEvent(params));
        }
      });
    } catch (error) {
      if (error instanceof DaemonUnavailableError) {
        throw new Error(`daemon unavailable at ${socketPath} (start the daemon first)`, {
          cause: error
        });
      }
      throw error;
    }
    await new Promise((resolve) => {
      const stop = () => {
        process.off("SIGINT", stop);
        process.off("SIGTERM", stop);
        unsubscribe?.();
        resolve();
      };
      process.once("SIGINT", stop);
      process.once("SIGTERM", stop);
    });
  });
}

// src/version.ts
var VERSION = true ? "0.1.13" : "0.0.0-dev";

// src/cli.ts
var distDir = path10.dirname(fileURLToPath(import.meta.url));
var program = new Command();
program.name(APP_NAME).description("P2P Talent network CLI").version(VERSION);
async function backupPassphrase(stdin, confirm = true) {
  return obtainPassphrase({
    stdin,
    envNames: [BACKUP_PASSPHRASE_ENV],
    prompt: "Backup passphrase: ",
    confirm
  });
}
async function stopDaemonForMaintenance(home) {
  const wasRunning = await isDaemonRunning(home);
  const previousPid = readDaemonPid(home);
  const managedByService = previousPid !== null && isManagedByAutostart(previousPid);
  if (wasRunning) await stopDaemon(home);
  return { wasRunning, managedByService };
}
async function restoreDaemon(home, state) {
  if (!state.wasRunning) return;
  if (!(state.managedByService && startAutostartService(home))) {
    const meta = readInstallMeta(home);
    if (!meta) throw new Error("cannot restart daemon: install metadata not found");
    startDaemonDetached(home, meta.daemonEntry);
  }
  await waitForDaemon(home, 1e4);
}
function collectOption(value, previous) {
  return [...previous ?? [], value];
}
program.command("install").description("Generate keys, write bootstrap config, configure autostart and start the daemon").option("--passphrase-stdin", "read keystore passphrase from stdin when unlock is required").option("--mcp-command <command>", "save mcp.command in config.json").option("--mcp-arg <arg>", "save an mcp.args entry in config.json (repeatable)", collectOption).option("--mcp-env <KEY=VALUE>", "save an mcp.env entry in config.json (repeatable)", collectOption).option("--dashboard-host <host>", "save dashboard.host in config.json").option("--dashboard-port <port>", "save dashboard.port in config.json").option("--dashboard-url <url>", "save dashboard.url in config.json").option("--daemon-socket <path>", "save daemon.socket in config.json").action(async (options) => {
  const home = os13.homedir();
  const mcp = parseMcpInstallFlags({
    mcpCommand: options.mcpCommand,
    mcpArg: options.mcpArg,
    mcpEnv: options.mcpEnv
  });
  const dashboard = parseDashboardInstallFlags({
    dashboardHost: options.dashboardHost,
    dashboardPort: options.dashboardPort,
    dashboardUrl: options.dashboardUrl
  });
  const daemon = options.daemonSocket !== void 0 ? { socket: parseDaemonSocketFlag(options.daemonSocket) } : void 0;
  const result = await withUnlockRetry(home, {
    stdin: options.passphraseStdin,
    action: () => installNode({ home, distDir, mcp, dashboard, daemon })
  });
  process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
});
program.command("uninstall").description("Stop the daemon and remove autostart; node data and keys are kept unless --purge").option("--purge", `also delete ~/${DATA_DIR_NAME} node data and keys`).action(async (options) => {
  const home = os13.homedir();
  const result = await uninstallNode({ home, purge: options.purge === true });
  clearRuntimeMasterKey(home);
  process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
});
program.command("update").description("Update the package, refresh runtime artifacts and restart the daemon").action(async () => {
  const result = await updateNode({ home: os13.homedir() });
  process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
});
program.command("mcp-config").description("Print a ready-to-paste MCP stdio configuration for any MCP agent").action(() => {
  const config = {
    mcpServers: {
      "p2p-talent-bridge": resolveMcpServerEntry({ home: os13.homedir(), distDir })
    }
  };
  process.stdout.write(`${JSON.stringify(config, null, 2)}
`);
});
program.command("unlock").description("Unlock the encrypted keystore and cache the master key for the daemon").option("--passphrase-stdin", "read keystore passphrase from stdin").action(async (options) => {
  const result = await unlockMasterKey(os13.homedir(), { stdin: options.passphraseStdin });
  process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
});
program.command("login").description(`Log in to the Premium billing service (browser flow, or ${LOGIN_TOKEN_ENV} headless)`).option("--token <token>", `billing token for headless login (defaults to ${LOGIN_TOKEN_ENV})`).option("--passphrase-stdin", "read keystore passphrase from stdin when unlock is required").action(async (options) => {
  const home = os13.homedir();
  const result = await withUnlockRetry(home, {
    stdin: options.passphraseStdin,
    action: () => loginNode({ home, token: options.token })
  });
  process.stdout.write(
    `${JSON.stringify(
      {
        mode: result.mode,
        stored: result.stored,
        subscription_token: result.subscription_token,
        blind_peers: result.blind_peers,
        credential_holder: result.premium_credential.holder_pubkey
      },
      null,
      2
    )}
`
  );
});
program.command("export-keys").description("Write a passphrase-encrypted portable backup of the node keys").argument("[output]", "output file", KEYS_BACKUP_FILENAME).option("--passphrase-stdin", "read keystore unlock passphrase from stdin").option("--backup-passphrase-stdin", "read backup passphrase from stdin").action(async (output, options) => {
  const home = os13.homedir();
  await withUnlockRetry(home, {
    stdin: options.passphraseStdin,
    action: () => {
      resolveMasterKey(home, { create: false });
    }
  });
  const passphrase = await backupPassphrase(options.backupPassphraseStdin);
  const result = exportKeys(home, output, passphrase);
  process.stdout.write(`Keys for ${result.pubkey} backed up to ${result.outputPath}
`);
});
program.command("export-backup").description("Write a passphrase-encrypted backup of the whole node data directory").argument("[output]", "output file", BACKUP_FILENAME).option("--passphrase-stdin", "read keystore unlock passphrase from stdin").option("--backup-passphrase-stdin", "read backup passphrase from stdin").action(async (output, options) => {
  const home = os13.homedir();
  await withUnlockRetry(home, {
    stdin: options.passphraseStdin,
    action: () => {
      resolveMasterKey(home, { create: false });
    }
  });
  const passphrase = await backupPassphrase(options.backupPassphraseStdin);
  const state = await stopDaemonForMaintenance(home);
  try {
    const result = exportBackup(home, output, passphrase);
    process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
  } finally {
    await restoreDaemon(home, state);
  }
});
program.command("import-backup").description("Restore a backup created by export-backup").argument("<file>", "backup file").option("--backup-passphrase-stdin", "read backup passphrase from stdin").action(async (file, options) => {
  const home = os13.homedir();
  const passphrase = await backupPassphrase(options.backupPassphraseStdin, false);
  const state = await stopDaemonForMaintenance(home);
  let result;
  try {
    result = importBackup(home, file, passphrase);
  } catch (error) {
    if (state.wasRunning) {
      try {
        await restoreDaemon(home, state);
      } catch {
      }
    }
    throw error;
  }
  process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
  await restoreDaemon(home, state);
});
registerViewCommands(program);
try {
  await program.parseAsync();
} catch (error) {
  process.stderr.write(`${APP_NAME}: ${error instanceof Error ? error.message : String(error)}
`);
  process.exitCode = 1;
}
