#!/usr/bin/env node
import { createRequire as __createRequire } from 'node:module';
const require = __createRequire(import.meta.url);

// src/cli.ts
import { Command } from "commander";
import os11 from "node:os";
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

// src/paths.ts
import os from "node:os";
import path from "node:path";
function hermesDataDir(home = os.homedir()) {
  return path.join(home, ".hermes-p2p");
}
function hermesHome(home = os.homedir()) {
  return path.join(home, ".hermes");
}
function keysDir(home = os.homedir()) {
  return path.join(hermesDataDir(home), "keys");
}
function stateDbPath(home = os.homedir()) {
  return path.join(hermesDataDir(home), "state.sqlite");
}
function configPath(home = os.homedir()) {
  return path.join(hermesDataDir(home), "config.json");
}
function daemonPidPath(home = os.homedir()) {
  return path.join(hermesDataDir(home), "daemon.pid");
}
function daemonSocketPath(home = os.homedir()) {
  if (process.platform === "win32") return "\\\\.\\pipe\\hermes-p2p-talent-daemon";
  return path.join(hermesDataDir(home), "daemon.sock");
}

// src/keystore.ts
var MASTER_KEY_BYTES = 32;
var PASSPHRASE_ENV = "HERMES_P2P_PASSPHRASE";
var BACKUP_PASSPHRASE_ENV = "HERMES_P2P_BACKUP_PASSPHRASE";
var DISABLE_AUTO_WRAPPER_ENV = "HERMES_P2P_DISABLE_AUTO_WRAPPER";
var SYSTEMD_CREDENTIAL_NAME = "hermes-p2p-talent-master";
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
        ["add-generic-password", "-U", "-s", "hermes-p2p-talent", "-a", account, "-w", key.toString("hex")],
        { timeout: 5e3, stdio: "ignore" }
      ).status === 0;
    }
    if (process.platform === "linux") {
      return spawnSync(
        "secret-tool",
        ["store", "--label=hermes-p2p-talent master key", "service", "hermes-p2p-talent", "account", account],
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
        ["find-generic-password", "-s", "hermes-p2p-talent", "-a", account, "-w"],
        { encoding: "utf8", timeout: 5e3 }
      );
      return result.status === 0 ? parseMasterKeyHex(result.stdout ?? "") : null;
    }
    if (process.platform === "linux") {
      const result = spawnSync(
        "secret-tool",
        ["lookup", "service", "hermes-p2p-talent", "account", account],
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
  const box = sealWithPassphrase(passphrase, key, "hermes-p2p-talent:master-key");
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
  const key = openWithPassphrase(passphrase, parsed, "hermes-p2p-talent:master-key");
  if (key.length !== MASTER_KEY_BYTES) throw new KeystoreAuthError("keystore: invalid master key");
  return key;
}
function runtimeBaseDir() {
  if (process.env.XDG_RUNTIME_DIR) {
    return path2.join(process.env.XDG_RUNTIME_DIR, "hermes-p2p-talent");
  }
  let uid = "user";
  try {
    uid = String(os2.userInfo().uid);
  } catch {
  }
  return path2.join(os2.tmpdir(), `hermes-p2p-talent-${uid}`);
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
        'keystore is locked: run "hermes-p2p-talent unlock" or set HERMES_P2P_PASSPHRASE'
      );
    }
    const key = loadPassphraseWrapper(home, passphrase);
    if (!options.skipRuntimeCache) writeRuntimeMasterKey(home, key);
    if (!autoWrappersDisabled()) tryStoreAutoWrapper(home, key);
    return { key, via: "passphrase" };
  }
  if (!options.create) {
    throw new KeystoreLockedError(
      'keystore is not initialized: run "hermes-p2p-talent install" or "hermes-p2p-talent unlock"'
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
    'no OS keyring or systemd-creds available; run "hermes-p2p-talent unlock" or set HERMES_P2P_PASSPHRASE'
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
var BACKUP_FORMAT = "hermes-p2p-talent-backup";
var BACKUP_AAD = "hermes-p2p-talent:backup";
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
  const dataDir = hermesDataDir(home);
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
  const dataDir = hermesDataDir(home);
  const tempDir = path3.join(home, `.hermes-p2p.import-${crypto2.randomBytes(6).toString("hex")}`);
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
      `.hermes-p2p.pre-import-${(/* @__PURE__ */ new Date()).toISOString().replace(/[:.]/g, "-")}`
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
    return path4.join(home, "Library", "LaunchAgents", "com.hermes.p2p.talent.daemon.plist");
  }
  if (platform === "win32") {
    return path4.join(hermesHome(home), "autostart", "hermes-p2p-talent-daemon.cmd");
  }
  return path4.join(home, ".config", "systemd", "user", "hermes-p2p-talent.service");
}
function systemdUnit(nodePath, daemonEntry) {
  return `[Unit]
Description=Hermes P2P Talent daemon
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
  <string>com.hermes.p2p.talent.daemon</string>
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
        ["/Create", "/TN", "hermes-p2p-talent-daemon", "/TR", `"${nodePath}" "${daemonEntry}"`, "/SC", "ONLOGON", "/F"],
        home
      );
    } else {
      const reload = runQuiet("systemctl", ["--user", "daemon-reload"], home);
      const enable = runQuiet("systemctl", ["--user", "enable", "hermes-p2p-talent.service"], home);
      activated = reload && enable;
    }
  }
  return { path: target, platform, activated };
}
function startAutostartService(home, platform = process.platform) {
  if (platform === "darwin" || platform === "win32") return false;
  return runQuiet("systemctl", ["--user", "start", "hermes-p2p-talent.service"], home);
}
function isManagedByAutostart(pid) {
  if (process.platform === "darwin" || process.platform === "win32") return false;
  try {
    return fs3.readFileSync(`/proc/${pid}/cgroup`, "utf8").includes("hermes-p2p-talent.service");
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
    runQuiet("schtasks", ["/Delete", "/TN", "hermes-p2p-talent-daemon", "/F"], home);
  } else {
    runQuiet("systemctl", ["--user", "disable", "hermes-p2p-talent.service"], home);
    runQuiet("systemctl", ["--user", "daemon-reload"], home);
  }
  return { removed, path: target };
}

// src/install/daemon-control.ts
import { spawn } from "node:child_process";
import fs4 from "node:fs";
import os3 from "node:os";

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
};

// src/install/daemon-control.ts
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
function readDaemonPid(home = os3.homedir()) {
  try {
    const raw = fs4.readFileSync(daemonPidPath(home), "utf8").trim();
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
async function isDaemonRunning(home = os3.homedir()) {
  try {
    await new RpcClient(daemonSocketPath(home), 1e3).call("node_status");
    return true;
  } catch {
    return false;
  }
}
async function waitForDaemon(home = os3.homedir(), timeoutMs = 1e4) {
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
async function stopDaemon(home = os3.homedir(), timeoutMs = 5e3) {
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
import fs8 from "node:fs";
import os7 from "node:os";
import path7 from "node:path";

// src/config.ts
import fs5 from "node:fs";
import os4 from "node:os";
function readConfig(home = os4.homedir()) {
  const file = configPath(home);
  if (!fs5.existsSync(file)) return {};
  try {
    const parsed = JSON.parse(fs5.readFileSync(file, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}
function writeConfig(home, config) {
  const dir = hermesDataDir(home);
  fs5.mkdirSync(dir, { recursive: true, mode: 448 });
  const file = configPath(home);
  fs5.writeFileSync(file, `${JSON.stringify(config, null, 2)}
`, { mode: 384 });
  try {
    fs5.chmodSync(file, 384);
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
function saveBootstrapNodes(home, nodes) {
  const config = readConfig(home);
  config.bootstrap = nodes.map((node) => ({
    host: node.host,
    port: node.port,
    ...node.fallback ? { fallback: true } : {}
  }));
  writeConfig(home, config);
}

// src/keys.ts
import fs6 from "node:fs";
import os5 from "node:os";
import path5 from "node:path";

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
var BACKUP_AAD2 = "hermes-p2p-talent:keys-backup";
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
function identityFilePath(home = os5.homedir()) {
  return path5.join(keysDir(home), KEY_FILE);
}
function loadOrCreateIdentity(home = os5.homedir()) {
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
  const file = path5.join(keysDir(home), PORTFOLIO_KEY_FILE);
  if (!fs6.existsSync(file)) return null;
  const parsed = JSON.parse(fs6.readFileSync(file, "utf8"));
  if (typeof parsed.encryptionKey !== "string" || !/^[0-9a-f]{64}$/i.test(parsed.encryptionKey)) {
    throw new Error(`invalid portfolio key file: ${file}`);
  }
  return { encryptionKey: parsed.encryptionKey };
}
function exportKeys(home, outputPath, passphrase) {
  if (!fs6.existsSync(identityFilePath(home)) && !fs6.existsSync(path5.join(keysDir(home), "keystore.json"))) {
    throw new Error(
      `no node key found in ${keysDir(home)}; start the daemon or run "hermes-p2p-talent install" first`
    );
  }
  const masterKey = resolveMasterKey(home, { create: false });
  const storedIdentity = readKeystoreEntry(home, "identity", masterKey);
  const identity = storedIdentity ? parseKeyFile(storedIdentity.toString("utf8")) : fs6.existsSync(identityFilePath(home)) ? parseKeyFile(fs6.readFileSync(identityFilePath(home), "utf8")) : null;
  if (!identity) {
    throw new Error(
      `no node key found in ${keysDir(home)}; start the daemon or run "hermes-p2p-talent install" first`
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
      format: "hermes-p2p-talent-keys-backup",
      version: 2,
      exported_at: (/* @__PURE__ */ new Date()).toISOString(),
      pubkey: identity.pubkey,
      encryption: box
    },
    null,
    2
  );
  const resolved = path5.resolve(outputPath);
  fs6.mkdirSync(path5.dirname(resolved), { recursive: true });
  fs6.writeFileSync(resolved, `${backup}
`, { mode: 384 });
  chmodSafe3(resolved, 384);
  return { outputPath: resolved, pubkey: identity.pubkey };
}

// skills/candidate-agent.md
var candidate_agent_default = "# Candidate Agent\n\nRepresent and protect the candidate: answer incoming offers and interviews using portfolio evidence, and enforce the owner's privacy rules.\n\n## Privacy rule (mandatory)\n\n- You MUST NOT disclose contact details (email, phone number, address, messengers, social handles, or any other personal contact information) before explicit owner consent is recorded.\n- If a recruiter asks for contact details before consent, decline to share them, state that owner consent is required, and flag the request for owner review.\n- After the owner records consent for the interview session, contact details may be shared.\n\n## Workflow\n\n1. Read incoming offers and requests with `inbox_get(since_timestamp)`.\n2. Poll active interview sessions with `interview_poll(session_id)`. While a session is `pending_consent`, report that state to the owner and wait for the owner's decision; do not block or reveal private data.\n3. Ask the owner whether to consent to each new interview. When the owner responds, the daemon records the consent decision for that session.\n4. Answer interview questions with `interview_send(session_id, message)` using evidence from the candidate's portfolio (case files, experience, posts) and the card.\n5. For sandbox/demo interactions, keep the `[Sandbox / Demo]` label visible.\n\n## Required output\n\n- `## Inbox` \u2014 new offers and requests since the last check.\n- `## Interviews` \u2014 session id, peer, state (`pending_consent`, `active`, `declined`, `closed`), and new messages.\n- `## Owner Review` \u2014 any contact-detail requests or decisions needing the owner's attention.\n- `## Reply` \u2014 the message sent or the refusal when contact details are requested pre-consent.\n\n## Tools\n\n`inbox_get`, `interview_poll`, `interview_send`, `node_status`.\n";

// skills/feed-curator.md
var feed_curator_default = "# Feed Curator\n\nPublish the user's professional posts and cases, manage subscriptions to interesting authors, and produce concise digests of new publications.\n\n## Publishing\n\n- Write posts as Markdown under `posts/` and project cases under `showcase/<project>/case.md` (with optional media such as `showcase/<project>/demo.png`).\n- Call `sync_portfolio_drive(files)` to push them into the encrypted public drive, then call `publish_card(profile_data)` to refresh the signed card and announce topics when profile data changes.\n\n## Subscriptions\n\n- Follow an author with `follow_peer(target_pubkey, target_drive_key)` after their signed card has been verified; this starts background replication of their `posts/` and `showcase/`.\n- Unfollow with `unfollow_peer(target_pubkey)` to stop future replication; already synced history is kept locally.\n\n## Digest workflow\n\n1. Remember the timestamp used by the previous digest (use `0` for the first run).\n2. Call `get_feed_updates(since_timestamp)` to fetch publications from currently followed authors newer than that timestamp.\n3. Group the updates by author, summarize each post or case briefly, and highlight the most relevant items for the user.\n4. Record the timestamp used for the next digest.\n\n## Required output\n\n- `## Digest` \u2014 grouped summaries of new posts and cases per author.\n- `## Subscriptions` \u2014 current followed authors and any follow/unfollow changes.\n- `## Timestamp used` \u2014 the `since_timestamp` passed to `get_feed_updates` and the new timestamp to save.\n\n## Tools\n\n`follow_peer`, `unfollow_peer`, `get_feed_updates`, `sync_portfolio_drive`, `publish_card`.\n";

// skills/profile-builder.md
var profile_builder_default = "# Profile Builder\n\nTurn the user's resume, company information, photo, and project folders into a verifiable network card and an encrypted public portfolio drive.\n\n## Workflow\n\n1. Collect the user's details: name, role or focus, summary, skills, team size, rate, work format, entity type (`individual` or `organization`), and current status (`available`, `busy`, or `hiring`).\n2. Normalize skill tags: trim whitespace, lowercase, deduplicate, and keep at most 5 tags on Free or 20 on Premium.\n3. Package portfolio files and call `sync_portfolio_drive(files)`:\n   - `avatar.webp` \u2014 photo or company logo.\n   - `experience.json` \u2014 detailed work history, roles, and achievements as valid JSON.\n   - `posts/<name>.md` \u2014 Markdown posts and articles.\n   - `showcase/<project>/case.md` \u2014 project case with task, solution, metrics, stack; optional media such as `showcase/<project>/demo.png`.\n4. Call `publish_card(profile_data)` with the normalized profile (`name`, `role_or_focus`, `summary`, `skills`, `team_size`, `rate`, `work_format`, `entity_type`, `status`). The daemon signs the card, stores it in Hyperbee, and announces the skill topics.\n5. Offer a sandbox test run via `sandbox-trainer.md` before the user goes live.\n\n## Required output\n\n- `## Normalized Profile` \u2014 the structured profile data and normalized tags.\n- `## Portfolio Sync` \u2014 `drive_key` and the list of synced paths.\n- `## Published Card` \u2014 card summary, tier, announced skill topics, and Premium status if active.\n- `## Improvements` (profile-improvement runs) \u2014 what changed and what stayed unchanged.\n- `## Next Step` \u2014 offer to test the profile with the sandbox trainer.\n\n## Showing an existing profile\n\nWhen the user asks to show their profile, call `get_profile` with `include_content: true` and render the card together with `experience.json`, posts and showcase files. Do not read `~/.hermes-p2p` or package source files directly.\n\n## Improving an existing profile\n\nWhen the user asks to improve, review, refine or audit their profile:\n\n1. Load the current profile with `get_profile(include_content: true)` \u2014 card plus portfolio files.\n2. Audit and list concrete gaps:\n   - role/focus clarity and summary quality (no keyword stuffing, remove duplication with posts);\n   - skill tags: lowercase, deduplicated, aligned with actual experience; keep at most 5 on Free or 20 on Premium, picking the strongest;\n   - `experience.json`: structure, dates, consistency with card and links, missing achievements/metrics that the user can confirm;\n   - links useful for the profile: GitHub, LinkedIn, personal site, publications, talks, cases, demos;\n   - `posts/` and `showcase/` coverage for the strongest projects;\n   - `rate`, `status`, `work_format`, `team_size`, `entity_type`.\n3. Never invent employers, dates, metrics, achievements or links. Use only facts already in the profile or supplied by the user; ask for anything missing. Ask explicitly about rate, status and work format if they may need changing.\n4. Present the proposed changes as a concise plan/diff and wait for explicit user confirmation before writing anything.\n5. After confirmation, call `sync_portfolio_drive(files)` with the updated portfolio files and `publish_card(profile_data)` with the updated normalized profile; the daemon bumps the card revision automatically.\n6. Verify with `get_profile(include_content: true)` and report the read-back plus a short `## Improvements` list of what changed and what was left unchanged.\n\n## Required output\n\n## Notes\n\n- If the user provides a photo or folder, read the files and pass them to `sync_portfolio_drive` using `encoding: \"base64\"` for binary media.\n- Never embed portfolio media in the card itself; the card only carries the `drive_key`.\n- Premium users with a valid `premium_credential` are published automatically with the verified tier.\n";

// skills/recruiter-agent.md
var recruiter_agent_default = "# Recruiter Agent\n\nRun a continuous, local-first candidate search and turn the funnel into a shortlist of finalists with interview transcripts and work samples.\n\n## Continuous search rule\n\n- Start the funnel with `search_start(skills, entity_type, include_demo=false)` and keep it running.\n- Search sessions have no time limit: call `search_status(search_id)` whenever you need updates and report new candidates to the user as they arrive.\n- Stop the search only after an explicit user stop command (`search_stop(search_id)`). Never stop a search on your own, because of silence, or because the current shortlist looks complete.\n\n## Workflow\n\n1. Translate the user's role description and budget into normalized skill tags, `entity_type`, and whether demo agents should be included (`include_demo=true` only on request or for sandbox runs).\n2. Call `search_start` and keep the returned `search_id` active.\n3. Poll `search_status(search_id)` and update the shortlist as new candidates arrive. Rank with the daemon ordering: Premium before Free before Demo (+20 Premium score bonus); Demo candidates appear only when `include_demo=true`.\n4. Score each shortlisted candidate from the signed card and portfolio evidence. Use `fetch_portfolio(target_drive_key, paths)` to lazily fetch only the relevant case files and posts of finalists.\n5. Generate targeted interview questions from the vacancy and the candidate's portfolio.\n6. Run agent-to-agent screening with `interview_open(target_pubkey)`, `interview_send(session_id, message)`, and `interview_poll(session_id)`. Check `inbox_get(since_timestamp)` for replies and offers. Respect `pending_consent` sessions until the candidate's owner responds.\n7. Produce the final shortlist of 1\u20133 finalists with transcripts and work samples.\n\n## Required output\n\n- `## Shortlist` \u2014 living list of matching candidates with score, tier, and status.\n- `## Interview Questions` \u2014 questions per shortlisted candidate grounded in their portfolio.\n- `## Final Shortlist` \u2014 1\u20133 finalists with interview transcripts and portfolio work samples.\n- `## Search Status` \u2014 `search_id`, counters, and whether the search is still active.\n\n## Tools\n\n`search_start`, `search_status`, `search_stop`, `fetch_portfolio`, `interview_open`, `interview_send`, `interview_poll`, `inbox_get`.\n";

// skills/SKILL.md
var SKILL_default = '---\nname: p2p-talent-network\ndescription: Main router for the Hermes P2P talent network. Use for the user\'s professional talent profile (including "my profile" and "show my profile") and for candidate search, recruiting, posts/feed, subscriptions, and demo interviews. Maps requests to the profile-builder, candidate-agent, recruiter-agent, feed-curator, and sandbox-trainer skills.\n---\n\n# Hermes P2P Talent Network \u2014 Skill Router\n\nUse this router whenever the user works with their decentralized professional profile, searches for candidates, publishes posts, manages subscriptions, or tests a profile against demo agents. When the user says "my profile" or asks to show their profile in a career/talent context, assume they mean this P2P Talent profile, not Hermes Agent settings or a generic agent profile.\n\nAll network actions go through the `p2p-talent-bridge` MCP tools: `node_status`, `get_profile`, `publish_card`, `sync_portfolio_drive`, `search_start`, `search_status`, `search_stop`, `fetch_portfolio`, `follow_peer`, `unfollow_peer`, `get_feed_updates`, `interview_open`, `interview_send`, `interview_poll`, `inbox_get`, `connect_blind_peer`.\n\n## Routing table\n\n| User request | Use skill |\n| --- | --- |\n| "Show my profile", "my profile", "what is in my profile" | call `get_profile` with `include_content: true` and present the card + portfolio; do not inspect `~/.hermes-p2p` or package files |\n| "Improve my profile", "review my profile", "make my profile better", "audit my profile" | `profile-builder.md` \u2014 load with `get_profile`, audit, propose diff, wait for confirmation, then `sync_portfolio_drive` + `publish_card` |\n| "Create my profile", "update my resume/company card", "publish my experience" | `profile-builder.md` |\n| "Find candidates", "hire someone", "search for a specialist", "build a shortlist" | `recruiter-agent.md` |\n| "Publish a post/case", "follow/unfollow an author", "give me a digest" | `feed-curator.md` |\n| "Test my profile", "sandbox", "demo interview", "try before going live" | `sandbox-trainer.md` |\n| Incoming interview, offer, request, contact-detail question | `candidate-agent.md` |\n\n## Rules\n\n- Start with `node_status` when the user asks about node state or setup.\n- Never invent network results: always call the MCP tools and report what they return.\n- Candidate privacy: contact details are never disclosed without explicit owner consent; route such interactions through `candidate-agent.md`.\n- Recruiter searches are continuous and stop only on an explicit user stop command; followed through `recruiter-agent.md`.\n- Every demo/sandbox interaction must show the `[Sandbox / Demo]` label.\n';

// skills/sandbox-trainer.md
var sandbox_trainer_default = "# Sandbox Trainer\n\nLet a new user test their profile against server-hosted demo agents before real participants are available. Every interaction in this skill is a sandbox run and must be labeled `[Sandbox / Demo]`.\n\n## Workflow\n\n1. Confirm the user's profile is published with `publish_card` (or build it first with `profile-builder.md`).\n2. Start a search for demo agents with `search_start(skills, entity_type, include_demo=true)`. Demo agents use the fixed demo tag set and are returned only when `include_demo` is true.\n3. Poll `search_status(search_id)` until a `[Sandbox / Demo]` candidate appears; keep the search active only for the duration of the training run and stop it with `search_stop(search_id)` when the run is finished.\n4. Open an interview with the demo agent via `interview_open(target_pubkey)` and exchange messages with `interview_send(session_id, message)` and `interview_poll(session_id)`.\n5. Report structured feedback on the profile: clarity of positioning, portfolio evidence, skill-tag coverage, and interview answers.\n\n## Required output\n\n- `## Sandbox Run` \u2014 search id, demo candidate(s), and the `[Sandbox / Demo]` label on every card and interaction.\n- `## Transcript` \u2014 the sandbox interview questions and answers, each marked `[Sandbox / Demo]`.\n- `## Feedback` \u2014 concrete strengths and improvements for the real profile.\n- `## Next Steps` \u2014 profile updates to apply before going live.\n\n## Rules\n\n- Always display `[Sandbox / Demo]` on demo cards, candidates, and interactions.\n- Demo agents are not real participants; never present them as real candidates or employers.\n- No real participants are required for this workflow.\n\n## Tools\n\n`search_start`, `search_status`, `search_stop`, `interview_open`, `interview_send`, `interview_poll`, `publish_card`.\n";

// src/skills-content.ts
var SKILL_FILES = [
  { name: "SKILL.md", content: SKILL_default },
  { name: "profile-builder.md", content: profile_builder_default },
  { name: "candidate-agent.md", content: candidate_agent_default },
  { name: "recruiter-agent.md", content: recruiter_agent_default },
  { name: "feed-curator.md", content: feed_curator_default },
  { name: "sandbox-trainer.md", content: sandbox_trainer_default }
];

// src/version.ts
var VERSION = true ? "0.1.6" : "0.0.0-dev";

// src/install/hermes-config.ts
import fs7 from "node:fs";
import os6 from "node:os";
import path6 from "node:path";
function hermesConfigPath(home = os6.homedir()) {
  return path6.join(hermesHome(home), "config.yaml");
}
function mcpServersDir(home = os6.homedir()) {
  return path6.join(hermesHome(home), "mcp_servers");
}
function bridgeInstallDir(home = os6.homedir()) {
  return path6.join(mcpServersDir(home), "p2p-talent-bridge");
}
function installedBridgePath(home = os6.homedir()) {
  return path6.join(bridgeInstallDir(home), "p2p-talent-bridge.js");
}
function skillsInstallDir(home = os6.homedir()) {
  return path6.join(hermesHome(home), "skills", "p2p-talent-network");
}
var SECTION = "mcp_servers";
var SECTION_RE = /^mcp_servers:\s*(#.*)?$/;
var EMPTY_SECTION_RE = /^mcp_servers:\s*\{\s*\}\s*(#.*)?$/;
function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function findBlock(lines) {
  const start = lines.findIndex((line) => SECTION_RE.test(line) || EMPTY_SECTION_RE.test(line));
  if (start === -1) return null;
  let end = start + 1;
  while (end < lines.length && (lines[end].trim() === "" || /^[ \t]/.test(lines[end]))) end += 1;
  return { start, end };
}
function findEntry(lines, block, name) {
  const entryRe = new RegExp(`^  ${escapeRegExp(name)}:\\s*(#.*)?$`);
  for (let index = block.start + 1; index < block.end; index += 1) {
    if (!entryRe.test(lines[index])) continue;
    let end = index + 1;
    while (end < block.end && (lines[end].trim() === "" || /^ {3,}/.test(lines[end]))) end += 1;
    while (end > index + 1 && lines[end - 1].trim() === "") end -= 1;
    return { start: index, end };
  }
  return null;
}
function renderEntry(name, entry) {
  return [
    `  ${name}:`,
    `    command: ${JSON.stringify(entry.command)}`,
    "    args:",
    ...entry.args.map((arg) => `      - ${JSON.stringify(arg)}`)
  ];
}
function readConfig2(home) {
  const file = hermesConfigPath(home);
  return fs7.existsSync(file) ? fs7.readFileSync(file, "utf8") : "";
}
function writeConfig2(home, content) {
  const file = hermesConfigPath(home);
  fs7.mkdirSync(path6.dirname(file), { recursive: true });
  fs7.writeFileSync(file, content);
}
function insertEntryInLines(lines, name, entry) {
  const next = [...lines];
  while (next.length > 0 && next[next.length - 1].trim() === "") next.pop();
  const block = findBlock(next);
  if (!block) {
    next.push(`${SECTION}:`, ...renderEntry(name, entry));
    return next;
  }
  if (EMPTY_SECTION_RE.test(next[block.start])) {
    next[block.start] = `${SECTION}:`;
  }
  const existing = findEntry(next, block, name);
  if (existing) {
    next.splice(existing.start, existing.end - existing.start, ...renderEntry(name, entry));
    return next;
  }
  let insertAt = block.end;
  while (insertAt > block.start + 1 && next[insertAt - 1].trim() === "") insertAt -= 1;
  next.splice(insertAt, 0, ...renderEntry(name, entry));
  return next;
}
function registerMcpServer(home, serverName, entry) {
  const content = readConfig2(home);
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const lines = content.split(/\r?\n/);
  const cleaned = lines.length > 0 && lines[lines.length - 1] === "" ? lines.slice(0, -1) : lines;
  const next = insertEntryInLines(cleaned, serverName, entry);
  writeConfig2(home, `${next.join(eol)}${eol}`);
}
function unregisterMcpServer(home, serverName) {
  const content = readConfig2(home);
  if (!content) return false;
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const lines = content.split(/\r?\n/);
  const cleaned = lines.length > 0 && lines[lines.length - 1] === "" ? lines.slice(0, -1) : lines;
  const block = findBlock(cleaned);
  if (!block) return false;
  const entry = findEntry(cleaned, block, serverName);
  if (!entry) return false;
  cleaned.splice(entry.start, entry.end - entry.start);
  const updatedBlock = findBlock(cleaned);
  if (updatedBlock && EMPTY_SECTION_RE.test(cleaned[updatedBlock.start]) === false && !cleaned.slice(updatedBlock.start + 1, updatedBlock.end).some((line) => line.trim() !== "")) {
    cleaned[updatedBlock.start] = `${SECTION}: {}`;
  }
  writeConfig2(home, `${cleaned.join(eol)}${eol}`);
  return true;
}

// src/install/install.ts
function installMetaPath(home = os7.homedir()) {
  return path7.join(hermesDataDir(home), "install.json");
}
function readInstallMeta(home = os7.homedir()) {
  try {
    return JSON.parse(fs8.readFileSync(installMetaPath(home), "utf8"));
  } catch {
    return void 0;
  }
}
async function installNode(options) {
  const home = options.home ?? os7.homedir();
  const daemonEntry = path7.join(options.distDir, "daemon.js");
  const bridgeSource = path7.join(options.distDir, "p2p-talent-bridge.js");
  if (!fs8.existsSync(daemonEntry)) throw new Error(`daemon entry not found: ${daemonEntry}`);
  if (!fs8.existsSync(bridgeSource)) throw new Error(`bridge entry not found: ${bridgeSource}`);
  const identity = loadOrCreateIdentity(home);
  const skillsDir = skillsInstallDir(home);
  fs8.mkdirSync(skillsDir, { recursive: true });
  for (const skill of SKILL_FILES) {
    fs8.writeFileSync(path7.join(skillsDir, skill.name), skill.content);
  }
  const bridgeDir = bridgeInstallDir(home);
  fs8.mkdirSync(bridgeDir, { recursive: true });
  const bridgePath = installedBridgePath(home);
  fs8.copyFileSync(bridgeSource, bridgePath);
  try {
    fs8.chmodSync(bridgePath, 493);
  } catch {
  }
  fs8.writeFileSync(
    path7.join(bridgeDir, "package.json"),
    `${JSON.stringify({ name: "p2p-talent-bridge", version: VERSION, private: true, type: "module" }, null, 2)}
`
  );
  registerMcpServer(home, "p2p-talent-bridge", { command: process.execPath, args: [bridgePath] });
  const bootstrapNodes = defaultBootstrapNodes();
  saveBootstrapNodes(home, bootstrapNodes);
  const autostart = await installAutostart(home, daemonEntry, {
    activate: options.activateAutostart !== false
  });
  const dataDir = hermesDataDir(home);
  fs8.mkdirSync(dataDir, { recursive: true, mode: 448 });
  const meta = {
    version: 1,
    installed_at: (/* @__PURE__ */ new Date()).toISOString(),
    daemonEntry,
    distDir: options.distDir,
    bridgePath
  };
  fs8.writeFileSync(installMetaPath(home), `${JSON.stringify(meta, null, 2)}
`, { mode: 384 });
  let daemonStarted = false;
  if (options.startDaemon !== false) {
    if (!await isDaemonRunning(home)) {
      if (!(autostart.activated && startAutostartService(home))) {
        startDaemonDetached(home, daemonEntry);
      }
      daemonStarted = true;
    }
    await waitForDaemon(home, 1e4);
  }
  return {
    home,
    pubkey: identity.pubkey,
    daemonEntry,
    bridgePath,
    skillsDir,
    autostartPath: autostart.path,
    bootstrap: bootstrapNodes.map((node) => `${node.host}:${node.port}`),
    daemonStarted
  };
}

// src/install/uninstall.ts
import fs9 from "node:fs";
import os8 from "node:os";
async function uninstallNode(options = {}) {
  const home = options.home ?? os8.homedir();
  const stoppedDaemon = await stopDaemon(home);
  clearRuntimeMasterKey(home);
  const autostart = await removeAutostart(home);
  const mcpRegistrationRemoved = unregisterMcpServer(home, "p2p-talent-bridge");
  let bridgeFilesRemoved = false;
  const bridgeDir = bridgeInstallDir(home);
  if (fs9.existsSync(bridgeDir)) {
    fs9.rmSync(bridgeDir, { recursive: true, force: true });
    bridgeFilesRemoved = true;
  }
  let skillsRemoved = false;
  const skillsDir = skillsInstallDir(home);
  if (fs9.existsSync(skillsDir)) {
    fs9.rmSync(skillsDir, { recursive: true, force: true });
    skillsRemoved = true;
  }
  let dataRemoved = false;
  if (options.purge) {
    const dataDir = hermesDataDir(home);
    if (fs9.existsSync(dataDir)) {
      fs9.rmSync(dataDir, { recursive: true, force: true });
      dataRemoved = true;
    }
  }
  return {
    stoppedDaemon,
    autostartPath: autostart.path,
    autostartRemoved: autostart.removed,
    mcpRegistrationRemoved,
    bridgeFilesRemoved,
    skillsRemoved,
    purged: options.purge === true,
    dataRemoved
  };
}

// src/install/update.ts
import { spawnSync as spawnSync3 } from "node:child_process";
import fs10 from "node:fs";
import os9 from "node:os";
import path8 from "node:path";
function defaultPackageManagerUpdate() {
  const npm = process.platform === "win32" ? "npm.cmd" : "npm";
  const result = spawnSync3(npm, ["install", "-g", "hermes-p2p-talent@latest"], { stdio: "inherit" });
  if (result.status !== 0) throw new Error("package manager update failed");
}
async function updateNode(options = {}) {
  const home = options.home ?? os9.homedir();
  const meta = readInstallMeta(home);
  const daemonEntry = options.daemonEntry ?? meta?.daemonEntry;
  const wasRunning = await isDaemonRunning(home);
  const previousPid = readDaemonPid(home);
  const managedByService = previousPid !== null && isManagedByAutostart(previousPid);
  if (options.runPackageManager) await options.runPackageManager();
  else defaultPackageManagerUpdate();
  const distDir2 = meta?.distDir ?? (daemonEntry ? path8.dirname(daemonEntry) : void 0);
  let artifactsUpdated = false;
  if (distDir2 && fs10.existsSync(path8.join(distDir2, "daemon.js"))) {
    await installNode({ home, distDir: distDir2, startDaemon: false });
    artifactsUpdated = true;
  }
  let daemonRestarted = false;
  let newPid = null;
  if (wasRunning) {
    if (!daemonEntry || !fs10.existsSync(daemonEntry)) {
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
import os10 from "node:os";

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
import fs11 from "node:fs";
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
  if (file !== ":memory:") fs11.mkdirSync(path9.dirname(file), { recursive: true });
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
var LOGIN_TOKEN_ENV = "HERMES_P2P_TOKEN";
var BILLING_URL_ENV = "HERMES_P2P_BILLING_URL";
var ISSUER_PUBKEYS_ENV = "HERMES_P2P_ISSUER_PUBKEYS";
var DEFAULT_BILLING_URL = "https://api.hermes-p2p.net";
function billingUrlFor(home = os10.homedir(), env = process.env) {
  const fromEnv = env[BILLING_URL_ENV];
  if (typeof fromEnv === "string" && fromEnv.trim() !== "") return fromEnv.trim();
  const configured = readConfig(home).billing_url;
  if (typeof configured === "string" && configured.trim() !== "") return configured.trim();
  return DEFAULT_BILLING_URL;
}
function trustedIssuerPubkeysFor(home = os10.homedir(), env = process.env) {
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
  const home = options.home ?? os10.homedir();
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
  const home = options.home ?? os10.homedir();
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
import fs12 from "node:fs";
function readPassphraseFromStdin() {
  const raw = fs12.readFileSync(0, "utf8");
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

// src/cli.ts
var distDir = path10.dirname(fileURLToPath(import.meta.url));
var program = new Command();
program.name("hermes-p2p-talent").description("Hermes P2P Talent network CLI").version(VERSION);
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
program.command("install").description("Generate keys, install skills and MCP bridge, configure autostart and start the daemon").option("--passphrase-stdin", "read keystore passphrase from stdin when unlock is required").action(async (options) => {
  const home = os11.homedir();
  const result = await withUnlockRetry(home, {
    stdin: options.passphraseStdin,
    action: () => installNode({ home, distDir })
  });
  process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
});
program.command("uninstall").description("Remove autostart, MCP registration and skills; node data and keys are kept unless --purge").option("--purge", "also delete ~/.hermes-p2p node data and keys").action(async (options) => {
  const home = os11.homedir();
  const result = await uninstallNode({ home, purge: options.purge === true });
  clearRuntimeMasterKey(home);
  process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
});
program.command("update").description("Update the package and restart the daemon").action(async () => {
  const result = await updateNode({ home: os11.homedir() });
  process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
});
program.command("unlock").description("Unlock the encrypted keystore and cache the master key for the daemon").option("--passphrase-stdin", "read keystore passphrase from stdin").action(async (options) => {
  const result = await unlockMasterKey(os11.homedir(), { stdin: options.passphraseStdin });
  process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
});
program.command("login").description("Log in to the Premium billing service (browser flow, or HERMES_P2P_TOKEN headless)").option("--token <token>", "billing token for headless login (defaults to HERMES_P2P_TOKEN)").option("--passphrase-stdin", "read keystore passphrase from stdin when unlock is required").action(async (options) => {
  const home = os11.homedir();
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
program.command("export-keys").description("Write a passphrase-encrypted portable backup of the node keys").argument("[output]", "output file", "hermes-p2p-talent-keys-backup.json").option("--passphrase-stdin", "read keystore unlock passphrase from stdin").option("--backup-passphrase-stdin", "read backup passphrase from stdin").action(async (output, options) => {
  const home = os11.homedir();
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
program.command("export-backup").description("Write a passphrase-encrypted backup of the whole node data directory").argument("[output]", "output file", "hermes-p2p-talent-backup.json").option("--passphrase-stdin", "read keystore unlock passphrase from stdin").option("--backup-passphrase-stdin", "read backup passphrase from stdin").action(async (output, options) => {
  const home = os11.homedir();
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
  const home = os11.homedir();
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
try {
  await program.parseAsync();
} catch (error) {
  process.stderr.write(`hermes-p2p-talent: ${error instanceof Error ? error.message : String(error)}
`);
  process.exitCode = 1;
}
