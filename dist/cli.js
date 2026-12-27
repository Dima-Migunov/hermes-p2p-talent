#!/usr/bin/env node
import { createRequire as __createRequire } from 'node:module';
const require = __createRequire(import.meta.url);

// src/cli.ts
import { Command } from "commander";
import os10 from "node:os";
import path7 from "node:path";
import { fileURLToPath } from "node:url";

// src/install/install.ts
import fs6 from "node:fs";
import os6 from "node:os";
import path5 from "node:path";

// src/config.ts
import fs from "node:fs";
import os2 from "node:os";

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

// src/config.ts
function readConfig(home = os2.homedir()) {
  const file = configPath(home);
  if (!fs.existsSync(file)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}
function writeConfig(home, config) {
  const dir = hermesDataDir(home);
  fs.mkdirSync(dir, { recursive: true, mode: 448 });
  const file = configPath(home);
  fs.writeFileSync(file, `${JSON.stringify(config, null, 2)}
`, { mode: 384 });
  try {
    fs.chmodSync(file, 384);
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
import fs2 from "node:fs";
import os3 from "node:os";
import path2 from "node:path";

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
function verifyBytes(message, signature, publicKey) {
  if (signature.length !== sodium.crypto_sign_BYTES) return false;
  if (publicKey.length !== sodium.crypto_sign_PUBLICKEYBYTES) return false;
  try {
    return sodium.crypto_sign_verify_detached(signature, message, publicKey);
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
function chmodSafe(target, mode) {
  try {
    fs2.chmodSync(target, mode);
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
function identityFilePath(home = os3.homedir()) {
  return path2.join(keysDir(home), KEY_FILE);
}
function loadOrCreateIdentity(home = os3.homedir()) {
  const dir = keysDir(home);
  const file = identityFilePath(home);
  fs2.mkdirSync(dir, { recursive: true, mode: 448 });
  chmodSafe(dir, 448);
  if (fs2.existsSync(file)) {
    chmodSafe(file, 384);
    return parseKeyFile(fs2.readFileSync(file, "utf8"));
  }
  const keypair = generateSigningKeypair();
  const identity = { ...keypair, pubkey: toHex(keypair.publicKey) };
  fs2.writeFileSync(file, serializeIdentity(identity), { mode: 384, flag: "wx" });
  chmodSafe(file, 384);
  return identity;
}
function exportKeys(home, outputPath) {
  const file = identityFilePath(home);
  if (!fs2.existsSync(file)) {
    throw new Error(`no node key found at ${file}; start the daemon or run "hermes-p2p-talent install" first`);
  }
  const identity = parseKeyFile(fs2.readFileSync(file, "utf8"));
  const backup = JSON.stringify(
    {
      format: "hermes-p2p-talent-keys-backup",
      version: 1,
      exported_at: (/* @__PURE__ */ new Date()).toISOString(),
      pubkey: identity.pubkey,
      publicKey: toHex(identity.publicKey),
      secretKey: toHex(identity.secretKey)
    },
    null,
    2
  );
  const resolved = path2.resolve(outputPath);
  fs2.mkdirSync(path2.dirname(resolved), { recursive: true });
  fs2.writeFileSync(resolved, `${backup}
`, { mode: 384 });
  chmodSafe(resolved, 384);
  return { outputPath: resolved, pubkey: identity.pubkey };
}

// skills/candidate-agent.md
var candidate_agent_default = "# Candidate Agent\n\nRepresent and protect the candidate: answer incoming offers and interviews using portfolio evidence, and enforce the owner's privacy rules.\n\n## Privacy rule (mandatory)\n\n- You MUST NOT disclose contact details (email, phone number, address, messengers, social handles, or any other personal contact information) before explicit owner consent is recorded.\n- If a recruiter asks for contact details before consent, decline to share them, state that owner consent is required, and flag the request for owner review.\n- After the owner records consent for the interview session, contact details may be shared.\n\n## Workflow\n\n1. Read incoming offers and requests with `inbox_get(since_timestamp)`.\n2. Poll active interview sessions with `interview_poll(session_id)`. While a session is `pending_consent`, report that state to the owner and wait for the owner's decision; do not block or reveal private data.\n3. Ask the owner whether to consent to each new interview. When the owner responds, the daemon records the consent decision for that session.\n4. Answer interview questions with `interview_send(session_id, message)` using evidence from the candidate's portfolio (case files, experience, posts) and the card.\n5. For sandbox/demo interactions, keep the `[Sandbox / Demo]` label visible.\n\n## Required output\n\n- `## Inbox` \u2014 new offers and requests since the last check.\n- `## Interviews` \u2014 session id, peer, state (`pending_consent`, `active`, `declined`, `closed`), and new messages.\n- `## Owner Review` \u2014 any contact-detail requests or decisions needing the owner's attention.\n- `## Reply` \u2014 the message sent or the refusal when contact details are requested pre-consent.\n\n## Tools\n\n`inbox_get`, `interview_poll`, `interview_send`, `node_status`.\n";

// skills/feed-curator.md
var feed_curator_default = "# Feed Curator\n\nPublish the user's professional posts and cases, manage subscriptions to interesting authors, and produce concise digests of new publications.\n\n## Publishing\n\n- Write posts as Markdown under `posts/` and project cases under `showcase/<project>/case.md` (with optional media such as `showcase/<project>/demo.png`).\n- Call `sync_portfolio_drive(files)` to push them into the encrypted public drive, then call `publish_card(profile_data)` to refresh the signed card and announce topics when profile data changes.\n\n## Subscriptions\n\n- Follow an author with `follow_peer(target_pubkey, target_drive_key)` after their signed card has been verified; this starts background replication of their `posts/` and `showcase/`.\n- Unfollow with `unfollow_peer(target_pubkey)` to stop future replication; already synced history is kept locally.\n\n## Digest workflow\n\n1. Remember the timestamp used by the previous digest (use `0` for the first run).\n2. Call `get_feed_updates(since_timestamp)` to fetch publications from currently followed authors newer than that timestamp.\n3. Group the updates by author, summarize each post or case briefly, and highlight the most relevant items for the user.\n4. Record the timestamp used for the next digest.\n\n## Required output\n\n- `## Digest` \u2014 grouped summaries of new posts and cases per author.\n- `## Subscriptions` \u2014 current followed authors and any follow/unfollow changes.\n- `## Timestamp used` \u2014 the `since_timestamp` passed to `get_feed_updates` and the new timestamp to save.\n\n## Tools\n\n`follow_peer`, `unfollow_peer`, `get_feed_updates`, `sync_portfolio_drive`, `publish_card`.\n";

// skills/profile-builder.md
var profile_builder_default = "# Profile Builder\n\nTurn the user's resume, company information, photo, and project folders into a verifiable network card and an encrypted public portfolio drive.\n\n## Workflow\n\n1. Collect the user's details: name, role or focus, summary, skills, team size, rate, work format, entity type (`individual` or `organization`), and current status (`available`, `busy`, or `hiring`).\n2. Normalize skill tags: trim whitespace, lowercase, deduplicate, and keep at most 5 tags on Free or 20 on Premium.\n3. Package portfolio files and call `sync_portfolio_drive(files)`:\n   - `avatar.webp` \u2014 photo or company logo.\n   - `experience.json` \u2014 detailed work history, roles, and achievements as valid JSON.\n   - `posts/<name>.md` \u2014 Markdown posts and articles.\n   - `showcase/<project>/case.md` \u2014 project case with task, solution, metrics, stack; optional media such as `showcase/<project>/demo.png`.\n4. Call `publish_card(profile_data)` with the normalized profile (`name`, `role_or_focus`, `summary`, `skills`, `team_size`, `rate`, `work_format`, `entity_type`, `status`). The daemon signs the card, stores it in Hyperbee, and announces the skill topics.\n5. Offer a sandbox test run via `sandbox-trainer.md` before the user goes live.\n\n## Required output\n\n- `## Normalized Profile` \u2014 the structured profile data and normalized tags.\n- `## Portfolio Sync` \u2014 `drive_key` and the list of synced paths.\n- `## Published Card` \u2014 card summary, tier, announced skill topics, and Premium status if active.\n- `## Next Step` \u2014 offer to test the profile with the sandbox trainer.\n\n## Notes\n\n- If the user provides a photo or folder, read the files and pass them to `sync_portfolio_drive` using `encoding: \"base64\"` for binary media.\n- Never embed portfolio media in the card itself; the card only carries the `drive_key`.\n- Premium users with a valid `premium_credential` are published automatically with the verified tier.\n";

// skills/recruiter-agent.md
var recruiter_agent_default = "# Recruiter Agent\n\nRun a continuous, local-first candidate search and turn the funnel into a shortlist of finalists with interview transcripts and work samples.\n\n## Continuous search rule\n\n- Start the funnel with `search_start(skills, entity_type, include_demo=false)` and keep it running.\n- Search sessions have no time limit: call `search_status(search_id)` whenever you need updates and report new candidates to the user as they arrive.\n- Stop the search only after an explicit user stop command (`search_stop(search_id)`). Never stop a search on your own, because of silence, or because the current shortlist looks complete.\n\n## Workflow\n\n1. Translate the user's role description and budget into normalized skill tags, `entity_type`, and whether demo agents should be included (`include_demo=true` only on request or for sandbox runs).\n2. Call `search_start` and keep the returned `search_id` active.\n3. Poll `search_status(search_id)` and update the shortlist as new candidates arrive. Rank with the daemon ordering: Premium before Free before Demo (+20 Premium score bonus); Demo candidates appear only when `include_demo=true`.\n4. Score each shortlisted candidate from the signed card and portfolio evidence. Use `fetch_portfolio(target_drive_key, paths)` to lazily fetch only the relevant case files and posts of finalists.\n5. Generate targeted interview questions from the vacancy and the candidate's portfolio.\n6. Run agent-to-agent screening with `interview_open(target_pubkey)`, `interview_send(session_id, message)`, and `interview_poll(session_id)`. Check `inbox_get(since_timestamp)` for replies and offers. Respect `pending_consent` sessions until the candidate's owner responds.\n7. Produce the final shortlist of 1\u20133 finalists with transcripts and work samples.\n\n## Required output\n\n- `## Shortlist` \u2014 living list of matching candidates with score, tier, and status.\n- `## Interview Questions` \u2014 questions per shortlisted candidate grounded in their portfolio.\n- `## Final Shortlist` \u2014 1\u20133 finalists with interview transcripts and portfolio work samples.\n- `## Search Status` \u2014 `search_id`, counters, and whether the search is still active.\n\n## Tools\n\n`search_start`, `search_status`, `search_stop`, `fetch_portfolio`, `interview_open`, `interview_send`, `interview_poll`, `inbox_get`.\n";

// skills/SKILL.md
var SKILL_default = '---\nname: p2p-talent-network\ndescription: Main router for the Hermes P2P talent network. Maps user requests to the profile-builder, candidate-agent, recruiter-agent, feed-curator, and sandbox-trainer skills.\n---\n\n# Hermes P2P Talent Network \u2014 Skill Router\n\nUse this router whenever the user works with their decentralized professional profile, searches for candidates, publishes posts, manages subscriptions, or tests a profile against demo agents.\n\nAll network actions go through the `p2p-talent-bridge` MCP tools: `node_status`, `publish_card`, `sync_portfolio_drive`, `search_start`, `search_status`, `search_stop`, `fetch_portfolio`, `follow_peer`, `unfollow_peer`, `get_feed_updates`, `interview_open`, `interview_send`, `interview_poll`, `inbox_get`, `connect_blind_peer`.\n\n## Routing table\n\n| User request | Use skill |\n| --- | --- |\n| "Create my profile", "update my resume/company card", "publish my experience" | `profile-builder.md` |\n| "Find candidates", "hire someone", "search for a specialist", "build a shortlist" | `recruiter-agent.md` |\n| "Publish a post/case", "follow/unfollow an author", "give me a digest" | `feed-curator.md` |\n| "Test my profile", "sandbox", "demo interview", "try before going live" | `sandbox-trainer.md` |\n| Incoming interview, offer, request, contact-detail question | `candidate-agent.md` |\n\n## Rules\n\n- Start with `node_status` when the user asks about node state or setup.\n- Never invent network results: always call the MCP tools and report what they return.\n- Candidate privacy: contact details are never disclosed without explicit owner consent; route such interactions through `candidate-agent.md`.\n- Recruiter searches are continuous and stop only on an explicit user stop command; followed through `recruiter-agent.md`.\n- Every demo/sandbox interaction must show the `[Sandbox / Demo]` label.\n';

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
var VERSION = true ? "0.1.0" : "0.0.0-dev";

// src/install/autostart.ts
import { spawnSync } from "node:child_process";
import fs3 from "node:fs";
import path3 from "node:path";
function xmlEscape(value) {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function autostartPath(home, platform = process.platform) {
  if (platform === "darwin") {
    return path3.join(home, "Library", "LaunchAgents", "com.hermes.p2p.talent.daemon.plist");
  }
  if (platform === "win32") {
    return path3.join(hermesHome(home), "autostart", "hermes-p2p-talent-daemon.cmd");
  }
  return path3.join(home, ".config", "systemd", "user", "hermes-p2p-talent.service");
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
    const result = spawnSync(command, args, {
      env: {
        ...process.env,
        HOME: home,
        XDG_CONFIG_HOME: path3.join(home, ".config"),
        XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR ?? path3.join(home, "run")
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
  fs3.mkdirSync(path3.dirname(target), { recursive: true });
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
import os4 from "node:os";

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
function readDaemonPid(home = os4.homedir()) {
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
async function isDaemonRunning(home = os4.homedir()) {
  try {
    await new RpcClient(daemonSocketPath(home), 1e3).call("node_status");
    return true;
  } catch {
    return false;
  }
}
async function waitForDaemon(home = os4.homedir(), timeoutMs = 1e4) {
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
async function stopDaemon(home = os4.homedir(), timeoutMs = 5e3) {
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

// src/install/hermes-config.ts
import fs5 from "node:fs";
import os5 from "node:os";
import path4 from "node:path";
function hermesConfigPath(home = os5.homedir()) {
  return path4.join(hermesHome(home), "config.yaml");
}
function mcpServersDir(home = os5.homedir()) {
  return path4.join(hermesHome(home), "mcp_servers");
}
function bridgeInstallDir(home = os5.homedir()) {
  return path4.join(mcpServersDir(home), "p2p-talent-bridge");
}
function installedBridgePath(home = os5.homedir()) {
  return path4.join(bridgeInstallDir(home), "p2p-talent-bridge.js");
}
function skillsInstallDir(home = os5.homedir()) {
  return path4.join(hermesHome(home), "skills", "p2p-talent-network");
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
  return fs5.existsSync(file) ? fs5.readFileSync(file, "utf8") : "";
}
function writeConfig2(home, content) {
  const file = hermesConfigPath(home);
  fs5.mkdirSync(path4.dirname(file), { recursive: true });
  fs5.writeFileSync(file, content);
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
function installMetaPath(home = os6.homedir()) {
  return path5.join(hermesDataDir(home), "install.json");
}
function readInstallMeta(home = os6.homedir()) {
  try {
    return JSON.parse(fs6.readFileSync(installMetaPath(home), "utf8"));
  } catch {
    return void 0;
  }
}
async function installNode(options) {
  const home = options.home ?? os6.homedir();
  const daemonEntry = path5.join(options.distDir, "daemon.js");
  const bridgeSource = path5.join(options.distDir, "p2p-talent-bridge.js");
  if (!fs6.existsSync(daemonEntry)) throw new Error(`daemon entry not found: ${daemonEntry}`);
  if (!fs6.existsSync(bridgeSource)) throw new Error(`bridge entry not found: ${bridgeSource}`);
  const identity = loadOrCreateIdentity(home);
  const skillsDir = skillsInstallDir(home);
  fs6.mkdirSync(skillsDir, { recursive: true });
  for (const skill of SKILL_FILES) {
    fs6.writeFileSync(path5.join(skillsDir, skill.name), skill.content);
  }
  const bridgeDir = bridgeInstallDir(home);
  fs6.mkdirSync(bridgeDir, { recursive: true });
  const bridgePath = installedBridgePath(home);
  fs6.copyFileSync(bridgeSource, bridgePath);
  try {
    fs6.chmodSync(bridgePath, 493);
  } catch {
  }
  fs6.writeFileSync(
    path5.join(bridgeDir, "package.json"),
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
  fs6.mkdirSync(dataDir, { recursive: true, mode: 448 });
  const meta = {
    version: 1,
    installed_at: (/* @__PURE__ */ new Date()).toISOString(),
    daemonEntry,
    distDir: options.distDir,
    bridgePath
  };
  fs6.writeFileSync(installMetaPath(home), `${JSON.stringify(meta, null, 2)}
`, { mode: 384 });
  let daemonStarted = false;
  if (options.startDaemon !== false) {
    if (!await isDaemonRunning(home)) {
      startDaemonDetached(home, daemonEntry);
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
import fs7 from "node:fs";
import os7 from "node:os";
async function uninstallNode(options = {}) {
  const home = options.home ?? os7.homedir();
  const stoppedDaemon = await stopDaemon(home);
  const autostart = await removeAutostart(home);
  const mcpRegistrationRemoved = unregisterMcpServer(home, "p2p-talent-bridge");
  let bridgeFilesRemoved = false;
  const bridgeDir = bridgeInstallDir(home);
  if (fs7.existsSync(bridgeDir)) {
    fs7.rmSync(bridgeDir, { recursive: true, force: true });
    bridgeFilesRemoved = true;
  }
  let skillsRemoved = false;
  const skillsDir = skillsInstallDir(home);
  if (fs7.existsSync(skillsDir)) {
    fs7.rmSync(skillsDir, { recursive: true, force: true });
    skillsRemoved = true;
  }
  let dataRemoved = false;
  if (options.purge) {
    const dataDir = hermesDataDir(home);
    if (fs7.existsSync(dataDir)) {
      fs7.rmSync(dataDir, { recursive: true, force: true });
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
import { spawnSync as spawnSync2 } from "node:child_process";
import fs8 from "node:fs";
import os8 from "node:os";
function defaultPackageManagerUpdate() {
  const npm = process.platform === "win32" ? "npm.cmd" : "npm";
  const result = spawnSync2(npm, ["install", "-g", "hermes-p2p-talent@latest"], { stdio: "inherit" });
  if (result.status !== 0) throw new Error("package manager update failed");
}
async function updateNode(options = {}) {
  const home = options.home ?? os8.homedir();
  const meta = readInstallMeta(home);
  const daemonEntry = options.daemonEntry ?? meta?.daemonEntry;
  const wasRunning = await isDaemonRunning(home);
  const previousPid = readDaemonPid(home);
  if (options.runPackageManager) await options.runPackageManager();
  else defaultPackageManagerUpdate();
  let daemonRestarted = false;
  let newPid = null;
  if (wasRunning) {
    if (!daemonEntry || !fs8.existsSync(daemonEntry)) {
      throw new Error("cannot restart daemon: daemon entry not found (run install first)");
    }
    await stopDaemon(home);
    startDaemonDetached(home, daemonEntry);
    await waitForDaemon(home, 1e4);
    newPid = readDaemonPid(home);
    daemonRestarted = true;
  }
  return { packageManagerRan: true, wasRunning, previousPid, newPid, daemonRestarted };
}

// src/login.ts
import { spawn as spawn2 } from "node:child_process";
import crypto from "node:crypto";
import http from "node:http";
import os9 from "node:os";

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
import fs9 from "node:fs";
import path6 from "node:path";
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
  if (file !== ":memory:") fs9.mkdirSync(path6.dirname(file), { recursive: true });
  const db = new Database(file);
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");
  migrate(db);
  return db;
}

// src/login.ts
var LOGIN_TOKEN_ENV = "HERMES_P2P_TOKEN";
var BILLING_URL_ENV = "HERMES_P2P_BILLING_URL";
var ISSUER_PUBKEYS_ENV = "HERMES_P2P_ISSUER_PUBKEYS";
var DEFAULT_BILLING_URL = "https://api.hermes-p2p.net";
function billingUrlFor(home = os9.homedir(), env = process.env) {
  const fromEnv = env[BILLING_URL_ENV];
  if (typeof fromEnv === "string" && fromEnv.trim() !== "") return fromEnv.trim();
  const configured = readConfig(home).billing_url;
  if (typeof configured === "string" && configured.trim() !== "") return configured.trim();
  return DEFAULT_BILLING_URL;
}
function trustedIssuerPubkeysFor(home = os9.homedir(), env = process.env) {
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
function setMetaValue(db, key, value) {
  db.prepare(
    `INSERT INTO meta (key, value) VALUES (?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value`
  ).run(key, value);
}
function storeEntitlement(db, entitlement) {
  setMetaValue(db, "premium_credential", JSON.stringify(entitlement.premium_credential));
  setMetaValue(db, "subscription_token", entitlement.subscription_token);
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
  const home = options.home ?? os9.homedir();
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
  const db = openDatabase(stateDbPath(home));
  try {
    storeEntitlement(db, entitlement);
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
  const home = options.home ?? os9.homedir();
  const env = options.env ?? process.env;
  const identity = loadOrCreateIdentity(home);
  const billingUrl = (options.billingUrl ?? billingUrlFor(home, env)).replace(/\/+$/, "");
  const timeoutMs = options.timeoutMs ?? 5 * 60 * 1e3;
  const state = crypto.randomBytes(16).toString("hex");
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
    const db = openDatabase(stateDbPath(home));
    try {
      storeEntitlement(db, entitlement);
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

// src/cli.ts
var distDir = path7.dirname(fileURLToPath(import.meta.url));
var program = new Command();
program.name("hermes-p2p-talent").description("Hermes P2P Talent network CLI").version(VERSION);
program.command("install").description("Generate keys, install skills and MCP bridge, configure autostart and start the daemon").action(async () => {
  const result = await installNode({ home: os10.homedir(), distDir });
  process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
});
program.command("uninstall").description("Remove autostart, MCP registration and skills; node data and keys are kept unless --purge").option("--purge", "also delete ~/.hermes-p2p node data and keys").action(async (options) => {
  const result = await uninstallNode({ home: os10.homedir(), purge: options.purge === true });
  process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
});
program.command("update").description("Update the package and restart the daemon").action(async () => {
  const result = await updateNode({ home: os10.homedir() });
  process.stdout.write(`${JSON.stringify(result, null, 2)}
`);
});
program.command("login").description("Log in to the Premium billing service (browser flow, or HERMES_P2P_TOKEN headless)").option("--token <token>", "billing token for headless login (defaults to HERMES_P2P_TOKEN)").action(async (options) => {
  const result = await loginNode({ home: os10.homedir(), token: options.token });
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
program.command("export-keys").description("Write a portable backup of the node keys").argument("[output]", "output file", "hermes-p2p-talent-keys-backup.json").action((output) => {
  const result = exportKeys(os10.homedir(), output);
  process.stdout.write(`Keys for ${result.pubkey} backed up to ${result.outputPath}
`);
});
program.action(() => {
  program.help();
});
try {
  await program.parseAsync();
} catch (error) {
  process.stderr.write(`hermes-p2p-talent: ${error instanceof Error ? error.message : String(error)}
`);
  process.exitCode = 1;
}
