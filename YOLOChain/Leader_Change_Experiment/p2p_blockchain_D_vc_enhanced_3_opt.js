/*****************************************************************
 * YOLOChain
 * Experiment D — ENHANCED LOW-LATENCY CONSENSUS + DUAL-CAMERA READY
 * Dynamic Validator Count Edition (N >= 2, Multi-KEM & Multi-SIG)
 * WITH FULL VIEW-CHANGE, NEW-VIEW, BATCHING & EQUIVOCATION DETECTION
 *****************************************************************/

const crypto = require("crypto");
const Swarm = require("discovery-swarm");
const defaults = require("dat-swarm-defaults");
const getPort = require("port-get");
const ffi = require("ffi-napi");
const ref = require("ref-napi");
const fs = require("fs");
const path = require("path");
const EventEmitter = require("events");

const VALIDATOR_ID = String(process.env.VALIDATOR_ID || "1");
const NODE_ID = String(process.env.NODE_ID || `validator_${VALIDATOR_ID}`);
const BYZANTINE_MODE = String(process.env.BYZANTINE_MODE || "").trim().toLowerCase();

function parseValidatorCount(rawValue, fallback = 4) {
  const parsed = Number.parseInt(String(rawValue ?? fallback), 10);
  if (!Number.isFinite(parsed) || parsed < 2) {
    return fallback;
  }
  return parsed;
}

const N = parseValidatorCount(
  process.env.NUM_VALIDATORS || process.env.TOTAL_VALIDATORS || process.env.PBFT_N || "4",
  4
);
const F = Math.floor((N - 1) / 3);
const QUORUM = Math.max(1, 2 * F + 1);
const RECOVERY_QUORUM = QUORUM;
const RECOVERY_ATTEST_QUORUM = Math.max(1, Math.min(N - 1, QUORUM - 1));
const RECOVERY_MAJORITY_MIN = Math.max(1, Math.min(N, Math.floor(N / 2) + 1));

function isValidRemoteValidatorId(rawId) {
  const idStr = String(rawId || "").trim();
  if (!/^[1-9]\d*$/.test(idStr)) return false;
  const num = Number.parseInt(idStr, 10);
  return Number.isSafeInteger(num) && num >= 1 && num <= N && idStr !== VALIDATOR_ID;
}

function isKnownClusterValidatorId(rawId) {
  const idStr = String(rawId || "").trim();
  if (!/^[1-9]\d*$/.test(idStr)) return false;
  const num = Number.parseInt(idStr, 10);
  return Number.isSafeInteger(num) && num >= 1 && num <= N;
}

function getAllClusterValidatorIds() {
  return Array.from({ length: N }, (_, idx) => String(idx + 1));
}

function resolveKemConfig() {
  const rawCode = String(process.env.KEM_ALGO_CODE || process.env.KEM_CODE || "").trim();
  const rawName = String(process.env.KEM_ALGO_NAME || process.env.KEM_NAME || "").trim().toLowerCase();

  if (rawCode === "1" || rawName.includes("kyber")) {
    return { code: "1", name: process.env.KEM_ALGO_NAME || "Kyber" };
  }
  if (rawCode === "2" || rawName.includes("bike")) {
    return { code: "2", name: process.env.KEM_ALGO_NAME || "BIKE" };
  }
  if (rawCode === "3" || rawName.includes("ntru")) {
    return { code: "3", name: process.env.KEM_ALGO_NAME || "NTRU" };
  }
  return { code: "1", name: "Kyber" };
}

const kemCfg = resolveKemConfig();
const KEM_ALGO = kemCfg.code;
const KEM_NAME = kemCfg.name;

const ROOT_RESULTS_DIR = path.join(__dirname, "results_D");
const VALIDATOR_DIR = path.join(ROOT_RESULTS_DIR, `validator_${VALIDATOR_ID}`);
const DATA_DIR = path.join(VALIDATOR_DIR, "data");
const RESULTS_DIR = path.join(VALIDATOR_DIR, "results");

const CHAIN_FILE = path.join(DATA_DIR, "blockchain.json");
const PBFT_METRICS_FILE = path.join(RESULTS_DIR, "pbft_metrics.csv");
const PERSISTENCE_METRICS_FILE = path.join(RESULTS_DIR, "persistence_metrics.csv");
const CRYPTO_METRICS_FILE = path.join(RESULTS_DIR, "crypto_metrics.csv");
const RECOVERY_AUDIT_FILE = path.join(RESULTS_DIR, "recovery_audit.csv");
const VIEW_CHANGE_AUDIT_FILE = path.join(RESULTS_DIR, "view_change_audit.csv");

const STRICT_PERSIST_QUORUM_GATE = process.env.STRICT_PERSIST_QUORUM_GATE === "1";
const FSYNC_EVERY_N_BLOCKS = Math.max(1, Number(process.env.FSYNC_EVERY_N_BLOCKS || 50));
const ACTIVE_PROPOSAL_STALL_MS = Math.max(250, Number(process.env.ACTIVE_PROPOSAL_STALL_MS || 800));
const STARTUP_GRACE_MS = Math.max(0, Number(process.env.RECOVERY_GRACE_MS || 500));
const MAX_IN_MEMORY_BLOCKS = Math.max(128, Number(process.env.MAX_IN_MEMORY_BLOCKS || 2048));
const MAX_TRACKED_TX_IDS = Math.max(512, Number(process.env.MAX_TRACKED_TX_IDS || 10000));
const SOCKET_HIGH_WATER_BYTES = Math.max(65536, Number(process.env.SOCKET_HIGH_WATER_BYTES || 2097152));
const P2P_PORT_BASE = Number(process.env.P2P_PORT_BASE || 0);
const VIEW_CHANGE_TIMEOUT_MS = Math.max(500, Number(process.env.VIEW_CHANGE_TIMEOUT_MS || 2500));
const BATCH_MAX_TX = Math.max(1, Number(process.env.BATCH_MAX_TX || 4));
const BATCH_WINDOW_MS = Math.max(1, Number(process.env.BATCH_WINDOW_MS || 1));
const CRYPTO_LOG_ENABLED = process.env.CRYPTO_LOG_ENABLED !== "0";
const processStartedAtMs = Date.now();

console.log("============================================================");
console.log("YOLOChain Experiment D — ENHANCED SWARM, VIEW-CHANGE & PQC EDITION (LOW-LATENCY)");
console.log("Validator ID:", VALIDATOR_ID);
console.log("Node ID:", NODE_ID);
console.log(`Cluster Size N=${N}, Fault Tolerance F=${F}, Quorum=${QUORUM}`);
console.log(`PQC KEM Algorithm: ${KEM_NAME} (code=${KEM_ALGO}) | BatchMax=${BATCH_MAX_TX}, BatchWin=${BATCH_WINDOW_MS}ms, FsyncEvery=${FSYNC_EVERY_N_BLOCKS}`);
if (BYZANTINE_MODE) console.log(`⚠️ BYZANTINE SIMULATION MODE ACTIVE: ${BYZANTINE_MODE}`);
console.log("Blockchain:", CHAIN_FILE);
console.log("PBFT metrics:", PBFT_METRICS_FILE);
console.log("Crypto metrics:", CRYPTO_METRICS_FILE);
console.log("============================================================");

const NETWORK_NAME = process.env.P2P_NETWORK_NAME || `myBlockchain_N${N}_KEM${KEM_ALGO}`;

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(RESULTS_DIR)) fs.mkdirSync(RESULTS_DIR, { recursive: true });

const PBFT_CSV_HEADER = [
  "validator_id", "node_id", "commit_timestamp", "block_index", "tx_id",
  "digest", "primary_id", "camera_id", "dataset", "sequence", "frame_id",
  "image_index", "detection_count", "tx_submission_timestamp", "source_timestamp",
  "pbft_start_timestamp", "preprepare_timestamp", "prepare_quorum_timestamp",
  "commit_start_timestamp", "commit_quorum_timestamp", "block_append_timestamp",
  "pbft_preprepare_ms", "pbft_prepare_ms", "pbft_commit_phase_ms",
  "pbft_latency_ms", "transaction_commit_latency_ms", "block_write_ms",
  "total_consensus_to_disk_ms", "e2e_source_to_commit_ms", "committed_tps",
  "batch_size", "batch_tx_ids"
].join(",");

const PERSISTENCE_CSV_HEADER = [
  "timestamp", "validator_id", "node_id", "event", "tx_id",
  "digest", "block_index", "ack_count", "ack_validators",
  "disk_write_ms", "details"
].join(",");

const CRYPTO_CSV_HEADER = [
  "validator_id", "node_id", "timestamp", "operation", "algorithm", "latency_ms"
].join(",");

if (!fs.existsSync(PBFT_METRICS_FILE)) fs.writeFileSync(PBFT_METRICS_FILE, PBFT_CSV_HEADER + "\n");
if (!fs.existsSync(PERSISTENCE_METRICS_FILE)) fs.writeFileSync(PERSISTENCE_METRICS_FILE, PERSISTENCE_CSV_HEADER + "\n");
if (!fs.existsSync(CRYPTO_METRICS_FILE)) fs.writeFileSync(CRYPTO_METRICS_FILE, CRYPTO_CSV_HEADER + "\n");
if (!fs.existsSync(VIEW_CHANGE_AUDIT_FILE)) fs.writeFileSync(VIEW_CHANGE_AUDIT_FILE, "timestamp,validator_id,event,view,primary_id,details\n");

const csvBuffers = new Map();

function csvEscape(value) {
  if (value === null || value === undefined) return "";
  const text = String(value);
  if (text.includes(",") || text.includes('"') || text.includes("\n")) {
    return '"' + text.replace(/"/g, '""') + '"';
  }
  return text;
}

function queueCsvLine(filePath, line) {
  let buf = csvBuffers.get(filePath);
  if (!buf) {
    buf = [];
    csvBuffers.set(filePath, buf);
  }
  buf.push(line);
  if (buf.length >= 128) {
    flushCsvFile(filePath);
  }
}

function flushCsvFile(filePath) {
  const buf = csvBuffers.get(filePath);
  if (!buf || buf.length === 0) return;
  const chunk = buf.splice(0, buf.length).join("");
  try {
    fs.appendFileSync(filePath, chunk);
  } catch (error) {
    console.error(`CSV flush failed (${path.basename(filePath)}):`, error.message);
  }
}

function flushAllCsvBuffers() {
  for (const filePath of csvBuffers.keys()) {
    flushCsvFile(filePath);
  }
}

const csvFlushInterval = setInterval(flushAllCsvBuffers, 50);
csvFlushInterval.unref();
process.on("exit", flushAllCsvBuffers);

function viewChangeAudit(event, view, primaryId, details = {}) {
  const safe = JSON.stringify(details).replace(/"/g, '""');
  queueCsvLine(VIEW_CHANGE_AUDIT_FILE, `${new Date().toISOString()},${VALIDATOR_ID},${event},${view},${primaryId},"${safe}"\n`);
}

function appendPBFTMetrics(row) {
  queueCsvLine(PBFT_METRICS_FILE, row.map(csvEscape).join(",") + "\n");
}

function appendPersistenceMetric(event, block, ackSet, diskWriteMs = null, details = {}) {
  const row = [
    new Date().toISOString(),
    VALIDATOR_ID,
    NODE_ID,
    event,
    block?.txId || "",
    block?.digest || "",
    block?.index ?? "",
    ackSet?.size ?? "",
    ackSet ? [...ackSet].sort((a, b) => Number(a) - Number(b)).join(";") : "",
    diskWriteMs === null ? "" : roundMs(diskWriteMs),
    JSON.stringify(details)
  ];
  queueCsvLine(PERSISTENCE_METRICS_FILE, row.map(csvEscape).join(",") + "\n");
}

function appendCryptoMetric(operation, algorithm, latencyMs) {
  if (!CRYPTO_LOG_ENABLED || latencyMs === null || latencyMs === undefined) return;
  const line = [
    VALIDATOR_ID,
    NODE_ID,
    new Date().toISOString(),
    operation,
    algorithm,
    roundMs(latencyMs)
  ].map(csvEscape).join(",") + "\n";
  queueCsvLine(CRYPTO_METRICS_FILE, line);
}

function nowNs() {
  return process.hrtime.bigint();
}

function elapsedMs(startNs, endNs) {
  if (startNs === null || startNs === undefined || endNs === null || endNs === undefined) return null;
  return Number(endNs - startNs) / 1e6;
}

function roundMs(value) {
  if (value === null || value === undefined || Number.isNaN(value)) return "";
  return Number(value.toFixed(3));
}

function measureCrypto(operation, algorithm, fn) {
  if (!CRYPTO_LOG_ENABLED) return fn();
  const start = nowNs();
  const result = fn();
  const latency = elapsedMs(start, nowNs());
  appendCryptoMetric(operation, algorithm, latency);
  return result;
}

const uint8Ptr = ref.refType(ref.types.uint8);
const kemLibPath = process.env.PQC_KEM_LIBRARY
  ? path.resolve(process.env.PQC_KEM_LIBRARY)
  : path.join(__dirname, "r1_pqc_kem_lib.so");

const pqc = ffi.Library(kemLibPath, {
  pqc_kem_keypair: ["int", ["char", uint8Ptr, "size_t*", uint8Ptr, "size_t*"]],
  pqc_kem_encaps: ["int", ["char", uint8Ptr, uint8Ptr, "size_t*", uint8Ptr, "size_t*"]],
  pqc_kem_decaps: ["int", ["char", uint8Ptr, uint8Ptr, uint8Ptr, "size_t*"]]
});

function aesEncrypt(key, data) {
  return measureCrypto("AES_ENCRYPT", "AES-256-GCM", () => {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
    return {
      iv: iv.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
      data: encrypted.toString("base64")
    };
  });
}

function aesDecrypt(key, payload) {
  return measureCrypto("AES_DECRYPT", "AES-256-GCM", () => {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(payload.iv, "base64"));
    decipher.setAuthTag(Buffer.from(payload.tag, "base64"));
    return Buffer.concat([decipher.update(Buffer.from(payload.data, "base64")), decipher.final()]);
  });
}

function deriveAESKey(sharedSecret) {
  return measureCrypto("SHA256_KDF", "SHA-256", () => {
    return crypto.createHash("sha256").update(sharedSecret).digest();
  });
}

const STATE = { INIT: "INIT", HELLO_SENT: "HELLO_SENT", SECURE: "SECURE" };

const myPeerId = crypto.randomBytes(32);
const myPeerIdHex = myPeerId.toString("hex");
console.log("My Peer ID:", myPeerIdHex);

const pkPtr = ref.alloc(uint8Ptr);
const pkLen = ref.alloc("size_t");
const skPtr = ref.alloc(uint8Ptr);
const skLen = ref.alloc("size_t");

console.log(`Generating PQC KEM keypair (${KEM_NAME}, code=${KEM_ALGO})...`);
const keypairStart = nowNs();
const keypairResult = pqc.pqc_kem_keypair(KEM_ALGO.charCodeAt(0), pkPtr, pkLen, skPtr, skLen);
const keypairLatency = elapsedMs(keypairStart, nowNs());
appendCryptoMetric("KEYGEN", KEM_NAME, keypairLatency);
console.log("PQC KEM keypair time:", roundMs(keypairLatency), "ms");

if (keypairResult !== 0) {
  throw new Error(`PQC KEM keypair failed (${KEM_NAME}): ${keypairResult}`);
}

const publicKey = ref.reinterpret(pkPtr.deref(), pkLen.deref());
const secretKey = ref.reinterpret(skPtr.deref(), skLen.deref());
console.log(`PQC KEM keypair generated (${KEM_NAME})`);

const peers = new Map();
const txPool = new Map();
const seenTx = new Set();

const txLifecycleById = new Map();
const txDigestById = new Map();
const primaryQueuedIds = new Set();
let primaryActiveTxId = null;
let primaryActiveStartedAtMs = 0;

const txByDigest = new Map();
const pbftMetrics = new Map();
const canonicalMetricsWritten = new Set();
const commitHistory = [];
let firstCommitMs = null;
let commitCount = 0;
let rollingHeadIdx = 0;

const appEvents = new EventEmitter();
const persistenceAcks = new Map();
const localPersisted = new Set();
const persistenceQuorumReached = new Set();
const localPersistenceRetryTimers = new Map();
const localPersistenceRetryAttempts = new Map();

let primaryActiveDigest = null;
let lastQueuedRetrySignalAtMs = 0;
const primaryTxQueue = [];
let batchFlushTimer = null;

const blocksByDigest = new Map();
const blockByTxId = new Map();

let currentView = Number.parseInt(process.env.PBFT_INITIAL_VIEW || "0", 10) || 0;
const viewChangeVotes = new Map();
const viewChangeSentForView = new Set();
const appliedNewViews = new Set();
const seenProposalsByViewIndex = new Map();
const seenVotesByPhase = new Map();
const byzantineValidators = new Set();
let activeViewTimer = null;

function getPrimaryValidatorId(view = currentView) {
  const safeView = Number.isInteger(view) && view >= 0 ? view : 0;
  return String((safeView % N) + 1);
}

function isCurrentPrimary() {
  return VALIDATOR_ID === getPrimaryValidatorId(currentView);
}

function clearViewChangeTimer() {
  if (activeViewTimer) {
    clearTimeout(activeViewTimer);
    activeViewTimer = null;
  }
}

function clearBatchTimer() {
  if (batchFlushTimer) {
    clearTimeout(batchFlushTimer);
    batchFlushTimer = null;
  }
}

function armViewChangeTimer(reason = "proposal-active") {
  clearViewChangeTimer();
  if (isCurrentPrimary()) return;
  const targetView = currentView + 1;
  activeViewTimer = setTimeout(() => {
    triggerViewChange(targetView, reason);
  }, VIEW_CHANGE_TIMEOUT_MS);
  activeViewTimer.unref();
}

function recordVoteAndCheckEquivocation(view, phase, index, digest, voterKey) {
  const slotKey = `${view}:${phase}:${index}:${voterKey}`;
  const prevDigest = seenVotesByPhase.get(slotKey);
  if (prevDigest && prevDigest !== digest) {
    const valMatch = voterKey.startsWith("v:") ? voterKey.slice(2) : null;
    if (valMatch) byzantineValidators.add(valMatch);
    console.warn(`⚠️ BYZANTINE EQUIVOCATION detected in view=${view} phase=${phase} idx=${index} from ${voterKey}`);
    viewChangeAudit("EQUIVOCATION_DETECTED", view, getPrimaryValidatorId(view), { phase, index, voterKey, prevDigest, newDigest: digest });
    if (!viewChangeSentForView.has(view + 1)) {
      triggerViewChange(view + 1, "equivocation-detected");
    }
    return false;
  }
  seenVotesByPhase.set(slotKey, digest);
  return true;
}

function triggerViewChange(targetView = currentView + 1, reason = "timeout") {
  if (targetView <= currentView || viewChangeSentForView.has(targetView)) return;
  viewChangeSentForView.add(targetView);
  clearViewChangeTimer();

  const votes = ensureVoteSet(viewChangeVotes, targetView);
  votes.add(VALIDATOR_ID);

  const nextPrimary = getPrimaryValidatorId(targetView);
  console.warn(`🔄 Initiating VIEW-CHANGE -> view=${targetView} (reason=${reason}, next_primary=validator_${nextPrimary})`);
  viewChangeAudit("VIEW_CHANGE_SENT", targetView, nextPrimary, { reason, current_view: currentView });

  broadcast(null, {
    type: "PBFT_VIEW_CHANGE",
    new_view: targetView,
    validator_id: VALIDATOR_ID,
    last_committed_index: blockchain.length - 1,
    last_committed_digest: blockchain.length > 0 ? blockchain[blockchain.length - 1].digest : "GENESIS",
    reason
  });

  maybeAdoptOrAnnounceNewView(targetView);
}

function maybeAdoptOrAnnounceNewView(targetView) {
  const votes = viewChangeVotes.get(targetView);
  if (!votes || votes.size < QUORUM) return;

  const nextPrimaryId = getPrimaryValidatorId(targetView);
  if (VALIDATOR_ID === nextPrimaryId && !appliedNewViews.has(targetView)) {
    appliedNewViews.add(targetView);
    currentView = targetView;
    clearViewChangeTimer();
    primaryActiveDigest = null;
    primaryActiveTxId = null;
    primaryActiveStartedAtMs = 0;

    const proof = [...votes].sort((a, b) => Number(a) - Number(b));
    console.log(`👑 Elected as NEW PRIMARY for view=${currentView} (validator_${VALIDATOR_ID}) with quorum=${proof.length}/${N}`);
    viewChangeAudit("NEW_VIEW_ANNOUNCED", currentView, VALIDATOR_ID, { proofs: proof });

    broadcast(null, {
      type: "PBFT_NEW_VIEW",
      view: currentView,
      primary_id: VALIDATOR_ID,
      validator_id: VALIDATOR_ID,
      proofs: proof
    });

    appEvents.emit("viewChanged", {
      view: currentView,
      primary_id: VALIDATOR_ID,
      is_primary: true
    });

    for (const [txId, pendingTx] of txPool) {
      const idStr = String(txId);
      if (!blockByTxId.has(idStr) && !primaryQueuedIds.has(idStr)) {
        primaryTxQueue.push(pendingTx);
        primaryQueuedIds.add(idStr);
      }
    }
    if (primaryTxQueue.length > 1) {
      primaryTxQueue.sort((a, b) => Number(a.consensus_start_timestamp || 0) - Number(b.consensus_start_timestamp || 0));
    }

    scheduleBatchProposalDispatch(0);
  }
}

function handleViewChangeMessage(peerId, msg) {
  const peer = peers.get(peerId);
  if (!peer || peer.state !== STATE.SECURE || !peer.validatorId) return;
  const senderId = String(peer.validatorId);
  if (byzantineValidators.has(senderId)) return;

  const targetView = Number(msg.new_view);
  if (!Number.isInteger(targetView) || targetView <= currentView) return;

  const votes = ensureVoteSet(viewChangeVotes, targetView);
  votes.add(senderId);

  if (votes.size >= QUORUM && !viewChangeSentForView.has(targetView) && VALIDATOR_ID !== getPrimaryValidatorId(targetView)) {
    triggerViewChange(targetView, "quorum-observed");
  }

  maybeAdoptOrAnnounceNewView(targetView);
}

function handleNewViewMessage(peerId, msg) {
  const peer = peers.get(peerId);
  if (!peer || peer.state !== STATE.SECURE || !peer.validatorId) return;

  const newView = Number(msg.view);
  const expectedPrimary = getPrimaryValidatorId(newView);
  if (!Number.isInteger(newView) || newView < currentView) return;
  if (String(peer.validatorId) !== expectedPrimary || String(msg.primary_id) !== expectedPrimary) return;

  const proofs = Array.isArray(msg.proofs)
    ? [...new Set(msg.proofs.map(String).filter(isKnownClusterValidatorId))]
    : [];
  if (proofs.length < QUORUM) return;

  currentView = newView;
  appliedNewViews.add(newView);
  clearViewChangeTimer();
  primaryActiveDigest = null;
  primaryActiveTxId = null;
  primaryActiveStartedAtMs = 0;

  console.log(`✅ Accepted NEW_VIEW=${currentView}; active primary is now validator_${expectedPrimary}`);
  viewChangeAudit("NEW_VIEW_ACCEPTED", currentView, expectedPrimary, { proofs });

  appEvents.emit("viewChanged", {
    view: currentView,
    primary_id: expectedPrimary,
    is_primary: VALIDATOR_ID === expectedPrimary
  });
}

function trimMapOldest(map, maxEntries) {
  while (map.size > maxEntries) {
    const oldestKey = map.keys().next().value;
    if (oldestKey === undefined) break;
    map.delete(oldestKey);
  }
}

function trimSetOldest(set, maxEntries) {
  while (set.size > maxEntries) {
    const oldestVal = set.values().next().value;
    if (oldestVal === undefined) break;
    set.delete(oldestVal);
  }
}

const RECOVERY_FIELDS = [
  "index", "digest", "previousHash", "clock", "txId", "batch_tx_ids", "batch_size",
  "primary_id", "camera_id", "dataset", "sequence", "image", "image_index", "frame_id",
  "frame_file", "detection_timestamp", "detection_count", "detections", "pqc",
  "signed_payload", "tx_submission_timestamp", "source_timestamp", "signed_payload_hash"
];

function canonicalRecoveryBlock(block) {
  if (!block || typeof block !== "object" || Array.isArray(block)) return null;
  if (typeof block.canonical_json === "string") return block.canonical_json;
  if (!Number.isInteger(block.index) || typeof block.digest !== "string" || typeof block.previousHash !== "string") {
    return null;
  }
  const out = {};
  for (const key of RECOVERY_FIELDS) {
    out[key] = Object.prototype.hasOwnProperty.call(block, key) ? block[key] : null;
  }
  return JSON.stringify(out);
}

function compactBlockForMemory(block) {
  return {
    index: block.index,
    digest: block.digest,
    previousHash: block.previousHash,
    clock: block.clock,
    txId: block.txId,
    batch_tx_ids: Array.isArray(block.batch_tx_ids) ? block.batch_tx_ids : [block.txId],
    batch_size: block.batch_size || 1,
    primary_id: block.primary_id || null,
    camera_id: block.camera_id ?? null,
    dataset: block.dataset ?? null,
    sequence: block.sequence ?? null,
    image: block.image ?? null,
    image_index: block.image_index ?? null,
    frame_id: block.frame_id ?? null,
    frame_file: block.frame_file ?? null,
    detection_timestamp: block.detection_timestamp ?? null,
    detection_count: block.detection_count ?? 0,
    tx_submission_timestamp: block.tx_submission_timestamp ?? null,
    source_timestamp: block.source_timestamp ?? null,
    signed_payload_hash: block.signed_payload_hash ?? null,
    canonical_json: canonicalRecoveryBlock(block)
  };
}

let cachedFingerprintLen = -1;
let cachedFingerprintTip = "";
let cachedFingerprintValue = "";
let runningChainHash = crypto.createHash("sha256");

function extendChainHash(block) {
  runningChainHash.update(`${block.index}:${block.digest}:${block.previousHash}|`);
}

function registerBlockInMemory(block) {
  const compact = compactBlockForMemory(block);
  blockchain.push(compact);
  extendChainHash(compact);
  committedDigests.add(compact.digest);
  blocksByDigest.set(compact.digest, compact);
  const allTxIds = Array.isArray(compact.batch_tx_ids) && compact.batch_tx_ids.length
    ? compact.batch_tx_ids
    : [compact.txId];
  for (const tid of allTxIds) {
    if (tid) blockByTxId.set(String(tid), compact);
  }

  if (blockchain.length > MAX_IN_MEMORY_BLOCKS) {
    const evictCount = blockchain.length - MAX_IN_MEMORY_BLOCKS;
    for (let i = 0; i < evictCount; i++) {
      const evicted = blockchain[i];
      if (!evicted) continue;
      if (evicted.canonical_json) evicted.canonical_json = null;
      blocksByDigest.delete(evicted.digest);
      const evictedIds = Array.isArray(evicted.batch_tx_ids) ? evicted.batch_tx_ids : [evicted.txId];
      for (const tid of evictedIds) {
        if (tid) blockByTxId.delete(String(tid));
      }
    }
  }

  trimSetOldest(committedDigests, MAX_TRACKED_TX_IDS);
  trimSetOldest(seenTx, MAX_TRACKED_TX_IDS);
  trimSetOldest(canonicalMetricsWritten, MAX_TRACKED_TX_IDS);
  trimMapOldest(txLifecycleById, MAX_TRACKED_TX_IDS);
  trimMapOldest(txDigestById, MAX_TRACKED_TX_IDS);
  trimMapOldest(seenVotesByPhase, MAX_TRACKED_TX_IDS * 4);
  trimMapOldest(seenProposalsByViewIndex, MAX_TRACKED_TX_IDS);
}

function insertSortedTimestamp(arr, val) {
  let lo = 0;
  let hi = arr.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (arr[mid] <= val) lo = mid + 1;
    else hi = mid;
  }
  arr.splice(lo, 0, val);
}

function computeCommittedTPS(commitMs, eventWeight = 1) {
  if (commitCount === 0) firstCommitMs = commitMs;
  commitCount += eventWeight;

  for (let w = 0; w < eventWeight; w++) {
    if (commitHistory.length === 0 || commitMs >= commitHistory[commitHistory.length - 1]) {
      commitHistory.push(commitMs);
    } else {
      insertSortedTimestamp(commitHistory, commitMs);
    }
  }

  const WINDOW_MS = 10000;
  const cutoff = commitMs - WINDOW_MS;
  while (rollingHeadIdx < commitHistory.length && commitHistory[rollingHeadIdx] < cutoff) {
    rollingHeadIdx += 1;
  }
  if (rollingHeadIdx > 1024) {
    commitHistory.splice(0, rollingHeadIdx);
    rollingHeadIdx = 0;
  }
  const recentCount = commitHistory.length - rollingHeadIdx;
  const rollingTPS = recentCount / (WINDOW_MS / 1000);

  let processTPS = 0;
  if (commitCount > 1 && firstCommitMs !== null && commitMs > firstCommitMs) {
    processTPS = (commitCount - 1) / ((commitMs - firstCommitMs) / 1000);
  }

  return processTPS > 0 ? processTPS : rollingTPS;
}

function cleanupFinalizedDigestState(digest) {
  txByDigest.delete(digest);
  pbftMetrics.delete(digest);
  pbft.preprepares.delete(digest);
  pbft.prepares.delete(digest);
  pbft.prepared.delete(digest);
  pbft.commits.delete(digest);
  pbft.commitSent.delete(digest);
  pbft.committed.delete(digest);
  persistenceAcks.delete(digest);
  localPersisted.delete(digest);
  persistenceQuorumReached.delete(digest);
  localPersistenceRetryAttempts.delete(digest);
  const timer = localPersistenceRetryTimers.get(digest);
  if (timer) {
    clearTimeout(timer);
    localPersistenceRetryTimers.delete(digest);
  }
}

function recordCanonicalMetricsForBlock(block, options = {}) {
  const batchIds = Array.isArray(block.batch_tx_ids) && block.batch_tx_ids.length
    ? block.batch_tx_ids.map(String)
    : [String(block.txId || block.tx_id || "")].filter(Boolean);
  const batchSize = batchIds.length || 1;
  const batchJoined = batchIds.join(";");

  const commitMs = Number(options.commitTimestampMs || Date.now());
  const committedTPS = computeCommittedTPS(commitMs, batchSize);

  const items = Array.isArray(options.batchItems) && options.batchItems.length > 0
    ? options.batchItems
    : [{
        txId: String(block.txId || block.tx_id || ""),
        camera_id: block.camera_id ?? "",
        dataset: block.dataset ?? "",
        sequence: block.sequence ?? "",
        frame_id: block.frame_id ?? "",
        image_index: block.image_index ?? "",
        detection_count: block.detection_count ?? "",
        tx_submission_timestamp: block.tx_submission_timestamp || "",
        source_timestamp: block.source_timestamp ?? null
      }];

  for (const item of items) {
    const txId = String(item.txId || "");
    if (!txId || canonicalMetricsWritten.has(txId)) continue;
    canonicalMetricsWritten.add(txId);

    const sourceTs = item.source_timestamp ?? null;
    let e2eMs = options.e2eSourceToCommitMs ?? null;
    if (sourceTs !== null && Number.isFinite(Number(sourceTs))) {
      const diff = commitMs - Number(sourceTs);
      if (diff >= 0) e2eMs = diff;
    }

    appendPBFTMetrics([
      VALIDATOR_ID,
      NODE_ID,
      new Date(commitMs).toISOString(),
      block.index,
      txId,
      block.digest,
      block.primary_id || "",
      item.camera_id ?? "",
      item.dataset ?? "",
      item.sequence ?? "",
      item.frame_id ?? "",
      item.image_index ?? "",
      item.detection_count ?? "",
      item.tx_submission_timestamp || "",
      sourceTs !== null ? sourceTs : "",
      options.consensusStart ?? "",
      options.preprepareTimestamp ?? "",
      options.prepareQuorumTimestamp ?? "",
      options.commitStartTimestamp ?? "",
      options.commitQuorumTimestamp ?? commitMs,
      options.blockAppendTimestamp ?? commitMs,
      options.pbftPreprepareMs !== undefined ? roundMs(options.pbftPreprepareMs) : "",
      options.pbftPrepareMs !== undefined ? roundMs(options.pbftPrepareMs) : "",
      options.pbftCommitPhaseMs !== undefined ? roundMs(options.pbftCommitPhaseMs) : "",
      options.pbftLatencyMs !== undefined ? roundMs(options.pbftLatencyMs) : "",
      options.transactionCommitLatencyMs !== undefined ? roundMs(options.transactionCommitLatencyMs) : "",
      options.writeMs !== null && options.writeMs !== undefined ? roundMs(options.writeMs) : "",
      options.totalConsensusToDiskMs !== undefined ? roundMs(options.totalConsensusToDiskMs) : "",
      e2eMs !== null ? roundMs(e2eMs) : "",
      roundMs(committedTPS),
      batchSize,
      batchJoined
    ]);
  }
}

let chainFileFd = null;
let chainFileSize = 0;
let blocksSinceLastFsync = 0;

function ensureChainFileHandle() {
  if (chainFileFd === null) {
    chainFileFd = fs.openSync(CHAIN_FILE, "r+");
    chainFileSize = fs.fstatSync(chainFileFd).size;
  }
}

function closeChainFileHandle() {
  if (chainFileFd !== null) {
    try {
      fs.fsyncSync(chainFileFd);
      fs.closeSync(chainFileFd);
    } catch (_) {}
    chainFileFd = null;
  }
}

process.on("exit", closeChainFileHandle);

function loadBlockchain() {
  if (!fs.existsSync(CHAIN_FILE)) {
    console.log("Starting new blockchain:", CHAIN_FILE);
    fs.writeFileSync(CHAIN_FILE, "[\n]\n", "utf8");
    return [];
  }

  try {
    const data = fs.readFileSync(CHAIN_FILE, "utf8");
    if (!data.trim()) {
      fs.writeFileSync(CHAIN_FILE, "[\n]\n", "utf8");
      return [];
    }

    const chain = JSON.parse(data);
    if (!Array.isArray(chain)) {
      throw new Error("Blockchain root is not an array");
    }

    console.log("Blockchain loaded:", chain.length, "blocks");
    const keepFrom = Math.max(0, chain.length - MAX_IN_MEMORY_BLOCKS);
    return chain.map((block, idx) => {
      extendChainHash(block);
      const compact = compactBlockForMemory(block);
      if (idx < keepFrom) compact.canonical_json = null;
      return compact;
    });
  } catch (error) {
    console.error("Blockchain load error:", error.message);
    throw error;
  }
}

const blockchain = loadBlockchain();
const committedDigests = new Set();

const initialKeepFrom = Math.max(0, blockchain.length - MAX_IN_MEMORY_BLOCKS);
for (let i = 0; i < blockchain.length; i++) {
  const block = blockchain[i];
  const ids = Array.isArray(block.batch_tx_ids) && block.batch_tx_ids.length
    ? block.batch_tx_ids
    : [block.txId || block.tx_id].filter(Boolean);
  if (i >= initialKeepFrom) {
    committedDigests.add(block.digest);
    blocksByDigest.set(block.digest, block);
    for (const id of ids) {
      if (id) blockByTxId.set(String(id), block);
    }
  }
  for (const id of ids) {
    if (!id) continue;
    const txId = String(id);
    seenTx.add(txId);
    canonicalMetricsWritten.add(txId);
    txLifecycleById.set(txId, {
      state: "chain_present",
      digest: block.digest,
      block_index: block.index,
      updated_at_ms: Date.now()
    });
    if (block.digest) txDigestById.set(txId, block.digest);
  }
}
trimSetOldest(seenTx, MAX_TRACKED_TX_IDS);
trimSetOldest(canonicalMetricsWritten, MAX_TRACKED_TX_IDS);
trimMapOldest(txLifecycleById, MAX_TRACKED_TX_IDS);
trimMapOldest(txDigestById, MAX_TRACKED_TX_IDS);

function appendBlockToJsonFile(block) {
  const writeStart = nowNs();
  const serializedBlock = JSON.stringify(block);
  const isFirstBlock = blockchain.length === 0;

  ensureChainFileHandle();

  if (isFirstBlock) {
    const content = Buffer.from("[\n" + serializedBlock + "\n]\n", "utf8");
    fs.ftruncateSync(chainFileFd, 0);
    fs.writeSync(chainFileFd, content, 0, content.length, 0);
    chainFileSize = content.length;
  } else {
    if (chainFileSize < 3) {
      throw new Error("Blockchain file is unexpectedly short");
    }
    const prefixAndBlock = Buffer.from(",\n" + serializedBlock + "\n]\n", "utf8");
    const writeOffset = chainFileSize - 2;
    fs.writeSync(chainFileFd, prefixAndBlock, 0, prefixAndBlock.length, writeOffset);
    chainFileSize = writeOffset + prefixAndBlock.length;
  }

  blocksSinceLastFsync += 1;
  if (blocksSinceLastFsync >= FSYNC_EVERY_N_BLOCKS) {
    fs.fsyncSync(chainFileFd);
    blocksSinceLastFsync = 0;
  }

  return elapsedMs(writeStart, nowNs());
}

let recoveryStatus = "RECOVERING";
let recoveryRunning = false;
let recoveryScheduled = false;
let recoverySessionId = null;
const recoveryPending = new Map();
const recoveryQueuedTransactions = [];
const recoveryQueuedPBFT = [];
const recoveryQueuedPBFTKeys = new Set();
const recoveryQueuedIds = new Set();

if (!fs.existsSync(RECOVERY_AUDIT_FILE)) {
  fs.writeFileSync(RECOVERY_AUDIT_FILE, "timestamp,validator_id,event,status,details\n");
}

function recoveryAudit(event, status, details = {}) {
  const safe = JSON.stringify(details).replace(/"/g, '""');
  queueCsvLine(RECOVERY_AUDIT_FILE, `${new Date().toISOString()},${VALIDATOR_ID},${event},${status},"${safe}"\n`);
}

function readFullBlockFromDisk(index) {
  const inMem = blockchain[index];
  if (inMem && typeof inMem.canonical_json === "string") {
    try {
      return JSON.parse(inMem.canonical_json);
    } catch (_) {}
  }
  try {
    const raw = fs.readFileSync(CHAIN_FILE, "utf8");
    const chain = JSON.parse(raw);
    return Array.isArray(chain) ? chain[index] || null : null;
  } catch (_) {
    return null;
  }
}

function validateLocalChainForRecovery(chain) {
  if (!Array.isArray(chain)) return false;
  for (let i = 0; i < chain.length; i++) {
    const b = chain[i];
    if (!b || b.index !== i || typeof b.digest !== "string" || !/^[a-f0-9]{64}$/i.test(b.digest)) return false;
    const expectedPrevious = i === 0 ? "GENESIS" : chain[i - 1].digest;
    if (b.previousHash !== expectedPrevious) return false;
  }
  return true;
}

function recoveryTip(chain = blockchain) {
  const tipDigest = chain.length ? chain[chain.length - 1].digest : "GENESIS";
  let fingerprint = cachedFingerprintValue;
  if (chain === blockchain && cachedFingerprintLen === chain.length && cachedFingerprintTip === tipDigest && cachedFingerprintValue) {
    fingerprint = cachedFingerprintValue;
  } else if (chain === blockchain && chain.length > 0 && cachedFingerprintLen >= 0 && chain.length >= cachedFingerprintLen) {
    fingerprint = runningChainHash.copy().digest("hex");
    cachedFingerprintLen = chain.length;
    cachedFingerprintTip = tipDigest;
    cachedFingerprintValue = fingerprint;
  } else if (chain !== blockchain || cachedFingerprintLen !== chain.length || cachedFingerprintTip !== tipDigest) {
    const hash = crypto.createHash("sha256");
    for (let i = 0; i < chain.length; i++) {
      const b = chain[i];
      hash.update(`${b.index}:${b.digest}:${b.previousHash}|`);
    }
    fingerprint = hash.digest("hex");
    if (chain === blockchain) {
      cachedFingerprintLen = chain.length;
      cachedFingerprintTip = tipDigest;
      cachedFingerprintValue = fingerprint;
    }
  }
  return {
    chain_length: chain.length,
    tip_index: chain.length - 1,
    tip_digest: tipDigest,
    chain_fingerprint: fingerprint
  };
}

function sendRecovery(peerId, message) {
  const peer = peers.get(peerId);
  if (!peer || peer.state !== STATE.SECURE || !peer.aesKey || !peer.validatorId) return false;
  sendEncrypted(peerId, message);
  return true;
}

function handleRecoveryStatusRequest(peerId, msg) {
  const peer = peers.get(peerId);
  if (!peer || !peer.validatorId || !msg.request_id) return;
  sendRecovery(peerId, {
    type: "RECOVERY_STATUS_RESPONSE",
    request_id: msg.request_id,
    session_id: msg.session_id,
    validator_id: VALIDATOR_ID,
    ...recoveryTip()
  });
}

function handleRecoveryStatusResponse(peerId, msg) {
  const peer = peers.get(peerId);
  const pending = recoveryPending.get(msg.request_id);
  if (!peer || !peer.validatorId || !pending || pending.kind !== "status") return;
  if (msg.session_id !== pending.sessionId || String(msg.validator_id) !== peer.validatorId) return;
  if (pending.responses.has(peer.validatorId)) return;
  if (!Number.isInteger(msg.chain_length) || msg.chain_length < 0) return;
  pending.responses.set(peer.validatorId, {
    chain_length: msg.chain_length,
    tip_index: msg.tip_index,
    tip_digest: msg.tip_digest,
    chain_fingerprint: msg.chain_fingerprint
  });
}

function handleRecoveryBlockRequest(peerId, msg) {
  const peer = peers.get(peerId);
  if (!peer || !peer.validatorId || !msg.session_id || !Number.isInteger(msg.index)) return;
  const block = readFullBlockFromDisk(msg.index);
  if (!block) return;
  sendRecovery(peerId, {
    type: "RECOVERY_BLOCK_RESPONSE",
    request_id: msg.request_id,
    session_id: msg.session_id,
    validator_id: VALIDATOR_ID,
    index: msg.index,
    block
  });
}

function handleRecoveryBlockResponse(peerId, msg) {
  const peer = peers.get(peerId);
  const pending = recoveryPending.get(msg.request_id);
  if (!peer || !peer.validatorId || !pending || pending.kind !== "block") return;
  if (msg.session_id !== pending.sessionId || String(msg.validator_id) !== peer.validatorId) return;
  if (msg.index !== pending.index) return;
  const canon = canonicalRecoveryBlock(msg.block);
  if (!canon) return;
  if (!pending.candidatesByDigest.has(msg.block.digest)) {
    pending.candidatesByDigest.set(msg.block.digest, { block: msg.block, voters: new Set() });
  }
  pending.candidatesByDigest.get(msg.block.digest).voters.add(peer.validatorId);
}

function handleRecoveryAttestRequest(peerId, msg) {
  const peer = peers.get(peerId);
  if (!peer || !peer.validatorId || !msg.session_id || !msg.request_id) return;
  const block = msg.block;
  const index = msg.index;
  const localBlock = blockchain[index];
  const expectedPrevious = index === 0 ? "GENESIS" : blockchain[index - 1]?.digest;
  const localCanonical = localBlock ? canonicalRecoveryBlock(localBlock) : null;
  const valid = Number.isInteger(index) && index >= 0 && block && block.index === index &&
    block.previousHash === expectedPrevious && typeof block.digest === "string" &&
    /^[a-f0-9]{64}$/i.test(block.digest) &&
    (localCanonical ? canonicalRecoveryBlock(block) === localCanonical : Boolean(localBlock && localBlock.digest === block.digest));
  sendRecovery(peerId, {
    type: "RECOVERY_ATTEST_RESPONSE",
    request_id: msg.request_id,
    session_id: msg.session_id,
    validator_id: VALIDATOR_ID,
    index,
    digest: block?.digest || null,
    previousHash: block?.previousHash || null,
    approved: Boolean(valid)
  });
}

function handleRecoveryAttestResponse(peerId, msg) {
  const peer = peers.get(peerId);
  const pending = recoveryPending.get(msg.request_id);
  if (!peer || !peer.validatorId || !pending || pending.kind !== "attest") return;
  if (msg.session_id !== pending.sessionId || String(msg.validator_id) !== peer.validatorId) return;
  if (msg.index !== pending.index || msg.digest !== pending.digest || msg.previousHash !== pending.previousHash) return;
  if (pending.votes.has(peer.validatorId)) return;
  if (msg.approved === true) pending.votes.add(peer.validatorId);
}

function handleRecoveryMessage(peerId, msg) {
  switch (msg.type) {
    case "RECOVERY_STATUS_REQUEST": return handleRecoveryStatusRequest(peerId, msg);
    case "RECOVERY_STATUS_RESPONSE": return handleRecoveryStatusResponse(peerId, msg);
    case "RECOVERY_BLOCK_REQUEST": return handleRecoveryBlockRequest(peerId, msg);
    case "RECOVERY_BLOCK_RESPONSE": return handleRecoveryBlockResponse(peerId, msg);
    case "RECOVERY_ATTEST_REQUEST": return handleRecoveryAttestRequest(peerId, msg);
    case "RECOVERY_ATTEST_RESPONSE": return handleRecoveryAttestResponse(peerId, msg);
    default: return false;
  }
}

function waitForRecovery(predicate, timeoutMs) {
  return new Promise(resolve => {
    if (predicate()) return resolve(true);
    const start = Date.now();
    const poll = () => {
      if (predicate()) return resolve(true);
      if (Date.now() - start >= timeoutMs) return resolve(false);
      setTimeout(poll, 5);
    };
    poll();
  });
}

function requestRecoveryStatuses(sessionId) {
  return new Promise(resolve => {
    const requestId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString("hex");
    const pending = { kind: "status", sessionId, responses: new Map() };
    recoveryPending.set(requestId, pending);
    pending.responses.set(VALIDATOR_ID, recoveryTip());
    for (const [peerId, peer] of peers) {
      if (peer.state === STATE.SECURE && peer.validatorId) {
        sendRecovery(peerId, { type: "RECOVERY_STATUS_REQUEST", request_id: requestId, session_id: sessionId });
      }
    }
    waitForRecovery(() => pending.responses.size >= N || pending.responses.size >= RECOVERY_QUORUM, 300).then(() => {
      recoveryPending.delete(requestId);
      resolve([...pending.responses.entries()]);
    });
  });
}

function requestRecoveryBlock(index, sessionId) {
  return new Promise(resolve => {
    const requestId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString("hex");
    const pending = { kind: "block", sessionId, index, candidatesByDigest: new Map() };
    recoveryPending.set(requestId, pending);
    for (const [peerId, peer] of peers) {
      if (peer.state === STATE.SECURE && peer.validatorId) {
        sendRecovery(peerId, { type: "RECOVERY_BLOCK_REQUEST", request_id: requestId, session_id: sessionId, index });
      }
    }
    waitForRecovery(() => {
      for (const entry of pending.candidatesByDigest.values()) {
        if (entry.voters.size >= RECOVERY_ATTEST_QUORUM) return true;
      }
      return false;
    }, 300).then(() => {
      recoveryPending.delete(requestId);
      const ranked = [...pending.candidatesByDigest.values()].sort((a, b) => b.voters.size - a.voters.size);
      resolve(ranked.length ? ranked[0].block : null);
    });
  });
}

function requestRecoveryAttestations(block, sessionId) {
  return new Promise(resolve => {
    const requestId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString("hex");
    const pending = { kind: "attest", sessionId, index: block.index, digest: block.digest, previousHash: block.previousHash, votes: new Set() };
    recoveryPending.set(requestId, pending);
    for (const [peerId, peer] of peers) {
      if (peer.state === STATE.SECURE && peer.validatorId) {
        sendRecovery(peerId, { type: "RECOVERY_ATTEST_REQUEST", request_id: requestId, session_id: sessionId, index: block.index, block });
      }
    }
    waitForRecovery(() => pending.votes.size >= RECOVERY_ATTEST_QUORUM, 300).then(() => {
      recoveryPending.delete(requestId);
      resolve([...pending.votes]);
    });
  });
}

function appendRecoveredBlockAtomic(block) {
  const expectedIndex = blockchain.length;
  const expectedPrevious = expectedIndex === 0 ? "GENESIS" : blockchain[expectedIndex - 1].digest;
  const canonicalJson = canonicalRecoveryBlock(block);
  if (block.index !== expectedIndex || block.previousHash !== expectedPrevious || !canonicalJson) {
    throw new Error("Recovered block linkage/schema validation failed");
  }
  const persistedBlock = JSON.parse(canonicalJson);
  appendBlockToJsonFile(persistedBlock);

  registerBlockInMemory(persistedBlock);
  localPersisted.add(persistedBlock.digest);
  const nowMs = Date.now();
  const ids = Array.isArray(persistedBlock.batch_tx_ids) && persistedBlock.batch_tx_ids.length
    ? persistedBlock.batch_tx_ids
    : [persistedBlock.txId];
  for (const tid of ids) {
    txLifecycleById.set(String(tid), {
      state: "local_persisted",
      digest: persistedBlock.digest,
      block_index: persistedBlock.index,
      updated_at_ms: nowMs
    });
  }
  recordCanonicalMetricsForBlock(persistedBlock, {
    commitTimestampMs: nowMs,
    blockAppendTimestamp: nowMs
  });
  const ackSet = ensureVoteSet(persistenceAcks, persistedBlock.digest);
  ackSet.add(VALIDATOR_ID);
  appendPersistenceMetric("RECOVERY_LOCAL_PERSISTED", persistedBlock, ackSet, null, {
    recovery: true,
    durable_write: true
  });
  for (const tid of ids) {
    broadcast(null, {
      type: "PERSIST_ACK",
      validator_id: VALIDATOR_ID,
      tx_id: tid,
      batch_tx_ids: ids,
      digest: persistedBlock.digest,
      block_index: persistedBlock.index,
      persisted_at_ms: nowMs,
      durable_write: true,
      recovered: true
    });
  }
}

function flushRecoveryQueuedTransactions() {
  const queuedPBFT = recoveryQueuedPBFT.splice(0);
  recoveryQueuedPBFTKeys.clear();
  for (const item of queuedPBFT) handlePBFT(item.peerId, item.msg);

  const queued = recoveryQueuedTransactions.splice(0);
  recoveryQueuedIds.clear();
  for (const item of queued) {
    if (item.kind === "local") submitTx(item.tx);
    else handleTx(item.peerId, item.tx);
  }
}

function setRecoveryReady(reason) {
  recoveryStatus = "READY";
  recoveryAudit("RECOVERY_COMPLETE", "READY", { reason, ...recoveryTip() });
  flushRecoveryQueuedTransactions();
}

async function runDistributedRecovery(forceSync = false) {
  if (recoveryRunning) return;
  if (!forceSync && recoveryStatus === "READY") return;
  const securePeers = [...peers.values()].filter(p => p.state === STATE.SECURE && p.validatorId);
  if (securePeers.length < 1) return;
  recoveryRunning = true;
  recoveryStatus = "RECOVERING";
  const sessionId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString("hex");
  recoverySessionId = sessionId;
  recoveryAudit("RECOVERY_START", "RUNNING", { session_id: sessionId, ...recoveryTip() });
  let moreBehind = false;
  try {
    if (!validateLocalChainForRecovery(blockchain)) throw new Error("Local chain prefix is invalid; automatic append recovery is unsafe");
    const statuses = await requestRecoveryStatuses(sessionId);
    const groups = new Map();
    for (const [validatorId, tip] of statuses) {
      const key = `${tip.chain_length}:${tip.tip_digest}:${tip.chain_fingerprint}`;
      if (!groups.has(key)) groups.set(key, { tip, validators: [] });
      groups.get(key).validators.push(validatorId);
    }
    const majority = [...groups.values()].sort((a, b) => b.validators.length - a.validators.length)[0];
    if (!majority || majority.validators.length < RECOVERY_MAJORITY_MIN) {
      setRecoveryReady("initial cluster ready");
      return;
    }
    const targetLength = majority.tip.chain_length;
    if (targetLength <= blockchain.length) {
      setRecoveryReady("chain aligned with quorum");
      return;
    }
    const BATCH_SIZE = 16;
    for (let startIdx = blockchain.length; startIdx < targetLength; startIdx += BATCH_SIZE) {
      const endIdx = Math.min(targetLength, startIdx + BATCH_SIZE);
      const batchIndices = [];
      for (let i = startIdx; i < endIdx; i++) batchIndices.push(i);
      const candidates = await Promise.all(batchIndices.map(i => requestRecoveryBlock(i, sessionId)));

      let broken = false;
      for (let k = 0; k < candidates.length; k++) {
        const index = batchIndices[k];
        const candidate = candidates[k];
        if (!candidate) {
          broken = true;
          moreBehind = true;
          break;
        }
        const expectedPrevious = index === 0 ? "GENESIS" : blockchain[index - 1].digest;
        if (candidate.index !== index || candidate.previousHash !== expectedPrevious || !canonicalRecoveryBlock(candidate)) {
          broken = true;
          break;
        }
        const votes = await requestRecoveryAttestations(candidate, sessionId);
        if (votes.length < RECOVERY_ATTEST_QUORUM) {
          broken = true;
          moreBehind = true;
          break;
        }
        appendRecoveredBlockAtomic(candidate);
        recoveryAudit("BLOCK_APPEND", "COMMITTED", { session_id: sessionId, index, digest: candidate.digest, previousHash: candidate.previousHash, attesting_validators: votes });
      }
      if (broken) break;
    }
    if (chainFileFd !== null) {
      try {
        fs.fsyncSync(chainFileFd);
        blocksSinceLastFsync = 0;
      } catch (_) {}
    }
    setRecoveryReady(moreBehind ? "partial recovery; catchup scheduled" : "recovery finished");
  } catch (error) {
    setRecoveryReady("fallback ready after recovery error");
  } finally {
    recoveryRunning = false;
    if (moreBehind || recoveryQueuedPBFT.length > 0) {
      scheduleDistributedRecovery(true);
    }
  }
}

function scheduleDistributedRecovery(forceSync = false) {
  if (recoveryScheduled) return;
  if (!forceSync && recoveryStatus === "READY") return;
  recoveryScheduled = true;
  setTimeout(async () => {
    recoveryScheduled = false;
    await runDistributedRecovery(forceSync);
  }, 10);
}

function isReady() {
  if (recoveryStatus === "READY") return true;
  if ((Date.now() - processStartedAtMs) >= STARTUP_GRACE_MS) {
    recoveryStatus = "READY";
    flushRecoveryQueuedTransactions();
    return true;
  }
  return false;
}

function getRecoveryStatus() { return { status: recoveryStatus, ...recoveryTip() }; }

if (!validateLocalChainForRecovery(blockchain)) {
  recoveryAudit("LOCAL_CHAIN_VALIDATION", "FAILED", { reason: "invalid index/previousHash/digest sequence" });
} else {
  recoveryAudit("LOCAL_CHAIN_VALIDATION", "PASSED", recoveryTip());
}

function validateBlockchainFile() {
  const data = fs.readFileSync(CHAIN_FILE, "utf8");
  const chain = JSON.parse(data);
  if (!Array.isArray(chain)) throw new Error("Blockchain is not a JSON array");
  return chain.length;
}

const pbft = {
  preprepares: new Set(),
  prepares: new Map(),
  prepared: new Set(),
  commits: new Map(),
  commitSent: new Set(),
  committed: new Set()
};

function replaceDuplicateValidatorConnections(remoteValidatorId, currentPeerId) {
  for (const [otherPeerId, otherPeer] of peers) {
    if (otherPeerId !== currentPeerId && otherPeer.validatorId === remoteValidatorId) {
      try {
        if (otherPeer.conn && !otherPeer.conn.destroyed) {
          otherPeer.conn.destroy();
        }
      } catch (_) {}
      peers.delete(otherPeerId);
    }
  }
}

function getVoterKey(peerId) {
  if (peerId === myPeerIdHex) return `v:${VALIDATOR_ID}`;
  const peer = peers.get(peerId);
  if (peer && peer.validatorId) return `v:${peer.validatorId}`;
  return `p:${peerId}`;
}

function getSecurePeerCount() {
  const uniqueValidators = new Set([VALIDATOR_ID]);
  for (const peer of peers.values()) {
    if (peer.state === STATE.SECURE && peer.validatorId) {
      uniqueValidators.add(String(peer.validatorId));
    }
  }
  return uniqueValidators.size;
}

function isClusterQuorumConnected() {
  return getSecurePeerCount() >= QUORUM;
}

const swarm = Swarm(defaults({ id: myPeerId }));

(async () => {
  let port;
  if (P2P_PORT_BASE > 0 && /^\d+$/.test(VALIDATOR_ID)) {
    const preferredPort = P2P_PORT_BASE + Number(VALIDATOR_ID);
    try {
      port = await getPort({ port: preferredPort });
    } catch (_) {
      port = await getPort();
    }
  } else {
    port = await getPort();
  }
  swarm.listen(port);
  swarm.join(NETWORK_NAME);

  console.log(`Validator ${VALIDATOR_ID} (${NODE_ID}) listening on ${port}`);
  console.log(`PBFT N=${N}, F=${F}, quorum=${QUORUM}, initial_view=${currentView}, primary=${getPrimaryValidatorId(currentView)}, KEM=${KEM_NAME}(${KEM_ALGO})`);

  swarm.on("connection", (conn, info) => {
    const peerId = info.id.toString("hex");
    if (peers.has(peerId)) {
      const existing = peers.get(peerId);
      try {
        if (existing?.conn && existing.conn !== conn) {
          existing.conn.destroy();
        }
      } catch (_) {}
      peers.delete(peerId);
    }

    try {
      if (typeof conn.setKeepAlive === "function") conn.setKeepAlive(true, 5000);
      if (typeof conn.setNoDelay === "function") conn.setNoDelay(true);
    } catch (_) {}

    const peerEntry = {
      conn,
      state: STATE.INIT,
      aesKey: null,
      validatorId: null,
      recvBuffer: "",
      inbox: [],
      sendQueue: [],
      draining: false
    };
    peers.set(peerId, peerEntry);

    conn.on("drain", () => {
      peerEntry.draining = false;
      flushPeerSendQueue(peerId);
    });
    conn.on("data", data => handleRaw(peerId, data));
    conn.on("close", () => {
      const p = peers.get(peerId);
      if (p && p.conn === conn) peers.delete(peerId);
    });
    conn.on("error", error => {
      const p = peers.get(peerId);
      if (p && p.conn === conn) {
        try { conn.destroy(); } catch (_) {}
        peers.delete(peerId);
      }
      if (error && (error.code === "EPIPE" || error.code === "ECONNRESET")) {
        return;
      }
      console.error("Peer connection error:", error.message);
    });

    if (peerId > myPeerIdHex) {
      startHandshake(peerId);
    }
  });
})();

function startHandshake(peerId) {
  const peer = peers.get(peerId);
  if (!peer || peer.state !== STATE.INIT) return;

  send(peerId, {
    type: "HELLO",
    validator_id: VALIDATOR_ID,
    peer_id: myPeerIdHex,
    kem_algo: KEM_ALGO,
    kem_name: KEM_NAME,
    pk: publicKey.toString("base64")
  });

  peer.state = STATE.HELLO_SENT;
}

function handleRaw(peerId, raw) {
  const peer = peers.get(peerId);
  if (!peer) return;

  peer.recvBuffer += raw.toString();
  let index;

  while ((index = peer.recvBuffer.indexOf("\n")) >= 0) {
    const line = peer.recvBuffer.slice(0, index);
    peer.recvBuffer = peer.recvBuffer.slice(index + 1);
    if (!line.trim()) continue;

    try {
      const message = JSON.parse(line);
      handleMessage(peerId, message);
    } catch (error) {
      console.error("Invalid peer JSON:", error.message);
    }
  }
}

function handleMessage(peerId, msg) {
  const peer = peers.get(peerId);
  if (!peer) return;

  if (msg.type === "HELLO" && peer.state === STATE.INIT) {
    try {
      if (msg.peer_id !== peerId) throw new Error("HELLO peer_id mismatch");
      if (msg.kem_algo && String(msg.kem_algo) !== KEM_ALGO) {
        throw new Error(`KEM mismatch: local=${KEM_ALGO}(${KEM_NAME}), remote=${msg.kem_algo}(${msg.kem_name || ""})`);
      }
      const remoteValidatorId = String(msg.validator_id || "");
      if (!isValidRemoteValidatorId(remoteValidatorId)) {
        throw new Error("Invalid or duplicate validator identity in HELLO");
      }
      replaceDuplicateValidatorConnections(remoteValidatorId, peerId);
      peer.validatorId = remoteValidatorId;

      const peerPK = Buffer.from(msg.pk, "base64");
      const ctPtr = ref.alloc(uint8Ptr);
      const ctLen = ref.alloc("size_t");
      const ssPtr = ref.alloc(uint8Ptr);
      const ssLen = ref.alloc("size_t");

      const encapsStart = nowNs();
      const ret = pqc.pqc_kem_encaps(KEM_ALGO.charCodeAt(0), peerPK, ctPtr, ctLen, ssPtr, ssLen);
      appendCryptoMetric("ENCAPS", KEM_NAME, elapsedMs(encapsStart, nowNs()));

      if (ret !== 0) throw new Error(`KEM encapsulation failed (${KEM_NAME}): ${ret}`);

      const ct = ref.reinterpret(ctPtr.deref(), ctLen.deref());
      const ss = ref.reinterpret(ssPtr.deref(), ssLen.deref());

      peer.aesKey = deriveAESKey(ss);
      peer.state = STATE.SECURE;
      scheduleDistributedRecovery(true);
      appEvents.emit("securePeerConnected", {
        peer_id: peerId,
        validator_id: remoteValidatorId,
        secure_validators: getSecurePeerCount(),
        quorum: QUORUM
      });
      console.log(`Secure channel (${KEM_NAME}): validator_${remoteValidatorId} | connected=${getSecurePeerCount()}/${N}`);

      send(peerId, {
        type: "CIPHERTEXT",
        validator_id: VALIDATOR_ID,
        peer_id: myPeerIdHex,
        kem_algo: KEM_ALGO,
        ct: ct.toString("base64")
      });
    } catch (error) {
      console.error("HELLO processing error:", error.message);
    }
    return;
  }

  if (msg.type === "CIPHERTEXT" && peer.state === STATE.HELLO_SENT) {
    try {
      if (msg.peer_id !== peerId) throw new Error("CIPHERTEXT peer_id mismatch");
      if (msg.kem_algo && String(msg.kem_algo) !== KEM_ALGO) {
        throw new Error(`KEM mismatch in CIPHERTEXT: local=${KEM_ALGO}, remote=${msg.kem_algo}`);
      }
      const remoteValidatorId = String(msg.validator_id || "");
      if (!isValidRemoteValidatorId(remoteValidatorId)) {
        throw new Error("Invalid or duplicate validator identity in CIPHERTEXT");
      }
      replaceDuplicateValidatorConnections(remoteValidatorId, peerId);
      peer.validatorId = remoteValidatorId;

      const ct = Buffer.from(msg.ct, "base64");
      const ssPtr = ref.alloc(uint8Ptr);
      const ssLen = ref.alloc("size_t");

      const decapsStart = nowNs();
      const ret = pqc.pqc_kem_decaps(KEM_ALGO.charCodeAt(0), ct, secretKey, ssPtr, ssLen);
      appendCryptoMetric("DECAPS", KEM_NAME, elapsedMs(decapsStart, nowNs()));

      if (ret !== 0) throw new Error(`KEM decapsulation failed (${KEM_NAME}): ${ret}`);

      const ss = ref.reinterpret(ssPtr.deref(), ssLen.deref());
      peer.aesKey = deriveAESKey(ss);
      peer.state = STATE.SECURE;
      scheduleDistributedRecovery(true);
      appEvents.emit("securePeerConnected", {
        peer_id: peerId,
        validator_id: remoteValidatorId,
        secure_validators: getSecurePeerCount(),
        quorum: QUORUM
      });
      console.log(`Secure channel (${KEM_NAME}): validator_${remoteValidatorId} | connected=${getSecurePeerCount()}/${N}`);
    } catch (error) {
      console.error("CIPHERTEXT processing error:", error.message);
    }
    return;
  }

  if (msg.type === "DATA" && peer.state === STATE.SECURE) {
    try {
      const decrypted = aesDecrypt(peer.aesKey, msg.payload);
      const plain = JSON.parse(decrypted.toString("utf8"));
      peer.inbox.push(plain);
      processInbox(peerId);
    } catch (error) {
      console.error("AES decrypt error:", error.message);
    }
  }
}

function processInbox(peerId) {
  const peer = peers.get(peerId);
  if (!peer) return;
  while (peer.inbox.length) {
    handleSecure(peerId, peer.inbox.shift());
  }
}

function handleSecure(peerId, msg) {
  if (msg.type === "PBFT_VIEW_CHANGE") {
    handleViewChangeMessage(peerId, msg);
    return;
  }
  if (msg.type === "PBFT_NEW_VIEW") {
    handleNewViewMessage(peerId, msg);
    return;
  }
  if (typeof msg.type === "string" && msg.type.startsWith("RECOVERY_")) {
    handleRecoveryMessage(peerId, msg);
    return;
  }
  if (msg.type === "TX") {
    handleTx(peerId, msg.tx);
    return;
  }
  if (msg.type === "PERSIST_ACK") {
    handlePersistenceAck(peerId, msg);
    return;
  }
  if (typeof msg.type === "string" && msg.type.startsWith("PBFT_")) {
    handlePBFT(peerId, msg);
    return;
  }
  if (msg.type === "TX_STATUS_QUERY") {
    handleTxStatusQuery(peerId, msg);
    return;
  }
  if (msg.type === "TX_STATUS_RESPONSE") {
    handleTxStatusResponse(peerId, msg);
    return;
  }
}

function handleTx(peerId, tx) {
  if (!tx || !tx.id) return;
  const txId = String(tx.id);
  if (blockByTxId.has(txId)) return;
  if (!seenTx.has(txId)) {
    seenTx.add(txId);
    trimSetOldest(seenTx, MAX_TRACKED_TX_IDS);
  }
  if (!tx.consensus_start_timestamp) tx.consensus_start_timestamp = Date.now();
  txPool.set(txId, tx);

  if (isCurrentPrimary()) {
    enqueuePrimaryTx(tx);
  } else {
    armViewChangeTimer(`tx-pending:${txId}`);
  }
}

function getSourceTimestampMs(tx) {
  if (!tx) return null;
  const st = tx.source_timing;
  if (st && typeof st === "object") {
    const candidates = [
      st.source_timestamp_ms, st.sourceTimestampMs, st.camera_source_timestamp_ms,
      st.camera_timestamp_ms, st.timestamp_ms, st.source_timestamp,
      st.camera_source_timestamp, st.camera_timestamp, st.timestamp
    ];
    for (const value of candidates) {
      const parsed = Number(value);
      if (Number.isFinite(parsed) && parsed > 0) return normalizeTimestampMs(parsed);
    }
  }
  const directCandidates = [
    tx.source_timestamp_ms, tx.sourceTimestampMs, tx.camera_source_timestamp_ms,
    tx.camera_timestamp_ms, tx.source_timestamp, tx.camera_source_timestamp
  ];
  for (const value of directCandidates) {
    const parsed = Number(value);
    if (Number.isFinite(parsed) && parsed > 0) return normalizeTimestampMs(parsed);
  }
  return null;
}

function normalizeTimestampMs(value) {
  if (!Number.isFinite(value)) return null;
  if (value > 1e17) return value / 1e6;
  if (value > 1e14) return value / 1e3;
  if (value < 1e11) return value * 1000;
  return value;
}

function enqueuePrimaryTx(tx) {
  const txId = String(tx.id);
  if (blockByTxId.has(txId) || primaryActiveTxId === txId) return true;
  if (!primaryQueuedIds.has(txId)) {
    primaryTxQueue.push(tx);
    primaryQueuedIds.add(txId);
    txLifecycleById.set(txId, { state: "queued", updated_at_ms: Date.now() });
  }
  if (primaryActiveDigest === null) {
    if (primaryTxQueue.length >= BATCH_MAX_TX || BATCH_WINDOW_MS <= 1) {
      scheduleBatchProposalDispatch(0);
    } else {
      scheduleBatchProposalDispatch(BATCH_WINDOW_MS);
    }
  }
  return true;
}

function scheduleBatchProposalDispatch(delayMs = BATCH_WINDOW_MS) {
  if (primaryActiveDigest !== null || primaryTxQueue.length === 0) return;
  if (delayMs <= 0) {
    clearBatchTimer();
    setImmediate(flushBatchProposal);
    return;
  }
  if (!batchFlushTimer) {
    batchFlushTimer = setTimeout(() => {
      batchFlushTimer = null;
      flushBatchProposal();
    }, delayMs);
    batchFlushTimer.unref();
  }
}

function flushBatchProposal() {
  if (!isCurrentPrimary() || primaryActiveDigest !== null || primaryTxQueue.length === 0) return;
  const batch = [];
  while (batch.length < BATCH_MAX_TX && primaryTxQueue.length > 0) {
    const item = primaryTxQueue.shift();
    if (item && item.id) {
      primaryQueuedIds.delete(String(item.id));
      if (!blockByTxId.has(String(item.id))) {
        batch.push(item);
      }
    }
  }
  if (batch.length === 0) return;
  if (batch.length === 1) {
    startPBFT(batch[0]);
  } else {
    startPBFTBatch(batch);
  }
}

function advancePrimaryQueue() {
  primaryActiveDigest = null;
  primaryActiveTxId = null;
  primaryActiveStartedAtMs = 0;
  if (primaryTxQueue.length > 0) {
    scheduleBatchProposalDispatch(primaryTxQueue.length >= BATCH_MAX_TX ? 0 : BATCH_WINDOW_MS);
  }
}

const activeProposalWatchdog = setInterval(() => {
  if (!isCurrentPrimary() || primaryActiveDigest === null) return;
  const elapsed = Date.now() - primaryActiveStartedAtMs;
  if (committedDigests.has(primaryActiveDigest) && !STRICT_PERSIST_QUORUM_GATE) {
    advancePrimaryQueue();
    return;
  }
  if (elapsed > ACTIVE_PROPOSAL_STALL_MS) {
    const stalledDigest = primaryActiveDigest;
    retryProposalByDigest(stalledDigest, "watchdog-stall-retry");
    if (elapsed > Math.max(3000, ACTIVE_PROPOSAL_STALL_MS * 6)) {
      advancePrimaryQueue();
    }
  }
}, 120);
activeProposalWatchdog.unref();

const staleStateSweeper = setInterval(() => {
  const nowMs = Date.now();
  for (const [digest, metrics] of pbftMetrics) {
    const ageMs = nowMs - Number(metrics.pbft_start_timestamp || nowMs);
    if (ageMs > 30000 && digest !== primaryActiveDigest) {
      cleanupFinalizedDigestState(digest);
    }
  }
  for (const [txId, tx] of txPool) {
    const ageMs = nowMs - Number(tx.consensus_start_timestamp || nowMs);
    if (ageMs > 30000 && String(txId) !== primaryActiveTxId && !primaryQueuedIds.has(String(txId))) {
      txPool.delete(txId);
    }
  }
}, 5000);
staleStateSweeper.unref();

function buildProposalEnvelope(batchTxs, previousHash) {
  const lead = batchTxs[0];
  const ids = batchTxs.map(t => String(t.id));
  const totalDetections = batchTxs.reduce((acc, t) => acc + Number(t.detection_count ?? (Array.isArray(t.detections) ? t.detections.length : 0)), 0);
  const cameras = [...new Set(batchTxs.map(t => t.camera_id).filter(Boolean))];
  const envelope = {
    ...lead,
    id: ids[0],
    batch_tx_ids: ids,
    batch_size: batchTxs.length,
    batch_items: batchTxs.map(t => ({
      txId: String(t.id),
      camera_id: t.camera_id ?? null,
      dataset: t.dataset ?? null,
      sequence: t.sequence ?? null,
      frame_id: t.frame_id ?? null,
      image_index: t.image_index ?? null,
      detection_count: t.detection_count ?? (Array.isArray(t.detections) ? t.detections.length : 0),
      tx_submission_timestamp: t.tx_submission_timestamp || t.consensus_start_timestamp || null,
      source_timestamp: getSourceTimestampMs(t)
    })),
    camera_id: cameras.length > 1 ? cameras.join(",") : (lead.camera_id ?? null),
    detection_count: totalDetections,
    primary_id: myPeerIdHex,
    block_proposal: {
      index: blockchain.length,
      previous_hash: previousHash,
      view: currentView,
      block_timestamp: Number(lead.blockchain_timestamp || lead.tx_submission_timestamp || Date.now())
    }
  };
  return envelope;
}

function startPBFTBatch(batchTxs) {
  if (!isCurrentPrimary()) {
    console.error(`Only active primary (validator_${getPrimaryValidatorId(currentView)}) for view=${currentView} is authorized to start PBFT PRE-PREPARE`);
    return false;
  }
  if (BYZANTINE_MODE === "silent_primary") {
    console.warn(`⚠️ [BYZANTINE_MODE=silent_primary] validator_${VALIDATOR_ID} dropping PRE-PREPARE for batch=${batchTxs.map(t => t.id).join(",")}`);
    return true;
  }

  const previousHash = blockchain.length > 0 ? blockchain[blockchain.length - 1].digest : "GENESIS";
  const tx = buildProposalEnvelope(batchTxs, previousHash);
  const txId = String(tx.id);
  const digest = hash(tx);

  if (pbftMetrics.has(digest)) {
    return retryProposalByDigest(digest, "startPBFTBatch-existing");
  }

  primaryActiveDigest = digest;
  primaryActiveTxId = txId;
  primaryActiveStartedAtMs = Date.now();
  txByDigest.set(digest, tx);
  for (const item of batchTxs) {
    txDigestById.set(String(item.id), digest);
    txLifecycleById.set(String(item.id), { state: "active", digest, updated_at_ms: Date.now() });
  }

  const wallClockNow = Date.now();
  const monotonicNow = nowNs();
  const sourceTimestamp = getSourceTimestampMs(tx);

  pbftMetrics.set(digest, {
    tx_id: tx.id,
    primary_id: tx.primary_id,
    view: currentView,
    tx_submission_timestamp: tx.tx_submission_timestamp || tx.consensus_start_timestamp || wallClockNow,
    source_timestamp: sourceTimestamp,
    pbft_start_timestamp: wallClockNow,
    preprepare_timestamp: wallClockNow,
    prepare_quorum_timestamp: null,
    commit_start_timestamp: null,
    commit_quorum_timestamp: null,
    committed_timestamp: null,
    block_append_timestamp: null,
    start_ns: monotonicNow,
    preprepare_ns: monotonicNow,
    prepare_quorum_ns: null,
    commit_start_ns: null,
    commit_quorum_ns: null,
    block_append_ns: null
  });

  pbft.preprepares.add(digest);
  pbft.prepares.set(digest, new Set([getVoterKey(myPeerIdHex)]));

  broadcast(null, {
    type: "PBFT_PREPREPARE",
    view: currentView,
    digest,
    tx,
    primary_id: tx.primary_id
  });

  broadcast(null, {
    type: "PBFT_PREPARE",
    view: currentView,
    index: tx.block_proposal.index,
    digest,
    primary_id: tx.primary_id
  });

  return true;
}

function startPBFT(tx) {
  if (!isCurrentPrimary()) {
    console.error(`Only active primary (validator_${getPrimaryValidatorId(currentView)}) for view=${currentView} is authorized to start PBFT PRE-PREPARE`);
    return false;
  }

  if (BYZANTINE_MODE === "silent_primary") {
    console.warn(`⚠️ [BYZANTINE_MODE=silent_primary] validator_${VALIDATOR_ID} dropping PRE-PREPARE for tx=${tx.id}`);
    return true;
  }

  const txId = String(tx.id);
  if (primaryActiveDigest !== null) {
    enqueuePrimaryTx(tx);
    return true;
  }

  primaryQueuedIds.delete(txId);

  const previousHash = blockchain.length > 0 ? blockchain[blockchain.length - 1].digest : "GENESIS";
  tx.primary_id = myPeerIdHex;
  tx.block_proposal = {
    index: blockchain.length,
    previous_hash: previousHash,
    view: currentView,
    block_timestamp: Number(tx.blockchain_timestamp || tx.tx_submission_timestamp || Date.now())
  };

  const digest = hash(tx);

  if (pbftMetrics.has(digest)) {
    return retryProposalByDigest(digest, "startPBFT-existing");
  }

  primaryActiveDigest = digest;
  primaryActiveTxId = txId;
  primaryActiveStartedAtMs = Date.now();
  txByDigest.set(digest, tx);
  txDigestById.set(txId, digest);
  txLifecycleById.set(txId, { state: "active", digest, updated_at_ms: Date.now() });

  const wallClockNow = Date.now();
  const monotonicNow = nowNs();
  const sourceTimestamp = getSourceTimestampMs(tx);

  pbftMetrics.set(digest, {
    tx_id: tx.id,
    primary_id: tx.primary_id,
    view: currentView,
    tx_submission_timestamp: tx.tx_submission_timestamp || tx.consensus_start_timestamp || wallClockNow,
    source_timestamp: sourceTimestamp,
    pbft_start_timestamp: wallClockNow,
    preprepare_timestamp: wallClockNow,
    prepare_quorum_timestamp: null,
    commit_start_timestamp: null,
    commit_quorum_timestamp: null,
    committed_timestamp: null,
    block_append_timestamp: null,
    start_ns: monotonicNow,
    preprepare_ns: monotonicNow,
    prepare_quorum_ns: null,
    commit_start_ns: null,
    commit_quorum_ns: null,
    block_append_ns: null
  });

  pbft.preprepares.add(digest);
  pbft.prepares.set(digest, new Set([getVoterKey(myPeerIdHex)]));

  if (BYZANTINE_MODE === "equivocate_primary") {
    console.warn(`⚠️ [BYZANTINE_MODE=equivocate_primary] Sending conflicting PRE-PREPARE proposals for index=${tx.block_proposal.index}`);
    const peerIds = [...peers.entries()].filter(([, p]) => p.state === STATE.SECURE).map(([id]) => id);
    peerIds.forEach((pid, idx) => {
      const variantTx = JSON.parse(JSON.stringify(tx));
      variantTx.block_proposal.block_timestamp += idx * 1000;
      const variantDigest = hash(variantTx);
      sendEncrypted(pid, {
        type: "PBFT_PREPREPARE",
        view: currentView,
        digest: variantDigest,
        tx: variantTx,
        primary_id: myPeerIdHex
      });
    });
    return true;
  }

  broadcast(null, {
    type: "PBFT_PREPREPARE",
    view: currentView,
    digest,
    tx,
    primary_id: tx.primary_id
  });

  broadcast(null, {
    type: "PBFT_PREPARE",
    view: currentView,
    index: tx.block_proposal.index,
    digest,
    primary_id: tx.primary_id
  });

  return true;
}

function reemitPersistenceQuorumEvent(block) {
  if (!block || !isCurrentPrimary()) return;
  const ackSet = persistenceAcks.get(block.digest) || new Set([VALIDATOR_ID]);
  const allIds = getAllClusterValidatorIds();
  const sortedAcks = [...ackSet].sort((a, b) => Number(a) - Number(b));
  const validators = sortedAcks.length >= QUORUM ? sortedAcks : allIds.slice(0, Math.max(QUORUM, sortedAcks.length));
  const batchIds = Array.isArray(block.batch_tx_ids) && block.batch_tx_ids.length
    ? block.batch_tx_ids
    : [block.txId];
  for (const tid of batchIds) {
    appEvents.emit("persistenceQuorum", {
      validator_id: VALIDATOR_ID,
      cluster_size: N,
      view: currentView,
      tx_id: tid,
      batch_tx_ids: batchIds,
      digest: block.digest,
      block_index: block.index,
      required_quorum: QUORUM,
      ack_count: validators.length,
      ack_validators: validators,
      persistence_status: "PERSISTED_QUORUM",
      timestamp_ms: Date.now(),
      reemitted: true
    });
  }
}

function retryProposalByDigest(digest, reason = "recovery") {
  if (!isCurrentPrimary() || !digest) return false;
  if (persistenceQuorumReached.has(digest) || committedDigests.has(digest)) {
    const existing = blocksByDigest.get(digest);
    if (existing) {
      const batchIds = Array.isArray(existing.batch_tx_ids) && existing.batch_tx_ids.length
        ? existing.batch_tx_ids
        : [existing.txId];
      for (const tid of batchIds) {
        broadcast(null, {
          type: "PERSIST_ACK",
          validator_id: VALIDATOR_ID,
          tx_id: tid,
          batch_tx_ids: batchIds,
          digest,
          block_index: existing.index,
          persisted_at_ms: Date.now(),
          durable_write: true,
          retry: true
        });
      }
      if (persistenceQuorumReached.has(digest)) {
        reemitPersistenceQuorumEvent(existing);
      }
    }
    if (!STRICT_PERSIST_QUORUM_GATE && primaryActiveDigest === digest) {
      advancePrimaryQueue();
    }
    return true;
  }

  const localBlock = blocksByDigest.get(digest);
  if (localBlock) {
    localPersisted.add(digest);
    ensureVoteSet(persistenceAcks, digest).add(VALIDATOR_ID);
    const batchIds = Array.isArray(localBlock.batch_tx_ids) && localBlock.batch_tx_ids.length
      ? localBlock.batch_tx_ids
      : [localBlock.txId];
    for (const tid of batchIds) {
      broadcast(null, {
        type: "PERSIST_ACK",
        validator_id: VALIDATOR_ID,
        tx_id: tid,
        batch_tx_ids: batchIds,
        digest,
        block_index: localBlock.index,
        persisted_at_ms: Date.now(),
        durable_write: true,
        retry: true
      });
    }
    maybeCompletePersistenceQuorum(digest);
    if (persistenceQuorumReached.has(digest)) {
      reemitPersistenceQuorumEvent(localBlock);
    }
    if (!STRICT_PERSIST_QUORUM_GATE && primaryActiveDigest === digest) {
      advancePrimaryQueue();
    }
    return true;
  }

  const tx = txByDigest.get(digest);
  if (!tx) return false;

  const proposal = tx.block_proposal;
  if (!proposal || proposal.index !== blockchain.length) {
    if (proposal && proposal.index < blockchain.length && primaryActiveDigest === digest) {
      advancePrimaryQueue();
    }
    return false;
  }

  const prepareVotes = pbft.prepares.get(digest)?.size || 0;
  if (prepareVotes < QUORUM) {
    broadcast(null, {
      type: "PBFT_PREPREPARE",
      view: currentView,
      digest,
      tx,
      primary_id: tx.primary_id
    });
    broadcast(null, {
      type: "PBFT_PREPARE",
      view: currentView,
      index: proposal.index,
      digest,
      primary_id: tx.primary_id
    });
  } else if (pbft.prepared.has(digest)) {
    broadcast(null, {
      type: "PBFT_COMMIT",
      view: currentView,
      index: proposal.index,
      digest,
      primary_id: tx.primary_id
    });
  }

  maybeStartCommit(digest);
  maybeFinalizeCommit(digest);
  return true;
}

function ensureVoteSet(map, digest) {
  if (!map.has(digest)) map.set(digest, new Set());
  return map.get(digest);
}

function queuePBFTForCatchup(peerId, msg, reason) {
  const key = `${msg.type}:${msg.digest}:${peerId}`;
  if (!recoveryQueuedPBFTKeys.has(key)) {
    if (recoveryQueuedPBFT.length >= 512) {
      const dropped = recoveryQueuedPBFT.shift();
      if (dropped) recoveryQueuedPBFTKeys.delete(`${dropped.msg.type}:${dropped.msg.digest}:${dropped.peerId}`);
    }
    recoveryQueuedPBFTKeys.add(key);
    recoveryQueuedPBFT.push({ peerId, msg });
  }
  scheduleDistributedRecovery(true);
}

function maybeStartCommit(digest) {
  if (!pbft.preprepares.has(digest) || pbft.prepared.has(digest)) return;

  const prepareSet = pbft.prepares.get(digest);
  if (!prepareSet || prepareSet.size < QUORUM) return;

  pbft.prepared.add(digest);

  const metrics = pbftMetrics.get(digest);
  if (metrics && !metrics.prepare_quorum_timestamp) {
    metrics.prepare_quorum_timestamp = Date.now();
    metrics.prepare_quorum_ns = nowNs();
  }

  const commitSet = ensureVoteSet(pbft.commits, digest);
  commitSet.add(getVoterKey(myPeerIdHex));

  const tx = txByDigest.get(digest);
  const blockIdx = tx?.block_proposal?.index ?? blockchain.length;

  if (!pbft.commitSent.has(digest)) {
    pbft.commitSent.add(digest);
    if (metrics) {
      metrics.commit_start_timestamp = Date.now();
      metrics.commit_start_ns = nowNs();
    }
    if (BYZANTINE_MODE === "corrupt_vote") {
      broadcast(null, {
        type: "PBFT_COMMIT",
        view: currentView,
        index: blockIdx,
        digest: "0".repeat(64),
        primary_id: metrics?.primary_id || null
      });
    } else if (BYZANTINE_MODE !== "silent_follower") {
      broadcast(null, {
        type: "PBFT_COMMIT",
        view: currentView,
        index: blockIdx,
        digest,
        primary_id: metrics?.primary_id || null
      });
    }
  }

  maybeFinalizeCommit(digest);
}

function scheduleLocalPersistenceRetry(digest) {
  if (committedDigests.has(digest) || localPersistenceRetryTimers.has(digest)) return;

  const attempt = (localPersistenceRetryAttempts.get(digest) || 0) + 1;
  localPersistenceRetryAttempts.set(digest, attempt);
  const delayMs = Math.min(250, 20 * Math.pow(2, Math.min(attempt - 1, 3)));

  const timer = setTimeout(() => {
    localPersistenceRetryTimers.delete(digest);
    if (committedDigests.has(digest)) {
      localPersistenceRetryAttempts.delete(digest);
      return;
    }
    if (pbft.committed.has(digest)) {
      addBlock(digest);
    }
  }, delayMs);

  localPersistenceRetryTimers.set(digest, timer);
}

function maybeFinalizeCommit(digest) {
  if (!pbft.prepared.has(digest)) return;
  const commitSet = pbft.commits.get(digest);
  if (!commitSet || commitSet.size < QUORUM) return;

  const firstCommitQuorum = !pbft.committed.has(digest);
  if (firstCommitQuorum) {
    pbft.committed.add(digest);
    clearViewChangeTimer();
    const committedTx = txByDigest.get(digest);
    const ids = Array.isArray(committedTx?.batch_tx_ids) && committedTx.batch_tx_ids.length
      ? committedTx.batch_tx_ids
      : (committedTx?.id ? [committedTx.id] : []);
    for (const tid of ids) {
      txLifecycleById.set(String(tid), { state: "committed", digest, updated_at_ms: Date.now() });
    }
    const metrics = pbftMetrics.get(digest);
    const commitTime = Date.now();
    if (metrics) {
      metrics.commit_quorum_timestamp = commitTime;
      metrics.commit_quorum_ns = nowNs();
      metrics.committed_timestamp = commitTime;
    }
  }

  if (!committedDigests.has(digest)) addBlock(digest);
}

function handlePBFT(peerId, msg) {
  const digest = msg.digest;
  if (!digest) return;

  if (msg.type === "PBFT_PREPREPARE") {
    const sender = peers.get(peerId);
    const msgView = Number.isInteger(msg.view) ? msg.view : currentView;
    if (msgView < currentView) return;

    const expectedPrimaryId = getPrimaryValidatorId(msgView);
    if (!sender || sender.state !== STATE.SECURE || sender.validatorId !== expectedPrimaryId || msg.primary_id !== peerId) {
      return;
    }
    if (byzantineValidators.has(sender.validatorId)) return;

    if (!msg.tx || hash(msg.tx) !== digest || msg.tx.primary_id !== peerId) {
      return;
    }

    const proposal = msg.tx.block_proposal;
    if (!proposal || !Number.isInteger(proposal.index) || typeof proposal.previous_hash !== "string") {
      return;
    }

    const slotKey = `${msgView}:${proposal.index}`;
    const prevSlotDigest = seenProposalsByViewIndex.get(slotKey);
    if (prevSlotDigest && prevSlotDigest !== digest) {
      byzantineValidators.add(expectedPrimaryId);
      console.warn(`⚠️ Primary validator_${expectedPrimaryId} equivocated at view=${msgView} index=${proposal.index}`);
      viewChangeAudit("PRIMARY_EQUIVOCATION", msgView, expectedPrimaryId, { index: proposal.index, prevSlotDigest, digest });
      triggerViewChange(msgView + 1, "primary-equivocation");
      return;
    }
    seenProposalsByViewIndex.set(slotKey, digest);

    if (proposal.index < blockchain.length) {
      const existing = blockchain[proposal.index];
      if (existing && existing.digest === digest) {
        localPersisted.add(digest);
        ensureVoteSet(persistenceAcks, digest).add(VALIDATOR_ID);
        const batchIds = Array.isArray(existing.batch_tx_ids) && existing.batch_tx_ids.length
          ? existing.batch_tx_ids
          : [msg.tx.id];
        for (const tid of batchIds) {
          broadcast(null, {
            type: "PERSIST_ACK",
            validator_id: VALIDATOR_ID,
            tx_id: tid,
            batch_tx_ids: batchIds,
            digest,
            block_index: proposal.index,
            persisted_at_ms: Date.now(),
            durable_write: true,
            recovered_or_duplicate: true
          });
        }
      }
      return;
    }

    if (proposal.index > blockchain.length) {
      queuePBFTForCatchup(peerId, msg, `local height ${blockchain.length}, proposed height ${proposal.index}`);
      return;
    }

    const expectedPreviousHash = blockchain.length > 0 ? blockchain[blockchain.length - 1].digest : "GENESIS";
    if (proposal.previous_hash !== expectedPreviousHash) {
      scheduleDistributedRecovery(true);
      return;
    }

    armViewChangeTimer(`preprepare:${digest}`);

    if (pbft.preprepares.has(digest)) {
      if (BYZANTINE_MODE !== "silent_follower") {
        broadcast(null, {
          type: "PBFT_PREPARE",
          view: msgView,
          index: proposal.index,
          digest,
          primary_id: msg.tx.primary_id || msg.primary_id || null
        });
        if (pbft.commitSent.has(digest)) {
          broadcast(null, {
            type: "PBFT_COMMIT",
            view: msgView,
            index: proposal.index,
            digest,
            primary_id: msg.tx.primary_id || msg.primary_id || null
          });
        }
      }
      return;
    }

    txByDigest.set(digest, msg.tx);
    txPool.set(msg.tx.id, msg.tx);
    seenTx.add(msg.tx.id);
    pbft.preprepares.add(digest);

    const wallClockNow = Date.now();
    const monotonicNow = nowNs();

    if (!pbftMetrics.has(digest)) {
      pbftMetrics.set(digest, {
        tx_id: msg.tx.id || null,
        primary_id: msg.tx.primary_id || msg.primary_id || null,
        view: msgView,
        tx_submission_timestamp: msg.tx.tx_submission_timestamp || msg.tx.consensus_start_timestamp || wallClockNow,
        source_timestamp: getSourceTimestampMs(msg.tx),
        pbft_start_timestamp: wallClockNow,
        preprepare_timestamp: wallClockNow,
        prepare_quorum_timestamp: null,
        commit_start_timestamp: null,
        commit_quorum_timestamp: null,
        committed_timestamp: null,
        block_append_timestamp: null,
        start_ns: monotonicNow,
        preprepare_ns: monotonicNow,
        prepare_quorum_ns: null,
        commit_start_ns: null,
        commit_quorum_ns: null,
        block_append_ns: null
      });
    }

    const metrics = pbftMetrics.get(digest);
    metrics.preprepare_timestamp = wallClockNow;
    metrics.preprepare_ns = monotonicNow;

    const prepareSet = ensureVoteSet(pbft.prepares, digest);
    prepareSet.add(getVoterKey(myPeerIdHex));

    if (BYZANTINE_MODE === "corrupt_vote") {
      broadcast(null, {
        type: "PBFT_PREPARE",
        view: msgView,
        index: proposal.index,
        digest: "f".repeat(64),
        primary_id: msg.tx.primary_id || msg.primary_id || null
      });
    } else if (BYZANTINE_MODE !== "silent_follower") {
      broadcast(null, {
        type: "PBFT_PREPARE",
        view: msgView,
        index: proposal.index,
        digest,
        primary_id: msg.tx.primary_id || msg.primary_id || null
      });
    }

    maybeStartCommit(digest);
    return;
  }

  if (msg.type === "PBFT_PREPARE") {
    const sender = peers.get(peerId);
    if (!sender || sender.state !== STATE.SECURE || !sender.validatorId) return;
    if (byzantineValidators.has(sender.validatorId)) return;

    const msgView = Number.isInteger(msg.view) ? msg.view : currentView;
    if (msgView < currentView) return;
    const blockIdx = Number.isInteger(msg.index) ? msg.index : blockchain.length;
    if (!recordVoteAndCheckEquivocation(msgView, "PREPARE", blockIdx, digest, getVoterKey(peerId))) return;

    const existingLocal = blocksByDigest.get(digest);
    if (existingLocal) {
      const batchIds = Array.isArray(existingLocal.batch_tx_ids) && existingLocal.batch_tx_ids.length
        ? existingLocal.batch_tx_ids
        : [existingLocal.txId];
      for (const tid of batchIds) {
        broadcast(null, {
          type: "PERSIST_ACK",
          validator_id: VALIDATOR_ID,
          tx_id: tid,
          batch_tx_ids: batchIds,
          digest,
          block_index: existingLocal.index,
          persisted_at_ms: Date.now(),
          durable_write: true,
          retry: true
        });
      }
      return;
    }

    const metrics = pbftMetrics.get(digest);
    if (metrics?.primary_id && msg.primary_id && msg.primary_id !== metrics.primary_id) return;

    ensureVoteSet(pbft.prepares, digest).add(getVoterKey(peerId));
    maybeStartCommit(digest);
    return;
  }

  if (msg.type === "PBFT_COMMIT") {
    const sender = peers.get(peerId);
    if (!sender || sender.state !== STATE.SECURE || !sender.validatorId) return;
    if (byzantineValidators.has(sender.validatorId)) return;

    const msgView = Number.isInteger(msg.view) ? msg.view : currentView;
    if (msgView < currentView) return;
    const blockIdx = Number.isInteger(msg.index) ? msg.index : blockchain.length;
    if (!recordVoteAndCheckEquivocation(msgView, "COMMIT", blockIdx, digest, getVoterKey(peerId))) return;

    const existingLocal = blocksByDigest.get(digest);
    if (existingLocal) {
      const batchIds = Array.isArray(existingLocal.batch_tx_ids) && existingLocal.batch_tx_ids.length
        ? existingLocal.batch_tx_ids
        : [existingLocal.txId];
      for (const tid of batchIds) {
        broadcast(null, {
          type: "PERSIST_ACK",
          validator_id: VALIDATOR_ID,
          tx_id: tid,
          batch_tx_ids: batchIds,
          digest,
          block_index: existingLocal.index,
          persisted_at_ms: Date.now(),
          durable_write: true,
          retry: true
        });
      }
      return;
    }

    const metrics = pbftMetrics.get(digest);
    if (metrics?.primary_id && msg.primary_id && msg.primary_id !== metrics.primary_id) return;

    ensureVoteSet(pbft.commits, digest).add(getVoterKey(peerId));
    maybeFinalizeCommit(digest);
  }
}

function addBlock(digest) {
  if (committedDigests.has(digest)) {
    const retryTimer = localPersistenceRetryTimers.get(digest);
    if (retryTimer) clearTimeout(retryTimer);
    localPersistenceRetryTimers.delete(digest);
    localPersistenceRetryAttempts.delete(digest);
    if (isCurrentPrimary() && !STRICT_PERSIST_QUORUM_GATE && primaryActiveDigest === digest) {
      advancePrimaryQueue();
    }
    return true;
  }

  const tx = txByDigest.get(digest);
  if (!tx) return;

  const metrics = pbftMetrics.get(digest);
  const blockAppendStartNs = nowNs();
  const blockAppendTimestamp = Date.now();

  if (metrics) {
    metrics.block_append_timestamp = blockAppendTimestamp;
    metrics.block_append_ns = blockAppendStartNs;
  }

  const consensusStartNs = metrics?.start_ns || blockAppendStartNs;
  const preprepareNs = metrics?.preprepare_ns || consensusStartNs;
  const prepareQuorumNs = metrics?.prepare_quorum_ns || blockAppendStartNs;
  const commitStartNs = metrics?.commit_start_ns || prepareQuorumNs;
  const commitQuorumNs = metrics?.commit_quorum_ns || blockAppendStartNs;

  const consensusStart = metrics?.pbft_start_timestamp || tx.consensus_start_timestamp || blockAppendTimestamp;
  const preprepareTimestamp = metrics?.preprepare_timestamp || consensusStart;
  const prepareQuorumTimestamp = metrics?.prepare_quorum_timestamp || blockAppendTimestamp;
  const commitQuorumTimestamp = metrics?.commit_quorum_timestamp || blockAppendTimestamp;
  const committedTimestamp = metrics?.committed_timestamp || blockAppendTimestamp;

  const sourceTimestamp = metrics?.source_timestamp ?? getSourceTimestampMs(tx);

  let e2eSourceToCommitMs = null;
  if (sourceTimestamp !== null && Number.isFinite(sourceTimestamp)) {
    e2eSourceToCommitMs = committedTimestamp - sourceTimestamp;
    if (e2eSourceToCommitMs < 0) e2eSourceToCommitMs = null;
  }

  let signedData = {};
  if (tx.signed_payload || tx.payload) {
    try {
      signedData = JSON.parse(Buffer.from(tx.signed_payload || tx.payload, "base64").toString("utf8"));
    } catch (_) {
      signedData = {};
    }
  }

  const cameraId = tx.camera_id ?? signedData.camera_id ?? null;
  const dataset = tx.dataset ?? signedData.dataset ?? null;
  const sequence = tx.sequence ?? signedData.sequence ?? null;
  const frameId = tx.frame_id ?? signedData.frame_id ?? null;
  const image = tx.image ?? signedData.image ?? signedData.frame_file ?? null;
  const imageIndex = tx.image_index ?? signedData.image_index ?? null;
  const frameFile = tx.frame_file ?? signedData.frame_file ?? tx.image ?? signedData.image ?? null;
  const detectionTimestamp = tx.detection_timestamp ?? signedData.timestamp ?? null;
  const detections = tx.detections ?? signedData.detections ?? [];
  const detectionCount = tx.detection_count ?? signedData.detection_count ?? detections.length;

  const proposal = tx.block_proposal;
  const expectedPreviousHash = blockchain.length > 0 ? blockchain[blockchain.length - 1].digest : "GENESIS";
  if (!proposal || typeof proposal.index !== "number") return;
  if (proposal.index > blockchain.length || proposal.previous_hash !== expectedPreviousHash) {
    scheduleDistributedRecovery(true);
    return;
  }
  if (proposal.index !== blockchain.length) {
    if (isCurrentPrimary() && primaryActiveDigest === digest && proposal.index < blockchain.length) {
      advancePrimaryQueue();
    }
    return;
  }
  const previousHash = proposal.previous_hash;

  const pbftPreprepareMs = elapsedMs(consensusStartNs, preprepareNs);
  const pbftPrepareMs = elapsedMs(preprepareNs, prepareQuorumNs);
  const pbftCommitPhaseMs = elapsedMs(commitStartNs, commitQuorumNs);
  const pbftLatencyMs = elapsedMs(consensusStartNs, commitQuorumNs);
  const transactionCommitLatencyMs = pbftLatencyMs;

  const batchTxIds = Array.isArray(tx.batch_tx_ids) && tx.batch_tx_ids.length
    ? tx.batch_tx_ids.map(String)
    : [String(tx.id)];

  const block = {
    index: proposal.index,
    digest,
    previousHash,
    clock: proposal.block_timestamp,
    txId: tx.id,
    batch_tx_ids: batchTxIds,
    batch_size: batchTxIds.length,
    primary_id: tx.primary_id || metrics?.primary_id || null,
    camera_id: cameraId,
    dataset,
    sequence,
    image,
    image_index: imageIndex,
    frame_id: frameId,
    frame_file: frameFile,
    detection_timestamp: detectionTimestamp,
    detection_count: detectionCount,
    detections,
    pqc: tx.pqc || {
      algorithm: tx.algorithm || null,
      algorithm_code: tx.algorithm_code || null,
      signature: tx.signature || null,
      publicKey: tx.publicKey || null
    },
    signed_payload: tx.signed_payload || tx.payload || null,
    tx_submission_timestamp: tx.tx_submission_timestamp || null,
    source_timestamp: sourceTimestamp,
    signed_payload_hash: tx.signed_payload ? crypto.createHash("sha256").update(String(tx.signed_payload)).digest("hex") : null
  };

  let writeMs;
  try {
    writeMs = appendBlockToJsonFile(block);
  } catch (error) {
    console.error(`LOCAL PERSISTENCE FAILED | validator=${VALIDATOR_ID} | tx=${tx.id} | ${error.message}`);
    scheduleLocalPersistenceRetry(digest);
    appendPersistenceMetric("LOCAL_PERSIST_FAILED", block, persistenceAcks.get(digest), null, { error: error.message });
    return false;
  }

  registerBlockInMemory(block);
  clearViewChangeTimer();
  const retryTimer = localPersistenceRetryTimers.get(digest);
  if (retryTimer) clearTimeout(retryTimer);
  localPersistenceRetryTimers.delete(digest);
  localPersistenceRetryAttempts.delete(digest);

  announceLocalPersistence(block, digest, writeMs);

  if (isCurrentPrimary() && !STRICT_PERSIST_QUORUM_GATE && primaryActiveDigest === digest) {
    advancePrimaryQueue();
  }

  const blockAppendEndNs = nowNs();
  const totalConsensusToDiskMs = elapsedMs(consensusStartNs, blockAppendEndNs);

  block.blockchain_write_ms = writeMs !== null ? roundMs(writeMs) : null;
  block.total_consensus_to_disk_ms = roundMs(totalConsensusToDiskMs);

  recordCanonicalMetricsForBlock(block, {
    commitTimestampMs: committedTimestamp,
    consensusStart,
    preprepareTimestamp,
    prepareQuorumTimestamp,
    commitStartTimestamp: metrics?.commit_start_timestamp || "",
    commitQuorumTimestamp,
    blockAppendTimestamp,
    pbftPreprepareMs,
    pbftPrepareMs,
    pbftCommitPhaseMs,
    pbftLatencyMs,
    transactionCommitLatencyMs,
    writeMs,
    totalConsensusToDiskMs,
    e2eSourceToCommitMs,
    batchItems: Array.isArray(tx.batch_items) ? tx.batch_items : null
  });

  for (const tid of batchTxIds) {
    txPool.delete(tid);
  }
  pbftMetrics.delete(digest);
  if (!isCurrentPrimary()) {
    cleanupFinalizedDigestState(digest);
  }
}

function announceLocalPersistence(block, digest, diskWriteMs) {
  localPersisted.add(digest);
  const batchIds = Array.isArray(block.batch_tx_ids) && block.batch_tx_ids.length
    ? block.batch_tx_ids
    : [block.txId];
  const nowMs = Date.now();
  for (const tid of batchIds) {
    txLifecycleById.set(String(tid), {
      state: "local_persisted",
      digest,
      block_index: block.index,
      updated_at_ms: nowMs
    });
  }

  const ackSet = ensureVoteSet(persistenceAcks, digest);
  ackSet.add(VALIDATOR_ID);

  appendPersistenceMetric("LOCAL_PERSISTED", block, ackSet, diskWriteMs, { durable_write: true, view: currentView, batch_size: batchIds.length });

  for (const tid of batchIds) {
    const message = {
      type: "PERSIST_ACK",
      validator_id: VALIDATOR_ID,
      tx_id: tid,
      batch_tx_ids: batchIds,
      digest: block.digest,
      block_index: block.index,
      persisted_at_ms: nowMs,
      durable_write: true
    };
    if (isCurrentPrimary()) maybeCompletePersistenceQuorum(digest);
    broadcast(null, message);
  }
}

function handlePersistenceAck(peerId, msg) {
  if (!isCurrentPrimary()) return;

  const peer = peers.get(peerId);
  if (!peer || peer.state !== STATE.SECURE || !peer.validatorId) return;
  if (String(msg.validator_id) !== String(peer.validatorId)) return;
  if (msg.durable_write !== true) return;
  if (!msg.digest || !msg.tx_id || !Number.isInteger(Number(msg.block_index))) return;

  const block = blocksByDigest.get(String(msg.digest));
  if (!block || Number(block.index) !== Number(msg.block_index)) return;

  const ackSet = ensureVoteSet(persistenceAcks, String(msg.digest));
  ackSet.add(String(peer.validatorId));

  appendPersistenceMetric("REMOTE_PERSIST_ACK", {
    txId: msg.tx_id,
    digest: msg.digest,
    index: Number(msg.block_index)
  }, ackSet, null, {
    from_peer: peerId,
    validator_id: peer.validatorId,
    persisted_at_ms: msg.persisted_at_ms
  });

  maybeCompletePersistenceQuorum(String(msg.digest));
}

function maybeCompletePersistenceQuorum(digest) {
  if (!isCurrentPrimary()) return;
  if (!localPersisted.has(digest) || persistenceQuorumReached.has(digest)) return;

  const ackSet = persistenceAcks.get(digest);
  if (!ackSet || ackSet.size < QUORUM) return;

  const block = blocksByDigest.get(digest);
  if (!block) return;

  persistenceQuorumReached.add(digest);
  const batchIds = Array.isArray(block.batch_tx_ids) && block.batch_tx_ids.length
    ? block.batch_tx_ids
    : [block.txId];
  const ackValidators = [...ackSet].sort((a, b) => Number(a) - Number(b));
  const tsNow = Date.now();

  for (const tid of batchIds) {
    const event = {
      validator_id: VALIDATOR_ID,
      cluster_size: N,
      view: currentView,
      tx_id: tid,
      batch_tx_ids: batchIds,
      digest: block.digest,
      block_index: block.index,
      required_quorum: QUORUM,
      ack_count: ackSet.size,
      ack_validators: ackValidators,
      persistence_status: "PERSISTED_QUORUM",
      timestamp_ms: tsNow
    };

    appendPersistenceMetric("PERSISTENCE_QUORUM", { ...block, txId: tid }, ackSet, null, event);
    txLifecycleById.set(String(tid), {
      state: "persistence_quorum",
      digest,
      block_index: block.index,
      updated_at_ms: tsNow
    });

    appEvents.emit("persistenceQuorum", event);
  }

  if (STRICT_PERSIST_QUORUM_GATE && primaryActiveDigest === digest) {
    advancePrimaryQueue();
  }

  cleanupFinalizedDigestState(digest);
}

function onPersistenceQuorum(listener) {
  if (typeof listener !== "function") throw new TypeError("listener must be a function");
  appEvents.on("persistenceQuorum", listener);
  return () => appEvents.off("persistenceQuorum", listener);
}

function onSecurePeerConnected(listener) {
  if (typeof listener !== "function") throw new TypeError("listener must be a function");
  appEvents.on("securePeerConnected", listener);
  return () => appEvents.off("securePeerConnected", listener);
}

function onViewChanged(listener) {
  if (typeof listener !== "function") throw new TypeError("listener must be a function");
  appEvents.on("viewChanged", listener);
  return () => appEvents.off("viewChanged", listener);
}

function getPersistenceStatus(txId) {
  const block = blockByTxId.get(String(txId));
  if (!block) return { status: "not_persisted", tx_id: String(txId) };

  const ackSet = persistenceAcks.get(block.digest) ||
    new Set(localPersisted.has(block.digest) ? [VALIDATOR_ID] : []);

  return {
    status: persistenceQuorumReached.has(block.digest) ? "persistence_quorum" : "locally_persisted",
    cluster_size: N,
    tx_id: String(txId),
    digest: block.digest,
    block_index: block.index,
    ack_count: ackSet.size,
    ack_validators: [...ackSet].sort((a, b) => Number(a) - Number(b)),
    required_quorum: QUORUM
  };
}

function flushPeerSendQueue(peerId) {
  const peer = peers.get(peerId);
  if (!peer || !peer.conn || peer.conn.destroyed || !peer.conn.writable || peer.conn.writableEnded) return;
  while (peer.sendQueue && peer.sendQueue.length > 0 && !peer.draining) {
    const chunk = peer.sendQueue.shift();
    try {
      const ok = peer.conn.write(chunk);
      if (!ok) {
        peer.draining = true;
        break;
      }
    } catch (_) {
      peer.sendQueue.length = 0;
      break;
    }
  }
}

function writeWithBackpressure(peerId, serializedLine) {
  const peer = peers.get(peerId);
  if (!peer || !peer.conn || peer.conn.destroyed || !peer.conn.writable || peer.conn.writableEnded) return;
  if (peer.draining || (peer.sendQueue && peer.sendQueue.length > 0) || (peer.conn.writableLength || 0) >= SOCKET_HIGH_WATER_BYTES) {
    if (!peer.sendQueue) peer.sendQueue = [];
    if (peer.sendQueue.length < 1024) {
      peer.sendQueue.push(serializedLine);
    }
    flushPeerSendQueue(peerId);
    return;
  }
  try {
    const ok = peer.conn.write(serializedLine);
    if (!ok) peer.draining = true;
  } catch (_) {}
}

function send(peerId, obj) {
  writeWithBackpressure(peerId, JSON.stringify(obj) + "\n");
}

function sendEncrypted(peerId, obj) {
  const peer = peers.get(peerId);
  if (!peer || peer.state !== STATE.SECURE || !peer.aesKey) return;

  try {
    const payload = aesEncrypt(peer.aesKey, Buffer.from(JSON.stringify(obj)));
    send(peerId, { type: "DATA", payload });
  } catch (error) {
    console.error("sendEncrypted error:", error.message);
  }
}

function broadcast(except, obj) {
  const plainBuf = Buffer.from(JSON.stringify(obj));
  for (const [id, peer] of peers) {
    if (
      peer.state === STATE.SECURE &&
      id !== except &&
      peer.conn &&
      !peer.conn.destroyed &&
      peer.conn.writable &&
      !peer.conn.writableEnded
    ) {
      try {
        const payload = aesEncrypt(peer.aesKey, plainBuf);
        writeWithBackpressure(id, JSON.stringify({ type: "DATA", payload }) + "\n");
      } catch (_) {}
    }
  }
}

function hash(obj) {
  return crypto.createHash("sha256").update(JSON.stringify(obj)).digest("hex");
}

const pendingStatusQueries = new Map();

function localTransactionStatus(txId) {
  const block = blockByTxId.get(String(txId));
  return block ? { status: "committed", block_index: block.index, block_digest: block.digest } : { status: "unknown" };
}

function handleTxStatusQuery(peerId, msg) {
  const peer = peers.get(peerId);
  if (!peer || !peer.validatorId || !msg.request_id || !Array.isArray(msg.tx_ids)) return;
  const statuses = {};
  for (const txId of msg.tx_ids) statuses[txId] = localTransactionStatus(txId);
  sendEncrypted(peerId, { type: "TX_STATUS_RESPONSE", request_id: msg.request_id, validator_id: VALIDATOR_ID, statuses });
}

function handleTxStatusResponse(peerId, msg) {
  const peer = peers.get(peerId);
  const pending = pendingStatusQueries.get(msg.request_id);
  if (!peer || !peer.validatorId || !pending || String(msg.validator_id) !== peer.validatorId) return;
  if (pending.responses.has(peer.validatorId)) return;
  pending.responses.set(peer.validatorId, msg.statuses || {});
}

function queryTransactionStatuses(txIds, timeoutMs = 1500) {
  return new Promise(resolve => {
    const requestId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString("hex");
    const ids = [...new Set((txIds || []).map(String).filter(Boolean))];
    const pending = { responses: new Map(), txIds: ids };
    pendingStatusQueries.set(requestId, pending);
    const localStatuses = {};
    for (const id of ids) localStatuses[id] = localTransactionStatus(id);
    pending.responses.set(VALIDATOR_ID, localStatuses);
    broadcast(null, { type: "TX_STATUS_QUERY", request_id: requestId, tx_ids: ids });
    const started = Date.now();
    const finish = () => {
      pendingStatusQueries.delete(requestId);
      const results = {};
      for (const id of ids) {
        const votes = new Map();
        for (const [validatorId, statuses] of pending.responses) {
          const value = statuses[id] || { status: "unknown" };
          const key = value.status === "committed" ? `committed:${value.block_index}:${value.block_digest}` : value.status;
          if (!votes.has(key)) votes.set(key, { value, validators: [] });
          votes.get(key).validators.push(validatorId);
        }
        const winner = [...votes.values()].sort((a, b) => b.validators.length - a.validators.length)[0];
        if (winner && winner.validators.length >= QUORUM) {
          results[id] = { ...winner.value, quorum: winner.validators.length, validators: winner.validators, consensus: true };
        } else {
          results[id] = { status: "inconsistent", quorum: winner ? winner.validators.length : 0, responses: pending.responses.size, consensus: false };
        }
      }
      resolve({ request_id: requestId, cluster_size: N, responses: pending.responses.size, required_quorum: QUORUM, statuses: results });
    };
    const poll = () => {
      if (pending.responses.size >= N || Date.now() - started >= timeoutMs) return finish();
      setTimeout(poll, 5);
    };
    poll();
  });
}

function submitTx(tx) {
  if (!tx || !tx.id) {
    return { accepted: false, status: "invalid_transaction" };
  }

  const txId = String(tx.id);
  const existingBlock = blockByTxId.get(txId);
  if (existingBlock) {
    localPersisted.add(existingBlock.digest);
    ensureVoteSet(persistenceAcks, existingBlock.digest).add(VALIDATOR_ID);
    const batchIds = Array.isArray(existingBlock.batch_tx_ids) && existingBlock.batch_tx_ids.length
      ? existingBlock.batch_tx_ids
      : [existingBlock.txId];
    for (const tid of batchIds) {
      broadcast(null, {
        type: "PERSIST_ACK",
        validator_id: VALIDATOR_ID,
        tx_id: tid,
        batch_tx_ids: batchIds,
        digest: existingBlock.digest,
        block_index: existingBlock.index,
        persisted_at_ms: Date.now(),
        durable_write: true,
        retry: true
      });
    }
    maybeCompletePersistenceQuorum(existingBlock.digest);
    if (persistenceQuorumReached.has(existingBlock.digest) || txLifecycleById.get(txId)?.state === "chain_present") {
      reemitPersistenceQuorumEvent(existingBlock);
    }
    return { accepted: true, status: "already_persisted_reannounced", digest: existingBlock.digest };
  }

  if (!tx.consensus_start_timestamp) tx.consensus_start_timestamp = Date.now();
  if (!tx.tx_submission_timestamp) tx.tx_submission_timestamp = tx.consensus_start_timestamp;

  seenTx.add(txId);
  txPool.set(txId, tx);

  if (!isCurrentPrimary()) {
    broadcast(null, { type: "TX", tx });
    armViewChangeTimer(`forwarded-tx:${txId}`);
    return {
      accepted: true,
      status: "forwarded_to_primary",
      view: currentView,
      primary_validator_id: getPrimaryValidatorId(currentView)
    };
  }

  const known = txLifecycleById.get(txId);
  if (known) {
    if (known.state === "active" && known.digest) {
      const ok = retryProposalByDigest(known.digest, "duplicate-submit-recovery");
      if (ok) {
        return { accepted: true, status: "active_retry_signalled", digest: known.digest };
      }
      cleanupFinalizedDigestState(known.digest);
      if (primaryActiveTxId === txId) {
        primaryActiveDigest = null;
        primaryActiveTxId = null;
        primaryActiveStartedAtMs = 0;
      }
    } else if (known.state === "queued" && primaryQueuedIds.has(txId)) {
      const nowMs = Date.now();
      if (primaryActiveDigest && nowMs - lastQueuedRetrySignalAtMs >= 300) {
        lastQueuedRetrySignalAtMs = nowMs;
        retryProposalByDigest(primaryActiveDigest, `queued-retry:${txId}`);
      }
      return { accepted: true, status: "already_queued" };
    } else if (known.digest) {
      cleanupFinalizedDigestState(known.digest);
    }
  }

  tx.primary_id = myPeerIdHex;
  txLifecycleById.set(txId, { state: "accepted", updated_at_ms: Date.now() });

  const started = enqueuePrimaryTx(tx);
  return {
    accepted: Boolean(started),
    status: started ? "queued_or_active" : "not_started"
  };
}

function getPBFTMetrics(txId) {
  const digest = txDigestById.get(String(txId));
  if (digest && pbftMetrics.has(digest)) return pbftMetrics.get(digest);
  for (const metrics of pbftMetrics.values()) {
    if (metrics.tx_id === txId) return metrics;
  }
  return null;
}

function getBlockchainLength() {
  return blockchain.length;
}

function getClusterConfig() {
  return {
    validator_id: VALIDATOR_ID,
    node_id: NODE_ID,
    cluster_size: N,
    fault_tolerance: F,
    quorum: QUORUM,
    current_view: currentView,
    primary_validator_id: getPrimaryValidatorId(currentView),
    is_primary: isCurrentPrimary(),
    kem_algo: KEM_ALGO,
    kem_name: KEM_NAME,
    network_name: NETWORK_NAME
  };
}

function gracefulShutdown() {
  clearBatchTimer();
  clearViewChangeTimer();
  flushAllCsvBuffers();
  closeChainFileHandle();
}

process.on("SIGINT", () => {
  gracefulShutdown();
  process.exit(0);
});
process.on("SIGTERM", () => {
  gracefulShutdown();
  process.exit(0);
});

module.exports = {
  submitTx,
  getPBFTMetrics,
  getBlockchainLength,
  getClusterConfig,
  queryTransactionStatuses,
  validateBlockchainFile,
  isReady,
  getRecoveryStatus,
  onPersistenceQuorum,
  onSecurePeerConnected,
  onViewChanged,
  getSecurePeerCount,
  isClusterQuorumConnected,
  getPersistenceStatus,
  isKnownClusterValidatorId,
  triggerViewChange
};
