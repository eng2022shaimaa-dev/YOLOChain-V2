/*****************************************************************
 * YOLOChain
 * Experiment C — BASELINE (NO PQC KEM / NO CHANNEL ENCRYPTION)
 * Pure PBFT Consensus + YOLOv8 Pipeline
 *****************************************************************/

const crypto = require("crypto");
const Swarm = require("discovery-swarm");
const defaults = require("dat-swarm-defaults");
const getPort = require("port-get");
const fs = require("fs");
const path = require("path");
const EventEmitter = require("events");

const VALIDATOR_ID = String(process.env.VALIDATOR_ID || "1");
const NODE_ID = String(process.env.NODE_ID || `validator_${VALIDATOR_ID}`);

const ROOT_RESULTS_DIR = path.join(__dirname, "results_C");
const VALIDATOR_DIR = path.join(ROOT_RESULTS_DIR, `validator_${VALIDATOR_ID}`);
const DATA_DIR = path.join(VALIDATOR_DIR, "data");
const RESULTS_DIR = path.join(VALIDATOR_DIR, "results");

const CHAIN_FILE = path.join(DATA_DIR, "blockchain.json");
const PBFT_METRICS_FILE = path.join(RESULTS_DIR, "pbft_metrics.csv");
const PERSISTENCE_METRICS_FILE = path.join(RESULTS_DIR, "persistence_metrics.csv");
const RECOVERY_AUDIT_FILE = path.join(RESULTS_DIR, "recovery_audit.csv");

const STRICT_PERSIST_QUORUM_GATE = process.env.STRICT_PERSIST_QUORUM_GATE === "1";
const FSYNC_EVERY_N_BLOCKS = Math.max(1, Number(process.env.FSYNC_EVERY_N_BLOCKS || 25));
const ACTIVE_PROPOSAL_STALL_MS = Math.max(200, Number(process.env.ACTIVE_PROPOSAL_STALL_MS || 500));
const STARTUP_GRACE_MS = Math.max(0, Number(process.env.RECOVERY_GRACE_MS || 800));
const MAX_IN_MEMORY_BLOCKS = Math.max(128, Number(process.env.MAX_IN_MEMORY_BLOCKS || 2048));
const MAX_TRACKED_TX_IDS = Math.max(512, Number(process.env.MAX_TRACKED_TX_IDS || 10000));
const SOCKET_HIGH_WATER_BYTES = Math.max(65536, Number(process.env.SOCKET_HIGH_WATER_BYTES || 1048576));
const P2P_PORT_BASE = Number(process.env.P2P_PORT_BASE || 0);
const processStartedAtMs = Date.now();

console.log("============================================================");
console.log("YOLOChain Experiment C — BASELINE (NO PQC OVERHEAD)");
console.log("Validator ID:", VALIDATOR_ID);
console.log("Node ID:", NODE_ID);
console.log("Blockchain:", CHAIN_FILE);
console.log("PBFT metrics:", PBFT_METRICS_FILE);
console.log("============================================================");

const NETWORK_NAME = "myBlockchain_ExpC";

const N = 4;
const F = Math.floor((N - 1) / 3);
const QUORUM = 2 * F + 1;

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
  "total_consensus_to_disk_ms", "e2e_source_to_commit_ms", "committed_tps"
].join(",");

const PERSISTENCE_CSV_HEADER = [
  "timestamp", "validator_id", "node_id", "event", "tx_id",
  "digest", "block_index", "ack_count", "ack_validators",
  "disk_write_ms", "details"
].join(",");

if (!fs.existsSync(PBFT_METRICS_FILE)) fs.writeFileSync(PBFT_METRICS_FILE, PBFT_CSV_HEADER + "\n");
if (!fs.existsSync(PERSISTENCE_METRICS_FILE)) fs.writeFileSync(PERSISTENCE_METRICS_FILE, PERSISTENCE_CSV_HEADER + "\n");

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
  if (buf.length >= 64) {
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
    ackSet ? [...ackSet].sort().join(";") : "",
    diskWriteMs === null ? "" : roundMs(diskWriteMs),
    JSON.stringify(details)
  ];
  queueCsvLine(PERSISTENCE_METRICS_FILE, row.map(csvEscape).join(",") + "\n");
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

const STATE = { INIT: "INIT", HELLO_SENT: "HELLO_SENT", READY: "READY" };

const myPeerId = crypto.randomBytes(32);
const myPeerIdHex = myPeerId.toString("hex");
console.log("My Peer ID:", myPeerIdHex);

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

const blocksByDigest = new Map();
const blockByTxId = new Map();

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

function compactBlockForMemory(block) {
  return {
    index: block.index,
    digest: block.digest,
    previousHash: block.previousHash,
    clock: block.clock,
    txId: block.txId,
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
    canonical_json: canonicalRecoveryBlock(block)
  };
}

function registerBlockInMemory(block) {
  const compact = compactBlockForMemory(block);
  blockchain.push(compact);
  committedDigests.add(compact.digest);
  blocksByDigest.set(compact.digest, compact);
  const id = compact.txId || compact.tx_id;
  if (id) blockByTxId.set(String(id), compact);

  if (blockchain.length > MAX_IN_MEMORY_BLOCKS) {
    const evictCount = blockchain.length - MAX_IN_MEMORY_BLOCKS;
    for (let i = 0; i < evictCount; i++) {
      const evicted = blockchain[i];
      if (!evicted) continue;
      if (evicted.canonical_json) evicted.canonical_json = null;
      blocksByDigest.delete(evicted.digest);
      if (evicted.txId) blockByTxId.delete(String(evicted.txId));
    }
  }

  trimSetOldest(committedDigests, MAX_TRACKED_TX_IDS);
  trimSetOldest(seenTx, MAX_TRACKED_TX_IDS);
  trimSetOldest(canonicalMetricsWritten, MAX_TRACKED_TX_IDS);
  trimMapOldest(txLifecycleById, MAX_TRACKED_TX_IDS);
  trimMapOldest(txDigestById, MAX_TRACKED_TX_IDS);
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

function computeCommittedTPS(commitMs) {
  if (commitCount === 0) firstCommitMs = commitMs;
  commitCount += 1;

  if (commitHistory.length === 0 || commitMs >= commitHistory[commitHistory.length - 1]) {
    commitHistory.push(commitMs);
  } else {
    insertSortedTimestamp(commitHistory, commitMs);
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
  const txId = String(block.txId || block.tx_id || "");
  if (!txId || canonicalMetricsWritten.has(txId)) return;
  canonicalMetricsWritten.add(txId);

  const commitMs = Number(options.commitTimestampMs || Date.now());
  const committedTPS = computeCommittedTPS(commitMs);

  const sourceTs = block.source_timestamp ?? null;
  let e2eMs = options.e2eSourceToCommitMs ?? null;
  if (e2eMs === null && sourceTs !== null && Number.isFinite(Number(sourceTs))) {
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
    block.camera_id ?? "",
    block.dataset ?? "",
    block.sequence ?? "",
    block.frame_id ?? "",
    block.image_index ?? "",
    block.detection_count ?? "",
    block.tx_submission_timestamp || "",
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
    roundMs(committedTPS)
  ]);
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
  const id = block.txId || block.tx_id;
  if (i >= initialKeepFrom) {
    committedDigests.add(block.digest);
    blocksByDigest.set(block.digest, block);
    if (id) blockByTxId.set(String(id), block);
  }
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
trimSetOldest(seenTx, MAX_TRACKED_TX_IDS);
trimSetOldest(canonicalMetricsWritten, MAX_TRACKED_TX_IDS);
trimMapOldest(txLifecycleById, MAX_TRACKED_TX_IDS);
trimMapOldest(txDigestById, MAX_TRACKED_TX_IDS);

function appendBlockToJsonFile(block) {
  const writeStart = nowNs();
  const serializedBlock = JSON.stringify(block, null, 2);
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

const RECOVERY_QUORUM = 3;
const RECOVERY_FIELDS = [
  "index", "digest", "previousHash", "clock", "txId", "primary_id",
  "camera_id", "dataset", "sequence", "image", "image_index", "frame_id",
  "frame_file", "detection_timestamp", "detection_count", "detections",
  "payload", "tx_submission_timestamp", "source_timestamp"
];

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
  const hash = crypto.createHash("sha256");
  for (let i = 0; i < chain.length; i++) {
    const b = chain[i];
    hash.update(`${b.index}:${b.digest}:${b.previousHash}|`);
  }
  const chainFingerprint = hash.digest("hex");
  return {
    chain_length: chain.length,
    tip_index: chain.length - 1,
    tip_digest: chain.length ? chain[chain.length - 1].digest : "GENESIS",
    chain_fingerprint: chainFingerprint
  };
}

function sendRecovery(peerId, message) {
  const peer = peers.get(peerId);
  if (!peer || peer.state !== STATE.READY || !peer.validatorId) return false;
  sendPlain(peerId, message);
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
  if (msg.index !== pending.index || !canonicalRecoveryBlock(msg.block)) return;
  if (!pending.candidate) pending.candidate = msg.block;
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
      if (peer.state === STATE.READY && peer.validatorId) {
        sendRecovery(peerId, { type: "RECOVERY_STATUS_REQUEST", request_id: requestId, session_id: sessionId });
      }
    }
    waitForRecovery(() => pending.responses.size >= N || pending.responses.size >= RECOVERY_QUORUM, 350).then(() => {
      recoveryPending.delete(requestId);
      resolve([...pending.responses.entries()]);
    });
  });
}

function requestRecoveryBlock(index, sessionId) {
  return new Promise(resolve => {
    const requestId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString("hex");
    const pending = { kind: "block", sessionId, index, candidate: null };
    recoveryPending.set(requestId, pending);
    for (const [peerId, peer] of peers) {
      if (peer.state === STATE.READY && peer.validatorId) {
        sendRecovery(peerId, { type: "RECOVERY_BLOCK_REQUEST", request_id: requestId, session_id: sessionId, index });
      }
    }
    waitForRecovery(() => Boolean(pending.candidate), 350).then(() => {
      recoveryPending.delete(requestId);
      resolve(pending.candidate);
    });
  });
}

function requestRecoveryAttestations(block, sessionId) {
  return new Promise(resolve => {
    const requestId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString("hex");
    const pending = { kind: "attest", sessionId, index: block.index, digest: block.digest, previousHash: block.previousHash, votes: new Set() };
    recoveryPending.set(requestId, pending);
    for (const [peerId, peer] of peers) {
      if (peer.state === STATE.READY && peer.validatorId) {
        sendRecovery(peerId, { type: "RECOVERY_ATTEST_REQUEST", request_id: requestId, session_id: sessionId, index: block.index, block });
      }
    }
    waitForRecovery(() => pending.votes.size >= 2, 350).then(() => {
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
  if (chainFileFd !== null) {
    try {
      fs.fsyncSync(chainFileFd);
      blocksSinceLastFsync = 0;
    } catch (_) {}
  }

  registerBlockInMemory(persistedBlock);
  localPersisted.add(persistedBlock.digest);
  const nowMs = Date.now();
  txLifecycleById.set(String(persistedBlock.txId), {
    state: "local_persisted",
    digest: persistedBlock.digest,
    block_index: persistedBlock.index,
    updated_at_ms: nowMs
  });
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
  broadcast(null, {
    type: "PERSIST_ACK",
    validator_id: VALIDATOR_ID,
    tx_id: persistedBlock.txId,
    digest: persistedBlock.digest,
    block_index: persistedBlock.index,
    persisted_at_ms: nowMs,
    durable_write: true,
    recovered: true
  });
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
  const readyPeers = [...peers.values()].filter(p => p.state === STATE.READY && p.validatorId);
  if (readyPeers.length < 1) return;
  recoveryRunning = true;
  recoveryStatus = "RECOVERING";
  const sessionId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString("hex");
  recoverySessionId = sessionId;
  recoveryAudit("RECOVERY_START", "RUNNING", { session_id: sessionId, ...recoveryTip() });
  let moreBehind = false;
  try {
    if (!validateLocalChainForRecovery(blockchain)) throw new Error("Local chain prefix is invalid");
    const statuses = await requestRecoveryStatuses(sessionId);
    const groups = new Map();
    for (const [validatorId, tip] of statuses) {
      const key = `${tip.chain_length}:${tip.tip_digest}:${tip.chain_fingerprint}`;
      if (!groups.has(key)) groups.set(key, { tip, validators: [] });
      groups.get(key).validators.push(validatorId);
    }
    const majority = [...groups.values()].sort((a, b) => b.validators.length - a.validators.length)[0];
    if (!majority || majority.validators.length < 2) {
      setRecoveryReady("initial cluster ready");
      return;
    }
    const targetLength = majority.tip.chain_length;
    if (targetLength <= blockchain.length) {
      setRecoveryReady("chain aligned with quorum");
      return;
    }
    const BATCH_SIZE = 8;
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
        if (votes.length < 2) {
          broken = true;
          moreBehind = true;
          break;
        }
        appendRecoveredBlockAtomic(candidate);
        recoveryAudit("BLOCK_APPEND", "COMMITTED", { session_id: sessionId, index, digest: candidate.digest, previousHash: candidate.previousHash, attesting_validators: votes });
      }
      if (broken) break;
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
  }, 20);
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

  console.log(`Validator ${VALIDATOR_ID} (${NODE_ID}) listening on ${port} (Plain P2P)`);
  console.log(`PBFT N=${N}, F=${F}, quorum=${QUORUM}`);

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
    peer_id: myPeerIdHex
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
      const remoteValidatorId = String(msg.validator_id || "");
      if (!/^[1-4]$/.test(remoteValidatorId) || remoteValidatorId === VALIDATOR_ID) {
        throw new Error("Invalid or duplicate validator identity in HELLO");
      }
      replaceDuplicateValidatorConnections(remoteValidatorId, peerId);
      peer.validatorId = remoteValidatorId;
      peer.state = STATE.READY;
      scheduleDistributedRecovery(true);

      send(peerId, {
        type: "HELLO_ACK",
        validator_id: VALIDATOR_ID,
        peer_id: myPeerIdHex
      });
    } catch (error) {
      console.error("HELLO processing error:", error.message);
    }
    return;
  }

  if (msg.type === "HELLO_ACK" && peer.state === STATE.HELLO_SENT) {
    try {
      if (msg.peer_id !== peerId) throw new Error("HELLO_ACK peer_id mismatch");
      const remoteValidatorId = String(msg.validator_id || "");
      if (!/^[1-4]$/.test(remoteValidatorId) || remoteValidatorId === VALIDATOR_ID) {
        throw new Error("Invalid or duplicate validator identity in HELLO_ACK");
      }
      replaceDuplicateValidatorConnections(remoteValidatorId, peerId);
      peer.validatorId = remoteValidatorId;
      peer.state = STATE.READY;
      scheduleDistributedRecovery(true);
      console.log("Plain P2P channel ready:", peerId.substring(0, 12));
    } catch (error) {
      console.error("HELLO_ACK processing error:", error.message);
    }
    return;
  }

  if (msg.type === "DATA" && peer.state === STATE.READY) {
    peer.inbox.push(msg.payload);
    processInbox(peerId);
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
  if (seenTx.has(tx.id)) return;
  seenTx.add(tx.id);
  trimSetOldest(seenTx, MAX_TRACKED_TX_IDS);
  if (!tx.consensus_start_timestamp) tx.consensus_start_timestamp = Date.now();
  txPool.set(tx.id, tx);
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

function advancePrimaryQueue() {
  primaryActiveDigest = null;
  primaryActiveTxId = null;
  primaryActiveStartedAtMs = 0;
  const nextTx = primaryTxQueue.shift();
  if (nextTx) {
    primaryQueuedIds.delete(String(nextTx.id));
    setImmediate(() => startPBFT(nextTx));
  }
}

const activeProposalWatchdog = setInterval(() => {
  if (VALIDATOR_ID !== "1" || primaryActiveDigest === null) return;
  const elapsed = Date.now() - primaryActiveStartedAtMs;
  if (committedDigests.has(primaryActiveDigest) && !STRICT_PERSIST_QUORUM_GATE) {
    advancePrimaryQueue();
    return;
  }
  if (elapsed > ACTIVE_PROPOSAL_STALL_MS) {
    const stalledDigest = primaryActiveDigest;
    retryProposalByDigest(stalledDigest, "watchdog-stall-retry");
    if (elapsed > Math.max(2500, ACTIVE_PROPOSAL_STALL_MS * 5)) {
      advancePrimaryQueue();
    }
  }
}, 100);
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

function startPBFT(tx) {
  if (VALIDATOR_ID !== "1") {
    console.error("Only Validator 1 is authorized to start PBFT PRE-PREPARE");
    return false;
  }

  const txId = String(tx.id);
  if (primaryActiveDigest !== null) {
    if (!primaryQueuedIds.has(txId) && primaryActiveTxId !== txId) {
      primaryTxQueue.push(tx);
      primaryQueuedIds.add(txId);
      txLifecycleById.set(txId, { state: "queued", updated_at_ms: Date.now() });
    }
    return true;
  }

  primaryQueuedIds.delete(txId);

  const previousHash = blockchain.length > 0 ? blockchain[blockchain.length - 1].digest : "GENESIS";
  tx.block_proposal = {
    index: blockchain.length,
    previous_hash: previousHash,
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

  if (!tx.primary_id) tx.primary_id = myPeerIdHex;
  const sourceTimestamp = getSourceTimestampMs(tx);

  pbftMetrics.set(digest, {
    tx_id: tx.id,
    primary_id: tx.primary_id,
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
    digest,
    tx,
    primary_id: tx.primary_id
  });

  broadcast(null, {
    type: "PBFT_PREPARE",
    digest,
    primary_id: tx.primary_id
  });

  return true;
}

function reemitPersistenceQuorumEvent(block) {
  if (!block || VALIDATOR_ID !== "1") return;
  const ackSet = persistenceAcks.get(block.digest) || new Set([VALIDATOR_ID]);
  const validators = ackSet.size >= QUORUM ? [...ackSet].sort() : ["1", "2", "3", "4"].slice(0, Math.max(QUORUM, ackSet.size));
  appEvents.emit("persistenceQuorum", {
    validator_id: VALIDATOR_ID,
    tx_id: block.txId,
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

function retryProposalByDigest(digest, reason = "recovery") {
  if (VALIDATOR_ID !== "1" || !digest) return false;
  if (persistenceQuorumReached.has(digest) || committedDigests.has(digest)) {
    const existing = blocksByDigest.get(digest);
    if (existing) {
      broadcast(null, {
        type: "PERSIST_ACK",
        validator_id: VALIDATOR_ID,
        tx_id: existing.txId,
        digest,
        block_index: existing.index,
        persisted_at_ms: Date.now(),
        durable_write: true,
        retry: true
      });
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
    broadcast(null, {
      type: "PERSIST_ACK",
      validator_id: VALIDATOR_ID,
      tx_id: localBlock.txId,
      digest,
      block_index: localBlock.index,
      persisted_at_ms: Date.now(),
      durable_write: true,
      retry: true
    });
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
      digest,
      tx,
      primary_id: tx.primary_id
    });
    broadcast(null, {
      type: "PBFT_PREPARE",
      digest,
      primary_id: tx.primary_id
    });
  } else if (pbft.prepared.has(digest)) {
    broadcast(null, {
      type: "PBFT_COMMIT",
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

  if (!pbft.commitSent.has(digest)) {
    pbft.commitSent.add(digest);
    if (metrics) {
      metrics.commit_start_timestamp = Date.now();
      metrics.commit_start_ns = nowNs();
    }
    broadcast(null, {
      type: "PBFT_COMMIT",
      digest,
      primary_id: metrics?.primary_id || null
    });
  }

  maybeFinalizeCommit(digest);
}

function scheduleLocalPersistenceRetry(digest) {
  if (committedDigests.has(digest) || localPersistenceRetryTimers.has(digest)) return;

  const attempt = (localPersistenceRetryAttempts.get(digest) || 0) + 1;
  localPersistenceRetryAttempts.set(digest, attempt);
  const delayMs = Math.min(300, 30 * Math.pow(2, Math.min(attempt - 1, 3)));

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
    const committedTx = txByDigest.get(digest);
    if (committedTx?.id) {
      txLifecycleById.set(String(committedTx.id), { state: "committed", digest, updated_at_ms: Date.now() });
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
    if (!sender || sender.state !== STATE.READY || sender.validatorId !== "1" || msg.primary_id !== peerId) {
      return;
    }

    if (!msg.tx || hash(msg.tx) !== digest || msg.tx.primary_id !== peerId) {
      return;
    }

    const proposal = msg.tx.block_proposal;
    if (!proposal || !Number.isInteger(proposal.index) || typeof proposal.previous_hash !== "string") {
      return;
    }

    if (proposal.index < blockchain.length) {
      const existing = blockchain[proposal.index];
      if (existing && existing.digest === digest && existing.txId === msg.tx.id) {
        localPersisted.add(digest);
        ensureVoteSet(persistenceAcks, digest).add(VALIDATOR_ID);
        broadcast(null, {
          type: "PERSIST_ACK",
          validator_id: VALIDATOR_ID,
          tx_id: msg.tx.id,
          digest,
          block_index: proposal.index,
          persisted_at_ms: Date.now(),
          durable_write: true,
          recovered_or_duplicate: true
        });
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

    if (pbft.preprepares.has(digest)) {
      broadcast(null, {
        type: "PBFT_PREPARE",
        digest,
        primary_id: msg.tx.primary_id || msg.primary_id || null
      });
      if (pbft.commitSent.has(digest)) {
        broadcast(null, {
          type: "PBFT_COMMIT",
          digest,
          primary_id: msg.tx.primary_id || msg.primary_id || null
        });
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

    broadcast(null, {
      type: "PBFT_PREPARE",
      digest,
      primary_id: msg.tx.primary_id || msg.primary_id || null
    });

    maybeStartCommit(digest);
    return;
  }

  if (msg.type === "PBFT_PREPARE") {
    const sender = peers.get(peerId);
    if (!sender || sender.state !== STATE.READY || !sender.validatorId) return;

    const existingLocal = blocksByDigest.get(digest);
    if (existingLocal) {
      broadcast(null, {
        type: "PERSIST_ACK",
        validator_id: VALIDATOR_ID,
        tx_id: existingLocal.txId,
        digest,
        block_index: existingLocal.index,
        persisted_at_ms: Date.now(),
        durable_write: true,
        retry: true
      });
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
    if (!sender || sender.state !== STATE.READY || !sender.validatorId) return;

    const existingLocal = blocksByDigest.get(digest);
    if (existingLocal) {
      broadcast(null, {
        type: "PERSIST_ACK",
        validator_id: VALIDATOR_ID,
        tx_id: existingLocal.txId,
        digest,
        block_index: existingLocal.index,
        persisted_at_ms: Date.now(),
        durable_write: true,
        retry: true
      });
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
    if (VALIDATOR_ID === "1" && !STRICT_PERSIST_QUORUM_GATE && primaryActiveDigest === digest) {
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

  const endTime = blockAppendTimestamp;
  const consensusStart = metrics?.pbft_start_timestamp || tx.consensus_start_timestamp || endTime;
  const preprepareTimestamp = metrics?.preprepare_timestamp || consensusStart;
  const prepareQuorumTimestamp = metrics?.prepare_quorum_timestamp || endTime;
  const commitQuorumTimestamp = metrics?.commit_quorum_timestamp || endTime;
  const committedTimestamp = metrics?.committed_timestamp || endTime;

  const sourceTimestamp = metrics?.source_timestamp ?? getSourceTimestampMs(tx);

  let e2eSourceToCommitMs = null;
  if (sourceTimestamp !== null && Number.isFinite(sourceTimestamp)) {
    e2eSourceToCommitMs = committedTimestamp - sourceTimestamp;
    if (e2eSourceToCommitMs < 0) e2eSourceToCommitMs = null;
  }

  const cameraId = tx.camera_id ?? null;
  const dataset = tx.dataset ?? null;
  const sequence = tx.sequence ?? null;
  const frameId = tx.frame_id ?? null;
  const image = tx.image ?? tx.frame_file ?? null;
  const imageIndex = tx.image_index ?? null;
  const frameFile = tx.frame_file ?? tx.image ?? null;
  const detectionTimestamp = tx.detection_timestamp ?? null;
  const detections = tx.detections ?? [];
  const detectionCount = tx.detection_count ?? detections.length;

  const proposal = tx.block_proposal;
  const expectedPreviousHash = blockchain.length > 0 ? blockchain[blockchain.length - 1].digest : "GENESIS";
  if (!proposal || typeof proposal.index !== "number") return;
  if (proposal.index > blockchain.length || proposal.previous_hash !== expectedPreviousHash) {
    scheduleDistributedRecovery(true);
    return;
  }
  if (proposal.index !== blockchain.length) {
    if (VALIDATOR_ID === "1" && primaryActiveDigest === digest && proposal.index < blockchain.length) {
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

  const block = {
    index: proposal.index,
    digest,
    previousHash,
    clock: proposal.block_timestamp,
    txId: tx.id,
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
    payload: tx.payload || null,
    tx_submission_timestamp: tx.tx_submission_timestamp || null,
    source_timestamp: sourceTimestamp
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
  const retryTimer = localPersistenceRetryTimers.get(digest);
  if (retryTimer) clearTimeout(retryTimer);
  localPersistenceRetryTimers.delete(digest);
  localPersistenceRetryAttempts.delete(digest);

  announceLocalPersistence(block, digest, writeMs);

  if (VALIDATOR_ID === "1" && !STRICT_PERSIST_QUORUM_GATE && primaryActiveDigest === digest) {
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
    e2eSourceToCommitMs
  });

  console.log(
    `BLOCK COMMITTED [Exp C] | v=${VALIDATOR_ID} | idx=${block.index} | tx=${tx.id} | pbft=${roundMs(pbftLatencyMs)}ms | disk=${roundMs(writeMs)}ms | e2e=${e2eSourceToCommitMs !== null ? roundMs(e2eSourceToCommitMs) + "ms" : "N/A"}`
  );

  txPool.delete(tx.id);
  pbftMetrics.delete(digest);
  if (VALIDATOR_ID !== "1") {
    cleanupFinalizedDigestState(digest);
  }
}

function announceLocalPersistence(block, digest, diskWriteMs) {
  localPersisted.add(digest);
  txLifecycleById.set(String(block.txId), {
    state: "local_persisted",
    digest,
    block_index: block.index,
    updated_at_ms: Date.now()
  });

  const ackSet = ensureVoteSet(persistenceAcks, digest);
  ackSet.add(VALIDATOR_ID);

  appendPersistenceMetric("LOCAL_PERSISTED", block, ackSet, diskWriteMs, { durable_write: true });

  const message = {
    type: "PERSIST_ACK",
    validator_id: VALIDATOR_ID,
    tx_id: block.txId,
    digest: block.digest,
    block_index: block.index,
    persisted_at_ms: Date.now(),
    durable_write: true
  };

  if (VALIDATOR_ID === "1") maybeCompletePersistenceQuorum(digest);
  broadcast(null, message);
}

function handlePersistenceAck(peerId, msg) {
  if (VALIDATOR_ID !== "1") return;

  const peer = peers.get(peerId);
  if (!peer || peer.state !== STATE.READY || !peer.validatorId) return;
  if (String(msg.validator_id) !== String(peer.validatorId)) return;
  if (msg.durable_write !== true) return;
  if (!msg.digest || !msg.tx_id || !Number.isInteger(Number(msg.block_index))) return;

  const block = blocksByDigest.get(String(msg.digest));
  if (!block || String(block.txId) !== String(msg.tx_id) || Number(block.index) !== Number(msg.block_index)) return;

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
  if (VALIDATOR_ID !== "1") return;
  if (!localPersisted.has(digest) || persistenceQuorumReached.has(digest)) return;

  const ackSet = persistenceAcks.get(digest);
  if (!ackSet || ackSet.size < QUORUM) return;

  const block = blocksByDigest.get(digest);
  if (!block) return;

  persistenceQuorumReached.add(digest);

  const event = {
    validator_id: VALIDATOR_ID,
    tx_id: block.txId,
    digest: block.digest,
    block_index: block.index,
    required_quorum: QUORUM,
    ack_count: ackSet.size,
    ack_validators: [...ackSet].sort(),
    persistence_status: "PERSISTED_QUORUM",
    timestamp_ms: Date.now()
  };

  appendPersistenceMetric("PERSISTENCE_QUORUM", block, ackSet, null, event);
  txLifecycleById.set(String(block.txId), {
    state: "persistence_quorum",
    digest,
    block_index: block.index,
    updated_at_ms: Date.now()
  });

  appEvents.emit("persistenceQuorum", event);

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

function getPersistenceStatus(txId) {
  const block = blockByTxId.get(String(txId));
  if (!block) return { status: "not_persisted", tx_id: String(txId) };

  const ackSet = persistenceAcks.get(block.digest) ||
    new Set(localPersisted.has(block.digest) ? [VALIDATOR_ID] : []);

  return {
    status: persistenceQuorumReached.has(block.digest) ? "persistence_quorum" : "locally_persisted",
    tx_id: block.txId,
    digest: block.digest,
    block_index: block.index,
    ack_count: ackSet.size,
    ack_validators: [...ackSet].sort(),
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
    if (peer.sendQueue.length < 512) {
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

function sendPlain(peerId, obj) {
  const peer = peers.get(peerId);
  if (!peer || peer.state !== STATE.READY) return;
  send(peerId, { type: "DATA", payload: obj });
}

function broadcast(except, obj) {
  const serialized = JSON.stringify({ type: "DATA", payload: obj }) + "\n";
  for (const [id, peer] of peers) {
    if (
      peer.state === STATE.READY &&
      id !== except &&
      peer.conn &&
      !peer.conn.destroyed &&
      peer.conn.writable &&
      !peer.conn.writableEnded
    ) {
      writeWithBackpressure(id, serialized);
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
  sendPlain(peerId, { type: "TX_STATUS_RESPONSE", request_id: msg.request_id, validator_id: VALIDATOR_ID, statuses });
}

function handleTxStatusResponse(peerId, msg) {
  const peer = peers.get(peerId);
  const pending = pendingStatusQueries.get(msg.request_id);
  if (!peer || !peer.validatorId || !pending || String(msg.validator_id) !== peer.validatorId) return;
  if (pending.responses.has(peer.validatorId)) return;
  pending.responses.set(peer.validatorId, msg.statuses || {});
}

function queryTransactionStatuses(txIds, timeoutMs = 2000) {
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
      resolve({ request_id: requestId, responses: pending.responses.size, required_quorum: QUORUM, statuses: results });
    };
    const poll = () => {
      if (pending.responses.size >= N || Date.now() - started >= timeoutMs) return finish();
      setTimeout(poll, 15);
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
    broadcast(null, {
      type: "PERSIST_ACK",
      validator_id: VALIDATOR_ID,
      tx_id: existingBlock.txId,
      digest: existingBlock.digest,
      block_index: existingBlock.index,
      persisted_at_ms: Date.now(),
      durable_write: true,
      retry: true
    });
    maybeCompletePersistenceQuorum(existingBlock.digest);
    if (persistenceQuorumReached.has(existingBlock.digest) || txLifecycleById.get(txId)?.state === "chain_present") {
      reemitPersistenceQuorumEvent(existingBlock);
    }
    return { accepted: true, status: "already_persisted_reannounced", digest: existingBlock.digest };
  }

  const known = txLifecycleById.get(txId);
  if (known) {
    if (known.state === "active" && known.digest && primaryActiveTxId === txId) {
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

  if (!tx.primary_id) tx.primary_id = myPeerIdHex;
  if (!tx.consensus_start_timestamp) tx.consensus_start_timestamp = Date.now();
  if (!tx.tx_submission_timestamp) tx.tx_submission_timestamp = tx.consensus_start_timestamp;

  seenTx.add(txId);
  txPool.set(txId, tx);
  txLifecycleById.set(txId, { state: "accepted", updated_at_ms: Date.now() });

  const started = startPBFT(tx);
  return {
    accepted: Boolean(started),
    status: started ? (primaryActiveTxId === txId ? "active" : "queued") : "not_started"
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

function gracefulShutdown() {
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
  queryTransactionStatuses,
  validateBlockchainFile,
  isReady,
  getRecoveryStatus,
  onPersistenceQuorum,
  getPersistenceStatus
};
