#!/usr/bin/env node
"use strict";

const crypto = require("crypto");
const ffi = require("ffi-napi");
const ref = require("ref-napi");
const mqtt = require("mqtt");
const fs = require("fs");
const path = require("path");

const MQTT_BROKER = process.env.MQTT_BROKER || "mqtt://localhost:1883";
const MQTT_TOPICS = ["pqc/handshake", "pqc1/handshake"];
const STATUS_QUERY_TOPIC = "yolochain/status/query";
const STATUS_RESPONSE_TOPIC = "yolochain/status/response";
const PERSISTENCE_QUORUM_TOPIC = "yolochain/persistence/quorum";
const CLUSTER_READY_TOPIC = "yolochain/cluster/ready";

const VALIDATOR_ID = String(process.env.VALIDATOR_ID || "1");
const NODE_ID = process.env.NODE_ID || `validator_${VALIDATOR_ID}`;
const MAX_PENDING_PERSISTENCE_EVENTS = Math.max(64, Number(process.env.MAX_PENDING_PERSISTENCE_EVENTS || 512));
const SIG_VERIFY_CACHE_MAX = Math.max(128, Number(process.env.SIG_VERIFY_CACHE_MAX || 4096));

function normalizeAlgoName(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (s.includes("mayo")) return "mayo";
  if (s.includes("falcon")) return "falcon";
  if (s.includes("shake") || s.includes("sphincs")) return "shake";
  return "";
}

function resolveDefaultSigConfig() {
  const rawCode = String(process.env.SIG_ALGO_CODE || process.env.PQC_ALGO_CODE || "").trim();
  const rawName = String(process.env.SIG_ALGO_NAME || process.env.PQC_ALGO_NAME || "").trim().toLowerCase();

  if (rawCode === "1" || rawName.includes("mayo")) {
    return { code: "1", name: normalizeAlgoName(rawName) || "mayo" };
  }
  if (rawCode === "2" || rawName.includes("falcon")) {
    return { code: "2", name: normalizeAlgoName(rawName) || "falcon" };
  }
  if (rawCode === "3" || rawName.includes("shake") || rawName.includes("sphincs")) {
    return { code: "3", name: normalizeAlgoName(rawName) || "shake" };
  }
  return { code: "2", name: "falcon" };
}

const defaultSigCfg = resolveDefaultSigConfig();
const DEFAULT_PQC_ALGO_CODE = defaultSigCfg.code;
const DEFAULT_PQC_ALGO_NAME = defaultSigCfg.name;

const ROOT_RESULTS_DIR = path.join(__dirname, "results_D");
const VALIDATOR_DIR = path.join(ROOT_RESULTS_DIR, `validator_${VALIDATOR_ID}`);
const RESULTS_DIR = path.join(VALIDATOR_DIR, "results");
const DATA_DIR = path.join(VALIDATOR_DIR, "data");
fs.mkdirSync(RESULTS_DIR, { recursive: true });
fs.mkdirSync(DATA_DIR, { recursive: true });

const NODE_METRICS_FILE = path.join(RESULTS_DIR, "node_metrics.csv");
const SIG_VERIFY_METRICS_FILE = path.join(RESULTS_DIR, "signature_verify_metrics.csv");
const CSV_HEADER = [
  "validator_id", "node_id", "node_receive_timestamp", "node_receive_timestamp_ms",
  "mqtt_topic", "tx_id", "source_timestamp_ms", "camera_id", "dataset", "sequence",
  "image", "image_index", "frame_id", "frame_file", "detection_count", "pqc_algorithm",
  "pqc_algorithm_code", "sig_valid", "signed_message_bytes", "signature_bytes",
  "public_key_bytes", "sig_overhead_ratio", "pqc_verification_ms", "total_sig_crypto_ms",
  "transaction_processing_ms", "node_processing_ms",
  "p2p_submit_call_ms", "p2p_submit_status", "p2p_submit_accepted",
  "mqtt_to_node_ms", "python_pipeline_ms", "yolo_inference_ms",
  "postprocessing_ms", "json_generation_ms", "pqc_signing_ms", "mqtt_transmission_ms",
  "model", "image_size", "confidence_threshold", "iou_threshold"
].join(",");
const SIG_VERIFY_HEADER = [
  "validator_id", "node_id", "timestamp", "tx_id", "camera_id", "frame_id",
  "sig_algorithm", "sig_algorithm_code", "sig_valid",
  "signed_message_bytes", "signature_bytes", "public_key_bytes",
  "sig_overhead_ratio", "pqc_signing_ms", "pqc_verification_ms", "total_sig_crypto_ms"
].join(",");
if (!fs.existsSync(NODE_METRICS_FILE)) fs.writeFileSync(NODE_METRICS_FILE, CSV_HEADER + "\n");
if (!fs.existsSync(SIG_VERIFY_METRICS_FILE)) fs.writeFileSync(SIG_VERIFY_METRICS_FILE, SIG_VERIFY_HEADER + "\n");

const metricsBuffer = [];
let metricsFlushScheduled = false;

function flushMetricsBuffer() {
  metricsFlushScheduled = false;
  if (metricsBuffer.length === 0) return;
  const chunk = metricsBuffer.splice(0, metricsBuffer.length).join("");
  try {
    fs.appendFileSync(NODE_METRICS_FILE, chunk);
  } catch (e) {
    console.error("Node metrics flush error:", e.message);
  }
}

function scheduleMetricsFlush() {
  if (metricsBuffer.length >= 128) {
    flushMetricsBuffer();
    return;
  }
  if (!metricsFlushScheduled) {
    metricsFlushScheduled = true;
    setImmediate(flushMetricsBuffer);
  }
}

const metricsTimer = setInterval(flushMetricsBuffer, 25);
metricsTimer.unref();
process.on("exit", flushMetricsBuffer);

function csvEscape(v) {
  if (v === null || v === undefined) return "";
  const s = String(v);
  return /[,"\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

const sigVerifyBuffer = [];
let sigVerifyFlushScheduled = false;

function flushSigVerifyBuffer() {
  sigVerifyFlushScheduled = false;
  if (sigVerifyBuffer.length === 0) return;
  const chunk = sigVerifyBuffer.splice(0, sigVerifyBuffer.length).join("");
  try {
    fs.appendFileSync(SIG_VERIFY_METRICS_FILE, chunk);
  } catch (e) {
    console.error("Signature verify metrics flush error:", e.message);
  }
}

function scheduleSigVerifyFlush() {
  if (sigVerifyBuffer.length >= 128) {
    flushSigVerifyBuffer();
    return;
  }
  if (!sigVerifyFlushScheduled) {
    sigVerifyFlushScheduled = true;
    setImmediate(flushSigVerifyBuffer);
  }
}

const sigVerifyTimer = setInterval(flushSigVerifyBuffer, 50);
sigVerifyTimer.unref();
process.on("exit", flushSigVerifyBuffer);

function appendMetrics(row) {
  metricsBuffer.push(row.map(csvEscape).join(",") + "\n");
  scheduleMetricsFlush();
}

function appendSigVerifyMetric(row) {
  sigVerifyBuffer.push(row.map(csvEscape).join(",") + "\n");
  scheduleSigVerifyFlush();
}

const sigVerifyCache = new Map();
function getCachedSigResult(cacheKey) {
  const hit = sigVerifyCache.get(cacheKey);
  if (!hit) return null;
  sigVerifyCache.delete(cacheKey);
  sigVerifyCache.set(cacheKey, hit);
  return hit;
}

function setCachedSigResult(cacheKey, valid) {
  if (sigVerifyCache.has(cacheKey)) sigVerifyCache.delete(cacheKey);
  sigVerifyCache.set(cacheKey, valid);
  while (sigVerifyCache.size > SIG_VERIFY_CACHE_MAX) {
    const oldest = sigVerifyCache.keys().next().value;
    if (oldest === undefined) break;
    sigVerifyCache.delete(oldest);
  }
}

function numberOrNull(v) {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function getAlgorithmCode(payload) {
  if (payload.algo_code !== undefined && String(payload.algo_code).trim() !== "") {
    return String(payload.algo_code).trim();
  }
  if (["1", "2", "3"].includes(String(payload.algo))) return String(payload.algo);
  const a = String(payload.algo_name || payload.algo || "").toLowerCase();
  if (a.includes("mayo")) return "1";
  if (a.includes("falcon")) return "2";
  if (a.includes("shake") || a.includes("sphincs")) return "3";
  return DEFAULT_PQC_ALGO_CODE;
}

const ucharPtr = ref.refType(ref.types.uchar);
const signLibPath = process.env.PQC_SIGN_LIBRARY
  ? path.resolve(process.env.PQC_SIGN_LIBRARY)
  : path.join(__dirname, "r1_sign_lib.so");

let pqcLibrary;
try {
  pqcLibrary = ffi.Library(signLibPath, {
    pqc_verify: ["int", [ucharPtr, ref.types.size_t, ucharPtr, ref.types.size_t, ucharPtr, "char"]]
  });
  console.log("PQC signature library loaded:", signLibPath);
} catch (e) {
  console.error("Cannot load PQC signature library:", e.message);
  process.exit(1);
}

function loadP2PModule() {
  if (process.env.P2P_MODULE) {
    return require(path.resolve(process.env.P2P_MODULE));
  }
  const candidates = [
    path.join(__dirname, "p2p_blockchain_D_vc_enhanced_3_opt.js")
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      console.log("Loaded P2P consensus module:", path.basename(candidate));
      return require(candidate);
    }
  }
  return require("./p2p_blockchain_D_vc_enhanced_2");
}

const p2p = loadP2PModule();
const clusterConfig = typeof p2p.getClusterConfig === "function"
  ? p2p.getClusterConfig()
  : { cluster_size: 4, quorum: 3, current_view: 0, primary_validator_id: "1", kem_algo: "1", kem_name: "Kyber" };
const CLUSTER_N = Number(clusterConfig.cluster_size || 4);
const CLUSTER_QUORUM = Number(clusterConfig.quorum || 3);

let cachedIsPrimary = clusterConfig.primary_validator_id
  ? String(clusterConfig.primary_validator_id) === VALIDATOR_ID
  : VALIDATOR_ID === "1";

function syncPrimaryStateFromCluster() {
  if (typeof p2p.getClusterConfig === "function") {
    const cfg = p2p.getClusterConfig();
    if (cfg && cfg.primary_validator_id) {
      cachedIsPrimary = String(cfg.primary_validator_id) === VALIDATOR_ID;
      return cachedIsPrimary;
    }
  }
  cachedIsPrimary = VALIDATOR_ID === "1";
  return cachedIsPrimary;
}

function isActivePrimaryGateway() {
  return cachedIsPrimary;
}

let client = null;
const pendingPersistenceEvents = [];
let persistenceFlushTimer = null;

function publishClusterReadyStatus() {
  if (!isActivePrimaryGateway() || !client || !client.connected) return;
  const cfg = typeof p2p.getClusterConfig === "function" ? p2p.getClusterConfig() : clusterConfig;
  const secureCount = typeof p2p.getSecurePeerCount === "function" ? p2p.getSecurePeerCount() : 1;
  const ready = typeof p2p.isClusterQuorumConnected === "function"
    ? p2p.isClusterQuorumConnected()
    : secureCount >= CLUSTER_QUORUM;
  client.publish(
    CLUSTER_READY_TOPIC,
    JSON.stringify({
      type: "CLUSTER_READY",
      gateway_validator_id: VALIDATOR_ID,
      current_view: cfg.current_view ?? 0,
      primary_validator_id: cfg.primary_validator_id ?? VALIDATOR_ID,
      cluster_size: CLUSTER_N,
      required_quorum: CLUSTER_QUORUM,
      secure_validators: secureCount,
      ready: Boolean(ready),
      kem_algo: cfg.kem_algo || "1",
      kem_name: cfg.kem_name || "Kyber",
      default_sig_algo: DEFAULT_PQC_ALGO_CODE,
      default_sig_name: DEFAULT_PQC_ALGO_NAME,
      timestamp_ms: Date.now()
    }),
    { qos: 1, retain: true }
  );
}

if (typeof p2p.onSecurePeerConnected === "function") {
  p2p.onSecurePeerConnected(() => {
    syncPrimaryStateFromCluster();
    publishClusterReadyStatus();
  });
}

if (typeof p2p.onViewChanged === "function") {
  p2p.onViewChanged(info => {
    cachedIsPrimary = Boolean(info.is_primary);
    console.log(`🔄 MQTT Gateway notified of view change: view=${info.view}, primary=validator_${info.primary_id}, is_primary=${info.is_primary}`);
    if (info.is_primary) {
      publishClusterReadyStatus();
      if (pendingPersistenceEvents.length) schedulePersistenceEventFlush();
    }
  });
}

function enqueuePersistenceEvent(event) {
  if (pendingPersistenceEvents.length >= MAX_PENDING_PERSISTENCE_EVENTS) {
    pendingPersistenceEvents.shift();
  }
  pendingPersistenceEvents.push(event);
}

function schedulePersistenceEventFlush() {
  if (persistenceFlushTimer) return;
  persistenceFlushTimer = setTimeout(() => {
    persistenceFlushTimer = null;
    if (!client || !client.connected || pendingPersistenceEvents.length === 0) return;
    while (pendingPersistenceEvents.length > 0 && client.connected) {
      const event = pendingPersistenceEvents.shift();
      publishPersistenceQuorum(event);
    }
  }, 1);
  persistenceFlushTimer.unref();
}

function publishPersistenceQuorum(event) {
  if (!isActivePrimaryGateway()) return;
  if (!client || !client.connected) {
    enqueuePersistenceEvent(event);
    schedulePersistenceEventFlush();
    return;
  }
  const reqQuorum = Number(event.required_quorum || CLUSTER_QUORUM);
  const clusterSize = Number(event.cluster_size || CLUSTER_N);
  client.publish(
    PERSISTENCE_QUORUM_TOPIC,
    JSON.stringify({
      ...event,
      type: "PERSISTENCE_QUORUM",
      gateway_validator_id: VALIDATOR_ID,
      cluster_size: clusterSize,
      required_quorum: reqQuorum,
      validator_ids: Array.isArray(event.ack_validators) ? event.ack_validators.map(String) : [],
      quorum_timestamp_ms: Number(event.timestamp_ms || Date.now())
    }),
    { qos: 1, retain: false },
    err => {
      if (err) {
        console.error("Persistence quorum MQTT publish failed:", err.message);
        enqueuePersistenceEvent(event);
        schedulePersistenceEventFlush();
      }
    }
  );
}

if (typeof p2p.onPersistenceQuorum === "function") {
  p2p.onPersistenceQuorum(publishPersistenceQuorum);
}

async function handleStatusQuery(payload) {
  if (!payload || !isActivePrimaryGateway()) return;
  if (payload.type === "CLUSTER_READY_QUERY") {
    publishClusterReadyStatus();
    return;
  }
  if (!payload.request_id || !Array.isArray(payload.tx_ids)) return;
  try {
    const result = await p2p.queryTransactionStatuses(payload.tx_ids, 1200);
    const response = {
      type: "TX_STATUS_RESPONSE",
      request_id: payload.request_id,
      gateway_validator_id: VALIDATOR_ID,
      cluster_size: Number(result.cluster_size || CLUSTER_N),
      queried_at_ms: Date.now(),
      required_quorum: Number(result.required_quorum || CLUSTER_QUORUM),
      peer_responses: result.responses,
      statuses: result.statuses
    };
    if (client && client.connected) {
      client.publish(STATUS_RESPONSE_TOPIC, JSON.stringify(response), { qos: 1, retain: false }, err => {
        if (err) console.error("Status response publish failed:", err.message);
      });
    }
  } catch (e) {
    console.error("P2P status query failed:", e.message);
  }
}

client = mqtt.connect(MQTT_BROKER, {
  clientId: `yolochain-validator-${VALIDATOR_ID}-${crypto.randomBytes(4).toString("hex")}`,
  clean: true,
  reconnectPeriod: 200
});

client.on("connect", () => {
  syncPrimaryStateFromCluster();
  client.subscribe([...MQTT_TOPICS, STATUS_QUERY_TOPIC], { qos: 1 }, err => {
    if (err) console.error("MQTT subscribe error:", err.message);
    else console.log(
      `Validator ${VALIDATOR_ID} MQTT Failover Listener subscribed (N=${CLUSTER_N}, quorum=${CLUSTER_QUORUM}, active_primary=${isActivePrimaryGateway()}):`,
      [...MQTT_TOPICS, STATUS_QUERY_TOPIC].join(", ")
    );
  });
  publishClusterReadyStatus();
  if (pendingPersistenceEvents.length) schedulePersistenceEventFlush();
});

client.on("error", e => console.error("MQTT error:", e.message));

client.on("message", async (topic, message) => {
  const receiveMs = Date.now();
  const receiveIso = new Date(receiveMs).toISOString();
  const processStart = process.hrtime.bigint();
  try {
    const payload = JSON.parse(message.toString("utf8"));
    if (topic === STATUS_QUERY_TOPIC) {
      await handleStatusQuery(payload);
      return;
    }

    const messageB64 = payload.message_b64;
    const signatureB64 = payload.signature_b64 || payload.signature;
    const publicKeyB64 = payload.public_key_b64 || payload.public_key;
    if (!messageB64 || !signatureB64 || !publicKeyB64) {
      console.error("Missing PQC message/signature/public-key fields");
      return;
    }
    const msgBuf = Buffer.from(messageB64, "base64");
    const sigBuf = Buffer.from(signatureB64, "base64");
    const pkBuf = Buffer.from(publicKeyB64, "base64");
    if (!msgBuf.length || !sigBuf.length || !pkBuf.length) {
      console.error("Empty or invalid Base64 cryptographic field");
      return;
    }
    const algoCode = getAlgorithmCode(payload);
    const rawAlgoName = payload.algo_name || payload.algo || "";
    const algoName = normalizeAlgoName(rawAlgoName) || ({
      "1": "mayo", "2": "falcon", "3": "shake"
    }[algoCode] || DEFAULT_PQC_ALGO_NAME);

    const detectionData = JSON.parse(msgBuf.toString("utf8"));
    const txId = String(detectionData.transaction_id || payload.transaction_id || crypto.randomBytes(16).toString("hex"));
    const signedMsgBytes = msgBuf.length;
    const signatureBytes = sigBuf.length;
    const publicKeyBytes = pkBuf.length;
    const sigOverheadRatio = Number((signatureBytes / Math.max(1, signedMsgBytes)).toFixed(4));

    const cacheKey = `${txId}:${algoCode}:${signatureB64.slice(0, 32)}:${signatureBytes}`;
    const cachedValid = getCachedSigResult(cacheKey);

    let sigValid;
    let verificationMs;
    let ret = 0;

    if (cachedValid !== null) {
      sigValid = cachedValid;
      verificationMs = 0;
    } else {
      const verifyStart = process.hrtime.bigint();
      ret = pqcLibrary.pqc_verify(
        msgBuf,
        msgBuf.length,
        sigBuf,
        sigBuf.length,
        pkBuf,
        algoCode.charCodeAt(0)
      );
      verificationMs = Number(process.hrtime.bigint() - verifyStart) / 1e6;
      sigValid = ret === 0;
      if (sigValid) setCachedSigResult(cacheKey, true);
    }

    const sourceTimingEarly = payload.timing || detectionData.timing || {};
    const signingMsEarly = numberOrNull(sourceTimingEarly.pqc_signing_ms);
    const totalSigCryptoMs = signingMsEarly !== null
      ? Number((signingMsEarly + verificationMs).toFixed(3))
      : Number(verificationMs.toFixed(3));

    appendSigVerifyMetric([
      VALIDATOR_ID, NODE_ID, receiveIso, txId,
      detectionData.camera_id || payload.camera_id || "",
      detectionData.frame_id ?? detectionData.image_index ?? "",
      algoName, algoCode, sigValid,
      signedMsgBytes, signatureBytes, publicKeyBytes, sigOverheadRatio,
      signingMsEarly !== null ? Number(signingMsEarly.toFixed(3)) : "",
      Number(verificationMs.toFixed(3)), totalSigCryptoMs
    ]);

    if (!sigValid) {
      console.error(`Signature INVALID | algo=${algoName}(${algoCode}) | ret=${ret}`);
      return;
    }
    const detections = Array.isArray(detectionData.detections) ? detectionData.detections : [];
    const sourceTiming = payload.timing || detectionData.timing || {};
    const sourceTimestamp = numberOrNull(detectionData.timestamp_ms) ?? numberOrNull(payload.timestamp_ms);
    let mqttToNodeMs = sourceTimestamp === null ? null : receiveMs - sourceTimestamp;
    if (mqttToNodeMs !== null && (mqttToNodeMs < 0 || mqttToNodeMs > 86400000)) mqttToNodeMs = null;

    const txBuildStart = process.hrtime.bigint();
    const tx = {
      id: txId,
      transaction_id: txId,
      tx_id: txId,
      blockchain_timestamp: receiveMs,
      blockchainTimestamp: receiveMs,
      validator_id: VALIDATOR_ID,
      node_id: NODE_ID,
      source_timestamp_ms: sourceTimestamp,
      node_receive_timestamp_ms: receiveMs,
      camera_id: detectionData.camera_id || payload.camera_id || null,
      dataset: detectionData.dataset || payload.dataset || null,
      sequence: detectionData.sequence ?? null,
      image: detectionData.image || detectionData.frame_file || null,
      image_index: detectionData.image_index ?? detectionData.frame_id ?? null,
      frame_id: detectionData.frame_id ?? detectionData.image_index ?? null,
      frame_file: detectionData.frame_file || detectionData.image || null,
      detection_timestamp: detectionData.timestamp || null,
      detection_count: detectionData.detection_count ?? detections.length,
      detections,
      pqc: {
        algorithm: algoName,
        algorithm_code: algoCode,
        kem_algorithm: clusterConfig.kem_name || "Kyber",
        kem_algorithm_code: clusterConfig.kem_algo || "1",
        signature: signatureB64,
        publicKey: publicKeyB64,
        sig_valid: sigValid,
        signed_message_bytes: signedMsgBytes,
        signature_bytes: signatureBytes,
        public_key_bytes: publicKeyBytes,
        sig_overhead_ratio: sigOverheadRatio,
        verification_ms: Number(verificationMs.toFixed(3)),
        total_sig_crypto_ms: totalSigCryptoMs
      },
      signed_payload: messageB64,
      source_timing: sourceTiming
    };
    const transactionProcessingMs = Number(process.hrtime.bigint() - txBuildStart) / 1e6;

    const submitStart = process.hrtime.bigint();
    const submitResult = p2p.submitTx(tx);
    const submitCallMs = Number(process.hrtime.bigint() - submitStart) / 1e6;
    const nodeProcessingMs = Number(process.hrtime.bigint() - processStart) / 1e6;

    appendMetrics([
      VALIDATOR_ID, NODE_ID, receiveIso, receiveMs, topic, txId, sourceTimestamp,
      tx.camera_id, tx.dataset, tx.sequence, tx.image, tx.image_index, tx.frame_id,
      tx.frame_file, tx.detection_count, algoName, algoCode,
      sigValid, signedMsgBytes, signatureBytes, publicKeyBytes, sigOverheadRatio,
      Number(verificationMs.toFixed(3)), totalSigCryptoMs,
      Number(transactionProcessingMs.toFixed(3)),
      Number(nodeProcessingMs.toFixed(3)), Number(submitCallMs.toFixed(3)),
      submitResult?.status || "unknown", submitResult?.accepted === true,
      mqttToNodeMs === null ? "" : Number(mqttToNodeMs.toFixed(3)),
      sourceTiming.python_pipeline_ms ?? sourceTiming.total_pipeline_ms ?? "",
      sourceTiming.yolo_inference_ms ?? "", sourceTiming.postprocessing_ms ?? "",
      sourceTiming.json_generation_ms ?? "", sourceTiming.pqc_signing_ms ?? "",
      sourceTiming.mqtt_transmission_ms ?? "", detectionData.model || payload.model || "",
      detectionData.img_size ?? payload.img_size ?? "",
      detectionData.conf_threshold ?? payload.conf_threshold ?? "",
      detectionData.iou_threshold ?? payload.iou_threshold ?? ""
    ]);
  } catch (e) {
    console.error("MQTT processing error:", e.message);
  }
});

function shutdown() {
  console.log("Shutting down...");
  if (persistenceFlushTimer) {
    clearTimeout(persistenceFlushTimer);
    persistenceFlushTimer = null;
  }
  flushMetricsBuffer();
  flushSigVerifyBuffer();
  if (!client) process.exit(0);
  client.end(true, () => process.exit(0));
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
console.log(`Waiting for MQTT messages (active_primary=${isActivePrimaryGateway()}); persistence quorum topic=${PERSISTENCE_QUORUM_TOPIC}`);
