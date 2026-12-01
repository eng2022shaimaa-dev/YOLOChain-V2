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
const SECURITY_RESULT_TOPIC = process.env.SECURITY_RESULT_TOPIC || "pqc/security/result";

const VALIDATOR_ID = String(process.env.VALIDATOR_ID || "1");
const NODE_ID = process.env.NODE_ID || `validator_${VALIDATOR_ID}`;
const IS_MQTT_GATEWAY = VALIDATOR_ID === "1";
const MAX_PENDING_PERSISTENCE_EVENTS = Math.max(64, Number(process.env.MAX_PENDING_PERSISTENCE_EVENTS || 512));

const SECURITY_MODE = String(process.env.SECURITY_MODE || "0") === "1";
const SECURITY_TEST = String(process.env.SECURITY_TEST || "").toUpperCase();
const AUTHORIZED_CAMERAS = new Set(
  String(process.env.AUTHORIZED_CAMERAS || "camera_01")
    .split(",")
    .map(x => x.trim())
    .filter(Boolean)
);

function resolveDefaultSigConfig() {
  const rawCode = String(process.env.SIG_ALGO_CODE || process.env.PQC_ALGO_CODE || "").trim();
  const rawName = String(process.env.SIG_ALGO_NAME || process.env.PQC_ALGO_NAME || "").trim().toLowerCase();

  if (rawCode === "1" || rawName.includes("mayo")) {
    return { code: "1", name: process.env.SIG_ALGO_NAME || "mayo" };
  }
  if (rawCode === "2" || rawName.includes("falcon")) {
    return { code: "2", name: process.env.SIG_ALGO_NAME || "falcon" };
  }
  if (rawCode === "3" || rawName.includes("shake") || rawName.includes("sphincs")) {
    return { code: "3", name: process.env.SIG_ALGO_NAME || "shake" };
  }
  return { code: "2", name: "falcon" };
}

const defaultSigCfg = resolveDefaultSigConfig();
const DEFAULT_PQC_ALGO_CODE = defaultSigCfg.code;
const DEFAULT_PQC_ALGO_NAME = defaultSigCfg.name;

const ROOT_RESULTS_DIR = path.join(__dirname, process.env.RESULTS_ROOT || "results_D");
const VALIDATOR_DIR = path.join(ROOT_RESULTS_DIR, `validator_${VALIDATOR_ID}`);
const RESULTS_DIR = path.join(VALIDATOR_DIR, "results");
const DATA_DIR = path.join(VALIDATOR_DIR, "data");
const SECURITY_DIR = path.join(ROOT_RESULTS_DIR, "security");

fs.mkdirSync(RESULTS_DIR, { recursive: true });
fs.mkdirSync(DATA_DIR, { recursive: true });
if (SECURITY_MODE) {
  fs.mkdirSync(SECURITY_DIR, { recursive: true });
}

const NODE_METRICS_FILE = path.join(RESULTS_DIR, "node_metrics.csv");
const SECURITY_METRICS_FILE = path.join(SECURITY_DIR, "security_metrics.csv");

const CSV_HEADER = [
  "validator_id", "node_id", "node_receive_timestamp", "node_receive_timestamp_ms",
  "mqtt_topic", "tx_id", "source_timestamp_ms", "camera_id", "dataset", "sequence",
  "image", "image_index", "frame_id", "frame_file", "detection_count", "pqc_algorithm",
  "pqc_algorithm_code", "pqc_verification_ms", "transaction_processing_ms", "node_processing_ms",
  "p2p_submit_call_ms", "p2p_submit_status", "p2p_submit_accepted",
  "mqtt_to_node_ms", "python_pipeline_ms", "yolo_inference_ms",
  "postprocessing_ms", "json_generation_ms", "pqc_signing_ms", "mqtt_transmission_ms",
  "model", "image_size", "confidence_threshold", "iou_threshold"
].join(",");

const SECURITY_CSV_HEADER = [
  "test_id", "run_id", "attack_type", "transaction_id", "camera_id", "sequence",
  "expected_result", "actual_result", "accepted", "detected", "rejection_reason",
  "signature_valid", "camera_authorized", "sequence_valid", "duplicate_tx",
  "offchain_hash_match", "detection_latency_ms", "timestamp",
  "validator_id", "node_id", "layer"
].join(",");

if (!fs.existsSync(NODE_METRICS_FILE)) fs.writeFileSync(NODE_METRICS_FILE, CSV_HEADER + "\n");
if (SECURITY_MODE && !fs.existsSync(SECURITY_METRICS_FILE)) {
  fs.writeFileSync(SECURITY_METRICS_FILE, SECURITY_CSV_HEADER + "\n");
}

const metricsBuffer = [];
function flushMetricsBuffer() {
  if (metricsBuffer.length === 0) return;
  const chunk = metricsBuffer.splice(0, metricsBuffer.length).join("");
  try {
    fs.appendFileSync(NODE_METRICS_FILE, chunk);
  } catch (e) {
    console.error("Node metrics flush error:", e.message);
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

function appendMetrics(row) {
  metricsBuffer.push(row.map(csvEscape).join(",") + "\n");
  if (metricsBuffer.length >= 32) flushMetricsBuffer();
}

let client = null;

function publishSecurityOutcome(outcome) {
  if (!SECURITY_MODE || !IS_MQTT_GATEWAY || !client || !client.connected) return;
  try {
    client.publish(
      outcome.security_topic || SECURITY_RESULT_TOPIC,
      JSON.stringify({
        type: "SECURITY_OUTCOME",
        gateway_validator_id: VALIDATOR_ID,
        ...outcome
      }),
      { qos: 1, retain: false }
    );
  } catch (_) {}
}

function appendSecurityMetric(metric) {
  if (!SECURITY_MODE) return;
  const actualResult = metric.actual_result || (metric.accepted ? "accepted" : "rejected");
  const row = [
    metric.test_id || "",
    metric.run_id || "",
    metric.attack_type || "",
    metric.transaction_id || "",
    metric.camera_id || "",
    metric.sequence ?? "",
    metric.expected_result || "rejected",
    actualResult,
    metric.accepted ? 1 : 0,
    metric.detected ? 1 : 0,
    metric.rejection_reason || "",
    metric.signature_valid ?? "",
    metric.camera_authorized ?? "",
    metric.sequence_valid ?? "",
    metric.duplicate_tx ?? "",
    metric.offchain_hash_match ?? "",
    metric.detection_latency_ms ?? "",
    metric.timestamp || new Date().toISOString(),
    VALIDATOR_ID,
    NODE_ID,
    metric.layer || "MQTT_GATEWAY"
  ];
  fs.appendFileSync(SECURITY_METRICS_FILE, row.map(csvEscape).join(",") + "\n");
  publishSecurityOutcome({
    ...metric,
    actual_result: actualResult,
    accepted: Boolean(metric.accepted),
    detected: Boolean(metric.detected),
    timestamp: metric.timestamp || new Date().toISOString(),
    validator_id: VALIDATOR_ID,
    node_id: NODE_ID,
    layer: metric.layer || "MQTT_GATEWAY"
  });
}

function rejectSecurity(payload, detectionData, reason, fields = {}) {
  if (!SECURITY_MODE) return;
  const start = fields.startNs || process.hrtime.bigint();
  const detectionLatency = Number(process.hrtime.bigint() - start) / 1e6;
  const testId = payload?.security_test_id || SECURITY_TEST || fields.test_id || "";
  const txId = detectionData?.transaction_id || payload?.transaction_id || "";
  const camId = detectionData?.camera_id || payload?.camera_id || "";
  const seqVal = detectionData?.sequence ?? payload?.sequence ?? "";

  console.log(
    `🛡️ SECURITY REJECTED | test=${testId || "N/A"} | tx=${txId || "N/A"} | cam=${camId || "N/A"} | seq=${seqVal} | reason=${reason} | lat=${detectionLatency.toFixed(3)}ms`
  );

  appendSecurityMetric({
    test_id: testId,
    run_id: payload?.security_run_id || detectionData?.security_run_id || fields.run_id || "",
    attack_type: payload?.attack_type || detectionData?.attack_type || fields.attack_type || SECURITY_TEST,
    transaction_id: txId,
    camera_id: camId,
    sequence: seqVal,
    expected_result: payload?.expected_result || "rejected",
    actual_result: "rejected",
    accepted: false,
    detected: true,
    rejection_reason: reason,
    signature_valid: fields.signature_valid ?? "",
    camera_authorized: fields.camera_authorized ?? "",
    sequence_valid: fields.sequence_valid ?? "",
    duplicate_tx: fields.duplicate_tx ?? "",
    offchain_hash_match: fields.offchain_hash_match ?? "",
    detection_latency_ms: Number(detectionLatency.toFixed(3)),
    security_topic: payload?.security_topic,
    layer: "MQTT_GATEWAY"
  });
}

function cameraAuthorized(cameraId) {
  return AUTHORIZED_CAMERAS.has(String(cameraId));
}

function checkOuterSignedConsistency(payload, signed) {
  const pairs = [
    ["transaction_id", signed.transaction_id],
    ["camera_id", signed.camera_id],
    ["dataset", signed.dataset],
    ["sequence", signed.sequence]
  ];
  for (const [key, signedValue] of pairs) {
    if (
      payload[key] !== undefined &&
      signedValue !== undefined &&
      String(payload[key]) !== String(signedValue)
    ) {
      return { ok: false, field: key };
    }
  }
  return { ok: true };
}

function verifyOffchainHashIfPresent(detectionData, payload) {
  const expectedHash = detectionData?.media_sha256 || detectionData?.offchain?.media_sha256 || null;
  const candidatePath = detectionData?.offchain_file || detectionData?.offchain?.media_path || null;
  if (!expectedHash || !candidatePath) {
    return { checked: false, match: "" };
  }
  try {
    if (!fs.existsSync(candidatePath)) {
      return { checked: true, match: false, reason: "offchain_file_missing" };
    }
    const fileBuf = fs.readFileSync(candidatePath);
    const actualHash = crypto.createHash("sha256").update(fileBuf).digest("hex");
    const matched = actualHash.toLowerCase() === String(expectedHash).toLowerCase();
    return { checked: true, match: matched, actual_hash: actualHash, expected_hash: expectedHash };
  } catch (err) {
    return { checked: true, match: false, reason: `offchain_hash_error:${err.message}` };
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
    path.join(__dirname, "p2p_blockchain_D_nv_vsame_3_opt_nv_sec.js")
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      console.log("Loaded P2P consensus module:", path.basename(candidate));
      return require(candidate);
    }
  }
  return require("./p2p_blockchain_D_nv_vsame_3_opt_nv_sec_2");
}

const p2p = loadP2PModule();
const clusterConfig = typeof p2p.getClusterConfig === "function"
  ? p2p.getClusterConfig()
  : { cluster_size: 4, quorum: 3, kem_algo: "1", kem_name: "Kyber" };
const CLUSTER_N = Number(clusterConfig.cluster_size || 4);
const CLUSTER_QUORUM = Number(clusterConfig.quorum || 3);

const pendingPersistenceEvents = [];
let persistenceFlushTimer = null;

function publishClusterReadyStatus() {
  if (!IS_MQTT_GATEWAY || !client || !client.connected) return;
  const secureCount = typeof p2p.getSecurePeerCount === "function" ? p2p.getSecurePeerCount() : 1;
  const ready = typeof p2p.isClusterQuorumConnected === "function"
    ? p2p.isClusterQuorumConnected()
    : secureCount >= CLUSTER_QUORUM;
  client.publish(
    CLUSTER_READY_TOPIC,
    JSON.stringify({
      type: "CLUSTER_READY",
      gateway_validator_id: VALIDATOR_ID,
      cluster_size: CLUSTER_N,
      required_quorum: CLUSTER_QUORUM,
      secure_validators: secureCount,
      ready: Boolean(ready),
      kem_algo: clusterConfig.kem_algo || "1",
      kem_name: clusterConfig.kem_name || "Kyber",
      default_sig_algo: DEFAULT_PQC_ALGO_CODE,
      default_sig_name: DEFAULT_PQC_ALGO_NAME,
      timestamp_ms: Date.now()
    }),
    { qos: 1, retain: true }
  );
}

if (typeof p2p.onSecurePeerConnected === "function") {
  p2p.onSecurePeerConnected(() => {
    publishClusterReadyStatus();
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
  }, 15);
}

function publishPersistenceQuorum(event) {
  if (!IS_MQTT_GATEWAY) return;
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
      gateway_validator_id: "1",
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
  if (!payload) return;
  if (payload.type === "CLUSTER_READY_QUERY") {
    publishClusterReadyStatus();
    return;
  }
  if (!payload.request_id || !Array.isArray(payload.tx_ids)) return;
  try {
    const result = await p2p.queryTransactionStatuses(payload.tx_ids, 2000);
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
    if (client && client.connected) {
      client.publish(STATUS_RESPONSE_TOPIC, JSON.stringify({
        type: "TX_STATUS_RESPONSE",
        request_id: payload.request_id,
        cluster_size: CLUSTER_N,
        required_quorum: CLUSTER_QUORUM,
        statuses: Object.fromEntries(payload.tx_ids.map(id => [id, { status: "error", consensus: false }]))
      }), { qos: 1, retain: false });
    }
  }
}

if (IS_MQTT_GATEWAY) {
  client = mqtt.connect(MQTT_BROKER, {
    clientId: `yolochain-validator-1-${crypto.randomBytes(4).toString("hex")}`,
    clean: true,
    reconnectPeriod: 500
  });
  client.on("connect", () => {
    client.subscribe([...MQTT_TOPICS, STATUS_QUERY_TOPIC], { qos: 1 }, err => {
      if (err) console.error("MQTT subscribe error:", err.message);
      else console.log(
        `Validator 1 MQTT Gateway subscribed (N=${CLUSTER_N}, quorum=${CLUSTER_QUORUM}, KEM=${clusterConfig.kem_name}, SIG=${DEFAULT_PQC_ALGO_NAME}):`,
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
        rejectSecurity(payload, null, "missing_cryptographic_fields", { startNs: processStart });
        console.error("Missing PQC message/signature/public-key fields");
        return;
      }
      const msgBuf = Buffer.from(messageB64, "base64");
      const sigBuf = Buffer.from(signatureB64, "base64");
      const pkBuf = Buffer.from(publicKeyB64, "base64");
      if (!msgBuf.length || !sigBuf.length || !pkBuf.length) {
        rejectSecurity(payload, null, "invalid_base64_cryptographic_fields", { startNs: processStart });
        console.error("Empty or invalid Base64 cryptographic field");
        return;
      }
      const algoCode = getAlgorithmCode(payload);
      const algoName = payload.algo_name || payload.algo || ({
        "1": "mayo", "2": "falcon", "3": "shake"
      }[algoCode] || DEFAULT_PQC_ALGO_NAME);

      const verifyStart = process.hrtime.bigint();
      const ret = pqcLibrary.pqc_verify(
        msgBuf,
        msgBuf.length,
        sigBuf,
        sigBuf.length,
        pkBuf,
        algoCode.charCodeAt(0)
      );
      const verificationMs = Number(process.hrtime.bigint() - verifyStart) / 1e6;
      if (ret !== 0) {
        console.error(`Signature INVALID | algo=${algoName}(${algoCode}) | ret=${ret}`);
        rejectSecurity(payload, null, "invalid_pqc_signature", {
          startNs: processStart,
          signature_valid: false
        });
        return;
      }

      let detectionData;
      try {
        detectionData = JSON.parse(msgBuf.toString("utf8"));
      } catch (e) {
        rejectSecurity(payload, null, "signed_payload_invalid_json", {
          startNs: processStart,
          signature_valid: true
        });
        console.error("Signed payload invalid JSON:", e.message);
        return;
      }

      const signedTxId = detectionData.transaction_id;
      if (SECURITY_MODE && !signedTxId) {
        rejectSecurity(payload, detectionData, "missing_signed_transaction_id", {
          startNs: processStart,
          signature_valid: true
        });
        return;
      }

      if (SECURITY_MODE) {
        const consistency = checkOuterSignedConsistency(payload, detectionData);
        if (!consistency.ok) {
          rejectSecurity(payload, detectionData, `outer_signed_mismatch:${consistency.field}`, {
            startNs: processStart,
            signature_valid: true
          });
          console.error(`Outer/signed mismatch on field: ${consistency.field}`);
          return;
        }
      }

      const cameraId = detectionData.camera_id || payload.camera_id || null;
      if (SECURITY_MODE && !cameraAuthorized(cameraId)) {
        rejectSecurity(payload, detectionData, "unauthorized_camera", {
          startNs: processStart,
          signature_valid: true,
          camera_authorized: false
        });
        console.error(`Unauthorized camera rejected: ${cameraId}`);
        return;
      }

      const sequence = detectionData.sequence ?? null;
      if (SECURITY_MODE && !Number.isInteger(Number(sequence))) {
        rejectSecurity(payload, detectionData, "invalid_sequence", {
          startNs: processStart,
          signature_valid: true,
          camera_authorized: true,
          sequence_valid: false
        });
        console.error(`Invalid sequence rejected: ${sequence}`);
        return;
      }

      const offchainCheck = SECURITY_MODE ? verifyOffchainHashIfPresent(detectionData, payload) : { checked: false, match: "" };
      if (SECURITY_MODE && offchainCheck.checked && offchainCheck.match === false) {
        rejectSecurity(payload, detectionData, offchainCheck.reason || "offchain_sha256_mismatch", {
          startNs: processStart,
          signature_valid: true,
          camera_authorized: true,
          sequence_valid: true,
          offchain_hash_match: false
        });
        console.error(`Off-chain hash mismatch for tx=${signedTxId}`);
        return;
      }

      const txId = String(signedTxId || payload.transaction_id || crypto.randomBytes(16).toString("hex"));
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
        camera_id: cameraId,
        dataset: detectionData.dataset || payload.dataset || null,
        sequence: sequence,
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
          verification_ms: Number(verificationMs.toFixed(3))
        },
        signed_payload: messageB64,
        offchain: detectionData.offchain || {
          media_sha256: detectionData.media_sha256 || null,
          media_path: detectionData.media_path || detectionData.offchain_file || null,
          media_file: detectionData.media_file || detectionData.image || null
        },
        source_timing: sourceTiming
      };
      const transactionProcessingMs = Number(process.hrtime.bigint() - txBuildStart) / 1e6;

      const submitStart = process.hrtime.bigint();
      const submitResult = p2p.submitTx(tx);
      const submitCallMs = Number(process.hrtime.bigint() - submitStart) / 1e6;
      const nodeProcessingMs = Number(process.hrtime.bigint() - processStart) / 1e6;

      if (SECURITY_MODE && (!submitResult || submitResult.accepted !== true)) {
        rejectSecurity(
          payload,
          detectionData,
          submitResult?.reason || "p2p_transaction_rejected",
          {
            startNs: processStart,
            signature_valid: true,
            camera_authorized: true,
            sequence_valid: submitResult?.security?.sequence_valid ?? false,
            duplicate_tx: submitResult?.reason === "duplicate_tx_id" || Boolean(submitResult?.duplicate_tx)
          }
        );
        console.log("P2P rejected transaction:", submitResult?.reason);
        return;
      }

      if (SECURITY_MODE && payload.security_test_id) {
        appendSecurityMetric({
          test_id: payload.security_test_id,
          run_id: payload.security_run_id || "",
          attack_type: payload.attack_type || SECURITY_TEST,
          transaction_id: tx.id,
          camera_id: tx.camera_id,
          sequence: tx.sequence,
          expected_result: payload.expected_result || "accepted",
          actual_result: "accepted",
          accepted: true,
          detected: false,
          rejection_reason: "",
          signature_valid: true,
          camera_authorized: true,
          sequence_valid: true,
          duplicate_tx: false,
          offchain_hash_match: offchainCheck.checked ? offchainCheck.match : "",
          detection_latency_ms: Number((Number(process.hrtime.bigint() - processStart) / 1e6).toFixed(3)),
          security_topic: payload?.security_topic,
          layer: "MQTT_GATEWAY"
        });
      }

      appendMetrics([
        VALIDATOR_ID, NODE_ID, receiveIso, receiveMs, topic, txId, sourceTimestamp,
        tx.camera_id, tx.dataset, tx.sequence, tx.image, tx.image_index, tx.frame_id,
        tx.frame_file, tx.detection_count, algoName, algoCode,
        Number(verificationMs.toFixed(3)), Number(transactionProcessingMs.toFixed(3)),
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
} else {
  console.log(`Validator ${VALIDATOR_ID} (N=${CLUSTER_N}, quorum=${CLUSTER_QUORUM}, KEM=${clusterConfig.kem_name}): MQTT disabled; P2P/PBFT only`);
}

function shutdown() {
  console.log("Shutting down...");
  if (persistenceFlushTimer) {
    clearTimeout(persistenceFlushTimer);
    persistenceFlushTimer = null;
  }
  flushMetricsBuffer();
  if (!client) process.exit(0);
  client.end(true, () => process.exit(0));
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
console.log(IS_MQTT_GATEWAY
  ? `Waiting for MQTT messages; persistence quorum topic=${PERSISTENCE_QUORUM_TOPIC}`
  : "Waiting for P2P/PBFT transactions...");
