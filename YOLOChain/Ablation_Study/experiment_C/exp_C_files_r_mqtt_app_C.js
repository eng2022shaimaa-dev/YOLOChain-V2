#!/usr/bin/env node
"use strict";

const crypto = require("crypto");
const mqtt = require("mqtt");
const fs = require("fs");
const path = require("path");

const MQTT_BROKER = process.env.MQTT_BROKER || "mqtt://localhost:1883";
const MQTT_TOPICS = ["yolochain/detections", "pqc/handshake", "pqc1/handshake"];
const STATUS_QUERY_TOPIC = "yolochain/status/query";
const STATUS_RESPONSE_TOPIC = "yolochain/status/response";
const PERSISTENCE_QUORUM_TOPIC = "yolochain/persistence/quorum";

const VALIDATOR_ID = String(process.env.VALIDATOR_ID || "1");
const NODE_ID = process.env.NODE_ID || `validator_${VALIDATOR_ID}`;
const IS_MQTT_GATEWAY = VALIDATOR_ID === "1";
const MAX_PENDING_PERSISTENCE_EVENTS = Math.max(64, Number(process.env.MAX_PENDING_PERSISTENCE_EVENTS || 512));

const ROOT_RESULTS_DIR = path.join(__dirname, "results_C");
const VALIDATOR_DIR = path.join(ROOT_RESULTS_DIR, `validator_${VALIDATOR_ID}`);
const RESULTS_DIR = path.join(VALIDATOR_DIR, "results");
const DATA_DIR = path.join(VALIDATOR_DIR, "data");
fs.mkdirSync(RESULTS_DIR, { recursive: true });
fs.mkdirSync(DATA_DIR, { recursive: true });

const NODE_METRICS_FILE = path.join(RESULTS_DIR, "node_metrics.csv");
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
if (!fs.existsSync(NODE_METRICS_FILE)) fs.writeFileSync(NODE_METRICS_FILE, CSV_HEADER + "\n");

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

function numberOrNull(v) {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

const p2p = require("./exp_C_files_p2p_blockchain_C.js");
let client = null;
const pendingPersistenceEvents = [];
let persistenceFlushTimer = null;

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
  client.publish(
    PERSISTENCE_QUORUM_TOPIC,
    JSON.stringify({
      ...event,
      type: "PERSISTENCE_QUORUM",
      gateway_validator_id: "1",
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
  if (!payload || !payload.request_id || !Array.isArray(payload.tx_ids)) return;
  try {
    const result = await p2p.queryTransactionStatuses(payload.tx_ids, 2000);
    const response = {
      type: "TX_STATUS_RESPONSE",
      request_id: payload.request_id,
      gateway_validator_id: VALIDATOR_ID,
      queried_at_ms: Date.now(),
      required_quorum: result.required_quorum,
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
        statuses: Object.fromEntries(payload.tx_ids.map(id => [id, { status: "error", consensus: false }]))
      }), { qos: 1, retain: false });
    }
  }
}

if (IS_MQTT_GATEWAY) {
  client = mqtt.connect(MQTT_BROKER, {
    clientId: `yolochain-expC-validator-1-${crypto.randomBytes(4).toString("hex")}`,
    clean: true,
    reconnectPeriod: 500
  });
  client.on("connect", () => {
    client.subscribe([...MQTT_TOPICS, STATUS_QUERY_TOPIC], { qos: 1 }, err => {
      if (err) console.error("MQTT subscribe error:", err.message);
      else console.log("Validator 1 MQTT Gateway [Exp C - NO PQC] subscribed:", [...MQTT_TOPICS, STATUS_QUERY_TOPIC].join(", "));
    });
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

      const detectionData = payload.message_b64
        ? JSON.parse(Buffer.from(payload.message_b64, "base64").toString("utf8"))
        : payload;

      const txId = String(detectionData.transaction_id || payload.transaction_id || crypto.randomBytes(16).toString("hex"));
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
        payload: detectionData,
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
        tx.frame_file, tx.detection_count, "NONE", "0",
        0, Number(transactionProcessingMs.toFixed(3)),
        Number(nodeProcessingMs.toFixed(3)), Number(submitCallMs.toFixed(3)),
        submitResult?.status || "unknown", submitResult?.accepted === true,
        mqttToNodeMs === null ? "" : Number(mqttToNodeMs.toFixed(3)),
        sourceTiming.python_pipeline_ms ?? sourceTiming.total_pipeline_ms ?? "",
        sourceTiming.yolo_inference_ms ?? "", sourceTiming.postprocessing_ms ?? "",
        sourceTiming.json_generation_ms ?? "", 0,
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
  console.log(`Validator ${VALIDATOR_ID}: MQTT disabled; P2P/PBFT only [Exp C]`);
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
  ? `Waiting for MQTT messages [Exp C - NO PQC]; persistence quorum topic=${PERSISTENCE_QUORUM_TOPIC}`
  : "Waiting for P2P/PBFT transactions [Exp C - NO PQC]...");
