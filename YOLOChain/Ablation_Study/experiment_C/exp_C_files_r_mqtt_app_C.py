#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
YOLOChain
Experiment C (Baseline):
YOLOv8 + MQTT + PBFT-style Blockchain (NO PQC Overhead)
"""

import argparse
import csv
import json
import statistics
import time
import uuid
import threading

from datetime import datetime, timezone
from pathlib import Path

import cv2
import paho.mqtt.client as mqtt
import torch
from ultralytics import YOLO


# ============================================================
# ARGUMENTS
# ============================================================

parser = argparse.ArgumentParser(
    description="YOLOChain Experiment C - Baseline (YOLOv8 + MQTT + PBFT without PQC)"
)

parser.add_argument("--dataset", choices=["coco128", "mot17"], required=True)
parser.add_argument("--input-dir", required=True)
parser.add_argument("--camera-id", default="camera_01")
parser.add_argument("--sequence", default=None)

parser.add_argument("--model", default="yolov8n.pt")
parser.add_argument("--img-size", type=int, default=416)
parser.add_argument("--conf", type=float, default=0.25)
parser.add_argument("--iou", type=float, default=0.50)

parser.add_argument("--target-fps", type=float, default=0)

parser.add_argument("--broker", default="localhost")
parser.add_argument("--port", type=int, default=1883)
parser.add_argument("--topic", default="yolochain/detections")

parser.add_argument("--results-dir", default="results_C")

parser.add_argument(
    "--pbft-metrics-file",
    default="results_C/validator_1/results/pbft_metrics.csv"
)

parser.add_argument("--pbft-timeout", type=float, default=20.0)
parser.add_argument("--pbft-poll", type=float, default=0.02)

parser.add_argument("--max-retries", type=int, default=100)
parser.add_argument("--recovery-timeout", type=float, default=10.0)

parser.add_argument("--max-images", type=int, default=0)
parser.add_argument("--runs", type=int, default=5)

parser.add_argument("--no-display", action="store_true")

args = parser.parse_args()


# ============================================================
# CONFIGURATION
# ============================================================

DATASET_NAME = "MOT17" if args.dataset == "mot17" else "COCO128"
CAMERA_ID = args.camera_id
SEQUENCE_NAME = args.sequence
IMAGE_FOLDER = Path(args.input_dir)

MODEL_PATH = args.model
IMG_SIZE = args.img_size
CONF_THRESHOLD = args.conf
IOU_THRESHOLD = args.iou
TARGET_FPS = args.target_fps

MQTT_BROKER = args.broker
MQTT_PORT = args.port
MQTT_TOPIC = args.topic

PBFT_METRICS_FILE = Path(args.pbft_metrics_file)
STATUS_QUERY_TOPIC = "yolochain/status/query"
STATUS_RESPONSE_TOPIC = "yolochain/status/response"
PERSISTENCE_QUORUM_TOPIC = "yolochain/persistence/quorum"

_persist_ack_lock = threading.Lock()
_persist_ack_event = threading.Event()
_persist_quorum_acks = {}
_status_response_lock = threading.Lock()
_status_responses = {}

PBFT_TIMEOUT = args.pbft_timeout
PBFT_POLL_INTERVAL = args.pbft_poll
MAX_RECOVERY_RETRIES = args.max_retries
RECOVERY_TIMEOUT = args.recovery_timeout
RUNS = args.runs

if RUNS < 1:
    raise ValueError("--runs must be >= 1")


# ============================================================
# RESULT DIRECTORIES
# ============================================================

RESULTS_ROOT = Path(args.results_dir)
CAMERA_RESULTS_DIR = RESULTS_ROOT / "camera" / CAMERA_ID
CAMERA_RESULTS_DIR.mkdir(parents=True, exist_ok=True)

CSV_PATH = CAMERA_RESULTS_DIR / "camera_metrics.csv"
SUMMARY_CSV_PATH = CAMERA_RESULTS_DIR / "camera_summary.csv"
METADATA_PATH = CAMERA_RESULTS_DIR / "experiment_metadata.json"
FAILED_CSV_PATH = CAMERA_RESULTS_DIR / "failed_frames.csv"
PBFT_RESULT_PATH = CAMERA_RESULTS_DIR / "pbft_commit_summary.csv"
RUN_SUMMARY_PATH = CAMERA_RESULTS_DIR / "run_summary.csv"
E2E_METRICS_PATH = CAMERA_RESULTS_DIR / "e2e_metrics.csv"
E2E_RUN_SUMMARY_PATH = CAMERA_RESULTS_DIR / "e2e_run_summary.csv"

IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".bmp", ".webp"}


# ============================================================
# TIMING HELPERS
# ============================================================

def now():
    return time.perf_counter()


def epoch_ms():
    return int(time.time() * 1000)


def ms(seconds):
    return round(seconds * 1000.0, 3)


def safe_float_or_empty(value):
    if value is None or str(value).strip() == "":
        return ""
    try:
        num = float(value)
        return num if num == num else ""
    except (ValueError, TypeError):
        return ""


def wait_for_mqtt_puback(info, timeout_sec=3.0):
    info.wait_for_publish(timeout=float(timeout_sec))
    if not info.is_published():
        raise TimeoutError(f"MQTT PUBACK was not received within {timeout_sec:.1f} seconds")
    if info.rc != mqtt.MQTT_ERR_SUCCESS:
        raise RuntimeError(f"MQTT publish returned rc={info.rc}")
    return True


def percentile_ms(values_ms, p):
    if not values_ms:
        return 0.0
    ordered = sorted(float(v) for v in values_ms)
    if len(ordered) == 1:
        return ordered[0]
    k = (len(ordered) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    if f == c:
        return ordered[f]
    return ordered[f] + (ordered[c] - ordered[f]) * (k - f)


def statistics_summary_ms(values_ms):
    values = [float(v) for v in values_ms if v is not None]
    if not values:
        return {"mean_ms": 0.0, "median_ms": 0.0, "std_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0}
    return {
        "mean_ms": statistics.mean(values),
        "median_ms": statistics.median(values),
        "std_ms": statistics.stdev(values) if len(values) > 1 else 0.0,
        "p95_ms": percentile_ms(values, 95),
        "p99_ms": percentile_ms(values, 99),
        "min_ms": min(values),
        "max_ms": max(values)
    }


def parse_epoch_ms(value):
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        return None


def parse_iso_timestamp_ms(value):
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp() * 1000.0
    except Exception:
        return None


def parse_pbft_commit_timestamp_ms(row):
    value = row.get("commit_timestamp")
    parsed = parse_iso_timestamp_ms(value)
    if parsed is not None:
        return parsed
    return parse_epoch_ms(value)


failed_records = []


def record_failure(run_id, image_index, image_path, transaction_id, stage, error, frame_id=None):
    failed_records.append({
        "run_id": run_id,
        "image_index": image_index,
        "image": image_path.name if image_path is not None else "",
        "frame_id": frame_id if frame_id is not None else "",
        "transaction_id": transaction_id if transaction_id is not None else "",
        "stage": stage,
        "error": str(error),
        "timestamp_ms": epoch_ms()
    })
    print(f"❌ Run {run_id} | Image {image_index} | Stage={stage} | Error={error}")


def build_pbft_index(metrics_file, target_tx_ids=None):
    metrics_file = Path(metrics_file)
    if not metrics_file.exists():
        return {}
    target_set = {str(x).strip() for x in target_tx_ids if x} if target_tx_ids is not None else None
    index = {}
    try:
        with open(metrics_file, "r", newline="", encoding="utf-8") as file:
            reader = csv.DictReader(file)
            for row in reader:
                tx_id = row.get("tx_id") or row.get("transaction_id")
                if not tx_id:
                    continue
                tx_key = str(tx_id).strip()
                if target_set is None or tx_key in target_set:
                    index[tx_key] = row
                    if target_set is not None and len(index) >= len(target_set):
                        break
    except Exception as error:
        print("⚠️ Could not read PBFT metrics:", error)
    return index


def wait_for_pbft_completion(submitted_tx_ids, metrics_file, timeout_sec, poll_interval):
    submitted = {str(x) for x in submitted_tx_ids if x}
    if not submitted:
        return set(), set(), 0.0

    start = now()
    pending = set(submitted)
    committed = set()
    step_timeout = min(max(0.005, float(poll_interval)), 0.025)
    last_status_query = 0.0

    while pending and (now() - start) < float(timeout_sec):
        with _persist_ack_lock:
            for tx_id in list(pending):
                ack = _persist_quorum_acks.get(tx_id)
                if ack and len(set(ack.get("validator_ids", []))) >= 3:
                    committed.add(tx_id)
                    pending.discard(tx_id)
        if pending:
            elapsed_now = now() - start
            if elapsed_now >= 1.5 and (now() - last_status_query) >= 1.5 and client.is_connected():
                last_status_query = now()
                req_id = uuid.uuid4().hex
                try:
                    client.publish(
                        STATUS_QUERY_TOPIC,
                        json.dumps({"request_id": req_id, "tx_ids": sorted(pending)}),
                        qos=1,
                        retain=False
                    )
                except Exception:
                    pass
            remaining_wait = float(timeout_sec) - (now() - start)
            if remaining_wait > 0:
                _persist_ack_event.wait(timeout=min(step_timeout, remaining_wait))
                _persist_ack_event.clear()

    with _persist_ack_lock:
        for tx_id in list(pending):
            ack = _persist_quorum_acks.get(tx_id)
            if ack and len(set(ack.get("validator_ids", []))) >= 3:
                committed.add(tx_id)
                pending.discard(tx_id)

    elapsed = now() - start
    print(f"{'✅' if not pending else '⚠️'} Persistence ACK quorum: {len(committed)}/{len(submitted)} persisted on >=3 validators; pending={len(pending)}")
    return committed, pending, elapsed


def extract_e2e_record(tx_id, source_timestamp_ms, pbft_row, run_id, original_transaction_id=None, recovery_transaction_id=None):
    if pbft_row is None:
        return None
    commit_timestamp_ms = parse_pbft_commit_timestamp_ms(pbft_row)
    if source_timestamp_ms is None or commit_timestamp_ms is None:
        return None
    e2e_ms = commit_timestamp_ms - float(source_timestamp_ms)
    if not (e2e_ms >= 0):
        return None

    return {
        "run_id": run_id,
        "source_transaction_id": original_transaction_id if original_transaction_id is not None else tx_id,
        "committed_transaction_id": tx_id,
        "recovery_transaction_id": recovery_transaction_id if recovery_transaction_id is not None else "",
        "source_timestamp_ms": float(source_timestamp_ms),
        "pbft_submission_timestamp_ms": parse_epoch_ms(pbft_row.get("tx_submission_timestamp")),
        "pbft_start_timestamp_ms": parse_epoch_ms(pbft_row.get("pbft_start_timestamp")),
        "commit_timestamp_ms": commit_timestamp_ms,
        "e2e_latency_ms": e2e_ms,
        "pbft_latency_ms": safe_float_or_empty(pbft_row.get("pbft_latency_ms")),
        "transaction_commit_latency_ms": safe_float_or_empty(pbft_row.get("transaction_commit_latency_ms")),
        "block_write_ms": safe_float_or_empty(pbft_row.get("block_write_ms")),
        "total_consensus_to_disk_ms": safe_float_or_empty(pbft_row.get("total_consensus_to_disk_ms")),
        "camera_id": pbft_row.get("camera_id", CAMERA_ID),
        "dataset": pbft_row.get("dataset", DATASET_NAME),
        "frame_id": pbft_row.get("frame_id", ""),
        "image_index": pbft_row.get("image_index", ""),
        "commit_status": "committed"
    }


# ============================================================
# MQTT
# ============================================================

MQTT_CLIENT_ID = f"yolo-expC-{CAMERA_ID}-{uuid.uuid4().hex[:8]}"
mqtt_connected = False


def on_connect(client_obj, userdata, flags, rc):
    global mqtt_connected
    mqtt_connected = (rc == 0)
    if mqtt_connected:
        client_obj.subscribe([(STATUS_RESPONSE_TOPIC, 1), (PERSISTENCE_QUORUM_TOPIC, 1)])
        print(f"🟢 MQTT connected [Exp C] | Client ID: {MQTT_CLIENT_ID}")
    else:
        print(f"❌ MQTT connection failed | rc={rc}")


def on_disconnect(client_obj, userdata, rc):
    global mqtt_connected
    mqtt_connected = False
    print(f"⚠️ MQTT disconnected | rc={rc}")


def on_message(client_obj, userdata, message):
    try:
        response = json.loads(message.payload.decode("utf-8"))
        if message.topic == STATUS_RESPONSE_TOPIC:
            request_id = response.get("request_id")
            if request_id:
                with _status_response_lock:
                    _status_responses[request_id] = response
            statuses = response.get("statuses")
            if isinstance(statuses, dict):
                any_added = False
                with _persist_ack_lock:
                    for tx_id, info in statuses.items():
                        if not isinstance(info, dict):
                            continue
                        if info.get("status") == "committed" and info.get("consensus") is True:
                            validators = sorted({str(v) for v in info.get("validators", []) if str(v) in {"1", "2", "3", "4"}})
                            if len(validators) >= 3:
                                _persist_quorum_acks[str(tx_id)] = {
                                    "tx_id": str(tx_id),
                                    "digest": str(info.get("block_digest", "")),
                                    "block_index": info.get("block_index"),
                                    "validator_ids": validators,
                                    "quorum_timestamp_ms": response.get("queried_at_ms", epoch_ms())
                                }
                                any_added = True
                if any_added:
                    _persist_ack_event.set()
            return
        if message.topic == PERSISTENCE_QUORUM_TOPIC:
            if response.get("type") != "PERSISTENCE_QUORUM" or str(response.get("gateway_validator_id")) != "1":
                return
            if int(response.get("required_quorum", 0)) != 3:
                return
            tx_id = str(response.get("tx_id", ""))
            validator_ids = response.get("validator_ids", response.get("ack_validators", []))
            if not tx_id or not isinstance(validator_ids, list):
                return
            valid_ids = sorted({str(v) for v in validator_ids if str(v) in {"1", "2", "3", "4"}})
            digest = response.get("digest")
            if len(valid_ids) < 3 or not digest:
                return
            with _persist_ack_lock:
                _persist_quorum_acks[tx_id] = {
                    "tx_id": tx_id,
                    "digest": str(digest),
                    "block_index": response.get("block_index"),
                    "validator_ids": valid_ids,
                    "quorum_timestamp_ms": response.get("quorum_timestamp_ms", response.get("timestamp_ms"))
                }
            _persist_ack_event.set()
    except Exception as error:
        print("⚠️ Invalid MQTT response:", error)


def publish_payload(payload, max_attempts=3, puback_timeout=3.0):
    payload_json = json.dumps(payload, separators=(",", ":"))
    last_error = None
    for attempt in range(1, max_attempts + 1):
        if not client.is_connected():
            try:
                client.reconnect()
            except Exception as error:
                last_error = error
            deadline = time.time() + 2.0
            while not client.is_connected() and time.time() < deadline:
                time.sleep(0.02)

        if not client.is_connected():
            last_error = RuntimeError("MQTT is not connected")
        else:
            try:
                info = client.publish(MQTT_TOPIC, payload_json, qos=1, retain=False)
                wait_for_mqtt_puback(info, timeout_sec=puback_timeout)
                return True
            except Exception as error:
                last_error = error
                print(f"⚠️ MQTT publish attempt {attempt}/{max_attempts} failed: {error}")

        if attempt < max_attempts:
            time.sleep(min(0.1 * attempt, 0.3))

    print(f"❌ MQTT publish exhausted {max_attempts} attempts: {last_error}")
    return False


def create_recovery_payload(original_payload, original_transaction_id, attempt, run_id):
    payload = dict(original_payload)
    payload["transaction_id"] = str(original_transaction_id)
    return str(original_transaction_id), payload


def recover_missing_as_new_transactions(initial_missing_ids, submitted_payloads, source_timestamp_by_tx, max_retries, recovery_timeout, poll_interval, run_id):
    remaining = set(str(x) for x in initial_missing_ids)
    recovery_transaction_ids = []
    recovered_original_ids = set()
    recovery_history = []
    latest_tx_by_original = {}
    recovery_start = now()

    for attempt in range(1, max_retries + 1):
        if not remaining:
            break
        attempt_ids = []
        for original_id in sorted(remaining):
            original_payload = submitted_payloads.get(original_id)
            if original_payload is None:
                continue
            retry_tx_id, retry_payload = create_recovery_payload(original_payload, original_id, attempt, run_id)
            published = publish_payload(retry_payload)
            if published:
                attempt_ids.append(original_id)
                if original_id not in recovery_transaction_ids:
                    recovery_transaction_ids.append(original_id)
                latest_tx_by_original[original_id] = original_id
            recovery_history.append({
                "run_id": run_id,
                "original_transaction_id": original_id,
                "recovery_attempt": attempt,
                "recovery_transaction_id": original_id,
                "published": bool(published),
                "committed": False,
                "status": "PUBLISHED" if published else "MQTT_PUBLISH_FAILED"
            })

        if attempt_ids:
            committed, pending, _ = wait_for_pbft_completion(attempt_ids, PBFT_METRICS_FILE, recovery_timeout, poll_interval)
            committed = set(committed)
            for record in recovery_history:
                if record.get("recovery_attempt") == attempt and record.get("original_transaction_id") in committed:
                    record["committed"] = True
                    record["status"] = "PERSISTENCE_QUORUM_CONFIRMED"
                    recovered_original_ids.add(record["original_transaction_id"])
            remaining -= committed

        if remaining:
            time.sleep(min(0.02, max(0.005, float(poll_interval))))

    return {
        "recovery_transaction_ids": recovery_transaction_ids,
        "recovered_original_ids": recovered_original_ids,
        "remaining_original_ids": remaining,
        "recovery_history": recovery_history,
        "latest_tx_by_original": latest_tx_by_original,
        "recovery_time_sec": now() - recovery_start
    }


# ============================================================
# INITIALIZATION & EXECUTION
# ============================================================

if not IMAGE_FOLDER.exists() or not IMAGE_FOLDER.is_dir():
    raise FileNotFoundError(f"Invalid image folder: {IMAGE_FOLDER}")

image_files = sorted(
    path for path in IMAGE_FOLDER.rglob("*")
    if path.is_file() and path.suffix.lower() in IMAGE_EXTENSIONS
)
if args.max_images > 0:
    image_files = image_files[:args.max_images]
if not image_files:
    raise RuntimeError("No supported images were found.")

device = "cuda" if torch.cuda.is_available() else "cpu"
half = device == "cuda"


def synchronize_cuda():
    if device == "cuda" and torch.cuda.is_available():
        torch.cuda.synchronize()


client = mqtt.Client(client_id=MQTT_CLIENT_ID)
client.on_connect = on_connect
client.on_disconnect = on_disconnect
client.on_message = on_message
client.reconnect_delay_set(min_delay=0.5, max_delay=5)
client.connect(MQTT_BROKER, MQTT_PORT, keepalive=60)
client.loop_start()

deadline = time.time() + 10
while not mqtt_connected and time.time() < deadline:
    time.sleep(0.02)
if not mqtt_connected:
    client.loop_stop()
    raise RuntimeError("Unable to connect to MQTT broker")

model = YOLO(MODEL_PATH)
model.to(device)
synchronize_cuda()

warmup_image = cv2.imread(str(image_files[0]))
if warmup_image is not None:
    for _ in range(10):
        model.predict(warmup_image, device=device, imgsz=IMG_SIZE, conf=CONF_THRESHOLD, iou=IOU_THRESHOLD, half=half, verbose=False)
        synchronize_cuda()

CSV_FIELDS = [
    "run_id", "status", "failure_stage", "error_message", "transaction_id",
    "source_timestamp_ms", "source_timestamp_iso", "camera_id", "dataset", "sequence",
    "image_index", "frame_id", "image", "detection_count",
    "yolo_inference_ms", "postprocessing_ms", "json_generation_ms", "pqc_signing_ms",
    "mqtt_transmission_ms", "python_pipeline_ms",
    "model", "image_size", "confidence_threshold", "iou_threshold", "device", "fp16"
]

csv_file = open(CSV_PATH, "w", newline="", encoding="utf-8")
csv_writer = csv.DictWriter(csv_file, fieldnames=CSV_FIELDS)
csv_writer.writeheader()

summary_file = open(SUMMARY_CSV_PATH, "w", newline="", encoding="utf-8")
summary_writer = csv.DictWriter(summary_file, fieldnames=["run_id", "component", "mean_ms", "median_ms", "std_ms", "p95_ms", "p99_ms", "min_ms", "max_ms"])
summary_writer.writeheader()

run_summary_file = open(RUN_SUMMARY_PATH, "w", newline="", encoding="utf-8")
run_summary_writer = csv.DictWriter(run_summary_file, fieldnames=[
    "run_id", "images_available", "images_processed", "images_failed",
    "transactions_submitted", "initial_committed", "initial_missing",
    "recovery_transactions", "recovered_originals", "final_missing_originals",
    "pbft_drain_sec", "recovery_time_sec", "experiment_time_sec",
    "python_throughput_fps", "detection_rate_per_sec"
])
run_summary_writer.writeheader()

pbft_summary_file = open(PBFT_RESULT_PATH, "w", newline="", encoding="utf-8")
pbft_writer = csv.DictWriter(pbft_summary_file, fieldnames=[
    "run_id", "original_transaction_id", "initially_committed", "initially_missing",
    "recovery_attempt", "recovery_transaction_id", "recovery_published",
    "recovery_committed", "final_status"
])
pbft_writer.writeheader()

E2E_FIELDS = [
    "run_id", "source_transaction_id", "committed_transaction_id", "recovery_transaction_id",
    "source_timestamp_ms", "pbft_submission_timestamp_ms", "pbft_start_timestamp_ms",
    "commit_timestamp_ms", "e2e_latency_ms",
    "pbft_latency_ms", "transaction_commit_latency_ms", "block_write_ms",
    "total_consensus_to_disk_ms", "camera_id", "dataset", "frame_id", "image_index",
    "commit_status"
]
e2e_file = open(E2E_METRICS_PATH, "w", newline="", encoding="utf-8")
e2e_writer = csv.DictWriter(e2e_file, fieldnames=E2E_FIELDS)
e2e_writer.writeheader()

E2E_RUN_FIELDS = [
    "run_id", "source_events", "canonical_committed_events", "recovered_events",
    "missing_events", "e2e_mean_ms", "e2e_median_ms", "e2e_std_ms",
    "e2e_p95_ms", "e2e_p99_ms", "e2e_min_ms", "e2e_max_ms",
    "equivalent_fps", "completion_rate_percent"
]
e2e_run_file = open(E2E_RUN_SUMMARY_PATH, "w", newline="", encoding="utf-8")
e2e_run_writer = csv.DictWriter(e2e_run_file, fieldnames=E2E_RUN_FIELDS)
e2e_run_writer.writeheader()

all_run_metadata = []
global_start = now()

try:
    for run_id in range(1, RUNS + 1):
        run_start = now()
        inference_times, postprocess_times, json_times, mqtt_times, pipeline_times = [], [], [], [], []
        processed_images = failed_images = total_detections = 0
        submitted_transaction_ids = []
        submitted_payloads = {}
        source_timestamp_by_tx = {}
        user_stopped = False

        for image_index, image_path in enumerate(image_files, start=1):
            pipeline_start = now()
            frame_id = None
            frame = cv2.imread(str(image_path))
            if frame is None:
                failed_images += 1
                record_failure(run_id, image_index, image_path, None, "image_read", "cv2.imread returned None")
                continue

            if args.dataset == "mot17":
                try:
                    frame_id = int(image_path.stem)
                except ValueError:
                    frame_id = image_index

            transaction_id = uuid.uuid4().hex
            source_timestamp_ms = epoch_ms()
            source_timestamp_iso = datetime.now(timezone.utc).isoformat()

            synchronize_cuda()
            t0 = now()
            results = model.predict(frame, device=device, imgsz=IMG_SIZE, conf=CONF_THRESHOLD, iou=IOU_THRESHOLD, half=half, verbose=False)
            synchronize_cuda()
            inference_time = now() - t0

            t0 = now()
            result = results[0]
            detections = []
            for box in result.boxes:
                cls_id = int(box.cls[0])
                confidence = float(box.conf[0])
                x1, y1, x2, y2 = map(float, box.xyxy[0])
                detections.append({
                    "class_id": cls_id,
                    "class": result.names[cls_id],
                    "confidence": round(confidence, 6),
                    "bbox": {"x1": round(x1, 2), "y1": round(y1, 2), "x2": round(x2, 2), "y2": round(y2, 2)}
                })
            detection_count = len(detections)
            post_time = now() - t0

            t0 = now()
            payload = {
                "schema_version": "1.1-expC",
                "transaction_id": transaction_id,
                "camera_id": CAMERA_ID,
                "dataset": DATASET_NAME,
                "sequence": SEQUENCE_NAME,
                "timestamp": source_timestamp_iso,
                "timestamp_ms": source_timestamp_ms,
                "image": image_path.name,
                "image_index": image_index,
                "run_id": run_id,
                "frame_id": frame_id,
                "frame_file": image_path.name,
                "detection_count": detection_count,
                "detections": detections,
                "model": MODEL_PATH,
                "img_size": IMG_SIZE,
                "conf_threshold": CONF_THRESHOLD,
                "iou_threshold": IOU_THRESHOLD,
                "timing": {
                    "yolo_inference_ms": ms(inference_time),
                    "postprocessing_ms": ms(post_time),
                    "pqc_signing_ms": 0.0
                }
            }
            json_time = now() - t0
            payload["timing"]["json_generation_ms"] = ms(json_time)

            t0 = now()
            if not publish_payload(payload):
                failed_images += 1
                record_failure(run_id, image_index, image_path, transaction_id, "mqtt_publish", "MQTT publish failed", frame_id)
                continue
            mqtt_time = now() - t0

            pipeline_time = now() - pipeline_start
            submitted_transaction_ids.append(transaction_id)
            submitted_payloads[transaction_id] = payload.copy()
            source_timestamp_by_tx[transaction_id] = source_timestamp_ms

            inference_times.append(inference_time)
            postprocess_times.append(post_time)
            json_times.append(json_time)
            mqtt_times.append(mqtt_time)
            pipeline_times.append(pipeline_time)
            processed_images += 1
            total_detections += detection_count

            csv_writer.writerow({
                "run_id": run_id,
                "status": "submitted",
                "failure_stage": "",
                "error_message": "",
                "transaction_id": transaction_id,
                "source_timestamp_ms": source_timestamp_ms,
                "source_timestamp_iso": source_timestamp_iso,
                "camera_id": CAMERA_ID,
                "dataset": DATASET_NAME,
                "sequence": SEQUENCE_NAME or "",
                "image_index": image_index,
                "frame_id": frame_id if frame_id is not None else "",
                "image": image_path.name,
                "detection_count": detection_count,
                "yolo_inference_ms": ms(inference_time),
                "postprocessing_ms": ms(post_time),
                "json_generation_ms": ms(json_time),
                "pqc_signing_ms": 0.0,
                "mqtt_transmission_ms": ms(mqtt_time),
                "python_pipeline_ms": ms(pipeline_time),
                "model": MODEL_PATH,
                "image_size": IMG_SIZE,
                "confidence_threshold": CONF_THRESHOLD,
                "iou_threshold": IOU_THRESHOLD,
                "device": device,
                "fp16": half
            })

            if not args.no_display:
                try:
                    annotated = result.plot()
                    cv2.imshow(f"YOLOChain C - {CAMERA_ID}", annotated)
                    if (cv2.waitKey(1) & 0xFF) == 27:
                        user_stopped = True
                        break
                except Exception:
                    pass

            if TARGET_FPS > 0:
                sleep_time = (1.0 / TARGET_FPS) - (now() - pipeline_start)
                if sleep_time > 0:
                    time.sleep(sleep_time)

        initial_committed_ids, initial_missing_ids, pbft_drain_time = wait_for_pbft_completion(
            submitted_transaction_ids, PBFT_METRICS_FILE, PBFT_TIMEOUT, PBFT_POLL_INTERVAL
        )
        initial_committed_ids = set(initial_committed_ids)
        initial_missing_ids = set(initial_missing_ids)

        recovery_transaction_ids = []
        recovered_original_ids = set()
        recovery_history = []
        recovery_time_sec = 0.0

        if initial_missing_ids and MAX_RECOVERY_RETRIES > 0:
            recovery_result = recover_missing_as_new_transactions(
                initial_missing_ids, submitted_payloads, source_timestamp_by_tx,
                MAX_RECOVERY_RETRIES, RECOVERY_TIMEOUT, PBFT_POLL_INTERVAL, run_id
            )
            recovery_transaction_ids = list(recovery_result["recovery_transaction_ids"])
            recovered_original_ids = set(recovery_result["recovered_original_ids"])
            recovery_history = list(recovery_result["recovery_history"])
            recovery_time_sec = float(recovery_result["recovery_time_sec"])

        pbft_index = build_pbft_index(PBFT_METRICS_FILE, submitted_transaction_ids)
        final_missing_ids = initial_missing_ids - recovered_original_ids

        e2e_values = []
        e2e_records = []
        for original_tx_id in submitted_transaction_ids:
            pbft_row = pbft_index.get(original_tx_id)
            if pbft_row is None:
                continue
            record = extract_e2e_record(
                tx_id=original_tx_id,
                source_timestamp_ms=source_timestamp_by_tx.get(original_tx_id),
                pbft_row=pbft_row,
                run_id=run_id,
                original_transaction_id=original_tx_id,
                recovery_transaction_id=(original_tx_id if original_tx_id in recovered_original_ids else None)
            )
            if record is not None:
                e2e_records.append(record)
                e2e_values.append(record["e2e_latency_ms"])

        for record in e2e_records:
            e2e_writer.writerow(record)
        e2e_file.flush()

        e2e_summary = statistics_summary_ms(e2e_values)
        equivalent_fps = (1000.0 / e2e_summary["mean_ms"]) if e2e_summary["mean_ms"] > 0 else 0.0
        source_events = len(submitted_transaction_ids)
        canonical_committed_events = len(e2e_records)
        completion_rate = (canonical_committed_events / source_events * 100.0) if source_events > 0 else 0.0

        e2e_run_writer.writerow({
            "run_id": run_id,
            "source_events": source_events,
            "canonical_committed_events": canonical_committed_events,
            "recovered_events": len(recovered_original_ids),
            "missing_events": len(final_missing_ids),
            "e2e_mean_ms": e2e_summary["mean_ms"],
            "e2e_median_ms": e2e_summary["median_ms"],
            "e2e_std_ms": e2e_summary["std_ms"],
            "e2e_p95_ms": e2e_summary["p95_ms"],
            "e2e_p99_ms": e2e_summary["p99_ms"],
            "e2e_min_ms": e2e_summary["min_ms"],
            "e2e_max_ms": e2e_summary["max_ms"],
            "equivalent_fps": equivalent_fps,
            "completion_rate_percent": completion_rate
        })
        e2e_run_file.flush()

        run_time = now() - run_start
        python_fps = (processed_images / run_time) if run_time > 0 else 0.0
        detection_rate = (total_detections / run_time) if run_time > 0 else 0.0

        run_summary_writer.writerow({
            "run_id": run_id,
            "images_available": len(image_files),
            "images_processed": processed_images,
            "images_failed": failed_images,
            "transactions_submitted": len(submitted_transaction_ids),
            "initial_committed": len(initial_committed_ids),
            "initial_missing": len(initial_missing_ids),
            "recovery_transactions": len(recovery_transaction_ids),
            "recovered_originals": len(recovered_original_ids),
            "final_missing_originals": len(final_missing_ids),
            "pbft_drain_sec": round(pbft_drain_time, 6),
            "recovery_time_sec": round(recovery_time_sec, 6),
            "experiment_time_sec": round(run_time, 6),
            "python_throughput_fps": round(python_fps, 6),
            "detection_rate_per_sec": round(detection_rate, 6)
        })
        run_summary_file.flush()

        for original_id in submitted_transaction_ids:
            if original_id in initial_committed_ids:
                pbft_writer.writerow({
                    "run_id": run_id,
                    "original_transaction_id": original_id,
                    "initially_committed": True,
                    "initially_missing": False,
                    "recovery_attempt": "",
                    "recovery_transaction_id": "",
                    "recovery_published": False,
                    "recovery_committed": False,
                    "final_status": "initial_commit"
                })
            else:
                records = [r for r in recovery_history if r.get("original_transaction_id") == original_id]
                if records:
                    for record in records:
                        pbft_writer.writerow({
                            "run_id": run_id,
                            "original_transaction_id": original_id,
                            "initially_committed": False,
                            "initially_missing": True,
                            "recovery_attempt": record.get("recovery_attempt", ""),
                            "recovery_transaction_id": record.get("recovery_transaction_id", ""),
                            "recovery_published": record.get("published", False),
                            "recovery_committed": record.get("committed", False),
                            "final_status": "recovered" if original_id in recovered_original_ids else "still_missing"
                        })
                else:
                    pbft_writer.writerow({
                        "run_id": run_id,
                        "original_transaction_id": original_id,
                        "initially_committed": False,
                        "initially_missing": True,
                        "recovery_attempt": "",
                        "recovery_transaction_id": "",
                        "recovery_published": False,
                        "recovery_committed": False,
                        "final_status": "still_missing"
                    })
        pbft_summary_file.flush()

        for component, values in [
            ("YOLO inference", inference_times),
            ("Post-processing", postprocess_times),
            ("JSON generation", json_times),
            ("MQTT publish/wait", mqtt_times),
            ("Python pipeline", pipeline_times)
        ]:
            summary = statistics_summary_ms([v * 1000.0 for v in values])
            summary_writer.writerow({
                "run_id": run_id,
                "component": component,
                "mean_ms": summary["mean_ms"],
                "median_ms": summary["median_ms"],
                "std_ms": summary["std_ms"],
                "p95_ms": summary["p95_ms"],
                "p99_ms": summary["p99_ms"],
                "min_ms": summary["min_ms"],
                "max_ms": summary["max_ms"]
            })
        summary_file.flush()

        all_run_metadata.append({
            "run_id": run_id,
            "images_available": len(image_files),
            "images_processed": processed_images,
            "images_failed": failed_images,
            "transactions_submitted": len(submitted_transaction_ids),
            "initial_committed": len(initial_committed_ids),
            "initial_missing": len(initial_missing_ids),
            "e2e_mean_ms": e2e_summary["mean_ms"],
            "e2e_median_ms": e2e_summary["median_ms"],
            "e2e_p95_ms": e2e_summary["p95_ms"],
            "equivalent_fps": equivalent_fps,
            "completion_rate_percent": completion_rate,
            "experiment_time_sec": round(run_time, 6),
            "python_throughput_fps": round(python_fps, 6)
        })

        if user_stopped:
            break

finally:
    for file_obj in [csv_file, summary_file, run_summary_file, pbft_summary_file, e2e_file, e2e_run_file]:
        try:
            file_obj.flush()
            file_obj.close()
        except Exception:
            pass

    try:
        with open(FAILED_CSV_PATH, "w", newline="", encoding="utf-8") as failed_file:
            failed_writer = csv.DictWriter(failed_file, fieldnames=["run_id", "image_index", "image", "frame_id", "transaction_id", "stage", "error", "timestamp_ms"])
            failed_writer.writeheader()
            failed_writer.writerows(failed_records)
    except Exception:
        pass

    metadata = {
        "schema_version": "C.1-Baseline",
        "experiment": "Experiment C (No PQC Overhead)",
        "camera_id": CAMERA_ID,
        "dataset": DATASET_NAME,
        "sequence": SEQUENCE_NAME,
        "input_directory": str(IMAGE_FOLDER.resolve()),
        "model": MODEL_PATH,
        "image_size": IMG_SIZE,
        "confidence_threshold": CONF_THRESHOLD,
        "iou_threshold": IOU_THRESHOLD,
        "independent_runs_requested": RUNS,
        "device": device,
        "fp16": half,
        "pqc_algorithm": "NONE",
        "total_experiment_time_sec": round(now() - global_start, 6),
        "runs": all_run_metadata
    }

    with open(METADATA_PATH, "w", encoding="utf-8") as metadata_file:
        json.dump(metadata, metadata_file, indent=2)

    if not args.no_display:
        try:
            cv2.destroyAllWindows()
        except Exception:
            pass
    try:
        client.loop_stop()
        client.disconnect()
    except Exception:
        pass
