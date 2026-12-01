#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# YOLOChain
# Experiment D:
# YOLOv8 + MQTT + PQC + PBFT-style Blockchain
# Dynamic-validator-aware & Multi-PQC (KEM: Kyber/BIKE/NTRU, SIG: MAYO/FALCON/SHAKE) E2E pipeline
# + Security Evaluation Extension (S1 - S5).

import argparse
import base64
import copy
import csv
import ctypes
import hashlib
import json
import os
import statistics
import threading
import time
import uuid

from datetime import datetime, timezone
from pathlib import Path

import cv2
import paho.mqtt.client as mqtt
import torch
from ultralytics import YOLO

SIG_ALGORITHMS = {
    "1": ("1", "mayo"),
    "mayo": ("1", "mayo"),
    "mayo-1": ("1", "mayo"),
    "2": ("2", "falcon"),
    "falcon": ("2", "falcon"),
    "falcon-512": ("2", "falcon"),
    "3": ("3", "shake"),
    "shake": ("3", "shake"),
    "sphincs": ("3", "shake"),
    "sphincs+": ("3", "shake"),
}

KEM_ALGORITHMS = {
    "1": ("1", "Kyber"),
    "kyber": ("1", "Kyber"),
    "2": ("2", "BIKE"),
    "bike": ("2", "BIKE"),
    "3": ("3", "NTRU"),
    "ntru": ("3", "NTRU"),
}


def resolve_sig_algorithm(raw_code=None, raw_name=None):
    if raw_code is not None and str(raw_code).strip() != "":
        key = str(raw_code).strip().lower()
        if key in SIG_ALGORITHMS:
            code, default_name = SIG_ALGORITHMS[key]
            return code, (str(raw_name).strip() if raw_name else default_name)
        return str(raw_code).strip(), (str(raw_name).strip() if raw_name else "falcon")
    if raw_name is not None and str(raw_name).strip() != "":
        key = str(raw_name).strip().lower()
        for k, (code, default_name) in SIG_ALGORITHMS.items():
            if k in key:
                return code, str(raw_name).strip()
    return "2", "falcon"


def resolve_kem_algorithm(raw_code=None, raw_name=None):
    if raw_code is not None and str(raw_code).strip() != "":
        key = str(raw_code).strip().lower()
        if key in KEM_ALGORITHMS:
            code, default_name = KEM_ALGORITHMS[key]
            return code, (str(raw_name).strip() if raw_name else default_name)
    if raw_name is not None and str(raw_name).strip() != "":
        key = str(raw_name).strip().lower()
        for k, (code, default_name) in KEM_ALGORITHMS.items():
            if k in key:
                return code, str(raw_name).strip()
    return None, None


parser = argparse.ArgumentParser(
    description="YOLOChain Experiment D - Multi-PQC E2E-aware camera pipeline + Security S1-S5"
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
parser.add_argument("--topic", default="pqc/handshake")

parser.add_argument("--num-validators", type=int, default=None)
parser.add_argument("--quorum", type=int, default=None)

parser.add_argument("--algo-code", default=None, help="Signature code: 1=mayo, 2=falcon, 3=shake")
parser.add_argument("--algo-name", default=None, help="Signature name: mayo, falcon, shake")
parser.add_argument("--pqc-library", default="./r1_sign_lib.so")

parser.add_argument("--kem-code", default=None, help="Expected KEM code: 1=Kyber, 2=BIKE, 3=NTRU")
parser.add_argument("--kem-name", default=None, help="Expected KEM name: Kyber, BIKE, NTRU")

parser.add_argument("--results-dir", default="results_D")
parser.add_argument(
    "--pbft-metrics-file",
    default="results_D/validator_1/results/pbft_metrics.csv"
)

parser.add_argument("--pbft-timeout", type=float, default=20.0)
parser.add_argument("--pbft-poll", type=float, default=0.02)
parser.add_argument("--cluster-ready-timeout", type=float, default=15.0)

parser.add_argument("--max-retries", type=int, default=100)
parser.add_argument("--recovery-timeout", type=float, default=10.0)

parser.add_argument("--max-images", type=int, default=0)
parser.add_argument("--runs", type=int, default=5)

parser.add_argument("--no-display", action="store_true")

parser.add_argument(
    "--security-test",
    choices=["NONE", "S1", "S2", "S3", "S4", "S5"],
    default="NONE",
    help="Run one of S1-S5 security experiments"
)
parser.add_argument("--attack-count", type=int, default=1, help="Number of attack attempts for S1")
parser.add_argument("--attack-camera-id", default="fake_camera_999", help="Unauthorized camera ID for S3")
parser.add_argument("--security-results-dir", default=None, help="Security output directory")
parser.add_argument("--security-topic", default="pqc/security/result", help="Security outcome MQTT topic")

args = parser.parse_args()

SECURITY_TEST = args.security_test.upper()
SECURITY_MODE = SECURITY_TEST != "NONE"

if args.attack_count < 1:
    raise ValueError("--attack-count must be >= 1")


def resolve_cluster_quorum():
    raw_n = (
        args.num_validators
        if args.num_validators is not None
        else os.environ.get("NUM_VALIDATORS") or os.environ.get("TOTAL_VALIDATORS") or os.environ.get("PBFT_N")
    )
    cluster_n = None
    if raw_n is not None and str(raw_n).strip() != "":
        try:
            n_val = int(raw_n)
            if n_val >= 2:
                cluster_n = n_val
        except (ValueError, TypeError):
            cluster_n = None

    raw_q = args.quorum if args.quorum is not None else os.environ.get("PBFT_QUORUM")
    if raw_q is not None and str(raw_q).strip() != "":
        try:
            q_val = int(raw_q)
            if q_val >= 1:
                return cluster_n, q_val
        except (ValueError, TypeError):
            pass

    if cluster_n is not None:
        f_val = (cluster_n - 1) // 3
        return cluster_n, max(1, 2 * f_val + 1)

    return None, None


EXPECTED_CLUSTER_N, EXPECTED_QUORUM = resolve_cluster_quorum()


def is_valid_cluster_validator_id(val):
    s = str(val).strip()
    if not s.isdigit():
        return False
    num = int(s)
    if num < 1:
        return False
    if EXPECTED_CLUSTER_N is not None:
        return num <= EXPECTED_CLUSTER_N
    return True


def required_quorum_for_message(msg_quorum=None, msg_cluster_n=None):
    if EXPECTED_QUORUM is not None:
        return EXPECTED_QUORUM
    if msg_quorum is not None:
        try:
            q = int(msg_quorum)
            if q >= 1:
                return q
        except (ValueError, TypeError):
            pass
    if msg_cluster_n is not None:
        try:
            n_val = int(msg_cluster_n)
            if n_val >= 2:
                f_val = (n_val - 1) // 3
                return max(1, 2 * f_val + 1)
        except (ValueError, TypeError):
            pass
    return 3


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

PQC_LIBRARY = args.pqc_library
RESOLVED_SIG_CODE, RESOLVED_SIG_NAME = resolve_sig_algorithm(
    args.algo_code or os.environ.get("SIG_ALGO_CODE"),
    args.algo_name or os.environ.get("SIG_ALGO_NAME")
)
EXPECTED_KEM_CODE, EXPECTED_KEM_NAME = resolve_kem_algorithm(
    args.kem_code or os.environ.get("KEM_ALGO_CODE"),
    args.kem_name or os.environ.get("KEM_ALGO_NAME")
)

PQC_ALGO_CODE = RESOLVED_SIG_CODE.encode("ascii")
PQC_ALGO_NAME = RESOLVED_SIG_NAME

PBFT_METRICS_FILE = Path(args.pbft_metrics_file)
STATUS_QUERY_TOPIC = "yolochain/status/query"
STATUS_RESPONSE_TOPIC = "yolochain/status/response"
PERSISTENCE_QUORUM_TOPIC = "yolochain/persistence/quorum"
CLUSTER_READY_TOPIC = "yolochain/cluster/ready"
SECURITY_RESULT_TOPIC = args.security_topic

_persist_ack_lock = threading.Lock()
_persist_ack_event = threading.Event()
_persist_quorum_acks = {}
_status_response_lock = threading.Lock()
_status_responses = {}
_cluster_ready_event = threading.Event()
_cluster_ready_info = {}
_security_outcome_lock = threading.Lock()
_security_outcome_event = threading.Event()
_security_outcomes = {}

PBFT_TIMEOUT = args.pbft_timeout
PBFT_POLL_INTERVAL = args.pbft_poll
MAX_RECOVERY_RETRIES = args.max_retries
RECOVERY_TIMEOUT = args.recovery_timeout
RUNS = args.runs

if RUNS < 1:
    raise ValueError("--runs must be >= 1")

RESULTS_ROOT = Path(args.results_dir)
CAMERA_RESULTS_DIR = RESULTS_ROOT / "camera" / CAMERA_ID
CAMERA_RESULTS_DIR.mkdir(parents=True, exist_ok=True)

SECURITY_RESULTS_DIR = Path(args.security_results_dir) if args.security_results_dir else (RESULTS_ROOT / "security")
SECURITY_RESULTS_DIR.mkdir(parents=True, exist_ok=True)

SECURITY_METRICS_PATH = SECURITY_RESULTS_DIR / "security_metrics.csv"
SECURITY_PAYLOAD_DIR = SECURITY_RESULTS_DIR / "payloads"
SECURITY_PAYLOAD_DIR.mkdir(parents=True, exist_ok=True)

CSV_PATH = CAMERA_RESULTS_DIR / "camera_metrics.csv"
SUMMARY_CSV_PATH = CAMERA_RESULTS_DIR / "camera_summary.csv"
METADATA_PATH = CAMERA_RESULTS_DIR / "experiment_metadata.json"
FAILED_CSV_PATH = CAMERA_RESULTS_DIR / "failed_frames.csv"
PBFT_RESULT_PATH = CAMERA_RESULTS_DIR / "pbft_commit_summary.csv"
RUN_SUMMARY_PATH = CAMERA_RESULTS_DIR / "run_summary.csv"
E2E_METRICS_PATH = CAMERA_RESULTS_DIR / "e2e_metrics.csv"
E2E_RUN_SUMMARY_PATH = CAMERA_RESULTS_DIR / "e2e_run_summary.csv"

IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".bmp", ".webp"}

SECURITY_FIELDS = [
    "test_id", "run_id", "attack_type",
    "transaction_id", "camera_id", "sequence",
    "expected_result", "actual_result",
    "accepted", "detected",
    "rejection_reason",
    "signature_valid", "camera_authorized", "sequence_valid",
    "duplicate_tx",
    "offchain_hash_match",
    "detection_latency_ms",
    "timestamp",
    "validator_id", "node_id", "layer"
]


def initialize_security_csv():
    if not SECURITY_METRICS_PATH.exists() or SECURITY_METRICS_PATH.stat().st_size == 0:
        with open(SECURITY_METRICS_PATH, "w", newline="", encoding="utf-8") as security_file:
            writer = csv.DictWriter(security_file, fieldnames=SECURITY_FIELDS)
            writer.writeheader()


def wait_for_security_outcome(tx_id, timeout_sec=2.5):
    if not tx_id:
        return None
    key = str(tx_id)
    deadline = time.time() + float(timeout_sec)
    while time.time() < deadline:
        with _security_outcome_lock:
            if key in _security_outcomes:
                return dict(_security_outcomes[key])
        _security_outcome_event.wait(timeout=0.05)
        _security_outcome_event.clear()
    with _security_outcome_lock:
        return dict(_security_outcomes[key]) if key in _security_outcomes else None


def write_security_metric(
    test_id,
    run_id,
    attack_type,
    transaction_id="",
    original_transaction_id="",
    camera_id="",
    sequence="",
    expected_result="",
    attack_action="",
    published="",
    signature_valid="",
    camera_authorized="",
    sequence_valid="",
    accepted="",
    detected="",
    rejection_reason="",
    offchain_hash_before="",
    offchain_hash_after="",
    offchain_hash_match="",
    attack_latency_ms="",
    actual_result="",
    duplicate_tx="",
    validator_id="1",
    node_id="camera_01",
    layer="CAMERA"
):
    initialize_security_csv()

    outcome = wait_for_security_outcome(transaction_id, timeout_sec=2.0) if (published and not actual_result and accepted == "") else None
    if outcome:
        if accepted == "":
            accepted = "true" if outcome.get("accepted") else "false"
        if detected == "":
            detected = "true" if outcome.get("detected") else "false"
        if not rejection_reason and outcome.get("rejection_reason"):
            rejection_reason = str(outcome.get("rejection_reason"))
        if signature_valid == "" and outcome.get("signature_valid") != "":
            signature_valid = outcome.get("signature_valid")
        if camera_authorized == "" and outcome.get("camera_authorized") != "":
            camera_authorized = outcome.get("camera_authorized")
        if sequence_valid == "" and outcome.get("sequence_valid") != "":
            sequence_valid = outcome.get("sequence_valid")
        if not duplicate_tx and outcome.get("duplicate_tx") != "":
            duplicate_tx = str(outcome.get("duplicate_tx")).lower()
        if offchain_hash_match == "" and outcome.get("offchain_hash_match") != "":
            offchain_hash_match = outcome.get("offchain_hash_match")
        if outcome.get("detection_latency_ms") not in (None, ""):
            try:
                gw_lat = float(outcome.get("detection_latency_ms"))
                cam_lat = float(attack_latency_ms) if attack_latency_ms != "" else 0.0
                attack_latency_ms = round(cam_lat + gw_lat, 3)
            except (ValueError, TypeError):
                pass
        actual_result = outcome.get("actual_result") or ("accepted" if outcome.get("accepted") else "rejected")

    if not actual_result:
        if str(accepted).lower() in ("true", "1"):
            actual_result = "accepted"
        elif str(accepted).lower() in ("false", "0"):
            actual_result = "rejected"
        elif not published:
            actual_result = "detected_local" if str(detected).lower() in ("true", "1") else "not_published"
        else:
            actual_result = "pending_or_unconfirmed"

    if not duplicate_tx:
        duplicate_tx = "true" if rejection_reason == "duplicate_tx_id" else "false"

    row = {
        "test_id": test_id,
        "run_id": run_id,
        "attack_type": attack_type,
        "transaction_id": transaction_id,
        "camera_id": camera_id,
        "sequence": sequence,
        "expected_result": expected_result,
        "actual_result": actual_result,
        "accepted": accepted,
        "detected": detected,
        "rejection_reason": rejection_reason,
        "signature_valid": signature_valid,
        "camera_authorized": camera_authorized,
        "sequence_valid": sequence_valid,
        "duplicate_tx": duplicate_tx,
        "offchain_hash_match": offchain_hash_match,
        "detection_latency_ms": attack_latency_ms,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "validator_id": validator_id,
        "node_id": node_id,
        "layer": layer
    }

    with open(SECURITY_METRICS_PATH, "a", newline="", encoding="utf-8") as security_file:
        writer = csv.DictWriter(security_file, fieldnames=SECURITY_FIELDS, extrasaction="ignore")
        writer.writerow(row)


def now():
    return time.perf_counter()


def epoch_ms():
    return int(time.time() * 1000)


def ms(seconds):
    return round(seconds * 1000.0, 3)


def sha256_file(file_path):
    file_path = Path(file_path)
    digest = hashlib.sha256()
    with open(file_path, "rb") as file:
        while True:
            chunk = file.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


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
        return {
            "mean_ms": 0.0, "median_ms": 0.0, "std_ms": 0.0,
            "p95_ms": 0.0, "p99_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0
        }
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
                if ack:
                    needed_q = required_quorum_for_message(
                        ack.get("required_quorum"),
                        ack.get("cluster_size")
                    )
                    if len(set(ack.get("validator_ids", []))) >= needed_q:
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
            if ack:
                needed_q = required_quorum_for_message(
                    ack.get("required_quorum"),
                    ack.get("cluster_size")
                )
                if len(set(ack.get("validator_ids", []))) >= needed_q:
                    committed.add(tx_id)
                    pending.discard(tx_id)

    elapsed = now() - start
    print(f"{'✅' if not pending else '⚠️'} Persistence ACK quorum: {len(committed)}/{len(submitted)} persisted on quorum validators; pending={len(pending)}")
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


MQTT_CLIENT_ID = f"yolo-{CAMERA_ID}-{uuid.uuid4().hex[:8]}"
mqtt_connected = False


def on_connect(client_obj, userdata, flags, rc):
    global mqtt_connected
    mqtt_connected = (rc == 0)
    if mqtt_connected:
        subs = [
            (STATUS_RESPONSE_TOPIC, 1),
            (PERSISTENCE_QUORUM_TOPIC, 1),
            (CLUSTER_READY_TOPIC, 1)
        ]
        if SECURITY_MODE and SECURITY_RESULT_TOPIC:
            subs.append((SECURITY_RESULT_TOPIC, 1))
        client_obj.subscribe(subs)
        try:
            client_obj.publish(
                STATUS_QUERY_TOPIC,
                json.dumps({"type": "CLUSTER_READY_QUERY"}),
                qos=1,
                retain=False
            )
        except Exception:
            pass
        print(f"🟢 MQTT connected | Client ID: {MQTT_CLIENT_ID} | SIG={RESOLVED_SIG_NAME}({RESOLVED_SIG_CODE})")
    else:
        print(f"❌ MQTT connection failed | rc={rc}")


def on_disconnect(client_obj, userdata, rc):
    global mqtt_connected
    mqtt_connected = False
    print(f"⚠️ MQTT disconnected | rc={rc}")


def on_message(client_obj, userdata, message):
    try:
        response = json.loads(message.payload.decode("utf-8"))
        if SECURITY_MODE and SECURITY_RESULT_TOPIC and message.topic == SECURITY_RESULT_TOPIC:
            tx_key = str(response.get("transaction_id") or "")
            if tx_key:
                with _security_outcome_lock:
                    _security_outcomes[tx_key] = response
                _security_outcome_event.set()
            return

        if message.topic == CLUSTER_READY_TOPIC:
            _cluster_ready_info.clear()
            _cluster_ready_info.update(response)
            if response.get("ready") is True:
                _cluster_ready_event.set()
            return

        if message.topic == STATUS_RESPONSE_TOPIC:
            request_id = response.get("request_id")
            if request_id:
                with _status_response_lock:
                    _status_responses[request_id] = response
            needed_q = required_quorum_for_message(
                response.get("required_quorum"),
                response.get("cluster_size")
            )
            statuses = response.get("statuses")
            if isinstance(statuses, dict):
                any_added = False
                with _persist_ack_lock:
                    for tx_id, info in statuses.items():
                        if not isinstance(info, dict):
                            continue
                        if info.get("status") == "committed" and info.get("consensus") is True:
                            validators = sorted(
                                {str(v) for v in info.get("validators", []) if is_valid_cluster_validator_id(v)},
                                key=lambda x: int(x)
                            )
                            if len(validators) >= needed_q:
                                _persist_quorum_acks[str(tx_id)] = {
                                    "tx_id": str(tx_id),
                                    "digest": str(info.get("block_digest", "")),
                                    "block_index": info.get("block_index"),
                                    "validator_ids": validators,
                                    "required_quorum": needed_q,
                                    "cluster_size": response.get("cluster_size"),
                                    "quorum_timestamp_ms": response.get("queried_at_ms", epoch_ms())
                                }
                                any_added = True
                if any_added:
                    _persist_ack_event.set()
            return

        if message.topic == PERSISTENCE_QUORUM_TOPIC:
            if (response.get("type") != "PERSISTENCE_QUORUM" or
                    str(response.get("gateway_validator_id")) != "1"):
                return
            needed_q = required_quorum_for_message(
                response.get("required_quorum"),
                response.get("cluster_size")
            )
            try:
                msg_q = int(response.get("required_quorum", 0))
            except (ValueError, TypeError):
                msg_q = 0
            if msg_q < needed_q:
                return
            tx_id = str(response.get("tx_id", ""))
            validator_ids = response.get("validator_ids", response.get("ack_validators", []))
            if not tx_id or not isinstance(validator_ids, list):
                return
            valid_ids = sorted(
                {str(v) for v in validator_ids if is_valid_cluster_validator_id(v)},
                key=lambda x: int(x)
            )
            digest = response.get("digest")
            if len(valid_ids) < needed_q or not digest:
                return
            with _persist_ack_lock:
                _persist_quorum_acks[tx_id] = {
                    "tx_id": tx_id,
                    "digest": str(digest),
                    "block_index": response.get("block_index"),
                    "validator_ids": valid_ids,
                    "required_quorum": needed_q,
                    "cluster_size": response.get("cluster_size"),
                    "quorum_timestamp_ms": response.get("quorum_timestamp_ms", response.get("timestamp_ms"))
                }
            _persist_ack_event.set()
    except Exception as error:
        print("⚠️ Invalid MQTT response:", error)


def wait_for_cluster_secure_quorum(timeout_sec=15.0):
    if timeout_sec <= 0:
        return True
    print(f"⏳ Waiting for P2P secure channels quorum (timeout={timeout_sec:.1f}s)...")
    start = now()
    while (now() - start) < timeout_sec:
        if _cluster_ready_event.is_set():
            kem_active = _cluster_ready_info.get("kem_name", "Unknown")
            kem_code_active = str(_cluster_ready_info.get("kem_algo", ""))
            sec_count = _cluster_ready_info.get("secure_validators", "?")
            tot_n = _cluster_ready_info.get("cluster_size", "?")
            if EXPECTED_KEM_CODE and kem_code_active and kem_code_active != EXPECTED_KEM_CODE:
                raise RuntimeError(
                    f"KEM mismatch with cluster: expected {EXPECTED_KEM_NAME}({EXPECTED_KEM_CODE}), "
                    f"but cluster uses {kem_active}({kem_code_active})"
                )
            print(f"✅ Cluster P2P secure channels ready ({sec_count}/{tot_n} validators, KEM={kem_active})")
            return True
        if client.is_connected():
            try:
                client.publish(STATUS_QUERY_TOPIC, json.dumps({"type": "CLUSTER_READY_QUERY"}), qos=1, retain=False)
            except Exception:
                pass
        _cluster_ready_event.wait(timeout=0.5)
    print("⚠️ Proceeding after cluster readiness wait timeout (ensure all validators are running).")
    return False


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


def sign_message_dict(message_obj):
    message_bytes = json.dumps(message_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_ptr = ctypes.POINTER(ctypes.c_ubyte)()
    pk_ptr = ctypes.POINTER(ctypes.c_ubyte)()
    sig_len = ctypes.c_size_t()
    pk_len = ctypes.c_size_t()

    ret = lib.pqc_sign(
        message_bytes, len(message_bytes), PQC_ALGO_CODE,
        ctypes.byref(sig_ptr), ctypes.byref(sig_len),
        ctypes.byref(pk_ptr), ctypes.byref(pk_len)
    )
    if ret != 0:
        raise RuntimeError(f"pqc_sign ({PQC_ALGO_NAME}) returned {ret}")

    try:
        signature = ctypes.string_at(sig_ptr, sig_len.value)
        public_key = ctypes.string_at(pk_ptr, pk_len.value)
    finally:
        for ptr in (sig_ptr, pk_ptr):
            try:
                if bool(ptr):
                    lib.pqc_free(ptr)
            except Exception:
                pass

    return message_bytes, signature, public_key


def build_mqtt_payload(message, signature, public_key, message_bytes=None, sec_meta=None):
    if message_bytes is None:
        message_bytes = json.dumps(message, sort_keys=True, separators=(",", ":")).encode("utf-8")
    out = {
        "transaction_id": message["transaction_id"],
        "message_b64": base64.b64encode(message_bytes).decode("utf-8"),
        "signature_b64": base64.b64encode(signature).decode("utf-8"),
        "public_key_b64": base64.b64encode(public_key).decode("utf-8"),
        "algo": PQC_ALGO_NAME,
        "algo_name": PQC_ALGO_NAME,
        "algo_code": RESOLVED_SIG_CODE,
        "camera_id": message.get("camera_id"),
        "dataset": message.get("dataset"),
        "sequence": message.get("sequence"),
        "model": message.get("model"),
        "img_size": message.get("img_size"),
        "conf_threshold": message.get("conf_threshold"),
        "iou_threshold": message.get("iou_threshold"),
        "timestamp_ms": message.get("timestamp_ms"),
        "run_id": message.get("run_id"),
        "timing": message.get("timing", {})
    }
    if SECURITY_MODE and sec_meta:
        out.update(sec_meta)
    return out


def save_security_payload(test_id, payload, suffix=""):
    tx_id = payload.get("transaction_id", uuid.uuid4().hex)
    filename = f"{test_id}_{tx_id}{suffix}.json"
    out_path = SECURITY_PAYLOAD_DIR / filename
    with open(out_path, "w", encoding="utf-8") as file:
        json.dump(payload, file, indent=2)
    return out_path


def security_wait(seconds=2.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        time.sleep(0.05)


def create_security_message(image_path, run_id=1, seq_override=None):
    frame = cv2.imread(str(image_path))
    if frame is None:
        raise RuntimeError(f"Unable to read image: {image_path}")

    transaction_id = uuid.uuid4().hex
    source_timestamp_ms = epoch_ms()
    source_timestamp_iso = datetime.now(timezone.utc).isoformat()

    synchronize_cuda()
    inference_start = now()
    results = model.predict(
        frame, device=device, imgsz=IMG_SIZE, conf=CONF_THRESHOLD,
        iou=IOU_THRESHOLD, half=half, verbose=False
    )
    synchronize_cuda()
    inference_time = now() - inference_start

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
            "bbox": {
                "x1": round(x1, 2),
                "y1": round(y1, 2),
                "x2": round(x2, 2),
                "y2": round(y2, 2)
            }
        })

    frame_id = None
    if args.dataset == "mot17":
        try:
            frame_id = int(image_path.stem)
        except ValueError:
            frame_id = 1

    if seq_override is not None:
        seq_val = int(seq_override)
    elif SEQUENCE_NAME is not None:
        try:
            seq_val = int(SEQUENCE_NAME)
        except ValueError:
            seq_val = 1000000
    else:
        seq_val = 1000000

    media_hash = sha256_file(image_path)

    return {
        "schema_version": "1.2",
        "transaction_id": transaction_id,
        "camera_id": CAMERA_ID,
        "dataset": DATASET_NAME,
        "sequence": seq_val,
        "timestamp": source_timestamp_iso,
        "timestamp_ms": source_timestamp_ms,
        "image": image_path.name,
        "image_index": 1,
        "run_id": run_id,
        "frame_id": frame_id,
        "frame_file": image_path.name,
        "detection_count": len(detections),
        "detections": detections,
        "model": MODEL_PATH,
        "img_size": IMG_SIZE,
        "conf_threshold": CONF_THRESHOLD,
        "iou_threshold": IOU_THRESHOLD,
        "media_sha256": media_hash,
        "offchain_file": str(image_path.resolve()),
        "timing": {
            "yolo_inference_ms": ms(inference_time)
        }
    }


def create_signed_security_payload(message, sec_meta=None):
    message_bytes, signature, public_key = sign_message_dict(message)
    payload = build_mqtt_payload(message, signature, public_key, message_bytes, sec_meta=sec_meta)
    return payload, message_bytes, signature, public_key


def security_S1(base_payload, run_id):
    print("\n" + "=" * 90)
    print("S1 — REPLAY ATTACK")
    print("=" * 90)

    original_tx_id = base_payload["transaction_id"]

    for attempt in range(1, args.attack_count + 1):
        test_id = f"S1-A-{attempt}"
        replay_payload = copy.deepcopy(base_payload)
        replay_payload["security_test_id"] = test_id
        replay_payload["security_run_id"] = run_id
        replay_payload["attack_type"] = "S1_REPLAY_EXACT"
        replay_payload["expected_result"] = "rejected"
        replay_payload["security_topic"] = SECURITY_RESULT_TOPIC

        t0 = now()
        published = publish_payload(replay_payload)
        lat = now() - t0
        save_security_payload(test_id, replay_payload)
        write_security_metric(
            test_id=test_id,
            run_id=run_id,
            attack_type="S1_REPLAY_EXACT",
            transaction_id=original_tx_id,
            original_transaction_id=original_tx_id,
            camera_id=base_payload.get("camera_id", ""),
            sequence=base_payload.get("sequence", ""),
            expected_result="REJECT",
            attack_action="exact replay of previously submitted transaction",
            published=published,
            attack_latency_ms=ms(lat)
        )
        security_wait(0.5)

    for attempt in range(1, args.attack_count + 1):
        test_id = f"S1-B-{attempt}"
        message = json.loads(base64.b64decode(base_payload["message_b64"]).decode("utf-8"))
        new_tx_id = uuid.uuid4().hex
        message["transaction_id"] = new_tx_id
        new_payload, _, _, _ = create_signed_security_payload(
            message,
            sec_meta={
                "security_test_id": test_id,
                "security_run_id": run_id,
                "attack_type": "S1_REPLAY_NEW_TX_SAME_SEQUENCE",
                "expected_result": "rejected",
                "security_topic": SECURITY_RESULT_TOPIC
            }
        )
        t0 = now()
        published = publish_payload(new_payload)
        lat = now() - t0
        save_security_payload(test_id, new_payload)
        write_security_metric(
            test_id=test_id,
            run_id=run_id,
            attack_type="S1_REPLAY_NEW_TX_SAME_SEQUENCE",
            transaction_id=new_tx_id,
            original_transaction_id=original_tx_id,
            camera_id=message.get("camera_id", ""),
            sequence=message.get("sequence", ""),
            expected_result="REJECT",
            attack_action="new transaction ID with previously used camera_id + sequence",
            published=published,
            signature_valid=True,
            attack_latency_ms=ms(lat)
        )
        security_wait(0.5)


def security_S2(base_payload, run_id):
    print("\n" + "=" * 90)
    print("S2 — MODIFIED SIGNED METADATA")
    print("=" * 90)

    test_id = "S2-1"
    original_tx_id = base_payload["transaction_id"]
    attack_message = json.loads(base64.b64decode(base_payload["message_b64"]).decode("utf-8"))
    attack_message["detection_count"] = int(attack_message.get("detection_count", 0)) + 1
    attack_message["camera_id"] = "camera_tampered"

    modified_bytes = json.dumps(attack_message, sort_keys=True, separators=(",", ":")).encode("utf-8")
    attack_payload = copy.deepcopy(base_payload)
    attack_payload["message_b64"] = base64.b64encode(modified_bytes).decode("utf-8")
    attack_payload["transaction_id"] = original_tx_id
    attack_payload["camera_id"] = attack_message["camera_id"]
    attack_payload["security_test_id"] = test_id
    attack_payload["security_run_id"] = run_id
    attack_payload["attack_type"] = "S2_MODIFIED_SIGNED_METADATA"
    attack_payload["expected_result"] = "rejected"
    attack_payload["security_topic"] = SECURITY_RESULT_TOPIC

    save_security_payload(test_id, attack_payload)

    t0 = now()
    published = publish_payload(attack_payload)
    lat = now() - t0

    write_security_metric(
        test_id=test_id,
        run_id=run_id,
        attack_type="S2_MODIFIED_SIGNED_METADATA",
        transaction_id=original_tx_id,
        original_transaction_id=original_tx_id,
        camera_id=attack_message.get("camera_id", ""),
        sequence=attack_message.get("sequence", ""),
        expected_result="REJECT",
        attack_action="modified signed message while retaining original PQC signature",
        published=published,
        signature_valid=False,
        attack_latency_ms=ms(lat)
    )


def security_S3(base_payload, run_id, next_seq):
    print("\n" + "=" * 90)
    print("S3 — FAKE / UNAUTHORIZED CAMERA")
    print("=" * 90)

    test_id = "S3-1"
    original_message = json.loads(base64.b64decode(base_payload["message_b64"]).decode("utf-8"))
    fake_message = copy.deepcopy(original_message)
    fake_camera = args.attack_camera_id
    fake_message["camera_id"] = fake_camera
    fake_message["sequence"] = int(next_seq)
    fake_message["transaction_id"] = uuid.uuid4().hex

    fake_payload, _, _, _ = create_signed_security_payload(
        fake_message,
        sec_meta={
            "security_test_id": test_id,
            "security_run_id": run_id,
            "attack_type": "S3_FAKE_UNAUTHORIZED_CAMERA",
            "expected_result": "rejected",
            "security_topic": SECURITY_RESULT_TOPIC
        }
    )
    save_security_payload(test_id, fake_payload)

    t0 = now()
    published = publish_payload(fake_payload)
    lat = now() - t0

    write_security_metric(
        test_id=test_id,
        run_id=run_id,
        attack_type="S3_FAKE_UNAUTHORIZED_CAMERA",
        transaction_id=fake_message["transaction_id"],
        original_transaction_id=original_message["transaction_id"],
        camera_id=fake_camera,
        sequence=fake_message.get("sequence", ""),
        expected_result="REJECT",
        attack_action="valid PQC signature but unauthorized camera_id",
        published=published,
        signature_valid=True,
        camera_authorized=False,
        attack_latency_ms=ms(lat)
    )


def security_S4(base_payload, run_id):
    print("\n" + "=" * 90)
    print("S4 — MQTT OUTER-FIELD TAMPERING")
    print("=" * 90)

    test_id = "S4-1"
    attack_payload = copy.deepcopy(base_payload)
    attack_payload["camera_id"] = "camera_MITM"
    attack_payload["security_test_id"] = test_id
    attack_payload["security_run_id"] = run_id
    attack_payload["attack_type"] = "S4_MQTT_OUTER_FIELD_TAMPERING"
    attack_payload["expected_result"] = "rejected"
    attack_payload["security_topic"] = SECURITY_RESULT_TOPIC

    save_security_payload(test_id, attack_payload)

    t0 = now()
    published = publish_payload(attack_payload)
    lat = now() - t0

    write_security_metric(
        test_id=test_id,
        run_id=run_id,
        attack_type="S4_MQTT_OUTER_FIELD_TAMPERING",
        transaction_id=attack_payload["transaction_id"],
        original_transaction_id=attack_payload["transaction_id"],
        camera_id=attack_payload["camera_id"],
        sequence=attack_payload.get("sequence", ""),
        expected_result="REJECT",
        attack_action="modified outer MQTT camera_id without changing signed message",
        published=published,
        signature_valid=True,
        attack_latency_ms=ms(lat)
    )


def security_S5(base_message, run_id, image_path, next_seq):
    print("\n" + "=" * 90)
    print("S5 — OFF-CHAIN DATA TAMPERING")
    print("=" * 90)

    if not image_path.exists():
        raise FileNotFoundError(f"Image not found: {image_path}")

    t_det_start = now()
    original_hash = sha256_file(image_path)
    tampered_file = SECURITY_RESULTS_DIR / f"S5_offchain_{image_path.name}"
    tampered_file.write_bytes(image_path.read_bytes())

    tampered_bytes = bytearray(tampered_file.read_bytes())
    if not tampered_bytes:
        raise RuntimeError("Off-chain file is empty.")
    tampered_bytes[len(tampered_bytes) // 2] ^= 0x01
    tampered_file.write_bytes(bytes(tampered_bytes))

    tampered_hash = sha256_file(tampered_file)
    hash_match = (original_hash == tampered_hash)
    det_lat_ms = ms(now() - t_det_start)

    test_id = "S5-1"
    s5_message = copy.deepcopy(base_message)
    s5_message["transaction_id"] = uuid.uuid4().hex
    s5_message["sequence"] = int(next_seq)
    s5_message["media_sha256"] = original_hash
    s5_message["offchain_file"] = str(tampered_file.resolve())

    s5_payload, _, _, _ = create_signed_security_payload(
        s5_message,
        sec_meta={
            "security_test_id": test_id,
            "security_run_id": run_id,
            "attack_type": "S5_OFFCHAIN_DATA_TAMPERING",
            "expected_result": "rejected",
            "security_topic": SECURITY_RESULT_TOPIC
        }
    )
    save_security_payload(test_id, s5_payload)
    published = publish_payload(s5_payload)

    write_security_metric(
        test_id=test_id,
        run_id=run_id,
        attack_type="S5_OFFCHAIN_DATA_TAMPERING",
        transaction_id=s5_message["transaction_id"],
        original_transaction_id=base_message["transaction_id"],
        camera_id=s5_message.get("camera_id", ""),
        sequence=s5_message.get("sequence", ""),
        expected_result="DETECT",
        attack_action="modified copied off-chain media after authenticated hash was recorded",
        published=published,
        signature_valid=True,
        offchain_hash_before=original_hash,
        offchain_hash_after=tampered_hash,
        offchain_hash_match=hash_match,
        detected=not hash_match,
        rejection_reason="SHA256_MISMATCH" if not hash_match else "UNEXPECTED_HASH_MATCH",
        attack_latency_ms=det_lat_ms
    )
    print("✅ OFF-CHAIN TAMPERING DETECTED" if not hash_match else "❌ OFF-CHAIN TAMPERING WAS NOT DETECTED")


def run_security_experiment():
    print("\n" + "=" * 90)
    print(f"YOLOCHAIN SECURITY EXPERIMENT {SECURITY_TEST}")
    print("=" * 90)

    base_seq_num = int(SEQUENCE_NAME) if (SEQUENCE_NAME is not None and str(SEQUENCE_NAME).isdigit()) else 1000000
    baseline_message = create_security_message(image_files[0], run_id=1, seq_override=base_seq_num)
    baseline_payload, _, _, _ = create_signed_security_payload(
        baseline_message,
        sec_meta={
            "security_test_id": "BASELINE",
            "security_run_id": 1,
            "attack_type": "SECURITY_BASELINE",
            "expected_result": "accepted",
            "security_topic": SECURITY_RESULT_TOPIC
        }
    )
    save_security_payload("BASELINE", baseline_payload)

    if SECURITY_TEST in ("S1", "S2", "S3", "S4"):
        t0 = now()
        baseline_published = publish_payload(baseline_payload)
        lat = now() - t0
        write_security_metric(
            test_id="BASELINE",
            run_id=1,
            attack_type="SECURITY_BASELINE",
            transaction_id=baseline_message["transaction_id"],
            original_transaction_id=baseline_message["transaction_id"],
            camera_id=baseline_message.get("camera_id", ""),
            sequence=baseline_message.get("sequence", ""),
            expected_result="ACCEPT",
            attack_action="legitimate security baseline",
            published=baseline_published,
            signature_valid=True,
            camera_authorized=True,
            sequence_valid=True,
            attack_latency_ms=ms(lat)
        )
        security_wait(3.0)

    if SECURITY_TEST == "S1":
        security_S1(baseline_payload, 1)
    elif SECURITY_TEST == "S2":
        security_S2(baseline_payload, 1)
    elif SECURITY_TEST == "S3":
        security_S3(baseline_payload, 1, base_seq_num + 1)
    elif SECURITY_TEST == "S4":
        security_S4(baseline_payload, 1)
    elif SECURITY_TEST == "S5":
        security_S5(baseline_message, 1, image_files[0], base_seq_num + 1)


def create_recovery_payload(original_payload, original_transaction_id, attempt, run_id):
    payload = dict(original_payload)
    payload_tx_id = str(payload.get("transaction_id", original_transaction_id))
    if payload_tx_id != str(original_transaction_id):
        raise ValueError(f"Original payload ID mismatch: expected={original_transaction_id}, got={payload_tx_id}")
    payload["transaction_id"] = str(original_transaction_id)
    return str(original_transaction_id), payload


def recover_missing_as_new_transactions(
    initial_missing_ids, submitted_payloads, source_timestamp_by_tx,
    max_retries, recovery_timeout, poll_interval, run_id
):
    remaining = set(str(x) for x in initial_missing_ids)
    recovery_transaction_ids = []
    recovered_original_ids = set()
    recovery_history = []
    latest_tx_by_original = {}
    recovery_start = now()

    for attempt in range(1, max_retries + 1):
        if not remaining:
            break

        print("\n" + "=" * 80)
        print(f"ORIGINAL TRANSACTION RETRY | RUN {run_id} | ATTEMPT {attempt}")
        print("=" * 80)

        attempt_ids = []
        for original_id in sorted(remaining):
            original_payload = submitted_payloads.get(original_id)
            if original_payload is None:
                recovery_history.append({
                    "run_id": run_id,
                    "original_transaction_id": original_id,
                    "recovery_attempt": attempt,
                    "recovery_transaction_id": original_id,
                    "published": False,
                    "committed": False,
                    "status": "NO_ORIGINAL_PAYLOAD"
                })
                continue

            try:
                _, retry_payload = create_recovery_payload(original_payload, original_id, attempt, run_id)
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
                print(f"📤 Original transaction retry | tx_id={original_id} | published={published} | attempt={attempt}")
            except Exception as error:
                recovery_history.append({
                    "run_id": run_id,
                    "original_transaction_id": original_id,
                    "recovery_attempt": attempt,
                    "recovery_transaction_id": original_id,
                    "published": False,
                    "committed": False,
                    "status": "ERROR",
                    "error": str(error)
                })

        if attempt_ids:
            committed, pending, _ = wait_for_pbft_completion(
                attempt_ids, PBFT_METRICS_FILE, recovery_timeout, poll_interval
            )
            committed = set(committed)
            for record in recovery_history:
                if record.get("recovery_attempt") == attempt and record.get("original_transaction_id") in committed:
                    record["committed"] = True
                    record["status"] = "PERSISTENCE_QUORUM_CONFIRMED"
                    recovered_original_ids.add(record["original_transaction_id"])
            remaining -= committed

        print(f"Unresolved original transactions after attempt {attempt}: {len(remaining)}")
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


if not IMAGE_FOLDER.exists():
    raise FileNotFoundError(f"Image folder does not exist:\n{IMAGE_FOLDER}")
if not IMAGE_FOLDER.is_dir():
    raise NotADirectoryError(f"Input path is not a directory:\n{IMAGE_FOLDER}")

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

wait_for_cluster_secure_quorum(args.cluster_ready_timeout)

if not Path(PQC_LIBRARY).exists():
    client.loop_stop()
    raise FileNotFoundError(f"PQC shared library not found:\n{PQC_LIBRARY}")

lib = ctypes.CDLL(PQC_LIBRARY)
lib.pqc_sign.argtypes = [
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.c_char,
    ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
    ctypes.POINTER(ctypes.c_size_t)
]
lib.pqc_sign.restype = ctypes.c_int
lib.pqc_free.argtypes = [ctypes.POINTER(ctypes.c_ubyte)]
lib.pqc_free.restype = None

model = YOLO(MODEL_PATH)
model.to(device)
synchronize_cuda()

warmup_image = cv2.imread(str(image_files[0]))
if warmup_image is not None:
    for _ in range(10):
        model.predict(
            warmup_image, device=device, imgsz=IMG_SIZE, conf=CONF_THRESHOLD,
            iou=IOU_THRESHOLD, half=half, verbose=False
        )
        synchronize_cuda()


def run_normal_experiment():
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
    summary_writer = csv.DictWriter(
        summary_file,
        fieldnames=["run_id", "component", "mean_ms", "median_ms", "std_ms", "p95_ms", "p99_ms", "min_ms", "max_ms"]
    )
    summary_writer.writeheader()

    run_summary_file = open(RUN_SUMMARY_PATH, "w", newline="", encoding="utf-8")
    run_summary_writer = csv.DictWriter(
        run_summary_file,
        fieldnames=[
            "run_id", "images_available", "images_processed", "images_failed",
            "transactions_submitted", "initial_committed", "initial_missing",
            "recovery_transactions", "recovered_originals", "final_missing_originals",
            "pbft_drain_sec", "recovery_time_sec", "experiment_time_sec",
            "python_throughput_fps", "detection_rate_per_sec"
        ]
    )
    run_summary_writer.writeheader()

    pbft_summary_file = open(PBFT_RESULT_PATH, "w", newline="", encoding="utf-8")
    pbft_writer = csv.DictWriter(
        pbft_summary_file,
        fieldnames=[
            "run_id", "original_transaction_id", "initially_committed", "initially_missing",
            "recovery_attempt", "recovery_transaction_id", "recovery_published",
            "recovery_committed", "final_status"
        ]
    )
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
            inference_times, postprocess_times, json_times, pqc_times, mqtt_times, pipeline_times = [], [], [], [], [], []
            processed_images = failed_images = total_detections = 0
            submitted_transaction_ids = []
            submitted_payloads = {}
            source_timestamp_by_tx = {}
            transaction_id_set = set()
            user_stopped = False

            for image_index, image_path in enumerate(image_files, start=1):
                pipeline_start = now()
                frame_id = None
                try:
                    frame = cv2.imread(str(image_path))
                except Exception as error:
                    failed_images += 1
                    record_failure(run_id, image_index, image_path, None, "image_read", error)
                    continue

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
                if transaction_id in transaction_id_set:
                    failed_images += 1
                    record_failure(run_id, image_index, image_path, transaction_id, "transaction_id", "Duplicate transaction ID", frame_id)
                    continue
                transaction_id_set.add(transaction_id)

                source_timestamp_ms = epoch_ms()
                source_timestamp_iso = datetime.now(timezone.utc).isoformat()

                try:
                    synchronize_cuda()
                    t0 = now()
                    results = model.predict(
                        frame, device=device, imgsz=IMG_SIZE, conf=CONF_THRESHOLD,
                        iou=IOU_THRESHOLD, half=half, verbose=False
                    )
                    synchronize_cuda()
                    inference_time = now() - t0
                except Exception as error:
                    failed_images += 1
                    record_failure(run_id, image_index, image_path, transaction_id, "yolo_inference", error, frame_id)
                    continue

                try:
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
                except Exception as error:
                    failed_images += 1
                    record_failure(run_id, image_index, image_path, transaction_id, "postprocessing", error, frame_id)
                    continue

                try:
                    t0 = now()
                    message = {
                        "schema_version": "1.1",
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
                            "postprocessing_ms": ms(post_time)
                        }
                    }
                    message_bytes, signature, public_key = sign_message_dict(message)
                    json_time = now() - t0
                    pqc_time = 0.0
                except Exception as error:
                    failed_images += 1
                    record_failure(run_id, image_index, image_path, transaction_id, "json_or_pqc_signing", error, frame_id)
                    continue

                payload = build_mqtt_payload(message, signature, public_key, message_bytes)

                try:
                    t0 = now()
                    if not publish_payload(payload):
                        raise RuntimeError("MQTT publish failed after bounded retries")
                    mqtt_time = now() - t0
                except Exception as error:
                    failed_images += 1
                    record_failure(run_id, image_index, image_path, transaction_id, "mqtt_publish", error, frame_id)
                    continue

                pipeline_time = now() - pipeline_start
                submitted_transaction_ids.append(transaction_id)
                submitted_payloads[transaction_id] = payload.copy()
                source_timestamp_by_tx[transaction_id] = source_timestamp_ms

                inference_times.append(inference_time)
                postprocess_times.append(post_time)
                json_times.append(json_time)
                pqc_times.append(pqc_time)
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
                    "pqc_signing_ms": ms(pqc_time),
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
                        cv2.imshow(f"YOLOChain D - {CAMERA_ID}", annotated)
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
                ("PQC signing", pqc_times),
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
                "recovery_transactions": len(recovery_transaction_ids),
                "recovered_originals": len(recovered_original_ids),
                "final_missing_originals": len(final_missing_ids),
                "e2e_mean_ms": e2e_summary["mean_ms"],
                "e2e_median_ms": e2e_summary["median_ms"],
                "e2e_std_ms": e2e_summary["std_ms"],
                "e2e_p95_ms": e2e_summary["p95_ms"],
                "e2e_p99_ms": e2e_summary["p99_ms"],
                "equivalent_fps": equivalent_fps,
                "completion_rate_percent": completion_rate,
                "pbft_drain_time_sec": round(pbft_drain_time, 6),
                "recovery_time_sec": round(recovery_time_sec, 6),
                "experiment_time_sec": round(run_time, 6),
                "python_throughput_fps": round(python_fps, 6),
                "user_stopped": user_stopped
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
                failed_writer = csv.DictWriter(
                    failed_file,
                    fieldnames=["run_id", "image_index", "image", "frame_id", "transaction_id", "stage", "error", "timestamp_ms"]
                )
                failed_writer.writeheader()
                failed_writer.writerows(failed_records)
        except Exception as error:
            print("⚠️ Could not write failed CSV:", error)

        total_experiment_time = now() - global_start
        metadata = {
            "schema_version": "D.2-E2E-SEC",
            "experiment": "Experiment D",
            "camera_id": CAMERA_ID,
            "dataset": DATASET_NAME,
            "sequence": SEQUENCE_NAME,
            "input_directory": str(IMAGE_FOLDER.resolve()),
            "model": MODEL_PATH,
            "image_size": IMG_SIZE,
            "confidence_threshold": CONF_THRESHOLD,
            "iou_threshold": IOU_THRESHOLD,
            "warmup_iterations": 10,
            "independent_runs_requested": RUNS,
            "device": device,
            "fp16": half,
            "pqc_signature_algorithm": PQC_ALGO_NAME,
            "pqc_signature_code": RESOLVED_SIG_CODE,
            "pqc_kem_algorithm": _cluster_ready_info.get("kem_name", EXPECTED_KEM_NAME or "Kyber"),
            "pqc_kem_code": _cluster_ready_info.get("kem_algo", EXPECTED_KEM_CODE or "1"),
            "mqtt_broker": MQTT_BROKER,
            "mqtt_port": MQTT_PORT,
            "mqtt_topic": MQTT_TOPIC,
            "total_experiment_time_sec": round(total_experiment_time, 6),
            "runs": all_run_metadata
        }

        try:
            with open(METADATA_PATH, "w", encoding="utf-8") as metadata_file:
                json.dump(metadata, metadata_file, indent=2)
        except Exception as error:
            print("⚠️ Could not write metadata:", error)

        if not args.no_display:
            try:
                cv2.destroyAllWindows()
            except Exception:
                pass


try:
    if SECURITY_MODE:
        initialize_security_csv()
        run_security_experiment()
    else:
        run_normal_experiment()
finally:
    try:
        client.loop_stop()
    except Exception:
        pass
    try:
        client.disconnect()
    except Exception:
        pass
