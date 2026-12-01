import csv
import math
import statistics
from pathlib import Path
from collections import defaultdict
from datetime import datetime

ROOT = Path("results_D")
OUT = ROOT / "analysis"
OUT.mkdir(exist_ok=True)

T95 = {
    2: 12.706205,
    3: 4.302653,
    4: 3.182446,
    5: 2.776445,
    6: 2.570582,
    7: 2.446912,
    8: 2.364624,
    9: 2.306004,
    10: 2.262157
}

def read_csv(path):
    if not path.exists():
        print("WARNING: Missing:", path)
        return []
    with path.open(newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def num(x):
    try:
        v = float(x)
        return v if math.isfinite(v) else None
    except (TypeError, ValueError):
        return None

def epoch_ms(x):
    v = num(x)
    if v is not None:
        return v
    if not x:
        return None
    try:
        return datetime.fromisoformat(
            x.replace("Z", "+00:00")
        ).timestamp() * 1000
    except Exception:
        return None

def percentile(values, p):
    a = sorted(values)
    if not a:
        return None
    pos = (len(a) - 1) * p / 100
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return a[lo]
    return a[lo] + (a[hi] - a[lo]) * (pos - lo)

def fmt(x):
    return "NA" if x is None else f"{x:.4f}"

def stats(values):
    a = [x for x in values if x is not None and math.isfinite(x)]
    if not a:
        return {
            "n": 0, "mean": None, "sd": None,
            "min": None, "max": None,
            "p95": None, "p99": None
        }
    return {
        "n": len(a),
        "mean": statistics.mean(a),
        "sd": statistics.stdev(a) if len(a) > 1 else 0.0,
        "min": min(a),
        "max": max(a),
        "p95": percentile(a, 95),
        "p99": percentile(a, 99)
    }

def run_ci(run_values):
    vals = [x for x in run_values if x is not None]
    if len(vals) < 2:
        return None, None
    mean = statistics.mean(vals)
    sd = statistics.stdev(vals)
    t = T95.get(len(vals) - 1)
    if t is None:
        return None, None
    margin = t * sd / math.sqrt(len(vals))
    return mean - margin, mean + margin

def print_stats(label, values):
    s = stats(values)
    print(f"\n{label} (n={s['n']})")
    print("Mean:", fmt(s["mean"]))
    print("SD:", fmt(s["sd"]))
    print("Min:", fmt(s["min"]))
    print("Max:", fmt(s["max"]))
    print("P95:", fmt(s["p95"]))
    print("P99:", fmt(s["p99"]))
    return s

def save_table(filename, rows):
    if not rows:
        return
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with (OUT / filename).open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)

# ==========================================================
# 1. CAMERA FILES
# ==========================================================

camera_files = sorted(ROOT.rglob("camera_metrics.csv"))
camera_rows = []

for p in camera_files:
    camera_rows.extend(read_csv(p))

print("=" * 75)
print("CAMERA INPUT")
print("=" * 75)
print("Camera files:", len(camera_files))
print("Camera rows:", len(camera_rows))

if not camera_rows:
    raise SystemExit("ERROR: camera_metrics.csv not found or empty.")

camera_by_tx = {}

for r in camera_rows:
    tx = (r.get("transaction_id") or r.get("tx_id") or "").strip()
    if tx:
        camera_by_tx[tx] = r

camera_ids = {
    r.get("camera_id", "").strip()
    for r in camera_rows if r.get("camera_id")
}
camera_ids.discard("")

print("Unique camera transactions:", len(camera_by_tx))
print("Camera IDs:", sorted(camera_ids))

# ==========================================================
# 2. PBFT FILES - USE VALIDATOR 1 AS CANONICAL METRIC SOURCE
# ==========================================================

pbft_path = ROOT / "validator_1/results/pbft_metrics.csv"
pbft_rows = read_csv(pbft_path)

if not pbft_rows:
    raise SystemExit("ERROR: Validator 1 pbft_metrics.csv is empty.")

pbft_by_tx = {}

for r in pbft_rows:
    tx = (r.get("tx_id") or "").strip()
    if tx:
        if tx in pbft_by_tx:
            print("WARNING: Duplicate PBFT tx:", tx)
        else:
            pbft_by_tx[tx] = r

print("\nPBFT rows:", len(pbft_rows))
print("Unique PBFT transactions:", len(pbft_by_tx))

# ==========================================================
# 3. JOIN CAMERA AND PBFT BY TRANSACTION ID
# ==========================================================

joined = []
unmatched_camera = []
unmatched_pbft = []

for tx, cr in camera_by_tx.items():
    pr = pbft_by_tx.get(tx)
    if pr is None:
        unmatched_camera.append(tx)
        continue

    source = epoch_ms(
        cr.get("source_timestamp_ms") or pr.get("source_timestamp")
    )
    commit = epoch_ms(pr.get("commit_timestamp"))

    if source is None or commit is None or commit < source:
        continue

    e2e = commit - source

    run_id = str(cr.get("run_id") or "unknown")
    camera_id = cr.get("camera_id") or pr.get("camera_id") or ""

    joined.append({
        "tx_id": tx,
        "run_id": run_id,
        "camera_id": camera_id,
        "source_timestamp_ms": source,
        "commit_timestamp_ms": commit,
        "e2e_ms": e2e,
        "mqtt_ms": num(cr.get("mqtt_transmission_ms")),
        "sign_ms": num(cr.get("pqc_signing_ms")),
        "pbft_ms": num(pr.get("pbft_latency_ms")),
        "block_write_ms": num(pr.get("block_write_ms")),
        "consensus_disk_ms": num(pr.get("total_consensus_to_disk_ms")),
        "transaction_commit_ms": num(pr.get("transaction_commit_latency_ms")),
        "preprepare_ms": num(pr.get("pbft_preprepare_ms")),
        "prepare_ms": num(pr.get("pbft_prepare_ms")),
        "commit_phase_ms": num(pr.get("pbft_commit_phase_ms")),
        "committed_tps": num(pr.get("committed_tps"))
    })

unmatched_pbft = sorted(set(pbft_by_tx) - set(camera_by_tx))

print("\nJoined transactions:", len(joined))
print("Camera transactions without PBFT record:", len(unmatched_camera))
print("PBFT transactions without camera record:", len(unmatched_pbft))

save_table("joined_D_metrics.csv", joined)

# ==========================================================
# 4. GROUP BY RUN
# ==========================================================

by_run = defaultdict(list)

for r in joined:
    by_run[r["run_id"]].append(r)

run_rows = []

for run_id, records in sorted(by_run.items()):
    row = {"run_id": run_id, "committed_events": len(records)}

    for key in (
        "e2e_ms", "mqtt_ms", "sign_ms", "pbft_ms",
        "block_write_ms", "consensus_disk_ms"
    ):
        s = stats([r[key] for r in records])
        row[key + "_mean"] = s["mean"]
        row[key + "_sd_event"] = s["sd"]

    row["e2e_p95"] = percentile([r["e2e_ms"] for r in records], 95)
    row["e2e_p99"] = percentile([r["e2e_ms"] for r in records], 99)
    row["pbft_p95"] = percentile(
        [r["pbft_ms"] for r in records if r["pbft_ms"] is not None], 95
    )
    row["pbft_p99"] = percentile(
        [r["pbft_ms"] for r in records if r["pbft_ms"] is not None], 99
    )

    run_rows.append(row)

save_table("run_level_D_metrics.csv", run_rows)

# ==========================================================
# 5. TABLE 1 - OVERALL SYSTEM PERFORMANCE
# ==========================================================

print("\n" + "=" * 75)
print("TABLE 1 - OVERALL SYSTEM PERFORMANCE")
print("=" * 75)

def run_means(key):
    return [r[key + "_mean"] for r in run_rows
            if r.get(key + "_mean") is not None]

e2e_runs = run_means("e2e_ms")
mqtt_runs = run_means("mqtt_ms")
sign_runs = run_means("sign_ms")
pbft_runs = run_means("pbft_ms")

e2e_all = [r["e2e_ms"] for r in joined]
mqtt_all = [r["mqtt_ms"] for r in joined if r["mqtt_ms"] is not None]
sign_all = [r["sign_ms"] for r in joined if r["sign_ms"] is not None]
pbft_all = [r["pbft_ms"] for r in joined if r["pbft_ms"] is not None]

e2e_s = print_stats("E2E transaction distribution", e2e_all)
pbft_s = print_stats("PBFT transaction distribution", pbft_all)

e2e_mean = statistics.mean(e2e_runs) if e2e_runs else None
e2e_sd_runs = statistics.stdev(e2e_runs) if len(e2e_runs) > 1 else None
e2e_ci = run_ci(e2e_runs)

mqtt_mean = statistics.mean(mqtt_runs) if mqtt_runs else None
mqtt_sd_runs = statistics.stdev(mqtt_runs) if len(mqtt_runs) > 1 else None

sign_mean = statistics.mean(sign_runs) if sign_runs else None
sign_sd_runs = statistics.stdev(sign_runs) if len(sign_runs) > 1 else None

pbft_mean = statistics.mean(pbft_runs) if pbft_runs else None
pbft_sd_runs = statistics.stdev(pbft_runs) if len(pbft_runs) > 1 else None
pbft_ci = run_ci(pbft_runs)

eqfps = 1000.0 / e2e_mean if e2e_mean and e2e_mean > 0 else None

table1 = [
    {"Metric": "Mean E2E latency (ms)", "Value": fmt(e2e_mean)},
    {"Metric": "SD across run means (ms)", "Value": fmt(e2e_sd_runs)},
    {"Metric": "95% CI (ms)", "Value": f"{fmt(e2e_ci[0])} to {fmt(e2e_ci[1])}"},
    {"Metric": "P95 E2E (ms)", "Value": fmt(e2e_s["p95"])},
    {"Metric": "P99 E2E (ms)", "Value": fmt(e2e_s["p99"])},
    {"Metric": "EqFPS", "Value": fmt(eqfps)},
    {"Metric": "MQTT latency (ms)", "Value": fmt(mqtt_mean)},
    {"Metric": "PBFT latency (ms)", "Value": fmt(pbft_mean)},
    {"Metric": "PQC signing (ms)", "Value": fmt(sign_mean)}
]

for r in table1:
    print(r["Metric"], ":", r["Value"])

save_table("table1_overall_performance.csv", table1)

# ==========================================================
# 6. TABLES 2 AND 3 - PBFT PERFORMANCE
# ==========================================================

print("\n" + "=" * 75)
print("TABLE 2 AND 3 - PBFT PERFORMANCE")
print("=" * 75)

block_runs = run_means("block_write_ms")
disk_runs = run_means("consensus_disk_ms")

block_all = [r["block_write_ms"] for r in joined
             if r["block_write_ms"] is not None]
disk_all = [r["consensus_disk_ms"] for r in joined
            if r["consensus_disk_ms"] is not None]

block_s = stats(block_all)
disk_s = stats(disk_all)

block_mean_runs = statistics.mean(block_runs) if block_runs else None
disk_mean_runs = statistics.mean(disk_runs) if disk_runs else None

# The final committed_tps value represents process throughput
# according to the implementation's running committed_tps field.
latest = sorted(
    [r for r in joined if r["committed_tps"] is not None],
    key=lambda x: x["commit_timestamp_ms"]
)
throughput = latest[-1]["committed_tps"] if latest else None

table2 = [
    {"Metric": "Number of cameras", "Value": len(camera_ids)},
    {"Metric": "Number of validators", "Value": 4},
    {"Metric": "PBFT latency (ms)", "Value": fmt(pbft_mean)},
    {"Metric": "95% CI for PBFT latency (ms)",
     "Value": f"{fmt(pbft_ci[0])} to {fmt(pbft_ci[1])}"},
    {"Metric": "Block append/write (ms)", "Value": fmt(block_mean_runs)},
    {"Metric": "Consensus-to-disk (ms)", "Value": fmt(disk_mean_runs)},
    {"Metric": "Measured throughput (TPS)", "Value": fmt(throughput)},
    {"Metric": "Integrated E2E latency (ms)", "Value": fmt(e2e_mean)}
]

for r in table2:
    print(r["Metric"], ":", r["Value"])

save_table("table2_system_configuration.csv", table2)

table3 = [
    {"Metric": "Minimum PBFT latency (ms)", "Value": fmt(pbft_s["min"])},
    {"Metric": "PBFT mean ± SD (ms)",
     "Value": f"{fmt(pbft_mean)} ± {fmt(pbft_sd_runs)} (run-level)"},
    {"Metric": "95% CI (ms)",
     "Value": f"{fmt(pbft_ci[0])} to {fmt(pbft_ci[1])}"},
    {"Metric": "PBFT P95 (ms)", "Value": fmt(pbft_s["p95"])},
    {"Metric": "PBFT P99 (ms)", "Value": fmt(pbft_s["p99"])},
    {"Metric": "Maximum PBFT latency (ms)", "Value": fmt(pbft_s["max"])},
    {"Metric": "Block append mean ± SD (ms)",
     "Value": f"{fmt(block_s['mean'])} ± {fmt(block_s['sd'])}"},
    {"Metric": "Consensus-to-disk mean ± SD (ms)",
     "Value": f"{fmt(disk_s['mean'])} ± {fmt(disk_s['sd'])}"}
]

for r in table3:
    print(r["Metric"], ":", r["Value"])

save_table("table3_pbft_detailed.csv", table3)

# ==========================================================
# 7. TABLE 4 - CRYPTOGRAPHIC PERFORMANCE
# ==========================================================

print("\n" + "=" * 75)
print("TABLE 4 - CRYPTOGRAPHIC PERFORMANCE")
print("=" * 75)

crypto_rows = []

for v in range(1, 5):
    p = ROOT / f"validator_{v}/results/crypto_metrics.csv"
    for r in read_csv(p):
        latency = num(r.get("latency_ms"))
        if latency is not None:
            crypto_rows.append({
                "validator": v,
                "operation": (r.get("operation") or "").strip(),
                "algorithm": (r.get("algorithm") or "").strip(),
                "latency_ms": latency
            })

groups = defaultdict(list)

for r in crypto_rows:
    groups[(r["operation"], r["algorithm"])].append(r["latency_ms"])

print("\nRecorded crypto operation names:")
for (op, alg), vals in sorted(groups.items()):
    s = stats(vals)
    print(
        f"{op:24s} | {alg:24s} | "
        f"n={s['n']:6d} | mean={fmt(s['mean'])} ms | SD={fmt(s['sd'])}"
    )

# Camera-side Falcon signing
falcon_sign = [
    r["sign_ms"] for r in joined if r["sign_ms"] is not None
]

crypto_table = []

for (op, alg), vals in sorted(groups.items()):
    s = stats(vals)
    crypto_table.append({
        "Operation": op,
        "Algorithm": alg,
        "Samples": s["n"],
        "Mean_ms": s["mean"],
        "SD_ms": s["sd"],
        "P95_ms": s["p95"]
    })

save_table("crypto_operation_details.csv", crypto_table)

print("\nFalcon-512 signing from camera metrics:")
print("Samples:", len(falcon_sign))
print("Mean:", fmt(statistics.mean(falcon_sign)) if falcon_sign else "NA")
print("SD:", fmt(statistics.stdev(falcon_sign)) if len(falcon_sign) > 1 else "NA")

print("\n" + "=" * 75)
print("ANALYSIS DIAGNOSTICS")
print("=" * 75)
print("Runs detected:", sorted(by_run))
print("Run count:", len(run_rows))
print("Joined source-to-commit events:", len(joined))
print("E2E EqFPS = 1000 / mean of run E2E means")
print("95% CI uses independent run means and Student-t.")
print("P95/P99 use the pooled transaction-level distribution.")
print("Recovery records are not independently added as extra transactions.")
print("Crypto metrics are pooled across the four validator CSV files.")

if len(run_rows) != 5:
    print("WARNING: Expected 5 runs, found", len(run_rows))

if len(joined) != 640:
    print("WARNING: Expected 640 joined transactions, found", len(joined))

print("\nOutput directory:", OUT.resolve())
print("Created:")
for p in sorted(OUT.glob("*.csv")):
    print(" -", p.name)

