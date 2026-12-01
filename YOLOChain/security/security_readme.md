# YOLOChain Security Evaluation

This directory contains the implementation used to evaluate the five security scenarios of YOLOChain.

## Security Scenarios

* S1 — Replay
* S2 — Modified metadata
* S3 — Fake camera
* S4 — MITM/message tampering
* S5 — Off-chain data tampering

## Requirements

The security experiments require:

* Python 3
* Node.js
* Mosquitto MQTT broker
* YOLOv8 environment
* YOLOChain PQC shared library
* COCO128 dataset

Before starting an experiment, make sure that the MQTT broker is running and that the required PQC library is available.

---

# Preparing the Results Directory

Before starting a new security experiment:


rm -rf results_D_security
mkdir -p results_D_security


---

# S1 — Replay

Start Validator by change the (id) vaiable to the number of validator


  VALIDATOR_ID=$id \
  NODE_ID=validator_$id \
  NUM_VALIDATORS=4 \
  KEM_ALGO_CODE=1 \
  KEM_ALGO_NAME=Kyber \
  PQC_KEM_LIBRARY=./r1_pqc_kem_lib.so \
  P2P_MODULE=./p2p_blockchain_D_nv_vsame_3_opt_nv_sec.js \
  SECURITY_MODE=1 \
  SECURITY_TEST=S1 \
  AUTHORIZED_CAMERAS=camera_01 \
  RESULTS_ROOT=results_D \
  node r_mqtt_app_D_nv_vsame_3_opt_nv_sec.js



Start Validator 1 / MQTT gateway:

VALIDATOR_ID=1 \
NODE_ID=validator_1 \
NUM_VALIDATORS=4 \
KEM_ALGO_CODE=1 \
KEM_ALGO_NAME=Kyber \
SIG_ALGO_CODE=2 \
SIG_ALGO_NAME=falcon \
PQC_KEM_LIBRARY=./r1_pqc_kem_lib.so \
PQC_SIGN_LIBRARY=./r1_sign_lib.so \
P2P_MODULE=./p2p_blockchain_D_nv_vsame_3_opt_nv_sec.js \
MQTT_BROKER=mqtt://localhost:1883 \
SECURITY_MODE=1 \
SECURITY_TEST=S1 \
AUTHORIZED_CAMERAS=camera_01 \
RESULTS_ROOT=results_D \
node r_mqtt_app_D_nv_vsame_3_opt_nv_sec.js



Run the camera:

python3 r_mqtt_app_D_nv_vsame_3_opt_nv_sec.py \
  --dataset coco128 \
  --input-dir "/home/saif/ownblockchain/pk_p2p/hand_shake_peers/gui/pqc/bc_5_9_2026/coco128/images/train2017" \
  --camera-id camera_01 \
  --sequence 1000000 \
  --model yolov8n.pt \
  --broker localhost \
  --port 1883 \
  --topic pqc/handshake \
  --num-validators 4 \
  --algo-code 2 \
  --algo-name falcon \
  --kem-code 1 \
  --kem-name Kyber \
  --pqc-library ./r1_sign_lib.so \
  --results-dir results_D \
  --security-test S1 \
  --attack-count 2 \
  --no-display



---

# S2 — Modified Metadata

Use the same validator and gateway configuration as S1, changing:


SECURITY_TEST=S2

Run:

python3 r_mqtt_app_D_nv_vsame_3_opt_nv_sec.py \
  --dataset coco128 --input-dir "$IMG_DIR" --camera-id camera_01 \
  --sequence 1000010 --model yolov8n.pt --broker localhost --port 1883 \
  --num-validators 4 --algo-code 2 --algo-name falcon --kem-code 1 --kem-name Kyber \
  --pqc-library ./r1_sign_lib.so --results-dir results_D \
  --security-test S2 --no-display



---

# S3 — Fake Camera

Start Validators 2, 3, and 4 and the MQTT gateway as described above, using:


SECURITY_TEST=S3


Then run the fake-camera test:

python3 r_mqtt_app_D_nv_vsame_3_opt_nv_sec.py \
  --dataset coco128 --input-dir "$IMG_DIR" --camera-id camera_01 \
  --sequence 1000020 --model yolov8n.pt --broker localhost --port 1883 \
  --num-validators 4 --algo-code 2 --algo-name falcon --kem-code 1 --kem-name Kyber \
  --pqc-library ./r1_sign_lib.so --results-dir results_D \
  --security-test S3 --attack-camera-id fake_camera_999 --no-display



---

# S4 — MITM / Message Tampering

For S4, use:


SECURITY_TEST=S4
SECURITY_TAMPER_P2P_ONCE=1
Start Validators 2, 3, and 4 and the MQTT gateway using these settings.

Then run:

python3 r_mqtt_app_D_nv_vsame_3_opt_nv_sec.py \
  --dataset coco128 --input-dir "$IMG_DIR" --camera-id camera_01 \
  --sequence 1000030 --model yolov8n.pt --broker localhost --port 1883 \
  --num-validators 4 --algo-code 2 --algo-name falcon --kem-code 1 --kem-name Kyber \
  --pqc-library ./r1_sign_lib.so --results-dir results_D \



---

# S5 — Off-chain Data Tampering

Use:

SECURITY_TEST=S5
SECURITY_TAMPER_P2P_ONCE=0
Start Validators 2, 3, and 4 and the MQTT gateway.

Then run:

python3 r_mqtt_app_D_nv_vsame_3_opt_nv_sec.py \
  --dataset coco128 --input-dir "$IMG_DIR" --camera-id camera_01 \
  --sequence 1000040 --model yolov8n.pt --broker localhost --port 1883 \
  --num-validators 4 --algo-code 2 --algo-name falcon --kem-code 1 --kem-name Kyber \
  --pqc-library ./r1_sign_lib.so --results-dir results_D \
  --security-test S5 --no-display




## Dataset Paths

The paths shown above use placeholders:

IMG_DIR must be the "/path/to/coco128/images/train2017"
Replace this path with the local location of COCO128 on the system used for reproduction.

The absolute paths from the original experimental machine are intentionally not included in this repository.
