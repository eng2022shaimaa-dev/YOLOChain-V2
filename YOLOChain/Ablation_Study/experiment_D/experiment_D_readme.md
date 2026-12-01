# Experiment D — YOLOChain

Experiment D represents the complete YOLOChain configuration:

* YOLOv8n
* MQTT
* Post-quantum cryptography
* PBFT-style blockchain
* Recovery mechanism

## Starting the Network

##Start Validator 1 / MQTT Gateway:

NUM_VALIDATORS=4 VALIDATOR_ID=1 KEM_ALGO_CODE=1 KEM_ALGO_NAME=kyber SIG_ALGO_CODE=2 node r_mqtt_app_D_nv_vsame_3_opt_nv.js


##Start Validator 2:

NUM_VALIDATORS=4 VALIDATOR_ID=2 KEM_ALGO_CODE=1 KEM_ALGO_NAME=kyber node p2p_blockchain_D_nv_vsame_3_opt_nv.js


##Start Validator 3:

NUM_VALIDATORS=4 VALIDATOR_ID=3 KEM_ALGO_CODE=1 KEM_ALGO_NAME=kyber node p2p_blockchain_D_nv_vsame_3_opt_nv.js


##Start Validator 4:

NUM_VALIDATORS=4 VALIDATOR_ID=4 KEM_ALGO_CODE=1 KEM_ALGO_NAME=kyber node p2p_blockchain_D_nv_vsame_3_opt_nv.js


##Run the following commands in separate terminals.

## Verify the Camera Script

python3 -m py_compile r_mqtt_app_D_nv_vsame_3_opt_nv.py


---

# COCO128

python3 r_mqtt_app_D_nv_vsame_3_opt_nv.py \
  --dataset coco128 \
  --input-dir ""/path/to/coco128/images/train2017"" \
  --num-validators 4 \
  --camera-id camera_01 \
  --model yolov8n.pt \
  --img-size 416 \
  --conf 0.25 \
  --iou 0.50 \
  --broker localhost \
  --port 1883 \
  --topic pqc/handshake \
  --algo-code 2 \
  --algo-name falcon-512 \
  --pqc-library ./r1_sign_lib.so \
  --pbft-metrics-file results_D/validator_1/results/pbft_metrics.csv \
  --pbft-timeout 20 \
  --recovery-timeout 10 \
  --max-retries 3 \
  --max-images 128 \
  --results-dir results_D \
  --runs 5 \
  --no-display



---

# MOT17-04-SDP

python3 r_mqtt_app_D_nv_vsame_3_opt_nv.py \
  --dataset mot17 \
  --input-dir ""/path/to/coco128/images/train2017"" \
  --camera-id camera_01 \
  --sequence MOT17-04-FRCNN \
  --model yolov8n.pt \
  --img-size 416 \
  --conf 0.25 \
  --iou 0.50 \
  --target-fps 0 \
  --broker localhost \
  --port 1883 \
  --topic pqc/handshake \
  --num-validators 4 \
  --algo-code 2 \
  --algo-name falcon \
  --pqc-library ./r1_sign_lib.so \
  --recovery-timeout 10 \
  --max-retries 3 \
  --max-images 1050 \
  --results-dir results_D \
  --runs 5 \
  --no-display



## Notes

## The paths above use placeholders and must be changed to the local dataset locations.

## The PQC shared library is located in:


PQC_library/r1_sign_lib.so


## For rebuilding the library, see:


PQC_library/PQC_library_readme.md


## Experimental result directories are not included in this repository.
