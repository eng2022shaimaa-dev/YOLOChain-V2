# YOLOChain Validator Scalability

This directory contains the implementation used to evaluate the scalability of the YOLOChain validator network.

The scalability experiment uses the YOLOChain Experiment D with some improvment like add a receiving  variable for security algorithm and variable
implementation with different numbers of validators.

## Validator Configurations

The evaluated configurations are:

* V2  — 2 validators
* V4  — 4 validators
* V6  — 6 validators
* V8  — 8 validators
* V16 — 16 validators

The camera configuration remains fixed at 1 camera or two cameras.

## Requirements

The experiment requires:

* Python 3
* Node.js
* Mosquitto MQTT broker
* YOLOv8
* YOLOChain PQC shared library
* COCO128 and/or MOT17-04-SDP

## Starting the Network

Start Validator by changing id to the number of validator, 
and also NUM_VALIDATORS=4 refer to the using of 4 validator you can increase the count to the desired validator

  BATCH_MAX_TX=1 BATCH_WINDOW_MS=5 VALIDATOR_ID=$id \
  NUM_VALIDATORS=4 \
  KEM_ALGO_CODE=2 \
  KEM_ALGO_NAME=kyber \
  PQC_KEM_LIBRARY=./r1_pqc_kem_lib.so \
  RESULTS_ROOT=results_D \
  node mqtt_gateway_D_vc_2_opt.js &



Additional validator instances are started according to the configuration being evaluated.

## Checking the Camera Script

Before running the camera experiment:


python3 -m py_compile r_mqtt_app_D_vc_2_opt.py


---

# COCO128

Run:


python3 r_mqtt_app_D_vc_2_opt.py \
  --dataset coco128 \
  --input-dir "/home/saif/ownblockchain/pk_p2p/hand_shake_peers/gui/pqc/bc_5_9_2026/coco128/images/train2017" \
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
  --max-images 10 \
  --results-dir results_D \
  --runs 5 \
  --no-display 




---

# yo can use another camera or another data set (MOT17-04-SDP)




## Notes
# use the following command to extract result
python3.8 extract_D_metrics.py



Experimental result files are not included in this repository.
