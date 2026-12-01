# Experiment C — YOLOv8 + MQTT + PBFT

This directory contains the implementation of Experiment C in the YOLOChain ablation study.
This directory contains the implementation for:
* exp_C_files_p2p_blockchain_C — java script code for blockchain
* exp_C_files_r_mqtt_app_C     — java script code for gateway between blockchain and yolochain(camera code)
* exp_C_files_r_mqtt_app_C     — Python code for yolochain(camera code)
* experiment_C_readme          — Python code for extracting experiment c result

Experiment C extends Experiment B by adding the PBFT-style blockchain component without the PQC component used in Experiment D.

## Starting the Validators

### Validator 2

VALIDATOR_ID=2 NODE_ID=validator_2 node exp_C_files_p2p_blockchain_C.js


### Validator 3

VALIDATOR_ID=3 NODE_ID=validator_3 node exp_C_files_p2p_blockchain_C.js


### Validator 4

VALIDATOR_ID=4 NODE_ID=validator_4 node exp_C_files_p2p_blockchain_C.js


### Validator 1 / MQTT Gateway

VALIDATOR_ID=1 NODE_ID=validator_1 node exp_C_files_r_mqtt_app_C.js


---

## COCO128 E2E Experiment


python3 exp_C_files_r_mqtt_app_C.py \
  --dataset coco128 \
  --input-dir ""/path/to/coco128/images/train2017"" \
  --camera-id camera_01 \
  --model yolov8n.pt \
  --img-size 416 \
  --conf 0.25 \
  --iou 0.50 \
  --broker localhost \
  --port 1883 \
  --topic pqc/handshake \
  --pbft-metrics-file results_D/validator_1/results/pbft_metrics.csv \
  --pbft-timeout 20 \
  --recovery-timeout 10 \
  --max-retries 3 \
  --max-images 128 \
  --results-dir results_C\
  --runs 5 \
  --no-display

```

## MOT17-04-SDP E2E Experiment

python3 exp_C_files_r_mqtt_app_C.py \
  --dataset mot17 \
  --input-dir ""/path/to/coco128/images/train2017"" \
  --camera-id camera_01 \
  --model yolov8n.pt \
  --img-size 416 \
  --conf 0.25 \
  --iou 0.50 \
  --broker localhost \
  --port 1883 \
  --topic pqc/handshake \
  --pbft-metrics-file results_D/validator_1/results/pbft_metrics.csv \
  --pbft-timeout 20 \
  --recovery-timeout 10 \
  --max-images 1050 \
  --max-retries 3\
  --results-dir results_C \
  --runs 5 \
  --no-display



## Notes

Run each validator in a separate terminal.

The MQTT broker must be running before starting the gateway.

Experimental result directories are not included in this repository.
