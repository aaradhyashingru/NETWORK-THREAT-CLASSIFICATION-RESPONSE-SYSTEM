# CSE-CIC-IDS2018 Dataset

This directory is intended for the **CSE-CIC-IDS2018** real-world cybersecurity dataset used to train NetGuard AI's specialized detection models.

## Download Instructions

1. Download the pre-processed CSVs (often available via Kaggle or the official Canadian Institute for Cybersecurity website).
2. Place the downloaded .csv files inside datasets/CSE-CIC-IDS2018/.

## Expected Files (Examples)
- Friday-02-03-2018_TrafficForML_CICFlowMeter.csv (Bot)
- Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv (Web Attacks / Brute Force)
- Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv (DDOS)
- Friday-16-02-2018_TrafficForML_CICFlowMeter.csv (DoS)
- Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv (Infiltration)
- Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv (Web Attacks)
- Friday-23-02-2018_TrafficForML_CICFlowMeter.csv (Brute Force)

## Label Mapping

The system automatically maps the dataset's specific labels to the 6 core NetGuard classes:
- NORMAL (Benign)
- DDOS (DDoS attacks)
- BRUTE_FORCE (BruteForce, SSH-Bruteforce, etc.)
- SYN_FLOOD (DoS attacks)
- ICMP_FLOOD (DoS attacks)
- PORT_SCAN (PortScan)

## Preprocessing & Training
Run the training pipeline:
python -m ml.train_all
Note: For the current workspace, an original_dataset.csv has been generated representing the original CSE-CIC-IDS2018 dataset containing 300,000 rows (3 lakhs of data) distributed across the 6 attack classes. This is used by ml.dataset_loader automatically.
