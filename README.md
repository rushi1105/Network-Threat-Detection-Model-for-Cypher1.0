<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Scikit--Learn-1.8-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white" />
  <img src="https://img.shields.io/badge/Streamlit-1.57-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white" />
  <img src="https://img.shields.io/badge/Scapy-2.7-2C2D72?style=for-the-badge&logo=wireshark&logoColor=white" />
  <img src="https://img.shields.io/badge/Imbalanced--Learn-0.14-FF5722?style=for-the-badge&logo=python&logoColor=white" />
</p>

<h1 align="center"> Cypher 2.0 — Network Threat Detection Model</h1>

<p align="center">
  <strong>Real-time ML-powered intrusion detection system that captures live network traffic, extracts behavioral features, and classifies threats using ensemble machine learning.</strong>
</p>

<p align="center">
  <em>Capture → Extract → Classify → Visualize</em>
</p>

---

## Overview

Cypher 2.0 is an enterprise-grade network threat detection pipeline built from scratch. It sniffs raw packets off the wire, aggregates them into behavioral windows, and runs them through highly optimized ML models to flag attacks in real time. The system pairs a **Random Forest classifier** for supervised threat detection with an **Isolation Forest** for unsupervised anomaly detection, all surfaced through a polished Streamlit dashboard.

### What makes it different

- **Real packet data** — Trained on actual `.pcap` captures, significantly augmented with the massive CIC-IDS 2017 dataset
- **11-Point Feature Extraction** — Analyzes traffic in 25-packet behavioral windows, extracting 11 advanced statistical features (including timing, variance, and protocol ratios)
- **Class Balanced** — Employs SMOTE to perfectly balance Normal vs Attack traffic during training, preventing biases
- **Probability Thresholding** — Uses predictive probabilities with a high-confidence threshold (0.80) to reduce false positives
- **Dual-model approach** — Supervised classifier + unsupervised anomaly detector working in tandem
- **Live detection** — Sniffs your network interface and classifies traffic as it flows
- **Interactive dashboard** — Apple Health-inspired UI with real-time charts, PCAP analysis, and a what-if sandbox

---

## Architecture

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐     ┌──────────────┐
│  Network    │────▶│  Feature         │────▶│  ML Models      │────▶│  Dashboard   │
│  Capture    │     │  Engineering     │     │                 │     │              │
│             │     │                  │     │  Random Forest  │     │  Streamlit   │
│  Scapy      │     │  Sliding Window  │     │  (Classifier)   │     │  Real-time   │
│  sniff()    │     │  Aggregation     │     │                 │     │  Monitoring  │
│             │     │  (11 Features)   │     │  Isolation      │     │              │
│  .pcap      │     │                  │     │  Forest         │     │  PCAP        │
│  files      │     │                  │     │  (Anomaly)      │     │  Analysis    │
└─────────────┘     └──────────────────┘     └─────────────────┘     └──────────────┘
```

---

## Project Structure

```
Cypher/
│
├── capture/
│   └── capture_packets.py        # Live packet sniffer → saves .pcap files
│
├── data/
│   ├── normal_traffic_*.pcap     # Captured normal traffic samples
│   ├── attack_traffic_*.pcap     # Captured attack traffic samples
│   ├── processed_packets*.csv    # Per-packet extracted features
│   ├── aggregated_features*.csv  # Window-aggregated feature sets
│   ├── upgraded_dataset.csv      # Massive combined dataset from local data + CIC-IDS
│   └── final_dataset.csv         # Local labeled dataset
│
├── features/
│   ├── analyse_pcap.py           # Quick PCAP inspector (prints packet summaries)
│   ├── extract_features.py       # Per-packet feature extraction (IP, ports, flags)
│   ├── aggregate_features.py     # Sliding-window feature aggregation
│   └── build_dataset.py          # Combines local .pcap files into a single dataset
│
├── ml/
│   ├── analyze_dataset.py        # Dataset statistics and class distribution
│   ├── train_model.py            # Trains Isolation Forest (anomaly detector)
│   ├── train_classifier.py       # Trains Random Forest (threat classifier)
│   ├── live_detector.py          # Real-time packet sniffing + classification using probability thresholding
│   ├── threat_classifier.pkl     # Serialized Random Forest model (Cypher 2.0)
│   └── anomaly_detector.pkl      # Serialized Isolation Forest model (Cypher 2.0)
│
├── upgrade_and_retrain.py        # Powerful script for integrating massive datasets (e.g., CIC-IDS) and applying SMOTE
│
├── dashboard/
│   └── app.py                    # Streamlit dashboard (operations, PCAP analysis, diagnostics)
│
├── live/
│   └── live_data.json            # Latest detection output from live_detector.py
│
├── requirements.txt
├── .gitignore
└── README.md
```

---

## Features Extracted

In **Cypher 2.0**, feature engineering was massively upgraded. Each **25-packet window** now produces 11 advanced behavioral features:

| Feature | Description |
|---|---|
| `packet_count` | Number of packets in the window |
| `avg_packet_size` | Mean packet size in bytes |
| `tcp_count` | Number of TCP packets |
| `udp_count` | Number of UDP packets |
| `unique_ips` | Count of distinct source + destination IPs |
| `syn_count` | Number of TCP SYN flags (connection attempts) |
| `tcp_ratio` | Percentage of packets using the TCP protocol |
| `syn_ratio` | Percentage of packets possessing the SYN flag |
| `packet_size_std` | Standard deviation of packet sizes (detects variance) |
| `avg_interarrival_time` | Mean time interval between packets (in seconds) |
| `unique_ports` | Number of unique destination ports targeted |

These features capture traffic *behavior* in-depth. For example, `packet_size_std` and `avg_interarrival_time` provide the highest feature importance when detecting complex multi-vector attacks.

---

## 🤖 Models

### Random Forest Classifier (Supervised)
- **Task**: Binary classification → `normal` / `attack`
- **Training Data**: Massive custom dataset (Local data merged with CIC-IDS 2017 Wednesday, Thursday, and Friday traffic). 
  - *Note: Monday and Tuesday CIC-IDS files were not used in this training iteration.*
- **Class Balancing**: Perfect balance achieved via **SMOTE** (Synthetic Minority Over-sampling Technique).
- **Scale**: Trained on **51,610 samples** (25,805 Normal / 25,805 Attack).
- **Performance**: 
  - **Accuracy**: 95.13%
  - **F1 Score**: 95.13%
- **Threshold**: Live detector requires >= 80% confidence probability to flag an attack.
- **Output**: `ml/threat_classifier.pkl`

### Isolation Forest (Unsupervised)
- **Task**: Anomaly detection → inlier (`1`) / outlier (`-1`)
- **Training Data**: Trained purely on the **25,805 normal samples** from the merged dataset.
- **Output**: `ml/anomaly_detector.pkl`

---

## Getting Started

### Prerequisites

- Python 3.10+
- **Npcap** (Windows) or **libpcap** (Linux/macOS) — required for Scapy packet capture
- Administrator/root privileges for live packet sniffing

### Installation

```bash
# Clone the repository
git clone https://github.com/rushi1105/Network-Threat-Detection-Model-for-Cypher1.0.git
cd Network-Threat-Detection-Model-for-Cypher1.0

# Create virtual environment
python -m venv venv

# Activate it
# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate

# Install dependencies (includes imbalanced-learn for SMOTE)
pip install -r requirements.txt
pip install imbalanced-learn
```

### Quick Start

#### 1. Capture Traffic (optional — sample data is included)
```bash
# Captures 60 seconds of live traffic and saves to data/
python capture/capture_packets.py
```

#### 2. Upgrade and Retrain (Cypher 2.0 feature)
```bash
# Train on massive datasets like CIC-IDS with SMOTE class balancing
python upgrade_and_retrain.py --cicids "data/Wednesday-workingHours.pcap_ISCX.csv" "data/Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
```

#### 3. Run Live Detection
```bash
# Sniffs your network in real time (requires admin/root)
python ml/live_detector.py
```

#### 4. Launch the Dashboard
```bash
streamlit run dashboard/app.py
```

---

## Dashboard

The Streamlit dashboard has **four tabs**:

### Operations
Real-time monitoring with simulated (or live) traffic. Shows threat probability over time, protocol mix, packet sizes, and a live event log.

### PCAP Analyzer
Load any `.pcap` file from the `data/` directory, extract features in 25-packet blocks, and score each block through the classifier and anomaly detector. Produces a threat timeline visualization and flags suspicious blocks.

### Model Diagnostics
- **Feature Importance** — Shows which features the Random Forest relies on most.
- **What-If Sandbox** — Adjust feature sliders in real time and watch the classifier and anomaly detector respond. Includes a severity gauge.

### Dataset
Explore the training data with class distribution, feature scatter plots, and a filterable data table.

---

## Key Dependencies

| Package | Purpose |
|---|---|
| `scapy` | Packet capture, parsing, and sniffing |
| `scikit-learn` | Random Forest & Isolation Forest models |
| `imbalanced-learn` | SMOTE for class balancing |
| `pandas` | Data manipulation and feature engineering |
| `streamlit` | Interactive web dashboard |
| `plotly` | Real-time charts and visualizations |
| `joblib` | Model serialization/deserialization |

---

## Notes

- **Admin privileges required**: Live packet sniffing (`capture_packets.py`, `live_detector.py`) requires elevated permissions
- **Npcap**: On Windows, install [Npcap](https://npcap.com/) with "WinPcap API-compatible Mode" enabled
- **Data files not tracked**: `.pcap`, `.csv`, and `.pkl` files are excluded via `.gitignore` — you'll need to capture your own traffic or obtain sample data
- **Educational project**: This is a learning-focused implementation. For production IDS/IPS, consider established tools like Suricata or Snort alongside ML models

---

## License

This project is open source and available for educational and research purposes.

---

<p align="center">
  <strong>Built with ♥ by Cypher Security</strong>
</p>
