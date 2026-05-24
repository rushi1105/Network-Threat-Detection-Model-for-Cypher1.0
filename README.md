<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Scikit--Learn-1.8-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white" />
  <img src="https://img.shields.io/badge/Streamlit-1.57-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white" />
  <img src="https://img.shields.io/badge/Scapy-2.7-2C2D72?style=for-the-badge&logo=wireshark&logoColor=white" />
</p>

<h1 align="center"> Cypher 1.0 — Network Threat Detection Model</h1>

<p align="center">
  <strong>Real-time ML-powered intrusion detection system that captures live network traffic, extracts behavioral features, and classifies threats using ensemble machine learning.</strong>
</p>

<p align="center">
  <em>Capture → Extract → Classify → Visualize</em>
</p>

---

##  Overview

Cypher is an end-to-end network threat detection pipeline built from scratch. It sniffs raw packets off the wire, aggregates them into behavioral windows, and runs them through trained ML models to flag attacks in real time. The system pairs a **Random Forest classifier** for supervised threat detection with an **Isolation Forest** for unsupervised anomaly detection, all surfaced through a polished Streamlit dashboard.

### What makes it different

- **Real packet data** — Trained on actual `.pcap` captures, not synthetic CSV datasets
- **Sliding-window features** — Analyzes traffic in 25-packet behavioral windows instead of individual packets
- **Dual-model approach** — Supervised classifier + unsupervised anomaly detector working in tandem
- **Live detection** — Sniffs your network interface and classifies traffic as it flows
- **Interactive dashboard** — Apple Health-inspired UI with real-time charts, PCAP analysis, and a what-if sandbox

---

##  Architecture

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐     ┌──────────────┐
│  Network    │────▶│  Feature         │────▶│  ML Models      │────▶│  Dashboard   │
│  Capture    │     │  Engineering     │     │                 │     │              │
│             │     │                  │     │  Random Forest  │     │  Streamlit   │
│  Scapy      │     │  Sliding Window  │     │  (Classifier)   │     │  Real-time   │
│  sniff()    │     │  Aggregation     │     │                 │     │  Monitoring  │
│             │     │                  │     │  Isolation      │     │              │
│  .pcap      │     │  Per-packet      │     │  Forest         │     │  PCAP        │
│  files      │     │  Extraction      │     │  (Anomaly)      │     │  Analysis    │
└─────────────┘     └──────────────────┘     └─────────────────┘     └──────────────┘
```

---

##  Project Structure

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
│   └── final_dataset.csv         # Labeled dataset (normal/attack) for training
│
├── features/
│   ├── analyse_pcap.py           # Quick PCAP inspector (prints packet summaries)
│   ├── extract_features.py       # Per-packet feature extraction (IP, ports, flags)
│   ├── aggregate_features.py     # Sliding-window feature aggregation
│   └── build_dataset.py          # Combines all .pcap files into labeled dataset
│
├── ml/
│   ├── analyze_dataset.py        # Dataset statistics and class distribution
│   ├── train_model.py            # Trains Isolation Forest (anomaly detector)
│   ├── train_classifier.py       # Trains Random Forest (threat classifier)
│   ├── live_detector.py          # Real-time packet sniffing + classification
│   ├── threat_classifier.pkl     # Serialized Random Forest model
│   └── anomaly_detector.pkl      # Serialized Isolation Forest model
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

##  Features Extracted

Each **25-packet window** produces six behavioral features:

| Feature | Description |
|---|---|
| `packet_count` | Number of packets in the window |
| `avg_packet_size` | Mean packet size in bytes |
| `tcp_count` | Number of TCP packets |
| `udp_count` | Number of UDP packets |
| `unique_ips` | Count of distinct source + destination IPs |
| `syn_count` | Number of TCP SYN flags (connection attempts) |

These features capture traffic *behavior* — a burst of small TCP packets with many SYN flags and few unique IPs looks very different from normal browsing traffic.

---

## 🤖 Models

### Random Forest Classifier (Supervised)
- **Task**: Binary classification → `normal` / `attack`
- **Training data**: `data/final_dataset.csv` (~922 labeled windows)
- **Sources**: 2 normal traffic captures + 3 attack traffic captures
- **Split**: 80/20 train/test
- **Output**: `ml/threat_classifier.pkl`

### Isolation Forest (Unsupervised)
- **Task**: Anomaly detection → inlier (`1`) / outlier (`-1`)
- **Training data**: `data/aggregated_features_2.csv` (176 windows)
- **Contamination**: 5%
- **Output**: `ml/anomaly_detector.pkl`

---

##  Getting Started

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

# Install dependencies
pip install -r requirements.txt
```

### Quick Start

#### 1. Capture Traffic (optional — sample data is included)
```bash
# Captures 60 seconds of live traffic and saves to data/
python capture/capture_packets.py
```

#### 2. Build Features & Dataset
```bash
# Extract per-packet features from a .pcap
python features/extract_features.py

# Aggregate into sliding windows
python features/aggregate_features.py

# Build the labeled training dataset from all .pcap files
python features/build_dataset.py
```

#### 3. Train Models
```bash
# Train the supervised threat classifier
python ml/train_classifier.py

# Train the unsupervised anomaly detector
python ml/train_model.py
```

#### 4. Run Live Detection
```bash
# Sniffs your network in real time (requires admin/root)
python ml/live_detector.py
```

#### 5. Launch the Dashboard
```bash
streamlit run dashboard/app.py
```

---

##  Dashboard

The Streamlit dashboard has **four tabs**:

### Operations
Real-time monitoring with simulated (or live) traffic. Shows threat probability over time, protocol mix, packet sizes, and a live event log.

### PCAP Analyzer
Load any `.pcap` file from the `data/` directory, extract features in 25-packet blocks, and score each block through the classifier and anomaly detector. Produces a threat timeline visualization and flags suspicious blocks.

### Model Diagnostics
- **Feature Importance** — Shows which features the Random Forest relies on most
- **What-If Sandbox** — Adjust feature sliders in real time and watch the classifier and anomaly detector respond. Includes a severity gauge.

### Dataset
Explore the training data with class distribution, feature scatter plots, and a filterable data table.

---

##  Pipeline Walkthrough

```
1. capture_packets.py    →  Sniff raw packets → save .pcap
2. extract_features.py   →  Parse each packet → IP, ports, flags, size → CSV
3. aggregate_features.py →  Slide a 25-pkt window → compute 6 aggregate stats → CSV
4. build_dataset.py      →  Label windows from normal/attack .pcaps → final_dataset.csv
5. train_classifier.py   →  Random Forest on labeled data → threat_classifier.pkl
6. train_model.py        →  Isolation Forest on unlabeled data → anomaly_detector.pkl
7. live_detector.py      →  Sniff live → extract features → predict → write JSON
8. dashboard/app.py      →  Visualize everything in real time
```

---

##  Key Dependencies

| Package | Purpose |
|---|---|
| `scapy` | Packet capture, parsing, and sniffing |
| `scikit-learn` | Random Forest & Isolation Forest models |
| `pandas` | Data manipulation and feature engineering |
| `streamlit` | Interactive web dashboard |
| `plotly` | Real-time charts and visualizations |
| `joblib` | Model serialization/deserialization |

---

##  Notes

- **Admin privileges required**: Live packet sniffing (`capture_packets.py`, `live_detector.py`) requires elevated permissions
- **Npcap**: On Windows, install [Npcap](https://npcap.com/) with "WinPcap API-compatible Mode" enabled
- **Data files not tracked**: `.pcap`, `.csv`, and `.pkl` files are excluded via `.gitignore` — you'll need to capture your own traffic or obtain sample data
- **Educational project**: This is a learning-focused implementation. For production IDS/IPS, consider established tools like Suricata or Snort alongside ML models

---

##  License

This project is open source and available for educational and research purposes.

---

<p align="center">
  <strong>Built with  by Cypher Security</strong>
</p>
