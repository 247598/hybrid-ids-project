# FINAL_GRAPH_IDS

Graph-based Network Intrusion Detection using directed flow graphs and compact graph embeddings.

## 1. Setup

```powershell
cd C:\Users\loges\Downloads\FINAL_GRAPH_IDS\FINAL_GRAPH_IDS
py -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

## 2. Train Model

```powershell
py train_model.py --dataset-dir dataset --model-dir models --max-packets 20
```

Optional active-learning feedback:

```powershell
py train_model.py --dataset-dir dataset --model-dir models --feedback-csv logs\active_learning_dataset.csv
```

Optional faster dry run:

```powershell
py train_model.py --dataset-dir dataset --model-dir models --max-rows 50000
```

Fast demo mode (recommended before review):

```powershell
py train_model.py --dataset-dir dataset --model-dir models --fast
```

Hybrid fusion controls:

```powershell
# custom graph embedding size (default: 16)
py train_model.py --dataset-dir dataset --model-dir models --graph-dim 24

# disable graph fusion and train tabular-only model
py train_model.py --dataset-dir dataset --model-dir models --disable-graph-fusion
```

Saved artifacts:
- `models/ids_model.pkl`
- `models/label_encoder.pkl`
- `models/feature_selector.pkl` (created when feature selection is enabled)
- `models/graph_embedder.pkl` (created when hybrid graph fusion is enabled)
- `models/temporal_model.json` (sequence transition model)
- `models/metadata.json`
- `models/training_metrics.json`

## 3. Predict from Python

```python
from predict import predict_attack

label, confidence = predict_attack([100, 5, 2100, 40, 60])
print(label, confidence)
```

## 4. CSV CLI Prediction

```powershell
py local_ids.py path\to\input.csv --rows 20 --model-dir models
```

## 5. Flask Web App

```powershell
set GRAPH_IDS_ADMIN_PASSWORD=admin123
set GRAPH_IDS_ANALYST_PASSWORD=analyst123
set GRAPH_IDS_SECRET=replace-with-a-long-random-secret
py app.py
```

The app expects trained artifacts in `models/`.

Access upgrades included:
- SQLite-backed users, audit logs, and rate limiting (stored in `logs/app.db`).
- Password reset flow at `/reset-request`.
- Secure session cookies (enable with `GRAPH_IDS_SECURE_COOKIES=1`).
- Active-learning export at `/api/active-learning/export.csv` (admin only).

Optional HTTPS (local testing):

```powershell
set GRAPH_IDS_HTTPS_CERT=path\to\cert.pem
set GRAPH_IDS_HTTPS_KEY=path\to\key.pem
py app.py
```

Production-style run with Waitress:

```powershell
pip install -r requirements.txt
.\run_waitress.ps1
```

## PCAP/PCAPNG Uploads (Optional)

The upload form accepts `.pcap` and `.pcapng` files and converts them to CSV before scoring.
Requirements:
- Wireshark `tshark` or `dumpcap` on PATH (for `.pcapng` conversion).
- `cicflowmeter` CLI installed in the active environment, or set `GRAPH_IDS_PCAP_TO_CSV_CMD`
  to a command template that supports `{pcap}` and `{csv}` placeholders.
- If the CLI fails, the app falls back to a Python converter using `scapy` + `cicflowmeter`
  (limited to 20,000 packets by default, configurable with `GRAPH_IDS_PCAP_MAX_PACKETS`).
  You can also sample a fixed number of packets from the first N packets using:
  - `GRAPH_IDS_PCAP_SAMPLE_POOL` (default: 10000)
  - `GRAPH_IDS_PCAP_SAMPLE_SIZE` (default: 0 = disabled)
  Example: take the 75 largest packets from the first 10,000 packets:

```powershell
set GRAPH_IDS_PCAP_SAMPLE_POOL=10000
set GRAPH_IDS_PCAP_SAMPLE_SIZE=75
```

Example override:

```powershell
set GRAPH_IDS_PCAP_TO_CSV_CMD="cicflowmeter -f {pcap} -c {csv}"
```

## 6. Realtime Detection (CSV Stream Replay)

After login to the web app, you can start a continuous realtime scoring loop from a CSV source.

Start realtime engine:

```powershell
curl -X POST http://127.0.0.1:5000/api/realtime/start `
  -H "Content-Type: application/json" `
  -d "{\"source_csv\":\"sample_inputs/sample_mixed_batch.csv\",\"interval_ms\":250,\"loop\":true,\"worker_count\":2}"
```

Check status:

```powershell
curl http://127.0.0.1:5000/api/realtime/status
```

Fetch latest events:

```powershell
curl "http://127.0.0.1:5000/api/realtime/events?cursor=0&limit=20"
```

Stop realtime engine:

```powershell
curl -X POST http://127.0.0.1:5000/api/realtime/stop
```

Notes:
- Realtime APIs require an authenticated session (`/login`) because they are protected endpoints.
- Realtime source CSV must be inside `FINAL_GRAPH_IDS/` or `FINAL_GRAPH_IDS/uploads/`.
- The engine aligns rows to model metadata columns and performs queue-based worker inference.

## Notes

- `predict.py` now uses real model inference (no fallback rules).
- `train_model.py` uses supervised feature selection (`SelectKBest` + mutual information).
- API responses include per-alert top contributing features for explainability.
- Numeric CSV data is required for prediction.
