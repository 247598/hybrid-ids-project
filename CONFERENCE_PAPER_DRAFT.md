# Hybrid IDS Command Center: A Multi-Class Intrusion Detection and Explainable Security Operations Framework

## Abstract
Network intrusion detection systems (IDS) increasingly require both high classification performance and operational usability. This paper presents **Hybrid IDS Command Center**, an end-to-end intrusion detection framework that combines machine learning-based multi-class attack detection with explainable inference, strict input-schema validation, role-based access control, audit logging, and report generation for security operations workflows. Using CICIDS2018-derived traffic flow data, we train an XGBoost classifier with supervised feature selection (`SelectKBest` with mutual information) on 20 selected numerical features from 77 candidate flow features. To address memory constraints while preserving attack diversity, we construct a balanced multi-class training corpus containing 15 attack/benign categories and 108,628 samples. The resulting model achieves **94.12% accuracy**, **0.9408 weighted F1**, and **0.8255 macro F1**. Class-wise analysis shows near-perfect performance on high-support classes (e.g., Bot, HOIC, Hulk) and reduced performance on minority classes (e.g., FTP-BruteForce, SlowHTTPTest), highlighting persistent imbalance challenges. Beyond model metrics, the framework emphasizes deployment readiness through CSV alignment validation, top-feature explanations, risk scoring, live API endpoints, and an interactive dashboard. The proposed system demonstrates that practical IDS design should jointly optimize predictive performance and operational trustworthiness.

## Keywords
Intrusion Detection System, XGBoost, Explainable AI, CICIDS2018, Multi-class Classification, Security Dashboard

## 1. Introduction
Modern enterprise networks face increasingly diverse attack families, including distributed denial of service, brute-force authentication abuse, web exploitation, and stealth infiltration. Traditional IDS pipelines often focus only on model accuracy, while real-world SOC (Security Operations Center) usage also requires explainability, auditable actions, data-quality controls, and robust operator interfaces.

This work introduces **Hybrid IDS Command Center**, a full-stack IDS framework designed for both detection quality and operational adoption. Unlike single-output scripts, the proposed framework integrates:

1. Multi-class ML classification for 15 traffic labels.
2. Explainable per-prediction feature contribution outputs.
3. Strict CSV schema/alignment validation to avoid misleading predictions.
4. Role-based authenticated web operations with audit trails.
5. Exportable investigation reports (CSV/PDF) and live scoring APIs.

The key objective is to bridge the gap between ML experimentation and deployable, review-ready cybersecurity tooling.

## 2. Related Work
Machine-learning IDS research has extensively explored tree ensembles, deep learning, and hybrid feature pipelines on modern traffic datasets such as CICIDS2017/2018. Ensemble methods (especially gradient boosting) remain strong baselines for tabular flow-level data because they handle nonlinearity, mixed feature distributions, and class overlap effectively. Concurrently, explainability and trustworthy ML are increasingly important in cybersecurity due to analyst accountability requirements.

Most prior studies emphasize offline benchmark metrics and provide limited treatment of operational controls such as schema validation, access governance, and forensic reporting. The present work contributes an implementation-oriented IDS framework where classification, explanation, and secure operations are co-designed.

## 3. System Overview
The project is implemented as a modular Python system with training, inference, and web operations layers.

### 3.1 Training Layer
- Dataset ingestion from parquet flow files.
- Numeric feature extraction and cleaning (`NaN/Inf -> 0`).
- Label encoding for multi-class learning.
- Feature selection: `SelectKBest(mutual_info_classif)`, `k=20`.
- Classifier: XGBoost (multi-class objective).
- Artifact persistence: model, label encoder, selector, metadata, metrics.

### 3.2 Inference Layer
- Single-sample and batch prediction interfaces.
- Top contributing features per prediction (XGBoost contribution scores).
- Risk-level mapping from confidence (`LOW`, `MEDIUM`, `CRITICAL`).

### 3.3 Web Operations Layer
- Flask-based authenticated dashboard.
- CSV upload analysis with schema alignment logic.
- Strict alignment validation and warnings/errors for low-quality input matches.
- Live score and SSE feed endpoints.
- Persistent analysis reports and audit trails.
- Admin-only audit export and role-aware report access.

## 4. Dataset and Preprocessing
The implementation uses CICIDS2018-style flow records stored in parquet files. The original distribution is highly imbalanced, with classes such as `Benign` and DDoS categories dominating, and minority classes (`FTP-BruteForce`, `SQL Injection`, `SlowHTTPTest`) containing very few instances.

To make full multi-class training feasible under practical memory limits, a balanced subset was constructed:

- **Total samples:** 108,628  
- **Classes:** 15  
- **Feature candidates:** 77 numeric flow features  
- **Selected features for model:** 20

Preprocessing includes:
- Numeric-only selection
- `Inf/-Inf` replacement
- Missing-value imputation to zero
- Deterministic random state for reproducibility

## 5. Methodology
### 5.1 Feature Selection
Let \(X \in \mathbb{R}^{n \times d}\), with \(d=77\). Features are ranked using mutual information with class labels:
\[
I(X_j; Y)
\]
The top \(k=20\) features are retained for training. This reduces dimensionality and inference cost while preserving predictive signal.

### 5.2 Classifier
An XGBoost classifier is trained on the selected feature space. For multi-class classification, the objective is soft-probability output over \(C=15\) classes. Prediction confidence is taken from the maximum class probability.

### 5.3 Explainability
For each prediction, feature contribution values are extracted from the booster and ranked by absolute magnitude to produce analyst-readable “top driver” evidence.

### 5.4 Input Reliability Controls
Uploaded CSVs are aligned against metadata-defined training columns. The system computes:
- matched column count
- expected column count
- coverage ratio
- missing-column summary

Low alignment quality can be blocked in strict mode, reducing false confidence from malformed inputs.

## 6. Experimental Setup
- **Training corpus:** 108,628 samples
- **Train/Test split:** 80/20 stratified
- **Test size:** 21,726 samples
- **Model type:** XGBoost + SelectKBest
- **Inference feature count:** 20
- **Classes:** 15

Evaluation metrics:
- Accuracy
- Precision/Recall/F1 (macro and weighted)
- Balanced accuracy
- Confusion matrix

## 7. Results
From `models/training_metrics.json`:

- **Accuracy:** 0.9412  
- **Balanced Accuracy:** 0.8140  
- **Macro Precision:** 0.8423  
- **Macro Recall:** 0.8140  
- **Macro F1:** 0.8255  
- **Weighted F1:** 0.9408

### 7.1 Class-wise Observations
- Near-perfect performance on high-support classes:
  - Bot: F1 = 0.9981
  - DDOS attack-HOIC: F1 = 0.9996
  - DoS attacks-Hulk: F1 = 0.9998
  - SSH-Bruteforce: F1 = 0.9996
- Moderate performance:
  - Benign: F1 = 0.7251
  - Infilteration: F1 = 0.7618
- Weak minority performance:
  - DoS attacks-SlowHTTPTest: F1 = 0.2727
  - FTP-BruteForce: F1 = 0.2105

These results indicate that weighted metrics remain high due to dominant-class success, while macro metrics better expose minority-class challenges.

## 8. Operational Evaluation
Beyond classifier metrics, the framework provides capabilities expected in applied SOC tooling:

1. **Authenticated access** (admin/analyst roles).
2. **Auditability** with JSONL audit trail and admin export.
3. **Explainability** via top-feature evidence per alert.
4. **Reportability** through persisted reports and CSV/PDF download.
5. **Real-time usability** via REST + live feed endpoints.
6. **Data-quality safety** via strict schema alignment checks.

The integrated dashboard improves analyst workflow by combining model output, risk summaries, feature hotspots, and historical reports.

## 9. Limitations
1. Minority class scarcity still degrades recall/F1 for rare attacks.
2. Current risk scoring is confidence-threshold based and can be calibrated further.
3. Offline training/evaluation setup should be extended with temporal split and cross-environment testing.
4. The current paper reports one balanced training strategy; broader ablation is pending.

## 10. Future Work
1. Class-aware training enhancements (cost-sensitive learning, focal loss alternatives, targeted oversampling).
2. Probability calibration (Platt/Isotonic) for risk-score reliability.
3. Drift monitoring and scheduled retraining automation.
4. Integration with SIEM/SOAR pipelines and alert enrichment.
5. Comparative benchmarking against deep sequence/graph models under identical preprocessing.

## 11. Conclusion
This paper presented **Hybrid IDS Command Center**, a practical multi-class intrusion detection framework that couples strong tabular ML performance with operational controls required for deployment. On a 15-class CICIDS2018-derived setup, the model achieved high overall and weighted performance while exposing realistic minority-class limitations. The system demonstrates that IDS effectiveness in practice depends not only on classifier quality but also on explainability, input validation, governance, and analyst-centric interface design.

---

## Appendix A: Reproducibility Commands
```powershell
cd C:\Users\loges\Downloads\FINAL_GRAPH_IDS
.\.venv\Scripts\activate

# Train (multi-class, memory-safe balanced subset)
python .\FINAL_GRAPH_IDS\train_model.py --dataset-dir .\FINAL_GRAPH_IDS\dataset_multiclass_balanced --model-dir .\FINAL_GRAPH_IDS\models --disable-graph-fusion

# Run web app
$env:GRAPH_IDS_ADMIN_PASSWORD="strong_admin_password"
$env:GRAPH_IDS_ANALYST_PASSWORD="strong_analyst_password"
$env:GRAPH_IDS_SECRET="long_random_secret"
python .\FINAL_GRAPH_IDS\app.py
```

## Appendix B: Suggested Figures for Final Submission
1. End-to-end architecture diagram (training, inference, dashboard, report store, audit log).  
2. Confusion matrix heatmap (15 classes).  
3. Dashboard screenshot showing detection overview and charts.  
4. Feature-importance/contribution visualization for sample alerts.

## Appendix C: Suggested Citation Placeholders
Replace with official BibTeX in final manuscript:
- CICIDS2018 dataset paper/report
- XGBoost original paper
- Mutual information feature selection references
- Explainable ML for security operations references
