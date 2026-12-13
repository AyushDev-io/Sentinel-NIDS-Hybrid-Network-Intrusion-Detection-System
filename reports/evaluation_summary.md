# Phase 2 Evaluation Report

## Held-Out Day 2 Evaluation (`03-11_Portmap`, 1s windows)
- Total test samples: `929` (`479` benign, `450` attack)
- True Positives (TP): `69`
- True Negatives (TN): `441`
- False Positives (FP): `38`
- False Negatives (FN): `381`
- Accuracy: `0.5490`
- Precision: `0.6449`
- Recall (Detection Rate): `0.1533`
- F1-score: `0.2478`
- False Positive Rate (FPR): `0.0793`

### Confusion Matrix (`rows=actual [BENIGN, ATTACK]`, `cols=pred [NORMAL, ANOMALOUS]`)
- `[[441, 38], [381, 69]]`

## Unseen Day 1 Attack Recall (`01-12_UDPLag`, attack windows only)
- Total attack windows: `1011`
- Detected: `508` | Missed: `503` | Recall: `0.5025`

### Breakdown by Day 1 Window Attack Label
- `UDP-lag`: detected `445/782` (recall=`0.5691`)
- `UDP-lag,WebDDoS`: detected `61/146` (recall=`0.4178`)
- `WebDDoS`: detected `2/83` (recall=`0.0241`)
