# SIEM Alert Noise Reduction

A beginner-friendly cybersecurity portfolio project that demonstrates how security alerts can be analyzed and false positives reduced.

## Files
- `security_logs.csv` - generated demo authentication logs
- `detection_engine.py` - detection, scoring, and false-positive reduction logic
- `app.py` - Streamlit dashboard
- `requirements.txt` - Python dependencies

## Run
```bash
pip install -r requirements.txt
streamlit run app.py
```

## Detection logic
1. Detect 5+ failed logins within 5 minutes.
2. Increase risk if a successful login follows.
3. Reduce/suppress expected activity from trusted/admin sources.
4. Assign LOW/HIGH/CRITICAL severity.
5. Display alert and noise-reduction metrics.
