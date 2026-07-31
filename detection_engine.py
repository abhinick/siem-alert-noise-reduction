import pandas as pd

TRUSTED_IPS = {"10.0.0.5", "192.168.1.10", "192.168.1.20"}
ADMIN_USERS = {"admin"}
WINDOW_MINUTES = 5
FAILED_THRESHOLD = 5

def analyze_logs(csv_file="security_logs.csv"):
    df = pd.read_csv(csv_file, parse_dates=["timestamp"])
    df = df.sort_values("timestamp").reset_index(drop=True)

    alerts = []
    failed = df[df["event_type"].eq("login") & df["result"].eq("failed")].copy()

    for _, event in failed.iterrows():
        window_end = event["timestamp"] + pd.Timedelta(minutes=WINDOW_MINUTES)
        window = failed[
            (failed["source_ip"] == event["source_ip"]) &
            (failed["username"] == event["username"]) &
            (failed["timestamp"] >= event["timestamp"]) &
            (failed["timestamp"] <= window_end)
        ]

        if len(window) >= FAILED_THRESHOLD:
            trusted = event["source_ip"] in TRUSTED_IPS or event["username"] in ADMIN_USERS

            # Check for successful login shortly after the failure burst
            success = df[
                (df["source_ip"] == event["source_ip"]) &
                (df["username"] == event["username"]) &
                (df["result"] == "success") &
                (df["timestamp"] > event["timestamp"]) &
                (df["timestamp"] <= window_end + pd.Timedelta(minutes=2))
            ]

            score = 40
            reasons = [f"{len(window)} failed logins within {WINDOW_MINUTES} minutes"]

            if len(success) > 0:
                score += 30
                reasons.append("successful login after failures")

            if event["source_ip"] not in TRUSTED_IPS:
                score += 20
                reasons.append("source IP is not trusted")
            else:
                score -= 20
                reasons.append("trusted source IP")

            if event["username"] in ADMIN_USERS:
                score -= 20
                reasons.append("known admin account")

            if trusted and len(success) == 0:
                classification = "Expected/Admin Activity"
                severity = "LOW"
            else:
                classification = "Potential Brute Force"
                severity = "CRITICAL" if score >= 80 else "HIGH"

            alerts.append({
                "timestamp": event["timestamp"],
                "username": event["username"],
                "source_ip": event["source_ip"],
                "classification": classification,
                "severity": severity,
                "risk_score": max(0, min(score, 100)),
                "reason": "; ".join(reasons)
            })

    alerts_df = pd.DataFrame(alerts).drop_duplicates(
        subset=["username", "source_ip", "classification"]
    ) if alerts else pd.DataFrame()

    return df, alerts_df

if __name__ == "__main__":
    logs, alerts = analyze_logs()
    print(f"Total events: {len(logs)}")
    print(f"Alerts generated: {len(alerts)}")
    print(alerts.to_string(index=False))
