import pandas as pd

# Known legitimate sources
TRUSTED_IPS = {
    "10.0.0.5",
    "192.168.1.10",
    "192.168.1.20"
}

# Known administrator accounts
ADMIN_USERS = {
    "admin"
}


def analyze_logs(csv_file="security_logs.csv"):

    df = pd.read_csv(
        csv_file,
        parse_dates=["timestamp"]
    )

    df = df.sort_values("timestamp").reset_index(drop=True)

    alerts = []

    # =========================================================
    # 1. BRUTE FORCE DETECTION
    # =========================================================

    failed = df[
        (df["event_type"] == "login") &
        (df["result"] == "failed")
    ]

    for (username, source_ip), group in failed.groupby(
        ["username", "source_ip"]
    ):

        group = group.sort_values("timestamp")

        for _, event in group.iterrows():

            window_end = (
                event["timestamp"]
                + pd.Timedelta(minutes=5)
            )

            window = group[
                (group["timestamp"] >= event["timestamp"]) &
                (group["timestamp"] <= window_end)
            ]

            if len(window) >= 5:

                score = 40

                reasons = [
                    f"{len(window)} failed logins within 5 minutes"
                ]

                # Successful login after failures
                success = df[
                    (df["username"] == username) &
                    (df["source_ip"] == source_ip) &
                    (df["result"] == "success") &
                    (df["timestamp"] > event["timestamp"]) &
                    (
                        df["timestamp"]
                        <= event["timestamp"]
                        + pd.Timedelta(minutes=7)
                    )
                ]

                if len(success) > 0:

                    score += 30

                    reasons.append(
                        "Successful login after failed attempts"
                    )

                # Trusted IP filtering
                if source_ip in TRUSTED_IPS:

                    score -= 20

                    reasons.append(
                        "Source IP is trusted"
                    )

                else:

                    score += 20

                    reasons.append(
                        "Source IP is not trusted"
                    )

                # Admin account filtering
                if username in ADMIN_USERS:

                    score -= 20

                    reasons.append(
                        "Known administrator account"
                    )

                # Classification
                if (
                    source_ip in TRUSTED_IPS
                    and username in ADMIN_USERS
                    and len(success) == 0
                ):

                    classification = (
                        "Expected/Admin Activity"
                    )

                    severity = "LOW"

                else:

                    classification = (
                        "Potential Brute Force"
                    )

                    if score >= 80:
                        severity = "CRITICAL"

                    elif score >= 60:
                        severity = "HIGH"

                    else:
                        severity = "MEDIUM"

                alerts.append({
                    "timestamp": event["timestamp"],
                    "rule_id": "BRUTE-001",
                    "username": username,
                    "source_ip": source_ip,
                    "alert_type": "Brute Force",
                    "classification": classification,
                    "severity": severity,
                    "risk_score": max(
                        0,
                        min(score, 100)
                    ),
                    "reason": "; ".join(reasons)
                })


    # =========================================================
    # 2. PASSWORD SPRAYING
    # =========================================================

    for source_ip, group in failed.groupby("source_ip"):

        unique_users = group["username"].nunique()

        if unique_users >= 4:

            alerts.append({
                "timestamp": group["timestamp"].min(),
                "rule_id": "SPRAY-001",
                "username": "Multiple Users",
                "source_ip": source_ip,
                "alert_type": "Password Spraying",
                "classification": "Potential Attack",
                "severity": "HIGH",
                "risk_score": 85,
                "reason": (
                    f"{unique_users} different accounts "
                    "targeted from one source IP"
                )
            })


    # =========================================================
    # 3. AFTER-HOURS LOGIN
    # =========================================================

    successful_logins = df[
        (df["event_type"] == "login") &
        (df["result"] == "success")
    ]

    for _, event in successful_logins.iterrows():

        hour = event["timestamp"].hour

        # Normal working hours = 08:00 - 20:00
        if hour < 8 or hour >= 20:

            alerts.append({
                "timestamp": event["timestamp"],
                "rule_id": "AUTH-002",
                "username": event["username"],
                "source_ip": event["source_ip"],
                "alert_type": "After-Hours Login",
                "classification": "Potential Attack",
                "severity": "MEDIUM",
                "risk_score": 60,
                "reason": (
                    "Successful login outside "
                    "normal business hours"
                )
            })


    # =========================================================
    # 4. SUSPICIOUS POWERSHELL
    # =========================================================

    powershell_events = df[
        df["event_type"] == "powershell"
    ]

    for _, event in powershell_events.iterrows():

        alerts.append({
            "timestamp": event["timestamp"],
            "rule_id": "PS-001",
            "username": event["username"],
            "source_ip": event["source_ip"],
            "alert_type": "Suspicious PowerShell",
            "classification": "Potential Attack",
            "severity": "HIGH",
            "risk_score": 80,
            "reason": event["details"]
        })


    # =========================================================
    # 5. PRIVILEGE ESCALATION
    # =========================================================

    privilege_events = df[
        df["event_type"] == "privilege_change"
    ]

    for _, event in privilege_events.iterrows():

        alerts.append({
            "timestamp": event["timestamp"],
            "rule_id": "PRIV-001",
            "username": event["username"],
            "source_ip": event["source_ip"],
            "alert_type": "Privilege Escalation",
            "classification": "Potential Attack",
            "severity": "CRITICAL",
            "risk_score": 95,
            "reason": event["details"]
        })


    # =========================================================
    # 6. SUSPICIOUS PROCESS / MALWARE
    # =========================================================

    process_events = df[
        df["event_type"] == "process"
    ]

    for _, event in process_events.iterrows():

        details = str(event["details"]).lower()

        suspicious_keywords = [
            "unknown.exe",
            "temporary",
            "temp",
            "powershell"
        ]

        if any(
            keyword in details
            for keyword in suspicious_keywords
        ):

            alerts.append({
                "timestamp": event["timestamp"],
                "rule_id": "MAL-001",
                "username": event["username"],
                "source_ip": event["source_ip"],
                "alert_type": "Suspicious Process",
                "classification": "Potential Malware",
                "severity": "HIGH",
                "risk_score": 85,
                "reason": event["details"]
            })


    # =========================================================
    # CREATE ALERT DATAFRAME
    # =========================================================

    alerts_df = pd.DataFrame(alerts)

    if not alerts_df.empty:

        # Remove duplicate alerts
        alerts_df = alerts_df.drop_duplicates(
            subset=[
                "rule_id",
                "username",
                "source_ip",
                "alert_type"
            ]
        )

    return df, alerts_df


# =============================================================
# TEST ENGINE
# =============================================================

if __name__ == "__main__":

    logs, alerts = analyze_logs()

    print("\n===================================")
    print(" SIEM ALERT DETECTION ENGINE")
    print("===================================")

    print(
        f"\nTotal log events: {len(logs)}"
    )

    print(
        f"Total alerts: {len(alerts)}"
    )

    print("\nDetected Alerts:")

    print(
        alerts.to_string(index=False)
    )