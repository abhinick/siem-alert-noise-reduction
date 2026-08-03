# 🛡️ SIEM Alert Noise Reduction & Detection Platform

A Python-based Security Information and Event Management (SIEM) project designed to detect common cybersecurity attack patterns, assign risk scores, reduce false-positive alerts, and provide a SOC-style monitoring dashboard for security analysts.

The project analyzes simulated security logs and identifies suspicious authentication and endpoint activity using configurable detection rules.

---

## 📌 Project Overview

Security teams can receive thousands of security events every day. A major challenge for SOC analysts is distinguishing genuine threats from legitimate activity.

This project demonstrates a simplified SIEM detection pipeline:

```text
Security Logs
      ↓
Log Analysis
      ↓
Detection Rules
      ↓
Risk Scoring
      ↓
False-Positive Filtering
      ↓
Security Alerts
      ↓
SOC Dashboard
      ↓
Incident Investigation