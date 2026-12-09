# Internal Gatepass Management System

> **Status:** Alpha Version (`v0.1.0-alpha`)  
> **Organization:** Confidential (Internal Enterprise Deployment)  
> **Stack:** Django (Python) • SQLite (WAL Mode) • Windows IIS (`HttpPlatformHandler` + `Waitress`)

---

## Overview

A production-oriented, 100% digital **Internal Gatepass Management System** designed for 24/7 plant operations on an internal Windows Server (IIS) with zero external database or cloud dependencies.

---

## Key Features

### 1. Visitor Gatepass (IN) — No Login Required
- **1 Device = 1 Pass Privacy:** Public visitors can register and view only their own Digital Pass on their device.
- **Visitor Category Database:** Combined dropdown and type-in combobox (`Visitor`, `Interview`, `Internship`, `Training`, or custom categories saved to DB).
- **Webcam Photo Identification:** Live browser camera capture with automatic image compression.
- **Strict Validation:** Enforces 10-digit phone numbers, validated email addresses, and future-only Date & Time validity ranges.
- **Digital Pass & Dynamic QR:** Generates a unique pass code, inline SVG QR code, full-card status watermark until confirmed, and optional email delivery via Super Admin SMTP.

### 2. Employee Out Pass & Vehicle Pass (OUT)
- **3-Level Approval Hierarchy:** Configurable L1/L2 approval routing (`Employee` → `Department HOD` → `HR / Time Office / Super Admin`), with `Unseen` L1 escalation support.
- **Shift Database:** Tracks employee out passes against configured shifts (`A`, `B`, `C`, `G`).
- **Vehicle & Fleet Tracking:** Mandatory vehicle registration (`By Van / Car No.`) and `Km Out` / `Km In` odometer validation.

### 3. 24/7 Security Gate Console & Operations
- **Quick Gate Time In / Out:** Type unique pass codes or scan Visitor QR codes via webcam directly from the landing page.
- **Live Security Console (`/security/`):** 30-second auto-refresh, overdue highlighting, and one-click Check-In / Check-Out.
- **Emergency Mustering (`/mustering/`):** Real-time headcount of visitors inside and employees/vehicles outside.
- **Excel (CSV) Export & Quick Search:** Search by pass number, name, employee ID, department, or vehicle, and export filtered records.
- **Super Admin SMTP (`/admin/`):** Toggle SMTP on/off and configure credentials directly in Django Admin.

---

## Architecture & IIS Deployment

- **WSGI:** `Waitress` (`run_waitress.py`, 8 threads) supervised by IIS `HttpPlatformHandler` (`web.config`).
- **SQLite Hardening:** Enforces `PRAGMA journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`, and `foreign_keys=ON` on every connection.
- **Automated Backups:** Run `python backup_db.py` via Windows Task Scheduler for zero-downtime online snapshots, `PRAGMA integrity_check`, and `PRAGMA wal_checkpoint(TRUNCATE)`.
- **Health Probe:** `GET /health/` returns JSON status and SQLite journal mode.

---

## Quick Start (Local / Internal Server)

```powershell
# 1. Install dependencies
python -m pip install -r requirements.txt

# 2. Apply database migrations
python manage.py migrate

# 3. Collect static assets for IIS / WhiteNoise
python manage.py collectstatic --noinput

# 4. Run automated test suite
python manage.py test gatepass

# 5. Start Waitress production server
python run_waitress.py
```

---

## Notice
This is an **Alpha** release intended for internal evaluation and staging. Configure `DJANGO_SECRET_KEY`, `DJANGO_DEBUG=False`, `DJANGO_ALLOWED_HOSTS`, and HTTPS on IIS before production cutover.
