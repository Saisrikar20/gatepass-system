-- GatePassPro SQLite Database Schema
-- All timestamps use UTC ISO-8601 format: YYYY-MM-DDTHH:MM:SSZ

-- 1. Users: Authentication accounts for Admin, Security, and registered Visitors
CREATE TABLE IF NOT EXISTS users (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name             TEXT    NOT NULL,
    email                 TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    phone                 TEXT,
    password_hash         TEXT    NOT NULL,
    role                  TEXT    NOT NULL CHECK (role IN ('admin', 'security', 'visitor')),
    is_active             INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    failed_login_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_login_attempts >= 0),
    locked_until          TEXT,
    last_login_at         TEXT,
    created_at            TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at            TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- 2. Visitors: Visitor identity & screening profiles (supports registered + walk-in visitors)
CREATE TABLE IF NOT EXISTS visitors (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER UNIQUE,
    full_name       TEXT    NOT NULL,
    email           TEXT    COLLATE NOCASE,
    phone           TEXT    NOT NULL,
    company         TEXT,
    id_type         TEXT    CHECK (id_type IS NULL OR id_type IN (
                                'NATIONAL_ID', 'PASSPORT', 'DRIVERS_LICENSE', 'COMPANY_ID', 'OTHER'
                            )),
    id_last4        TEXT    CHECK (id_last4 IS NULL OR (length(id_last4) BETWEEN 1 AND 4)),
    vehicle_number  TEXT,
    is_blacklisted  INTEGER NOT NULL DEFAULT 0 CHECK (is_blacklisted IN (0, 1)),
    notes           TEXT,
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

-- 3. Gate Passes: Pass requests, approvals, QR nonces, and entry/exit timestamps
CREATE TABLE IF NOT EXISTS gate_passes (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    pass_code               TEXT    NOT NULL UNIQUE,
    visitor_id              INTEGER NOT NULL,
    requested_by_user_id    INTEGER,
    approved_by_user_id     INTEGER,
    checked_in_by_user_id   INTEGER,
    checked_out_by_user_id  INTEGER,
    host_name               TEXT    NOT NULL,
    host_department         TEXT    NOT NULL,
    purpose                 TEXT    NOT NULL,
    status                  TEXT    NOT NULL DEFAULT 'PENDING' CHECK (status IN (
                                'PENDING', 'APPROVED', 'REJECTED',
                                'CHECKED_IN', 'CHECKED_OUT', 'CANCELLED', 'EXPIRED'
                            )),
    valid_from              TEXT    NOT NULL,
    valid_until             TEXT    NOT NULL,
    qr_nonce                TEXT    NOT NULL UNIQUE,
    decision_reason         TEXT,
    decided_at              TEXT,
    checked_in_at           TEXT,
    checked_out_at          TEXT,
    cancelled_at            TEXT,
    scan_version            INTEGER NOT NULL DEFAULT 0 CHECK (scan_version >= 0),
    created_at              TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at              TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (visitor_id)             REFERENCES visitors(id) ON DELETE RESTRICT,
    FOREIGN KEY (requested_by_user_id)   REFERENCES users(id)    ON DELETE SET NULL,
    FOREIGN KEY (approved_by_user_id)    REFERENCES users(id)    ON DELETE SET NULL,
    FOREIGN KEY (checked_in_by_user_id)  REFERENCES users(id)    ON DELETE SET NULL,
    FOREIGN KEY (checked_out_by_user_id) REFERENCES users(id)    ON DELETE SET NULL,
    CHECK (valid_until > valid_from),
    CHECK (checked_out_at IS NULL OR checked_in_at IS NOT NULL),
    CHECK (checked_out_at IS NULL OR checked_out_at >= checked_in_at)
);

-- 4. Audit Logs: Append-only security, lifecycle, and failed-scan ledger
CREATE TABLE IF NOT EXISTS audit_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id   INTEGER,
    gate_pass_id    INTEGER,
    action          TEXT    NOT NULL,
    entity_type     TEXT    NOT NULL CHECK (entity_type IN ('user', 'visitor', 'gate_pass', 'system')),
    entity_id       INTEGER,
    details         TEXT,
    ip_address      TEXT,
    user_agent      TEXT,
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (actor_user_id) REFERENCES users(id)       ON DELETE SET NULL,
    FOREIGN KEY (gate_pass_id)  REFERENCES gate_passes(id) ON DELETE SET NULL
);

-- Enforce append-only audit_logs at the SQLite engine level
CREATE TRIGGER IF NOT EXISTS prevent_audit_logs_update
BEFORE UPDATE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS prevent_audit_logs_delete
BEFORE DELETE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only: DELETE is forbidden');
END;

-- Indexes for fast lookups, status sweeps, and audit queries
CREATE INDEX IF NOT EXISTS idx_visitors_phone         ON visitors(phone);
CREATE INDEX IF NOT EXISTS idx_visitors_email         ON visitors(email);
CREATE INDEX IF NOT EXISTS idx_gate_passes_visitor_id ON gate_passes(visitor_id);
CREATE INDEX IF NOT EXISTS idx_gate_passes_status     ON gate_passes(status, valid_until);
CREATE INDEX IF NOT EXISTS idx_gate_passes_valid_win  ON gate_passes(valid_from, valid_until);
CREATE INDEX IF NOT EXISTS idx_audit_logs_pass_id     ON audit_logs(gate_pass_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_id    ON audit_logs(actor_user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action      ON audit_logs(action, created_at);
