-- PostgreSQL schema (used on Render). Dates are stored as text to match the SQLite version.

CREATE TABLE IF NOT EXISTS admins (
    id            SERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until  TEXT,
    created_at    TEXT NOT NULL DEFAULT to_char(now(), 'YYYY-MM-DD HH24:MI:SS')
);

CREATE TABLE IF NOT EXISTS chit_groups (
    id                   SERIAL PRIMARY KEY,
    name                 TEXT NOT NULL UNIQUE,
    total_value          INTEGER NOT NULL CHECK (total_value > 0),
    monthly_contribution INTEGER NOT NULL CHECK (monthly_contribution > 0),
    duration_months      INTEGER NOT NULL CHECK (duration_months > 0),
    member_limit         INTEGER NOT NULL CHECK (member_limit > 0),
    start_date           TEXT NOT NULL,
    status               TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','RUNNING','CLOSED'))
);

CREATE TABLE IF NOT EXISTS members (
    id                SERIAL PRIMARY KEY,
    full_name         TEXT NOT NULL,
    father_name       TEXT NOT NULL,
    dob               TEXT NOT NULL,
    gender            TEXT NOT NULL CHECK (gender IN ('Male','Female','Other')),
    marital_status    TEXT NOT NULL,
    phone             TEXT NOT NULL UNIQUE,
    email             TEXT UNIQUE,
    address           TEXT NOT NULL,
    city              TEXT NOT NULL,
    state             TEXT NOT NULL,
    pincode           TEXT NOT NULL,
    pan               TEXT NOT NULL UNIQUE,
    aadhaar_last4     TEXT NOT NULL,
    occupation        TEXT NOT NULL,
    employer          TEXT,
    monthly_income    INTEGER NOT NULL CHECK (monthly_income >= 0),
    purpose           TEXT NOT NULL,
    nominee_name      TEXT NOT NULL,
    nominee_relation  TEXT NOT NULL,
    nominee_phone     TEXT NOT NULL,
    guarantor_name    TEXT NOT NULL,
    guarantor_phone   TEXT NOT NULL,
    guarantor_address TEXT NOT NULL,
    bank_name         TEXT NOT NULL,
    account_number    TEXT NOT NULL,
    ifsc              TEXT NOT NULL,
    kyc_status        TEXT NOT NULL DEFAULT 'PENDING' CHECK (kyc_status IN ('PENDING','VERIFIED','REJECTED')),
    created_at        TEXT NOT NULL DEFAULT to_char(now(), 'YYYY-MM-DD HH24:MI:SS')
);

CREATE TABLE IF NOT EXISTS enrollments (
    id          SERIAL PRIMARY KEY,
    member_id   INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    group_id    INTEGER NOT NULL REFERENCES chit_groups(id) ON DELETE RESTRICT,
    ticket_no   INTEGER,
    status      TEXT NOT NULL DEFAULT 'APPLIED' CHECK (status IN ('APPLIED','APPROVED','REJECTED')),
    created_at  TEXT NOT NULL DEFAULT to_char(now(), 'YYYY-MM-DD HH24:MI:SS'),
    UNIQUE (member_id, group_id)
);

CREATE TABLE IF NOT EXISTS payments (
    id            SERIAL PRIMARY KEY,
    enrollment_id INTEGER NOT NULL REFERENCES enrollments(id) ON DELETE CASCADE,
    month_no      INTEGER NOT NULL CHECK (month_no > 0),
    amount        INTEGER NOT NULL CHECK (amount > 0),
    paid_on       TEXT NOT NULL DEFAULT to_char(current_date, 'YYYY-MM-DD'),
    UNIQUE (enrollment_id, month_no)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         SERIAL PRIMARY KEY,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    detail     TEXT,
    ip         TEXT,
    created_at TEXT NOT NULL DEFAULT to_char(now(), 'YYYY-MM-DD HH24:MI:SS')
);

INSERT INTO chit_groups (name, total_value, monthly_contribution, duration_months, member_limit, start_date) VALUES
 ('Lakshmi Chit - 1 Lakh',   100000,  5000, 20, 20, '2026-12-05'),
 ('Annapurna Chit - 5 Lakh', 500000, 25000, 20, 20, '2026-12-15'),
 ('Kaveri Chit - 10 Lakh',  1000000, 25000, 40, 40, '2027-01-05')
ON CONFLICT (name) DO NOTHING;
