"""Chit Fund Management web application (training / security-testing project)."""
import os
import re
import secrets
import sqlite3
from datetime import date, datetime, timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from werkzeug.middleware.proxy_fix import ProxyFix

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, "chitfund.db")
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
USE_PG = DATABASE_URL.startswith(("postgres://", "postgresql://"))

if USE_PG:
    import psycopg2
    import psycopg2.extras
    DB_INTEGRITY_ERRORS = (sqlite3.IntegrityError, psycopg2.IntegrityError)
else:
    DB_INTEGRITY_ERRORS = (sqlite3.IntegrityError,)

app = Flask(__name__)
# Behind Render's proxy: trust one hop for client IP and https scheme
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
app.config.update(
    SECRET_KEY=os.environ.get(
        "SECRET_KEY", "change-me-in-production-" + secrets.token_hex(8)),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=64 * 1024,
)

STATES = ["Andhra Pradesh", "Karnataka", "Kerala", "Tamil Nadu", "Telangana",
          "Maharashtra", "Gujarat", "Delhi", "Uttar Pradesh", "West Bengal", "Other"]
OCCUPATIONS = ["Salaried", "Self-employed", "Business owner",
               "Farmer", "Professional", "Retired", "Other"]
RELATIONS = ["Spouse", "Father", "Mother", "Son",
             "Daughter", "Brother", "Sister", "Other"]
PURPOSES = ["Business expansion", "Education", "Marriage", "Home construction / repair",
            "Medical expenses", "Savings", "Other"]


# ---------------------------------------------------------------- database
class DB:
    """Thin wrapper so the same code runs on SQLite (local) and Postgres (Render).
    Queries are written with '?' placeholders; they are translated for Postgres."""

    def __init__(self):
        if USE_PG:
            self.conn = psycopg2.connect(DATABASE_URL)
        else:
            self.conn = sqlite3.connect(DATABASE)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA foreign_keys = ON")

    def _cursor(self):
        if USE_PG:
            # DictCursor rows support both row["col"] and row[0], like sqlite3.Row
            return self.conn.cursor(cursor_factory=psycopg2.extras.DictCursor)
        return self.conn.cursor()

    def execute(self, sql, params=()):
        cur = self._cursor()
        cur.execute(sql.replace("?", "%s") if USE_PG else sql, params)
        return cur

    def insert_returning_id(self, sql, params=()):
        """Run an INSERT and return the new row id on either database."""
        if USE_PG:
            cur = self.execute(sql + " RETURNING id", params)
            return cur.fetchone()["id"]
        return self.execute(sql, params).lastrowid

    def commit(self):
        self.conn.commit()

    def rollback(self):
        self.conn.rollback()

    def close(self):
        self.conn.close()


def get_db():
    if "db" not in g:
        g.db = DB()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = DB()
    if USE_PG:
        cur = db._cursor()
        # avoid races between workers
        cur.execute("SELECT pg_advisory_lock(7421)")
        with open(os.path.join(BASE_DIR, "schema_pg.sql")) as f:
            cur.execute(f.read())
    else:
        with open(os.path.join(BASE_DIR, "schema.sql")) as f:
            db.conn.executescript(f.read())
    admin_user = os.environ.get("ADMIN_USER", "admin")
    admin_pass = os.environ.get("ADMIN_PASSWORD", "Admin@12345")
    if not db.execute("SELECT 1 FROM admins WHERE username=?", (admin_user,)).fetchone():
        db.execute("INSERT INTO admins (username, password_hash) VALUES (?, ?)",
                   (admin_user, generate_password_hash(admin_pass)))
    db.commit()  # also releases the advisory lock's transaction
    if USE_PG:
        db.execute("SELECT pg_advisory_unlock(7421)")
        db.commit()
    db.close()


def audit(actor, action, detail=""):
    get_db().execute("INSERT INTO audit_log (actor, action, detail, ip) VALUES (?,?,?,?)",
                     (actor, action, detail, request.remote_addr))
    get_db().commit()


# ---------------------------------------------------------------- security
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token
# Brand name shown everywhere; change here or set the BRAND_NAME environment variable.
app.jinja_env.globals["BRAND"] = os.environ.get(
    "BRAND_NAME", "Sri Mangalam Chit Funds")


@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        if not sent or not secrets.compare_digest(sent, session.get("_csrf", "")):
            abort(400, "Invalid or missing CSRF token")


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'")
    resp.headers["Cache-Control"] = "no-store" if request.path.startswith(
        ("/dashboard", "/admin", "/member")) else "no-cache"
    return resp


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if not session.get("admin"):
            return redirect(url_for("login", next=request.path))
        return view(*a, **kw)
    return wrapped


# ---------------------------------------------------------------- validation
RE_PHONE = re.compile(r"^[6-9]\d{9}$")
RE_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
RE_PAN = re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$")
RE_PIN = re.compile(r"^[1-9]\d{5}$")
RE_IFSC = re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$")
RE_ACCT = re.compile(r"^\d{9,18}$")
RE_NAME = re.compile(r"^[A-Za-z][A-Za-z .'-]{1,79}$")
RE_A4 = re.compile(r"^\d{4}$")


def validate(form, db):
    f = {k: (form.get(k) or "").strip() for k in [
        "full_name", "father_name", "dob", "gender", "marital_status", "phone", "email",
        "address", "city", "state", "pincode", "pan", "aadhaar_last4", "occupation", "employer",
        "monthly_income", "purpose", "nominee_name", "nominee_relation", "nominee_phone",
        "guarantor_name", "guarantor_phone", "guarantor_address", "bank_name", "account_number",
        "ifsc", "group_id"]}
    f["pan"] = f["pan"].upper()
    f["ifsc"] = f["ifsc"].upper()
    e = {}

    for k, label in [("full_name", "Full name"), ("father_name", "Father/Spouse name"),
                     ("nominee_name", "Nominee name"), ("guarantor_name", "Guarantor name")]:
        if not RE_NAME.match(f[k]):
            e[k] = f"{label}: letters, spaces, . ' - only (2-80 chars)."

    try:
        dob = datetime.strptime(f["dob"], "%Y-%m-%d").date()
        age = (date.today() - dob).days // 365.25
        if age < 18:
            e["dob"] = "You must be at least 18 years old."
        elif age > 70:
            e["dob"] = "Maximum age for enrolment is 70."
    except ValueError:
        e["dob"] = "Enter a valid date of birth."

    if f["gender"] not in ("Male", "Female", "Other"):
        e["gender"] = "Select a gender."
    if f["marital_status"] not in ("Single", "Married", "Widowed", "Divorced"):
        e["marital_status"] = "Select marital status."
    for k in ("phone", "nominee_phone", "guarantor_phone"):
        if not RE_PHONE.match(f[k]):
            e[k] = "Enter a valid 10-digit Indian mobile number."
    if f["nominee_phone"] and f["nominee_phone"] == f["phone"]:
        e["nominee_phone"] = "Nominee phone must differ from your own."
    if f["guarantor_phone"] and f["guarantor_phone"] == f["phone"]:
        e["guarantor_phone"] = "Guarantor cannot be you."
    if f["email"] and (not RE_EMAIL.match(f["email"]) or len(f["email"]) > 120):
        e["email"] = "Enter a valid email address."
    for k, label in [("address", "Address"), ("guarantor_address", "Guarantor address")]:
        if not (10 <= len(f[k]) <= 250):
            e[k] = f"{label} must be 10-250 characters."
    if not (2 <= len(f["city"]) <= 60) or not re.match(r"^[A-Za-z .'-]+$", f["city"]):
        e["city"] = "Enter a valid city."
    if f["state"] not in STATES:
        e["state"] = "Select a state."
    if not RE_PIN.match(f["pincode"]):
        e["pincode"] = "Enter a valid 6-digit PIN code."
    if not RE_PAN.match(f["pan"]):
        e["pan"] = "PAN format: ABCDE1234F."
    if not RE_A4.match(f["aadhaar_last4"]):
        e["aadhaar_last4"] = "Enter the last 4 digits of Aadhaar."
    if f["occupation"] not in OCCUPATIONS:
        e["occupation"] = "Select occupation."
    if len(f["employer"]) > 100:
        e["employer"] = "Employer name too long."
    try:
        inc = int(f["monthly_income"])
        if not (5000 <= inc <= 10_000_000):
            raise ValueError
    except ValueError:
        inc = 0
        e["monthly_income"] = "Monthly income must be between 5,000 and 1,00,00,000."
    if f["purpose"] not in PURPOSES:
        e["purpose"] = "Select a purpose."
    if f["nominee_relation"] not in RELATIONS:
        e["nominee_relation"] = "Select relation."
    if not (2 <= len(f["bank_name"]) <= 80):
        e["bank_name"] = "Enter bank name."
    if not RE_ACCT.match(f["account_number"]):
        e["account_number"] = "Account number must be 9-18 digits."
    if not RE_IFSC.match(f["ifsc"]):
        e["ifsc"] = "IFSC format: ABCD0123456."

    group = None
    if f["group_id"].isdigit():
        group = db.execute(
            "SELECT * FROM chit_groups WHERE id=? AND status='OPEN'", (int(f["group_id"]),)).fetchone()
    if not group:
        e["group_id"] = "Select an open chit group."
    elif "monthly_income" not in e and group["monthly_contribution"] > inc * 0.5:
        e["group_id"] = "Monthly contribution exceeds 50% of declared income. Choose a smaller chit."

    if not form.get("consent"):
        e["consent"] = "You must accept the declaration."

    if "phone" not in e and db.execute("SELECT 1 FROM members WHERE phone=?", (f["phone"],)).fetchone():
        e["phone"] = "This mobile number is already registered."
    if f["email"] and "email" not in e and db.execute("SELECT 1 FROM members WHERE email=?", (f["email"].lower(),)).fetchone():
        e["email"] = "This email is already registered."
    if "pan" not in e and db.execute("SELECT 1 FROM members WHERE pan=?", (f["pan"],)).fetchone():
        e["pan"] = "This PAN is already registered."
    return f, e, group


# ---------------------------------------------------------------- public pages
@app.route("/")
def index():
    db = get_db()
    groups = db.execute("""SELECT g.*, (SELECT COUNT(*) FROM enrollments e WHERE e.group_id=g.id) AS filled
                           FROM chit_groups g ORDER BY g.total_value""").fetchall()
    return render_template("index.html", groups=groups)


@app.route("/register", methods=["GET", "POST"])
def register():
    db = get_db()
    groups = db.execute(
        "SELECT * FROM chit_groups WHERE status='OPEN' ORDER BY total_value").fetchall()
    errors, values = {}, {}
    if request.method == "POST":
        values, errors, group = validate(request.form, db)
        if not errors:
            filled = db.execute(
                "SELECT COUNT(*) FROM enrollments WHERE group_id=?", (group["id"],)).fetchone()[0]
            if filled >= group["member_limit"]:
                errors["group_id"] = "This chit group is full."
        if not errors:
            try:
                member_id = db.insert_returning_id("""INSERT INTO members
                    (full_name,father_name,dob,gender,marital_status,phone,email,address,city,state,pincode,
                     pan,aadhaar_last4,occupation,employer,monthly_income,purpose,nominee_name,nominee_relation,
                     nominee_phone,guarantor_name,guarantor_phone,guarantor_address,bank_name,account_number,ifsc)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                                                   (values["full_name"], values["father_name"], values["dob"], values["gender"],
                                                    values["marital_status"], values["phone"], (values["email"].lower(
                                                    ) or None), values["address"],
                                                       values["city"], values["state"], values["pincode"], values["pan"], values["aadhaar_last4"],
                                                       values["occupation"], values["employer"], int(
                                                       values["monthly_income"]), values["purpose"],
                                                       values["nominee_name"], values["nominee_relation"], values["nominee_phone"],
                                                       values["guarantor_name"], values["guarantor_phone"], values["guarantor_address"],
                                                       values["bank_name"], values["account_number"], values["ifsc"]))
                db.execute(
                    "INSERT INTO enrollments (member_id, group_id) VALUES (?,?)", (member_id, group["id"]))
                db.commit()
                audit("public", "REGISTER", f"member_id={member_id}")
                session["last_ref"] = f"SC{member_id:06d}"
                return redirect(url_for("success"))
            except DB_INTEGRITY_ERRORS:
                db.rollback()
                errors["phone"] = "A record with these details already exists."
        flash("Please correct the highlighted fields.", "error")
    return render_template("register.html", groups=groups, errors=errors, v=values,
                           states=STATES, occupations=OCCUPATIONS, relations=RELATIONS, purposes=PURPOSES)


@app.route("/success")
def success():
    ref = session.pop("last_ref", None)
    if not ref:
        return redirect(url_for("index"))
    return render_template("success.html", ref=ref)


# ---------------------------------------------------------------- admin
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        db = get_db()
        u = (request.form.get("username") or "").strip()
        p = request.form.get("password") or ""
        row = db.execute(
            "SELECT * FROM admins WHERE username=?", (u,)).fetchone()
        now = datetime.utcnow()
        if row and row["locked_until"] and datetime.fromisoformat(row["locked_until"]) > now:
            flash("Account temporarily locked. Try again later.", "error")
        elif row and check_password_hash(row["password_hash"], p):
            db.execute(
                "UPDATE admins SET failed_logins=0, locked_until=NULL WHERE id=?", (row["id"],))
            db.commit()
            session.clear()
            session.permanent = True
            session["admin"] = row["username"]
            audit(u, "LOGIN_OK")
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
        else:
            if row:
                fails = row["failed_logins"] + 1
                lock = (now + timedelta(minutes=5)
                        ).isoformat() if fails >= 5 else None
                db.execute("UPDATE admins SET failed_logins=?, locked_until=? WHERE id=?",
                           (0 if lock else fails, lock, row["id"]))
                db.commit()
            audit(u[:50] or "?", "LOGIN_FAIL")
            flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    q = (request.args.get("q") or "").strip()[:60]
    group = request.args.get("group", "")
    status = request.args.get("status", "")
    sql = """SELECT m.id, m.full_name, m.phone, m.city, m.pan, m.kyc_status, m.created_at,
                    g.name AS group_name, e.status AS enr_status
             FROM members m JOIN enrollments e ON e.member_id=m.id JOIN chit_groups g ON g.id=e.group_id
             WHERE 1=1"""
    args = []
    if q:
        sql += " AND (LOWER(m.full_name) LIKE LOWER(?) OR m.phone LIKE ? OR LOWER(m.city) LIKE LOWER(?))"
        args += [f"%{q}%"] * 3
    if group.isdigit():
        sql += " AND g.id=?"
        args.append(int(group))
    if status in ("PENDING", "VERIFIED", "REJECTED"):
        sql += " AND m.kyc_status=?"
        args.append(status)
    sql += " ORDER BY m.id DESC"
    members = db.execute(sql, args).fetchall()
    stats = {
        "members": db.execute("SELECT COUNT(*) FROM members").fetchone()[0],
        "pending": db.execute("SELECT COUNT(*) FROM members WHERE kyc_status='PENDING'").fetchone()[0],
        "verified": db.execute("SELECT COUNT(*) FROM members WHERE kyc_status='VERIFIED'").fetchone()[0],
        "monthly": db.execute("""SELECT COALESCE(SUM(g.monthly_contribution),0) FROM enrollments e
                                 JOIN chit_groups g ON g.id=e.group_id WHERE e.status!='REJECTED'""").fetchone()[0],
    }
    groups = db.execute("""SELECT g.*, (SELECT COUNT(*) FROM enrollments e WHERE e.group_id=g.id) AS filled
                           FROM chit_groups g ORDER BY g.total_value""").fetchall()
    return render_template("dashboard.html", members=members, stats=stats, groups=groups,
                           q=q, sel_group=group, sel_status=status)


@app.route("/member/<int:mid>")
@login_required
def member(mid):
    db = get_db()
    m = db.execute("SELECT * FROM members WHERE id=?", (mid,)).fetchone()
    if not m:
        abort(404)
    enr = db.execute("""SELECT e.*, g.name, g.total_value, g.monthly_contribution FROM enrollments e
                        JOIN chit_groups g ON g.id=e.group_id WHERE e.member_id=?""", (mid,)).fetchall()
    masked = "X" * (len(m["account_number"]) - 4) + m["account_number"][-4:]
    return render_template("member.html", m=m, enr=enr, masked=masked)


@app.route("/member/<int:mid>/kyc", methods=["POST"])
@login_required
def set_kyc(mid):
    status = request.form.get("status")
    if status not in ("VERIFIED", "REJECTED", "PENDING"):
        abort(400)
    db = get_db()
    db.execute("UPDATE members SET kyc_status=? WHERE id=?", (status, mid))
    enr_status = {"VERIFIED": "APPROVED",
                  "REJECTED": "REJECTED", "PENDING": "APPLIED"}[status]
    db.execute("UPDATE enrollments SET status=? WHERE member_id=?",
               (enr_status, mid))
    db.commit()
    audit(session["admin"], "KYC_" + status, f"member_id={mid}")
    flash(f"KYC marked as {status.title()}.", "ok")
    return redirect(url_for("member", mid=mid))


@app.route("/audit")
@login_required
def audit_view():
    rows = get_db().execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
    return render_template("audit.html", rows=rows)


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(413)
def err(e):
    return render_template("error.html", e=e), e.code


# ---------------------------------------------------------------- demo data
DEMO_MEMBERS = [
    # name, father, dob, gender, marital, city, state, pin, occupation, income, purpose, group, kyc
    ("Arjun Reddy", "Venkat Reddy", "1988-03-14", "Male", "Married", "Hyderabad",
     "Telangana", "500081", "Salaried", 85000, "Home construction / repair", 2, "VERIFIED"),
    ("Priya Nair", "Gopalan Nair", "1992-07-21", "Female", "Single", "Kochi",
     "Kerala", "682016", "Professional", 70000, "Education", 1, "VERIFIED"),
    ("Karthik Subramanian", "Subramanian Iyer", "1985-11-02", "Male", "Married", "Chennai",
     "Tamil Nadu", "600042", "Business owner", 150000, "Business expansion", 3, "PENDING"),
    ("Lakshmi Devi", "Ramaiah Naidu", "1979-01-30", "Female", "Widowed", "Vijayawada",
     "Andhra Pradesh", "520010", "Self-employed", 40000, "Marriage", 1, "VERIFIED"),
    ("Mohammed Irfan", "Abdul Rahim", "1990-09-09", "Male", "Married", "Bengaluru",
     "Karnataka", "560034", "Salaried", 62000, "Savings", 1, "PENDING"),
    ("Divya Shetty", "Ramesh Shetty", "1995-05-18", "Female", "Single", "Mangaluru",
     "Karnataka", "575001", "Professional", 55000, "Education", 2, "PENDING"),
    ("Suresh Babu", "Narayana Babu", "1974-12-25", "Male", "Married", "Coimbatore",
     "Tamil Nadu", "641012", "Farmer", 30000, "Medical expenses", 1, "REJECTED"),
    ("Anitha Rao", "Krishna Rao", "1983-04-04", "Female", "Married", "Warangal",
     "Telangana", "506002", "Business owner", 120000, "Business expansion", 3, "VERIFIED"),
    ("Rahul Menon", "Balan Menon", "1998-08-12", "Male", "Single", "Thiruvananthapuram",
     "Kerala", "695004", "Salaried", 52000, "Savings", 2, "PENDING"),
    ("Sangeetha Raman", "Raman Pillai", "1969-06-27", "Female", "Married",
     "Madurai", "Tamil Nadu", "625001", "Retired", 45000, "Marriage", 1, "VERIFIED"),
]


def seed_demo(force=False):
    """Insert 10 fictional sample members. Without force: only if the members table is empty
    (used by SEED_DEMO=1). With force: also adds them next to real members, unless already added.
    All data is made up; emails use example.com."""
    db = DB()
    if db.execute("SELECT 1 FROM members WHERE email=?", ("demo.member1@example.com",)).fetchone() or \
       (not force and db.execute("SELECT COUNT(*) FROM members").fetchone()[0] > 0):
        db.close()
        return False
    letters = "ABCDEFGHIJ"
    for i, (name, father, dob, gen, mar, city, state, pin, occ, inc, purpose, grp, kyc) in enumerate(DEMO_MEMBERS):
        n = i + 1
        mid = db.insert_returning_id(
            """INSERT INTO members (full_name,father_name,dob,gender,marital_status,phone,email,address,city,state,
               pincode,pan,aadhaar_last4,occupation,employer,monthly_income,purpose,nominee_name,nominee_relation,
               nominee_phone,guarantor_name,guarantor_phone,guarantor_address,bank_name,account_number,ifsc,kyc_status)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (name, father, dob, gen, mar, f"98450{n:05d}", f"demo.member{n}@example.com",
             f"{10 + n}, Gandhi Road, Main Area", city, state, pin, f"DEMOP{1000 + n}{letters[i]}",
             f"{2000 + n * 111}", occ, "Demo Employer" if occ == "Salaried" else None, inc, purpose,
             "Demo Nominee", "Spouse", f"97450{n:05d}", "Demo Guarantor", f"96450{n:05d}",
             f"{20 + n}, Temple Street, Main Area", "State Bank of India", f"3000000000{n:04d}",
             "SBIN0001234", kyc))
        enr = {"VERIFIED": "APPROVED",
               "REJECTED": "REJECTED", "PENDING": "APPLIED"}[kyc]
        db.execute(
            "INSERT INTO enrollments (member_id, group_id, status) VALUES (?,?,?)", (mid, grp, enr))
    db.commit()
    db.close()
    return True


init_db()
if os.environ.get("SEED_DEMO", "0") == "1":
    seed_demo()

if __name__ == "__main__":
    app.run(debug=False, port=5000)
