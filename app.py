import os
import secrets
import sqlite3
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "db.sqlite")

INTERNAL_MAX = 40
EXTERNAL_MAX = 60
SEMESTERS = range(1, 7)
TEACHER_CODE = os.environ.get("TEACHER_CODE", "KLEBCA-STAFF")

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)


# ---------- Database ----------
def init_db():
    """Delete db.sqlite if it exists, then create it again."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    con = sqlite3.connect(DB_PATH)
    con.executescript("""
        CREATE TABLE users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            role     TEXT NOT NULL CHECK (role IN ('student', 'teacher')),
            login_id TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            name     TEXT NOT NULL,
            email    TEXT,
            phone    TEXT,
            detail   TEXT   -- semester (student) or designation (teacher)
        );
        CREATE TABLE marks (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL REFERENCES users(id),
            teacher_id INTEGER NOT NULL REFERENCES users(id),
            semester   INTEGER NOT NULL,
            subject    TEXT NOT NULL,
            internal   INTEGER NOT NULL,
            external   INTEGER NOT NULL,
            total      INTEGER NOT NULL,
            grade      TEXT NOT NULL,
            UNIQUE (student_id, semester, subject)
        );
    """)
    con.commit()
    con.close()


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_error):
    db = g.pop("db", None)
    if db:
        db.close()


# ---------- Helpers ----------
def grade_for(score):
    for minimum, grade in ((90, "O"), (80, "A+"), (70, "A"), (60, "B+"),
                           (55, "B"), (50, "C"), (40, "P")):
        if score >= minimum:
            return grade
    return "F"


def fetch_marks(student_id=None, semester=None, search=""):
    sql = """SELECT m.*, u.name, u.login_id FROM marks m
             JOIN users u ON u.id = m.student_id WHERE 1=1"""
    args = []
    if student_id:
        sql += " AND m.student_id = ?"
        args.append(student_id)
    if semester:
        sql += " AND m.semester = ?"
        args.append(semester)
    if search:
        sql += " AND (u.name LIKE ? OR u.login_id LIKE ?)"
        args += [f"%{search}%", f"%{search}%"]
    sql += " ORDER BY u.login_id, m.semester, m.subject"
    return get_db().execute(sql, args).fetchall()


def summarise(rows):
    """Total, average and grade for each student in each semester."""
    groups = {}
    for row in rows:
        groups.setdefault((row["student_id"], row["semester"]), []).append(row)

    results = []
    for (_, semester), items in groups.items():
        total = sum(r["total"] for r in items)
        average = total / len(items)
        failed = any(r["grade"] == "F" for r in items)
        results.append({
            "name": items[0]["name"],
            "login_id": items[0]["login_id"],
            "semester": semester,
            "subjects": items,
            "total": total,
            "maximum": len(items) * (INTERNAL_MAX + EXTERNAL_MAX),
            "average": round(average, 2),
            "grade": "F" if failed else grade_for(average),
            "result": "Fail" if failed else "Pass",
        })
    return results


def mean(values):
    return round(sum(values) / len(values), 2)


@app.before_request
def load_user_and_check_csrf():
    g.user = None
    if "uid" in session:
        g.user = get_db().execute(
            "SELECT * FROM users WHERE id = ?", (session["uid"],)).fetchone()
    if request.method == "POST":
        token = session.get("csrf")
        if not token or request.form.get("csrf") != token:
            abort(400, "Invalid form token. Reload the page and try again.")


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.context_processor
def inject_globals():
    return dict(user=g.get("user"), csrf_token=csrf_token, semesters=SEMESTERS,
                internal_max=INTERNAL_MAX, external_max=EXTERNAL_MAX)


def login_required(role=None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not g.user:
                flash("Please log in first.", "warning")
                return redirect(url_for("student_login"))
            if role and g.user["role"] != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


# ---------- Authentication ----------
def register(role):
    if request.method == "POST":
        f = request.form
        login_id = f.get("login_id", "").strip().upper()
        name = f.get("name", "").strip()
        password = f.get("password", "")
        if not login_id or not name or len(password) < 6:
            flash("Fill all required fields. Password needs 6+ characters.", "danger")
        elif role == "teacher" and f.get("code") != TEACHER_CODE:
            flash("Incorrect staff registration code.", "danger")
        else:
            try:
                db = get_db()
                db.execute(
                    """INSERT INTO users
                       (role, login_id, password, name, email, phone, detail)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (role, login_id, generate_password_hash(password), name,
                     f.get("email", "").strip(), f.get("phone", "").strip(),
                     f.get("detail", "").strip()))
                db.commit()
                flash("Registration successful. Please log in.", "success")
                return redirect(url_for(f"{role}_login"))
            except sqlite3.IntegrityError:
                flash("That ID is already registered.", "danger")
    return render_template(f"{role}_register.html", form=request.form)


def login(role):
    if request.method == "POST":
        row = get_db().execute(
            "SELECT * FROM users WHERE login_id = ? AND role = ?",
            (request.form.get("login_id", "").strip().upper(), role)).fetchone()
        if row and check_password_hash(row["password"],
                                       request.form.get("password", "")):
            session.clear()
            session["uid"] = row["id"]
            flash(f"Welcome, {row['name']}!", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid ID or password.", "danger")
    return render_template(f"{role}_login.html")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register/student", methods=["GET", "POST"])
def student_register():
    return register("student")


@app.route("/register/teacher", methods=["GET", "POST"])
def teacher_register():
    return register("teacher")


@app.route("/login/student", methods=["GET", "POST"])
def student_login():
    return login("student")


@app.route("/login/teacher", methods=["GET", "POST"])
def teacher_login():
    return login("teacher")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("index"))


# ---------- Profile ----------
@app.route("/profile", methods=["GET", "POST"])
@login_required()
def profile():
    if request.method == "POST":
        f = request.form
        name = f.get("name", "").strip()
        new_password = f.get("new_password", "")
        password_hash = g.user["password"]
        if not name:
            flash("Name is required.", "danger")
            return redirect(url_for("profile"))
        if new_password:
            if not check_password_hash(password_hash,
                                       f.get("current_password", "")):
                flash("Current password is incorrect.", "danger")
                return redirect(url_for("profile"))
            if len(new_password) < 6:
                flash("New password needs 6+ characters.", "danger")
                return redirect(url_for("profile"))
            password_hash = generate_password_hash(new_password)
        db = get_db()
        db.execute(
            """UPDATE users SET name=?, email=?, phone=?, detail=?, password=?
               WHERE id=?""",
            (name, f.get("email", "").strip(), f.get("phone", "").strip(),
             f.get("detail", "").strip(), password_hash, g.user["id"]))
        db.commit()
        flash("Profile updated.", "success")
        return redirect(url_for("profile"))
    return render_template("profile.html")


# ---------- Marks ----------
@app.route("/marks/add", methods=["GET", "POST"])
@login_required("teacher")
def add_marks():
    db = get_db()
    if request.method == "POST":
        f = request.form
        try:
            student_id = int(f["student_id"])
            semester = int(f["semester"])
            internal = int(f["internal"])
            external = int(f["external"])
            subject = " ".join(f["subject"].split()).upper()
            student = db.execute(
                "SELECT id FROM users WHERE id=? AND role='student'",
                (student_id,)).fetchone()
            if not (student and subject and semester in SEMESTERS
                    and 0 <= internal <= INTERNAL_MAX
                    and 0 <= external <= EXTERNAL_MAX):
                raise ValueError
        except (KeyError, ValueError):
            flash("Please enter valid marks and details.", "danger")
        else:
            total = internal + external
            db.execute(
                """INSERT INTO marks (student_id, teacher_id, semester, subject,
                                      internal, external, total, grade)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT (student_id, semester, subject) DO UPDATE SET
                       teacher_id=excluded.teacher_id,
                       internal=excluded.internal,
                       external=excluded.external,
                       total=excluded.total,
                       grade=excluded.grade""",
                (student_id, g.user["id"], semester, subject,
                 internal, external, total, grade_for(total)))
            db.commit()
            flash(f"Marks saved. Total: {total}, Grade: {grade_for(total)}",
                  "success")
            return redirect(url_for("add_marks"))

    students = db.execute(
        "SELECT * FROM users WHERE role='student' ORDER BY login_id").fetchall()
    form = request.form if request.method == "POST" else request.args
    return render_template("add_marks.html", students=students, form=form)


@app.route("/marks")
@login_required()
def view_marks():
    semester = request.args.get("semester", type=int)
    search = request.args.get("q", "").strip()
    if g.user["role"] == "student":
        rows = fetch_marks(g.user["id"], semester)
    else:
        rows = fetch_marks(semester=semester, search=search)
    return render_template("view_marks.html", results=summarise(rows),
                           semester=semester, q=search)


@app.route("/marks/<int:mark_id>/delete", methods=["POST"])
@login_required("teacher")
def delete_marks(mark_id):
    db = get_db()
    db.execute("DELETE FROM marks WHERE id=?", (mark_id,))
    db.commit()
    flash("Entry deleted.", "info")
    return redirect(url_for("view_marks"))


# ---------- Analytics ----------
@app.route("/dashboard")
@login_required()
def dashboard():
    semester = request.args.get("semester", type=int)
    is_student = g.user["role"] == "student"
    rows = fetch_marks(g.user["id"] if is_student else None, semester)
    results = summarise(rows)

    grades = {k: 0 for k in ("O", "A+", "A", "B+", "B", "C", "P", "F")}
    for r in rows:
        grades[r["grade"]] += 1

    if is_student:
        class_avg = {
            (r["semester"], r["subject"]): round(r["avg"], 2)
            for r in get_db().execute(
                """SELECT semester, subject, AVG(total) AS avg
                   FROM marks GROUP BY semester, subject""")}
        labels = [f"{r['subject']} (S{r['semester']})" for r in rows]
        datasets = [
            {"label": "My total", "data": [r["total"] for r in rows]},
            {"label": "Class average",
             "data": [class_avg[(r["semester"], r["subject"])] for r in rows]},
        ]
        ordered = sorted(results, key=lambda x: x["semester"])
        third = {"title": "Semester-wise average", "type": "line",
                 "labels": [f"Sem {x['semester']}" for x in ordered],
                 "data": [x["average"] for x in ordered]}
    else:
        by_subject = {}
        for r in rows:
            by_subject.setdefault(r["subject"], []).append(r["total"])
        labels = sorted(by_subject)
        datasets = [{"label": "Class average",
                     "data": [mean(by_subject[s]) for s in labels]}]
        by_student = {}
        for r in rows:
            key = f"{r['name']} ({r['login_id']})"
            by_student.setdefault(key, []).append(r["total"])
        top = sorted(((n, mean(v)) for n, v in by_student.items()),
                     key=lambda x: x[1], reverse=True)[:5]
        third = {"title": "Top 5 students (average)", "type": "bar",
                 "labels": [n for n, _ in top], "data": [a for _, a in top]}

    stats = {
        "entries": len(rows),
        "average": mean([r["total"] for r in rows]) if rows else 0,
        "pass_rate": round(100 * sum(r["grade"] != "F" for r in rows)
                           / len(rows), 1) if rows else 0,
    }
    chart = {"labels": labels, "datasets": datasets,
             "grades": grades, "third": third}
    return render_template("dashboard.html", stats=stats, chart=chart,
                           semester=semester)


if __name__ == "__main__":
    init_db()
    app.run(debug=False)