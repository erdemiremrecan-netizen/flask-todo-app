import os
import uuid
from datetime import date, datetime, timedelta

from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from flask_migrate import Migrate
from sqlalchemy import case

# Optional email provider (Resend)
try:
    import resend  # pip install resend
except Exception:
    resend = None

# ---------------- APP & DB CONFIG ----------------

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "secret123")

# ✅ Render Postgres: DATABASE_URL kullan
db_url = os.environ.get("DATABASE_URL", "").strip()
print("DATABASE_URL from ENV:", db_url)  # Render Logs'ta görmek için (istersen sonra kaldır)

if not db_url:
    raise RuntimeError(
        "DATABASE_URL environment variable is missing. "
        "Render → Web Service → Environment Variables kısmına DATABASE_URL ekle."
    )

# SQLAlchemy bazı ortamlarda postgres:// ile sorun çıkarabiliyor → postgresql:// yap
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)

app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)
migrate = Migrate(app, db)

login_manager = LoginManager(app)
login_manager.login_view = "login"

# ---------------- MODELS ----------------

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

class Task(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    priority_rank = db.Column(db.Integer, nullable=False, default=2)  # 1=High,2=Medium,3=Low
    due_date = db.Column(db.Date, nullable=True)
    status = db.Column(db.String(50), default="pending")  # pending / completed
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)

# ✅ İlk açılışta tabloları oluştur (en kolay yöntem)
with app.app_context():
    db.create_all()

# ---------------- LOGIN LOADER ----------------

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

# ---------------- PASSWORD RESET (RAM TOKENS) ----------------
# Not: Restart olursa tokenlar silinir.

reset_tokens = {}  # {token: {"user_id": int, "expires": datetime}}

def send_reset_email(to_email: str, reset_link: str) -> bool:
    """
    Resend ile mail gönderir.
    RESEND_API_KEY yoksa veya resend paketi yoksa False döner.
    """
    api_key = os.environ.get("RESEND_API_KEY")
    from_email = os.environ.get("FROM_EMAIL", "Todo App <onboarding@resend.dev>")

    if not resend or not api_key:
        return False

    try:
        resend.api_key = api_key
        resend.Emails.send({
            "from": from_email,
            "to": [to_email],
            "subject": "Reset your password",
            "html": f"""
                <p>Hi,</p>
                <p>Click the link below to reset your password (valid for 1 hour):</p>
                <p><a href="{reset_link}">{reset_link}</a></p>
                <p>If you didn't request this, you can ignore this email.</p>
            """
        })
        return True
    except Exception as e:
        print("Email send failed:", e)
        return False


@app.route("/forgot_pass", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        user = User.query.filter_by(email=email).first()

        reset_link = ""  # ✅ UnboundLocalError fix

        flash("If the email exists, a reset link has been generated.", "info")

        if user:
            token = str(uuid.uuid4())
            reset_tokens[token] = {"user_id": user.id, "expires": datetime.utcnow() + timedelta(hours=1)}

            reset_link = url_for("reset_password", token=token, _external=True)

            sent = send_reset_email(email, reset_link)
            if sent:
                flash("Reset link sent to your email.", "success")
            else:
                # Email servis yoksa kullanıcı yine ilerleyebilsin
                flash(f"Email not configured. Reset link: {reset_link}", "info")

        return redirect(url_for("forgot_password"))

    return render_template("forgot_pass.html")


@app.route("/reset_pass/<token>", methods=["GET", "POST"])
def reset_password(token):
    data = reset_tokens.get(token)
    if not data:
        return "Invalid or expired token", 400

    if datetime.utcnow() > data["expires"]:
        reset_tokens.pop(token, None)
        return "Token expired. Please request a new reset link.", 400

    if request.method == "POST":
        new_password = request.form.get("password") or ""
        new_password2 = request.form.get("password2") or ""

        if len(new_password) < 6:
            flash("Password must be at least 6 characters.", "error")
            return redirect(url_for("reset_password", token=token))

        if new_password != new_password2:
            flash("Passwords do not match.", "error")
            return redirect(url_for("reset_password", token=token))

        user = db.session.get(User, data["user_id"])
        if not user:
            reset_tokens.pop(token, None)
            return "User not found", 404

        user.password = generate_password_hash(new_password)
        db.session.commit()
        reset_tokens.pop(token, None)

        flash("Password updated. You can log in now.", "success")
        return redirect(url_for("login"))

    return render_template("reset_pass.html", token=token)

# ---------------- AUTH ROUTES ----------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        username = (request.form.get("username") or "").strip().lower()
        password = request.form.get("password") or ""

        if not email or not username or not password:
            flash("All fields are required.", "error")
            return redirect(url_for("register"))

        if User.query.filter((User.username == username) | (User.email == email)).first():
            flash("Username or email already exists.", "error")
            return redirect(url_for("register"))

        user = User(username=username, email=email, password=generate_password_hash(password))
        db.session.add(user)
        db.session.commit()

        flash("Account created. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username_or_email = (request.form.get("username") or "").strip().lower()
        password = request.form.get("password") or ""

        user = User.query.filter((User.username == username_or_email) | (User.email == username_or_email)).first()
        if not user or not check_password_hash(user.password, password):
            flash("Invalid credentials.", "error")
            return redirect(url_for("login"))

        login_user(user)
        return redirect(url_for("index"))

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

# ---------------- TASK LIST (HOME) ----------------

@app.route("/")
@app.route("/tasks")
@login_required
def index():
    range_param = (request.args.get("range") or "all").strip().lower()
    if range_param.startswith("this"):
        range_param = range_param.replace("this", "")

    if range_param not in ("all", "today", "week", "month", "completed"):
        range_param = "all"

    today = date.today()

    if range_param == "completed":
        query = Task.query.filter_by(user_id=current_user.id, status="completed")
    else:
        query = Task.query.filter_by(user_id=current_user.id, status="pending")

        if range_param == "today":
            query = query.filter(Task.due_date == today)
        elif range_param == "week":
            start = today - timedelta(days=today.weekday())
            end = start + timedelta(days=6)
            query = query.filter(Task.due_date.between(start, end))
        elif range_param == "month":
            start = today.replace(day=1)
            end = (start + timedelta(days=32)).replace(day=1) - timedelta(days=1)
            query = query.filter(Task.due_date.between(start, end))

    # ✅ Sorting:
    # 1) due_date olanlar önce
    # 2) en yakın due_date önce
    # 3) aynı günse priority (High->Low)
    tasks = query.order_by(
        case((Task.due_date.is_(None), 1), else_=0),
        Task.due_date.asc(),
        Task.priority_rank.asc()
    ).all()

    return render_template("index.html", tasks=tasks, range_filter=range_param)

# ---------------- STEP FLOW: ADD TASK ----------------

@app.route("/add/step1", methods=["GET", "POST"])
@login_required
def add_step1():
    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        if not title:
            flash("Task title cannot be empty.", "error")
            return redirect(url_for("add_step1"))
        session["title"] = title
        return redirect(url_for("add_step2"))
    return render_template("step1.html")


@app.route("/add/step2", methods=["GET", "POST"])
@login_required
def add_step2():
    if request.method == "POST":
        prio = request.form.get("priority") or "Medium"
        rank_map = {"High": 1, "Medium": 2, "Low": 3}
        session["priority_rank"] = rank_map.get(prio, 2)
        return redirect(url_for("add_step3"))
    return render_template("step2.html")


@app.route("/add/step3", methods=["GET", "POST"])
@login_required
def add_step3():
    if request.method == "POST":
        due_str = (request.form.get("due_date") or "").strip()
        due_date = None
        if due_str:
            try:
                due_date = datetime.strptime(due_str, "%Y-%m-%d").date()
            except ValueError:
                due_date = None

        task = Task(
            title=session.get("title", ""),
            priority_rank=session.get("priority_rank", 2),
            due_date=due_date,
            status="pending",
            user_id=current_user.id
        )
        db.session.add(task)
        db.session.commit()

        session.pop("title", None)
        session.pop("priority_rank", None)

        flash("Task added.", "success")
        return redirect(url_for("index"))

    return render_template("step3.html")

# ---------------- TOGGLE / DELETE ----------------

@app.route("/toggle/<int:task_id>")
@login_required
def toggle_task(task_id):
    task = Task.query.filter_by(id=task_id, user_id=current_user.id).first_or_404()
    task.status = "pending" if task.status == "completed" else "completed"
    db.session.commit()
    return redirect(request.referrer or url_for("index"))


@app.route("/delete/<int:task_id>")
@login_required
def delete_task(task_id):
    task = Task.query.filter_by(id=task_id, user_id=current_user.id).first_or_404()
    db.session.delete(task)
    db.session.commit()
    flash("Task deleted.", "info")
    return redirect(request.referrer or url_for("index"))

# ---------------- RUN ----------------

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
