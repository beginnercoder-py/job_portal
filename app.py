"""Job portal: students apply, recruiters post, admin manages."""
import io
import os
import re
import secrets
from datetime import datetime, timezone
from functools import wraps

from bson import ObjectId
from bson.errors import InvalidId
from dotenv import load_dotenv
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()
MAX_RESUME = 2 * 1024 * 1024  # 2 MB


def oid(value):
    try:
        return ObjectId(value)
    except (InvalidId, TypeError):
        abort(404)


def create_app(db=None):
    app = Flask(__name__)
    app.secret_key = os.getenv("SECRET_KEY") or secrets.token_hex(32)
    app.config.update(MAX_CONTENT_LENGTH=MAX_RESUME + 100_000,
                      SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=os.getenv("SESSION_COOKIE_SECURE") == "1")
    if db is None:
        db = MongoClient(os.getenv("MONGO_URI", "mongodb://localhost:27017/"))["job_portal"]
    users, jobs, applications = db["users"], db["jobs"], db["applications"]
    users.create_index("email", unique=True)
    applications.create_index([("job_id", 1), ("student_id", 1)], unique=True)

    # The admin account comes from .env, never from the register page
    admin = os.getenv("ADMIN_EMAIL", "").lower()
    if admin and os.getenv("ADMIN_PASSWORD") and not users.find_one({"email": admin}):
        users.insert_one({"name": "Admin", "email": admin, "role": "admin",
                          "password_hash": generate_password_hash(os.getenv("ADMIN_PASSWORD"))})

    def csrf_token():
        session.setdefault("csrf", secrets.token_hex(16))
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def load_user():
        g.user = None
        if "user_id" in session:
            g.user = users.find_one({"_id": ObjectId(session["user_id"])})
        if request.method == "POST" and request.form.get("csrf") != session.get("csrf", ""):
            abort(400, "Form expired. Refresh the page and try again.")

    def role_required(*roles):
        def decorator(view):
            @wraps(view)
            def wrapped(*args, **kwargs):
                if not g.user:
                    flash("Please log in first.")
                    return redirect(url_for("login"))
                if g.user["role"] not in roles:
                    abort(403)
                return view(*args, **kwargs)
            return wrapped
        return decorator

    @app.get("/")
    def home():
        q = request.args.get("q", "").strip()[:60]
        kind = request.args.get("type", "")
        query = {}
        if q:
            match = {"$regex": re.escape(q), "$options": "i"}
            query["$or"] = [{f: match} for f in ("title", "company", "location")]
        if kind:
            query["type"] = kind
        return render_template("jobs.html", jobs=list(jobs.find(query).sort("_id", -1)), q=q, kind=kind)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            name = request.form.get("name", "").strip()[:60]
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            role = request.form.get("role")
            if (not name or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
                    or len(password) < 8 or role not in ("student", "recruiter")):
                flash("Enter your name, a valid email and a password of 8+ characters.")
            else:
                try:
                    users.insert_one({"name": name, "email": email, "role": role,
                                      "password_hash": generate_password_hash(password),
                                      "created_at": datetime.now(timezone.utc)})
                    flash("Account created. Please log in.")
                    return redirect(url_for("login"))
                except DuplicateKeyError:
                    flash("That email is already registered.")
        return render_template("auth.html", register=True)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            user = users.find_one({"email": request.form.get("email", "").strip().lower()})
            if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
                session.clear()
                session["user_id"] = str(user["_id"])
                return redirect(url_for("dashboard"))
            flash("Invalid email or password.")
        return render_template("auth.html", register=False)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("home"))

    @app.get("/dashboard")
    @role_required("student", "recruiter", "admin")
    def dashboard():
        role, me = g.user["role"], str(g.user["_id"])
        data = {}
        if role == "student":
            data["applications"] = list(applications.find({"student_id": me}))
        elif role == "recruiter":
            data["jobs"] = list(jobs.find({"recruiter_id": me}))
            ids = [str(j["_id"]) for j in data["jobs"]]
            data["applications"] = list(applications.find({"job_id": {"$in": ids}}))
        else:
            data = {"users": list(users.find({})), "jobs": list(jobs.find({})),
                    "applications": list(applications.find({}))}
        return render_template("dashboard.html", **data)

    @app.post("/jobs/new")
    @role_required("recruiter")
    def post_job():
        job = {f: request.form.get(f, "").strip()[:100]
               for f in ("title", "company", "location", "salary", "type")}
        job["description"] = request.form.get("description", "").strip()[:2000]
        if all(job.values()):
            jobs.insert_one({**job, "recruiter_id": str(g.user["_id"])})
            flash("Job posted.")
        else:
            flash("Please fill in every job field.")
        return redirect(url_for("dashboard"))

    @app.post("/resume")
    @role_required("student")
    def upload_resume():
        file = request.files.get("resume")
        content = file.read() if file else b""
        if not content.startswith(b"%PDF-") or len(content) > MAX_RESUME:
            flash("Upload a PDF file up to 2 MB.")
        else:
            users.update_one({"_id": g.user["_id"]}, {"$set": {"resume": content}})
            flash("Resume uploaded.")
        return redirect(url_for("dashboard"))

    @app.post("/jobs/<job_id>/apply")
    @role_required("student")
    def apply(job_id):
        job = jobs.find_one({"_id": oid(job_id)}) or abort(404)
        if not g.user.get("resume"):
            flash("Upload your resume before applying.")
            return redirect(url_for("dashboard"))
        try:
            applications.insert_one({
                "job_id": job_id, "job_title": job["title"], "company": job["company"],
                "student_id": str(g.user["_id"]), "student_name": g.user["name"],
                "email": g.user["email"], "resume": g.user["resume"], "status": "Applied"})
            flash("Application sent.")
        except DuplicateKeyError:
            flash("You have already applied for this job.")
        return redirect(url_for("dashboard"))

    def owned_application(app_id):
        """An application on one of this recruiter's jobs."""
        item = applications.find_one({"_id": oid(app_id)}) or abort(404)
        job = jobs.find_one({"_id": oid(item["job_id"])})
        if not job or job["recruiter_id"] != str(g.user["_id"]):
            abort(403)
        return item

    @app.get("/applications/<app_id>/resume")
    @role_required("recruiter")
    def resume(app_id):
        item = owned_application(app_id)
        return send_file(io.BytesIO(item["resume"]), mimetype="application/pdf",
                         as_attachment=True, download_name="resume.pdf")

    @app.post("/applications/<app_id>/status")
    @role_required("recruiter")
    def set_status(app_id):
        owned_application(app_id)
        status = request.form.get("status")
        if status in ("Shortlisted", "Rejected"):
            applications.update_one({"_id": oid(app_id)}, {"$set": {"status": status}})
        return redirect(url_for("dashboard"))

    @app.post("/admin/delete/<kind>/<item_id>")
    @role_required("admin")
    def delete(kind, item_id):
        if kind == "job":
            jobs.delete_one({"_id": oid(item_id)})
            applications.delete_many({"job_id": item_id})
        elif kind == "user" and item_id != str(g.user["_id"]):
            for job in list(jobs.find({"recruiter_id": item_id})):
                applications.delete_many({"job_id": str(job["_id"])})
            jobs.delete_many({"recruiter_id": item_id})
            applications.delete_many({"student_id": item_id})
            users.delete_one({"_id": oid(item_id)})
        return redirect(url_for("dashboard"))

    return app


if __name__ == "__main__":
    create_app().run(debug=os.getenv("FLASK_DEBUG") == "1")