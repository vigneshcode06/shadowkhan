import os
import logging
from flask import Flask, render_template, request, redirect, url_for, flash, abort

from db import DB
from honeypot import HoneypotManager

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s %(name)s: %(message)s")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "shadowkhan-dev-secret")

DB_PATH = os.environ.get("HONEYPOT_DB", os.path.join(BASE_DIR, "honeypot.db"))
db = DB(DB_PATH)

HP_HOST = os.environ.get("HP_HOST", "127.0.0.1")
manager = HoneypotManager(db, host=HP_HOST)


def fmt_duration(seconds):
    try:
        seconds = int(seconds or 0)
    except (TypeError, ValueError):
        seconds = 0
    if seconds < 60:
        return f"{seconds}s"
    minutes, s = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {s}s"
    hours, m = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {m}m"
    days, h = divmod(hours, 24)
    return f"{days}d {h}h"


app.jinja_env.filters["duration"] = fmt_duration


def running_count():
    return sum(1 for u in db.list_users() if manager.is_running(u["id"]))


@app.context_processor
def inject_globals():
    return {"hp_host": HP_HOST, "nav_running": running_count()}


@app.route("/")
def index():
    return redirect(url_for("users"))


@app.route("/users", methods=["GET", "POST"])
def users():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        port = request.form.get("port", "")
        ok, msg = db.add_user(username, password, port)
        flash(msg, "success" if ok else "error")
        return redirect(url_for("users"))
    rows = db.list_users_with_stats()
    for u in rows:
        u["running"] = manager.is_running(u["id"])
    return render_template("users.html", users=rows)


@app.route("/users/<int:user_id>")
def user_detail(user_id):
    user = db.get_user(user_id)
    if not user:
        abort(404)
    return render_template(
        "user_detail.html",
        user=user,
        running=manager.is_running(user_id),
        summary=db.user_summary(user_id),
        attempts=db.list_attempts_for_user(user_id, limit=100),
        commands=db.list_commands_for_user(user_id, limit=100),
    )


@app.route("/users/<int:user_id>/start", methods=["POST"])
def start_user(user_id):
    user = db.get_user(user_id)
    if not user:
        abort(404)
    ok, msg = manager.start_user(user)
    flash(msg, "success" if ok else "error")
    return redirect(request.referrer or url_for("user_detail", user_id=user_id))


@app.route("/users/<int:user_id>/port", methods=["POST"])
def set_user_port(user_id):
    user = db.get_user(user_id)
    if not user:
        abort(404)
    if manager.is_running(user_id):
        manager.stop_user(user_id)
    ok, msg = db.set_user_port(user_id, request.form.get("port", ""))
    flash(msg, "success" if ok else "error")
    return redirect(request.referrer or url_for("users"))


@app.route("/users/<int:user_id>/stop", methods=["POST"])
def stop_user(user_id):
    ok, msg = manager.stop_user(user_id)
    flash(msg, "success" if ok else "error")
    return redirect(request.referrer or url_for("user_detail", user_id=user_id))


@app.route("/users/<int:user_id>/delete", methods=["POST"])
def delete_user(user_id):
    manager.stop_user(user_id)
    db.delete_user(user_id)
    flash("User deleted", "success")
    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/logs/clear", methods=["POST"])
def clear_user_logs(user_id):
    db.clear_user_logs(user_id)
    flash("Logs cleared for this user", "success")
    return redirect(url_for("user_detail", user_id=user_id))


@app.route("/logs")
def logs():
    tab = request.args.get("tab", "attempts")
    return render_template(
        "logs.html",
        tab=tab,
        attempts=db.list_attempts(limit=300),
        commands=db.list_commands(limit=300),
        sessions=db.list_sessions(limit=300),
    )


@app.route("/logs/clear", methods=["POST"])
def clear_logs():
    db.clear_logs()
    flash("All logs cleared", "success")
    return redirect(url_for("logs"))


if __name__ == "__main__":
    if os.environ.get("AUTO_START", "0") == "1":
        manager.start_all()
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    try:
        app.run(host=os.environ.get("WEB_HOST", "127.0.0.1"), port=int(os.environ.get("WEB_PORT", "5000")), debug=debug)
    finally:
        manager.stop_all()
