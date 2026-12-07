import os
import logging
from flask import Flask, render_template, request, redirect, url_for, flash

from db import DB
from honeypot import SSHHoneypot

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s %(name)s: %(message)s")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "shadowkhan-dev-secret")

DB_PATH = os.environ.get("HONEYPOT_DB", os.path.join(BASE_DIR, "honeypot.db"))
db = DB(DB_PATH)

HP_HOST = os.environ.get("HP_HOST", "127.0.0.1")
HP_PORT = int(os.environ.get("HP_PORT", "2222"))
hp = SSHHoneypot(db, host=HP_HOST, port=HP_PORT)


@app.context_processor
def inject_globals():
    return {"hp_running": hp.running, "hp_host": hp.host, "hp_port": hp.port}


@app.route("/")
def index():
    stats = db.stats()
    attempts = db.list_attempts(limit=20)
    return render_template("index.html", stats=stats, attempts=attempts)


@app.route("/users", methods=["GET", "POST"])
def users():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        ok, msg = db.add_user(username, password)
        flash(msg, "success" if ok else "error")
        return redirect(url_for("users"))
    return render_template("users.html", users=db.list_users())


@app.route("/users/delete/<int:user_id>", methods=["POST"])
def delete_user(user_id):
    db.delete_user(user_id)
    flash("User deleted", "success")
    return redirect(url_for("users"))


@app.route("/logs")
def logs():
    tab = request.args.get("tab", "attempts")
    attempts = db.list_attempts(limit=300)
    commands = db.list_commands(limit=300)
    sessions = db.list_sessions(limit=300)
    return render_template("logs.html", tab=tab, attempts=attempts, commands=commands, sessions=sessions)


@app.route("/logs/clear", methods=["POST"])
def clear_logs():
    db.clear_logs()
    flash("Logs cleared", "success")
    return redirect(url_for("logs"))


@app.route("/honeypot/start", methods=["POST"])
def start_honeypot():
    host = request.form.get("host", HP_HOST).strip() or "127.0.0.1"
    port_raw = request.form.get("port", str(HP_PORT)).strip()
    try:
        port = int(port_raw)
        if not (1 <= port <= 65535):
            raise ValueError
    except ValueError:
        flash("Invalid port", "error")
        return redirect(request.referrer or url_for("index"))

    # If config changed while running, restart
    if hp.running and (hp.host != host or hp.port != port):
        hp.stop()
    hp.host = host
    hp.port = port
    ok, msg = hp.start()
    flash(msg, "success" if ok else "error")
    return redirect(request.referrer or url_for("index"))


@app.route("/honeypot/stop", methods=["POST"])
def stop_honeypot():
    ok, msg = hp.stop()
    flash(msg, "success" if ok else "error")
    return redirect(request.referrer or url_for("index"))


if __name__ == "__main__":
    # Auto-start honeypot if AUTO_START=1
    if os.environ.get("AUTO_START", "0") == "1":
        hp.start()
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host=os.environ.get("WEB_HOST", "127.0.0.1"), port=int(os.environ.get("WEB_PORT", "5000")), debug=debug)
