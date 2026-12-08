# ShadowKhan

ShadowKhan is a local SSH honeypot with a web dashboard. It lets you create fake SSH users, run a honeypot listener per user on a chosen port, and monitor attacker activity from the browser.

## Features

- Create fake SSH users with a username, password, and port
- Run one SSH honeypot listener per fake user
- Capture login attempts (IP, username, password, success/failure)
- Record shell sessions and commands entered by attackers
- View per-user stats and global logs from a web interface
- Fake interactive shell with common commands (ls, cd, cat, pwd, whoami, etc.)

## Requirements

- Python 3.10+
- pip

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
source .venv/bin/activate
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

## Usage

1. Go to the Fake Users page and create a user with a username, password, and port.
2. Click Start to launch the honeypot for that user.
3. Connect to it from another terminal:

```bash
ssh -p <port> <username>@127.0.0.1
```

4. Open the user detail page to view attempts, sessions, and captured commands.

Each fake user listens on its own port and accepts only the configured credentials.

## Configuration

The application can be configured with environment variables:

- `WEB_HOST` - Web dashboard host (default: `127.0.0.1`)
- `WEB_PORT` - Web dashboard port (default: `5000`)
- `HP_HOST` - Honeypot bind address (default: `127.0.0.1`)
- `AUTO_START=1` - Start all configured honeypots on app launch
- `HONEYPOT_DB` - SQLite database path (default: `honeypot.db`)
- `SECRET_KEY` - Flask session secret key
- `FLASK_DEBUG=1` - Enable Flask debug mode

## Project Structure

- `app.py` - Flask web application and routes
- `honeypot.py` - SSH honeypot server and fake shell handling
- `db.py` - SQLite storage and logging
- `templates/` - HTML templates for the dashboard
- `static/` - Static assets

## Notes

- By default, the web app and honeypot listeners bind to `127.0.0.1` (local only).
- To expose the honeypot on your network, set `HP_HOST=0.0.0.0`. Only do this on systems you own and control.
- The honeypot provides a simulated shell and does not execute real commands on the host.
- Activity is stored in `honeypot.db` (SQLite). The generated SSH host key is stored in `host.key`. Both are ignored by git.
