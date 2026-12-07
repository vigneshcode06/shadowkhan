# ShadowKhan - SSH Honeypot (local)

A small local SSH honeypot with a web interface. Create fake users (username, password, port), start/stop each one, and view per-user activity.

## Setup

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
. .venv/bin/activate
python app.py
```

Open `http://127.0.0.1:5000`.

1. On **Fake Users**, create a user with a username, password and port.
2. Click **Start** on that user to launch its honeypot.
3. Test it: `ssh -p <port> <username>@127.0.0.1`.
4. Click the username to open its detail page: attempts, successes, unique IPs,
   sessions with duration, and every shell command typed.

Each fake user runs its own listener on its own port and only accepts that
user's credentials.

## Config (env vars)

- `WEB_HOST` / `WEB_PORT` - web UI bind (default `127.0.0.1:5000`)
- `HP_HOST` - address the fake SSH servers bind to (default `127.0.0.1`)
- `AUTO_START=1` - start every configured fake user with the web app
- `HONEYPOT_DB` - sqlite path (default `honeypot.db`)
- `SECRET_KEY` - Flask session secret

## Notes

- Local-only by default. Use `HP_HOST=0.0.0.0` to expose it on your network.
- The "shell" is fake and does not execute real commands.
- Data lives in `honeypot.db` (SQLite); the SSH host key is `host.key`. Both are gitignored.
