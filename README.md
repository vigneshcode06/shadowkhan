# ShadowKhan - SSH Honeypot (local)

A small local SSH honeypot with a web interface. You can create fake users/passwords in the portal, start the fake SSH server, and capture login attempts + commands.

## Setup

```bash
cd /home/vignesh/codes/shadowkhan
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
. .venv/bin/activate
python app.py
```

Then open `http://127.0.0.1:5000`.

- Add a fake user in **Fake Users**
- Click **Start** on the dashboard (default bind: `127.0.0.1:2222`)
- Test it from another terminal:

```bash
ssh -p 2222 <username>@127.0.0.1
```

## Config (env vars)

- `WEB_HOST` / `WEB_PORT` - web UI bind (default `127.0.0.1:5000`)
- `HP_HOST` / `HP_PORT` - honeypot bind (default `127.0.0.1:2222`)
- `AUTO_START=1` - start honeypot automatically with the web app
- `SECRET_KEY` - Flask session secret

## Notes

- Local-only by default. Binding to `0.0.0.0` exposes it to your network.
- The "shell" is fake and does not execute real commands.
- Data is stored in `honeypot.db` (SQLite) in this folder.
