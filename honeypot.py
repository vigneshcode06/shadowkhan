import os
import socket
import threading
import logging

import paramiko

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HOST_KEY_PATH = os.path.join(BASE_DIR, "host.key")

log = logging.getLogger("honeypot")


def ensure_host_key(path=HOST_KEY_PATH):
    if not os.path.exists(path):
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(path)
    return paramiko.RSAKey(filename=path)


class HoneyServer(paramiko.ServerInterface):
    def __init__(self, db, client_ip, credentials=None, owner_id=None):
        self.db = db
        self.client_ip = client_ip
        self.credentials = credentials
        self.owner_id = owner_id
        self.username = None
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        self.username = username
        if self.credentials is not None:
            cred_user, cred_pass = self.credentials
            ok = (username == cred_user and password == cred_pass)
        else:
            ok = self.db.check_credentials(username, password)
        self.db.log_attempt(self.client_ip, username, password, ok, self.owner_id)
        if ok:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_exec_request(self, channel, command):
        try:
            cmd = command.decode("utf-8", errors="replace")
        except Exception:
            cmd = str(command)
        self.db.log_command(self.client_ip, self.username or "?", cmd, self.owner_id)
        return False


def build_fake_fs(user):
    home = f"/home/{user}"
    return {
        "/": ["home", "etc", "var", "tmp"],
        "/home": [user],
        home: ["documents", ".bashrc", "notes.txt"],
        f"{home}/documents": ["report.pdf", "passwords.txt.bak"],
        "/etc": ["hostname", "passwd"],
        "/var": ["log"],
        "/tmp": [],
    }


def handle_client(client_sock, addr, db, host_key, stop_event=None, credentials=None, owner_id=None):
    client_ip = addr[0]
    transport = None
    chan = None
    session_id = None
    try:
        transport = paramiko.Transport(client_sock)
        transport.local_version = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
        transport.add_server_key(host_key)
        server = HoneyServer(db, client_ip, credentials=credentials, owner_id=owner_id)
        try:
            transport.start_server(server=server)
        except (paramiko.SSHException, EOFError, OSError):
            return

        chan = transport.accept(20)
        if chan is None:
            return
        server.event.wait(10)
        if not server.event.is_set():
            return

        username = server.username or "user"
        session_id = db.log_session_start(client_ip, username, owner_id)
        send(chan, "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n")
        cwd = f"/home/{username}"
        hostname = "ubuntu-srv"
        fs = build_fake_fs(username)

        buff = ""
        send(chan, prompt(username, hostname, cwd))
        while True:
            if stop_event and stop_event.is_set():
                send(chan, "\r\nConnection closed by server.\r\n")
                break
            data = recv(chan)
            if data is None:
                break
            if data == "":
                continue
            for ch in data:
                if ch in ("\r", "\n"):
                    send(chan, "\r\n")
                    cmd = buff.strip()
                    buff = ""
                    if cmd:
                        db.log_command(client_ip, username, cmd, owner_id)
                        out, cwd, should_exit = run_fake_command(cmd, cwd, username, hostname, fs)
                        if out:
                            send(chan, out)
                        if should_exit:
                            return
                    send(chan, prompt(username, hostname, cwd))
                elif ch == "\x7f" or ch == "\x08":
                    if buff:
                        buff = buff[:-1]
                        send(chan, "\b \b")
                elif ch == "\x03":
                    buff = ""
                    send(chan, "^C\r\n")
                    send(chan, prompt(username, hostname, cwd))
                elif ch == "\x04":
                    send(chan, "logout\r\n")
                    return
                elif 32 <= ord(ch) < 127:
                    buff += ch
                    send(chan, ch)
    except Exception as e:
        log.debug("client handler error: %s", e)
    finally:
        if session_id is not None:
            try:
                db.log_session_end(session_id)
            except Exception:
                pass
        try:
            if chan:
                chan.close()
        except Exception:
            pass
        try:
            if transport:
                transport.close()
        except Exception:
            pass
        try:
            client_sock.close()
        except Exception:
            pass


def send(chan, text):
    try:
        chan.send(text)
    except Exception:
        pass


def recv(chan, timeout=1.0):
    chan.settimeout(timeout)
    try:
        data = chan.recv(1024)
    except socket.timeout:
        return ""
    except Exception:
        return None
    if not data:
        return None
    try:
        return data.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def prompt(user, host, cwd):
    disp = "~" if cwd == f"/home/{user}" else cwd
    return f"{user}@{host}:{disp}$ "


def run_fake_command(cmd, cwd, user, hostname, fs):
    parts = cmd.strip().split()
    if not parts:
        return "", cwd, False
    name = parts[0]
    args = parts[1:]

    if name in ("exit", "logout", "quit"):
        return "logout\r\n", cwd, True
    if name == "pwd":
        return cwd + "\r\n", cwd, False
    if name == "whoami":
        return user + "\r\n", cwd, False
    if name == "id":
        return f"uid=1000({user}) gid=1000({user}) groups=1000({user}),27(sudo)\r\n", cwd, False
    if name == "hostname":
        return hostname + "\r\n", cwd, False
    if name == "uname":
        if "-a" in args:
            return "Linux ubuntu-srv 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 GNU/Linux\r\n", cwd, False
        return "Linux\r\n", cwd, False
    if name == "ls":
        target = cwd
        show_all = False
        long_fmt = False
        for a in args:
            if a.startswith("-"):
                if "a" in a:
                    show_all = True
                if "l" in a:
                    long_fmt = True
            else:
                target = resolve_path(cwd, a, user)
        entries = fs.get(target)
        if entries is None:
            parent = os.path.dirname(target) or "/"
            base = os.path.basename(target)
            if parent in fs and base in fs[parent]:
                return base + "\r\n", cwd, False
            shown = next((a for a in args if not a.startswith("-")), target)
            return f"ls: cannot access '{shown}': No such file or directory\r\n", cwd, False
        items = list(entries)
        if show_all:
            items = [".", ".."] + items
        if long_fmt:
            lines = [f"total {len(items)}"]
            for it in items:
                if it in (".", "..") or it in fs.get(target, []):
                    # rough fake perms
                    is_dir = (target.rstrip("/") + "/" + it).replace("//", "/") in fs or it in (".", "..")
                    if it not in (".", ".."):
                        full = (target.rstrip("/") + "/" + it).replace("//", "/")
                        is_dir = full in fs
                    if is_dir:
                        lines.append(f"drwxr-xr-x 2 {user} {user} 4096 Jan 10 12:00 {it}")
                    else:
                        lines.append(f"-rw-r--r-- 1 {user} {user}  128 Jan 10 12:00 {it}")
            return "\r\n".join(lines) + "\r\n", cwd, False
        return "  ".join(items) + "\r\n", cwd, False
    if name == "cd":
        dest = args[0] if args else f"/home/{user}"
        target = resolve_path(cwd, dest, user)
        if target in fs:
            return "", target, False
        parent = os.path.dirname(target) or "/"
        base = os.path.basename(target)
        if parent in fs and base in fs[parent]:
            return f"bash: cd: {dest}: Not a directory\r\n", cwd, False
        return f"bash: cd: {dest}: No such file or directory\r\n", cwd, False
    if name == "cat":
        if not args:
            return "", cwd, False
        target = resolve_path(cwd, args[0], user)
        parent = os.path.dirname(target) or "/"
        base = os.path.basename(target)
        if parent in fs and base in fs[parent]:
            contents = {
                "notes.txt": "TODO: rotate credentials\r\nremember to disable root ssh\r\n",
                ".bashrc": "# ~/.bashrc\nexport PATH=$PATH:/usr/local/bin\n",
                "passwords.txt.bak": "admin:admin123\nroot:toor\n",
                "hostname": "ubuntu-srv\n",
                "passwd": "root:x:0:0:root:/root:/bin/bash\n" + f"{user}:x:1000:1000::/home/{user}:/bin/bash\n",
            }
            if base in contents:
                return contents[base], cwd, False
            return f"cat: {args[0]}: Permission denied\r\n", cwd, False
        if target in fs:
            return f"cat: {args[0]}: Is a directory\r\n", cwd, False
        return f"cat: {args[0]}: No such file or directory\r\n", cwd, False
    if name == "echo":
        return " ".join(args) + "\r\n", cwd, False
    if name in ("wget", "curl"):
        return f"{name}: (7) Failed to connect: Network is unreachable\r\n", cwd, False
    if name == "ps":
        return "  PID TTY          TIME CMD\r\n 1337 pts/0    00:00:00 bash\r\n 1399 pts/0    00:00:00 ps\r\n", cwd, False
    if name in ("ifconfig", "ip"):
        return "eth0: inet 10.0.0.5  netmask 255.255.255.0\r\nlo: inet 127.0.0.1\r\n", cwd, False
    if name == "sudo":
        return f"[sudo] password for {user}: \r\nSorry, try again.\r\n", cwd, False
    if name == "history":
        return "    1  ls\n    2  pwd\n    3  exit\r\n", cwd, False
    if name == "clear":
        return "\033[2J\033[H", cwd, False
    return f"{name}: command not found\r\n", cwd, False


def resolve_path(cwd, path, user):
    if path == "~":
        path = f"/home/{user}"
    if path.startswith("~/"):
        path = f"/home/{user}/" + path[2:]
    if not path.startswith("/"):
        path = os.path.join(cwd, path)
    parts = []
    for p in path.split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if parts:
                parts.pop()
            continue
        parts.append(p)
    return "/" + "/".join(parts)


class SSHHoneypot:
    def __init__(self, db, host="127.0.0.1", port=2222, credentials=None, owner_id=None):
        self.db = db
        self.host = host
        self.port = port
        self.credentials = credentials
        self.owner_id = owner_id
        self._stop = threading.Event()
        self._thread = None
        self._sock = None
        self._clients = set()
        self._clients_lock = threading.Lock()
        self.host_key = ensure_host_key()

    @property
    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def start(self):
        if self.running:
            return False, "Honeypot is already running"
        self._stop.clear()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.host, self.port))
            sock.listen(100)
            sock.settimeout(1.0)
            self._sock = sock
        except OSError as e:
            return False, f"Failed to bind {self.host}:{self.port}: {e}"
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        log.info("Honeypot listening on %s:%s", self.host, self.port)
        return True, f"Honeypot listening on {self.host}:{self.port}"

    def stop(self):
        self._stop.set()
        try:
            if self._sock:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(0.5)
                    s.connect((self.host, self.port))
                    s.close()
                except Exception:
                    pass
                self._sock.close()
        except Exception:
            pass

        # Close any active client sockets so existing sessions don't linger.
        with self._clients_lock:
            clients = list(self._clients)
        for c in clients:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                c.close()
            except Exception:
                pass

        if self._thread:
            self._thread.join(timeout=2)
        self._thread = None
        self._sock = None
        log.info("Honeypot stopped")
        return True, "Honeypot stopped"

    def _register(self, sock):
        with self._clients_lock:
            self._clients.add(sock)

    def _unregister(self, sock):
        with self._clients_lock:
            self._clients.discard(sock)

    def _serve(self):
        while not self._stop.is_set():
            try:
                client, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._register(client)
            t = threading.Thread(target=self._handle_client_wrapper, args=(client, addr), daemon=True)
            t.start()

    def _handle_client_wrapper(self, client, addr):
        try:
            handle_client(
                client, addr, self.db, self.host_key, self._stop,
                credentials=self.credentials, owner_id=self.owner_id,
            )
        finally:
            self._unregister(client)
            try:
                client.close()
            except Exception:
                pass


class HoneypotManager:
    """Runs one fake SSH server per fake user, each on its own port."""

    def __init__(self, db, host="127.0.0.1"):
        self.db = db
        self.host = host
        self._hps = {}
        self._lock = threading.Lock()

    def is_running(self, user_id):
        with self._lock:
            hp = self._hps.get(user_id)
            return bool(hp and hp.running)

    def start_user(self, user):
        user_id = user["id"]
        port = user.get("port")
        if not port:
            return False, "This user has no port configured"
        with self._lock:
            existing = self._hps.get(user_id)
            if existing and existing.running:
                return False, "This user's honeypot is already running"
            for uid, other in self._hps.items():
                if uid != user_id and other.running and other.port == port:
                    return False, f"Port {port} is already in use by another user"
            hp = SSHHoneypot(
                self.db,
                host=self.host,
                port=port,
                credentials=(user["username"], user["password"]),
                owner_id=user_id,
            )
            ok, msg = hp.start()
            if ok:
                self._hps[user_id] = hp
            return ok, msg

    def stop_user(self, user_id):
        with self._lock:
            hp = self._hps.pop(user_id, None)
        if not hp:
            return False, "Honeypot is not running"
        return hp.stop()

    def stop_all(self):
        with self._lock:
            hps = list(self._hps.values())
            self._hps = {}
        for hp in hps:
            try:
                hp.stop()
            except Exception:
                pass

    def start_all(self):
        for user in self.db.list_users():
            if user.get("port"):
                self.start_user(user)
