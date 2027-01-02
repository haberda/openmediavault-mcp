"""The settings, the shared folders, and the processes that use them. Root only."""
import glob
import hashlib
import hmac
import json
import os
import pwd
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

from . import files

CONFIG = "/etc/openmediavault/config.xml"
STATE = "/var/lib/openmediavault-mcp"
LOG = "/var/log/openmediavault-mcp/activity.log"
TOOL = "/usr/sbin/omv-mcp"
LEVELS = {"names": 1, "read": 2, "organize": 3, "delete": 4}
Refused = files.Refused


class Config:
    """What is set in the web interface. Anything not understood counts as off."""

    def __init__(self, path=None):
        root = ET.parse(path or CONFIG).getroot()
        node = root.find("services/mcp")

        def text(parent, key, default=""):
            return (parent.findtext(key) if parent is not None else None) or default

        settings = node.find("settings") if node is not None else None
        self.enable = text(settings, "enable") == "1"
        self.user = text(settings, "username")
        self.allowhttp = text(settings, "allowhttp") == "1"
        self.tailscale = text(settings, "tailscale") == "1"
        self.logs = text(settings, "logs") == "1"
        days = text(settings, "trashdays")
        # Days that deleted files stay in the trash; 0 deletes them at once.
        self.trashdays = int(days) if days.isdigit() else 30
        mounts = {text(m, "uuid"): text(m, "dir") for m in root.iterfind("system/fstab/mntent")}
        shares = {}
        for s in root.iterfind("system/shares/sharedfolder"):
            mount = mounts.get(text(s, "mntentref"))
            if mount:
                shares[text(s, "uuid")] = {
                    "name": text(s, "name"), "mount": mount,
                    "path": os.path.normpath(os.path.join(mount, text(s, "reldirpath").strip("/")))}
        self.folders = {}
        levels = {}
        for f in node.iterfind("folders/folder") if node is not None else ():
            ref, level = text(f, "sharedfolderref"), text(f, "level")
            if ref in shares and level in LEVELS:
                levels[ref] = LEVELS[level]
                self.folders[shares[ref]["name"]] = dict(
                    shares[ref], ref=ref, level=level, auto=text(f, "auto") == "1")
        self.shares, self.levels = shares, levels
        self.tokens = []
        for t in node.iterfind("tokens/token") if node is not None else ():
            self.tokens.append({"uuid": text(t, "uuid"), "name": text(t, "name"), "hash": text(t, "hash"),
                                "files": text(t, "files") == "1", "status": text(t, "status") == "1",
                                "expires": text(t, "expires")})

    def token(self, key):
        digest = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()
        found = None
        for t in self.tokens:
            if t["hash"] and hmac.compare_digest(t["hash"], digest):
                found = t
        if found and found["expires"] and time.strftime("%Y-%m-%d") > found["expires"]:
            return None
        return found

    def account(self):
        """The ordinary user the file tools run as."""
        if not self.user:
            raise Refused("No user for the file tools is chosen yet. This is set on the NAS under "
                          "Services > MCP Server > Settings.")
        try:
            user = pwd.getpwnam(self.user)
        except KeyError:
            raise Refused("The user '%s' chosen for the file tools does not exist any more." % self.user)
        if user.pw_uid < 1000:
            raise Refused("The file tools only run as an ordinary user, not as '%s'." % self.user)
        return user

    def usable(self, level):
        """The shared folders with at least this level, for files.Tree."""
        out = {}
        for name, f in self.folders.items():
            if LEVELS[f["level"]] < LEVELS[level]:
                continue
            # If the disk is missing its folder is on the system disk.
            if f["mount"] != "/" and not os.path.ismount(f["mount"]):
                continue
            root = os.path.realpath(f["path"])
            nested, blocked = [], []
            for ref, other in self.shares.items():
                path = os.path.realpath(other["path"])
                if ref != f["ref"] and path.startswith(root.rstrip("/") + "/"):
                    rel = os.path.relpath(path, root).split("/")
                    nested.append(rel)
                    if self.levels.get(ref, 0) < LEVELS[level]:
                        blocked.append(rel)
            out[name] = {"root": root, "nested": nested, "blocked": blocked}
        return out


_cache = {}


def config():
    """The settings, read again when the file has changed."""
    st = os.stat(CONFIG)
    stamp = (st.st_mtime_ns, st.st_ino, st.st_size)
    if _cache.get("stamp") != stamp:
        _cache.update(config=Config(), stamp=stamp)
    return _cache["config"]


def worker(user, quiet=False):
    """Start the file tools with the rights of this user and no others. Quiet
    means that everybody else may use the disks and the processor first."""
    kwargs = {}
    if os.geteuid() == 0:
        kwargs = {"user": user.pw_uid, "group": user.pw_gid,
                  "extra_groups": os.getgrouplist(user.pw_name, user.pw_gid)}
    first = ["ionice", "-c", "3", "nice", "-n", "19"] if quiet else []
    return subprocess.Popen(first + [sys.executable, "-I", TOOL, "worker"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, cwd="/", env={"PATH": "/usr/bin:/bin"}, **kwargs)


def ask(conf, level, op, args, timeout=55):
    """Run one request of the file tools."""
    shares = conf.usable(level)
    if not shares:
        raise Refused("No shared folder is set to the level '%s' or higher, or its disk is missing." % level)
    process = worker(conf.account())
    try:
        out, _ = process.communicate(
            (json.dumps({"op": op, "shares": shares, "args": args}) + "\n").encode(), timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise Refused("This took too long. Try a smaller folder.")
    try:
        answer = json.loads(out)
    except ValueError:
        raise Refused("The file tools stopped unexpectedly.")
    if "error" in answer:
        raise Refused(answer["error"])
    return answer["ok"]


_log_lock = threading.Lock()


def log(who, what, detail, ok=True):
    """One line for the Activity page."""
    line = json.dumps({"time": int(time.time()), "who": who, "what": what,
                       "detail": files.shown(detail)[:500], "ok": ok}) + "\n"
    with _log_lock:
        fd = os.open(LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o640)
        try:
            os.write(fd, line.encode())
        finally:
            os.close(fd)


def activity(most=500):
    lines = []
    for path in (LOG + ".1", LOG):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                lines += f.readlines()
        except FileNotFoundError:
            pass
    out = []
    for n, line in enumerate(lines[-most:]):
        try:
            out.append(dict(json.loads(line), id=n))
        except ValueError:
            pass
    return out[::-1]


def snapraid_busy():
    """Why files must not be moved now, or ''."""
    for path in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            with open(path, "rb") as f:
                argv = f.read().split(b"\0")
        except OSError:
            continue
        if os.path.basename(argv[0]) == b"snapraid" and {b"sync", b"fix", b"scrub", b"check"} & set(argv):
            return "SnapRAID is working on the disks"
    for path in glob.glob("/var/lib/openmediavault-snapraid-tools/replace-*.json"):
        try:
            with open(path) as f:
                state = json.load(f).get("state")
        except (OSError, ValueError, AttributeError):
            state = "unknown"
        if state not in ("done", "cancelled"):
            return "a SnapRAID drive replacement is not finished"
    return ""
