"""Batches of moves: planned, approved on the web page, done, and undone.

<id>.json has the plan and never changes after it is written, except for its
state. <id>.log is the journal: before a move is made its number is in there
and on the disk, so that after a power loss it is known what may have happened.
"""
import fcntl
import json
import os
import re
import secrets
import subprocess
import sys
import time

from . import files, system
from .files import Refused, shown

KEEP_DAYS = 90
WAIT_DAYS = 7
MOST_WAITING = 20
STATES = {"waiting": "Waiting for approval", "running": "Running", "done": "Done",
          "partly": "Done, with problems", "interrupted": "Interrupted", "rejected": "Rejected",
          "expired": "Expired", "undoing": "Undoing", "undone": "Undone",
          "partlyundone": "Undone, with problems"}


def folder():
    return os.path.join(system.STATE, "batches")


def path(batch, ext):
    if not re.fullmatch(r"\d{8}-[0-9a-f]{6}", batch):
        raise Refused("There is no batch '%s'." % batch)
    return os.path.join(folder(), batch + ext)


def save(b):
    target = path(b["id"], ".json")
    tmp = target + ".new"
    with open(tmp, "w", opener=lambda p, f: os.open(p, f, 0o600)) as f:
        json.dump(b, f)
        f.flush()
        os.fsync(f.fileno())
    os.rename(tmp, target)


def busy():
    """Whether a batch is being worked on now."""
    with open(os.path.join(folder(), "lock"), "a") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return False
        except BlockingIOError:
            return True


def load(batch):
    try:
        with open(path(batch, ".json")) as f:
            b = json.load(f)
    except (FileNotFoundError, ValueError):
        raise Refused("There is no batch '%s'." % batch)
    if b["state"] in ("running", "undoing") and not busy():
        b["state"] = "interrupted"
    if b["state"] == "waiting" and time.time() - b["created"] > WAIT_DAYS * 86400:
        b["state"] = "expired"
    return b


def journal(batch):
    """What happened: number of a move -> its last entry, and made folders."""
    moves, made = {}, []
    try:
        with open(path(batch, ".log")) as f:
            lines = f.readlines()
    except FileNotFoundError:
        lines = []
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue            # cut off by a power loss
        for i in e.get("begin", ()):
            moves[i] = {"undo": e["undo"], "error": None, "ino": moves.get(i, {}).get("ino")}
        if "i" in e:
            old = moves.get(e["i"], {})
            moves[e["i"]] = {"undo": e["undo"], "error": e["error"], "ino": e["ino"] or old.get("ino"),
                             "was": e["error"] == "" if not e["undo"] else old.get("was", True)}
            if not e["undo"]:
                made += e["made"]
    return moves, made


def ids():
    try:
        names = os.listdir(folder())
    except FileNotFoundError:
        names = []
    return sorted((n[:-5] for n in names if re.fullmatch(r"\d{8}-[0-9a-f]{6}\.json", n)), reverse=True)


def clean():
    for batch in ids():
        try:
            b = load(batch)
            if time.time() - b["created"] > KEEP_DAYS * 86400 and b["state"] not in ("running", "undoing"):
                for ext in (".json", ".log"):
                    if os.path.exists(path(batch, ext)):
                        os.unlink(path(batch, ext))
        except (Refused, OSError):
            pass


def create(conf, who, title, plan):
    """Keep a plan. Returns the batch, which runs at once if all its folders
    are set to that."""
    clean()
    if sum(load(b)["state"] == "waiting" for b in ids()) >= MOST_WAITING:
        raise Refused("%d batches are waiting for approval already. Ask the user to look at them on the NAS "
                      "under Services > MCP Server > Batches." % MOST_WAITING)
    shares = {m[k][0] for m in plan["moves"] for k in ("src", "dst")}
    b = {"id": time.strftime("%Y%m%d-") + secrets.token_hex(3), "created": int(time.time()), "who": who,
         "title": title, "state": "waiting", "user": conf.user,
         "auto": all(conf.folders[s]["auto"] for s in shares), **plan}
    for i, move in enumerate(b["moves"]):
        move["i"] = i
    os.makedirs(folder(), 0o700, exist_ok=True)
    save(b)
    return b


def start(batch):
    """Run a batch in a process of its own, which outlives this service."""
    subprocess.Popen([sys.executable, "-I", system.TOOL, "run", batch], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, cwd="/", start_new_session=True)


def arrow(move):
    return "%s -> %s" % (shown("/".join(move["src"]) + ("/" if move["dir"] else "")),
                         shown("/".join(move["dst"]) + ("/" if move["dir"] else "")))


def run(batch, undo=False, out=print):
    """Do a batch, or undo it. Only called for what the user approved."""
    os.makedirs(folder(), 0o700, exist_ok=True)
    with open(os.path.join(folder(), "lock"), "a") as lock:
        b = load(batch)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("Another batch is running. Please wait until it has finished.")
        conf = system.Config()
        if undo:
            if b["state"] not in ("done", "partly", "interrupted", "partlyundone"):
                raise Refused("This batch can not be undone: %s." % STATES[b["state"]].lower())
        else:
            if b["state"] != "waiting":
                raise Refused("This batch is not waiting: %s." % STATES[b["state"]].lower())
            if not conf.enable:
                raise Refused("The MCP server is turned off.")
        reason = system.snapraid_busy()
        if reason:
            raise Refused("Files can not be moved now: %s." % reason)
        usable = conf.usable("organize")
        gone = {m[k][0] for m in b["moves"] for k in ("src", "dst")} - set(usable)
        if gone:
            raise Refused("These folders are not set to Organize any more, or their disk is missing: %s."
                          % ", ".join(sorted(shown(g) for g in gone)))
        past, made = journal(batch)
        moves = b["moves"]
        if undo:
            # What was moved, or may have been, and was not moved back.
            moves = [dict(m, newino=past[m["i"]]["ino"]) for m in reversed(moves) if m["i"] in past
                     and not (past[m["i"]]["undo"] and past[m["i"]]["error"] == "")
                     and past[m["i"]].get("was", True)]
        process = system.worker(conf.account())
        b["state"] = "undoing" if undo else "running"
        save(b)
        bad = good = 0
        ended = False
        try:
            with open(path(batch, ".log"), "a", opener=lambda p, f: os.open(p, f, 0o600)) as log:
                def send(text):
                    try:
                        process.stdin.write(text.encode())
                        process.stdin.flush()
                    except BrokenPipeError:
                        pass

                send(json.dumps({"op": "execute", "shares": usable, "moves": moves,
                                 "undo": undo, "made": made}) + "\n")
                for line in process.stdout:
                    e = json.loads(line)
                    if "end" in e:
                        ended = True
                        break
                    if "i" not in e and "begin" not in e:
                        raise Refused(e.get("error", "The file tools stopped."))
                    log.write(json.dumps(dict(e, undo=undo)) + "\n")
                    log.flush()
                    if "begin" in e:
                        os.fsync(log.fileno())
                        if system.snapraid_busy():
                            out("Stopped: SnapRAID has started.")
                            break
                        send("go\n")
                        continue
                    move = b["moves"][e["i"]]
                    if e["error"]:
                        bad += 1
                        out("Skipped  %s: %s" % (arrow(move), e["error"]))
                    else:
                        good += 1
                        out(("Undone   " if undo else "Moved    ") + arrow(move))
                log.flush()
                os.fsync(log.fileno())
        finally:
            process.stdin.close()
            process.wait()
            if ended:
                b["state"] = ("partlyundone" if bad else "undone") if undo else ("partly" if bad else "done")
            else:
                b["state"] = "interrupted"
            b["finished"] = int(time.time())
            b["result"] = {"good": good, "bad": bad}
            save(b)
            system.log(b["who"] if b["auto"] and not undo else "web page",
                       "undo batch" if undo else "run batch",
                       "%s: %d moved, %d skipped" % (batch, good, bad), ended)
        out("%d %s, %d skipped.%s" % (good, "moved back" if undo else "moved", bad,
                                      "" if ended else " It was interrupted."))
        return b


def reject(batch):
    b = load(batch)
    if b["state"] != "waiting":
        raise Refused("This batch is not waiting: %s." % STATES[b["state"]].lower())
    b["state"] = "rejected"
    save(b)
    system.log("web page", "reject batch", batch)


def rows():
    out = []
    for batch in ids():
        try:
            b = load(batch)
        except Refused:
            continue
        out.append({"uuid": batch, "id": batch, "created": b["created"], "who": b["who"],
                    "title": shown(b["title"]), "state": b["state"], "moves": len(b["moves"]),
                    "problems": len(b["problems"]), "canrun": b["state"] == "waiting",
                    "canundo": b["state"] in ("done", "partly", "interrupted", "partlyundone"),
                    "size": sum(m["size"] for m in b["moves"] if not m["dir"])})
    return out


def details(batch):
    """Everything about a batch, for the web page."""
    b = load(batch)
    past, _ = journal(batch)
    out = ["Batch %s: %s" % (batch, STATES[b["state"]]), shown(b["title"]),
           "Asked for by: %s. Files are moved as the user '%s'." % (b["who"], b["user"]), ""]
    out += [shown(n) for n in b["notes"]]
    out.append("%d moves:" % len(b["moves"]))
    for m in b["moves"]:
        e = past.get(m["i"])
        mark = ("      " if e is None else "?     " if e["error"] is None else "!     " if e["error"]
                else "back  " if e["undo"] else "ok    ")
        out.append("  " + mark + arrow(m) + (": " + e["error"] if e and e["error"] else ""))
    if b["problems"]:
        out += ["", "Not possible, will be left alone (%d):" % len(b["problems"])]
        out += ["  " + p for p in b["problems"]]
    if b["skipped"]:
        out += ["", "Skipped:"] + ["  %d files: %s" % (n, reason) for reason, n in b["skipped"].items()]
    return "\n".join(out)


def summary(b, examples=15):
    """The same for the model, which only gets a part of it."""
    out = ["Batch %s: %d moves. State: %s." % (b["id"], len(b["moves"]), STATES[b["state"]])]
    out += [arrow(m) for m in b["moves"][:examples]]
    if len(b["moves"]) > examples:
        out.append("... and %d more moves" % (len(b["moves"]) - examples))
    if b["problems"]:
        out.append("%d not possible:" % len(b["problems"]))
        out += b["problems"][:10]
        if len(b["problems"]) > 10:
            out.append("... and %d more" % (len(b["problems"]) - 10))
    out += ["Skipped %d files: %s" % (n, reason) for reason, n in b["skipped"].items()]
    return "\n".join(out + b["notes"])
