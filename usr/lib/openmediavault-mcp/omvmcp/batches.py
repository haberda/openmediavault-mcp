"""Batches of moves or of deletions: planned, approved on the web page, done,
and undone.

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
          "partlyundone": "Undone, with problems", "emptied": "Done, trash emptied"}
DONE = ("done", "partly", "interrupted", "partlyundone")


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
    b.setdefault("kind", "move")        # until 8.0.0 there were only moves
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
            if time.time() - b["created"] > KEEP_DAYS * 86400 and b["state"] not in ("running", "undoing") \
                    and not (b.get("trash") and b["state"] in DONE):
                for ext in (".json", ".log"):
                    if os.path.exists(path(batch, ext)):
                        os.unlink(path(batch, ext))
        except (Refused, OSError):
            pass


def create(conf, who, title, plan, kind="move"):
    """Keep a plan. Returns the batch. Moves run at once if all their folders
    are set to that. Deletions always wait for the user."""
    clean()
    if sum(load(b)["state"] == "waiting" for b in ids()) >= MOST_WAITING:
        raise Refused("%d batches are waiting for approval already. Ask the user to look at them on the NAS "
                      "under Services > MCP Server > Batches." % MOST_WAITING)
    b = {"id": time.strftime("%Y%m%d-") + secrets.token_hex(3), "created": int(time.time()), "who": who,
         "title": title, "state": "waiting", "user": conf.user, "kind": kind,
         "auto": kind == "move" and all(conf.folders[s]["auto"] for s in shares_of(plan["moves"])), **plan}
    for i, move in enumerate(b["moves"]):
        move["i"] = i
    os.makedirs(folder(), 0o700, exist_ok=True)
    save(b)
    return b


def start(batch):
    """Run a batch in a process of its own, which outlives this service."""
    subprocess.Popen([sys.executable, "-I", system.TOOL, "run", batch], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, cwd="/", start_new_session=True)


def shares_of(moves):
    return {m[k][0] for m in moves for k in ("src", "dst") if k in m}


def arrow(move):
    if "dst" not in move:
        return shown("/".join(move["src"])) + (
            " (same as %s)" % shown("/".join(move["keep"])) if "keep" in move else "")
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
        delete = b["kind"] == "delete"
        if undo:
            if delete and not b.get("trash"):
                raise Refused("This batch can not be undone, its files were deleted for good.")
            if b["state"] not in DONE:
                raise Refused("This batch can not be undone: %s." % STATES[b["state"]].lower())
        else:
            if b["state"] != "waiting":
                raise Refused("This batch is not waiting: %s." % STATES[b["state"]].lower())
            if not conf.enable:
                raise Refused("The MCP server is turned off.")
        reason = system.snapraid_busy()
        if reason:
            raise Refused("Files can not be moved now: %s." % reason)
        usable = allowed(conf, b)
        past, made = journal(batch)
        moves = b["moves"]
        if undo:
            # What was moved, or may have been, and was not moved back.
            moves = [dict(m, newino=past[m["i"]]["ino"]) for m in reversed(moves) if m["i"] in past
                     and not (past[m["i"]]["undo"] and past[m["i"]]["error"] == "")
                     and past[m["i"]].get("was", True)]
        if delete and not undo:
            b["trash"] = conf.trashdays > 0
        process = system.worker(conf.account())
        b["state"] = "undoing" if undo else "running"
        b["finished"] = int(time.time())        # right also after a power loss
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
                                 "undo": undo, "made": made, "batch": batch, "kind": b["kind"],
                                 "trash": b.get("trash", True)}) + "\n")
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
                        out(("Undone   " if undo else "Deleted  " if delete else "Moved    ") + arrow(move))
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
                       "%s: %d %s, %d skipped" % (batch, good, word(b, undo), bad), ended)
        out("%d %s, %d skipped.%s" % (good, word(b, undo), bad,
                                      "" if ended else " It was interrupted."))
        return b


def word(b, undo=False):
    if b["kind"] == "delete":
        return "restored" if undo else "moved to the trash" if b.get("trash") else "deleted"
    return "moved back" if undo else "moved"


def allowed(conf, b):
    """The folders of this batch, if their level still is high enough."""
    delete = b["kind"] == "delete"
    usable = conf.usable("delete" if delete else "organize")
    gone = shares_of(b["moves"]) - set(usable)
    if gone:
        raise Refused("These folders are not set to %s any more, or their disk is missing: %s."
                      % ("Organize and delete" if delete else "Organize", ", ".join(sorted(shown(g) for g in gone))))
    return usable


def empty(batch, out=print):
    """Delete for good what a batch put into the trash."""
    with open(os.path.join(folder(), "lock"), "a") as lock:
        b = load(batch)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("Another batch is running. Please wait until it has finished.")
        if b["kind"] != "delete" or not b.get("trash") or b["state"] not in DONE:
            raise Refused("There is nothing of this batch in the trash.")
        conf = system.Config()
        reason = system.snapraid_busy()
        if reason:
            raise Refused("Files can not be deleted now: %s." % reason)
        past, _ = journal(batch)
        moves = [dict(m, newino=past[m["i"]]["ino"]) for m in b["moves"] if m["i"] in past]
        usable = allowed(conf, b)
        process = system.worker(conf.account())
        answer, _ = process.communicate((json.dumps({"op": "empty", "shares": usable, "moves": moves,
                                                     "batch": batch}) + "\n").encode())
        lines = [json.loads(line) for line in answer.splitlines()]
        bad = [e for e in lines if e.get("error")]
        for e in bad:
            out("%s: %s" % (arrow(b["moves"][e["i"]]) if "i" in e else "The file tools stopped", e["error"]))
        if bad or not lines or "end" not in lines[-1]:
            raise Refused("Some files are still in the trash.")
        b["state"] = "emptied"
        save(b)
        system.log("web page" if out is print else "timer", "empty trash", batch)
        out("The files of this batch are deleted for good now.")


def old_trash():
    """Empty the trash of batches that are old enough. Called every hour."""
    days = system.Config().trashdays
    for batch in ids():
        try:
            b = load(batch)
            if b["kind"] == "delete" and b.get("trash") and b["state"] in DONE and \
                    time.time() - b.get("finished", b["created"]) > days * 86400:
                empty(batch, lambda text: None)
        except (Refused, OSError):
            pass                # tried again in an hour


def reject(batch):
    b = load(batch)
    if b["state"] != "waiting":
        raise Refused("This batch is not waiting: %s." % STATES[b["state"]].lower())
    b["state"] = "rejected"
    save(b)
    system.log("web page", "reject batch", batch)


def rows():
    out, conf = [], system.Config()
    for batch in ids():
        try:
            b = load(batch)
        except Refused:
            continue
        delete, size = b["kind"] == "delete", sum(m["size"] for m in b["moves"] if not m["dir"])
        question = ""
        if delete:
            question = "Delete %d files (%s)? " % (len(b["moves"]), files.size_text(size)) + (
                "They stay in the trash for %d days. Until then you can undo this." % conf.trashdays if conf.trashdays
                else "They are deleted for good. This can NOT be undone.")
        out.append({"uuid": batch, "id": batch, "kind": b["kind"], "question": question,
                    "created": b["created"], "who": b["who"],
                    "title": shown(b["title"]), "state": b["state"], "moves": len(b["moves"]),
                    "problems": len(b["problems"]), "canreject": b["state"] == "waiting",
                    "canrun": b["state"] == "waiting" and not delete,
                    "candelete": b["state"] == "waiting" and delete,
                    "canundo": b["state"] in DONE and (not delete or bool(b.get("trash"))),
                    "canempty": b["state"] in DONE and delete and bool(b.get("trash")), "size": size})
    return out


def details(batch):
    """Everything about a batch, for the web page."""
    b = load(batch)
    past, _ = journal(batch)
    out = ["Batch %s: %s" % (batch, STATES[b["state"]]), shown(b["title"]),
           "Asked for by: %s. Files are %s as the user '%s'." % (
               b["who"], "deleted" if b["kind"] == "delete" else "moved", b["user"]), ""]
    out += [shown(n) for n in b["notes"]]
    out.append("%d files to delete:" % len(b["moves"]) if b["kind"] == "delete" else "%d moves:" % len(b["moves"]))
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
    out = ["Batch %s: %d %s." % (b["id"], len(b["moves"]),
                                 "files to delete" if b["kind"] == "delete" else "moves")]
    out += [arrow(m) for m in b["moves"][:examples]]
    if len(b["moves"]) > examples:
        out.append("... and %d more" % (len(b["moves"]) - examples))
    if b["problems"]:
        out.append("%d not possible:" % len(b["problems"]))
        out += b["problems"][:10]
        if len(b["problems"]) > 10:
            out.append("... and %d more" % (len(b["problems"]) - 10))
    out += ["Skipped %d files: %s" % (n, reason) for reason, n in b["skipped"].items()]
    return "\n".join(out + b["notes"])
