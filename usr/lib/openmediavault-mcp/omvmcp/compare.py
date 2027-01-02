"""Finds identical files by their content.

Reading whole disks takes hours, and an app waits for a tool for about a
minute. So one search at a time runs in the background, and every call waits
for a while and then says how far it is. The hashes are kept, so that a search
goes on where it was after a restart, or when it is done again later.
"""
import json
import os
import sqlite3
import threading
import time

from . import system
from .files import Refused, shown, size_text

WAIT = 35                   # seconds; Strata gives up after 60
LEFT_ALONE = 120            # a search nobody asked about for so long may be replaced
MOST_HASHES = 1000000
PAGE = 20


class Hashes:
    """Hashes by what identifies an unchanged file. Names are not kept."""

    def __init__(self):
        path = os.path.join(system.STATE, "hashes.db")
        try:
            self.open(path)
        except sqlite3.DatabaseError:       # damaged; it can be made again
            os.unlink(path)
            self.open(path)

    def open(self, path):
        self.db = sqlite3.connect(path, timeout=30)
        os.chmod(path, 0o600)
        self.db.execute("CREATE TABLE IF NOT EXISTS hashes (file TEXT, part INTEGER, hash TEXT, used INTEGER, "
                        "PRIMARY KEY (file, part)) WITHOUT ROWID")

    @staticmethod
    def key(f):
        return "%(dev)d:%(ino)d:%(size)d:%(mtime)d:%(ctime)d" % f

    def get(self, f, part):
        row = self.db.execute("SELECT hash FROM hashes WHERE file = ? AND part = ?", (self.key(f), part)).fetchone()
        return row[0] if row else None

    def put(self, f, part, digest):
        self.db.execute("INSERT OR REPLACE INTO hashes VALUES (?, ?, ?, ?)",
                        (self.key(f), part, digest, int(time.time())))

    def close(self):
        n = self.db.execute("SELECT count(*) FROM hashes").fetchone()[0]
        if n > MOST_HASHES:
            self.db.execute("DELETE FROM hashes WHERE used <= (SELECT used FROM hashes ORDER BY used "
                            "LIMIT 1 OFFSET ?)", (n - MOST_HASHES * 3 // 4,))
        self.db.commit()
        self.db.close()


class Job(threading.Thread):
    """One search, or the checksums of a few files."""

    def __init__(self, conf, kind, args):
        super().__init__(daemon=True)
        self.conf, self.kind, self.args = conf, kind, args
        self.asked = self.started = time.monotonic()
        self.stopped = False
        self.process = None
        self.total = self.read = 0
        self.groups, self.notes, self.looked, self.error = [], [], 0, None

    def run(self):
        try:
            self.hashes = Hashes()
            try:
                self.work()
            finally:
                self.hashes.close()
        except Refused as e:
            self.error = str(e)
        except Exception as e:
            print("Comparing files failed: %r" % e, flush=True)
            self.error = "This did not work because of an internal error. Details are in the system log of the NAS."

    def work(self):
        self.pause()
        op = "same_size" if self.kind == "duplicates" else "stat_files"
        found = system.ask(self.conf, "read", op, self.args, 660)
        self.notes, self.looked = found["notes"], found.get("looked", 0)
        files = found["files"]
        if self.kind == "checksum":
            self.groups = [[f] for f in self.hash(files, 0)]
            return
        # Most files of the same size already differ at their start or end.
        files = [f for g in self.grouped(self.hash(files, 1)) for f in g]
        groups = self.grouped(self.hash(files, 0))
        self.groups = sorted(groups, key=lambda g: (-g[0]["size"] * (len(g) - 1), g[0]["path"]))

    @staticmethod
    def grouped(files):
        groups = {}
        for f in files:
            groups.setdefault((f["dev"], f["size"], f["hash"]), []).append(f)
        return [g for g in groups.values() if len(g) > 1]

    def pause(self):
        if self.stopped:
            raise Refused("This search was stopped, because another one was started.")
        reason = system.snapraid_busy()
        if reason:
            raise Refused("Files can not be compared now: %s. What was compared is kept, so try again later."
                          % reason)

    def hash(self, files, part):
        """The files that could be read, with their hash."""
        out, todo = [], []
        for f in files:
            f["hash"] = self.hashes.get(f, part)
            (out if f["hash"] else todo).append(f)
        if not todo:
            return out
        if not part:
            self.total, self.read = sum(f["size"] for f in todo), 0
            self.started = time.monotonic()
        failed = 0
        self.process = system.worker(self.conf.account(), True)
        try:
            self.process.stdin.write((json.dumps({"op": "hash", "shares": self.conf.usable("read"), "part": part,
                                                  "files": todo}) + "\n").encode())
            self.process.stdin.close()
            looked = time.monotonic()
            for line in self.process.stdout:
                e = json.loads(line)
                if "end" in e:
                    break
                if "read" not in e:
                    raise Refused(e.get("error", "The file tools stopped."))
                self.read += e["read"]
                if "i" in e:
                    f = todo[e["i"]]
                    f["hash"] = e["hash"]
                    if e["hash"]:
                        self.hashes.put(f, part, e["hash"])
                        out.append(f)
                    else:
                        failed += 1
                        if self.kind == "checksum":
                            self.notes.append("%s: %s" % (shown("/".join(f["path"])), e["error"]))
                if time.monotonic() - looked > 3:
                    looked = time.monotonic()
                    self.hashes.db.commit()
                    self.pause()
            else:
                self.pause()
                raise Refused("The file tools stopped unexpectedly.")
        except BrokenPipeError:
            raise Refused("The file tools stopped unexpectedly.")
        finally:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait()
            self.process.stdout.close()
        if failed and self.kind != "checksum":
            self.notes.append("%d files could not be read, or changed meanwhile." % failed)
        return out

    def progress(self):
        if not self.total:
            return "Still looking for files of the same size."
        seconds = time.monotonic() - self.started
        text = "%d%% of %s compared" % (100 * self.read // self.total, size_text(self.total))
        if self.read and seconds > 5:
            text += ", about %d minutes left" % (seconds * (self.total - self.read) / self.read // 60 + 1)
        return text + "."


lock = threading.Lock()
job = None


def run(conf, kind, args, wait=WAIT):
    """A finished job, or None and how far it is."""
    global job
    with lock:
        now = time.monotonic()
        same = job and (job.conf, job.kind, job.args) == (conf, kind, args)
        if job and job.is_alive() and not same:
            # The same search, after a change of the settings, starts again.
            if now - job.asked < LEFT_ALONE and (job.kind, job.args) != (kind, args):
                raise Refused("Another search is running: %s Try again later." % job.progress())
            job.stopped = True
            if job.process:
                job.process.kill()
            job.join(10)
        if not same or not job.is_alive():
            job = Job(conf, kind, args)
            job.start()
        mine = job
        mine.asked = now
    mine.join(wait)
    mine.asked = time.monotonic()
    if mine.is_alive():
        return None, mine.progress()
    if mine.error:
        raise Refused(mine.error)
    return mine, ""


def last(conf, kind, args):
    """The result of the last job, for its next page."""
    done = job
    if done and not done.is_alive() and not done.error and (done.conf, done.kind, done.args) == (conf, kind, args) \
            and time.monotonic() - done.asked < 600:
        return done
    return None


def unfinished(progress, tool):
    return ("NOT FINISHED. %s It goes on by itself. Call %s again with the same arguments to get the result, or tell "
            "the user to ask again later." % (progress, tool))


def report(done, page):
    groups = done.groups
    if not groups:
        return "\n".join(["No identical files among %d files." % done.looked] + done.notes)
    pages = -(-len(groups) // PAGE)
    page = min(max(1, page), pages)
    out = ["%d groups of identical files, compared by SHA-256 of their content. %d files are extra copies and take %s. "
           "Page %d of %d." % (len(groups), sum(len(g) - 1 for g in groups),
                               size_text(sum(g[0]["size"] * (len(g) - 1) for g in groups)), page, pages)]
    for n, g in enumerate(groups[(page - 1) * PAGE:page * PAGE], (page - 1) * PAGE + 1):
        out.append("%d) %d copies, %s each:" % (n, len(g), size_text(g[0]["size"])))
        out += ["  %s | %s" % (shown("/".join(f["path"])), time.strftime("%Y-%m-%d", time.localtime(f["mtime"] / 1e9)))
                for f in sorted(g, key=lambda f: f["mtime"])[:10]]
        if len(g) > 10:
            out.append("  and %d more" % (len(g) - 10))
    return "\n".join(out + done.notes)
