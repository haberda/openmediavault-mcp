"""Tests that need neither root nor openmediavault: python3 tests/run.py

As root they give up their rights first, as the file tools refuse to run as root.
"""
import atexit
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
import errno
import hashlib
import http.client
import random

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.geteuid() == 0:
    work = tempfile.mkdtemp(prefix="omv-mcp-test-")
    shutil.copytree(HERE + "/usr", work + "/usr")
    for where, _, _ in os.walk(work):
        os.chown(where, 65534, 65534)
    atexit.register(shutil.rmtree, work, True)
    os.chdir("/")
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    HERE = work
sys.dont_write_bytecode = True
sys.path.insert(0, HERE + "/usr/lib/openmediavault-mcp")
from omvmcp import batches, compare, files, system, tools, web  # noqa: E402
from omvmcp.files import Refused  # noqa: E402

OLD = time.time() - 86400 * 400


class Base(unittest.TestCase):
    patch = ""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="omv-mcp-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.disk = self.dir + "/disk"
        system.CONFIG, system.STATE = self.dir + "/config.xml", self.dir + "/state"
        system.LOG = self.dir + "/activity.log"
        system._cache.clear()
        system.snapraid_busy = lambda: ""
        os.makedirs(system.STATE + "/batches")
        for name in ("Photos", "Docs", "Names", "Secret", "Photos/Private"):
            os.makedirs(self.disk + "/" + name)
        ismount = os.path.ismount
        os.path.ismount = lambda p: p == self.disk
        self.addCleanup(setattr, os.path, "ismount", ismount)
        system.Config.account = lambda self: types.SimpleNamespace(pw_name="test")
        # The file tools are another process. This one starts them from here.
        system.TOOL = self.dir + "/tool"
        with open(system.TOOL, "w") as f:
            f.write("import errno, os, sys\nsys.dont_write_bytecode = True\nsys.path.insert(0, %r)\n"
                    "from omvmcp import files\n%ssys.exit(files.main())\n"
                    % (HERE + "/usr/lib/openmediavault-mcp", self.patch))
        self.settings()

    def settings(self, levels=None, auto=(), enable=1, more=""):
        levels = levels or {"Photos": "organize", "Docs": "organize", "Names": "names"}
        shares = "".join("<sharedfolder><uuid>%s</uuid><name>%s</name><mntentref>m</mntentref><reldirpath>%s/"
                         "</reldirpath></sharedfolder>" % (n, n.split("/")[-1], n)
                         for n in ("Photos", "Docs", "Names", "Secret", "Photos/Private"))
        folders = "".join("<folder><sharedfolderref>%s</sharedfolderref><level>%s</level><auto>%d</auto></folder>"
                          % (n, level, n in auto) for n, level in levels.items())
        tokens = "".join(
            "<token><uuid>%s</uuid><name>%s</name><hash>%s</hash><files>%d</files><status>%d</status>"
            "<expires>%s</expires></token>" % (n, n, hashlib.sha256(n.encode()).hexdigest(), f, s, e)
            for n, f, s, e in (("key", 1, 1, ""), ("other", 1, 0, ""), ("statusonly", 0, 1, ""),
                               ("old", 1, 1, "2020-01-01"), ("today", 1, 1, time.strftime("%Y-%m-%d"))))
        with open(system.CONFIG, "w") as f:
            f.write("<config><services><mcp><settings><enable>%d</enable><username>test</username>%s</settings><folders>%s"
                    "</folders><tokens>%s</tokens></mcp></services><system><fstab><mntent><uuid>m</uuid><dir>%s</dir>"
                    "</mntent></fstab><shares>%s</shares></system></config>"
                    % (enable, more, folders, tokens, self.disk, shares))
        system._cache.clear()
        self.conf = system.config()
        self.call = tools.Call(self.conf, self.conf.tokens[0], "192.168.1.2")

    def put(self, path, text="x", when=OLD):
        full = os.path.join(self.disk, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(text)
        os.utime(full, (when, when))
        return full

    def have(self, path):
        return os.path.lexists(os.path.join(self.disk, path))

    def read(self, path):
        with open(os.path.join(self.disk, path)) as f:
            return f.read()

    def tree(self, level="organize"):
        return files.Tree(self.conf.usable(level))

    def everything(self):
        out = {}
        for where, dirs, names in os.walk(self.disk):
            for d in dirs:
                out[os.path.relpath(os.path.join(where, d), self.disk)] = None
            for n in names:
                p = os.path.join(where, n)
                out[os.path.relpath(p, self.disk)] = os.readlink(p) if os.path.islink(p) else open(p).read()
        return out

    def batch(self, moves):
        plan = files.plan_moves(self.tree(), [{"from": a, "to": b} for a, b in moves])
        return batches.create(self.conf, "key", "test", plan)

    def go(self, batch, undo=False):
        out = []
        b = batches.run(batch["id"], undo, out.append)
        return b, "\n".join(out)


class Looking(Base):
    def test_escape(self):
        self.put("Secret/a.txt", "secret")
        os.symlink(self.disk + "/Secret", self.disk + "/Photos/link")
        os.symlink(self.disk + "/Secret/a.txt", self.disk + "/Photos/link.txt")
        t = self.tree()
        for path in ("Photos/../Secret/a.txt", "Secret/a.txt", "/etc/passwd", "..", "", "Photos/link/a.txt",
                     "Photos/link.txt", "Private/x", "Photos/Private", "Photos/Private/x", "Photos/.git/config",
                     "Photos/a\0b", "Photos/" + "x" * 300):
            with self.assertRaises((Refused, OSError), msg=path):
                files.read_file(t, path)
        for path in ("Photos/link", "Photos/Private", "Secret"):
            with self.assertRaises((Refused, OSError), msg=path):
                files.list_files(t, path)

    def test_hidden_from_lists(self):
        self.put("Photos/Private/p.jpg")
        self.put("Photos/.x/h.jpg")
        self.put("Photos/a.jpg")
        for text in (files.list_files(self.tree(), "Photos"), files.list_files(self.tree(), "Photos", recursive=True),
                     files.folder_summary(self.tree(), "Photos")):
            self.assertNotIn("rivate", text)
            self.assertNotIn(".x", text)
        self.assertIn("1 files", files.folder_summary(self.tree(), "photos/"))

    def test_nested_share_that_is_allowed(self):
        self.put("Photos/Private/p.jpg")
        self.settings({"Photos": "organize", "Photos/Private": "read"})
        self.assertIn("p.jpg", files.list_files(self.tree("read"), "Photos", recursive=True))
        self.assertNotIn("p.jpg", files.list_files(self.tree("organize"), "Photos", recursive=True))

    def test_levels(self):
        self.put("Names/a.txt")
        self.assertIn("a.txt", tools.list_files(self.call, path="Names"))
        with self.assertRaises(Refused):
            tools.read_file(self.call, path="Names/a.txt")
        self.assertIn("Nothing to do",
                      tools.move_files(self.call, [{"from": "Names/a.txt", "to": "Docs/a.txt"}]))
        self.assertEqual(batches.ids(), [])

    def test_missing_disk(self):
        os.path.ismount = lambda p: False
        self.assertEqual(self.conf.usable("names"), {})
        self.assertIn("not available", tools.list_folders(self.call))

    def test_read_parts(self):
        self.put("Docs/long.txt", "0123456789" * 2000)
        text = files.read_file(self.tree(), "Docs/long.txt")
        self.assertIn("start=8000", text)
        self.assertIn("bytes 16000 to 20000 of 20000", files.read_file(self.tree(), "Docs/long.txt", 16000))
        self.put("Docs/bin", "a\0b")
        with self.assertRaises(Refused):
            files.read_file(self.tree(), "Docs/bin")
        os.mkfifo(self.disk + "/Docs/pipe")
        with self.assertRaises(Refused):
            files.read_file(self.tree(), "Docs/pipe")

    def test_pages_and_search(self):
        for i in range(250):
            self.put("Docs/f%03d.txt" % i)
        text = files.list_files(self.tree(), "Docs", page=3)
        self.assertIn("Page 3 of 3", text)
        self.assertIn("f249.txt", text)
        self.assertIn("1 files", files.list_files(self.tree(), "Docs", search="F017"))
        self.assertIn("10 files", files.list_files(self.tree(), "Docs", search="f01*.txt"))

    def test_scan_stops(self):
        for i in range(50):
            self.put("Docs/%d.txt" % i)
        scan = files.Scan(self.tree(), limit=10)
        self.assertEqual(len(list(scan.files("Docs", [], True))), 10)
        self.assertTrue(scan.cut)


class Planning(Base):
    def test_rule(self):
        self.put("Photos/Inbox/IMG_20230514_101112.JPG")
        self.put("Photos/Inbox/20231301.jpg", when=1577880000)
        self.put("Photos/Inbox/notes.txt")
        self.put("Photos/Inbox/new.jpg", when=time.time())
        self.put("Photos/Inbox/x.jpg.part")
        self.put("Photos/Inbox/sub/deep.jpg")
        plan = files.plan_rule(self.tree(), "Photos/Inbox", "Photos/{year}/{month}", "*.jpg,*.part")
        got = sorted("/".join(m["dst"]) for m in plan["moves"])
        self.assertEqual(got, ["Photos/2020/01/20231301.jpg", "Photos/2023/05/IMG_20230514_101112.JPG"])
        self.assertEqual(sum(plan["skipped"].values()), 2)

    def test_rename_clash(self):
        self.put("Docs/a 2023-01-02.txt")
        self.put("Docs/b 2023-01-02.txt")
        plan = files.plan_rule(self.tree(), "Docs", "Docs/new", rename="{year}-{month}-{day}")
        self.assertEqual(len(plan["moves"]), 1)
        self.assertEqual(plan["moves"][0]["dst"][-1], "2023-01-02.txt")
        self.assertIn("same new name", plan["problems"][0])

    def test_bad_rules(self):
        for into in ("Docs/{album}", "Docs/{year", "../x", "{year}/x", "Secret/{year}", "Docs/.hidden", ""):
            with self.assertRaises(Refused, msg=into):
                files.plan_rule(self.tree(), "Photos", into)
        with self.assertRaises(Refused):
            files.plan_rule(self.tree(), "Photos", "Docs", rename="a/{name}")

    def test_name_cannot_add_path(self):
        self.put("Docs/{year}.txt")
        plan = files.plan_rule(self.tree(), "Docs", "Docs/{name}")
        self.assertEqual(plan["moves"][0]["dst"], ["Docs", "{year}", "{year}.txt"])
        self.put("Docs/...txt")     # its name without the end is ".."
        plan = files.plan_rule(self.tree(), "Docs", "Docs/{name}", "...txt")
        self.assertEqual(plan["moves"], [])

    def test_explicit(self):
        self.put("Docs/a.txt")
        self.put("Docs/dir/x.txt")
        os.symlink("a.txt", self.disk + "/Docs/l")
        plan = files.plan_moves(self.tree(), [{"from": a, "to": b} for a, b in (
            ("Docs/a.txt", "Docs/dir"), ("Docs/dir", "Docs/dir/in"), ("Docs/l", "Docs/l2"), ("Docs/no", "Docs/b"),
            ("Docs", "Photos/Docs"), ("Photos", "Docs/"), ("Docs/dir", "Photos/Private"), ("Docs/dir/x.txt", "Photos"))])
        self.assertEqual([m["dst"] for m in plan["moves"]], [["Docs", "dir", "a.txt"], ["Photos", "x.txt"]])
        self.assertEqual(len(plan["problems"]), 6)

    def test_folder_with_share(self):
        os.makedirs(self.disk + "/Docs/x")
        plan = files.plan_moves(self.tree(), [{"from": "Photos/Private", "to": "Docs/x/"}])
        self.assertEqual(plan["moves"], [])


class Moving(Base):
    def test_do_and_undo(self):
        self.put("Docs/a.txt", "A")
        self.put("Docs/dir/b.txt", "B")
        odd = os.fsdecode(b"bad\xff\nname.txt")
        self.put("Docs/" + odd, "odd")
        before = self.everything()
        b = self.batch([("Docs/a.txt", "Photos/n/m/a2.txt"), ("Docs/dir", "Photos/n/dir"), ("Docs/" + odd, "Photos/")])
        self.assertEqual(before, self.everything())
        b, _ = self.go(b)
        self.assertEqual((b["state"], b["result"]), ("done", {"good": 3, "bad": 0}))
        self.assertEqual(self.read("Photos/n/m/a2.txt"), "A")
        self.assertEqual(self.read("Photos/n/dir/b.txt"), "B")
        self.assertEqual(self.read("Photos/" + odd), "odd")
        self.assertIn("ok", batches.details(b["id"]))
        json.dumps(batches.rows()).encode()
        b, _ = self.go(b, True)
        self.assertEqual(b["state"], "undone")
        self.assertEqual(before, self.everything())
        with self.assertRaises(Refused):
            self.go(b, True)
        with self.assertRaises(Refused):
            self.go(b)

    def test_changes_after_preview(self):
        self.put("Docs/changed", "1")
        self.put("Docs/clash", "mine")
        self.put("Docs/gone")
        self.put("Docs/good")
        b = self.batch([("Docs/" + n, "Photos/" + n) for n in ("changed", "clash", "gone", "good")])
        self.put("Docs/changed", "22")
        self.put("Photos/clash", "theirs")
        os.unlink(self.disk + "/Docs/gone")
        b, out = self.go(b)
        self.assertEqual((b["state"], b["result"]), ("partly", {"good": 1, "bad": 3}))
        self.assertEqual(self.read("Photos/clash"), "theirs")
        self.assertEqual(self.read("Docs/clash"), "mine")
        b, _ = self.go(b, True)
        self.assertEqual(b["state"], "undone")
        self.assertTrue(self.have("Docs/good"))
        self.assertEqual(self.read("Photos/clash"), "theirs")

    def test_undo_keeps_new_things(self):
        self.put("Docs/a", "a")
        self.put("Docs/b", "b")
        b, _ = self.go(self.batch([("Docs/a", "Photos/new/a"), ("Docs/b", "Photos/new/b")]))
        self.put("Photos/new/a", "edited")
        self.put("Photos/new/other", "other")
        self.put("Docs/b", "somebody else")
        b, _ = self.go(b, True)
        self.assertEqual(b["state"], "partlyundone")
        self.assertEqual(self.read("Photos/new/a"), "edited")
        self.assertEqual(self.read("Photos/new/b"), "b")
        self.assertEqual(self.read("Docs/b"), "somebody else")
        os.unlink(self.disk + "/Docs/b")
        b, _ = self.go(b, True)
        self.assertEqual(self.read("Docs/b"), "b")

    def test_permission_withdrawn(self):
        self.put("Docs/a")
        b = self.batch([("Docs/a", "Photos/a")])
        self.settings({"Docs": "organize", "Photos": "read"})
        with self.assertRaises(Refused):
            self.go(b)
        self.settings(enable=0)
        with self.assertRaises(Refused):
            self.go(b)
        self.settings()
        system.snapraid_busy = lambda: "SnapRAID is working on the disks"
        with self.assertRaises(Refused):
            self.go(b)
        self.assertEqual(batches.load(b["id"])["state"], "waiting")

    def test_folder_swapped_for_link(self):
        self.put("Docs/in/a", "a")
        os.makedirs(self.disk + "/Photos/out")
        b = self.batch([("Docs/in/a", "Photos/out/a")])
        os.rmdir(self.disk + "/Photos/out")
        os.symlink(self.disk + "/Secret", self.disk + "/Photos/out")
        b, _ = self.go(b)
        self.assertEqual(b["result"], {"good": 0, "bad": 1})
        self.assertEqual(os.listdir(self.disk + "/Secret"), [])

    def test_interrupted(self):
        """Stop after each step in turn, as a power loss would, and undo."""
        n = 120
        for i in range(n):
            self.put("Docs/%d" % i, str(i))
        before = self.everything()
        real = system.snapraid_busy
        for stop in (0, 1, 2):
            b = self.batch([("Docs/%d" % i, "Photos/x/%d" % i) for i in range(n)])
            calls = []

            def busy():
                calls.append(1)
                return "stop" if len(calls) - 2 == stop else ""
            system.snapraid_busy = busy
            b, _ = self.go(b)
            system.snapraid_busy = real
            self.assertEqual((b["state"], b["result"]["good"]), ("interrupted", stop * 50))
            self.assertIn("?", batches.details(b["id"]))
            b, out = self.go(b, True)
            self.assertEqual(b["state"], "undone", out)
            self.assertEqual(before, self.everything())

    def test_killed(self):
        self.put("Docs/a")
        b = self.batch([("Docs/a", "Photos/a")])
        b["state"] = "running"
        batches.save(b)
        with open(batches.path(b["id"], ".log"), "w") as f:
            f.write('{"begin": [0], "undo": false}\n{"i": 0, "err')
        os.link(self.disk + "/Docs/a", self.disk + "/Photos/a")     # between link and unlink
        self.assertEqual(batches.load(b["id"])["state"], "interrupted")
        b, out = self.go(b, True)
        self.assertEqual(b["state"], "undone", out)
        self.assertTrue(self.have("Docs/a"))
        self.assertFalse(self.have("Photos/a"))

    def test_many(self):
        for i in range(3000):
            self.put("Docs/%d.txt" % i)
        start = time.monotonic()
        b = batches.create(self.conf, "key", "t", files.plan_rule(self.tree(), "Docs", "Photos/{year}"))
        b, _ = self.go(b)
        self.assertEqual(b["result"], {"good": 3000, "bad": 0})
        self.assertLess(time.monotonic() - start, 20)

    def test_waiting_limit_and_expiry(self):
        for i in range(batches.MOST_WAITING):
            self.put("Docs/%d" % i)
            b = self.batch([("Docs/%d" % i, "Photos/%d" % i)])
        with self.assertRaises(Refused):
            self.batch([("Docs/0", "Photos/z")])
        b["created"] -= 8 * 86400
        batches.save(b)
        with self.assertRaises(Refused):
            self.go(b)
        batches.reject(batches.rows()[-1]["id"] if batches.rows()[-1]["id"] != b["id"] else batches.rows()[0]["id"])
        b["created"] -= 90 * 86400
        batches.save(b)
        batches.clean()
        self.assertNotIn(b["id"], batches.ids())


class Fallback(Moving):
    """The same where the filesystem can not rename without replacing (mergerfs)."""
    patch = "def no(*a): raise OSError(errno.EINVAL, 'no')\nfiles.rename_noreplace = no\n"


class FallbackNoLinks(Moving):
    """The same where the filesystem, or its permissions, do not allow links either."""
    patch = Fallback.patch + "def nolink(*a, **k): raise PermissionError(1, 'no')\nos.link = nolink\n"


class Races(Base):
    def test_never_overwrites(self):
        """Two writers for the same name, in all three ways of moving."""
        real_rename, real_link = files.rename_noreplace, os.link

        def no(*a, **k):
            raise OSError(errno.EINVAL, "no")

        def nolink(*a, **k):
            raise PermissionError(errno.EPERM, "no")
        try:
            for mode in range(3):
                files.rename_noreplace = real_rename if mode == 0 else no
                os.link = real_link if mode < 2 else nolink
                for n in range(150):
                    for who in "ab":
                        self.put("Docs/%s" % who, who)
                    fd = os.open(self.disk + "/Docs", files.DIR)
                    gate, results = threading.Barrier(2), []

                    def work(who):
                        st = os.stat(who, dir_fd=fd)
                        gate.wait()
                        try:
                            files.move_noreplace(fd, who, fd, "t", st)
                            results.append(who)
                        except OSError:
                            pass
                    threads = [threading.Thread(target=work, args=(w,)) for w in "ab"]
                    [t.start() for t in threads]
                    [t.join() for t in threads]
                    os.close(fd)
                    # Not with fd: overlayfs, as in a container, lists what was there before.
                    left = sorted(self.read("Docs/" + f) for f in os.listdir(self.disk + "/Docs"))
                    self.assertEqual(left, ["a", "b"], (mode, results))
                    self.assertEqual(len(results), 1)
                    for f in os.listdir(self.disk + "/Docs"):
                        os.unlink(self.disk + "/Docs/" + f)
        finally:
            files.rename_noreplace, os.link = real_rename, real_link

    def test_random(self):
        """Nothing is ever lost, whatever the moves are; undo brings all back."""
        rnd = random.Random(1)
        for _ in range(60):
            shutil.rmtree(self.disk)
            for name in ("Photos/Private", "Docs", "Names", "Secret"):
                os.makedirs(self.disk + "/" + name)
            names = ["Docs/a", "Docs/b", "Docs/d/a", "Docs/d/b", "Photos/a", "Photos/d/a", "Photos/d/e/b"]
            for i, n in enumerate(names):
                self.put(n, str(i))
            before = self.everything()
            spots = names + ["Docs/d", "Photos/d", "Photos/d/e", "Photos/new", "Docs/new/x"]
            b = self.batch([(rnd.choice(spots), rnd.choice(spots)) for _ in range(6)])
            if not b["moves"]:
                continue
            b, _ = self.go(b)
            self.assertEqual(sorted(v for v in self.everything().values() if v is not None),
                             sorted(v for v in before.values() if v is not None))
            b, out = self.go(b, True)
            self.assertEqual(before, self.everything(), out)


class Deleting(Base):
    def setUp(self):
        super().setUp()
        self.settings({"Photos": "delete", "Docs": "delete", "Names": "organize"}, auto=("Photos", "Docs", "Names"))
        compare.job = None

    def find(self, path="Photos", **more):
        return tools.find_duplicates(self.call, path, **more)

    def same(self, text, *paths):
        for n, p in enumerate(paths):
            self.put(p, text, OLD + 100 * n)

    def delete(self, *paths):
        return batches.create(self.conf, "key", "t", files.plan_delete(self.tree("delete"), paths), "delete")

    def duplicates(self, keep, path="Photos", **more):
        before = set(batches.ids())
        text = tools.delete_duplicates(self.call, path, keep, **more)
        new = set(batches.ids()) - before
        return batches.load(new.pop()) if new else text

    def trash(self):
        return [p for p in self.everything() if files.TRASH in p]

    def test_find(self):
        big = "x" * 300000
        self.same(big, "Photos/a.jpg", "Photos/d/b.jpg", "Photos/d/c.txt")
        self.put("Photos/middle.jpg", big[:150000] + "y" + big[150001:])      # same size, start and end
        self.put("Photos/end.jpg", big[:-1] + "y")
        self.put("Photos/empty1", "")
        self.put("Photos/empty2", "")
        self.put("Photos/new.jpg", big, time.time())
        self.put("Photos/Private/p.jpg", big)
        os.link(self.disk + "/Photos/a.jpg", self.disk + "/Photos/hard.jpg")
        os.symlink("a.jpg", self.disk + "/Photos/soft.jpg")
        time.sleep(1.2)         # mergerfs notices the second name after a second
        text = self.find()
        self.assertIn("1 groups", text)
        self.assertIn("3 copies", text)
        for part in ("middle", "end.jpg", "empty", "new.jpg", "rivate", "soft"):
            self.assertNotIn(part, text)
        self.assertEqual(len([line for line in text.split("\n") if "a.jpg" in line or "hard.jpg" in line]), 1)
        self.assertIn("2 copies", self.find(match="*.jpg"))
        self.assertIn("No identical files", self.find("Docs"))

    def test_two_folders(self):
        self.same("same", "Photos/a", "Docs/b")
        self.assertIn("No identical", self.find())
        self.assertIn("2 copies", self.find(also="Docs"))
        self.assertIn("No identical", self.find(also="Photos/"))

    def test_hashes_are_kept(self):
        self.same("same", "Photos/a", "Photos/b")
        self.find()
        worker, system.worker = system.worker, None
        ask, system.ask = system.ask, lambda c, level, op, args, t: files.same_size(self.tree("read"), **args)
        try:
            self.assertIn("2 copies", self.find())      # without reading any file
        finally:
            system.worker, system.ask = worker, ask
        self.put("Photos/b", "sema", OLD)               # the same size and time, other content
        self.assertIn("No identical", self.find())
        with open(system.STATE + "/hashes.db", "rb") as f:
            self.assertNotIn(b"Photos", f.read())

    def test_damaged_hashes(self):
        with open(system.STATE + "/hashes.db", "w") as f:
            f.write("nonsense " * 1000)
        self.same("same", "Photos/a", "Photos/b")
        self.assertIn("2 copies", self.find())

    def test_goes_on_in_the_background(self):
        self.same("same", "Photos/a", "Photos/b")
        gate, real = threading.Event(), system.worker

        def slow(*args):
            gate.wait(10)
            return real(*args)
        system.worker, wait = slow, compare.run.__defaults__
        compare.run.__defaults__ = (0.2,)
        try:
            self.assertIn("NOT FINISHED", self.find())
            self.assertIn("NO BATCH YET", self.duplicates("oldest"))
            with self.assertRaisesRegex(Refused, "Another search"):
                self.find("Docs")
            gate.set()
            compare.job.join(10)
            compare.run.__defaults__ = wait
            self.assertIn("2 copies", self.find())
        finally:
            system.worker, compare.run.__defaults__ = real, wait

    def test_snapraid(self):
        real, system.snapraid_busy = system.snapraid_busy, lambda: "SnapRAID is working on the disks"
        try:
            with self.assertRaisesRegex(Refused, "SnapRAID"):
                self.find()
        finally:
            system.snapraid_busy = real

    def test_checksum(self):
        self.put("Photos/a", "hello")
        text = tools.checksum(self.call, ["Photos/a", "Photos/no", "Photos", "Secret/x"])
        self.assertIn(hashlib.sha256(b"hello").hexdigest() + " | 5 B | Photos/a", text)
        self.assertIn("Photos/no: it does not exist", text)

    def test_delete_and_restore(self):
        for n in "abc":
            self.put("Photos/d/%s.txt" % n, n)
        before = self.everything()
        b = self.delete("Photos/d/a.txt", "Photos/d/b.txt", "Photos/d/a.txt", "Photos/d", "Photos/no")
        self.assertEqual((len(b["moves"]), len(b["problems"]), b["auto"], b["state"]), (2, 2, False, "waiting"))
        self.assertEqual(before, self.everything())
        row = batches.rows()[0]
        self.assertEqual((row["kind"], row["canrun"], row["candelete"], row["canundo"]), ("delete", False, True, False))
        self.assertIn("30 days", row["question"])
        b, out = self.go(b)
        self.assertEqual((b["state"], b["result"]), ("done", {"good": 2, "bad": 0}), out)
        self.assertEqual([n for n in os.listdir(self.disk + "/Photos/d") if files.TRASH not in n], ["c.txt"])
        self.assertNotIn("a.txt", files.list_files(self.tree(), "Photos", recursive=True))
        self.assertIn("Done", tools.check_batch(self.call, b["id"]))
        b, out = self.go(b, True)
        self.assertEqual((b["state"], before), ("undone", self.everything()), out)

    def test_trash_days_after_power_loss(self):
        """They count from when the files were deleted, not from the request."""
        self.put("Photos/a")
        b = self.delete("Photos/a")
        b["created"] -= 6 * 86400
        batches.save(b)
        states, save = [], batches.save
        batches.save = lambda b: states.append((b["state"], time.time() - b.get("finished", 0) < 60)) or save(b)
        try:
            self.go(b)
        finally:
            batches.save = save
        self.assertEqual(states, [("running", True), ("done", True)])

    def test_hash_after_rename(self):
        """mergerfs shows the old ctime for a second after a file was moved."""
        self.put("Photos/a", "hello")
        f = files.stat_files(self.tree(), ["Photos/a"])["files"][0]
        digest = hashlib.sha256(b"hello").hexdigest()
        self.assertEqual(files.hash_file(self.tree(), dict(f, ctime=f["ctime"] - 1), 0,
                                         lambda n: os.chmod(self.disk + "/Photos/a", 0o640)), digest)
        with self.assertRaises(Refused):
            files.hash_file(self.tree(), dict(f, mtime=f["mtime"] - 1), 0, lambda n: None)

        def write(n):       # once: the longer file is read on
            if os.path.getsize(self.disk + "/Photos/a") == 5:
                with open(self.disk + "/Photos/a", "a") as file:
                    file.write("!")
        with self.assertRaises(Refused):
            files.hash_file(self.tree(), f, 0, write)

    def test_for_good(self):
        self.put("Photos/a")
        self.settings({"Photos": "delete"}, more="<trashdays>0</trashdays>")
        b = self.delete("Photos/a")
        self.assertIn("NOT be undone", batches.rows()[0]["question"])
        b, _ = self.go(b)
        self.assertEqual(b["state"], "done")
        self.assertFalse(self.have("Photos/a") or self.trash())
        self.assertFalse(batches.rows()[0]["canundo"])
        for what in (lambda: self.go(b, True), lambda: batches.empty(b["id"])):
            with self.assertRaises(Refused):
                what()

    def test_empty(self):
        self.put("Photos/a", "a")
        self.put("Photos/b", "b")
        b, _ = self.go(self.delete("Photos/a"))
        other, _ = self.go(self.delete("Photos/b"))
        batches.old_trash()
        self.assertEqual(batches.load(b["id"])["state"], "done")
        b["finished"] -= 31 * 86400
        batches.save(b)
        batches.old_trash()
        self.assertEqual(batches.load(b["id"])["state"], "emptied")
        self.assertEqual(batches.load(other["id"])["state"], "done")
        with self.assertRaises(Refused):
            self.go(b, True)
        batches.empty(other["id"], lambda text: None)
        self.assertEqual(self.trash(), [])

    def test_level(self):
        self.put("Names/a")
        self.put("Photos/Private/p")
        self.assertEqual(self.delete("Names/a", "Photos/Private/p", "Photos/../Secret/x")["moves"], [])
        self.put("Photos/a")
        b = self.delete("Photos/a")
        self.settings({"Photos": "organize"})
        with self.assertRaises(Refused):
            self.go(b)
        self.assertTrue(self.have("Photos/a"))

    def test_changed(self):
        for n in "abc":
            self.put("Photos/" + n, n)
        b = self.delete("Photos/a", "Photos/b", "Photos/c")
        self.put("Photos/a", "new")
        os.unlink(self.disk + "/Photos/b")
        os.symlink("a", self.disk + "/Photos/b")
        b, _ = self.go(b)
        self.assertEqual(b["result"], {"good": 1, "bad": 2})
        self.assertEqual(self.read("Photos/a"), "new")

    def test_duplicates(self):
        self.same("same", "Photos/old", "Photos/d/mid", "Photos/new")
        self.same("other", "Photos/x1", "Photos/x2")
        before = self.everything()
        for keep, left in (("oldest", {"old", "x1"}), ("newest", {"new", "x2"}), ("Photos/d", {"d", "x1", "x2"})):
            b, out = self.go(self.duplicates(keep))
            self.assertEqual(b["state"], "done", out)
            self.assertEqual({n for n in os.listdir(self.disk + "/Photos") if files.TRASH not in n} - {"Private", "d"} | (
                {"d"} if self.have("Photos/d/mid") else set()), left)
            self.assertIn("same as", batches.details(b["id"]))
            self.go(b, True)
            self.assertEqual(before, self.everything())
        with self.assertRaises(Refused):
            self.duplicates("best")

    def test_one_copy_always_stays(self):
        self.same("same", "Photos/a", "Photos/b")
        first, second = self.duplicates("oldest"), self.duplicates("newest")
        self.assertEqual(self.go(first)[0]["state"], "done")
        b, out = self.go(second)
        self.assertEqual(b["result"], {"good": 0, "bad": 1}, out)
        self.assertEqual(self.read("Photos/a"), "same")

    def test_kept_copy_changed(self):
        def other():
            self.put("Photos/a", "sema")
            os.utime(self.disk + "/Photos/a", (OLD, OLD))

        def hard():
            os.unlink(self.disk + "/Photos/a")
            os.link(self.disk + "/Photos/b", self.disk + "/Photos/a")

        def soft():
            os.unlink(self.disk + "/Photos/a")
            os.symlink("b", self.disk + "/Photos/a")

        def gone():
            os.unlink(self.disk + "/Photos/a")
        for change in (other, hard, soft, gone):
            for n in "ab":
                if self.have("Photos/" + n):
                    os.unlink(self.disk + "/Photos/" + n)
            self.same("same", "Photos/a", "Photos/b")
            b = self.duplicates("oldest")
            change()
            b, out = self.go(b)
            self.assertEqual(b["result"], {"good": 0, "bad": 1}, (change, out))
            self.assertEqual(self.read("Photos/b"), "same")

    def test_restore_does_not_overwrite(self):
        self.put("Photos/a", "mine")
        b, _ = self.go(self.delete("Photos/a"))
        self.put("Photos/a", "theirs")
        b, _ = self.go(b, True)
        self.assertEqual((b["state"], self.read("Photos/a")), ("partlyundone", "theirs"))
        os.unlink(self.disk + "/Photos/a")
        b, _ = self.go(b, True)
        self.assertEqual(self.read("Photos/a"), "mine")
        self.assertEqual(self.trash(), [])

    def test_interrupted(self):
        for i in range(120):
            self.put("Photos/%d" % i, str(i))
        before, real = self.everything(), system.snapraid_busy
        for stop in (0, 1, 2):
            b, calls = self.delete(*["Photos/%d" % i for i in range(120)]), []

            def busy():
                calls.append(1)
                return "stop" if len(calls) - 2 == stop else ""
            system.snapraid_busy = busy
            b, _ = self.go(b)
            system.snapraid_busy = real
            self.assertEqual((b["state"], b["result"]["good"]), ("interrupted", stop * 50))
            b, out = self.go(b, True)
            self.assertEqual((b["state"], before), ("undone", self.everything()), out)

    def test_tools_only_with_level(self):
        def names():
            return {t["name"] for t in tools.answer({"op": "info", "key": "key", "client": "192.168.1.5", "https": True,
                                                     "proxied": False})["tools"]}
        tools.guard = tools.Guard()
        self.assertIn("delete_files", names())
        self.settings()
        self.assertFalse({"delete_files", "delete_duplicates"} & names())

    def test_old_batches_are_moves(self):
        self.put("Docs/a")
        b = self.batch([("Docs/a", "Photos/a")])
        del b["kind"]
        batches.save(b)
        self.assertEqual(batches.rows()[0]["kind"], "move")
        self.assertEqual(self.go(b)[0]["state"], "done")


class DeletingInPlace(Deleting):
    """The same where a pool refuses a move into the trash folder."""
    patch = ("def no(*a): raise OSError(errno.EXDEV, 'no')\nfiles.open_trash = no\n")


class Access(Base):
    def setUp(self):
        super().setUp()
        tools.guard = tools.Guard()
        tools.own_networks = lambda: [tools.ipaddress.ip_network("2001:db8:1::/64")]

    def ask(self, **more):
        return tools.answer({"op": "info", "key": "key", "client": "192.168.1.5", "https": True,
                             "proxied": False, **more})

    def test_who_may_connect(self):
        for client, ok in (("10.0.0.1", 1), ("8.8.8.8", 0), ("127.0.0.1", 0), ("::1", 0), ("100.100.1.1", 0),
                           ("2001:db8:1::5", 1), ("2001:db8:2::5", 0), ("fd12::1", 1), ("fd7a:115c:a1e0::1", 0),
                           ("::ffff:192.168.1.1", 1), ("::ffff:8.8.8.8", 0), ("", 0), ("fe80::1", 1)):
            self.assertEqual(self.ask(client=client)["status"], 200 if ok else 403, client)
        self.settings(more="<tailscale>1</tailscale>")
        self.assertEqual(self.ask(client="100.100.1.1")["status"], 200)
        self.assertEqual(self.ask(client="fd7a:115c:a1e0::1")["status"], 200)
        self.assertEqual(self.ask(client="127.0.0.1")["status"], 403)
        self.assertEqual(self.ask(proxied=True)["status"], 403)

    def test_keys(self):
        for key, status in (("key", 200), ("today", 200), ("old", 401), ("", 401), ("nope", 401)):
            self.assertEqual(self.ask(key=key)["status"], status, key)
        self.assertEqual(self.ask(https=False)["status"], 403)
        self.settings(more="<allowhttp>1</allowhttp>")
        self.assertEqual(self.ask(https=False)["status"], 200)
        self.settings(enable=0)
        self.assertEqual(self.ask()["status"], 503)

    def test_guessing(self):
        for _ in range(10):
            self.assertEqual(self.ask(key="bad")["status"], 401)
        self.assertEqual(self.ask()["status"], 429)
        self.assertEqual(self.ask(client="192.168.1.6")["status"], 200)

    def test_scopes(self):
        names = {t["name"] for t in self.ask(key="statusonly")["tools"]}
        self.assertEqual(names, {"nas_status", "backup_status"})
        self.assertNotIn("nas_status", {t["name"] for t in self.ask(key="other")["tools"]})
        self.assertTrue(self.ask(key="statusonly", op="call", tool="list_files", args={"path": "Docs"})["unknown"])
        self.assertTrue(self.ask(op="call", tool="system_log", args={})["unknown"])
        self.settings(more="<logs>1</logs>")
        self.assertIn("system_log", {t["name"] for t in self.ask()["tools"]})

    def test_arguments(self):
        self.assertEqual(tools.arguments("list_files", {"path": "a", "page": "2", "recursive": "True", "search": None}),
                         {"path": "a", "page": 2, "recursive": True})
        self.assertEqual(tools.arguments("move_files", {"moves": '[{"from": "a", "to": "b"}]'}),
                         {"moves": [{"from": "a", "to": "b"}]})
        for name, args in (("list_files", {}), ("list_files", {"path": "a", "page": "x"}), ("list_files", {"folder": 1}),
                           ("list_files", []), ("move_files", {"moves": [{"from": "a"}]}), ("move_files", {"moves": 3}),
                           ("list_files", {"path": ["a"]})):
            with self.assertRaises(Refused):
                tools.arguments(name, args)

    def test_batch_belongs_to_key(self):
        self.put("Docs/a")
        text = self.ask(op="call", tool="move_files", args={"moves": [{"from": "Docs/a", "to": "Photos/a"}]})["text"]
        self.assertIn("NOTHING HAS BEEN MOVED YET", text)
        self.assertTrue(self.have("Docs/a"))
        batch = batches.ids()[0]
        self.assertIn("Waiting", self.ask(op="call", tool="check_batch", args={"batch": batch})["text"])
        self.assertFalse(self.ask(key="other", op="call", tool="check_batch", args={"batch": batch})["ok"])
        self.assertFalse(self.ask(op="call", tool="check_batch", args={"batch": "../../x"})["ok"])

    def test_auto(self):
        started = []
        start, batches.start = batches.start, started.append
        try:
            self.put("Docs/a")
            self.settings(auto=("Docs",))
            tools.move_files(self.call, [{"from": "Docs/a", "to": "Photos/a"}])
            self.assertEqual(started, [])       # Photos still needs approval
            tools.move_files(self.call, [{"from": "Docs/a", "to": "Docs/b"}])
            self.assertEqual(len(started), 1)
        finally:
            batches.start = start

    def test_nothing_to_move(self):
        text = self.ask(op="call", tool="organize_files", args={"source": "Docs", "into": "Photos"})["text"]
        self.assertIn("Nothing to do", text)
        self.assertEqual(batches.ids(), [])

    def test_redact(self):
        for text in ("password=hunter2 x", 'PASSWORD: "hunter2 more"', "api_key=hunter2", "Authorization: Bearer hunter2",
                     "https://me:hunter2@host/", '{"token": "hunter2"}', "cmd --password hunter2"):
            self.assertNotIn("hunter2", tools.redact(text), text)
        self.assertEqual(tools.redact("accepted password for dave"), "accepted password for dave")

    def test_tools_are_small(self):
        self.assertLess(len(json.dumps([tools.describe(n) for n in tools.TOOLS])), 7000)


class Status(Base):
    def test_status(self):
        answers = {
            "getInformation": {"hostname": "nas", "version": "8.11", "uptime": 90000.5, "cpuUtilization": 3.2,
                               "memUsed": "1000000000", "memTotal": "8000000000", "availablePkgUpdates": 2,
                               "rebootRequired": True, "configDirty": False},
            "enumerateMountedFilesystems": [{"mountpoint": "/srv/a", "comment": "", "label": "data", "type": "btrfs",
                                             "size": "1000", "available": "50", "usagewarnthreshold": 85}],
            "getList": {"data": [{"devicename": "sda", "model": "X", "overallstatus": "BAD_SECTOR", "temperature": "30"},
                                 {"devicename": "sdb", "model": "Y", "overallstatus": False},
                                 {"devicename": "sdc", "model": "Z", "overallstatus": "BAD_STATUS", "temperature": "0"}]}}

        def rpc(service, method, params=None):
            if method == "getStatus":
                raise RuntimeError("broken")
            return answers[method]
        old, tools.rpc = tools.rpc, rpc
        try:
            text = tools.nas_status(self.call)
        finally:
            tools.rpc = old
        for part in ("up 1 days 1 hours", "a restart is needed", "95% used", "NEARLY FULL", "PROBLEM (BAD_SECTOR), 30 °C",
                     "sdc Z: no health data, or it failed (BAD_STATUS)",
                     "asleep", "could not be read (broken)"):
            self.assertIn(part, text)


class Http(Base):
    """The whole way, except for the web server."""

    def setUp(self):
        super().setUp()
        tools.guard = tools.Guard()
        tools.SOCKET, web.SOCKET = self.dir + "/helper", self.dir + "/web"
        self.web = web.Server(web.SOCKET, web.Handler)
        self.web.users = (os.geteuid(),)
        for server in (tools.Server(tools.SOCKET, tools.Handler), self.web):
            threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)

    def send(self, body, method="POST", **headers):
        c = http.client.HTTPConnection("nas")
        c.sock = socket.socket(socket.AF_UNIX)
        c.sock.connect(web.SOCKET)
        send = {"Authorization": "Bearer key", "X-Real-IP": "192.168.1.5", "X-Scheme": "https", "Host": "nas"}
        send.update({k.replace("_", "-"): v for k, v in headers.items()})
        c.request(method, "/mcp", body if isinstance(body, bytes) else json.dumps(body).encode(),
                  {k: v for k, v in send.items() if v is not None})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, json.loads(data) if data else None

    def new(self, method, params=None, meta=True, **headers):
        params = dict(params or {})
        if meta:
            params["_meta"] = {web.META + "protocolVersion": web.NEW, web.META + "clientCapabilities": {}}
        return self.send({"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                         **{"MCP_Protocol_Version": web.NEW, "Mcp_Method": method, **headers})

    def test_old_protocol(self):
        def call(method, **params):
            return self.send({"jsonrpc": "2.0", "id": 7, "method": method, "params": params})
        status, r = call("initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={})
        self.assertEqual((status, r["id"], r["result"]["protocolVersion"]), (200, 7, "2025-06-18"))
        self.assertEqual(self.send({"jsonrpc": "2.0", "method": "notifications/initialized"}), (202, None))
        self.assertEqual(call("ping")[1]["result"], {})
        self.assertGreater(len(call("tools/list")[1]["result"]["tools"]), 8)
        r = call("tools/call", name="list_folders", arguments={})[1]["result"]
        self.assertFalse(r["isError"])
        self.assertIn("Photos", r["content"][0]["text"])
        self.assertTrue(call("tools/call", name="list_files", arguments={"path": "Secret"})[1]["result"]["isError"])
        self.assertEqual(call("tools/call", name="no")[1]["error"]["code"], -32602)
        self.assertEqual(call("nothing")[1]["error"]["code"], -32601)

    def test_new_protocol(self):
        status, r = self.new("server/discover")
        self.assertEqual(status, 200)
        self.assertEqual(r["result"]["resultType"], "complete")
        self.assertIn(web.NEW, r["result"]["supportedVersions"])
        status, r = self.new("tools/call", {"name": "list_folders"}, Mcp_Name="list_folders")
        self.assertEqual((status, r["result"]["isError"]), (200, False))
        self.assertEqual(self.new("tools/call", {"name": "list_folders"}, Mcp_Name="=?base64?bGlzdF9mb2xkZXJz?=")[0], 200)
        for got, want in ((self.new("tools/call", {"name": "list_folders"}, Mcp_Name="list_files"), (400, -32020)),
                          (self.new("tools/list", Mcp_Method="tools/call"), (400, -32020)),
                          (self.new("tools/list", MCP_Protocol_Version="2025-06-18"), (400, -32020)),
                          (self.new("tools/list", meta=False), (400, -32602)),
                          (self.new("tools/list", meta=False, MCP_Protocol_Version="2030-01-01"), (400, -32022)),
                          (self.new("initialize"), (404, -32601)), (self.new("x"), (404, -32601))):
            self.assertEqual((got[0], got[1]["error"]["code"]), want)

    def test_only_the_web_server(self):
        self.web.users = (os.geteuid() + 1,)
        with self.assertRaises((http.client.RemoteDisconnected, ConnectionError)):
            self.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})

    def test_refused(self):
        ok = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        self.assertEqual(self.send(ok)[0], 200)
        for status, headers in ((401, {"Authorization": None}), (401, {"Authorization": "Bearer x"}),
                                (403, {"Origin": "https://evil.example"}), (403, {"X_Forwarded_For": "1.2.3.4"}),
                                (403, {"Tailscale_User_Login": "x"}), (403, {"X_Scheme": "http"}),
                                (403, {"X_Real_IP": "8.8.8.8"})):
            self.assertEqual(self.send(ok, **headers)[0], status, headers)
        self.assertEqual(self.send(ok, Origin="https://nas")[0], 200)
        for body, status in ((b"{", 400), (b"[]", 400), (b"[" * 100000, 400), (b'{"method": 3}', 400),
                             (b'{"method": "ping", "params": [1]}', 400)):
            self.assertEqual(self.send(body)[0], status, body[:20])
        self.assertEqual(self.send(b"", Content_Length=str(web.BODY + 1))[0], 413)
        for method in ("GET", "DELETE"):
            self.assertEqual(self.send(b"", method)[0], 405)


if __name__ == "__main__":
    unittest.main(verbosity=1, warnings="ignore")
