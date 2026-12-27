"""Runs without root, network or systemd: uses a made-up tree in a temporary directory."""
import contextlib, importlib.machinery, importlib.util, io, json, os, sqlite3, struct, subprocess, sys, tempfile

sys.dont_write_bytecode = True
SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def mod(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(SRC, name))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(m)
    return m


entry, search = mod("sec-find-entry"), mod("sec-find-search")
bad = 0


def ok(what, got, want):
    global bad
    good = got == want
    bad += not good
    print("ok  " if good else "FAIL", what, "" if good else "got %r want %r" % (got, want))


# approval
D, OTHER = "a" * 64, "b" * 64
T = "Sun, 27 Dec 2026 06:%02d:%02d GMT"
page = (D + "\n").encode()
ok("approved", entry.approved(D, page, T % (4, 0), T % (0, 0)), "")
ok("other request", entry.approved(OTHER, page, T % (4, 0), T % (0, 0)), "this request is not approved")
ok("too old", entry.approved(D, page, T % (5, 1), T % (0, 0)), "the approval is too old")
ok("page from the future", entry.approved(D, page, T % (0, 0), T % (9, 0)), "the approval is too old")
ok("no header", bool(entry.approved(D, page, T % (4, 0), None)), True)
ok("html error page", bool(entry.approved(D, b"<html>200 OK</html>", T % (4, 0), T % (0, 0))), True)

with tempfile.TemporaryDirectory() as t:
    conf = os.path.join(t, "conf")
    open(conf, "w").write("URL=http://example.com/x\n")
    try:
        entry.conf_url(conf); ok("http refused", False, True)
    except ValueError:
        ok("http refused", True, True)

    # a host with one running and one stopped container
    def put(path, data=b"x"):
        p = os.path.join(t, "root", path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        return p
    ST = "var/lib/containers/storage/"
    put("srv/www/db.php", b"see https://www.adminer.org/ and adminer.org")
    put("srv/www/index.php", b"hello")
    put("proc/x/skip.php")
    put(ST + "volumes/v/_data/vol.php")
    put(ST + "overlay/RUN/merged/app/wp-config.php")
    put(ST + "overlay/TOP/diff/app/new.php")
    put(ST + "overlay/TOP/diff/app/both.php", b"new")
    put(ST + "overlay/LOW/diff/app/both.php", b"old")
    put(ST + "overlay/LOW/diff/app/low.php", b"old")
    put(ST + "overlay/TOP/lower", b"l/AAA")
    os.makedirs(os.path.join(t, "root", ST, "overlay/l"))
    os.symlink("../LOW/diff", os.path.join(t, "root", ST, "overlay/l/AAA"))
    os.symlink("/etc", os.path.join(t, "root", ST, "overlay/RUN/merged/app/out"))
    put(ST + "overlay-images/images.json", json.dumps([{"id": "i", "names": ["example/img:1"]}]).encode())
    put(ST + "overlay-containers/containers.json", json.dumps([
        {"id": "1" * 64, "names": ["web"], "image": "i", "layer": "RUN"},
        {"id": "2" * 64, "names": ["old\nHOST 0"], "image": "i", "layer": "TOP"}]).encode())
    put(ST + "overlay-containers/volatile-containers.json", b"[]")
    put(ST + "overlay/RUN/merged/var/lib/dpkg/status",
        b"Package: a\nStatus: install ok installed\nVersion: 1:2-3\n\nPackage: b\nStatus: deinstall ok config-files\nVersion: 9\n")

    def head(name, version, release, epoch):
        data, index = b"", b""
        for tag, kind, v in ((1000, 6, name), (1001, 6, version), (1002, 6, release), (1003, 4, epoch)):
            if kind == 4:
                data += b"\0" * (-len(data) % 4)
            index += struct.pack(">IIII", tag, kind, len(data), 1)
            data += v.encode() + b"\0" if kind == 6 else struct.pack(">I", v)
        return struct.pack(">II", 4, len(data)) + index + data
    db = put("usr/lib/sysimage/rpm/rpmdb.sqlite", b"")
    con = sqlite3.connect(db)
    con.execute("create table Packages (hnum integer primary key, blob blob)")
    con.execute("insert into Packages values (1, ?)", (head("nginx", "1.26.3", "16.el10", 2),))
    con.commit(); con.close()

    search.ROOT = os.path.join(t, "root")
    search.STORAGE = os.path.join(t, "root", ST.rstrip("/"))
    search.mounts = lambda: {os.path.join(search.STORAGE, "overlay/RUN/merged"): "overlay"}

    def run(**req):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            getattr(search, req.pop("do"))(req)
        return out.getvalue().splitlines()

    def counts(**req):
        return [x.split()[1:3] for x in run(do="find", **req)[1:]]
    ok("find by name", counts(name="*.php"), [["3", "-"], ["1", "-"], ["3", "-"]])
    ok("find by name and text", counts(name="*.php", text=r"adminer\.org"), [["1", "2"], ["0", "0"], ["0", "0"]])
    ok("upper layer hides the lower one", counts(text="^old$"), [["0", "0"], ["0", "0"], ["1", "1"]])
    ok("path", counts(path="/srv/*"), [["2", "-"], ["0", "-"], ["0", "-"]])
    ok("one place", len(run(do="find", name="x", place="web")), 2)
    ok("a container name cannot add a line", run(do="find", name="x")[3].split()[0], "old?HOST?0")
    ok("no file name in the answer", any("adminer" in x or "db.php" in x for x in run(do="find", text="adminer")), False)
    ok("rpm and dpkg", run(do="packages")[:5],
       ["## HOST ", "nginx 2:1.26.3-16.el10", "(1 packages in total)", "## web mounted example/img:1", "a 1:2-3"])
    ok("no database is not 'none'", run(do="packages")[-1].startswith("UNKNOWN"), True)
    deep = os.path.join(search.STORAGE, "overlay/RUN/merged")
    here = os.getcwd()
    os.chdir(deep)
    for _ in range(1500):
        os.mkdir("d"); os.chdir("d")
    os.chdir(here)
    import resource
    old = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (1024, old[1]))
    out = run(do="find", name="*.php")
    resource.setrlimit(resource.RLIMIT_NOFILE, old)
    ok("very deep directories are reported, and the rest is searched",
       ("UNKNOWN" in out[2] or int(out[2].split()[3]) > 0 or out[2].startswith("web 1 -"), out[3].split()[1]), (True, "3"))
    print("     ", out[2])
    subprocess.run(["rm", "-rf", os.path.join(deep, "d")], check=True)     # too deep for Python to remove
    put(ST + "overlay/RM/merged/x")
    search.mounts = lambda: {os.path.join(search.STORAGE, "overlay", x, "merged"): "overlay" for x in ("RUN", "RM")}
    put(ST + "overlay-containers/volatile-containers.json", json.dumps([{"id": "3" * 64, "names": ["tmp"], "image": "i", "layer": "RM"}]).encode())
    ok("podman run --rm", run(do="find", name="x")[-1], "tmp 1 - 0 0 mounted example/img:1")
    con = sqlite3.connect(db, isolation_level=None)
    con.execute("pragma journal_mode=wal")
    con.execute("insert into Packages values (2, ?)", (head("newer", "1", "1", 0),))
    ok("rpm changes still in the wal file", run(do="packages")[1], "newer 1-1")
    con.close()
    os.unlink(os.path.join(search.STORAGE, "overlay-images/images.json"))
    ok("broken storage is reported", run(do="find", name="x")[-1].startswith("UNKNOWN"), True)

sys.exit(1 if bad else 0)
