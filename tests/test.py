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
    put("srv/www/db.php", b"see https://www.needle.org/ and needle.org")
    put("srv/www/index.php", b"hello")
    put("proc/x/skip.php"); put("net/x/skip.php"); put("run/tmpfs.php")
    put("etc/shadow", b"needle.org"); put("root/k", b"-----BEGIN OPENSSH PRIVATE KEY-----\nneedle.org")
    os.symlink("db.php", os.path.join(t, "root/srv/www/link.php")); os.makedirs(os.path.join(t, "root/srv/dir.php"))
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
    FS = {os.path.join(t, "root", d): fs for d, fs in (("proc", "proc"), ("net", "nfs4"), ("run", "tmpfs"))}
    search.STORAGE_CONFS = [os.path.join(t, "storage.conf")]
    search.mounts = lambda: {**FS, os.path.join(search.STORAGE, "overlay/RUN/merged"): "overlay"}

    def run(**req):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            search.check(req)
            getattr(search, req["do"])(req)
        return out.getvalue().splitlines()

    def counts(**req):
        return [x.split()[1:3] for x in run(do="find", **req)[1:] if not x.startswith("STORAGE")]
    ok("find by name", counts(name="*.php"), [["3", "2"], ["1", "0"], ["1", "0"], ["3", "0"]])
    ok("find by name and text", counts(name="*.php", text=r"needle\.org"), [["1", "0"], ["0", "0"], ["0", "0"], ["0", "0"]])
    ok("upper layer hides the lower one", counts(text="^old$"), [["0", "0"], ["0", "0"], ["0", "0"], ["1", "0"]])
    ok("path", counts(path="/srv/*"), [["2", "3"], ["0", "0"], ["0", "0"], ["0", "0"]])
    ok("one place", len(run(do="find", name="x", place="web")), 2)
    ok("a container name cannot add a line", run(do="find", name="x")[5].split()[0], "old?HOST?0")
    ok("no file name in the answer", any("needle" in x or "db.php" in x for x in run(do="find", text="needle")), False)
    ok("rpm and dpkg", run(do="packages")[:5],
       ["## HOST ", "nginx 2:1.26.3-16.el10", "(rpm: 1 packages in total)", "## web mounted example/img:1", "a 1:2-3"])
    ok("no database is not 'none'", run(do="packages")[-1].startswith("UNKNOWN"), True)
    ok("keys and hashes are withheld, network mounts are reported",
       run(do="find", text="needle")[1], "HOST 1 0 0 0 2 1 -")
    ok("what counts as a secret", [search.secret(x) for x in ("/etc/shadow-", "/etc/ssh/ssh_host_rsa_key", "/home/a/.ssh/id_x",
       "/usr/share/locale/ja/LC_MESSAGES/shadow.mo", "/usr/share/man/man5/shadow.5.gz", "/home/a/.ssh/id_x.pub")], [True] * 3 + [False] * 3)
    ok("unknown place", run(do="find", name="x", place="wbe")[1], "UNKNOWN: no such place: wbe")
    for bad_req in ({"do": "find", "txt": "x", "name": "y"}, {"do": "find", "name": 1}, {"do": "status", "place": "HOST"}):
        try:
            search.check(bad_req); ok("bad request refused", False, True)
        except ValueError:
            ok("bad request refused", True, True)

    # what somebody who is root in a container, or owns a volume, could do
    here = os.getcwd()
    for d in (os.path.join(search.STORAGE, "overlay/RUN/merged"), os.path.join(search.STORAGE, "volumes/v/_data")):
        os.chdir(d)
        for _ in range(1500):
            os.mkdir("d"); os.chdir("d")
        os.chdir(here)
    out = run(do="find", name="*.php")
    ok("very deep directories only add to unreadable", [x.split()[1:4] for x in out[1:] if x[:7] != "STORAGE"],
       [["3", "2", "0"], ["1", "0", "1"], ["1", "0", "1"], ["3", "0", "0"]])
    for d in ("overlay/RUN/merged/d", "volumes/v/_data/d"):
        subprocess.run(["rm", "-rf", os.path.join(search.STORAGE, d)], check=True)     # too deep for Python
    search.FILE_TIME = 0.5
    put("srv/slow", b"a" * 40)
    ok("a slow expression costs one file only", run(do="find", path="/srv/*", text="(a+)+b|needle")[1], "HOST 1 0 1 0 0 1 -")
    os.unlink(os.path.join(t, "root/srv/slow"))

    # big files: searched for text only if name or path has no wildcard
    def big(name, size, start=b"", middle=b"", end=b""):
        p = put("srv/" + name, start)
        with open(p, "r+b") as f:
            f.seek(size // 2); f.write(middle)
            f.seek(size - len(end)); f.write(end)
            f.truncate(size)
        return p
    MB = 1 << 20
    host = lambda **req: run(do="find", **req)[1]
    lib = big("lib.so.1", 30 * MB, end=b"node-v22.24.0")
    ok("big file, exact name", host(name="lib.so.1", text=r"node-v22\.24\.0$"), "HOST 1 0 0 0 0 1 -")
    ok("big file, exact path", host(path="/srv/lib.so.1", text=r"node-v22\.24\.0"), "HOST 1 0 0 0 0 1 -")
    ok("big file, exact name, no match", host(name="lib.so.1", text=r"node-v26"), "HOST 0 0 0 0 0 1 -")
    ok("big file, a match longer than any block", host(name="lib.so.1", text=r"(?s)\A.*node-v22"), "HOST 1 0 0 0 0 1 -")
    for w in ("lib.so.*", "lib.so.?", "lib.so.[1]"):
        ok("big file, wildcard " + w, host(name=w, text="node-v22"), "HOST 0 0 0 1 0 1 -")
    ok("big file, only text", host(text="node-v22"), "HOST 0 0 0 1 2 1 -")
    big("huge", search.MAX_NAMED + 1, end=b"needle")
    ok("too big even with an exact name", host(name="huge", text="needle"), "HOST 0 0 0 1 0 1 -")
    os.unlink(os.path.join(t, "root/srv/huge"))
    big("k1", 30 * MB, start=b"-----BEGIN RSA PRIVATE KEY-----\n", end=b"needle")
    big("k2", 30 * MB, middle=b"x PRIVATE KEY-----\n" + b"A" * 60, end=b"needle")
    ok("big file with a key at the start is withheld", host(name="k1", text="needle"), "HOST 0 0 0 0 1 1 -")
    ok("big file with a key inside is withheld", host(name="k2", text="needle"), "HOST 0 0 0 0 1 1 -")
    big("slow", 30 * MB, start=b"a" * 40)
    search.NAMED_TIME = 0.5
    ok("a slow expression on a big file", host(name="slow", text="(a+)+b"), "HOST 0 0 1 0 0 1 -")
    search.NAMED_TIME = 60
    real_map = search.mmap.mmap

    def shrinks(f, size, access):       # somebody shortens the file at the worst moment
        if when == "before":
            os.truncate(lib, 100)
        m = real_map(f, size, access=access)
        os.truncate(lib, 100)
        return m
    search.mmap.mmap = shrinks
    when = "before"
    ok("shortened before it is mapped: not 'none'", host(name="lib.so.1", text="node"), "HOST 0 0 1 0 0 1 -")
    when = "after"
    big("lib.so.1", 30 * MB)
    out = run(do="find", name="lib.so.1", text="node")
    ok("shortened during the search: not 'none'", (out[1], out[4].split()[:2]),
       ("HOST UNKNOWN: the search crashed or was too slow", ["web", "0"]))
    search.mmap.mmap = real_map
    for x in ("lib.so.1", "k1", "k2", "slow"):
        os.unlink(os.path.join(t, "root/srv", x))

    find_count, search.PLACE_TIME = search.count, -19
    search.count = lambda place, *a: place.name != "web" and find_count(place, *a) or __import__("time").sleep(60)
    out = run(do="find", name="x", place="web")
    ok("a search that hangs is stopped", out[-1], "web UNKNOWN: the search crashed or was too slow")
    search.PLACE_TIME = 300
    search.count = lambda place, *a: os.abort() if place.name == "web" else find_count(place, *a)
    out = run(do="find", name="*.php")
    ok("a crash does not hide the others", (out[1].split()[1], out[4], out[5].split()[1]),
       ("3", "web UNKNOWN: the search crashed or was too slow", "3"))
    search.count = find_count
    merged = ST + "overlay/RUN/merged/"
    vdb = put(merged + "var/lib/rpm/rpmdb.sqlite", b"")
    con = sqlite3.connect(vdb)
    con.execute("create view Packages as with recursive r(blob) as (select 1 union all select 1 from r) select blob from r")
    con.commit(); con.close()
    put(merged + "var/lib/dpkg/status", b"Package: a\nStatus: install ok half-configured\nVersion: 1\n\n"
        b"Package: b\nStatus: deinstall ok config-files\nVersion: 9\n")
    ok("a second database does not hide the first", run(do="packages", place="web")[1:],
       ["UNKNOWN: could not read the rpm database /var/lib/rpm (ValueError)", "a 1", "(dpkg: 1 packages in total)"])
    with open(os.path.join(t, "root", merged, "var/lib/dpkg/status"), "wb") as f:
        f.truncate(10 << 30)
    os.environ["CACHE_DIRECTORY"] = cache = os.path.join(t, "cache"); os.mkdir(cache)
    os.unlink(vdb); put(merged + "var/lib/rpm/rpmdb.sqlite-wal", b"x")
    with open(vdb, "wb") as f:
        f.write(b"x"); f.truncate(10 << 30)
    ok("huge databases are refused", [x.split()[0] for x in run(do="packages", place="web")[1:]], ["UNKNOWN:"] * 2)
    ok("nothing is left in the cache", os.listdir(cache), [])
    os.unlink(vdb); os.symlink(db, vdb)
    os.unlink(os.path.join(t, "root", merged, "var/lib/dpkg/status"))
    ok("a link out of the container is not followed", run(do="packages", place="web")[1:],
       ["UNKNOWN: no package database that this program can read"])
    open(search.STORAGE_CONFS[0], "w").write('[storage]\n graphroot = "/srv/containers"\n')
    ok("other container storage is reported", run(do="find", name="x")[-1].startswith("UNKNOWN: there are"), True)
    os.unlink(search.STORAGE_CONFS[0])
    here = search.mounts
    search.mounts = lambda: {**here(), os.path.join(search.STORAGE, "overlay/OTHER/merged"): "overlay"}
    import hashlib, types
    real_run = search.subprocess.run

    def systemctl(cmd, **kw):
        if cmd[1] == "show":
            asked.append(cmd[cmd.index("--") + 1:])
            return types.SimpleNamespace(returncode=0, stdout=shown)
        return types.SimpleNamespace(returncode=0, stdout="a.service loaded failed failed x\n-.mount loaded failed failed y\n" if "--state=failed" in cmd else "")
    search.subprocess.run, asked = systemctl, []
    shown = ("Id=a.service\nResult=exit-code\nExecMainStatus=2\nStateChangeTimestamp=Wed 2026-12-30 07:34:11 JST\n\n"
             "Id=-.mount\nResult=timeout\nStateChangeTimestamp=Wed 2026-12-30 07:34:12 JST\n")
    out = run(do="status")
    ok("failed units with reason and time", [x for x in out if x.startswith("failed unit")],
       ["failed unit: a.service result=exit-code status=2 since=Wed 2026-12-30 07:34:11 JST",
        "failed unit: -.mount result=timeout status=? since=Wed 2026-12-30 07:34:12 JST"])
    ok("asked for these units only", asked, [["a.service", "-.mount"]])
    shown = "Id=a.service\nResult=x\x1b[31m;$(id)\n"
    out = run(do="status")
    ok("missing details are reported, odd characters are not passed on",
       [x for x in out if "failed unit" in x], ["failed unit: a.service result=x??31m???id? status=? since=?", "UNKNOWN: could not read the details of the failed units"])
    search.subprocess.run = real_run
    with open(os.path.join(SRC, "sec-find-search"), "rb") as f:
        ok("version", run(do="status")[0].split()[:2], ["sec-find:", "search=" + hashlib.sha256(f.read()).hexdigest()[:12]])
    ok("a mounted container that is not listed is reported", run(do="status")[-1].startswith("UNKNOWN: there are"), True)
    search.mounts = here
    top = os.path.join(search.STORAGE, "overlay/TOP/diff/app")
    for name in ("low.php", "renamed.php"):         # "metacopy": size but no data
        with open(os.path.join(top, name), "wb") as f:
            f.truncate(3)
    out = [run(do="find", place="old?HOST?0", **q)[1].split()[1:4] for q in ({"text": "^old$"}, {"name": "low.php"})]
    ok("a changed mode does not hide the data, a renamed file is reported", out, [["1", "0", "1"]] * 2)
    used = os.path.join(t, "used"); open(used, "w").close()
    ok("an approval works once", [entry.first_use(D, used), entry.first_use(D, used), entry.first_use(OTHER, used)], [True, False, True])
    put(ST + "overlay/RM/merged/x")
    search.mounts = lambda: {**FS} | {os.path.join(search.STORAGE, "overlay", x, "merged"): "overlay" for x in ("RUN", "RM")}
    put(ST + "overlay-containers/volatile-containers.json", json.dumps([{"id": "3" * 64, "names": ["tmp"], "image": "i", "layer": "RM"}]).encode())
    ok("podman run --rm", run(do="find", name="x")[-1], "tmp 1 0 0 0 0 0 mounted example/img:1")
    con = sqlite3.connect(db, isolation_level=None)
    con.execute("pragma journal_mode=wal")
    con.execute("insert into Packages values (2, ?)", (head("newer", "1", "1", 0),))
    ok("rpm changes still in the wal file", run(do="packages")[1], "newer 1-1")
    con.close()
    os.unlink(os.path.join(search.STORAGE, "overlay-images/images.json"))
    ok("broken storage is reported", run(do="find", name="x")[-1].startswith("UNKNOWN"), True)

sys.exit(1 if bad else 0)
