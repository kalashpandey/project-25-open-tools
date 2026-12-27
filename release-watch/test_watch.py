"""Test the CLI with synthetic feed observations and no network."""
import datetime
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

script = Path(__file__).with_name("watch.py")
now = datetime.datetime.now(datetime.timezone.utc)
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / "test.sqlite"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE events(source,url,title,published,detected,PRIMARY KEY(source,url))")
        for i, (provider, days, title) in enumerate([
            ("Meta Llama", 1, "Demo model"), ("Meta Llama", 4, "Older demo"),
            ("Codex", 1, "Other demo"), ("Meta Llama", -1, "Future demo"),
            ("Meta Llama", 10, "Old demo"), ("Meta Llama", 1, "Unrelated")
        ]):
            stamp = now - datetime.timedelta(days=days)
            db.execute("INSERT INTO events VALUES(?,?,?,?,?)", (provider, f"https://example.org/{i}", title,
                       stamp.strftime("%a, %d %b %Y %H:%M:%S GMT") if i == 1 else stamp.isoformat(), now.isoformat()))
        db.execute("INSERT INTO events VALUES('Meta Llama','https://example.org/u','Demo','unknown','today')")
    cmd = [sys.executable, str(script), "--db", str(path)]
    matches = subprocess.check_output(cmd+["--recent","7","--provider","Meta Llama","--keyword","DEMO"], text=True)
    assert [json.loads(line)["title"] for line in matches.splitlines()] == ["Demo model","Older demo"]
    assert subprocess.run(cmd+["--recent","0"],capture_output=True).returncode == 2
    print("PASS offline filtering, both feed date formats, ordering, invalid dates and bounds")
    titles = ["rust-v0.181.0-alpha.14", "v1.3RC2", "2.0-beta", "1.2.3-preview.1",
              "v2.1-canary", "3.1-nightly", "Alpha research", "v1.0", "2.1 Alphabet"]
    with sqlite3.connect(path) as db:
        db.executemany("INSERT INTO events VALUES(?,?,?,?,?)",
                       [("Codex", f"https://example.org/t{i}", t, now.isoformat(), now.isoformat())
                        for i, t in enumerate(titles)])
    def results(*flags):
        raw = subprocess.check_output(cmd + ["--recent", "2", "--provider", "Codex", *flags], text=True)
        return {json.loads(row)["title"] for row in raw.splitlines()}
    assert results("--hide-prereleases") == set(titles[6:] + ["Other demo"])
    assert results("--hide-prereleases", "--keyword", "ALPHA") == {"Alpha research", "2.1 Alphabet"}
    assert results() == set(titles + ["Other demo"])
    assert subprocess.run(cmd+["--hide-prereleases"], capture_output=True).returncode == 2
    print("PASS optional prerelease filtering, retained history and combined filters")
    assert results("--hide-prereleases","--limit","1") == {"2.1 Alphabet"}
    assert results("--keyword","alpha","--limit","2") == {"Alpha research","2.1 Alphabet"}
    assert results("--limit","100") == results()
    for invalid in [["--limit","1"],["--recent","7","--limit","0"],["--recent","7","--limit","101"]]:
        assert subprocess.run(cmd+invalid,capture_output=True).returncode==2
    print("PASS newest matches, combined filters, limits and unchanged history")
