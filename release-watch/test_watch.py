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
