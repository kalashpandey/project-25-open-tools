# SPDX-License-Identifier: MIT
"""Read official product announcement feeds once. Keep private receipts in SQLite."""
import argparse
import re
import concurrent.futures
import datetime
from email.utils import parsedate_to_datetime
import json
from pathlib import Path
import sqlite3
import urllib.request
import xml.etree.ElementTree as ET

FEEDS = {
    "OpenAI": "https://openai.com/news/rss.xml",
    "Codex": "https://github.com/openai/codex/releases.atom",
    "Claude Code": "https://github.com/anthropics/claude-code/releases.atom",
    "Gemini CLI": "https://github.com/google-gemini/gemini-cli/releases.atom",
    "Google AI": "https://blog.google/technology/ai/rss/",
    "Meta Llama": "https://github.com/meta-llama/llama-models/releases.atom",
    "Hugging Face": "https://github.com/huggingface/transformers/releases.atom",
    "xAI SDK": "https://github.com/xai-org/xai-sdk-python/releases.atom",
}

def read(source):
    req = urllib.request.Request(FEEDS[source], headers={"User-Agent": "Project25ReleaseReader/1"})
    with urllib.request.urlopen(req, timeout=12) as response:
        raw = response.read(4_000_001)
    if len(raw) > 4_000_000 or b"<!ENTITY" in raw.upper():
        raise ValueError("unexpected feed")
    root = ET.fromstring(raw)
    items = root.findall(".//item") + root.findall("{*}entry")
    if not items:
        raise ValueError("empty feed")
    rows = []
    for item in items[:10]:
        link = item.find("{*}link")
        if link is None:
            continue
        url = link.get("href") or link.text or ""
        if url.startswith("https://"):
            rows.append((source, url, item.findtext("{*}title","")[:250],
                         item.findtext("{*}published") or item.findtext("{*}pubDate") or item.findtext("{*}updated","")))
    if not rows:
        raise ValueError("missing links")
    return rows

def publication_time(value):
    try:
        stamp = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            stamp = parsedate_to_datetime(value)
        except (TypeError, ValueError, OverflowError):
            return None
    return stamp if stamp and stamp.tzinfo else None


# Limit filtering to version labels, never prose such as "Alpha research".
PRERELEASE = re.compile(
    r"(?<![a-z0-9])v?\d+(?:\.\d+){1,3}[-. ]?"
    r"(?:alpha|beta|rc|preview|canary|nightly)(?=[.\d+ _-]|$)", re.I
)


def recent(db, days, keyword, provider, now, hide_prereleases=False, limit=None):
    earliest = now - datetime.timedelta(days=days)
    records = []
    for source, url, title, published, detected in db.execute(
        "SELECT source,url,title,published,detected FROM events"
    ):
        stamp = publication_time(published)
        if not stamp or not earliest <= stamp <= now:
            continue
        if provider and source != provider:
            continue
        if keyword.casefold() not in title.casefold():
            continue
        if hide_prereleases and PRERELEASE.search(title):
            continue
        records.append((stamp, dict(source=source, url=url, title=title,
                                    published=published, detected=detected)))
    for _, entry in sorted(records, key=lambda row: (row[0], row[1]["url"]), reverse=True)[:limit]:
        print(json.dumps(entry, ensure_ascii=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="release-watch.sqlite")
    parser.add_argument("--recent", type=int, metavar="DAYS", help="Search the local archive offline")
    parser.add_argument("--keyword", default="", help="Case-insensitive title substring")
    parser.add_argument("--provider", choices=sorted(FEEDS))
    parser.add_argument("--hide-prereleases", action="store_true",
                        help="Skip version-labelled previews in offline results")
    parser.add_argument("--limit", type=int, help="Return the newest 1–100 matching archive entries")
    args = parser.parse_args()
    if args.limit is not None and not 1 <= args.limit <= 100:
        parser.error("--limit accepts 1–100 results")
    if args.recent is not None and not 1 <= args.recent <= 90:
        parser.error("--recent accepts 1–90 days")
    if (args.keyword or args.provider or args.hide_prereleases or args.limit is not None) and not args.recent:
        parser.error("use --recent for archive filters")
    if args.recent and not Path(args.db).is_file():
        parser.error("run a feed scan first to create the archive")
    Path(args.db).parent.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with sqlite3.connect(args.db) as db, concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        db.execute("CREATE TABLE IF NOT EXISTS events(source, url, title, published, detected, PRIMARY KEY(source,url))")
        if args.recent:
            recent(db, args.recent, args.keyword, args.provider, datetime.datetime.now(datetime.timezone.utc), args.hide_prereleases, args.limit)
            return
        jobs = {pool.submit(read, source):source for source in FEEDS}
        for job in concurrent.futures.as_completed(jobs):
            source = jobs[job]
            try:
                rows = job.result()
            except (OSError, ValueError, ET.ParseError) as failure:
                print(json.dumps({"source":source, "error":str(failure)[:140]}))
                continue
            with db:
                baseline = not db.execute("SELECT 1 FROM events WHERE source=? LIMIT 1",(source,)).fetchone()
                for row in rows:
                    changed = db.execute("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?)", (*row,now)).rowcount
                    if changed and not baseline:
                        print(json.dumps(dict(zip(("source","url","title","published"),row)), ensure_ascii=True))
            print(json.dumps({"source":source, "observed":len(rows), "baseline":baseline}))

if __name__ == "__main__":
    main()
