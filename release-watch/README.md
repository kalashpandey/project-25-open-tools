# Release Watch
Collect recent AI announcements from eight public RSS and Atom feeds using Python 3.11+ and SQLite. Run these commands from this directory.

```sh
python3 watch.py
python3 watch.py --recent 7
python3 watch.py --recent 7 --provider "Claude Code"
python3 watch.py --recent 30 --keyword Gemini
python3 test_watch.py
```

The initial scan records up to ten entries from each feed. Later scans print newly observed URLs and a per-source status. The local search works offline and sorts by publication timestamp. A seven-day query searches the observations your archive actually contains. Announcements that dropped out of the feed before your first scan may be missing. Use the same SQLite file for each scan. Set its location with `--db path/to/archive.sqlite`. Provider and keyword filters combine. Undated and future-dated items stay out of the recent view. Each result includes its official link and first observation time.

The feeds cover OpenAI News, Codex, Claude Code, Google AI, Gemini CLI, Meta Llama, Hugging Face Transformers and the xAI Python SDK. A tag or a customer story is only a discovery signal. Follow the official link to verify availability and licensing. This command runs on demand with zero API keys. The local archive contains public feed metadata.

### Reduce preview noise

Run `python3 watch.py --recent 7 --hide-prereleases` to skip titles with version markers such as `rust-v0.181.0-alpha.14`, `v2.0rc1`, beta, preview, canary or nightly. Combine with `--provider` or `--keyword`. The filter only changes the offline view. Omit it to see every observation again. Unmarked previews may still appear. Check the release page before assuming general availability.

### Make a short briefing

Run `python3 watch.py --recent 7 --hide-prereleases --limit 5` for the five newest matching announcements in the last week. Combine with a provider or keyword to narrow the briefing. The optional limit accepts 1–100, applies after filtering and never deletes older results. No network access is needed after the initial scan.
