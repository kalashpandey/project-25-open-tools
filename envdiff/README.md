# EnvDiff

Compare two `.env` snapshots locally to catch missing, extra, duplicate, placeholder, empty, or mode-mismatched variables before a deploy. Secret values are compared in memory only and are never rendered, hashed, logged, or exported.

## Run locally

Serve this directory with Python 3 (zero dependencies, no cloud account, no external network calls):

```sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory envdiff
```

Open `http://127.0.0.1:8000/`. Paste or open two UTF-8 `.env` files (up to 512 KiB each), optionally skip environment-specific keys under **Skip keys**, and click **Check drift**.

## Privacy & exports

- Values never appear in the browser UI, error messages, CLI output, MCP output, or downloaded JSON.
- **Save redacted JSON** downloads counts, line numbers, and enum flags (`empty`, `placeholder`, `mode_mismatch`, `quoted_whitespace`) with both values and key names stripped.
- Clear your inputs before sharing your screen.

## CLI & MCP

From the repository root with Node.js 20+:

```sh
node cli.mjs envdiff < examples/envdiff.json
```

See [API.md](../API.md) for JSON bounds and the read-only stdio MCP configuration.
