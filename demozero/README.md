# DemoZero

Build a click-through product walkthrough from screenshots and export a standalone HTML player. The editor starts with a fictional analytics example. Preview it, follow the blue dot and use Replay to start over. No credentials or package installation required.

## Run locally

From the toolkit root, run `python3 -m http.server 8000 --bind 127.0.0.1 --directory demozero` and open <http://127.0.0.1:8000/>. To self-host, serve the static editor files from this folder together on a trusted HTTPS host. Keep screenshots and exports outside the web root. The original files are covered by the toolkit MIT license. Preserve its notice.

## Make a walkthrough

1. Use New demo with your own approved fictional PNG or JPEG screenshots. Use 1–12 screens, up to 4 MiB and 6 megapixels each, with at most 8192 pixels per side. The encoded project has a 24 MiB budget. Use smaller images if necessary.
2. Name the demo, reorder the steps and write one short instruction per screen. Use plain single-line text. Click to move the hotspot or use the arrow keys.
3. Choose Redact. Drag a rectangle or use arrows and Enter for each corner. Apply mask permanently changes the working pixels. Repeat for every sensitive area, including repeated fields. The original file stays on disk. Replacing a screenshot clears its masks.
4. Preview the whole path. Use the hotspot, navigation buttons or arrow keys. Save JSON for later editing with Open JSON. Reloading clears work. Export HTML makes the offline player. Open that file in a trusted browser with JavaScript enabled.
5. Check all images, edges and captions manually before sharing. Masks cover only selected areas. Both files contain all remaining pixels. No automatic detection, access control, link expiry or remote revocation is included. Only open HTML from trusted sources.

The editor decodes and repaints images locally. The app sends no image, caption or analytics events. How it works shows temporary counts for the current tab. A hosting provider can still log requests for the editor. The exported player has no reporting.

## Optional local check

Save text manifest excludes images but keeps your captions. Review the text for sensitive content. Follow the toolkit API guide for the CLI or read-only MCP check. Try `node cli.mjs demozero < examples/demozero.json` from the toolkit root with Node 20+. The fictional example has two steps and three declared masks. Counts cannot verify pixel coverage.
