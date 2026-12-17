# PilotZero

Build a short, self-hosted product tour. Serve this directory containing index.html as static files, for example with `python3 -m http.server 8080 --bind 127.0.0.1` from inside it. Visit http://127.0.0.1:8080 in a current browser. No build, keys or external packages.

1. Choose a dotted sample target or enter a stable ID. Enter a title and a single line of copy per step. Reorder with the arrows. The preview uses a fictional workspace.
2. Save JSON for future editing. Open JSON replaces the current tour after confirmation. Local edits disappear on refresh. The import limit is 64 KiB and a tour can have 1–12 steps.
3. For each target add an attribute such as `data-pilot-id="create"` to one visible element. Export JS. Host tour.js alongside a test page and add `<script defer src="./tour.js"></script>`. The export starts automatically. Review the text and never include secrets.
4. In the test page console run `PilotZero.check()`. Each row reports the step, target, number of matches and ready, missing, duplicate or hidden status. Test each step with a keyboard and on a phone. Use `PilotZero.stop()` to close or `PilotZero.start()` to restart.

The script uses a modal dialog. The visitor reads each step before interacting with the page. Escape closes it. It checks the same document on navigation or retry. The check does not detect all forms of occlusion or validate routes, frames or shadow roots. Load one tour per page. Local events on document named pilotzero expose action, step, total and status through event.detail. No data is sent. The builder's metrics object counts opens, saves, exports and completions in memory for this tab.

To validate the JSON shape offline, see the pilotzero tool and example in Project 25 Open Tools. DOM checks require the target page. MIT license, copyright 2026 Kalash Pandey. Keep the toolkit license and the embedded notice when redistributing.

## Delayed targets

For a panel that appears only after data loads, choose **Wait for target** on that step. Set 1–10 whole seconds. Zero or an omitted `waitSeconds` preserves the immediate check. Existing visible elements work immediately. The builder preview uses static samples. Verify the real timing in a separate test page after exporting.

Try a synthetic page with a hidden button and the exported script. Give the first step the target `create` and a three-second wait. Use a local script on the page to unhide the button after one second. The tour should highlight the button and await the visitor. It never clicks the button. An absent or hidden element is checked roughly every 100 ms, subject to browser scheduling. Duplicates show an immediate warning. Timeouts offer Retry. Exit, Back, Skip and restarting cancel the current wait.

The `wait` event precedes the settled `step` event on a delayed step. `PilotZero.check()` always returns the current state immediately. A tour stays on the same page and cannot open a menu behind its modal. Configure a wait only for elements that can appear without user interaction.
