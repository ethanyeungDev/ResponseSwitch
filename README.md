# ResponseSwitch

A tool to selectively capture/override API calls by method.

ResponseSwitch is a local browser interface for inspecting HTTP or HTTPS calls through mitmproxy and overriding future responses. The live stream shows captured request and response headers and body previews. Select a call and click **Create override** to draft a rule from its URL, method, and response. Rules match by request method and exact URL, URL prefix, or exact path. Overlapping enabled rules are rejected with a conflict warning. Rule edits are picked up on the next request.

## Launch

Double-click **Launch ResponseSwitch.cmd**. It creates `.venv` if needed, installs dependencies only when missing or when `requirements.txt` changes, starts the control panel, and opens <http://127.0.0.1:8765>. Each launch stops the existing control panel and capture proxy, clears the old capture view, and starts a new session. Saved rules and settings remain. Python 3.12 or newer is required; the Windows `py` launcher selects the newest installed Python 3.

1. Select Chrome, Edge, Firefox, or all local apps, then click **Start capture**. For Chrome or Edge started with remote debugging enabled (ports 9222 and 9223), choose a tab in **Specific browser tab** to filter the stream by that tab's host. Capture follows the selected browser process, so the tab picker filters the displayed calls by URL and does not isolate traffic before it reaches mitmproxy. Reload the site to generate fresh calls.
2. For HTTPS interception, trust mitmproxy's local CA certificate. If it is not already trusted, use mitmproxy's certificate instructions at <http://mitm.it>. The **Manual proxy** mode remains available for apps explicitly configured to use `127.0.0.1:8080`.
3. Select a call from the live stream, inspect its request and response, then click **Create override**. Edit the response and save the rule. Subsequent matching requests receive the override. Choose **Pass through original response** to keep the origin response and use the rule only for timing. Choose **Block request** to terminate matching requests before they reach the origin; the client sees a connection error, with no HTTP response.

<!-- Mobile mode disabled.
For an Android phone connected by USB, enable USB debugging and authorize this computer, then choose **Android phone over USB (ADB)** and click **Start capture**. The mode requires exactly one authorized ADB device. It starts a localhost proxy, creates an ADB reverse tunnel for port 8080, sets the phone's global HTTP proxy to `127.0.0.1:8080`, and switches capture filtering to **All HTTP**. Stop capture to restore the phone's previous proxy setting and remove the tunnel. Keep the phone connected until capture stops. HTTPS inspection requires the mitmproxy CA certificate to be trusted by the phone and accepted by the target app; certificate pinning or apps that bypass the system proxy can prevent interception.
-->

## Response timing

Each response rule can have a **Response delay** in milliseconds (0–300000). The delay starts once the response is ready. For a pass-through rule, this means origin latency is followed by the configured delay; for a mock rule, the delay starts after the mock response is created.

To force an order, give two or more enabled rules the same **Sequence name** and different **Position in sequence** values. The proxy releases their responses in ascending position order and repeats that order for later calls. For example, positions 1 and 2 in `startup` make a response matching position 2 wait for a position 1 response, even when position 2's origin finishes first. A rule's delay is applied before it enters the sequence. If a required position never produces a response, later positions keep waiting. Changing sequence membership or positions releases pending responses and starts a fresh sequence on the next call. Different sequence names run independently.

For manual control, set **Timing control** to **Manual hold / staged sequence**. A rule without a sequence name becomes a standalone hold: make a matching request, then click **Release stage 1** in the **Manual response stages** panel. To stage several responses together, give their rules the same sequence name and positions 1, 2, 3, and so on. Each click releases every response currently waiting at the displayed position and advances to the next position. After the last position, the sequence returns to the first. The panel shows the next position and how many responses are held. You can also click a stage before its response arrives; that stage is released when the response later reaches the proxy. Manual stages work with mock responses and pass-through origin responses.

The control panel listens only on `127.0.0.1`. Manual proxy mode also listens on `127.0.0.1:8080`. Browser capture applies to all tabs in the selected browser. By default, the stream records fetch/XHR calls identified by browser request headers; choose **All HTTP** to include navigation and assets. The URL filter checks each request's URL, Referer, and Origin; `app.example.com` therefore also finds API calls sent to separate IP-based endpoints by that site. The **Search captured calls** field finds an existing call without changing the capture filter. To test a different device, adjust the proxy listen host in `app.py` and configure its network access deliberately.

The shortcut needs no activation step. You can also run `run.ps1` from PowerShell with `-Python 'C:\path\to\python.exe'` when creating a new environment from a specific interpreter. The panel's Start proxy button uses `.venv\Scripts\mitmdump.exe` directly.

## Example

Create a rule with method `GET`, exact URL `https://example.com`, status `200`, headers `{"Content-Type":"application/json"}`, and body `{"status":"overridden"}`. Once the client routes through the proxy, that request receives your body without contacting the origin server.

Rules and folders are stored in `rules.json`. Use **New folder** in the Override rules panel. Click **Rename** beside a folder to change its name; its rules stay in that folder. Move a rule with the small **Move** button on its card, or drag the card onto a folder. Click a folder heading to collapse or expand it. Deleting a folder moves its rules to Ungrouped. Capture settings are stored in `capture.json` and `proxy.json`. Recent calls are stored in `captures.jsonl`; the file is trimmed after it grows beyond 25 MB. Proxy output is written to `proxy.log`.

## Notes

- Request bodies and query strings are not separate match conditions. Exact URL and prefix matching include the query string; path matching ignores the host and query string.
- The response body editor sends UTF-8 text. Use the headers field to set the correct `Content-Type`.
- Captured bodies are previews of up to 16 KB. Binary bodies are omitted. When drafting an override from a truncated response, review the body before saving. Captured traffic may contain secrets, so clear the stream when finished.
- Some apps use certificate pinning or ignore system proxy settings and will need their own test configuration.
- This tool is intended for local development and testing of clients you control.
