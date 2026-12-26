# Real-browser tests for the web dashboard (optional)

These scripts drive headless Chromium to check the page itself (rendering, filters, XSS safety, live updates).
They are not part of `unittest` because they need Node.js and a browser.

```
npm install @sparticuz/chromium puppeteer-core        # a Chromium build packaged on npm
python tests/browser/prepare_db.py                    # real demo replay + one hostile alert
python main.py web --port 8123 &                      # (Windows: start it in a second window)
node tests/browser/webtest.mjs http://127.0.0.1:8123/ shots/
```
- `webtest.mjs`: KPIs, tables, charts, filters, mobile width, console/CSP errors, and proof that a hostile payload becomes
  text (0 injected elements, no script ran).
- `livetest.mjs <url> <monitor-pid>`: with `monitor -i lo --web` running, generates loopback traffic and checks that the page
  updates without a reload and flips from LIVE to FINISHED.
- `statictest.mjs <url> <dir>`: tests the static export (`docs/demo`) served by `python -m http.server`, and writes screenshots.

Run them from a folder that has the npm packages installed (copy the scripts there, or set NODE_PATH).
