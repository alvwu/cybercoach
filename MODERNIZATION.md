# CyberCoach modernization preview

The Streamlit entry point, root dependencies, licensing and deployment remain unchanged.
The Python rules and redaction code are extracted from app.py by Kai, Yaza, Minh and Alvin.
Keep those copies in sync until migration. No external datasets are included.
The optional PhishTank lookup is inactive.

## Run locally

Use Python 3.12, Node 24 and English Tesseract data. From the repository root in a fresh venv:

```sh
python -m pip install -r service/requirements.txt
python -m unittest service.test_api
python -m uvicorn service.api:app --no-access-log --workers 1
```

In another terminal:

```sh
cd web
# Set OCR_DATA to your eng.traineddata if outside the Debian Tesseract 5 path.
npm install
npm run build
npm start -- --hostname 127.0.0.1
```

Open http://127.0.0.1:3000 in a current browser. Test each example and try a PNG containing
“Urgent! Act now. Enter your password.” Expect editable text before any check POST.
Inspect the Network panel for same-origin OCR files and a JSON body without the image.
Save a report, switch language, test at 390 px wide, clear history and reload.
English rules and OCR are used even with the Spanish interface.

## Data flow and deployment limitations

The browser sends text, mode and AI choice to FastAPI. Links are never visited.
Remove private material before submitting. Results expose fixed signal names, not raw findings.
The original text goes to the server. Browser OCR uses same-origin assets, checks MIME, signature,
size and decoded dimensions, then lets you edit before submitting. PNG dimensions are also checked
before decoding. Large JPEGs can still consume browser memory while decoding. The server accepts
only bounded JSON. Submitted addresses and findings render as inert text.

For optional AI the server removes links and masks personal information before classifying context.
Only fixed category labels and rule identifiers are sent with the system instruction, even if masking
misses a name or token. Review these categories and provider names before opting in. They can still
reveal sensitive topics. The second POST resends text to CyberCoach and must match the recomputed
preview and providers. This consistency check does not authenticate callers. Providers see the same
limited evidence as the rules, so agreement is not independent confirmation. Only fixed risk labels
are accepted. Provider failures leave the rule result available.
Only server environment variables enable external calls. OPENROUTER_API_KEY enables two model votes.
ANTHROPIC_API_KEY replaces the first with direct Anthropic, optionally using ANTHROPIC_MODEL.
Anthropic alone enables one vote. Votes are advisory and never override rules.
Verify provider model availability and retention policies before enabling keys.

Keep this preview private. Limits are global per process (60 checks/minute and 20 paid reviews per
rolling day, up to two calls per review). Restarting resets them. Before hosting, add a persistent
shared quota, abuse controls, proxy request limits, HTTPS, and disable body and query logging across
all layers. Generate and review the npm lockfile on a network-enabled machine. Verify the production
Next.js build, browser OCR, provider integration and accessibility before any cutover.

## Release checklist

- Keep the API bound to loopback behind the same-origin front end. Verify response headers and
  avoid logging payloads at every proxy, tracing service and error collector.
- Add authenticated abuse controls and account-level spend caps before enabling shared keys.
  The global in-memory limit is vulnerable to exhaustion by one caller. A direct caller can
  reproduce a consent request. Keep keys unset for public demos.
- Install and audit dependencies on a trusted network, pin a reviewed lockfile and verify
  provenance of the local OCR language file. Test malformed and large files on current phones.
- Check the real Next.js build for hydration and keyboard navigation. Confirm no outbound
  navigation on pasted links and no AI traffic before preview acceptance.
