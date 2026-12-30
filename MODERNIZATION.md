# CyberCoach modernization preview

The Streamlit entry point, root dependencies, licensing and deployment remain unchanged.
The Python rules and redaction code are extracted from app.py by Kai, Yaza, Minh and Alvin.
The service now adds contextual rules. The Streamlit copy is unchanged. No external datasets are included.
The optional PhishTank lookup is inactive.

## Restricted test image • preparation only

Do not deploy this branch until the checks below pass and the owner approves a separate release.
This configuration serves one **internet-facing** HTTPS address protected by HTTP Basic auth.
It is not a private network. Use synthetic data only. If a non-public network is required, stay local.

1. Review the [Render Free limits](https://render.com/docs/free) and [Blueprint fields](https://render.com/docs/blueprint-spec).
   Use only a free workspace with **no payment method**, no paid resources or add-ons, and sufficient remaining shared quotas.
   Stop if payment details, a paid plan or any metered charge would be required.
   Free compute includes 750 shared service hours per month. Idle instances sleep after 15 minutes.
   Cold starts take about a minute. Bandwidth and build minutes are limited. With a payment method,
   overages may be billed. Without one, service or build suspension is possible.
2. On a trusted network, resolve and review the frontend lockfile, audit direct and transitive
   dependencies, check the base images and OCR data, and test the image locally first.
   The Dockerfile currently allows an unlocked build until a reviewed lockfile is committed.
   Run `python -m unittest service.test_api service.test_restricted`, then
   `docker build -f Dockerfile.preview -t cybercoach-preview .`.
   Keep all secrets out of build args, source, logs and images. Use a runtime-only environment.
3. For a local smoke test, set PREVIEW_PASSWORD privately to a unique random 64-character hex
   value using a password manager. Never paste the value in a URL, ticket, command line or chat.
   Run `docker run --rm -p 127.0.0.1:10000:10000 -e PREVIEW_PASSWORD cybercoach-preview`.
   Verify missing configuration returns 503. With configuration, anonymous requests must receive
   401 for the homepage, JS, OCR data and POST /api/check. Confirm the sign-in prompt with
   username `tester`, browser OCR, risk results, and no AI option. Use a private window and close
   it after testing because browsers cache Basic credentials. Rotate after the test.
4. Only after separate approval, the owner signs into Render and authorizes read access to this
   repository if needed. Select branch `modernization` and custom Blueprint path
   `render.preview.yaml`. Inspect the plan before applying. It must show only one Free Docker
   web service, no databases or disks, and automatic deploys off. Supply PREVIEW_PASSWORD only
   via Render's secret prompt. Never add provider keys. Applying initiates a build and deploy.
   Keep the default TCP health check. There is deliberately no unauthenticated HTTP health route.
   Repeat the smoke test through HTTPS. Stop the service when done.

The only listener in the image is service.restricted:app. Next.js is statically exported.
The access gate wraps all routes and disables provider review even when local development flags
are present. The app does not log request bodies or auth values. Hosting infrastructure may still
record network metadata and URLs. Do not put private content in paths or queries. Render can
pass environment variables as build arguments, so do not reference them in Docker build steps.
The shared login has no per-user revocation, MFA or persistent quota. A restart clears memory
limits. Keep it for short, supervised testing only. Never use the local development commands as
a Render start command. The separate legacy Streamlit app has its own privacy behavior including
remote image processing. No real user data should be used for migration tests.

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
Local development disables provider calls unless ENABLE_PROVIDER_REVIEW is explicitly set to 1. Keep it unset for free testing. OPENROUTER_API_KEY enables two model votes.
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
