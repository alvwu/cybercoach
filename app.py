import streamlit as st
import anthropic
import json
import re
import time
import html as html_module
import base64
import csv
import os
import urllib.error
import urllib.request
from datetime import datetime
from typing import Any

# ============================================================
# PAGE CONFIG
# ============================================================
st.set_page_config(
    page_title="CyberCoach — AI Cyber Safety",
    page_icon="🛡️",
    layout="centered",
    initial_sidebar_state="collapsed",
)

# ============================================================
# DATA LOADING (PhishTank + Kaggle)
# ============================================================
DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


@st.cache_data(show_spinner=False)
def load_phishtank_urls() -> set:
    """Load verified phishing URLs from PhishTank CSV into a fast-lookup set."""
    phishtank_path = os.path.join(DATA_DIR, "verified_online.csv")
    if not os.path.exists(phishtank_path):
        return set()
    urls = set()
    try:
        with open(phishtank_path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                url = row.get("url", "").strip().lower().rstrip("/")
                if url:
                    urls.add(url)
    except Exception:
        return set()
    return urls


@st.cache_data(show_spinner=False)
def load_kaggle_examples() -> list[dict]:
    """Load phishing email examples from Kaggle dataset CSV."""
    for fname in ["phishing_email.csv", "Phishing_Email.csv"]:
        kaggle_path = os.path.join(DATA_DIR, fname)
        if os.path.exists(kaggle_path):
            break
    else:
        return []
    examples = []
    try:
        # Bound per-field size to avoid a malformed/malicious CSV ballooning memory.
        csv.field_size_limit(1 * 1024 * 1024)  # 1 MB per field is more than enough for emails
        with open(kaggle_path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                try:
                    text = row.get("text_combined") or row.get("Email Text") or row.get("email_text") or row.get("text") or row.get("body") or ""
                    label = row.get("label") or row.get("Email Type") or row.get("Label") or ""
                    # Only include phishing emails (label=1) with readable length
                    stripped = text.strip()
                    if stripped and 100 < len(stripped) < 3000 and str(label) == "1":
                        examples.append({"text": stripped, "label": "phishing"})
                except Exception:
                    continue
    except Exception:
        pass
    return examples


PHISHTANK_URLS = load_phishtank_urls()
KAGGLE_EXAMPLES = load_kaggle_examples()

# Public-deploy safety limits
MAX_IMAGE_BYTES = 5 * 1024 * 1024          # 5 MB per uploaded/captured image
MAX_INPUT_CHARS = 20_000                   # Hard cap on pasted text / URL length
MAX_SCANS_PER_SESSION = 25                 # Cap API spend per visitor session

DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-4-20250514"
DEFAULT_OPENROUTER_MODEL = "anthropic/claude-sonnet-4.6"
DEFAULT_SECOND_MODEL = "openai/gpt-5.3-chat"
OPENROUTER_MESSAGES_URL = "https://openrouter.ai/api/v1/messages"
OPENROUTER_CHAT_URL = "https://openrouter.ai/api/v1/chat/completions"


def _secret(name: str, default: str = "") -> str:
    """Safely read a Streamlit secret as a trimmed string."""
    try:
        value = st.secrets.get(name, default)
    except Exception:
        value = default
    return str(value).strip() if value is not None else default


def provider_label(provider: str) -> str:
    return "OpenRouter" if provider == "openrouter" else "Anthropic"


def resolve_llm_config(api_key_override: str = "") -> dict[str, str]:
    """Resolve the active LLM provider, key source, and model."""
    configured_provider = _secret("LLM_PROVIDER", "").lower()
    anthropic_key = _secret("ANTHROPIC_API_KEY")
    openrouter_key = _secret("OPENROUTER_API_KEY")
    anthropic_model = _secret("ANTHROPIC_MODEL", DEFAULT_ANTHROPIC_MODEL)
    openrouter_model = _secret("OPENROUTER_MODEL", DEFAULT_OPENROUTER_MODEL)
    openrouter_site_url = _secret("OPENROUTER_SITE_URL")
    openrouter_app_name = _secret("OPENROUTER_APP_NAME", "CyberCoach")

    override = api_key_override.strip()
    if override:
        provider = configured_provider if configured_provider in {"anthropic", "openrouter"} else ""
        if not provider:
            provider = "openrouter" if override.startswith("sk-or-") else "anthropic"
        return {
            "provider": provider,
            "api_key": override,
            "model": openrouter_model if provider == "openrouter" else anthropic_model,
            "source": "sidebar",
            "secret_name": "",
            "site_url": openrouter_site_url,
            "app_name": openrouter_app_name,
        }

    if configured_provider == "openrouter" and openrouter_key:
        return {
            "provider": "openrouter",
            "api_key": openrouter_key,
            "model": openrouter_model,
            "source": "secrets",
            "secret_name": "OPENROUTER_API_KEY",
            "site_url": openrouter_site_url,
            "app_name": openrouter_app_name,
        }

    if configured_provider == "anthropic" and anthropic_key:
        return {
            "provider": "anthropic",
            "api_key": anthropic_key,
            "model": anthropic_model,
            "source": "secrets",
            "secret_name": "ANTHROPIC_API_KEY",
            "site_url": openrouter_site_url,
            "app_name": openrouter_app_name,
        }

    if anthropic_key:
        return {
            "provider": "anthropic",
            "api_key": anthropic_key,
            "model": anthropic_model,
            "source": "secrets",
            "secret_name": "ANTHROPIC_API_KEY",
            "site_url": openrouter_site_url,
            "app_name": openrouter_app_name,
        }

    if openrouter_key:
        return {
            "provider": "openrouter",
            "api_key": openrouter_key,
            "model": openrouter_model,
            "source": "secrets",
            "secret_name": "OPENROUTER_API_KEY",
            "site_url": openrouter_site_url,
            "app_name": openrouter_app_name,
        }

    return {
        "provider": configured_provider if configured_provider in {"anthropic", "openrouter"} else "anthropic",
        "api_key": "",
        "model": openrouter_model if configured_provider == "openrouter" else anthropic_model,
        "source": "none",
        "secret_name": "",
        "site_url": openrouter_site_url,
        "app_name": openrouter_app_name,
    }


def _openrouter_messages_create(payload: dict[str, Any], llm_config: dict[str, str]) -> dict[str, Any]:
    headers = {
        "Authorization": f"Bearer {llm_config['api_key']}",
        "Content-Type": "application/json",
        "anthropic-version": "2023-06-01",
    }
    if llm_config.get("site_url"):
        headers["HTTP-Referer"] = llm_config["site_url"]
    if llm_config.get("app_name"):
        headers["X-Title"] = llm_config["app_name"]

    request = urllib.request.Request(
        OPENROUTER_MESSAGES_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore").strip()
        raise RuntimeError(f"OpenRouter request failed ({exc.code}): {detail[:400]}")
    except urllib.error.URLError as exc:
        raise RuntimeError(f"OpenRouter request failed: {exc.reason}")


def create_claude_message(
    llm_config: dict[str, str],
    *,
    max_tokens: int,
    messages: list[dict[str, Any]],
    system: str | None = None,
) -> Any:
    payload: dict[str, Any] = {
        "model": llm_config["model"],
        "max_tokens": max_tokens,
        "messages": messages,
    }
    if system:
        payload["system"] = system

    if llm_config["provider"] == "openrouter":
        return _openrouter_messages_create(payload, llm_config)

    client = anthropic.Anthropic(api_key=llm_config["api_key"])
    return client.messages.create(**payload)


def extract_response_text(response: Any) -> str:
    """Normalize Anthropic SDK and OpenRouter JSON responses into plain text."""
    content = response.get("content", []) if isinstance(response, dict) else getattr(response, "content", [])
    chunks = []
    for item in content:
        if isinstance(item, dict):
            text = item.get("text")
        else:
            text = getattr(item, "text", None)
        if text:
            chunks.append(text)
    return "\n".join(chunks).strip()

# ============================================================
# CUSTOM CSS
# ============================================================
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Outfit:wght@300;400;500;600;700;800&display=swap');

/* Global overrides */
.stApp {
    background-color: #f0f7f2;
    font-family: 'Outfit', sans-serif;
}

/* Hide default streamlit stuff */
#MainMenu, footer, header {visibility: hidden;}
.block-container {padding-top: 2rem; max-width: 820px;}

/* Popover styling — match light green theme */
[data-testid="stPopover"] > div,
[data-testid="stPopoverBody"],
[data-testid="stPopoverBody"] > div {
    background: #f0f7f2 !important;
    border-color: #bbcfc2 !important;
    border-radius: 12px !important;
    font-size: 1rem !important;
}
[data-testid="stPopover"] p,
[data-testid="stPopover"] span,
[data-testid="stPopover"] label,
[data-testid="stPopover"] li,
[data-testid="stPopover"] strong,
[data-testid="stPopoverBody"] p,
[data-testid="stPopoverBody"] span,
[data-testid="stPopoverBody"] label,
[data-testid="stPopoverBody"] li,
[data-testid="stPopoverBody"] strong,
[data-testid="stPopoverBody"] ol,
[data-testid="stPopoverBody"] em {
    color: #1e293b !important;
    font-size: 1rem !important;
    line-height: 1.65 !important;
}
[data-testid="stPopover"] hr,
[data-testid="stPopoverBody"] hr {
    border-color: #bbcfc2 !important;
}
[data-testid="stPopover"] > div > button {
    min-height: 2.2rem !important;
    padding: 0.3rem 0.75rem !important;
    font-size: 0.92rem !important;
    font-weight: 700 !important;
    border-radius: 10px !important;
    background: #e8f0ea !important;
    border: 1px solid #bbcfc2 !important;
    color: #1e6b45 !important;
    box-shadow: 0 1px 2px rgba(15,23,42,0.05) !important;
}
[data-testid="stPopover"] > div > button:hover {
    background: #dcebe0 !important;
    border-color: #9fbea9 !important;
}
[data-testid="stPopover"] > div > button p,
[data-testid="stPopover"] > div > button span {
    color: #1e6b45 !important;
}
[data-testid="stPopover"] .stButton > button,
[data-testid="stPopoverBody"] .stButton > button {
    background: #e8f0ea !important;
    border-color: #bbcfc2 !important;
    color: #1e6b45 !important;
    min-height: 2.55rem !important;
    font-size: 1rem !important;
    font-weight: 600 !important;
}
[data-testid="stPopover"] .stButton > button:hover,
[data-testid="stPopoverBody"] .stButton > button:hover {
    background: #d4e8d8 !important;
}
/* Popover floating panel */
div[data-baseweb="popover"] > div {
    background: #f0f7f2 !important;
    border: 1px solid #bbcfc2 !important;
    border-radius: 12px !important;
    box-shadow: 0 4px 20px rgba(0,0,0,0.08) !important;
    min-width: 320px !important;
    padding: 0.25rem !important;
}
div[data-baseweb="popover"] p,
div[data-baseweb="popover"] span,
div[data-baseweb="popover"] strong,
div[data-baseweb="popover"] li,
div[data-baseweb="popover"] ol,
div[data-baseweb="popover"] em {
    color: #1e293b !important;
    font-size: 1rem !important;
    line-height: 1.65 !important;
}
div[data-baseweb="popover"] hr {
    border-color: #bbcfc2 !important;
}
div[data-baseweb="popover"] .stButton > button {
    background: #e8f0ea !important;
    border-color: #bbcfc2 !important;
    color: #1e6b45 !important;
    min-height: 2.55rem !important;
    font-size: 1rem !important;
    font-weight: 600 !important;
}
div[data-baseweb="popover"] .stButton > button:hover {
    background: #d4e8d8 !important;
}

/* ===== INTRO OVERLAY ===== */
@keyframes intro-zoom-out {
    0%   { opacity: 1; transform: translate(-50%, -50%) scale(2.5); }
    70%  { opacity: 1; transform: translate(-50%, -50%) scale(1); }
    100% { opacity: 0; transform: translate(-50%, -50%) scale(0.95); }
}
@keyframes intro-overlay-fade {
    0%, 75% { opacity: 1; pointer-events: all; }
    100%    { opacity: 0; pointer-events: none; }
}
/* Fireworks are rendered via JS in components.html */
@keyframes horse-gallop {
    0%   { left: -80px; opacity: 0; }
    5%   { opacity: 1; }
    85%  { opacity: 1; }
    100% { left: 110%; opacity: 0; }
}
@keyframes horse-bounce {
    0%, 100% { transform: translateY(0) scaleX(-1); }
    50%      { transform: translateY(-8px) scaleX(-1); }
}
@keyframes horse-bounce-reverse {
    0%, 100% { transform: translateY(0) scaleX(1); }
    50%      { transform: translateY(-8px) scaleX(1); }
}
.intro-overlay {
    position: fixed;
    inset: 0;
    background: #f0f7f2;
    z-index: 99999;
    display: flex;
    align-items: center;
    justify-content: center;
    animation: intro-overlay-fade 2.8s ease-in-out forwards;
}
.intro-title {
    position: absolute;
    top: 50%;
    left: 50%;
    font-family: 'Outfit', sans-serif;
    font-size: 4rem;
    font-weight: 800;
    color: #1e6b45;
    white-space: nowrap;
    animation: intro-zoom-out 2.5s ease-in-out forwards;
}
.intro-horse {
    position: fixed;
    bottom: 38%;
    left: -80px;
    font-size: 2.5rem;
    z-index: 100000;
    animation: horse-gallop 2s ease-in-out 2.2s forwards, horse-bounce 0.25s ease-in-out 2.2s 8;
    opacity: 0;
}
.intro-horse-third {
    bottom: 23%;
    font-size: 2.1rem;
    animation: horse-gallop 2.6s ease-in-out 2.35s forwards, horse-bounce-reverse 0.26s ease-in-out 2.35s 10;
    opacity: 0;
}
.intro-horse-gold {
    position: fixed;
    bottom: 32%;
    left: -80px;
    font-size: 2rem;
    z-index: 100000;
    animation: horse-gallop 3.1s ease-in-out 2.5s forwards, horse-bounce 0.28s ease-in-out 2.5s 11;
    opacity: 0;
    filter: brightness(1.1) sepia(0.6) saturate(3) hue-rotate(10deg);
    pointer-events: none;
    user-select: none;
    transition: text-shadow 0.18s ease, filter 0.18s ease;
}
.intro-horse-gold.egg-armed {
    cursor: pointer;
    text-shadow: 0 0 18px rgba(196, 151, 47, 0.7);
    filter: brightness(1.18) sepia(0.75) saturate(3.4) hue-rotate(10deg);
}
@keyframes bronco-popout-rise {
    0% { opacity: 0; transform: translateY(18px) scale(0.96); }
    100% { opacity: 1; transform: translateY(0) scale(1); }
}
@keyframes bronco-spark {
    0%, 100% { opacity: 0.35; transform: scale(0.98); }
    50% { opacity: 0.8; transform: scale(1.04); }
}
.bronco-popout {
    position: fixed;
    right: 1.25rem;
    bottom: 1.25rem;
    width: min(360px, calc(100vw - 2rem));
    padding: 1rem 1rem 0.95rem;
    border-radius: 18px;
    border: 1px solid rgba(196, 151, 47, 0.35);
    background: linear-gradient(135deg, rgba(18, 78, 52, 0.98) 0%, rgba(11, 31, 22, 0.97) 58%, rgba(196, 151, 47, 0.16) 100%);
    box-shadow: 0 22px 70px rgba(30, 107, 69, 0.28), 0 0 0 1px rgba(196, 151, 47, 0.08);
    color: #f8fafc;
    overflow: hidden;
    z-index: 100002;
    opacity: 0;
    transform: translateY(18px) scale(0.96);
}
.bronco-popout.is-visible {
    opacity: 1;
    transform: translateY(0) scale(1);
    animation: bronco-popout-rise 0.28s cubic-bezier(0.22, 1, 0.36, 1) forwards;
}
.bronco-popout::before {
    content: "";
    position: absolute;
    inset: -20% auto auto -10%;
    width: 160px;
    height: 160px;
    border-radius: 50%;
    background: radial-gradient(circle, rgba(196, 151, 47, 0.4) 0%, rgba(196, 151, 47, 0) 70%);
    animation: bronco-spark 1.2s ease-in-out infinite;
    pointer-events: none;
}
.bronco-popout::after {
    content: "";
    position: absolute;
    inset: 0;
    background:
        linear-gradient(135deg, rgba(255,255,255,0.08) 0%, rgba(255,255,255,0) 36%),
        radial-gradient(circle at 85% 20%, rgba(196,151,47,0.28), transparent 30%);
    pointer-events: none;
}
.bronco-popout-close {
    position: absolute;
    top: 0.7rem;
    right: 0.75rem;
    width: 1.8rem;
    height: 1.8rem;
    border: 0;
    border-radius: 999px;
    background: rgba(255,255,255,0.09);
    color: #f8fafc;
    font-size: 1rem;
    cursor: pointer;
}
.bronco-popout-close:hover {
    background: rgba(255,255,255,0.16);
}
.bronco-popout-kicker {
    position: relative;
    z-index: 1;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.68rem;
    letter-spacing: 0.18em;
    text-transform: uppercase;
    color: #facc15;
}
.bronco-popout-title {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: center;
    gap: 0.7rem;
    margin-top: 0.45rem;
    font-family: 'Outfit', sans-serif;
    font-size: 1.15rem;
    font-weight: 800;
    line-height: 1.15;
}
.bronco-popout-icon {
    font-size: 1.95rem;
    line-height: 1;
    filter: drop-shadow(0 0 12px rgba(250, 204, 21, 0.32));
}
.bronco-popout-copy {
    position: relative;
    z-index: 1;
    margin-top: 0.55rem;
    color: rgba(248, 250, 252, 0.82);
    font-size: 0.86rem;
    line-height: 1.55;
}
.bronco-popout-tag {
    position: relative;
    z-index: 1;
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
    margin-top: 0.75rem;
    padding: 0.34rem 0.65rem;
    border-radius: 999px;
    background: rgba(240, 247, 242, 0.1);
    border: 1px solid rgba(240, 247, 242, 0.18);
    color: #dbeafe;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.7rem;
    letter-spacing: 0.08em;
}

/* Content hidden during intro, revealed in staged groups */
@keyframes content-slide-up {
    0%   { opacity: 0; transform: translateY(30px); }
    100% { opacity: 1; transform: translateY(0); }
}
@keyframes content-scale-in {
    0%   { opacity: 0; transform: scale(0.95); }
    100% { opacity: 1; transform: scale(1); }
}
.app-content-hidden {
    opacity: 0 !important;
    pointer-events: none;
}
.app-content-reveal-slide {
    animation: content-slide-up 0.7s ease-out forwards;
}
.app-content-reveal-scale {
    animation: content-scale-in 0.6s ease-out forwards;
}

/* ===== HEADER ENTRANCE (after overlay) ===== */
@keyframes hero-logo-in {
    0% { opacity: 0; transform: scale(1.7) translateX(-40px); }
    60% { opacity: 1; transform: scale(1.7) translateX(5px); }
    100% { opacity: 1; transform: scale(1.7) translateX(0); }
}
@keyframes hero-tagline-type {
    from { width: 0; }
    to { width: 100%; }
}
@keyframes hero-subtitle-type {
    from { width: 0; }
    to { width: 100%; }
}
@keyframes hero-blink {
    0%, 100% { border-color: currentColor; }
    50% { border-color: transparent; }
}
@keyframes hero-cursor-hide {
    0% { border-right-color: currentColor; }
    100% { border-right-color: transparent; }
}
@keyframes hero-fade-in {
    0% { opacity: 0; transform: translateY(10px); }
    100% { opacity: 1; transform: translateY(0); }
}

/* Custom header */
.cyber-header {
    display: flex;
    align-items: center;
    gap: 1.6rem;
    padding: 1.5rem 0 1rem;
    border-bottom: 2px solid #c4972f;
    margin-bottom: 2rem;
}
.cyber-header .logo-wrap {
    width: 260px;
    height: 220px;
    position: relative;
    overflow: hidden;
    background: transparent;
    flex-shrink: 0;
}
.cyber-header .logo-herd {
    position: relative;
    width: 100%;
    height: 100%;
}
.cyber-header .logo {
    position: absolute;
    height: auto;
    width: 60%;
    max-width: none;
    transform-origin: center center;
    flex-shrink: 0;
    animation: hero-logo-in 0.8s ease-out 2.6s both;
}
.cyber-header .logo-left {
    left: -1%;
    bottom: 8px;
    transform: scale(1.42) rotate(-6deg);
    animation-delay: 2.55s;
}
.cyber-header .logo-center {
    left: 20%;
    bottom: 2px;
    width: 64%;
    transform: scale(1.6);
    z-index: 2;
    animation-delay: 2.65s;
}
.cyber-header .logo-right {
    right: -1%;
    bottom: 8px;
    transform: scale(1.42) rotate(6deg);
    animation-delay: 2.75s;
}
.cyber-header .header-text {
    text-align: left;
    flex: 1;
    min-width: 0;
}
.cyber-header h1 {
    font-family: 'Outfit', sans-serif;
    font-size: 3rem;
    font-weight: 800;
    color: #1e6b45;
    letter-spacing: -0.02em;
    margin: 0;
    animation: hero-fade-in 0.5s ease-out 2.8s both;
}
.cyber-header .hero-tagline {
    display: inline-block;
    overflow: hidden;
    white-space: nowrap;
    border-right: 2px solid #c4972f;
    font-family: 'Outfit', sans-serif;
    font-size: 1.1rem;
    font-weight: 600;
    color: #c4972f;
    margin-top: 0.4rem;
    /* Type for 1.5s, blink cursor 3 times, then hide cursor */
    animation:
        hero-tagline-type 1.5s steps(28) 3.2s both,
        hero-blink 0.5s step-end 3.2s 3,
        hero-cursor-hide 0.01s linear 4.7s forwards;
}
.cyber-header .hero-subtitle {
    display: inline-block;
    overflow: hidden;
    white-space: nowrap;
    border-right: 2px solid #64748b;
    font-family: 'Outfit', sans-serif;
    font-size: 0.95rem;
    color: #64748b;
    letter-spacing: 0.02em;
    margin-top: 0.25rem;
    font-weight: 400;
    width: 0;
    opacity: 0;
    /* Appear after tagline finishes, then type */
    animation:
        hero-fade-in 0.01s linear 4.7s forwards,
        hero-subtitle-type 1.8s steps(38) 4.7s both,
        hero-blink 0.5s step-end 4.7s 4,
        hero-cursor-hide 0.01s linear 6.8s forwards;
}
@media (max-width: 700px) {
    .cyber-header {
        gap: 1rem;
        align-items: center;
    }
    .cyber-header .logo-wrap {
        width: 180px;
        height: 160px;
    }
    .cyber-header .logo {
        width: 62%;
    }
    .cyber-header .logo-left {
        left: -4%;
        bottom: 4px;
        transform: scale(1.28) rotate(-6deg);
    }
    .cyber-header .logo-center {
        left: 18%;
        bottom: 0;
        width: 66%;
        transform: scale(1.42);
    }
    .cyber-header .logo-right {
        right: -4%;
        bottom: 4px;
        transform: scale(1.28) rotate(6deg);
    }
    .cyber-header h1 {
        font-size: 2.4rem;
    }
    .cyber-header p {
        font-size: 0.88rem;
    }
}

/* Risk badges */
.risk-badge {
    padding: 1.5rem 2rem;
    border-radius: 16px;
    border: 1px solid;
    margin: 1rem 0;
    display: flex;
    align-items: center;
    gap: 1rem;
}
.risk-safe {
    background: #f0fdf4;
    border-color: #bbf7d0;
    box-shadow: 0 2px 12px rgba(34,197,94,0.10);
}
.risk-suspicious {
    background: #fffbeb;
    border-color: #fde68a;
    box-shadow: 0 2px 12px rgba(245,158,11,0.10);
}
.risk-high_risk {
    background: #fef2f2;
    border-color: #fecaca;
    box-shadow: 0 2px 12px rgba(239,68,68,0.10);
}
.risk-icon {
    font-size: 2.5rem;
    width: 60px;
    height: 60px;
    display: flex;
    align-items: center;
    justify-content: center;
    border-radius: 14px;
    background: rgba(0,0,0,0.03);
    flex-shrink: 0;
}
.risk-label {
    font-family: 'Outfit', sans-serif;
    font-size: 1.5rem;
    font-weight: 800;
    letter-spacing: 0.05em;
}
.risk-safe .risk-label { color: #16a34a; }
.risk-suspicious .risk-label { color: #d97706; }
.risk-high_risk .risk-label { color: #dc2626; }
.confidence-text {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.8rem;
    color: #64748b;
    margin-top: 0.15rem;
}

/* Cards */
.info-card {
    background: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 12px;
    padding: 1.5rem;
    margin: 0.75rem 0;
    box-shadow: 0 1px 3px rgba(0,0,0,0.04);
}
.card-title {
    font-family: 'Outfit', sans-serif;
    font-size: 1rem;
    font-weight: 700;
    color: #0f172a;
    margin-bottom: 1rem;
}

/* Reason items */
.reason-item {
    display: flex;
    align-items: flex-start;
    gap: 0.75rem;
    margin-bottom: 0.75rem;
}
.reason-num {
    width: 28px;
    height: 28px;
    display: flex;
    align-items: center;
    justify-content: center;
    border-radius: 8px;
    font-size: 0.8rem;
    font-weight: 700;
    font-family: 'JetBrains Mono', monospace;
    flex-shrink: 0;
}
.reason-num-safe { background: #dcfce7; color: #16a34a; }
.reason-num-suspicious { background: #fef3c7; color: #d97706; }
.reason-num-high_risk { background: #fee2e2; color: #dc2626; }
.reason-text {
    font-size: 0.9rem;
    line-height: 1.5;
    color: #334155;
    padding-top: 3px;
}

/* Action items */
.action-item {
    display: flex;
    align-items: flex-start;
    gap: 0.5rem;
    padding: 0.75rem 1rem;
    border-radius: 8px;
    margin-bottom: 0.4rem;
    background: #f8fafc;
}
.action-item:hover { background: #f1f5f9; }
.action-check { color: #1e6b45; flex-shrink: 0; margin-top: 2px; }
.action-text { font-size: 0.9rem; color: #334155; line-height: 1.5; }

/* Technical findings */
.tech-item {
    display: flex;
    align-items: flex-start;
    gap: 0.5rem;
    margin-bottom: 0.6rem;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.8rem;
}
.severity-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    flex-shrink: 0;
    margin-top: 6px;
}
.sev-high { background: #dc2626; }
.sev-medium { background: #d97706; }
.sev-low { background: #16a34a; }
.tech-type {
    color: #64748b;
    text-transform: uppercase;
    font-size: 0.7rem;
    font-weight: 600;
    min-width: 100px;
}
.tech-detail { color: #475569; }

/* Summary card */
.summary-text {
    font-size: 1rem;
    line-height: 1.65;
    color: #334155;
    font-family: 'Outfit', sans-serif;
}

/* Tip card */
.tip-card {
    background: #fffbeb;
    border: 1px solid #fde68a;
    border-radius: 12px;
    padding: 1.5rem;
    margin: 1rem 0;
}
.tip-title {
    font-family: 'Outfit', sans-serif;
    font-weight: 700;
    color: #92400e;
    font-size: 0.95rem;
    margin-bottom: 0.5rem;
}
.tip-text {
    font-size: 0.9rem;
    line-height: 1.6;
    color: #78716c;
}

/* Privacy badge */
.privacy-badge {
    padding: 0.75rem 1rem;
    background: #f0fdf4;
    border: 1px solid #bbf7d0;
    border-radius: 10px;
    font-size: 0.8rem;
    color: #15803d;
    font-family: 'JetBrains Mono', monospace;
    margin: 0.5rem 0;
}

/* Report text area */
.report-box {
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 8px;
    padding: 1rem;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.75rem;
    color: #475569;
    white-space: pre-wrap;
    line-height: 1.5;
}

/* Example buttons row */
.example-row {
    display: flex;
    gap: 0.5rem;
    flex-wrap: wrap;
    margin-bottom: 1rem;
}

/* Streamlit button overrides */
.stButton > button {
    font-family: 'Outfit', sans-serif;
    font-weight: 600;
    border-radius: 10px;
    transition: all 0.2s;
}
[data-testid="stButton"][data-testid-key="clear_text_input"] > button {
    border-radius: 999px !important;
    min-height: 2.45rem !important;
    font-size: 0.98rem !important;
    padding: 0.35rem 1.6rem !important;
}

/* Text area styling */
.stTextArea textarea,
[data-testid="stTextArea"] textarea,
textarea {
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.85rem !important;
    background: #ffffff !important;
    border-color: #e2e8f0 !important;
    color: #1e293b !important;
    border-radius: 12px !important;
}
.stTextArea textarea:focus,
[data-testid="stTextArea"] textarea:focus,
textarea:focus {
    border-color: #1e6b45 !important;
    box-shadow: 0 0 0 2px rgba(30,107,69,0.15) !important;
}
/* Placeholder text */
.stTextArea textarea::placeholder,
[data-testid="stTextArea"] textarea::placeholder,
textarea::placeholder {
    color: #94a3b8 !important;
}

/* Labels and text */
.stTextArea label,
[data-testid="stTextArea"] label,
.stMarkdown p strong {
    color: #0f172a !important;
}
.stMarkdown p {
    color: #334155 !important;
}
.stButton > button,
[data-testid="stBaseButton-secondary"] {
    color: #1e6b45 !important;
    border-color: #1e6b45 !important;
    background: rgba(30,107,69,0.06) !important;
}
[data-testid="stBaseButton-primary"] {
    color: #ffffff !important;
    border-color: #1e6b45 !important;
    background: #1e6b45 !important;
}
.stButton > button:hover,
[data-testid="stBaseButton-secondary"]:hover {
    background: rgba(30,107,69,0.12) !important;
}
[data-testid="stBaseButton-primary"]:hover {
    background: #16573a !important;
}

/* Toggle styling */
[data-testid="stWidgetLabel"],
[data-testid="stWidgetLabel"] p,
[data-testid="stWidgetLabel"] span,
[data-testid="stWidgetLabel"] div {
    color: #1e293b !important;
}
[data-testid="stWidgetLabel"] [data-testid="stTooltipIcon"] svg {
    fill: #64748b !important;
    color: #64748b !important;
}
[data-testid="stToggle"] label,
[data-testid="stToggle"] label span,
[data-testid="stToggle"] label p,
[data-testid="stToggle"] label div,
[data-testid="stToggle"] * {
    color: #1e293b !important;
}
[data-testid="stTooltipIcon"] svg {
    fill: #64748b !important;
    color: #64748b !important;
}

/* File uploader styling */
[data-testid="stFileUploader"],
[data-testid="stFileUploader"] label,
[data-testid="stFileUploader"] span,
[data-testid="stFileUploader"] small,
[data-testid="stFileUploader"] p,
[data-testid="stFileUploaderDropzone"] {
    color: #334155 !important;
    background: #ffffff !important;
    border-color: #e2e8f0 !important;
}
[data-testid="stFileUploaderDropzone"] button {
    color: #1e6b45 !important;
    border-color: #1e6b45 !important;
    background: transparent !important;
}
[data-testid="stFileUploaderDropzone"] svg {
    fill: #1e6b45 !important;
    stroke: #1e6b45 !important;
}

/* Select box / dropdown styling */
[data-testid="stSelectbox"] label,
[data-testid="stSelectbox"] span {
    color: #0f172a !important;
}
[data-testid="stSelectbox"] > div > div {
    background: #ffffff !important;
    border-color: #e2e8f0 !important;
    color: #1e293b !important;
}
[data-testid="stSelectbox"] svg {
    fill: #64748b !important;
}
div[role="listbox"] {
    background: #ffffff !important;
    border: 1px solid #e2e8f0 !important;
    border-radius: 12px !important;
    box-shadow: 0 10px 28px rgba(15,23,42,0.12) !important;
}
div[role="option"],
li[role="option"] {
    background: #ffffff !important;
    color: #1e293b !important;
}
div[role="option"] *,
li[role="option"] * {
    color: #1e293b !important;
}
div[role="option"]:hover,
li[role="option"]:hover {
    background: #f0f7f2 !important;
}
div[role="option"][aria-selected="true"],
li[role="option"][aria-selected="true"] {
    background: #e8f0ea !important;
    color: #1e6b45 !important;
}
div[role="option"][aria-selected="true"] *,
li[role="option"][aria-selected="true"] * {
    color: #1e6b45 !important;
    font-weight: 600 !important;
}

/* Tabs styling */
@keyframes cyber-tab-panel-reveal {
    0% {
        opacity: 0;
        transform: translateY(10px) scale(0.985);
    }
    100% {
        opacity: 1;
        transform: translateY(0) scale(1);
    }
}
.stTabs [data-baseweb="tab-list"] {
    background: transparent !important;
    justify-content: center !important;
    gap: 0.45rem !important;
}
.stTabs [data-baseweb="tab"] {
    color: #64748b !important;
    background: transparent !important;
    font-size: 1.08rem !important;
    font-weight: 600 !important;
    border-radius: 999px !important;
    padding: 0.35rem 0.8rem 0.45rem !important;
    transition: color 0.18s ease, background-color 0.22s ease, transform 0.18s ease, box-shadow 0.22s ease !important;
}
.stTabs [data-baseweb="tab"]:hover {
    color: #1e6b45 !important;
    background: rgba(30,107,69,0.05) !important;
    transform: translateY(-1px) !important;
}
.stTabs [aria-selected="true"] {
    color: #1e6b45 !important;
    border-bottom-color: #1e6b45 !important;
    background: rgba(30,107,69,0.08) !important;
    box-shadow: 0 8px 20px rgba(30,107,69,0.08) !important;
    transform: translateY(-1px) !important;
}
.stTabs [data-baseweb="tab-panel"] {
    padding-top: 0.05rem !important;
    animation: cyber-tab-panel-reveal 0.24s cubic-bezier(0.22, 1, 0.36, 1) !important;
    transform-origin: top center !important;
}

/* Expander styling */
[data-testid="stExpander"] {
    border: 1px solid #e2e8f0 !important;
    border-radius: 12px !important;
    background: #ffffff !important;
}
[data-testid="stExpander"] details summary {
    color: #0f172a !important;
}
[data-testid="stExpander"] details summary p {
    color: #0f172a !important;
    font-family: 'Outfit', sans-serif !important;
    font-size: 1.05rem !important;
    font-weight: 700 !important;
    margin: 0 !important;
}
[data-testid="stExpander"] details summary svg {
    fill: #64748b !important;
    color: #64748b !important;
}

/* Analysis scan banner — shared base */
@keyframes cyber-scan-sweep {
    0% { transform: translateX(-125%); opacity: 0; }
    12% { opacity: 0.18; }
    50% { opacity: 0.95; }
    88% { opacity: 0.18; }
    100% { transform: translateX(325%); opacity: 0; }
}
.cyber-scan-row {
    display: flex;
    gap: 0.6rem;
    margin: 0 0 0.8rem 0;
}
.cyber-scan-panel {
    position: relative;
    overflow: hidden;
    border-radius: 18px;
    padding: 1rem 1.15rem;
    flex: 1;
}
.cyber-scan-panel::before {
    content: "";
    position: absolute;
    top: -30%;
    left: 0;
    width: 34%;
    height: 160%;
    filter: blur(12px);
    transform: translateX(-125%);
    animation: cyber-scan-sweep 1.75s linear infinite;
    pointer-events: none;
}
/* Generic system scan */
.cyber-scan-system {
    border: 1px solid rgba(30,107,69,0.3);
    background: linear-gradient(180deg, #f0fdf4 0%, #ffffff 100%);
    box-shadow: 0 2px 12px rgba(30,107,69,0.08);
}
.cyber-scan-system::before {
    background: linear-gradient(90deg, transparent 0%, rgba(30,107,69,0.05) 18%, rgba(30,107,69,0.6) 50%, rgba(30,107,69,0.05) 82%, transparent 100%);
}
.cyber-scan-system .cyber-scan-label { color: #15803d; }
.cyber-scan-system .cyber-scan-sub { color: #16a34a; }
/* Claude — warm orange */
.cyber-scan-claude {
    border: 1px solid rgba(234, 88, 12, 0.34);
    background: linear-gradient(180deg, #fff7ed 0%, #ffffff 100%);
    box-shadow: 0 4px 16px rgba(234, 88, 12, 0.10);
}
.cyber-scan-claude::before {
    background: linear-gradient(90deg, transparent 0%, rgba(251,146,60,0.06) 18%, rgba(249,115,22,0.72) 50%, rgba(251,146,60,0.06) 82%, transparent 100%);
}
.cyber-scan-claude .cyber-scan-label { color: #c2410c; }
.cyber-scan-claude .cyber-scan-sub { color: #ea580c; }
/* ChatGPT — white/silver */
.cyber-scan-chatgpt {
    border: 1px solid rgba(15,23,42,0.26);
    background: linear-gradient(180deg, #ffffff 0%, #f8fafc 52%, #e2e8f0 100%);
    box-shadow: 0 5px 18px rgba(15,23,42,0.10), inset 0 1px 0 rgba(255,255,255,0.96), inset 0 -14px 24px rgba(15,23,42,0.06);
}
.cyber-scan-chatgpt::before {
    background: linear-gradient(90deg, transparent 0%, rgba(15,23,42,0.08) 16%, rgba(255,255,255,0.96) 50%, rgba(15,23,42,0.12) 84%, transparent 100%);
    animation-delay: 0.4s;
}
.cyber-scan-chatgpt .cyber-scan-label { color: #020617; }
.cyber-scan-chatgpt .cyber-scan-sub { color: #334155; }
.cyber-scan-label {
    position: relative;
    z-index: 1;
    font-family: 'Outfit', sans-serif;
    font-size: 1.08rem;
    font-weight: 800;
    letter-spacing: 0.14em;
}
.cyber-scan-sub {
    position: relative;
    z-index: 1;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.78rem;
    margin-top: 0.32rem;
}
.cyber-progress-panel {
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 14px;
    padding: 0.9rem 1rem;
    margin: 0 0 1rem 0;
}
.cyber-progress-line {
    display: flex;
    align-items: center;
    gap: 0.55rem;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.82rem;
    color: #94a3b8;
    padding: 0.28rem 0;
}
.cyber-progress-line.active {
    color: #1e6b45;
    font-weight: 600;
}
.cyber-progress-line.done {
    color: #16a34a;
}
.cyber-progress-icon {
    width: 1.1rem;
    text-align: center;
    flex-shrink: 0;
}

/* Footer */
.app-footer {
    text-align: center;
    padding: 1.5rem;
    color: #94a3b8;
    font-size: 0.75rem;
    font-family: 'JetBrains Mono', monospace;
    border-top: 2px solid #c4972f;
    margin-top: 2rem;
}
.bronco-den {
    margin-top: 0.5rem;
}
.bronco-den summary {
    list-style: none;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: #94a3b8;
    font-size: 0.55rem;
    transition: color 0.2s ease;
}
.bronco-den summary::-webkit-details-marker {
    display: none;
}
.bronco-den summary:hover,
.bronco-den summary:focus-visible,
.bronco-den[open] summary {
    color: #c4972f;
}
.bronco-den summary:focus-visible {
    outline: 1px solid rgba(196,151,47,0.45);
    outline-offset: 6px;
    border-radius: 6px;
}
@keyframes bronco-reveal {
    from { opacity: 0; transform: translateY(8px) scale(0.98); }
    to { opacity: 1; transform: translateY(0) scale(1); }
}
.bronco-card {
    margin: 0.85rem auto 0;
    max-width: 340px;
    padding: 1rem 1.1rem;
    border-radius: 14px;
    border: 1px solid rgba(196,151,47,0.3);
    background: linear-gradient(180deg, #fffbeb, #ffffff 70%);
    box-shadow: 0 2px 12px rgba(196,151,47,0.1);
    animation: bronco-reveal 0.22s ease-out;
}
.bronco-kicker {
    color: #c4972f;
    font-size: 0.62rem;
    letter-spacing: 0.18em;
    text-transform: uppercase;
    margin-bottom: 0.45rem;
}
.bronco-title {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 0.55rem;
    font-family: 'Outfit', sans-serif;
    font-size: 1rem;
    font-weight: 700;
    color: #1e6b45;
}
.bronco-icon {
    font-size: 1.55rem;
    line-height: 1;
}
.bronco-copy {
    margin-top: 0.4rem;
    color: #64748b;
    font-size: 0.75rem;
    line-height: 1.55;
}
</style>
""", unsafe_allow_html=True)

# Accessibility: dynamic CSS injection
_font_scale = {"Small": "0.85", "Default": "1", "Large": "1.2", "Extra Large": "1.4"}
_a11y_size = _font_scale.get(st.session_state.get("font_size", "Default"), "1")
_a11y_contrast = st.session_state.get("high_contrast", False)

_a11y_css = f"""<style>
.stApp {{ font-size: calc({_a11y_size} * 1rem); }}
.stTextArea textarea, [data-testid="stTextArea"] textarea, textarea {{ font-size: calc({_a11y_size} * 0.85rem) !important; }}
"""
if _a11y_contrast:
    _a11y_css += """
.stApp { background-color: #f8fafc !important; }
.info-card { background: #ffffff !important; border-color: #1e293b !important; }
.summary-text, .reason-text, .action-text, .tech-detail, .tip-text { color: #0f172a !important; }
.card-title, .risk-label { color: #0f172a !important; }
"""
_a11y_css += "</style>"
st.markdown(_a11y_css, unsafe_allow_html=True)

# ============================================================
# HEURISTIC ENGINE
# ============================================================
URGENCY_PHRASES = [
    "act now", "immediate action", "urgent", "expires today", "limited time",
    "account will be closed", "suspended", "verify your account", "confirm your identity",
    "unauthorized access", "unusual activity", "click here immediately", "within 24 hours",
    "within 48 hours", "your account has been", "failure to respond", "final warning",
    "last chance", "don't miss out", "act immediately", "time sensitive", "expire soon",
]

CREDENTIAL_PHRASES = [
    "password", "login", "sign in", "verify your", "confirm your",
    "update your payment", "billing information", "social security",
    "credit card", "bank account", "ssn", "routing number", "pin number",
    "security question", "one-time code", "otp", "verification code",
]

SUSPICIOUS_TLD = [
    ".xyz", ".top", ".buzz", ".click", ".link", ".info", ".tk", ".ml",
    ".ga", ".cf", ".gq", ".work", ".support", ".review", ".zip", ".mov",
]

TRUSTED_DOMAINS = [
    "google.com", "microsoft.com", "apple.com", "amazon.com", "paypal.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com", "netflix.com",
    "facebook.com", "instagram.com", "twitter.com", "linkedin.com",
    "github.com", "dropbox.com", "adobe.com", "spotify.com",
    "usps.com", "ups.com", "fedex.com", "dhl.com", "irs.gov",
]

TIPS = [
    {
        "title": "The Urgency Trap",
        "tip": "Scammers create panic so you act before thinking. Real companies almost never threaten to delete your account in 24 hours. When you feel rushed — that's your cue to slow down.",
    },
    {
        "title": "Check the Domain",
        "tip": "Hover over any link before clicking. If an email claims to be from PayPal but the link goes to 'paypa1-secure.xyz', it's a fake. Look for the real domain name after 'https://' and before the first '/'.",
    },
    {
        "title": "The Credential Test",
        "tip": "Legitimate companies never ask for your password, SSN, or full credit card number via email or text. If a message asks for these — it's a scam. Period.",
    },
    {
        "title": "When In Doubt, Go Direct",
        "tip": "Instead of clicking a link in a suspicious message, open a new browser tab and go directly to the company's official website. If there's really a problem with your account, you'll see it there.",
    },
    {
        "title": "Too Good? Too Bad? Too Urgent?",
        "tip": "The emotional manipulation trifecta. Scams either promise something amazing, threaten something terrible, or demand immediate action. Legitimate communication rarely does any of these.",
    },
]

EXAMPLES = {
    "🎣 Phishing email": """From: Apple Support <security-alert@app1e-verify.xyz>
Subject: Your Apple ID has been suspended

Dear Customer,

We detected unusual activity on your Apple ID. Your account has been temporarily suspended.

To restore access, please verify your identity within 24 hours or your account will be permanently deleted.

Click here to verify: https://app1e-secure-login.xyz/verify?id=8372

If you do not take immediate action, you will lose access to all purchases and iCloud data.

Apple Support Team""",
    "✉️ Legit newsletter": """From: GitHub <noreply@github.com>
Subject: [GitHub] Your monthly developer digest

Hey there!

Here's what happened in your repositories this month:
- 23 commits pushed to main branches
- 5 pull requests merged
- 2 new stars on your projects

Check out what's trending in open source this week on our Explore page.

Happy coding!
The GitHub Team

Unsubscribe: https://github.com/settings/notifications""",
    "📱 SMS scam": """USPS: Your package #US9514901185421 has a delivery problem. Update your address now to avoid return to sender: https://usps-redelivery.top/track?ref=9514901185421

Reply STOP to unsubscribe""",
}


def extract_urls(text: str) -> list[str]:
    pattern = r'https?://[^\s<>"\')\]]+|www\.[^\s<>"\')\]]+'
    urls = re.findall(pattern, text, re.IGNORECASE)
    return [("http://" + u if u.lower().startswith("www.") else u) for u in urls]


def get_domain(url: str) -> str | None:
    try:
        from urllib.parse import urlparse
        return urlparse(url).hostname.lower().removeprefix("www.")
    except Exception:
        return None


def check_domain_mismatch(text: str, urls: list[str]) -> list[dict]:
    findings = []
    for trusted in TRUSTED_DOMAINS:
        brand = trusted.split(".")[0]
        if re.search(brand, text, re.IGNORECASE):
            for url in urls:
                domain = get_domain(url)
                if domain and brand not in domain:
                    findings.append({
                        "type": "domain_mismatch",
                        "detail": f'Mentions "{brand}" but links to "{domain}"',
                        "severity": "high",
                    })
    return findings


def check_suspicious_tlds(urls: list[str]) -> list[dict]:
    findings = []
    for url in urls:
        domain = get_domain(url)
        if domain:
            for tld in SUSPICIOUS_TLD:
                if domain.endswith(tld):
                    findings.append({
                        "type": "suspicious_tld",
                        "detail": f'URL uses suspicious domain extension "{tld}": {domain}',
                        "severity": "high",
                    })
    return findings


def check_urgency(text: str) -> list[dict]:
    lower = text.lower()
    found = [p for p in URGENCY_PHRASES if p in lower]
    if len(found) >= 2:
        return [{"type": "urgency", "detail": f'Multiple urgency triggers: "{found[0]}", "{found[1]}"', "severity": "high"}]
    elif len(found) == 1:
        return [{"type": "urgency", "detail": f'Urgency language detected: "{found[0]}"', "severity": "medium"}]
    return []


def check_credential_asks(text: str) -> list[dict]:
    lower = text.lower()
    found = [p for p in CREDENTIAL_PHRASES if p in lower]
    if found:
        labels = ", ".join(f'"{f}"' for f in found[:3])
        return [{"type": "credential_ask", "detail": f"Asks for sensitive info: {labels}", "severity": "high"}]
    return []


def check_sender_spoofing(text: str) -> list[dict]:
    findings = []
    from_match = re.search(r'from:?\s*(.+?)[\n<]', text, re.IGNORECASE)
    email_match = re.search(r'[\w.-]+@[\w.-]+\.\w+', text)
    if from_match and email_match:
        display_name = from_match.group(1).lower()
        email_domain = email_match.group(0).split("@")[1].lower()
        for trusted in TRUSTED_DOMAINS:
            brand = trusted.split(".")[0]
            if brand in display_name and brand not in email_domain:
                findings.append({
                    "type": "sender_spoof",
                    "detail": f'Sender claims to be "{brand}" but email domain is "{email_domain}"',
                    "severity": "high",
                })
    return findings


def check_homoglyphs(urls: list[str]) -> list[dict]:
    findings = []
    homoglyph_map = {"0": "o", "1": "l", "rn": "m", "vv": "w"}
    for url in urls:
        domain = get_domain(url)
        if domain:
            for trusted in TRUSTED_DOMAINS:
                brand = trusted.split(".")[0]
                if brand not in domain:
                    for fake, real in homoglyph_map.items():
                        variation = brand.replace(real, fake)
                        if variation in domain:
                            findings.append({
                                "type": "homoglyph",
                                "detail": f'URL "{domain}" looks like "{trusted}" but uses character substitution',
                                "severity": "high",
                            })
    return findings


SHORTENED_URL_DOMAINS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bl.ink", "lnkd.in", "rb.gy", "shorturl.at",
    "tiny.cc", "v.gd", "qr.ae", "cutt.ly",
]


def check_shortened_urls(urls: list[str]) -> list[dict]:
    findings = []
    for url in urls:
        domain = get_domain(url)
        if domain and domain in SHORTENED_URL_DOMAINS:
            findings.append({
                "type": "shortened_url",
                "detail": f'Uses URL shortener "{domain}" to hide the real destination',
                "severity": "medium",
            })
    return findings


def check_ip_urls(urls: list[str]) -> list[dict]:
    findings = []
    for url in urls:
        domain = get_domain(url)
        if domain and re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain):
            findings.append({
                "type": "ip_address_url",
                "detail": f'URL uses raw IP address ({domain}) instead of a domain name',
                "severity": "high",
            })
    return findings


def check_excessive_subdomains(urls: list[str]) -> list[dict]:
    findings = []
    for url in urls:
        domain = get_domain(url)
        if domain:
            parts = domain.split(".")
            if len(parts) >= 4:
                findings.append({
                    "type": "excessive_subdomains",
                    "detail": f'URL has suspicious number of subdomains: {domain}',
                    "severity": "medium",
                })
    return findings


def check_phishtank(urls: list[str]) -> list[dict]:
    """Check URLs against PhishTank's known phishing database."""
    if not PHISHTANK_URLS:
        return []
    findings = []
    for url in urls:
        normalized = url.lower().rstrip("/")
        if normalized in PHISHTANK_URLS:
            domain = get_domain(url) or url
            findings.append({
                "type": "phishtank_match",
                "detail": f'URL "{domain}" is a CONFIRMED phishing site (PhishTank database)',
                "severity": "high",
            })
    return findings


def run_heuristics(text: str) -> dict:
    urls = extract_urls(text)
    findings = (
        check_phishtank(urls)
        + check_domain_mismatch(text, urls)
        + check_suspicious_tlds(urls)
        + check_urgency(text)
        + check_credential_asks(text)
        + check_sender_spoofing(text)
        + check_homoglyphs(urls)
        + check_shortened_urls(urls)
        + check_ip_urls(urls)
        + check_excessive_subdomains(urls)
    )
    # deduplicate
    seen = set()
    unique = []
    for f in findings:
        key = f"{f['type']}:{f['detail']}"
        if key not in seen:
            seen.add(key)
            unique.append(f)

    score = sum(3 if f["severity"] == "high" else 2 if f["severity"] == "medium" else 1 for f in unique)
    return {"findings": unique, "score": score, "urls": urls}


# ============================================================
# PII REDACTION
# ============================================================
NAME_EXCLUSION_WORDS = {
    "account", "admin", "administrator", "billing", "bank", "care", "center",
    "customer", "department", "desk", "help", "manager", "office", "payment",
    "security", "service", "services", "support", "system", "team", "verification",
}


def is_likely_person_name(candidate: str) -> bool:
    cleaned = candidate.strip().strip('"').strip("'")
    if not cleaned or "[" in cleaned:
        return False

    parts = re.findall(r"[A-Za-z][A-Za-z'-]*", cleaned)
    if not 1 <= len(parts) <= 3:
        return False

    lowered = {part.lower() for part in parts}
    if lowered & NAME_EXCLUSION_WORDS:
        return False

    return all(part[0].isupper() for part in parts)


def redact_contextual_names(text: str, redactions: list[dict]) -> str:
    """Redact likely personal names only when they appear in name-like contexts."""

    def replace_group(pattern: re.Pattern[str], group_index: int, current_text: str) -> str:
        def replacer(match: re.Match[str]) -> str:
            candidate = match.group(group_index).strip()
            if not is_likely_person_name(candidate):
                return match.group(0)
            redactions.append({"type": "name", "original": candidate})
            start, end = match.span(group_index)
            prefix = match.group(0)[:start - match.start()]
            suffix = match.group(0)[end - match.start():]
            return f"{prefix}[NAME REDACTED]{suffix}"

        return pattern.sub(replacer, current_text)

    patterns = [
        re.compile(r'(?mi)^((?:from|to|cc|bcc|reply-to|sender)\s*:\s*)([^<\n]+?)(?=(?:\s*<)|\s*$)'),
        re.compile(r'(?mi)\b((?:dear|hi|hello|hey)\s+)([A-Z][a-z]+(?:[\s-][A-Z][a-z]+){0,2})(?=(?:\s*[,!]|$))'),
        re.compile(r'(?mi)\b((?:my name is|i am|this is)\s+)([A-Z][a-z]+(?:[\s-][A-Z][a-z]+){0,2})\b'),
        re.compile(r'(?mi)^((?:thanks|thank you|regards|best|best regards|sincerely|cheers)[,!]?\s*\n\s*)([A-Z][a-z]+(?:[\s-][A-Z][a-z]+){0,2})\b'),
    ]

    redacted = text
    for pattern in patterns:
        redacted = replace_group(pattern, 2, redacted)
    return redacted


def redact_pii(text: str) -> tuple[str, list[dict]]:
    redacted = text
    redactions = []

    # Emails
    for match in re.finditer(r'[\w.-]+@[\w.-]+\.\w+', redacted):
        redactions.append({"type": "email", "original": match.group()})
    redacted = re.sub(r'[\w.-]+@[\w.-]+\.\w+', '[EMAIL REDACTED]', redacted)

    # Phone numbers
    phone_pattern = r'(\+?1?[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}'
    for match in re.finditer(phone_pattern, redacted):
        redactions.append({"type": "phone", "original": match.group()})
    redacted = re.sub(phone_pattern, '[PHONE REDACTED]', redacted)

    # SSN
    ssn_pattern = r'\b\d{3}[-.\s]?\d{2}[-.\s]?\d{4}\b'
    for match in re.finditer(ssn_pattern, redacted):
        redactions.append({"type": "ssn", "original": match.group()})
    redacted = re.sub(ssn_pattern, '[SSN REDACTED]', redacted)

    # Credit cards
    cc_pattern = r'\b\d{4}[-.\s]?\d{4}[-.\s]?\d{4}[-.\s]?\d{4}\b'
    for match in re.finditer(cc_pattern, redacted):
        redactions.append({"type": "credit_card", "original": match.group()})
    redacted = re.sub(cc_pattern, '[CARD REDACTED]', redacted)

    # Names in greetings, headers, and sign-offs
    redacted = redact_contextual_names(redacted, redactions)

    return redacted, redactions


# ============================================================
# IMAGE TEXT EXTRACTION (Claude Vision)
# ============================================================
def extract_text_from_image(image_bytes: bytes, llm_config: dict[str, str], media_type: str = "image/png") -> str | None:
    """Use Claude's vision to extract text from a screenshot of a suspicious message."""
    try:
        b64 = base64.standard_b64encode(image_bytes).decode("utf-8")
        response = create_claude_message(
            llm_config,
            max_tokens=2000,
            messages=[{
                "role": "user",
                "content": [
                    {
                        "type": "image",
                        "source": {"type": "base64", "media_type": media_type, "data": b64},
                    },
                    {
                        "type": "text",
                        "text": "Extract ALL text visible in this image exactly as written. Include sender info, subject lines, URLs, button text, and message body. Return only the extracted text, nothing else.",
                    },
                ],
            }],
        )
        return extract_response_text(response)
    except Exception as e:
        st.warning(f"Image text extraction failed: {e}")
        return None


# ============================================================
# LLM ANALYSIS
# ============================================================
def call_llm(text: str, heuristics: dict, llm_config: dict[str, str], language: str = "English") -> dict | None:
    lang_instruction = ""
    if language != "English":
        lang_instruction = f"\n- IMPORTANT: Write ALL reasons, actions, and explanation text in {language}. The JSON keys and risk_level values must remain in English, but all human-readable strings must be in {language}."

    system_prompt = f"""You are a cybersecurity analysis engine. Analyze the provided message/email/text for phishing, scam, or social engineering indicators.

You will also receive heuristic findings from a pre-scan. Use these as additional evidence.

Respond ONLY with valid JSON (no markdown, no backticks, no extra text). Schema:
{{
  "risk_level": "safe" | "suspicious" | "high_risk",
  "confidence": 0.0-1.0,
  "reasons": ["reason 1", "reason 2", "reason 3"],
  "actions": ["action 1", "action 2", "action 3"],
  "explanation": "A 1-2 sentence summary a non-technical person would understand"
}}

Rules:
- Use simple, jargon-free language a grandparent could understand
- Be specific about what triggered the risk assessment
- Actions should be concrete and immediately doable
- If uncertain, say so and suggest how to verify safely
- Never help craft phishing or explain how to make scams more convincing{lang_instruction}"""

    heuristic_text = "\n".join(
        f"- [{f['severity'].upper()}] {f['type']}: {f['detail']}"
        for f in heuristics["findings"]
    ) if heuristics["findings"] else "- No suspicious patterns detected by rule-based scan"

    user_message = f"""Analyze this message for phishing/scam risk:

---MESSAGE START---
{text}
---MESSAGE END---

Heuristic pre-scan findings:
{heuristic_text}
Heuristic risk score: {heuristics['score']}/15"""

    try:
        response = create_claude_message(
            llm_config,
            max_tokens=1000,
            system=system_prompt,
            messages=[{"role": "user", "content": user_message}],
        )
        raw = extract_response_text(response)
        raw = re.sub(r'^```json\s*', '', raw)
        raw = re.sub(r'\s*```$', '', raw)
        return json.loads(raw)
    except Exception as e:
        st.warning(f"AI analysis unavailable: {e}")
        return None


def _build_llm_prompt(text: str, heuristics: dict, language: str = "English") -> tuple[str, str]:
    """Build the system prompt and user message for LLM analysis (shared by both models)."""
    lang_instruction = ""
    if language != "English":
        lang_instruction = f"\n- IMPORTANT: Write ALL reasons, actions, and explanation text in {language}. The JSON keys and risk_level values must remain in English, but all human-readable strings must be in {language}."

    system_prompt = f"""You are a cybersecurity analysis engine. Analyze the provided message/email/text for phishing, scam, or social engineering indicators.

You will also receive heuristic findings from a pre-scan. Use these as additional evidence.

Respond ONLY with valid JSON (no markdown, no backticks, no extra text). Schema:
{{
  "risk_level": "safe" | "suspicious" | "high_risk",
  "confidence": 0.0-1.0,
  "reasons": ["reason 1", "reason 2", "reason 3"],
  "actions": ["action 1", "action 2", "action 3"],
  "explanation": "A 1-2 sentence summary a non-technical person would understand"
}}

Rules:
- Use simple, jargon-free language a grandparent could understand
- Be specific about what triggered the risk assessment
- Actions should be concrete and immediately doable
- If uncertain, say so and suggest how to verify safely
- Never help craft phishing or explain how to make scams more convincing{lang_instruction}"""

    heuristic_text = "\n".join(
        f"- [{f['severity'].upper()}] {f['type']}: {f['detail']}"
        for f in heuristics["findings"]
    ) if heuristics["findings"] else "- No suspicious patterns detected by rule-based scan"

    user_message = f"""Analyze this message for phishing/scam risk:

---MESSAGE START---
{text}
---MESSAGE END---

Heuristic pre-scan findings:
{heuristic_text}
Heuristic risk score: {heuristics['score']}/15"""

    return system_prompt, user_message


def _openrouter_chat_create(payload: dict[str, Any], llm_config: dict[str, str]) -> dict[str, Any]:
    """Call OpenRouter's /chat/completions endpoint (OpenAI format) for non-Anthropic models."""
    headers = {
        "Authorization": f"Bearer {llm_config['api_key']}",
        "Content-Type": "application/json",
    }
    if llm_config.get("site_url"):
        headers["HTTP-Referer"] = llm_config["site_url"]
    if llm_config.get("app_name"):
        headers["X-Title"] = llm_config["app_name"]

    request = urllib.request.Request(
        OPENROUTER_CHAT_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore").strip()
        raise RuntimeError(f"OpenRouter chat request failed ({exc.code}): {detail[:400]}")
    except urllib.error.URLError as exc:
        raise RuntimeError(f"OpenRouter chat request failed: {exc.reason}")


def call_second_llm(text: str, heuristics: dict, llm_config: dict[str, str], language: str = "English") -> dict | None:
    """Call the second model (GPT-5.3) via OpenRouter chat/completions endpoint."""
    second_model = _secret("SECOND_MODEL", DEFAULT_SECOND_MODEL)
    system_prompt, user_message = _build_llm_prompt(text, heuristics, language)

    second_config = {**llm_config, "model": second_model, "provider": "openrouter"}
    payload = {
        "model": second_model,
        "max_tokens": 1000,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message},
        ],
    }
    try:
        response = _openrouter_chat_create(payload, second_config)
        # OpenAI chat format: response.choices[0].message.content
        choices = response.get("choices", [])
        if choices:
            raw = choices[0].get("message", {}).get("content", "")
        else:
            return None
        raw = re.sub(r'^```json\s*', '', raw)
        raw = re.sub(r'\s*```$', '', raw)
        return json.loads(raw)
    except Exception:
        return None


def call_dual_llm(text: str, heuristics: dict, llm_config: dict[str, str], language: str = "English") -> tuple[dict | None, dict | None]:
    """Run both Claude and GPT-5.3 in parallel, return (claude_result, gpt_result)."""
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=2) as pool:
        claude_future = pool.submit(call_llm, text, heuristics, llm_config, language)
        gpt_future = pool.submit(call_second_llm, text, heuristics, llm_config, language)
        claude_result = claude_future.result()
        gpt_result = gpt_future.result()

    return claude_result, gpt_result


FALLBACK_TRANSLATIONS = {
    "English": {
        "no_patterns": "No suspicious patterns detected",
        "safe_action": "This appears safe, but stay cautious with unfamiliar senders",
        "safe_explanation": "Our pattern scan didn't find obvious red flags. Use your judgment.",
        "risky_actions": [
            "Do not click any links in this message",
            "If it claims to be from a company, go directly to their official website",
            "Report this message as spam/phishing",
        ],
        "risky_explanation": "Our pattern scan flagged multiple warning signs. Exercise caution.",
    },
    "Spanish": {
        "no_patterns": "No se detectaron patrones sospechosos",
        "safe_action": "Esto parece seguro, pero ten cuidado con remitentes desconocidos",
        "safe_explanation": "Nuestro escaneo no encontró señales de alerta obvias. Usa tu criterio.",
        "risky_actions": [
            "No hagas clic en ningún enlace de este mensaje",
            "Si dice ser de una empresa, ve directamente a su sitio web oficial",
            "Reporta este mensaje como spam/phishing",
        ],
        "risky_explanation": "Nuestro escaneo detectó múltiples señales de advertencia. Ten precaución.",
    },
    "Chinese": {
        "no_patterns": "未检测到可疑模式",
        "safe_action": "看起来是安全的，但对陌生发件人保持警惕",
        "safe_explanation": "我们的模式扫描未发现明显的危险信号。请自行判断。",
        "risky_actions": [
            "不要点击此消息中的任何链接",
            "如果它声称来自某公司，请直接访问该公司的官方网站",
            "将此消息举报为垃圾邮件/网络钓鱼",
        ],
        "risky_explanation": "我们的模式扫描标记了多个警告信号。请谨慎行事。",
    },
    "Vietnamese": {
        "no_patterns": "Không phát hiện mẫu đáng ngờ nào",
        "safe_action": "Có vẻ an toàn, nhưng hãy cẩn thận với người gửi không quen biết",
        "safe_explanation": "Quét mẫu không tìm thấy dấu hiệu nguy hiểm rõ ràng. Hãy tự đánh giá.",
        "risky_actions": [
            "Không nhấp vào bất kỳ liên kết nào trong tin nhắn này",
            "Nếu nó tuyên bố từ một công ty, hãy truy cập trực tiếp trang web chính thức",
            "Báo cáo tin nhắn này là spam/lừa đảo",
        ],
        "risky_explanation": "Quét mẫu đã phát hiện nhiều dấu hiệu cảnh báo. Hãy thận trọng.",
    },
    "Korean": {
        "no_patterns": "의심스러운 패턴이 감지되지 않았습니다",
        "safe_action": "안전해 보이지만 낯선 발신자에 주의하세요",
        "safe_explanation": "패턴 스캔에서 명백한 위험 신호를 발견하지 못했습니다. 판단에 따라 행동하세요.",
        "risky_actions": [
            "이 메시지의 링크를 클릭하지 마세요",
            "특정 회사에서 보낸 것이라고 주장하면 해당 회사의 공식 웹사이트로 직접 이동하세요",
            "이 메시지를 스팸/피싱으로 신고하세요",
        ],
        "risky_explanation": "패턴 스캔에서 여러 경고 신호가 감지되었습니다. 주의하세요.",
    },
    "Tagalog": {
        "no_patterns": "Walang nakitang kahina-hinalang pattern",
        "safe_action": "Mukhang ligtas ito, ngunit mag-ingat sa hindi kilalang nagpadala",
        "safe_explanation": "Walang nakitang halatang red flag ang aming scan. Gamitin ang iyong sariling pagpapasya.",
        "risky_actions": [
            "Huwag i-click ang anumang link sa mensaheng ito",
            "Kung sinasabi nitong galing sa isang kumpanya, pumunta direkta sa kanilang opisyal na website",
            "I-report ang mensaheng ito bilang spam/phishing",
        ],
        "risky_explanation": "Nakakita ang aming scan ng maraming babala. Mag-ingat.",
    },
    "French": {
        "no_patterns": "Aucun schéma suspect détecté",
        "safe_action": "Cela semble sûr, mais restez prudent avec les expéditeurs inconnus",
        "safe_explanation": "Notre analyse n'a pas trouvé de signaux d'alerte évidents. Fiez-vous à votre jugement.",
        "risky_actions": [
            "Ne cliquez sur aucun lien dans ce message",
            "S'il prétend provenir d'une entreprise, allez directement sur leur site officiel",
            "Signalez ce message comme spam/hameçonnage",
        ],
        "risky_explanation": "Notre analyse a détecté plusieurs signaux d'alerte. Soyez prudent.",
    },
}


def build_fallback_result(heuristics: dict, redactions: list, language: str = "English") -> dict:
    t = FALLBACK_TRANSLATIONS.get(language, FALLBACK_TRANSLATIONS["English"])
    score = heuristics["score"]
    if score >= 6:
        level = "high_risk"
    elif score >= 3:
        level = "suspicious"
    else:
        level = "safe"

    if heuristics["findings"]:
        reasons = [f["detail"] for f in heuristics["findings"][:3]]
    else:
        reasons = [t["no_patterns"]]

    if level == "safe":
        actions = [t["safe_action"]]
        explanation = t["safe_explanation"]
    else:
        actions = t["risky_actions"]
        explanation = t["risky_explanation"]

    return {
        "risk_level": level,
        "confidence": None,
        "reasons": reasons,
        "actions": actions,
        "explanation": explanation,
        "redactions": redactions,
        "heuristic_findings": heuristics["findings"],
        "heuristic_score": heuristics["score"],
        "ai_available": False,
    }


# ============================================================
# REPORT GENERATION
# ============================================================
def generate_report(result: dict) -> str:
    risk_map = {"safe": "SAFE", "suspicious": "SUSPICIOUS", "high_risk": "HIGH RISK"}
    lines = [
        "=== CyberCoach Safety Report ===",
        f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"Risk Level: {risk_map.get(result['risk_level'], result['risk_level'])}",
    ]
    if result.get("confidence") is not None:
        lines.append(f"Confidence: {round(result['confidence'] * 100)}%")
    lines.append(f"\nSummary: {result['explanation']}")
    lines.append("\nKey Findings:")
    for i, r in enumerate(result["reasons"], 1):
        lines.append(f"  {i}. {r}")
    lines.append("\nRecommended Actions:")
    for i, a in enumerate(result["actions"], 1):
        lines.append(f"  {i}. {a}")
    if result.get("redactions"):
        lines.append(f"\n[Privacy Mode: {len(result['redactions'])} item(s) redacted before analysis]")
    lines.append("\n=== End of Report ===")
    return "\n".join(lines)


def generate_report_md(result: dict) -> str:
    risk_map = {"safe": "🟢 SAFE", "suspicious": "🟡 SUSPICIOUS", "high_risk": "🔴 HIGH RISK"}
    lines = [
        "# 🛡️ CyberCoach Safety Report",
        f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"**Risk Level:** {risk_map.get(result['risk_level'], result['risk_level'])}",
    ]
    if result.get("confidence") is not None:
        lines.append(f"**Confidence:** {round(result['confidence'] * 100)}%")
    lines.append(f"\n## Summary\n{result['explanation']}")
    lines.append("\n## Key Findings")
    for i, r in enumerate(result["reasons"], 1):
        lines.append(f"{i}. {r}")
    lines.append("\n## Recommended Actions")
    for i, a in enumerate(result["actions"], 1):
        lines.append(f"- [ ] {a}")
    if result.get("redactions"):
        lines.append(f"\n> 🔒 **Privacy Mode:** {len(result['redactions'])} item(s) redacted before analysis")
    lines.append("\n---\n*Generated by CyberCoach — AI-Powered Personal Cyber Safety*")
    return "\n".join(lines)


# ============================================================
# UI RENDERING HELPERS
# ============================================================
def _esc(text: str) -> str:
    """HTML-escape dynamic content to prevent broken markup."""
    return html_module.escape(str(text))


# Shared CSS for st.html() components (rendered in iframes, so need their own styles)
_COMPONENT_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Outfit:wght@300;400;500;600;700;800&display=swap');
body { margin: 0; background: transparent; }
.risk-badge { padding:1.5rem 2rem; border-radius:16px; border:1px solid; margin:0; display:flex; flex-direction:column; align-items:center; gap:0.9rem; font-family:'Outfit',sans-serif; text-align:center; }
.risk-safe { background:#f0fdf4; border-color:#bbf7d0; box-shadow:0 2px 12px rgba(34,197,94,0.10); }
.risk-suspicious { background:#fffbeb; border-color:#fde68a; box-shadow:0 2px 12px rgba(245,158,11,0.10); }
.risk-high_risk { background:#fef2f2; border-color:#fecaca; box-shadow:0 2px 12px rgba(239,68,68,0.10); }
.risk-main { display:flex; align-items:center; justify-content:center; gap:1rem; }
.risk-icon { font-size:2.5rem; width:60px; height:60px; display:flex; align-items:center; justify-content:center; border-radius:14px; background:rgba(0,0,0,0.03); flex-shrink:0; }
.risk-label { font-family:'Outfit',sans-serif; font-size:1.5rem; font-weight:800; letter-spacing:0.05em; }
.risk-safe .risk-label { color:#16a34a; }
.risk-suspicious .risk-label { color:#d97706; }
.risk-high_risk .risk-label { color:#dc2626; }
.confidence-text { font-family:'JetBrains Mono',monospace; font-size:0.8rem; color:#64748b; margin-top:0.15rem; }
.info-card { background:#ffffff; border:1px solid #e2e8f0; border-radius:12px; padding:1.5rem; margin:0; box-shadow:0 1px 3px rgba(0,0,0,0.04); }
.card-title { font-family:'Outfit',sans-serif; font-size:1rem; font-weight:700; color:#0f172a; margin-bottom:1rem; }
.summary-text { font-size:1rem; line-height:1.65; color:#334155; font-family:'Outfit',sans-serif; }
.reason-item { display:flex; align-items:flex-start; gap:0.75rem; margin-bottom:0.75rem; }
.reason-num { width:28px; height:28px; display:flex; align-items:center; justify-content:center; border-radius:8px; font-size:0.8rem; font-weight:700; font-family:'JetBrains Mono',monospace; flex-shrink:0; }
.reason-num-safe { background:#dcfce7; color:#16a34a; }
.reason-num-suspicious { background:#fef3c7; color:#d97706; }
.reason-num-high_risk { background:#fee2e2; color:#dc2626; }
.reason-text { font-size:0.9rem; line-height:1.5; color:#334155; padding-top:3px; font-family:'Outfit',sans-serif; }
.action-item { display:flex; align-items:flex-start; gap:0.5rem; padding:0.75rem 1rem; border-radius:8px; margin-bottom:0.4rem; background:#f8fafc; transition: transform 0.2s ease, background 0.2s ease, box-shadow 0.2s ease; cursor:pointer; transform-origin:left center; }
.action-item:hover { transform:scale(1.03); background:#eef2ff; box-shadow:0 2px 8px rgba(0,0,0,0.06); }
.action-check { color:#1e6b45; flex-shrink:0; margin-top:2px; }
.action-text { font-size:0.9rem; color:#334155; line-height:1.5; font-family:'Outfit',sans-serif; }
.tech-item { display:flex; align-items:flex-start; gap:0.5rem; margin-bottom:0.6rem; font-family:'JetBrains Mono',monospace; font-size:0.8rem; }
.severity-dot { width:8px; height:8px; border-radius:50%; flex-shrink:0; margin-top:6px; }
.sev-high { background:#dc2626; }
.sev-medium { background:#d97706; }
.sev-low { background:#16a34a; }
.tech-type { color:#64748b; text-transform:uppercase; font-size:0.7rem; font-weight:600; min-width:100px; }
.tech-detail { color:#475569; }
.tip-card { background:#fffbeb; border:1px solid #fde68a; border-radius:12px; padding:1.5rem; margin:0; }
.tip-title { font-family:'Outfit',sans-serif; font-weight:700; color:#92400e; font-size:0.95rem; margin-bottom:0.5rem; }
.tip-text { font-size:0.9rem; line-height:1.6; color:#78716c; font-family:'Outfit',sans-serif; }
.tab-example-card { background:#f0fdf4; border:1px solid #bbf7d0; border-radius:12px; padding:1rem 1.1rem; margin:0 0 1rem; }
.tab-example-title { font-family:'Outfit',sans-serif; font-weight:700; color:#0f172a; font-size:0.95rem; margin-bottom:0.8rem; }
.tab-example-item { display:flex; align-items:flex-start; gap:0.6rem; margin-bottom:0.55rem; color:#334155; font-size:0.9rem; line-height:1.55; font-family:'Outfit',sans-serif; }
.tab-example-item:last-child { margin-bottom:0; }
.tab-example-bullet { color:#1e6b45; font-family:'JetBrains Mono',monospace; font-weight:700; margin-top:0.02rem; }
.tab-example-note { margin-top:0.8rem; padding-top:0.8rem; border-top:1px solid #e2e8f0; color:#15803d; font-size:0.78rem; line-height:1.55; font-family:'JetBrains Mono',monospace; }
.privacy-badge { padding:0.75rem 1rem; background:#f0fdf4; border:1px solid #bbf7d0; border-radius:10px; font-size:0.8rem; color:#15803d; font-family:'JetBrains Mono',monospace; }
@keyframes privacy-secure-sweep {
    0% { transform: translateX(-120%); opacity: 0; }
    12% { opacity: 0.22; }
    50% { opacity: 0.88; }
    88% { opacity: 0.22; }
    100% { transform: translateX(320%); opacity: 0; }
}
@keyframes privacy-arm-flash {
    0% { opacity:0; transform:translateY(-8px) scale(0.985); max-height:0; margin-top:0; padding-top:0; padding-bottom:0; border-color:rgba(134,239,172,0); }
    15% { opacity:1; transform:translateY(0) scale(1); max-height:96px; margin-top:0.5rem; padding-top:0.85rem; padding-bottom:0.85rem; border-color:#86efac; }
    84% { opacity:1; transform:translateY(0) scale(1); max-height:96px; margin-top:0.5rem; padding-top:0.85rem; padding-bottom:0.85rem; border-color:#86efac; }
    100% { opacity:0; transform:translateY(-6px) scale(0.99); max-height:0; margin-top:0; padding-top:0; padding-bottom:0; border-color:rgba(134,239,172,0); }
}
.privacy-arm-panel { position:relative; overflow:hidden; display:flex; align-items:center; gap:0.85rem; padding:0 1rem; background:linear-gradient(180deg,#f6fff8 0%, #ecfdf3 100%); border:1px solid #86efac; border-radius:14px; box-shadow:0 8px 24px rgba(22,163,74,0.10); margin:0; max-height:0; opacity:0; animation:privacy-arm-flash 3s cubic-bezier(0.22, 1, 0.36, 1) forwards; }
.privacy-arm-panel::before { content:""; position:absolute; inset:-18% auto -18% 0; width:26%; background:linear-gradient(90deg, transparent 0%, rgba(34,197,94,0.05) 18%, rgba(34,197,94,0.45) 50%, rgba(34,197,94,0.05) 82%, transparent 100%); filter:blur(10px); transform:translateX(-120%); animation:privacy-secure-sweep 2.2s linear infinite; }
.privacy-arm-icon { position:relative; z-index:1; width:42px; height:42px; border-radius:12px; display:flex; align-items:center; justify-content:center; background:rgba(22,163,74,0.12); color:#15803d; font-size:1.3rem; font-weight:800; box-shadow:inset 0 0 0 1px rgba(22,163,74,0.12); }
.privacy-arm-copy { position:relative; z-index:1; min-width:0; }
.privacy-arm-title { font-family:'Outfit',sans-serif; font-size:0.95rem; font-weight:800; letter-spacing:0.08em; color:#15803d; margin-bottom:0.1rem; }
.privacy-arm-text { font-family:'JetBrains Mono',monospace; font-size:0.74rem; line-height:1.5; color:#166534; }
.uncertainty-banner { padding:1rem 1.25rem; background:#fffbeb; border:1px solid #fde68a; border-radius:12px; margin:0; font-family:'Outfit',sans-serif; }
.uncertainty-title { font-weight:700; color:#d97706; font-size:0.95rem; margin-bottom:0.4rem; }
.uncertainty-text { font-size:0.85rem; line-height:1.5; color:#78716c; }
.trust-banner { padding:0.6rem 1rem; background:#f0fdf4; border:1px solid #bbf7d0; border-radius:8px; font-size:0.75rem; color:#15803d; font-family:'JetBrains Mono',monospace; text-align:center; }

/* Result reveal animations */
@keyframes result-stamp {
    0% { opacity:0; transform:scale(1.3); filter:blur(4px); }
    50% { opacity:1; transform:scale(0.95); filter:blur(0); }
    70% { transform:scale(1.03); }
    100% { opacity:1; transform:scale(1); filter:blur(0); }
}
@keyframes result-slide-up {
    0% { opacity:0; transform:translateY(30px); }
    100% { opacity:1; transform:translateY(0); }
}
.anim-stamp { animation: result-stamp 0.6s cubic-bezier(0.34, 1.56, 0.64, 1) forwards; }
.anim-reveal-1 { opacity:0; animation: result-slide-up 0.5s ease-out 0.3s forwards; }
.anim-reveal-2 { opacity:0; animation: result-slide-up 0.5s ease-out 0.5s forwards; }
.anim-reveal-3 { opacity:0; animation: result-slide-up 0.5s ease-out 0.7s forwards; }
.anim-reveal-4 { opacity:0; animation: result-slide-up 0.5s ease-out 0.9s forwards; }
.anim-reveal-5 { opacity:0; animation: result-slide-up 0.5s ease-out 1.1s forwards; }
.anim-reveal-6 { opacity:0; animation: result-slide-up 0.5s ease-out 1.3s forwards; }

/* High risk glowing red pulse */
@keyframes danger-glow {
    0%, 100% { box-shadow: 0 0 8px rgba(239,68,68,0.3), 0 0 20px rgba(239,68,68,0.15); }
    50% { box-shadow: 0 0 16px rgba(239,68,68,0.6), 0 0 40px rgba(239,68,68,0.3), 0 0 60px rgba(239,68,68,0.1); }
}
@keyframes danger-border-pulse {
    0%, 100% { border-color: rgba(239,68,68,0.4); }
    50% { border-color: rgba(239,68,68,0.8); }
}
.risk-badge.risk-high_risk.danger-pulse {
    animation: danger-glow 1.5s ease-in-out infinite, danger-border-pulse 1.5s ease-in-out infinite;
}
.anim-stamp.danger-stamp {
    animation: result-stamp 0.6s cubic-bezier(0.34, 1.56, 0.64, 1) forwards;
}
.anim-stamp.danger-stamp .risk-badge {
    animation: danger-glow 1.5s ease-in-out 0.6s infinite, danger-border-pulse 1.5s ease-in-out 0.6s infinite;
}

/* Danger arrow pointing down to actions */
@keyframes arrow-bounce {
    0%, 100% { transform: translateY(0); }
    50% { transform: translateY(8px); }
}
@keyframes arrow-fade-in {
    0% { opacity:0; }
    100% { opacity:1; }
}
.danger-arrow {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 0.15rem;
    opacity: 0;
    animation: arrow-fade-in 0.4s ease-out 0.8s forwards, arrow-bounce 1s ease-in-out 0.8s infinite;
}
.danger-arrow-text {
    font-family: 'Outfit', sans-serif;
    font-size: 0.8rem;
    font-weight: 700;
    color: #ef4444;
    letter-spacing: 0.08em;
    text-transform: uppercase;
}
.danger-arrow-icon {
    font-size: 1.4rem;
    color: #ef4444;
    line-height: 1;
}

/* Siren flash animation */
@keyframes siren-flash {
    0%, 100% { color: #ef4444; text-shadow: 0 0 6px rgba(239,68,68,0.4); }
    25% { color: #f97316; text-shadow: 0 0 10px rgba(249,115,22,0.5); }
    50% { color: #ef4444; text-shadow: 0 0 14px rgba(239,68,68,0.6); }
    75% { color: #fbbf24; text-shadow: 0 0 10px rgba(251,191,36,0.5); }
}
.siren-icon {
    display: inline-block;
    animation: siren-flash 1s linear infinite;
}
</style>
"""


def render_risk_badge(result: dict):
    level = result["risk_level"]
    icons = {"safe": "✓", "suspicious": "⚠", "high_risk": "✕"}
    labels = {"safe": "SAFE", "suspicious": "SUSPICIOUS", "high_risk": "HIGH RISK"}

    confidence_html = ""
    if result.get("confidence") is not None:
        confidence_html = f'<div class="confidence-text">{round(result["confidence"] * 100)}% confidence</div>'

    ai_badge = ""
    if not result.get("ai_available", True):
        ai_badge = '<span style="padding:4px 10px;background:rgba(245,158,11,0.1);color:#f59e0b;font-size:0.7rem;border-radius:6px;font-family:JetBrains Mono,monospace;">Heuristic only</span>'

    st.html(f"""{_COMPONENT_CSS}
    <div class="anim-stamp">
        <div class="risk-badge risk-{level}">
            <div class="risk-main">
                <div class="risk-icon">{icons[level]}</div>
                <div>
                    <div class="risk-label">{labels[level]}</div>
                    {confidence_html}
                </div>
            </div>
            {ai_badge}
        </div>
    </div>
    """)


def render_summary(result: dict):
    st.html(f"""{_COMPONENT_CSS}
    <div class="anim-reveal-1">
        <div class="info-card">
            <div class="summary-text">{_esc(result['explanation'])}</div>
        </div>
    </div>
    """)


def render_reasons(result: dict):
    level = result["risk_level"]
    items_html = ""
    for i, reason in enumerate(result["reasons"], 1):
        items_html += f"""
        <div class="reason-item">
            <div class="reason-num reason-num-{level}">{i}</div>
            <div class="reason-text">{_esc(reason)}</div>
        </div>"""

    st.html(f"""{_COMPONENT_CSS}
    <div class="anim-reveal-2">
        <div class="info-card">
            <div class="card-title">🔍 Key Findings</div>
            {items_html}
        </div>
    </div>
    """)


def render_actions(result: dict):
    items_html = ""
    for action in result["actions"]:
        items_html += f"""
        <div class="action-item">
            <div class="action-check">☐</div>
            <div class="action-text">{_esc(action)}</div>
        </div>"""

    st.html(f"""{_COMPONENT_CSS}
    <div class="anim-reveal-3">
        <div class="info-card">
            <div class="card-title">✅ What To Do Next</div>
            {items_html}
        </div>
    </div>
    """)


def render_tech_details(findings: list):
    if not findings:
        return
    items_html = ""
    for f in findings:
        sev_class = f"sev-{f['severity']}"
        items_html += f"""
        <div class="tech-item">
            <div class="severity-dot {sev_class}"></div>
            <div class="tech-type">{_esc(f['type'].replace('_', ' '))}</div>
            <div class="tech-detail">{_esc(f['detail'])}</div>
        </div>"""

    st.html(f"""{_COMPONENT_CSS}
    <div class="anim-reveal-4">
        <div class="info-card" style="border-color:#e2e8f0;">
            <div class="card-title">⚙️ Technical Details</div>
            {items_html}
        </div>
    </div>
    """)


def render_score_breakdown(findings: list, total_score: int):
    """Visual breakdown of how the heuristic risk score was calculated."""
    if not findings:
        return

    max_score = 15
    pct = min(total_score / max_score * 100, 100)
    if total_score >= 6:
        bar_color = "#ef4444"
    elif total_score >= 3:
        bar_color = "#f59e0b"
    else:
        bar_color = "#22c55e"

    rows_html = ""
    for f in findings:
        pts = 3 if f["severity"] == "high" else 2 if f["severity"] == "medium" else 1
        sev_color = "#ef4444" if f["severity"] == "high" else "#f59e0b" if f["severity"] == "medium" else "#22c55e"
        label = f["type"].replace("_", " ").title()
        rows_html += f"""
        <div style="display:flex;align-items:center;justify-content:space-between;padding:0.4rem 0;border-bottom:1px solid #e2e8f0;">
            <span style="color:#475569;font-size:0.8rem;">{_esc(label)}</span>
            <span style="color:{sev_color};font-weight:700;font-size:0.85rem;font-family:'JetBrains Mono',monospace;">+{pts} pts</span>
        </div>"""

    st.html(f"""{_COMPONENT_CSS}
    <div class="info-card" style="border-color:#293548;">
        <div class="card-title">📊 Risk Score Breakdown</div>
        <div style="margin-bottom:1rem;">
            <div style="display:flex;justify-content:space-between;margin-bottom:0.4rem;">
                <span style="font-family:'JetBrains Mono',monospace;font-size:0.85rem;color:#0f172a;font-weight:700;">{total_score} / {max_score}</span>
                <span style="font-size:0.75rem;color:#64748b;">{'HIGH RISK' if total_score >= 6 else 'SUSPICIOUS' if total_score >= 3 else 'LOW RISK'}</span>
            </div>
            <div style="width:100%;height:8px;background:#e2e8f0;border-radius:4px;overflow:hidden;">
                <div style="width:{pct}%;height:100%;background:{bar_color};border-radius:4px;transition:width 0.3s;"></div>
            </div>
        </div>
        {rows_html}
    </div>
    """)


def render_tip(tip: dict):
    st.html(f"""{_COMPONENT_CSS}
    <div class="anim-reveal-6">
        <div class="tip-card">
            <div class="tip-title">💡 Quick Tip: {_esc(tip['title'])}</div>
            <div class="tip-text">{_esc(tip['tip'])}</div>
        </div>
    </div>
    """)


def render_uncertainty_banner(confidence: float):
    """Show a banner when confidence is borderline (50-75%)."""
    if confidence is None or confidence > 0.75 or confidence < 0.3:
        return
    st.html(f"""{_COMPONENT_CSS}
    <div class="anim-reveal-1">
        <div class="uncertainty-banner">
            <div class="uncertainty-title">⚠️ I'm not fully certain about this one</div>
            <div class="uncertainty-text">
                My confidence is {round(confidence * 100)}%. To verify safely: go directly to the company's official website (don't click links in the message), call them using a number from their real website, or ask your IT department to check.
            </div>
        </div>
    </div>
    """)


def render_privacy_arm_effect():
    st.html(f"""{_COMPONENT_CSS}
    <div class="privacy-arm-panel">
        <div class="privacy-arm-icon">🔒</div>
        <div class="privacy-arm-copy">
            <div class="privacy-arm-title">SECURE MODE ACTIVE</div>
            <div class="privacy-arm-text">PII scrub armed. Names, emails, phones, cards, and IDs are masked before AI analysis.</div>
        </div>
    </div>
    """)


def render_consensus(claude_result: dict | None, gpt_result: dict | None):
    """Show a proof-style dual-model validation panel comparing Claude and GPT verdicts."""
    if not claude_result and not gpt_result:
        return

    risk_colors = {"safe": "#22c55e", "suspicious": "#f59e0b", "high_risk": "#ef4444"}
    risk_labels = {"safe": "Safe", "suspicious": "Suspicious", "high_risk": "High Risk"}
    risk_icons = {"safe": "✓", "suspicious": "⚠", "high_risk": "✕"}
    model_colors = {"Claude": "#15803d", "GPT-5.3": "#a16207"}

    def _model_pill(name: str, result: dict | None) -> str:
        if not result:
            return f'<span style="padding:6px 14px;border-radius:8px;background:rgba(100,116,139,0.15);color:#64748b;font-size:0.85rem;font-family:Outfit,sans-serif;">{name}: unavailable</span>'
        level = result["risk_level"]
        color = risk_colors.get(level, "#64748b")
        label = risk_labels.get(level, level)
        icon = risk_icons.get(level, "?")
        conf = f" ({round(result['confidence'] * 100)}%)" if result.get("confidence") is not None else ""
        return f'<span style="padding:6px 14px;border-radius:8px;background:rgba({_hex_to_rgb(color)},0.12);border:1px solid rgba({_hex_to_rgb(color)},0.3);color:{color};font-size:0.85rem;font-weight:600;font-family:Outfit,sans-serif;">{icon} {name}: {label}{conf}</span>'

    def _model_card(name: str, result: dict | None) -> str:
        accent = model_colors.get(name, "#475569")
        if not result:
            return f"""
            <div style="flex:1 1 280px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:1rem 1.1rem;">
                <div style="font-size:0.95rem;font-weight:700;color:{accent};margin-bottom:0.5rem;font-family:Outfit,sans-serif;">{_esc(name)}</div>
                <div style="font-size:0.88rem;line-height:1.55;color:#64748b;font-family:Outfit,sans-serif;">This model was unavailable for this scan.</div>
            </div>
            """

        level = result["risk_level"]
        label = risk_labels.get(level, level)
        icon = risk_icons.get(level, "?")
        badge_color = risk_colors.get(level, "#64748b")
        confidence = ""
        if result.get("confidence") is not None:
            confidence = f"{round(result['confidence'] * 100)}% confidence"

        reasons = result.get("reasons") or []
        reasons_html = "".join(
            f'<div style="font-size:0.82rem;line-height:1.5;color:#475569;font-family:Outfit,sans-serif;margin-top:0.35rem;">• {_esc(reason)}</div>'
            for reason in reasons[:2]
        )

        return f"""
        <div style="flex:1 1 280px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:1rem 1.1rem;">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;margin-bottom:0.55rem;">
                <div style="font-size:0.95rem;font-weight:700;color:{accent};font-family:Outfit,sans-serif;">{_esc(name)}</div>
                <div style="padding:4px 10px;border-radius:999px;background:rgba({_hex_to_rgb(badge_color)},0.12);border:1px solid rgba({_hex_to_rgb(badge_color)},0.28);color:{badge_color};font-size:0.78rem;font-weight:700;font-family:Outfit,sans-serif;white-space:nowrap;">{icon} {_esc(label)}</div>
            </div>
            <div style="font-size:0.9rem;line-height:1.6;color:#1e293b;font-family:Outfit,sans-serif;">{_esc(result.get('explanation', ''))}</div>
            <div style="margin-top:0.7rem;padding-top:0.7rem;border-top:1px solid #e2e8f0;">
                <div style="font-size:0.75rem;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:#64748b;font-family:JetBrains Mono,monospace;">Validation Notes {f'· {_esc(confidence)}' if confidence else ''}</div>
                {reasons_html}
            </div>
        </div>
        """

    # Consensus logic
    if claude_result and gpt_result:
        if claude_result["risk_level"] == gpt_result["risk_level"]:
            level = claude_result["risk_level"]
            color = risk_colors.get(level, "#3b82f6")
            consensus_html = f'<div style="font-size:1.05rem;font-weight:800;color:{color};margin-bottom:0.35rem;font-family:Outfit,sans-serif;">✅ Dual-model validation: {risk_labels[level].upper()}</div>'
            support_html = f'<div style="font-size:0.92rem;line-height:1.55;color:#334155;margin-bottom:0.9rem;font-family:Outfit,sans-serif;">Claude and GPT-5.3 independently reviewed this message and both marked it as {_esc(risk_labels[level].upper())}. Their reasoning is shown below so you can see how both models validated the result.</div>'
        else:
            consensus_html = '<div style="font-size:1.05rem;font-weight:800;color:#f59e0b;margin-bottom:0.35rem;font-family:Outfit,sans-serif;">⚠️ Models disagree</div>'
            support_html = '<div style="font-size:0.92rem;line-height:1.55;color:#334155;margin-bottom:0.9rem;font-family:Outfit,sans-serif;">Claude and GPT-5.3 both reviewed this message, but they reached different risk levels. Compare their notes below and lean on the more cautious result.</div>'
    elif claude_result:
        consensus_html = '<div style="font-size:1rem;font-weight:700;color:#15803d;margin-bottom:0.35rem;font-family:Outfit,sans-serif;">Claude validation available</div>'
        support_html = '<div style="font-size:0.9rem;line-height:1.55;color:#334155;margin-bottom:0.9rem;font-family:Outfit,sans-serif;">GPT-5.3 was unavailable for this scan, so only Claude validation is shown below.</div>'
    else:
        consensus_html = '<div style="font-size:1rem;font-weight:700;color:#a16207;margin-bottom:0.35rem;font-family:Outfit,sans-serif;">GPT-5.3 validation available</div>'
        support_html = '<div style="font-size:0.9rem;line-height:1.55;color:#334155;margin-bottom:0.9rem;font-family:Outfit,sans-serif;">Claude was unavailable for this scan, so only GPT-5.3 validation is shown below.</div>'

    pills = f'{_model_pill("Claude", claude_result)} &nbsp; {_model_pill("GPT-5.3", gpt_result)}'
    model_cards = f'{_model_card("Claude", claude_result)}{_model_card("GPT-5.3", gpt_result)}'

    st.html(f"""{_COMPONENT_CSS}
    <div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:1.25rem 1.5rem;margin:0.75rem 0;box-shadow:0 1px 3px rgba(0,0,0,0.04);">
        <div style="text-align:center;">
            {consensus_html}
            {support_html}
        </div>
        <div style="display:flex;gap:0.75rem;flex-wrap:wrap;align-items:center;justify-content:center;">
            {pills}
        </div>
        <div style="display:flex;gap:0.9rem;flex-wrap:wrap;margin-top:1rem;">
            {model_cards}
        </div>
    </div>
    """)


def _hex_to_rgb(hex_color: str) -> str:
    """Convert '#22c55e' to '34,197,94' for use in rgba()."""
    h = hex_color.lstrip("#")
    return f"{int(h[0:2], 16)},{int(h[2:4], 16)},{int(h[4:6], 16)}"


# ============================================================
# HTML BUILDER HELPERS (return strings, don't call st.html)
# ============================================================
def _build_risk_badge_html(result: dict) -> str:
    level = result["risk_level"]
    icons = {"safe": "✓", "suspicious": "⚠", "high_risk": "✕"}
    labels = {"safe": "SAFE", "suspicious": "SUSPICIOUS", "high_risk": "HIGH RISK"}
    confidence_html = ""
    if result.get("confidence") is not None:
        confidence_html = f'<div class="confidence-text">{round(result["confidence"] * 100)}% confidence</div>'
    ai_badge = ""
    if not result.get("ai_available", True):
        ai_badge = '<span style="padding:4px 10px;background:rgba(245,158,11,0.1);color:#f59e0b;font-size:0.7rem;border-radius:6px;font-family:JetBrains Mono,monospace;">Heuristic only</span>'
    danger_class = " danger-stamp" if level == "high_risk" else ""
    return f"""
    <div class="anim-stamp{danger_class}">
        <div class="risk-badge risk-{level}">
            <div class="risk-main">
                <div class="risk-icon">{icons[level]}</div>
                <div>
                    <div class="risk-label">{labels[level]}</div>
                    {confidence_html}
                </div>
            </div>
            {ai_badge}
        </div>
    </div>"""


def _build_summary_html(result: dict) -> str:
    return f"""
    <div class="anim-reveal-1">
        <div class="info-card">
            <div class="summary-text">{_esc(result['explanation'])}</div>
        </div>
    </div>"""


def _build_reasons_html(result: dict) -> str:
    level = result["risk_level"]
    items_html = ""
    for i, reason in enumerate(result["reasons"], 1):
        items_html += f"""
        <div class="reason-item">
            <div class="reason-num reason-num-{level}">{i}</div>
            <div class="reason-text">{_esc(reason)}</div>
        </div>"""
    return f"""
    <div class="anim-reveal-2">
        <div class="info-card">
            <div class="card-title">🔍 Key Findings</div>
            {items_html}
        </div>
    </div>"""


def _build_actions_html(result: dict) -> str:
    level = result["risk_level"]
    items_html = ""
    for action in result["actions"]:
        items_html += f"""
        <div class="action-item">
            <div class="action-check">☐</div>
            <div class="action-text">{_esc(action)}</div>
        </div>"""

    arrow_html = ""
    if level == "high_risk":
        arrow_html = """
        <div class="danger-arrow">
            <div class="danger-arrow-text">Take action now</div>
            <div class="danger-arrow-icon">⬇</div>
        </div>"""

    return f"""
    {arrow_html}
    <div class="anim-reveal-3">
        <div class="info-card"{' style="border-color:rgba(239,68,68,0.3);"' if level == 'high_risk' else ''}>
            <div class="card-title">{'<span class="siren-icon">🚨</span>' if level == 'high_risk' else '✅'} What To Do Next {'<span class="siren-icon">🚨</span>' if level == 'high_risk' else ''}</div>
            {items_html}
        </div>
    </div>"""


def _build_tech_details_html(findings: list) -> str:
    if not findings:
        return ""
    items_html = ""
    for f in findings:
        sev_class = f"sev-{f['severity']}"
        items_html += f"""
        <div class="tech-item">
            <div class="severity-dot {sev_class}"></div>
            <div class="tech-type">{_esc(f['type'].replace('_', ' '))}</div>
            <div class="tech-detail">{_esc(f['detail'])}</div>
        </div>"""
    return f"""
    <div class="anim-reveal-4">
        <div class="info-card" style="border-color:#e2e8f0;">
            <div class="card-title">⚙️ Technical Details</div>
            {items_html}
        </div>
    </div>"""


def _build_uncertainty_html(confidence) -> str:
    if confidence is None or confidence > 0.75 or confidence < 0.3:
        return ""
    return f"""
    <div class="anim-reveal-1">
        <div class="uncertainty-banner">
            <div class="uncertainty-title">⚠️ I'm not fully certain about this one</div>
            <div class="uncertainty-text">
                My confidence is {round(confidence * 100)}%. To verify safely: go directly to the company's official website (don't click links in the message), call them using a number from their real website, or ask your IT department to check.
            </div>
        </div>
    </div>"""


def _build_tip_html(tip: dict) -> str:
    return f"""
    <div class="anim-reveal-6">
        <div class="tip-card">
            <div class="tip-title">💡 Quick Tip: {_esc(tip['title'])}</div>
            <div class="tip-text">{_esc(tip['tip'])}</div>
        </div>
    </div>"""


def _build_consensus_html(claude_result: dict | None, gpt_result: dict | None) -> str:
    if not claude_result and not gpt_result:
        return ""

    risk_colors = {"safe": "#22c55e", "suspicious": "#f59e0b", "high_risk": "#ef4444"}
    risk_labels = {"safe": "Safe", "suspicious": "Suspicious", "high_risk": "High Risk"}
    risk_icons = {"safe": "✓", "suspicious": "⚠", "high_risk": "✕"}
    model_colors = {"Claude": "#15803d", "GPT-5.3": "#a16207"}

    def _pill(name, result):
        if not result:
            return f'<span style="padding:6px 14px;border-radius:8px;background:rgba(100,116,139,0.15);color:#64748b;font-size:0.85rem;font-family:Outfit,sans-serif;">{name}: unavailable</span>'
        level = result["risk_level"]
        color = risk_colors.get(level, "#64748b")
        label = risk_labels.get(level, level)
        icon = risk_icons.get(level, "?")
        conf = f" ({round(result['confidence'] * 100)}%)" if result.get("confidence") is not None else ""
        return f'<span style="padding:6px 14px;border-radius:8px;background:rgba({_hex_to_rgb(color)},0.12);border:1px solid rgba({_hex_to_rgb(color)},0.3);color:{color};font-size:0.85rem;font-weight:600;font-family:Outfit,sans-serif;">{icon} {name}: {label}{conf}</span>'

    def _card(name, result):
        accent = model_colors.get(name, "#475569")
        if not result:
            return f'<div style="flex:1 1 280px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:1rem 1.1rem;"><div style="font-size:0.95rem;font-weight:700;color:{accent};margin-bottom:0.5rem;font-family:Outfit,sans-serif;">{_esc(name)}</div><div style="font-size:0.88rem;line-height:1.55;color:#64748b;font-family:Outfit,sans-serif;">This model was unavailable for this scan.</div></div>'
        level = result["risk_level"]
        label = risk_labels.get(level, level)
        icon = risk_icons.get(level, "?")
        badge_color = risk_colors.get(level, "#64748b")
        confidence = f"{round(result['confidence'] * 100)}% confidence" if result.get("confidence") is not None else ""
        reasons = result.get("reasons") or []
        reasons_html = "".join(f'<div style="font-size:0.82rem;line-height:1.5;color:#475569;font-family:Outfit,sans-serif;margin-top:0.35rem;">• {_esc(r)}</div>' for r in reasons[:2])
        return f"""
        <div style="flex:1 1 280px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:1rem 1.1rem;">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;margin-bottom:0.55rem;">
                <div style="font-size:0.95rem;font-weight:700;color:{accent};font-family:Outfit,sans-serif;">{_esc(name)}</div>
                <div style="padding:4px 10px;border-radius:999px;background:rgba({_hex_to_rgb(badge_color)},0.12);border:1px solid rgba({_hex_to_rgb(badge_color)},0.28);color:{badge_color};font-size:0.78rem;font-weight:700;font-family:Outfit,sans-serif;white-space:nowrap;">{icon} {_esc(label)}</div>
            </div>
            <div style="font-size:0.9rem;line-height:1.6;color:#1e293b;font-family:Outfit,sans-serif;">{_esc(result.get('explanation', ''))}</div>
            <div style="margin-top:0.7rem;padding-top:0.7rem;border-top:1px solid #e2e8f0;">
                <div style="font-size:0.75rem;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:#64748b;font-family:JetBrains Mono,monospace;">Validation Notes {f'· {_esc(confidence)}' if confidence else ''}</div>
                {reasons_html}
            </div>
        </div>"""

    if claude_result and gpt_result:
        if claude_result["risk_level"] == gpt_result["risk_level"]:
            level = claude_result["risk_level"]
            color = risk_colors.get(level, "#3b82f6")
            consensus_html = f'<div style="font-size:1.05rem;font-weight:800;color:{color};margin-bottom:0.35rem;font-family:Outfit,sans-serif;">✅ Dual-model validation: {risk_labels[level].upper()}</div>'
            support_html = f'<div style="font-size:0.92rem;line-height:1.55;color:#334155;margin-bottom:0.9rem;font-family:Outfit,sans-serif;">Claude and GPT-5.3 independently reviewed this message and both marked it as {_esc(risk_labels[level].upper())}.</div>'
        else:
            consensus_html = '<div style="font-size:1.05rem;font-weight:800;color:#f59e0b;margin-bottom:0.35rem;font-family:Outfit,sans-serif;">⚠️ Models disagree</div>'
            support_html = '<div style="font-size:0.92rem;line-height:1.55;color:#334155;margin-bottom:0.9rem;font-family:Outfit,sans-serif;">Claude and GPT-5.3 reached different risk levels. Lean on the more cautious result.</div>'
    elif claude_result:
        consensus_html = '<div style="font-size:1rem;font-weight:700;color:#15803d;margin-bottom:0.35rem;font-family:Outfit,sans-serif;">Claude validation available</div>'
        support_html = '<div style="font-size:0.9rem;line-height:1.55;color:#334155;margin-bottom:0.9rem;font-family:Outfit,sans-serif;">GPT-5.3 was unavailable for this scan.</div>'
    else:
        consensus_html = '<div style="font-size:1rem;font-weight:700;color:#a16207;margin-bottom:0.35rem;font-family:Outfit,sans-serif;">GPT-5.3 validation available</div>'
        support_html = '<div style="font-size:0.9rem;line-height:1.55;color:#334155;margin-bottom:0.9rem;font-family:Outfit,sans-serif;">Claude was unavailable for this scan.</div>'

    pills = f'{_pill("Claude", claude_result)} &nbsp; {_pill("GPT-5.3", gpt_result)}'
    model_cards = f'{_card("Claude", claude_result)}{_card("GPT-5.3", gpt_result)}'

    return f"""
    <div class="anim-reveal-2">
        <div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:1.25rem 1.5rem;box-shadow:0 1px 3px rgba(0,0,0,0.04);">
            <div style="text-align:center;">{consensus_html}{support_html}</div>
            <div style="display:flex;gap:0.75rem;flex-wrap:wrap;align-items:center;justify-content:center;">{pills}</div>
            <div style="display:flex;gap:0.9rem;flex-wrap:wrap;margin-top:1rem;">{model_cards}</div>
        </div>
    </div>"""


def render_tab_examples(title: str, items: list[str], note: str | None = None):
    items_html = "".join(
        f"""
        <div class="tab-example-item">
            <span class="tab-example-bullet">▸</span>
            <span>{_esc(item)}</span>
        </div>
        """
        for item in items
    )
    note_html = f'<div class="tab-example-note">{_esc(note)}</div>' if note else ""
    st.html(f"""{_COMPONENT_CSS}
    <div class="tab-example-card">
        <div class="tab-example-title">💡 {_esc(title)}</div>
        {items_html}
        {note_html}
    </div>
    """)


def render_analysis_progress(placeholder, active_step: str, completed_steps: set[str] | None = None):
    completed_steps = completed_steps or set()
    steps = [
        ("extract", "Capture / OCR"),
        ("privacy", "Privacy scrub"),
        ("heuristics", "Pattern checks"),
        ("llm", "AI analysis"),
        ("report", "Assembling report"),
    ]
    rows = []
    for key, label in steps:
        if key in completed_steps:
            row_class = "cyber-progress-line done"
            icon = "✓"
        elif key == active_step:
            row_class = "cyber-progress-line active"
            icon = "▶"
        else:
            row_class = "cyber-progress-line"
            icon = "•"
        rows.append(
            f'<div class="{row_class}"><span class="cyber-progress-icon">{icon}</span><span>{label}</span></div>'
        )

    placeholder.markdown(
        f"""
        <div class="cyber-progress-panel">
            {''.join(rows)}
        </div>
        """,
        unsafe_allow_html=True,
    )


def clear_main_input():
    st.session_state["input_text"] = ""


# ============================================================
# MAIN APP
# ============================================================
def main():
    # Load logo
    _logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.png")
    _logo_b64 = ""
    if os.path.exists(_logo_path):
        with open(_logo_path, "rb") as _f:
            _logo_b64 = base64.standard_b64encode(_f.read()).decode("utf-8")

    # Intro overlay — zoomed title + galloping horses (plays once on load)
    st.markdown("""
    <div class="intro-overlay">
        <div class="intro-title">🛡️ CyberCoach</div>
    </div>
    <div class="intro-horse">🐴</div>
    <div class="intro-horse intro-horse-third">🐴</div>
    <div class="intro-horse-gold" data-bronco-trigger="true">🐴</div>
    """, unsafe_allow_html=True)

    # JS to hide content during intro, then reveal in staged groups + fireworks
    import streamlit.components.v1 as components
    components.html("""
    <script>
    (function() {
        var doc = window.parent.document;

        // === FIREWORKS ===
        var fwContainer = doc.createElement('div');
        fwContainer.style.cssText = 'position:fixed;inset:0;z-index:100001;pointer-events:none;overflow:hidden;';
        doc.body.appendChild(fwContainer);
        var fwColors = ['#1e6b45','#d4af37','#ef4444','#3b82f6','#f59e0b','#22c55e','#8b5cf6','#ec4899'];
        function fwBurst(x, y, delay) {
            setTimeout(function() {
                for (var i = 0; i < 20; i++) {
                    var p = doc.createElement('div');
                    var angle = (i / 20) * Math.PI * 2;
                    var dist = 50 + Math.random() * 100;
                    var dx = Math.cos(angle) * dist;
                    var dy = Math.sin(angle) * dist;
                    var c = fwColors[Math.floor(Math.random() * fwColors.length)];
                    var size = 3 + Math.random() * 5;
                    p.style.cssText = 'position:absolute;border-radius:50%;left:'+x+'px;top:'+y+'px;width:'+size+'px;height:'+size+'px;background:'+c+';box-shadow:0 0 8px '+c+',0 0 16px '+c+';opacity:1;transition:none;';
                    fwContainer.appendChild(p);
                    (function(el, ddx, ddy) {
                        var start = null;
                        var duration = 600 + Math.random() * 600;
                        function anim(ts) {
                            if (!start) start = ts;
                            var progress = (ts - start) / duration;
                            if (progress > 1) { el.remove(); return; }
                            var ease = 1 - Math.pow(1 - progress, 2);
                            el.style.transform = 'translate('+ddx*ease+'px,'+ddy*ease+'px) scale('+(1-progress*0.8)+')';
                            el.style.opacity = 1 - progress;
                            requestAnimationFrame(anim);
                        }
                        requestAnimationFrame(anim);
                    })(p, dx, dy);
                }
            }, delay);
        }
        var w = window.innerWidth, h = window.innerHeight;
        fwBurst(w*0.25, h*0.3, 200);
        fwBurst(w*0.75, h*0.25, 500);
        fwBurst(w*0.5, h*0.2, 800);
        fwBurst(w*0.3, h*0.55, 1000);
        fwBurst(w*0.7, h*0.45, 1200);
        fwBurst(w*0.5, h*0.65, 1500);
        fwBurst(w*0.2, h*0.7, 1700);
        fwBurst(w*0.8, h*0.6, 1900);
        setTimeout(function(){ fwContainer.remove(); }, 3500);

        // === STAGED CONTENT REVEAL ===
        var bc = doc.querySelector('.block-container');
        if (!bc) return;

        // Get all direct child wrappers inside block-container > div
        var wrapper = bc.querySelector(':scope > div');
        if (!wrapper) return;
        var allKids = wrapper.children;

        // Assign groups: skip intro elements (overlay, css, iframe, header)
        // Group 1: Input area (tabs + text box) — the main action
        // Group 2: Analyze button + New here expander + everything else
        var groupMap = [];
        var idx = 0;
        for (var i = 0; i < allKids.length; i++) {
            var el = allKids[i];
            if (el.querySelector('.intro-overlay') || el.querySelector('.intro-horse') || el.querySelector('.intro-horse-gold') ||
                el.querySelector('iframe') || el.querySelector('.cyber-header') ||
                el.querySelector('style') || el.style.height === '0px') continue;

            idx++;
            if (idx <= 3) {
                groupMap.push({el: el, group: 1});
            } else {
                groupMap.push({el: el, group: 2});
            }
        }

        // Hide all grouped elements
        for (var j = 0; j < groupMap.length; j++) {
            groupMap[j].el.classList.add('app-content-hidden');
        }

        // Staged reveal — input area first, then the rest
        var groupDelays = {1: 5200, 2: 6000};
        for (var k = 0; k < groupMap.length; k++) {
            (function(item, offset) {
                var baseDelay = groupDelays[item.group] || 6000;
                var anim = 'app-content-reveal-slide';
                setTimeout(function() {
                    item.el.classList.remove('app-content-hidden');
                    item.el.classList.add(anim);
                }, baseDelay + offset);
            })(groupMap[k], k * 100);
        }

        var goldHorse = doc.querySelector('[data-bronco-trigger="true"]') || doc.querySelector('.intro-horse-gold');
        if (!goldHorse || goldHorse.dataset.broncoBound === '1') return;

        goldHorse.dataset.broncoBound = '1';
        goldHorse.setAttribute('role', 'button');
        goldHorse.setAttribute('tabindex', '0');
        goldHorse.setAttribute('aria-label', 'Catch the bronco');

        var broncoArmed = false;
        var broncoDismissTimer = null;

        function dismissBroncoPopout(popout) {
            if (!popout) return;
            popout.classList.remove('is-visible');
            setTimeout(function() {
                if (popout && popout.parentNode) popout.parentNode.removeChild(popout);
            }, 220);
        }

        function showBroncoPopout() {
            var existing = doc.querySelector('.bronco-popout');
            if (existing) existing.remove();

            var popout = doc.createElement('div');
            popout.className = 'bronco-popout';
            popout.innerHTML = [
                '<button class="bronco-popout-close" type="button" aria-label="Close Bronco Easter egg">×</button>',
                '<div class="bronco-popout-kicker">Bronco CPP Unlocked</div>',
                '<div class="bronco-popout-title"><span class="bronco-popout-icon">🐎</span><span>Bronco mode caught mid-sprint</span></div>',
                '<div class="bronco-popout-copy">You clicked the gold runner in time. Cal Poly Pomona pride officially activated inside CyberCoach.</div>',
                '<div class="bronco-popout-tag">CPP // GO BRONCOS</div>'
            ].join('');

            doc.body.appendChild(popout);

            var closeButton = popout.querySelector('.bronco-popout-close');
            if (closeButton) {
                closeButton.addEventListener('click', function() {
                    if (broncoDismissTimer) clearTimeout(broncoDismissTimer);
                    dismissBroncoPopout(popout);
                });
            }

            requestAnimationFrame(function() {
                popout.classList.add('is-visible');
            });

            broncoDismissTimer = setTimeout(function() {
                dismissBroncoPopout(popout);
            }, 5600);
        }

        function unlockBronco(evt) {
            if (!broncoArmed) return;
            broncoArmed = false;
            goldHorse.classList.remove('egg-armed');
            goldHorse.style.pointerEvents = 'none';
            if (evt) evt.preventDefault();
            showBroncoPopout();
        }

        goldHorse.addEventListener('click', unlockBronco);
        goldHorse.addEventListener('keydown', function(evt) {
            if (evt.key === 'Enter' || evt.key === ' ') unlockBronco(evt);
        });

        setTimeout(function() {
            broncoArmed = true;
            goldHorse.classList.add('egg-armed');
            goldHorse.style.pointerEvents = 'auto';
        }, 2850);

        setTimeout(function() {
            broncoArmed = false;
            goldHorse.classList.remove('egg-armed');
            goldHorse.style.pointerEvents = 'none';
        }, 5750);
    })();
    </script>
    """, height=0)

    # Header (centered)
    if _logo_b64:
        st.markdown(f"""
        <div class="cyber-header">
            <div class="logo-wrap">
                <div class="logo-herd">
                    <img src="data:image/png;base64,{_logo_b64}" class="logo logo-left" alt="" aria-hidden="true">
                    <img src="data:image/png;base64,{_logo_b64}" class="logo logo-center" alt="CyberCoach Logo">
                    <img src="data:image/png;base64,{_logo_b64}" class="logo logo-right" alt="" aria-hidden="true">
                </div>
            </div>
            <div class="header-text">
                <h1>CyberCoach</h1>
                <div class="hero-tagline">We're here to keep you safe.</div>
                <div class="hero-subtitle">Your personal scam-checking assistant</div>
            </div>
        </div>
        """, unsafe_allow_html=True)
    else:
        st.markdown("""
        <div class="cyber-header" style="justify-content:center;">
            <div class="header-text" style="text-align:center;">
                <h1>🛡️ CyberCoach</h1>
                <div class="hero-tagline" style="margin:0.4rem auto 0;">We're here to keep you safe.</div>
                <div class="hero-subtitle" style="margin:0.25rem auto 0;">Your personal scam-checking assistant</div>
            </div>
        </div>
        """, unsafe_allow_html=True)

    # Sidebar for API key
    with st.sidebar:
        st.markdown("### ⚙️ Settings")
        secrets_llm_config = resolve_llm_config()
        if secrets_llm_config["source"] == "secrets":
            st.caption(
                f"Using {provider_label(secrets_llm_config['provider'])} from Streamlit secrets "
                f"(`{secrets_llm_config['secret_name']}`) with model `{secrets_llm_config['model']}`."
            )
            api_key_override = st.text_input(
                "API Key Override (optional)",
                type="password",
                help="Leave blank to use your Streamlit secret instead.",
            )
        else:
            api_key_override = st.text_input(
                "LLM API Key",
                type="password",
                help="Use an Anthropic key (sk-ant-...) or an OpenRouter key (sk-or-...). Without it, analysis runs on heuristics only.",
            )

        llm_config = resolve_llm_config(api_key_override)
        if llm_config["api_key"]:
            if llm_config["provider"] == "openrouter":
                if llm_config["api_key"].startswith("sk-or-"):
                    st.success("✓ Using OpenRouter-compatible key format", icon="✅")
                else:
                    st.warning("Key doesn't look like an OpenRouter key (expected sk-or-...)", icon="⚠️")
            else:
                if llm_config["api_key"].startswith("sk-ant-"):
                    st.success("✓ Using Anthropic-compatible key format", icon="✅")
                else:
                    st.warning("Key doesn't look like an Anthropic key (expected sk-ant-...)", icon="⚠️")
            st.caption(f"Active provider: {provider_label(llm_config['provider'])} · Model: `{llm_config['model']}`")
        st.markdown("---")

        # Accessibility controls
        st.markdown("### ♿ Accessibility")
        font_size = st.select_slider(
            "Font Size",
            options=["Small", "Default", "Large", "Extra Large"],
            value=st.session_state.get("font_size", "Default"),
            help="Adjust text size for readability",
        )
        st.session_state["font_size"] = font_size
        high_contrast = st.toggle("🔲 High Contrast", value=st.session_state.get("high_contrast", False), help="Increase contrast for better readability")
        st.session_state["high_contrast"] = high_contrast
        st.markdown("---")

        # Dataset status
        st.markdown("### 📊 Threat Intelligence")
        if PHISHTANK_URLS:
            st.success(f"PhishTank: {len(PHISHTANK_URLS):,} known phishing URLs loaded", icon="✅")
        else:
            st.info("PhishTank: No data (add data/verified_online.csv)", icon="ℹ️")
        if KAGGLE_EXAMPLES:
            st.success(f"Kaggle: {len(KAGGLE_EXAMPLES):,} phishing email samples loaded", icon="✅")
        else:
            st.info("Kaggle: No data (add data/Phishing_Email.csv)", icon="ℹ️")
        st.markdown("---")
        st.markdown(
            '<p style="font-size:0.75rem;color:#475569;font-family:JetBrains Mono,monospace;">'
            "Built for the ISACA OC Sponsored Problem Challenge</p>",
            unsafe_allow_html=True,
        )

    # Scan counter (top of page)
    scan_count = st.session_state.get("scan_count", 0)
    if scan_count > 0:
        scan_label = f"🛡️ {scan_count} message{'s' if scan_count != 1 else ''} analyzed this session"
        st.html(f"""{_COMPONENT_CSS}
        <div style="text-align:center;padding:0.75rem 1rem;margin:0;font-family:'Outfit',sans-serif;font-size:1.25rem;font-weight:600;color:#1e6b45;letter-spacing:0.02em;">
            {scan_label}
        </div>
        """)

    # Init session state
    if "input_text" not in st.session_state:
        st.session_state["input_text"] = ""
    if "url_input" not in st.session_state:
        st.session_state["url_input"] = ""

    st.markdown(
        '<p style="margin:0.18rem 0 0.2rem;color:#334155;font-family:Outfit,sans-serif;font-size:1.12rem;font-weight:600;text-align:center;">'
        "Paste a suspicious message, email, or URL</p>",
        unsafe_allow_html=True,
    )

    _helper_spacer_col, _helper_col = st.columns([5.15, 1.35])
    with _helper_col:
        with st.popover("❓ New here?", use_container_width=True):
            st.markdown("**Try a sample:**")
            for label, text in EXAMPLES.items():
                if st.button(label, key=f"help_{label}", use_container_width=True):
                    st.session_state["input_text"] = text
                    st.rerun()
            if KAGGLE_EXAMPLES:
                import random
                if st.button("🎲 Random Real Phish", key="help_kaggle", use_container_width=True):
                    sample = random.choice(KAGGLE_EXAMPLES)
                    st.session_state["input_text"] = sample["text"]
                    st.rerun()
            st.markdown("---")
            st.markdown("""
            **How it works:**
            1. **Paste** a message below
            2. **Click "Analyze for threats"**
            3. **Get your answer** ✅

            🔒 *Nothing is stored.*
            """)

    # Input tabs — clean, no clutter
    text_tab, url_tab, image_tab = st.tabs(["📝 Paste Text", "🔗 Check URL", "📸 Upload Screenshot"])

    with text_tab:
        input_text = st.text_area(
            "Paste a suspicious message, email, or URL",
            height=200,
            placeholder="Paste the full email text, a suspicious URL, or a text message here...",
            key="input_text",
            label_visibility="collapsed",
        )
        clear_left, clear_col, clear_right = st.columns([2.5, 2.1, 2.5])
        with clear_col:
            st.button(
                "Clear",
                key="clear_text_input",
                use_container_width=True,
                on_click=clear_main_input,
            )

    with url_tab:
        url_input = st.text_input(
            "Paste a suspicious URL",
            placeholder="https://example-suspicious-site.xyz/login",
            key="url_input",
        )
        if url_input.strip():
            url_to_check = url_input.strip()
            if not url_to_check.startswith(("http://", "https://")):
                url_to_check = "https://" + url_to_check
            domain = get_domain(url_to_check)
            if domain:
                url_info_parts = [f"**Domain:** `{domain}`"]
                parts = domain.split(".")
                tld = "." + parts[-1] if parts else ""
                url_info_parts.append(f"**TLD:** `{tld}`")
                url_info_parts.append(f"**Subdomains:** {len(parts) - 2 if len(parts) > 2 else 0}")
                is_ip = bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain))
                if is_ip:
                    url_info_parts.append("**Type:** ⚠️ Raw IP address")
                is_shortened = domain in SHORTENED_URL_DOMAINS
                if is_shortened:
                    url_info_parts.append("**Type:** ⚠️ URL shortener (hides real destination)")
                st.markdown(" · ".join(url_info_parts))
                # PhishTank instant lookup
                if PHISHTANK_URLS:
                    normalized_url = url_to_check.lower().rstrip("/")
                    if normalized_url in PHISHTANK_URLS:
                        st.error("🚨 **CONFIRMED PHISHING** — This URL is in the PhishTank database of verified phishing sites. Do NOT visit it.")
                    else:
                        st.caption(f"Not found in PhishTank database ({len(PHISHTANK_URLS):,} known phishing URLs checked)")

    with image_tab:
        upload_col, camera_col = st.columns(2)
        with upload_col:
            uploaded_image = st.file_uploader(
                "Upload Screenshot",
                type=["png", "jpg", "jpeg", "webp"],
                help="Upload an existing screenshot for analysis.",
            )
        with camera_col:
            camera_image = st.camera_input(
                "Take Photo",
                help="Great for checking a message directly from your phone screen.",
            )
        image_input = camera_image if camera_image is not None else uploaded_image
        if uploaded_image is not None and camera_image is not None:
            st.caption("Using the camera photo for analysis.")
        if image_input and not llm_config["api_key"]:
            st.warning("Image analysis requires an Anthropic or OpenRouter API key. Add one in the sidebar or Streamlit secrets.")

    # Language selector
    language = st.selectbox(
        "🌐 Response Language",
        ["English", "Spanish", "Chinese", "Vietnamese", "Korean", "Tagalog", "French"],
        index=0,
        help="Get results explained in your preferred language",
    )

    # Determine what to analyze
    has_url = url_input.strip() if url_input else False
    has_text = input_text.strip() if input_text else False
    has_image = image_input is not None and llm_config["api_key"]
    # URL tab input takes priority if filled
    if has_url and not has_text:
        url_val = url_input.strip()
        if not url_val.startswith(("http://", "https://")):
            url_val = "https://" + url_val
        has_text = url_val

    # Analyze button + Privacy toggle
    _btn_col, _priv_col = st.columns([4, 1.2])
    with _btn_col:
        analyze_clicked = st.button(
            "🔍 Is this safe?",
            type="primary",
            use_container_width=True,
            disabled=not (has_text or has_image or has_url),
        )
    with _priv_col:
        previous_privacy_mode = st.session_state.get("_previous_privacy_mode", True)
        privacy_mode = st.toggle(
            "🔒 Privacy",
            value=True,
            help="Auto-redact emails, phones, SSNs & names before AI analysis",
        )
    privacy_just_enabled = (not previous_privacy_mode) and privacy_mode
    st.session_state["_previous_privacy_mode"] = privacy_mode
    if privacy_just_enabled:
        render_privacy_arm_effect()

    if analyze_clicked and (has_text or has_image or has_url):
        # Per-session scan cap — prevents a single visitor from draining API credits
        # on a publicly-hosted deployment.
        if st.session_state.get("scan_count", 0) >= MAX_SCANS_PER_SESSION:
            st.error(
                f"You've reached the {MAX_SCANS_PER_SESSION}-scan limit for this session. "
                "Refresh the page to start a new session, or add your own API key in the sidebar."
            )
            st.stop()

        # Length cap on pasted text / URL — avoids runaway token costs and DoS via huge payloads.
        if isinstance(has_text, str) and len(has_text) > MAX_INPUT_CHARS:
            st.error(
                f"Input is too long ({len(has_text):,} chars). "
                f"Please shorten it to {MAX_INPUT_CHARS:,} characters or fewer."
            )
            st.stop()

        # Image size cap — Streamlit's default is 200 MB; we also set 5 MB in
        # .streamlit/config.toml, but we validate in-process as defense in depth.
        if has_image and image_input is not None:
            try:
                _img_size = getattr(image_input, "size", None)
                if _img_size is None:
                    _img_size = len(image_input.getvalue())
            except Exception:
                _img_size = 0
            if _img_size and _img_size > MAX_IMAGE_BYTES:
                st.error(
                    f"Image is too large ({_img_size / (1024*1024):.1f} MB). "
                    f"Maximum allowed is {MAX_IMAGE_BYTES // (1024*1024)} MB."
                )
                st.stop()

        scan_placeholder = st.empty()
        progress_placeholder = st.empty()
        is_dual = llm_config["api_key"] and llm_config["provider"] == "openrouter"
        if is_dual:
            scan_placeholder.markdown(
                """
                <div class="cyber-scan-row">
                    <div class="cyber-scan-panel cyber-scan-claude">
                        <div class="cyber-scan-label">CLAUDE SONNET</div>
                        <div class="cyber-scan-sub">Anthropic threat analysis...</div>
                    </div>
                    <div class="cyber-scan-panel cyber-scan-chatgpt">
                        <div class="cyber-scan-label">CHATGPT 5.3</div>
                        <div class="cyber-scan-sub">OpenAI threat analysis...</div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        else:
            scan_placeholder.markdown(
                """
                <div class="cyber-scan-row">
                    <div class="cyber-scan-panel cyber-scan-system">
                        <div class="cyber-scan-label">THREAT SWEEP IN PROGRESS</div>
                        <div class="cyber-scan-sub">Running privacy scrub, heuristic checks, and AI analysis...</div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        completed_steps: set[str] = set()
        render_analysis_progress(progress_placeholder, "extract", completed_steps)
        # Step 0: Extract text from image if needed
        analysis_text = has_text if has_text else ""
        if has_image and not analysis_text:
            image_bytes = image_input.read()
            media_type = f"image/{image_input.type.split('/')[-1]}" if "/" in (image_input.type or "") else "image/png"
            extracted = extract_text_from_image(image_bytes, llm_config, media_type)
            if extracted:
                analysis_text = extracted
            else:
                st.warning("Could not extract text from image.")

        completed_steps.add("extract")
        if not analysis_text:
            progress_placeholder.empty()
            scan_placeholder.empty()
            st.warning("No text to analyze.")
        else:
            # Step 1: Privacy
            render_analysis_progress(progress_placeholder, "privacy", completed_steps)
            if privacy_mode:
                redacted, redactions = redact_pii(analysis_text)
            else:
                redacted, redactions = analysis_text, []
            time.sleep(0.3)
            completed_steps.add("privacy")

            # Step 2: Heuristics
            render_analysis_progress(progress_placeholder, "heuristics", completed_steps)
            heuristics = run_heuristics(analysis_text)
            time.sleep(0.3)
            completed_steps.add("heuristics")

            # Step 3: Dual LLM analysis
            render_analysis_progress(progress_placeholder, "llm", completed_steps)
            claude_result = None
            gpt_result = None
            if llm_config["api_key"]:
                if llm_config["provider"] == "openrouter":
                    claude_result, gpt_result = call_dual_llm(redacted, heuristics, llm_config, language)
                else:
                    claude_result = call_llm(redacted, heuristics, llm_config, language)
            time.sleep(0.15)
            completed_steps.add("llm")

            # Step 4: Build result (use Claude as primary, GPT as secondary)
            render_analysis_progress(progress_placeholder, "report", completed_steps)
            time.sleep(0.2)

            ai_result = claude_result or gpt_result
            if ai_result:
                result = {
                    **ai_result,
                    "redactions": redactions,
                    "heuristic_findings": heuristics["findings"],
                    "heuristic_score": heuristics["score"],
                    "ai_available": True,
                }
            else:
                result = build_fallback_result(heuristics, redactions, language)

            # Store dual results for consensus display
            st.session_state["claude_result"] = claude_result
            st.session_state["gpt_result"] = gpt_result

            # Store result & increment scan counter
            st.session_state["result"] = result
            st.session_state["scan_count"] = st.session_state.get("scan_count", 0) + 1

            # Add to session history
            if "history" not in st.session_state:
                st.session_state["history"] = []
            snippet = analysis_text[:80] + ("..." if len(analysis_text) > 80 else "")
            st.session_state["history"].append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "snippet": snippet,
                "risk_level": result["risk_level"],
                "result": result,
            })
            progress_placeholder.empty()
        scan_placeholder.empty()

    # Display results — all in ONE st.html() so animations stagger correctly
    if "result" in st.session_state:
        result = st.session_state["result"]

        # Build all result HTML sections
        sections_html = []

        # 1. Risk badge (stamp animation)
        sections_html.append(_build_risk_badge_html(result))

        # 2. Actions
        sections_html.append(_build_actions_html(result))

        # 3. Dual-model consensus
        claude_res = st.session_state.get("claude_result")
        gpt_res = st.session_state.get("gpt_result")
        if claude_res or gpt_res:
            sections_html.append(_build_consensus_html(claude_res, gpt_res))

        # 4. Uncertainty banner
        unc_html = _build_uncertainty_html(result.get("confidence"))
        if unc_html:
            sections_html.append(unc_html)

        # 5. Summary
        sections_html.append(_build_summary_html(result))

        # 6. Reasons
        sections_html.append(_build_reasons_html(result))

        # 7. Tech details
        if result.get("heuristic_findings"):
            sections_html.append(_build_tech_details_html(result["heuristic_findings"]))

        # 8. Privacy badge
        if result.get("redactions"):
            types = ", ".join(r["type"] for r in result["redactions"])
            sections_html.append(f'<div class="anim-reveal-5"><div class="privacy-badge">🔒 {len(result["redactions"])} piece(s) of personal info redacted before analysis: {_esc(types)}</div></div>')

        # 9. Tip
        import random
        if "current_tip" not in st.session_state:
            st.session_state["current_tip"] = random.choice(TIPS)
        tip = st.session_state["current_tip"]
        sections_html.append(_build_tip_html(tip))

        # Render ALL results in a single iframe so animations work together
        combined_html = f"""{_COMPONENT_CSS}
        <div style="display:flex;flex-direction:column;gap:0.75rem;">
            {''.join(sections_html)}
        </div>
        """
        st.html(combined_html)

        # These stay as separate Streamlit widgets (can't go in st.html)
        if result.get("heuristic_findings"):
            with st.expander("📊 Advanced: Risk Score Breakdown"):
                render_score_breakdown(result["heuristic_findings"], result.get("heuristic_score", 0))

        # Report
        report = generate_report(result)
        report_md = generate_report_md(result)
        with st.expander("📋 Copy Report (forward to IT)"):
            st.code(report, language=None)
            _dl_txt, _dl_md = st.columns(2)
            with _dl_txt:
                st.download_button(
                    "⬇️ Download .txt",
                    data=report,
                    file_name=f"cybercoach-report-{datetime.now().strftime('%Y%m%d-%H%M%S')}.txt",
                    mime="text/plain",
                    use_container_width=True,
                )
            with _dl_md:
                st.download_button(
                    "⬇️ Download .md",
                    data=report_md,
                    file_name=f"cybercoach-report-{datetime.now().strftime('%Y%m%d-%H%M%S')}.md",
                    mime="text/markdown",
                    use_container_width=True,
                )

    # Session history
    history = st.session_state.get("history", [])
    if len(history) > 1:
        with st.expander(f"📜 Session History ({len(history)} scans)"):
            risk_icons = {"safe": "🟢", "suspicious": "🟡", "high_risk": "🔴"}
            risk_labels = {"safe": "Safe", "suspicious": "Suspicious", "high_risk": "High Risk"}
            for i, entry in enumerate(reversed(history)):
                icon = risk_icons.get(entry["risk_level"], "⚪")
                label = risk_labels.get(entry["risk_level"], entry["risk_level"])
                is_current = i == 0
                prefix = "**→** " if is_current else ""
                if st.button(
                    f"{icon} [{entry['time']}] {label} — {entry['snippet']}",
                    key=f"history_{len(history) - 1 - i}",
                    use_container_width=True,
                ):
                    st.session_state["result"] = entry["result"]
                    st.rerun()

    # Footer
    st.markdown("""
    <div class="app-footer">
        <p>This tool provides guidance only — when in doubt, contact your IT department.</p>
        <details class="bronco-den">
            <summary>AI Hackathon 2026 CPP</summary>
            <div class="bronco-card">
                <div class="bronco-kicker">Easter Egg Unlocked</div>
                <div class="bronco-title"><span class="bronco-icon">🐎</span>Bronco detected</div>
                <div class="bronco-copy">Cal Poly Pomona pride, hidden in the footer glow. Go Broncos.</div>
            </div>
        </details>
    </div>
    """, unsafe_allow_html=True)


if __name__ == "__main__":
    main()
