from __future__ import annotations

import ipaddress
import re
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from io import BytesIO
from typing import Any
from urllib.parse import unquote, urlparse

import numpy as np
from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from PIL import ExifTags, Image, UnidentifiedImageError
from pydantic import BaseModel, Field

try:
    from . import database
except ImportError:
    import database


APP_NAME = "CipherSift"
APP_VERSION = "1.0.0"

ACTIVE_MODULES = [
    {
        "id": "url",
        "name": "URL Security Analyzer",
        "endpoint": "/api/analyze/url",
        "method": "POST",
        "status": "active",
    },
    {
        "id": "phishing",
        "name": "Phishing Detector",
        "endpoint": "/api/analyze/phishing",
        "method": "POST",
        "status": "active",
    },
    {
        "id": "email",
        "name": "Email Threat Analyzer",
        "endpoint": "/api/analyze/email",
        "method": "POST",
        "status": "active",
    },
    {
        "id": "deepfake",
        "name": "Deepfake Image Forensics",
        "endpoint": "/api/analyze/deepfake",
        "method": "POST",
        "status": "active",
    },
    {
        "id": "history",
        "name": "SQLite Scan History",
        "endpoint": "/api/history",
        "method": "GET/DELETE",
        "status": "active",
    },
    {
        "id": "auth",
        "name": "User Authentication & Sessions",
        "endpoint": "/api/auth/*",
        "method": "GET/POST",
        "status": "active",
    },
]

# TLDs most frequently observed in phishing / abuse campaigns (highest weight).
HIGH_ABUSE_TLDS = {
    "xyz", "top", "zip", "click", "ru", "tk", "ml", "ga", "cf",
}

# Broader watchlist of low-reputation / high-abuse top-level domains.
SUSPICIOUS_TLDS = HIGH_ABUSE_TLDS | {
    "gq", "mov", "loan", "work", "support", "club", "icu", "buzz", "cam",
    "cfd", "sbs", "quest", "rest", "surf", "monster", "fit", "country",
    "stream",
}

DEFAULT_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly",
    "s.id", "adf.ly",
}

# Query-parameter names commonly abused to silently forward visitors to an
# attacker-controlled destination (open-redirect / link-shadowing tricks).
OPEN_REDIRECT_PARAMS = {
    "redirect", "redirect_uri", "redirect_url", "redirecturl", "redir",
    "url", "next", "dest", "destination", "continue", "continueurl",
    "return", "returnurl", "return_url", "goto", "go", "target", "targeturl",
    "u", "r", "link", "out", "callback", "checkout_url", "success_url",
    "fallback", "continue_url",
}

URL_PHISHING_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "account", "update", "banking", "confirm", "password", "credential",
    "wallet", "suspend", "suspended", "unlock", "billing", "invoice",
    "sso", "mfa", "auth", "authenticate", "recover", "reset", "security",
    "alert", "validate",
}

BRAND_DOMAINS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "google": {"google.com", "gmail.com", "accounts.google.com"},
    "amazon": {"amazon.com", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "meta": {"meta.com", "facebook.com", "instagram.com", "whatsapp.com"},
    "facebook": {"facebook.com", "meta.com"},
    "instagram": {"instagram.com", "meta.com"},
    "whatsapp": {"whatsapp.com", "meta.com"},
    "dropbox": {"dropbox.com"},
    "linkedin": {"linkedin.com"},
    "stripe": {"stripe.com"},
    "github": {"github.com"},
}

EXACT_TOKEN_BRANDS = {"meta", "dhl", "chase", "apple", "fedex"}

HOMOGLYPH_CHAR_MAP: dict[str, str] = {
    # Cyrillic confusables
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u0501": "d", "\u0261": "g", "\u043d": "h", "\u043a": "k", "\u043c": "m",
    "\u0442": "t", "\u0432": "b", "\u04cf": "l",
    # Greek confusables
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03b9": "i",
    "\u03bd": "v", "\u03c4": "t", "\u03c5": "u", "\u03c9": "w", "\u03ba": "k",
}

BARE_DOMAIN_TLDS = SUSPICIOUS_TLDS | {
    "com", "net", "org", "edu", "gov", "mil", "int", "io", "co", "me",
    "info", "biz", "us", "uk", "de", "fr", "ru", "cn", "br", "in", "au",
    "ca", "jp", "app", "dev", "ai", "online", "site", "shop", "live",
    "cloud", "link", "cc", "ly", "gd", "gl", "be", "to", "tv", "gg",
    "su", "pw", "ws", "vip", "win", "bid", "men", "date", "party",
    "trade", "review", "accountant", "science", "security", "tech",
    "store", "pro", "page", "bio", "lol", "fun", "space", "website",
    "email", "news", "blog", "wiki", "fm", "so", "sh", "is", "at", "it",
    "nl", "es", "se", "no", "pl", "ch", "cz", "id", "ph", "my", "sg",
    "hk", "kr", "tw", "mx", "ar", "za", "ae", "sa", "pk", "tr", "ua",
    "mobi", "name", "asia", "tel", "coop", "today", "world", "zone",
    "life", "money", "pay", "bank", "login", "auth", "secure", "verify",
}

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd",
    ".ps1", ".hta", ".iso", ".img", ".lnk", ".msi", ".dll", ".com",
    ".pif", ".jar", ".chm", ".reg",
}

MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm"}

AI_METADATA_SIGNATURES = [
    "midjourney", "dall-e", "dalle", "stable diffusion", "stablediffusion",
    "comfyui", "automatic1111", "invokeai", "adobe firefly", "firefly",
    "dreamstudio", "novelai", "leonardo.ai", "runwayml", "flux",
    "ai generated", "ai-generated", "synthetic media", "c2pa",
    "sdxl", "kandinsky", "bing image creator", "ideogram",
]

EDITING_SOFTWARE_SIGNATURES = [
    "adobe photoshop", "photoshop", "gimp", "lightroom", "affinity photo",
    "canva", "facetune", "faceapp", "remini", "pixelmator", "snapseed",
]

COMMON_SYNTHETIC_DIMENSIONS = {
    (512, 512), (768, 768), (1024, 1024), (1536, 1536), (2048, 2048),
    (512, 768), (768, 512), (1024, 1792), (1792, 1024), (896, 1152),
    (1152, 896), (832, 1216), (1216, 832),
}

_BARE_TLD_PATTERN = "|".join(sorted(BARE_DOMAIN_TLDS, key=len, reverse=True))
_HOST_CHARS = r"a-z0-9\u0400-\u04ff\u0370-\u03ff\u0261\u0501"
_HOST_PATTERN = (
    rf"(?:(?:\d{{1,3}}\.){{3}}\d{{1,3}}|"
    rf"(?:[{_HOST_CHARS}](?:[{_HOST_CHARS}\-]{{0,61}}[{_HOST_CHARS}])?\.)+(?:[a-z]{{2,24}}|xn--[a-z0-9\-]+))"
)
_BARE_DOMAIN_PATTERN = (
    rf"(?:[{_HOST_CHARS}](?:[{_HOST_CHARS}\-]{{0,61}}[{_HOST_CHARS}])?\.)+"
    rf"(?:{_BARE_TLD_PATTERN}|xn--[a-z0-9\-]+)"
)

# Matches standard URLs (https://...), malformed URLs missing "//" (http:example.xyz/auth,
# https:/example.xyz), www. hosts, and bare domains (g00gle-login-verify.xyz/auth).
URL_REGEX = re.compile(
    rf"(?P<standard>https?://[^\s<>'\"`()\]]+)"
    rf"|(?P<malformed>\bhttps?:(?:/{{3,}}|/|\\{{1,2}})?(?:[^\s<>'\"`()/\\@]+@)?{_HOST_PATTERN}(?::\d{{1,5}})?(?:[/?#][^\s<>'\"`()\]]*)?)"
    rf"|(?P<www>(?<![a-zA-Z0-9._%+\-@/\\:])www\.{_HOST_PATTERN}(?::\d{{1,5}})?(?:[/?#][^\s<>'\"`()\]]*)?)"
    rf"|(?P<bare>(?<![a-zA-Z0-9._%+\-@/\\:]){_BARE_DOMAIN_PATTERN}(?![a-zA-Z0-9\-])(?::\d{{1,5}})?(?:[/?#][^\s<>'\"`()\]]*)?)",
    re.IGNORECASE,
)
EMAIL_ADDR_REGEX = re.compile(r"([a-zA-Z0-9._%+\-]+)@([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})")

MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB


@asynccontextmanager
async def lifespan(_: FastAPI):
    database.init_db()
    yield


app = FastAPI(
    title=f"{APP_NAME} Threat Intelligence & Forensics API",
    description="FastAPI backend with SQLite persistence for CipherSift security and digital forensics modules.",
    version=APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------


class RegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120, description="User full name")
    email: str = Field(..., min_length=5, max_length=254, description="User email address")
    password: str = Field(..., min_length=6, max_length=128, description="Account password")


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254, description="User email address")
    password: str = Field(..., min_length=1, max_length=128, description="Account password")


class UrlAnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=4096, description="Target URL to analyze")
    custom_shorteners: list[str] | None = Field(
        default=None,
        description="Optional custom URL shortener domains to include in detection",
    )


class PhishingAnalyzeRequest(BaseModel):
    text: str = Field(default="", max_length=20000, description="Suspicious message or email body text")
    url: str | None = Field(default=None, max_length=4096, description="Optional suspicious URL associated with the message")


class EmailAnalyzeRequest(BaseModel):
    sender: str | None = Field(default=None, max_length=512, description="From header or sender email address")
    reply_to: str | None = Field(default=None, max_length=512, description="Reply-To header or email address")
    subject: str | None = Field(default=None, max_length=1000, description="Email subject line")
    headers: str = Field(default="", max_length=50000, description="Raw pasted email headers")
    body: str = Field(default="", max_length=50000, description="Email body text")
    attachments: list[str] = Field(default_factory=list, description="Optional list of attachment filenames")


# ---------------------------------------------------------------------------
# Shared Helpers
# ---------------------------------------------------------------------------


def classify_risk(score: int) -> str:
    clamped = max(0, min(100, int(round(score))))
    if clamped >= 80:
        return "Critical"
    if clamped >= 60:
        return "High"
    if clamped >= 40:
        return "Medium"
    if clamped >= 20:
        return "Low"
    return "Safe"


def _extract_registered_domain(hostname: str) -> str:
    parts = [p for p in hostname.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-part public suffixes such as .co.uk, .com.au
    two_part_suffixes = {"co.uk", "org.uk", "ac.uk", "com.au", "co.in", "com.br", "co.jp"}
    tail_two = ".".join(parts[-2:])
    if tail_two in two_part_suffixes and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail_two


def _is_ip_or_obfuscated_ip(hostname: str) -> tuple[bool, str]:
    clean = hostname.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(clean)
        return True, f"Direct IPv{ip_obj.version} literal host ({clean})"
    except ValueError:
        pass

    # Pure integer IP (e.g. http://3232235777) or hex IP (0x7f000001)
    if re.fullmatch(r"\d{8,10}", clean):
        return True, f"Decimal integer IP obfuscation detected ({clean})"
    if re.fullmatch(r"0x[0-9a-fA-F]{6,8}", clean):
        return True, f"Hexadecimal IP obfuscation detected ({clean})"
    # Dotted octal / hex IP notation (e.g. 0177.0.0.1 or 0x7f.0.0.1)
    parts = clean.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"(0x[0-9a-fA-F]+|0[0-7]+|\d+)", p) for p in parts):
        return True, f"Obfuscated dotted-numeric IP host detected ({clean})"
    return False, ""


def _normalize_url_candidate(raw_url: str) -> tuple[str, bool, bool]:
    """Return (normalized_url, had_scheme, was_malformed_scheme)."""
    cleaned = raw_url.strip()
    if re.match(r"^https?://(?!/)", cleaned, re.IGNORECASE):
        return cleaned, True, False
    malformed_match = re.match(r"^(https?):(?:/+|\\+)?(.+)$", cleaned, re.IGNORECASE)
    if malformed_match:
        scheme = malformed_match.group(1).lower()
        rest = malformed_match.group(2).lstrip("/\\")
        if rest:
            return f"{scheme}://{rest}", True, True
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", cleaned):
        return cleaned, True, False
    return f"http://{cleaned}", False, False


def _extract_url_candidates(text: str, extra_url: str = "") -> list[dict[str, Any]]:
    """Extract standard, malformed (missing //), www., and bare domain URLs from plain text."""
    seen: dict[str, dict[str, Any]] = {}

    def _register(raw: str, kind: str) -> None:
        cleaned = raw.rstrip(".,);!?'\"")
        if not cleaned:
            return
        normalized, had_scheme, was_malformed = _normalize_url_candidate(cleaned)
        key = normalized.lower()
        if kind == "malformed":
            was_malformed = True
        if key in seen:
            if was_malformed:
                seen[key]["was_malformed"] = True
            return
        seen[key] = {
            "raw": cleaned,
            "normalized": normalized,
            "kind": "malformed" if was_malformed else ("bare" if not had_scheme else "standard"),
            "had_scheme": had_scheme,
            "was_malformed": was_malformed,
        }

    if extra_url:
        _, ext_had_scheme, ext_malformed = _normalize_url_candidate(extra_url)
        ext_kind = "malformed" if ext_malformed else ("standard" if ext_had_scheme else "bare")
        _register(extra_url, ext_kind)

    for match in URL_REGEX.finditer(text):
        kind = match.lastgroup or "standard"
        _register(match.group(0), kind)

    return list(seen.values())[:8]


_HOMOGLYPH_DIGIT_MAP = str.maketrans({
    "0": "o",
    "3": "e",
    "4": "a",
    "5": "s",
    "6": "g",
    "7": "t",
    "8": "b",
    "9": "g",
    "@": "a",
    "$": "s",
    "!": "i",
})


def _to_homoglyph_variants(raw_text: str) -> list[str]:
    """Fold Unicode confusables, multi-char digraphs (rn->m, vv->w), and leetspeak digits."""
    folded = "".join(HOMOGLYPH_CHAR_MAP.get(ch, ch) for ch in raw_text.lower())
    common = folded.replace("rn", "m").replace("vv", "w").translate(_HOMOGLYPH_DIGIT_MAP)
    variant_l = common.replace("1", "l").replace("|", "l")
    variant_i = common.replace("1", "i").replace("|", "i")
    if variant_l == variant_i:
        return [variant_l]
    return [variant_l, variant_i]


def _detect_homoglyph_brands(
    text: str,
    registered_domain: str | None = None,
) -> list[dict[str, str]]:
    """Detect lookalike/homoglyph brand spoofing (e.g., g00gle, paypa1, rnicrosoft, Cyrillic)."""
    tokens = [
        tok
        for tok in re.split(r"[^a-zA-Z0-9\u0400-\u04ff\u0370-\u03ff\u0261\u0501]+", text.lower())
        if len(tok) >= 3
    ]
    matches: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for tok in tokens:
        variants = _to_homoglyph_variants(tok)
        for brand, official_domains in BRAND_DOMAINS.items():
            if registered_domain and registered_domain in official_domains:
                continue
            # Ignore exact plain-ASCII brand tokens (those are handled by brand-mismatch rules)
            if brand in tok:
                continue
            matched = False
            for var in variants:
                if brand in EXACT_TOKEN_BRANDS or len(brand) < 5:
                    if var == brand:
                        matched = True
                        break
                else:
                    if brand in var:
                        matched = True
                        break
            if matched and (tok, brand) not in seen:
                seen.add((tok, brand))
                matches.append({"token": tok, "brand": brand})
    return matches


def _match_brands_in_text(lower_text: str) -> list[str]:
    """Match exact brand names using token boundaries to avoid substring false positives."""
    tokens = set(re.findall(r"[a-z0-9]+", lower_text))
    found: list[str] = []
    for brand in BRAND_DOMAINS:
        if brand in tokens:
            found.append(brand)
        elif brand not in EXACT_TOKEN_BRANDS and len(brand) >= 5 and re.search(rf"\b{re.escape(brand)}\b", lower_text):
            found.append(brand)
    return found


def _levenshtein(a: str, b: str, max_distance: int = 3) -> int:
    """Bounded Levenshtein edit distance; returns max_distance + 1 once exceeded."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > max_distance:
        return max_distance + 1
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        curr = [i] + [0] * lb
        row_min = curr[0]
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            curr[j] = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
            if curr[j] < row_min:
                row_min = curr[j]
        if row_min > max_distance:
            return max_distance + 1
        prev = curr
    return prev[lb]


def _detect_typosquat_brands(hostname: str, registered_domain: str) -> list[dict[str, str]]:
    """Detect edit-distance typosquatting of known brands (e.g. gogle, amzon, microsft)."""
    if not hostname:
        return []
    domain_labels = [lbl for lbl in hostname.split(".") if lbl]
    candidates: list[str] = []
    for lbl in domain_labels:
        candidates.append(lbl)
        candidates.extend(part for part in lbl.split("-") if part)
    hits: list[dict[str, str]] = []
    seen: set[str] = set()
    for label in candidates:
        label = label.strip("-")
        if not label or not label.isascii():
            continue
        for brand, official_domains in BRAND_DOMAINS.items():
            if len(brand) < 5:
                continue  # short brands handled by exact-token impersonation rules
            if registered_domain and registered_domain in official_domains:
                continue
            if label == brand or brand in label or label in brand:
                continue  # exact/substring cases handled by brand-impersonation rules
            threshold = 1 if len(brand) < 6 else 2
            if _levenshtein(label, brand, threshold) <= threshold and brand not in seen:
                seen.add(brand)
                hits.append({"token": label, "brand": brand})
    return hits


_LATIN_LETTER = re.compile(r"[a-z]")
_NONLATIN_CONFUSABLE = re.compile(r"[\u0400-\u04ff\u0370-\u03ff\u0261\u0501]")


def _detect_mixed_script(raw_url: str) -> list[str]:
    """Detect hostname tokens that mix Latin with Cyrillic/Greek (homograph spoofing)."""
    host_part = re.sub(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", "", raw_url.strip())
    host_part = re.split(r"[/?#]", host_part)[0]
    host_part = host_part.split("@")[-1]
    findings: list[str] = []
    for token in re.split(r"[^A-Za-z\u0400-\u04ff\u0370-\u03ff\u0261\u0501]+", host_part):
        if not token:
            continue
        if _LATIN_LETTER.search(token) and _NONLATIN_CONFUSABLE.search(token):
            findings.append(token)
    return findings


def _detect_open_redirect(query: str) -> list[str]:
    """Detect redirect-style query parameters that point to an external destination."""
    if not query:
        return []
    hits: list[str] = []
    for pair in query.split("&"):
        if "=" not in pair:
            continue
        key, _, value = pair.partition("=")
        key_l = key.strip().lower()
        if key_l not in OPEN_REDIRECT_PARAMS:
            continue
        decoded = unquote(value.strip())
        if decoded.startswith("//") or re.search(r"https?://|[a-z0-9\-]+\.[a-z]{2,}", decoded, re.IGNORECASE):
            hits.append(f"{key_l}={value[:60]}")
    return hits


def _decode_idn_label(label: str) -> str | None:
    """Decode a Punycode/IDN ('xn--') host label into its Unicode form.

    Returns None when the label is not Punycode or cannot be decoded.
    """
    if not label.lower().startswith("xn--"):
        return None
    try:
        return label.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return None


def _detect_idn_brand_spoof(hostname: str, registered_domain: str) -> dict[str, Any] | None:
    """Decode Punycode/IDN host labels and flag brand impersonation in the decoded Unicode label.

    Catches lookalikes such as 'xn--pypal-4ve' → 'pаypal' (Cyrillic) that hide a spoofed brand
    behind an otherwise ASCII-only punycode hostname.
    """
    for label in hostname.split("."):
        decoded = _decode_idn_label(label)
        if not decoded or decoded == label:
            continue
        homoglyphs = _detect_homoglyph_brands(decoded, registered_domain=registered_domain)
        if homoglyphs:
            return {"decoded": decoded, "kind": "homoglyph", "hits": homoglyphs}
        typosquats = _detect_typosquat_brands(decoded, registered_domain)
        if typosquats:
            return {"decoded": decoded, "kind": "typosquat", "hits": typosquats}
    return None


def _evaluate_url(raw_url: str, custom_shorteners: list[str] | None = None) -> dict[str, Any]:
    cleaned = raw_url.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="URL must not be empty.")

    normalized, had_scheme, was_malformed = _normalize_url_candidate(cleaned)
    parsed = urlparse(normalized)

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise HTTPException(status_code=400, detail="Unable to extract a valid hostname from the provided URL.")

    scheme = parsed.scheme.lower()
    port = parsed.port
    path = parsed.path or "/"
    query = parsed.query or ""

    labels = [lbl for lbl in hostname.split(".") if lbl]
    tld = labels[-1] if len(labels) >= 2 else ""
    registered_domain = _extract_registered_domain(hostname)
    reg_labels = registered_domain.split(".") if registered_domain else []
    subdomain_labels = labels[: max(0, len(labels) - len(reg_labels))]
    subdomain_depth = len(subdomain_labels)

    shortener_set = set(DEFAULT_SHORTENERS)
    if custom_shorteners:
        shortener_set.update(d.strip().lower() for d in custom_shorteners if d.strip())

    indicators: list[dict[str, Any]] = []
    recommendations: list[str] = []
    risk_score = 0
    homograph_attack = False
    punycode_detected = False

    def add_indicator(
        ind_id: str,
        name: str,
        status: str,
        severity: str,
        weight: int,
        detail: str,
    ) -> None:
        nonlocal risk_score
        risk_score += weight
        indicators.append(
            {
                "id": ind_id,
                "name": name,
                "status": status,
                "severity": severity,
                "weight": weight,
                "detail": detail,
            }
        )

    # 1. HTTPS / malformed scheme check
    if was_malformed:
        add_indicator(
            "URL_MALFORMED_SCHEME",
            "Malformed Protocol Scheme",
            "FAIL",
            "high",
            16,
            f"URL scheme is malformed (missing '//' or invalid slashes) and was normalized from '{cleaned}' to '{normalized}'.",
        )
        recommendations.append("Treat malformed URLs missing '//' (e.g., 'http:example.xyz') as suspicious obfuscation attempts.")

    if scheme == "https" and had_scheme:
        add_indicator(
            "URL_HTTPS",
            "Transport Security (HTTPS)",
            "PASS",
            "info",
            0,
            "URL uses encrypted HTTPS transport.",
        )
    elif not had_scheme:
        add_indicator(
            "URL_NO_SCHEME",
            "Missing Protocol Scheme",
            "WARNING",
            "medium",
            10,
            "No protocol was specified; normalized with assumed unencrypted HTTP.",
        )
        recommendations.append("Verify the site enforces HTTPS before entering any credentials.")
    else:
        add_indicator(
            "URL_INSECURE_SCHEME",
            "Unencrypted Protocol",
            "FAIL",
            "high",
            20,
            f"URL uses '{scheme}://' instead of HTTPS, exposing traffic to interception.",
        )
        recommendations.append("Avoid submitting passwords or personal data over non-HTTPS links.")

    # 2. IP-host & credential '@' obfuscation
    is_ip, ip_reason = _is_ip_or_obfuscated_ip(hostname)
    if is_ip:
        add_indicator(
            "URL_IP_HOST",
            "IP-Based / Obfuscated Host",
            "FAIL",
            "high",
            28,
            f"{ip_reason}. Legitimate public services rarely ask users to visit raw IP addresses.",
        )
        recommendations.append("Do not trust login or payment links hosted directly on raw or obfuscated IP addresses.")
    else:
        add_indicator(
            "URL_IP_HOST",
            "Hostname Structure",
            "PASS",
            "info",
            0,
            f"Uses standard domain name '{hostname}' rather than a raw IP address.",
        )

    if "@" in (parsed.netloc or ""):
        add_indicator(
            "URL_AT_OBFUSCATION",
            "Credential '@' Authority Trick",
            "FAIL",
            "critical",
            28,
            "The '@' symbol in the URL authority masks the true destination hostname.",
        )
        recommendations.append("Treat URLs containing '@' in the host section as high-risk redirection/spoofing attempts.")

    # 3. TLD reputation — INFORMATIONAL ONLY.
    #    The risk score is driven by URL/domain deception techniques (homoglyph/mixed-script,
    #    punycode, typosquatting, '@', IP hosts, redirects, login lures), never by the TLD itself.
    if not is_ip and tld:
        if tld in HIGH_ABUSE_TLDS:
            add_indicator(
                "URL_SUSPICIOUS_TLD",
                "High-Abuse Top-Level Domain (Informational)",
                "WARNING",
                "info",
                0,
                f"TLD '.{tld}' is frequently abused, but the TLD alone does not raise the score — reported for context only.",
            )
        elif tld in SUSPICIOUS_TLDS:
            add_indicator(
                "URL_SUSPICIOUS_TLD",
                "Low-Reputation Top-Level Domain (Informational)",
                "WARNING",
                "info",
                0,
                f"TLD '.{tld}' is on the local watchlist, but the TLD alone does not raise the score — reported for context only.",
            )
        else:
            add_indicator(
                "URL_SUSPICIOUS_TLD",
                "Top-Level Domain Reputation",
                "PASS",
                "info",
                0,
                f"TLD '.{tld}' is not on the local high-abuse watchlist.",
            )

    # 4. Subdomain depth
    if not is_ip:
        if subdomain_depth >= 3:
            add_indicator(
                "URL_SUBDOMAIN_DEPTH",
                "Excessive Subdomain Depth",
                "FAIL",
                "high",
                18,
                f"Detected {subdomain_depth} nested subdomain levels ({'.'.join(subdomain_labels)}), commonly used to hide the true registered domain '{registered_domain}'.",
            )
            recommendations.append(f"Check the true root domain ('{registered_domain}') rather than the leading subdomain text.")
        elif subdomain_depth == 2:
            add_indicator(
                "URL_SUBDOMAIN_DEPTH",
                "Elevated Subdomain Depth",
                "WARNING",
                "low",
                8,
                f"Detected 2 subdomain levels ({'.'.join(subdomain_labels)}) under '{registered_domain}'.",
            )
        else:
            add_indicator(
                "URL_SUBDOMAIN_DEPTH",
                "Subdomain Depth",
                "PASS",
                "info",
                0,
                f"Normal subdomain depth ({subdomain_depth} level{'s' if subdomain_depth != 1 else ''}).",
            )

    # 4b. Excessive hyphenation in the hostname
    host_hyphen_count = hostname.count("-")
    if not is_ip and host_hyphen_count >= 3:
        add_indicator(
            "URL_HYPHEN_HEAVY",
            "Excessive Hyphenation in Hostname",
            "WARNING",
            "medium",
            12,
            f"Hostname contains {host_hyphen_count} hyphens, a pattern frequently seen in lookalike and disposable phishing domains.",
        )
        recommendations.append("Treat heavily hyphenated hostnames (e.g. 'secure-login-verify-account') as suspicious.")

    # 5. Phishing keywords & brand impersonation
    tokens_host = set(re.findall(r"[a-z0-9]+", hostname))
    tokens_path_query = set(re.findall(r"[a-z0-9]+", f"{path} {query}".lower()))
    matched_keywords = sorted((tokens_host | tokens_path_query) & URL_PHISHING_KEYWORDS)
    if len(matched_keywords) >= 3:
        add_indicator(
            "URL_PHISHING_KEYWORDS",
            "High-Density Phishing Keywords",
            "FAIL",
            "high",
            22,
            f"Found {len(matched_keywords)} credential/urgency keywords in URL: {', '.join(matched_keywords[:6])}.",
        )
        recommendations.append("Navigate directly to the service by typing its official domain instead of clicking embedded account-verification URLs.")
    elif len(matched_keywords) >= 1:
        add_indicator(
            "URL_PHISHING_KEYWORDS",
            "Sensitive Action Keywords",
            "WARNING",
            "low",
            7,
            f"Contains sensitive keywords ({', '.join(matched_keywords[:5])}); verify domain authenticity.",
        )
    else:
        add_indicator(
            "URL_PHISHING_KEYWORDS",
            "Phishing Keywords",
            "PASS",
            "info",
            0,
            "No common credential-lure keywords detected in the URL.",
        )

    impersonated_brands: list[str] = []
    host_tokens = set(re.findall(r"[a-z0-9]+", hostname))
    path_tokens = set(re.findall(r"[a-z0-9]+", path.lower()))
    combined_tokens = host_tokens | path_tokens
    combined_lower = f"{hostname}{path}".lower()
    for brand, official_domains in BRAND_DOMAINS.items():
        if registered_domain in official_domains:
            continue
        if brand in EXACT_TOKEN_BRANDS or len(brand) < 5:
            matched_brand = brand in combined_tokens
        else:
            matched_brand = brand in combined_lower
        if matched_brand:
            impersonated_brands.append(brand)

    homoglyph_hits = _detect_homoglyph_brands(hostname, registered_domain=registered_domain)
    if homoglyph_hits:
        homograph_attack = True
        pairs = ", ".join(f"'{h['token']}' → '{h['brand']}'" for h in homoglyph_hits[:4])
        add_indicator(
            "URL_HOMOGLYPH_BRAND",
            "Lookalike / Homoglyph Brand Spoofing",
            "FAIL",
            "critical",
            45,
            f"Hostname contains visual lookalike brand substitution(s): {pairs} on unofficial domain '{registered_domain}'.",
        )
        recommendations.append(
            f"Domain '{registered_domain}' mimics a known brand using character substitution ({pairs}) — do not visit or enter credentials."
        )

    if impersonated_brands:
        add_indicator(
            "URL_BRAND_IMPERSONATION",
            "Brand Impersonation Mismatch",
            "FAIL",
            "critical",
            26,
            f"URL references brand(s) ({', '.join(impersonated_brands)}) while hosted on unofficial domain '{registered_domain}'.",
        )
        recommendations.append(f"Domain '{registered_domain}' is not an official {', '.join(impersonated_brands)} domain—do not enter credentials.")

    # 5b. Edit-distance typosquatting of known brands (gogle, amzon, microsft)
    typosquat_hits = _detect_typosquat_brands(hostname, registered_domain)
    if typosquat_hits:
        pairs = ", ".join(f"'{h['token']}' ≈ '{h['brand']}'" for h in typosquat_hits[:4])
        add_indicator(
            "URL_TYPOSQUAT",
            "Typosquatting / Lookalike Domain",
            "FAIL",
            "critical",
            26,
            f"Registered domain label closely misspells known brand(s): {pairs} on unofficial domain '{registered_domain}'.",
        )
        recommendations.append(f"Domain '{registered_domain}' is a misspelling (typosquat) of a known brand — do not enter credentials.")

    # 5c. Mixed-script (Latin + Cyrillic/Greek) homograph host
    mixed_script_tokens = _detect_mixed_script(cleaned)
    if mixed_script_tokens:
        homograph_attack = True
        add_indicator(
            "URL_MIXED_SCRIPT",
            "Mixed-Script Homograph Host",
            "FAIL",
            "critical",
            45,
            f"Hostname mixes Latin with Cyrillic/Greek characters in token(s): {', '.join(mixed_script_tokens[:3])} — a homograph spoofing technique.",
        )
        recommendations.append("Hostname mixes writing systems (Latin + Cyrillic/Greek); treat it as a homograph spoof and do not visit it.")

    # 6. Extra structural signals: Punycode, shortener, encoding, length, non-standard port
    if "xn--" in hostname:
        punycode_detected = True
        idn_spoof = _detect_idn_brand_spoof(hostname, registered_domain)
        if idn_spoof:
            homograph_attack = True
            pairs = ", ".join(f"'{h['token']}' → '{h['brand']}'" for h in idn_spoof["hits"][:3])
            punycode_detail = (
                f"Hostname '{hostname}' uses Punycode (xn--) which decodes to '{idn_spoof['decoded']}', "
                f"a lookalike of known brand(s): {pairs}."
            )
        else:
            punycode_detail = (
                f"Hostname '{hostname}' uses Punycode (xn--), which can disguise lookalike international characters."
            )
        add_indicator(
            "URL_PUNYCODE",
            "Punycode / IDN Homograph Risk",
            "FAIL",
            "critical" if idn_spoof else "high",
            45,
            punycode_detail,
        )
        recommendations.append("Inspect internationalized (xn--) domains carefully for lookalike character substitution.")
        if idn_spoof:
            recommendations.append(
                f"Punycode host '{hostname}' decodes to '{idn_spoof['decoded']}', which mimics a known brand — do not enter credentials."
            )

    if hostname in shortener_set or registered_domain in shortener_set:
        add_indicator(
            "URL_SHORTENER",
            "URL Shortener Concealment",
            "WARNING",
            "medium",
            14,
            f"Host '{hostname}' is a URL shortener that conceals the final destination.",
        )
        recommendations.append("Expand shortened links with a link preview tool before visiting them.")

    pct_encoded = re.findall(r"%[0-9a-fA-F]{2}", cleaned)
    if len(pct_encoded) >= 6:
        add_indicator(
            "URL_ENCODING",
            "Heavy Percent-Encoding",
            "WARNING",
            "medium",
            10,
            f"URL contains {len(pct_encoded)} percent-encoded sequences, which may obscure path or redirect parameters.",
        )

    redirect_params = _detect_open_redirect(query)
    if redirect_params:
        add_indicator(
            "URL_OPEN_REDIRECT",
            "Open-Redirect Parameter",
            "WARNING",
            "medium",
            16,
            f"URL carries redirect-style parameter(s) pointing to another destination: {', '.join(redirect_params[:3])}.",
        )
        recommendations.append("Inspect redirect/next/url parameters — they can silently forward you to an attacker-controlled site.")

    if len(cleaned) > 120:
        add_indicator(
            "URL_LENGTH",
            "Excessive URL Length",
            "WARNING",
            "low",
            8,
            f"URL is {len(cleaned)} characters long; overly long URLs are often used to push malicious parameters out of view.",
        )

    if port is not None and port not in (80, 443):
        add_indicator(
            "URL_PORT",
            "Non-Standard Port",
            "WARNING",
            "medium",
            10,
            f"URL specifies non-standard port :{port}.",
        )

    if not recommendations:
        recommendations.append("No major structural red flags found; still verify the domain matches your intended destination.")

    final_score = max(0, min(100, risk_score))
    # Guaranteed floor: a detected homograph (mixed-script / homoglyph brand / decoded IDN
    # brand spoof) must never present as Low. Homograph attacks land in the Critical band;
    # a bare Punycode (xn--) host is held at the same high floor as mixed-script spoofs.
    if homograph_attack:
        final_score = max(final_score, 88)
    elif punycode_detected:
        final_score = max(final_score, 85)
    verdict = classify_risk(final_score)

    return {
        "url": cleaned,
        "normalized_url": normalized,
        "parsed": {
            "protocol": scheme,
            "hostname": hostname,
            "registered_domain": registered_domain,
            "subdomains": subdomain_labels,
            "subdomain_depth": subdomain_depth,
            "tld": tld,
            "port": port,
            "pathname": path,
            "query": query,
        },
        "risk_score": final_score,
        "verdict": verdict,
        "indicators": indicators,
        "recommendations": list(dict.fromkeys(recommendations)),
    }


def _extract_email_address(raw: str | None) -> tuple[str | None, str | None]:
    if not raw:
        return None, None
    match = EMAIL_ADDR_REGEX.search(raw)
    if not match:
        return None, None
    return match.group(0).lower(), match.group(2).lower()


def _parse_header_value(headers_text: str, header_name: str) -> str | None:
    pattern = re.compile(rf"^{re.escape(header_name)}\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
    match = pattern.search(headers_text)
    return match.group(1).strip() if match else None


def _extract_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip() or None
    return None


def get_optional_user(
    authorization: str | None = Header(default=None),
) -> dict[str, Any] | None:
    """Resolve the logged-in user from Authorization Bearer token, or None for Guest access."""
    token = _extract_bearer_token(authorization)
    if not token:
        return None
    return database.get_user_by_token(token)


def get_required_user(
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """Require a valid active session token."""
    user = get_optional_user(authorization)
    if user is None:
        raise HTTPException(status_code=401, detail="Not authenticated. Please sign in.")
    return user


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@app.post("/api/auth/register")
def auth_register(payload: RegisterRequest) -> dict[str, Any]:
    full_name = payload.full_name.strip()
    email = payload.email.strip().lower()
    if len(full_name) < 2:
        raise HTTPException(status_code=400, detail="Full name must be at least 2 characters.")
    if not EMAIL_ADDR_REGEX.fullmatch(email):
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    if len(payload.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters.")
    if database.get_user_by_email(email) is not None:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    user = database.create_user(full_name=full_name, email=email, password=payload.password)
    token = database.create_session(user["id"])
    return {
        "token": token,
        "user": user,
    }


@app.post("/api/auth/login")
def auth_login(payload: LoginRequest) -> dict[str, Any]:
    user = database.authenticate_user(payload.email, payload.password)
    if user is None:
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    token = database.create_session(user["id"])
    return {
        "token": token,
        "user": user,
    }


@app.post("/api/auth/logout")
def auth_logout(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    token = _extract_bearer_token(authorization)
    if token:
        database.delete_session(token)
    return {"status": "logged_out"}


@app.get("/api/auth/me")
def auth_me(user: dict[str, Any] = Depends(get_required_user)) -> dict[str, Any]:
    return {"user": user}


@app.get("/api/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "app": APP_NAME,
        "version": APP_VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "database": database.get_db_status(),
        "active_modules": ACTIVE_MODULES,
    }


@app.post("/api/analyze/url")
def analyze_url(
    payload: UrlAnalyzeRequest,
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    result = _evaluate_url(payload.url, payload.custom_shorteners)
    record = database.insert_scan_record(
        user_id=user["id"] if user else None,
        tool_name="url_analyzer",
        target_summary=result["normalized_url"],
        risk_score=result["risk_score"],
        verdict=result["verdict"],
        details={
            "parsed": result["parsed"],
            "indicators": result["indicators"],
            "recommendations": result["recommendations"],
        },
    )
    return {
        "id": record["id"],
        "tool_name": record["tool_name"],
        "created_at": record["created_at"],
        **result,
    }


@app.post("/api/analyze/phishing")
def analyze_phishing(
    payload: PhishingAnalyzeRequest,
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    text = (payload.text or "").strip()
    opt_url = (payload.url or "").strip()
    if not text and not opt_url:
        raise HTTPException(status_code=400, detail="Provide suspicious text, a URL, or both to analyze.")

    combined_text = f"{text}\n{opt_url}".strip()
    lower_text = combined_text.lower()

    indicators: list[dict[str, Any]] = []
    recommendations: list[str] = []
    risk_score = 0

    def add_indicator(ind_id: str, name: str, severity: str, weight: int, evidence: str) -> None:
        nonlocal risk_score
        risk_score += weight
        indicators.append(
            {
                "id": ind_id,
                "name": name,
                "status": "FAIL" if severity in ("high", "critical") else "WARNING",
                "severity": severity,
                "weight": weight,
                "detail": evidence,
            }
        )

    # 1. Urgency tactics
    urgency_patterns = [
        r"\b(urgent|immediately|act now|right away|final notice|final warning)\b",
        r"\b(within\s+\d+\s*(hours?|hrs?|minutes?|days?))\b",
        r"\b(account\s+(?:will be|has been|is)\s+(?:suspended|locked|disabled|terminated|closed))\b",
        r"\b(unauthorized\s+(?:login|access|activity|transaction))\b",
        r"\b(action required|immediate attention|expire[sd]?\s+today)\b",
    ]
    urgency_hits: list[str] = []
    for pat in urgency_patterns:
        for m in re.finditer(pat, lower_text):
            urgency_hits.append(m.group(0))
    if urgency_hits:
        unique_hits = list(dict.fromkeys(urgency_hits))[:5]
        weight = 22 if len(unique_hits) >= 2 else 14
        add_indicator(
            "PHISH_URGENCY",
            "Urgency & Coercion Tactics",
            "high" if weight >= 20 else "medium",
            weight,
            f"Detected time-pressure or threat phrasing: {', '.join(unique_hits)}.",
        )
        recommendations.append("Pause and verify urgent account threats through an official channel before clicking any link.")

    # 2. Credential harvesting
    cred_patterns = [
        r"\b(verify\s+your\s+(?:account|identity|password|credentials|email|billing))\b",
        r"\b(confirm\s+your\s+(?:password|identity|account|banking|card|pin))\b",
        r"\b(enter\s+your\s+(?:password|pin|otp|one-time\s+code|ssn|social\s+security))\b",
        r"\b(update\s+your\s+(?:payment|billing|bank|card|login)\s+(?:details|information|info))\b",
        r"\b(click\s+(?:here|below|the\s+link)\s+to\s+(?:login|sign\s*in|verify|unlock|restore))\b",
        r"\b(reset\s+your\s+password|sso\s+login|re-?authenticate)\b",
    ]
    cred_hits: list[str] = []
    for pat in cred_patterns:
        for m in re.finditer(pat, lower_text):
            cred_hits.append(m.group(0))
    if cred_hits:
        unique_hits = list(dict.fromkeys(cred_hits))[:5]
        weight = 26 if len(unique_hits) >= 2 else 18
        add_indicator(
            "PHISH_CREDENTIALS",
            "Credential Harvesting Lure",
            "critical" if weight >= 24 else "high",
            weight,
            f"Requests sensitive authentication or billing data: {', '.join(unique_hits)}.",
        )
        recommendations.append("Never enter passwords, OTP codes, or payment card details from an unsolicited message link.")

    # 3. Financial / reward / social engineering lures
    lure_patterns = [
        r"\b(wire\s+transfer|gift\s+cards?|crypto(?:currency)?|bitcoin|usdt)\b",
        r"\b(unclaimed\s+(?:refund|prize|inheritance|package)|you\s+have\s+won|lottery)\b",
        r"\b(overdue\s+invoice|tax\s+refund|customs\s+fee|delivery\s+fee)\b",
    ]
    lure_hits: list[str] = []
    for pat in lure_patterns:
        for m in re.finditer(pat, lower_text):
            lure_hits.append(m.group(0))
    if lure_hits:
        unique_hits = list(dict.fromkeys(lure_hits))[:4]
        add_indicator(
            "PHISH_FINANCIAL_LURE",
            "Financial or Prize Lure",
            "medium",
            14,
            f"Detected common scam/payment lure terminology: {', '.join(unique_hits)}.",
        )
        recommendations.append("Independently confirm payment, refund, or delivery requests via the vendor's known website or phone number.")

    # 4. Extract standard, malformed (missing //), www., and bare domain URLs & evaluate them
    candidates = _extract_url_candidates(text, extra_url=opt_url)

    url_analyses: list[dict[str, Any]] = []
    max_url_risk = 0
    malformed_urls: list[str] = []
    flagged_tlds: list[str] = []
    url_keywords_found: set[str] = set()
    url_homoglyphs: list[dict[str, str]] = []
    url_typosquats: list[dict[str, str]] = []
    url_mixed_scripts: list[str] = []
    url_redirects: list[str] = []
    url_idn_spoof: list[dict[str, Any]] = []
    url_punycode = False

    for cand in candidates:
        if cand["was_malformed"]:
            malformed_urls.append(f"{cand['raw']} → {cand['normalized']}")
        try:
            u_res = _evaluate_url(cand["raw"])
            parsed_info = u_res["parsed"]
            reg_dom = parsed_info["registered_domain"]
            tld = parsed_info["tld"]
            url_analyses.append(
                {
                    "url": u_res["normalized_url"],
                    "registered_domain": reg_dom,
                    "risk_score": u_res["risk_score"],
                    "verdict": u_res["verdict"],
                }
            )
            max_url_risk = max(max_url_risk, u_res["risk_score"])

            if tld and tld in SUSPICIOUS_TLDS:
                flagged_tlds.append(f".{tld} ({reg_dom})")

            url_tokens = set(
                re.findall(
                    r"[a-z0-9]+",
                    f"{parsed_info['hostname']} {parsed_info['pathname']} {parsed_info['query']}".lower(),
                )
            )
            url_keywords_found.update(url_tokens & URL_PHISHING_KEYWORDS)

            for hit in _detect_homoglyph_brands(parsed_info["hostname"], registered_domain=reg_dom):
                if hit not in url_homoglyphs:
                    url_homoglyphs.append(hit)

            for hit in _detect_typosquat_brands(parsed_info["hostname"], reg_dom):
                if hit not in url_typosquats:
                    url_typosquats.append(hit)

            for token in _detect_mixed_script(cand["raw"]):
                if token not in url_mixed_scripts:
                    url_mixed_scripts.append(token)

            for param in _detect_open_redirect(parsed_info["query"]):
                if param not in url_redirects:
                    url_redirects.append(param)

            if "xn--" in parsed_info["hostname"]:
                url_punycode = True
                idn_spoof = _detect_idn_brand_spoof(parsed_info["hostname"], reg_dom)
                if idn_spoof and idn_spoof not in url_idn_spoof:
                    url_idn_spoof.append(idn_spoof)
        except HTTPException:
            continue

    if malformed_urls:
        add_indicator(
            "PHISH_MALFORMED_URL",
            "Malformed URL Structure",
            "high",
            16,
            f"Detected malformed URL missing '//' (normalized for analysis): {', '.join(malformed_urls[:3])}.",
        )
        recommendations.append("Treat malformed links missing '//' (such as 'http:example.xyz/auth') as obfuscated phishing lures.")

    if flagged_tlds:
        unique_tlds = list(dict.fromkeys(flagged_tlds))[:4]
        add_indicator(
            "PHISH_SUSPICIOUS_TLD",
            "Suspicious Top-Level Domain (Informational)",
            "info",
            0,
            f"Link(s) use frequently-abused TLD(s): {', '.join(unique_tlds)}. The TLD is reported for context only and does not raise the risk score.",
        )

    if url_typosquats:
        pairs = ", ".join(f"'{h['token']}' ≈ '{h['brand']}'" for h in url_typosquats[:4])
        add_indicator(
            "PHISH_URL_TYPOSQUAT",
            "Typosquatting / Lookalike Domain",
            "critical",
            26,
            f"Linked domain closely misspells known brand(s): {pairs}.",
        )
        recommendations.append("Verify the exact spelling of the domain — it is a lookalike (typosquat) of a trusted brand.")

    if url_mixed_scripts:
        add_indicator(
            "PHISH_URL_MIXED_SCRIPT",
            "Mixed-Script Homograph Link",
            "critical",
            45,
            f"Linked hostname mixes Latin with Cyrillic/Greek characters: {', '.join(url_mixed_scripts[:3])}.",
        )
        recommendations.append("Linked hostname mixes writing systems (Latin + Cyrillic/Greek) to spoof a brand — do not click it.")

    if url_idn_spoof:
        pairs = ", ".join(
            f"'{h['token']}' → '{h['brand']}'" for spoof in url_idn_spoof for h in spoof["hits"][:3]
        )
        decoded_label = url_idn_spoof[0]["decoded"]
        add_indicator(
            "PHISH_URL_IDN_SPOOF",
            "Punycode Domain Impersonating a Brand",
            "critical",
            45,
            f"Linked Punycode (xn--) hostname decodes to '{decoded_label}', a lookalike of known brand(s): {pairs}.",
        )
        recommendations.append("The linked Punycode (xn--) domain decodes to a lookalike of a trusted brand — do not click it or enter credentials.")

    if url_redirects:
        add_indicator(
            "PHISH_URL_REDIRECT",
            "Open-Redirect Link",
            "medium",
            16,
            f"Linked URL carries redirect-style parameter(s) forwarding to another destination: {', '.join(url_redirects[:3])}.",
        )
        recommendations.append("Beware of redirect/next/url parameters that silently forward you to an attacker-controlled site.")

    if url_keywords_found:
        kw_sorted = sorted(url_keywords_found)
        kw_high = len(kw_sorted) >= 2
        add_indicator(
            "PHISH_KEYWORDS",
            "Phishing Keywords in URL",
            "high" if kw_high else "medium",
            22 if kw_high else 10,
            f"Detected sensitive phishing keyword(s) in URL: {', '.join(kw_sorted[:6])}.",
        )
        recommendations.append("Verify the root domain carefully before entering credentials on links containing login, verify, auth, secure, or account keywords.")

    if max_url_risk >= 40:
        url_weight = 24 if max_url_risk >= 60 else 14
        add_indicator(
            "PHISH_RISKY_URL",
            "Suspicious Embedded Link",
            "high" if max_url_risk >= 60 else "medium",
            url_weight,
            f"Associated URL scored {max_url_risk}/100 in structural security checks.",
        )
        recommendations.append("Do not click the embedded link; inspect the domain or open the official site manually.")

    # 5. Homoglyph / lookalike brand & exact brand impersonation check
    homoglyph_hits = list(url_homoglyphs)
    for hit in _detect_homoglyph_brands(combined_text):
        if hit not in homoglyph_hits:
            homoglyph_hits.append(hit)

    if homoglyph_hits:
        pairs = ", ".join(f"'{h['token']}' → '{h['brand']}'" for h in homoglyph_hits[:4])
        add_indicator(
            "PHISH_HOMOGLYPH_BRAND",
            "Lookalike / Homoglyph Brand Impersonation",
            "critical",
            45,
            f"Detected lookalike or homoglyph brand name(s): {pairs}.",
        )
        recommendations.append("Double-check every character of the domain name for lookalike substitutions (e.g., 0→o, 1→l, rn→m).")

    mentioned_brands = _match_brands_in_text(lower_text)
    if mentioned_brands:
        mismatched = False
        for ua in url_analyses:
            reg = ua["registered_domain"]
            for brand in mentioned_brands:
                if reg and reg not in BRAND_DOMAINS[brand]:
                    mismatched = True
        if mismatched:
            add_indicator(
                "PHISH_BRAND_MISMATCH",
                "Brand Impersonation with Mismatched Domain",
                "critical",
                26,
                f"Message references {', '.join(mentioned_brands)} while linking to an unrelated domain.",
            )
            recommendations.append(f"Official {', '.join(mentioned_brands)} messages link only to verified company domains.")
        elif urgency_hits or cred_hits:
            add_indicator(
                "PHISH_BRAND_IMPERSONATION",
                "Targeted Brand Impersonation",
                "medium",
                12,
                f"References well-known brand(s) ({', '.join(mentioned_brands)}) alongside urgency or credential prompts.",
            )

    # 6. Pressure formatting (excessive ALL-CAPS or exclamation marks)
    caps_words = re.findall(r"\b[A-Z]{4,}\b", text)
    if len(caps_words) >= 4 or text.count("!") >= 4:
        add_indicator(
            "PHISH_PRESSURE_STYLE",
            "High-Pressure Formatting",
            "low",
            6,
            "Excessive capitalization or exclamation marks often accompany social engineering lures.",
        )

    final_score = max(0, min(100, risk_score))
    # Guaranteed floor: any homograph attack (mixed-script / homoglyph brand / decoded IDN
    # brand spoof) must land in the Critical band, and a bare Punycode (xn--) host is held at
    # the same high floor as a mixed-script spoof — never Low.
    if url_mixed_scripts or homoglyph_hits or url_idn_spoof:
        final_score = max(final_score, 88)
    elif url_punycode:
        final_score = max(final_score, 85)
    verdict = classify_risk(final_score)

    if not indicators:
        indicators.append(
            {
                "id": "PHISH_CLEAN",
                "name": "Heuristic Screening Passed",
                "status": "PASS",
                "severity": "info",
                "weight": 0,
                "detail": "No urgency, credential harvesting, or brand impersonation triggers matched.",
            }
        )
        recommendations.append("No phishing indicators detected by local heuristics; remain cautious with unexpected senders.")

    summary = (
        f"{len([i for i in indicators if i['status'] != 'PASS'])} phishing indicator(s) triggered "
        f"(risk score {final_score}/100 — {verdict})."
    )
    preview = (text[:90] + "...") if len(text) > 90 else (text or opt_url)

    record = database.insert_scan_record(
        user_id=user["id"] if user else None,
        tool_name="phishing_detector",
        target_summary=f"Message: {preview}",
        risk_score=final_score,
        verdict=verdict,
        details={
            "summary": summary,
            "extracted_urls": url_analyses,
            "indicators": indicators,
            "recommendations": list(dict.fromkeys(recommendations)),
        },
    )

    return {
        "id": record["id"],
        "tool_name": record["tool_name"],
        "created_at": record["created_at"],
        "risk_score": final_score,
        "verdict": verdict,
        "summary": summary,
        "extracted_urls": url_analyses,
        "indicators": indicators,
        "recommendations": list(dict.fromkeys(recommendations)),
    }


@app.post("/api/analyze/email")
def analyze_email(
    payload: EmailAnalyzeRequest,
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    headers_text = payload.headers or ""
    body_text = payload.body or ""
    sender_raw = payload.sender or _parse_header_value(headers_text, "From") or ""
    reply_to_raw = payload.reply_to or _parse_header_value(headers_text, "Reply-To") or ""
    return_path_raw = _parse_header_value(headers_text, "Return-Path") or ""
    subject = payload.subject or _parse_header_value(headers_text, "Subject") or ""

    if not any([sender_raw.strip(), reply_to_raw.strip(), subject.strip(), headers_text.strip(), body_text.strip(), payload.attachments]):
        raise HTTPException(status_code=400, detail="Provide email headers, sender metadata, or body text to analyze.")

    sender_addr, sender_domain = _extract_email_address(sender_raw)
    reply_addr, reply_domain = _extract_email_address(reply_to_raw)
    _, return_path_domain = _extract_email_address(return_path_raw)

    indicators: list[dict[str, Any]] = []
    recommendations: list[str] = []
    risk_score = 0

    def add_indicator(ind_id: str, name: str, status: str, severity: str, weight: int, detail: str) -> None:
        nonlocal risk_score
        risk_score += weight
        indicators.append(
            {
                "id": ind_id,
                "name": name,
                "status": status,
                "severity": severity,
                "weight": weight,
                "detail": detail,
            }
        )

    # 1. Parse SPF, DKIM, DMARC markers from pasted headers
    auth_markers: dict[str, dict[str, str]] = {}
    headers_lower = headers_text.lower()
    for proto in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{proto}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)\b", headers_lower)
        if not match and proto == "spf":
            rec_spf = re.search(r"received-spf\s*:\s*(pass|fail|softfail|neutral|none|temperror|permerror)", headers_lower)
            match = rec_spf
        if match:
            status_val = match.group(1)
            auth_markers[proto.upper()] = {"status": status_val, "evidence": match.group(0)}
            if status_val in ("fail", "permerror"):
                add_indicator(
                    f"EMAIL_{proto.upper()}_FAIL",
                    f"{proto.upper()} Authentication Failed",
                    "FAIL",
                    "high",
                    20,
                    f"Header indicates '{match.group(0)}', suggesting potential sender spoofing.",
                )
                recommendations.append(f"Treat emails failing {proto.upper()} authentication as high risk for spoofing.")
            elif status_val in ("softfail", "none", "neutral"):
                add_indicator(
                    f"EMAIL_{proto.upper()}_WEAK",
                    f"{proto.upper()} Weak / Missing Policy",
                    "WARNING",
                    "medium",
                    8,
                    f"Header indicates '{match.group(0)}', providing weak sender assurance.",
                )
            else:
                add_indicator(
                    f"EMAIL_{proto.upper()}_PASS",
                    f"{proto.upper()} Header Marker",
                    "PASS",
                    "info",
                    0,
                    f"Pasted header reports '{match.group(0)}' (text-parsed; not live DNS-verified).",
                )
        else:
            auth_markers[proto.upper()] = {
                "status": "not_found",
                "evidence": f"No {proto.upper()} marker found in pasted headers.",
            }

    # 2. From vs Reply-To & Return-Path alignment
    domain_mismatch = False
    if sender_domain and reply_domain and sender_domain != reply_domain:
        domain_mismatch = True
        add_indicator(
            "EMAIL_REPLY_TO_MISMATCH",
            "From vs. Reply-To Domain Mismatch",
            "FAIL",
            "high",
            22,
            f"Sender domain '{sender_domain}' differs from Reply-To domain '{reply_domain}'—a classic BEC/phishing redirect technique.",
        )
        recommendations.append("Do not reply to this message; verify the sender via a known out-of-band address.")
    elif sender_domain and reply_domain:
        add_indicator(
            "EMAIL_REPLY_TO_ALIGNED",
            "From & Reply-To Alignment",
            "PASS",
            "info",
            0,
            f"Sender and Reply-To domains align ({sender_domain}).",
        )

    if sender_domain and return_path_domain and sender_domain != return_path_domain:
        add_indicator(
            "EMAIL_RETURN_PATH_MISMATCH",
            "From vs. Return-Path Mismatch",
            "WARNING",
            "medium",
            10,
            f"From domain '{sender_domain}' does not match Return-Path domain '{return_path_domain}'.",
        )

    # Display name spoofing (brand mentioned in display name but mismatched sender domain)
    if sender_raw and sender_domain:
        sender_reg = _extract_registered_domain(sender_domain)
        display_part = sender_raw.split("<")[0].lower() if "<" in sender_raw else ""
        for brand, official_domains in BRAND_DOMAINS.items():
            if brand in display_part and sender_reg not in official_domains:
                add_indicator(
                    "EMAIL_DISPLAY_SPOOF",
                    "Display-Name Brand Spoofing",
                    "FAIL",
                    "critical",
                    24,
                    f"Sender display name references '{brand}' but originates from unofficial domain '{sender_domain}'.",
                )
                recommendations.append("Inspect the full sender address inside angle brackets rather than trusting the display name.")
                break

    # 3. Social engineering triggers in subject & body
    combined_content = f"{subject}\n{body_text}".lower()
    se_rules = [
        ("EMAIL_SE_URGENCY", "Urgency & Account Threat", "high", 15,
         r"\b(urgent|immediately|24\s*hours|account\s+suspended|final\s+notice|action\s+required|expire[sd]?)\b"),
        ("EMAIL_SE_CREDENTIALS", "Credential / Verification Lure", "high", 18,
         r"\b(verify\s+your\s+(?:account|password|identity)|reset\s+password|confirm\s+credentials|login\s+below|otp|mfa\s+code)\b"),
        ("EMAIL_SE_BEC", "Wire Transfer / Invoice / BEC Lure", "high", 18,
         r"\b(wire\s+transfer|updated\s+bank\s+details|urgent\s+invoice|gift\s+cards?|confidential\s+request|ceo|cfo|payroll\s+update)\b"),
    ]
    for rule_id, rule_name, sev, weight, pattern in se_rules:
        matches = list(dict.fromkeys(m.group(0) for m in re.finditer(pattern, combined_content)))
        if matches:
            add_indicator(
                rule_id,
                rule_name,
                "FAIL",
                sev,
                weight,
                f"Matched social engineering cues: {', '.join(matches[:4])}.",
            )
            recommendations.append("Confirm unusual payment, credential, or executive requests through a separate verified channel.")

    # 4. Attachment filename checks
    for att in payload.attachments:
        att_clean = att.strip()
        if not att_clean:
            continue
        lower_att = att_clean.lower()
        parts = lower_att.split(".")
        ext = f".{parts[-1]}" if len(parts) > 1 else ""
        if len(parts) >= 3 and ext in DANGEROUS_EXTENSIONS:
            add_indicator(
                "EMAIL_DOUBLE_EXT",
                "Dangerous Double-Extension Attachment",
                "FAIL",
                "critical",
                28,
                f"Attachment '{att_clean}' disguises an executable/script ({ext}) behind a decoy extension.",
            )
            recommendations.append(f"Never open attachment '{att_clean}'; quarantine and report it immediately.")
        elif ext in DANGEROUS_EXTENSIONS:
            add_indicator(
                "EMAIL_DANGEROUS_ATT",
                "High-Risk Executable Attachment",
                "FAIL",
                "high",
                22,
                f"Attachment '{att_clean}' uses high-risk extension '{ext}'.",
            )
            recommendations.append(f"Do not execute '{att_clean}' from email.")
        elif ext in MACRO_EXTENSIONS:
            add_indicator(
                "EMAIL_MACRO_ATT",
                "Macro-Enabled Document Attachment",
                "WARNING",
                "medium",
                14,
                f"Attachment '{att_clean}' supports Office macros ({ext}), a common malware delivery vector.",
            )
            recommendations.append("Keep Office macros disabled when opening untrusted attachments.")

    # 5. Suspicious links inside email body
    body_urls = list(dict.fromkeys(m.group(0).rstrip(".,);!?'\"") for m in URL_REGEX.finditer(body_text)))[:5]
    flagged_urls: list[dict[str, Any]] = []
    for u in body_urls:
        try:
            u_res = _evaluate_url(u)
            if u_res["risk_score"] >= 35:
                flagged_urls.append(
                    {
                        "url": u_res["normalized_url"],
                        "risk_score": u_res["risk_score"],
                        "verdict": u_res["verdict"],
                    }
                )
        except HTTPException:
            continue

    if flagged_urls:
        add_indicator(
            "EMAIL_RISKY_LINKS",
            "Suspicious Links in Email Body",
            "FAIL",
            "high",
            16,
            f"Found {len(flagged_urls)} suspicious URL(s) in the email body (highest score: {max(u['risk_score'] for u in flagged_urls)}/100).",
        )
        recommendations.append("Avoid clicking links inside this email; visit the service directly via bookmarks.")

    final_score = max(0, min(100, risk_score))
    verdict = classify_risk(final_score)

    if not recommendations:
        recommendations.append("No major email header or social engineering red flags detected; verify sender identity if unexpected.")

    target_summary = f"Sender: {sender_addr or sender_raw or 'Unknown'}"
    if subject:
        target_summary += f" | Subject: {subject[:80]}"

    record = database.insert_scan_record(
        user_id=user["id"] if user else None,
        tool_name="email_analyzer",
        target_summary=target_summary,
        risk_score=final_score,
        verdict=verdict,
        details={
            "sender_domain": sender_domain,
            "reply_to_domain": reply_domain,
            "domain_mismatch": domain_mismatch,
            "auth_markers": auth_markers,
            "flagged_urls": flagged_urls,
            "indicators": indicators,
            "recommendations": list(dict.fromkeys(recommendations)),
        },
    )

    return {
        "id": record["id"],
        "tool_name": record["tool_name"],
        "created_at": record["created_at"],
        "sender_domain": sender_domain,
        "reply_to_domain": reply_domain,
        "domain_mismatch": domain_mismatch,
        "auth_markers": auth_markers,
        "flagged_urls": flagged_urls,
        "risk_score": final_score,
        "verdict": verdict,
        "indicators": indicators,
        "recommendations": list(dict.fromkeys(recommendations)),
    }


@app.post("/api/analyze/deepfake")
async def analyze_deepfake(
    file: UploadFile = File(...),
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded image file is empty.")
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Image exceeds the 25 MB upload limit.")

    try:
        img = Image.open(BytesIO(raw_bytes))
        img.load()
    except (UnidentifiedImageError, OSError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid or unsupported image file: {exc}") from exc

    img_format = (img.format or "UNKNOWN").upper()
    width, height = img.size
    filename = file.filename or "uploaded_image"

    indicators: list[dict[str, Any]] = []
    recommendations: list[str] = []
    risk_score = 0

    def add_indicator(ind_id: str, name: str, status: str, severity: str, weight: int, detail: str) -> None:
        nonlocal risk_score
        risk_score += weight
        indicators.append(
            {
                "id": ind_id,
                "name": name,
                "status": status,
                "severity": severity,
                "weight": weight,
                "detail": detail,
            }
        )

    # 1. EXIF & AI Metadata Inspection
    exif_map: dict[str, str] = {}
    try:
        raw_exif = img.getexif()
        for tag_id, value in raw_exif.items():
            tag_name = str(ExifTags.TAGS.get(tag_id, tag_id))
            exif_map[tag_name] = str(value)[:200]
    except Exception:
        exif_map = {}

    info_texts: list[str] = []
    for k, v in img.info.items():
        if isinstance(v, (str, bytes)):
            decoded = v.decode("utf-8", errors="ignore") if isinstance(v, bytes) else v
            info_texts.append(f"{k}:{decoded[:1000]}")

    # Also scan first 64 KB of raw file header/XMP for generator signatures
    header_scan_text = (
        " ".join(f"{k}:{v}" for k, v in exif_map.items())
        + " "
        + " ".join(info_texts)
        + " "
        + raw_bytes[:65536].decode("latin-1", errors="ignore")
    ).lower()

    ai_tags_found = [sig for sig in AI_METADATA_SIGNATURES if sig in header_scan_text]
    editor_tags_found = [sig for sig in EDITING_SOFTWARE_SIGNATURES if sig in header_scan_text]
    has_png_prompt_keys = any(k.lower() in {"parameters", "prompt", "workflow"} for k in img.info)
    if has_png_prompt_keys and "stable diffusion / comfyui prompt metadata" not in ai_tags_found:
        ai_tags_found.append("stable diffusion / comfyui prompt metadata")

    camera_tags = [k for k in ("Make", "Model", "DateTimeOriginal", "ExposureTime", "FNumber", "FocalLength") if k in exif_map]

    if ai_tags_found:
        add_indicator(
            "DF_AI_METADATA",
            "AI Generator Metadata Signature",
            "FAIL",
            "critical",
            42,
            f"Detected AI synthesis metadata markers: {', '.join(ai_tags_found[:5])}.",
        )
        recommendations.append("Metadata explicitly references AI image generation software; treat as synthetic unless verified.")
    elif editor_tags_found:
        add_indicator(
            "DF_EDITOR_METADATA",
            "Image Editing Software Metadata",
            "WARNING",
            "medium",
            16,
            f"Detected post-processing tool markers: {', '.join(editor_tags_found[:4])}.",
        )
        recommendations.append("Image was processed by editing software; request the original unedited capture if authenticity matters.")
    elif camera_tags:
        add_indicator(
            "DF_CAMERA_EXIF",
            "Camera EXIF Provenance Present",
            "PASS",
            "info",
            0,
            f"Found camera EXIF fields ({', '.join(camera_tags)}). Note: EXIF can still be forged or copied.",
        )
    else:
        add_indicator(
            "DF_NO_EXIF",
            "Missing Camera EXIF Metadata",
            "WARNING",
            "low",
            12,
            "No camera EXIF tags found. Common in AI outputs, screenshots, and social-media re-uploads.",
        )

    if (width, height) in COMMON_SYNTHETIC_DIMENSIONS:
        add_indicator(
            "DF_SYNTHETIC_DIMENSIONS",
            "Common AI Diffusion Resolution",
            "WARNING",
            "low",
            10,
            f"Dimensions {width}x{height} match a standard AI diffusion output resolution.",
        )

    # Prepare RGB array (downscale very large images for fast deterministic forensics)
    rgb_img = img.convert("RGB")
    max_dim = 1024
    if max(width, height) > max_dim:
        rgb_img.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
    proc_w, proc_h = rgb_img.size
    orig_arr = np.asarray(rgb_img, dtype=np.float32)

    # 2. Error Level Analysis (ELA) using Pillow JPEG recompression + NumPy
    ela_buf = BytesIO()
    rgb_img.save(ela_buf, format="JPEG", quality=90, subsampling=0)
    ela_buf.seek(0)
    resaved_img = Image.open(ela_buf).convert("RGB")
    resaved_arr = np.asarray(resaved_img, dtype=np.float32)

    ela_diff = np.abs(orig_arr - resaved_arr)
    ela_gray = np.mean(ela_diff, axis=2)
    ela_mean = float(np.mean(ela_gray))
    ela_std = float(np.std(ela_gray))
    ela_p95 = float(np.percentile(ela_gray, 95))
    ela_max = float(np.max(ela_gray))

    # Spatial ELA block disparity across a 4x4 grid (detects localized splicing vs uniform compression)
    tile_ela_means: list[float] = []
    grid = 4
    th, tw = max(1, proc_h // grid), max(1, proc_w // grid)
    for gy in range(grid):
        for gx in range(grid):
            tile = ela_gray[gy * th : (gy + 1) * th, gx * tw : (gx + 1) * tw]
            if tile.size > 0:
                tile_ela_means.append(float(np.mean(tile)))
    ela_block_cv = (
        float(np.std(tile_ela_means) / (np.mean(tile_ela_means) + 1e-6))
        if tile_ela_means
        else 0.0
    )

    if ela_block_cv > 0.65 and ela_p95 > 8.0:
        add_indicator(
            "DF_ELA_SPLICING",
            "Localized ELA Compression Disparity",
            "FAIL",
            "high",
            22,
            f"High spatial ELA variation across image regions (CV={ela_block_cv:.2f}, P95={ela_p95:.2f}), which can indicate localized tampering or compositing.",
        )
        recommendations.append("Inspect high-contrast boundaries and facial edges for compositing artifacts.")
    elif ela_mean < 1.0 and ela_std < 1.2:
        add_indicator(
            "DF_ELA_UNIFORM",
            "Abnormally Uniform Compression Surface",
            "WARNING",
            "medium",
            14,
            f"Very low ELA residual (mean={ela_mean:.2f}, std={ela_std:.2f}), typical of flat synthetic renders or heavy smoothing.",
        )
    else:
        add_indicator(
            "DF_ELA_NORMAL",
            "Error Level Analysis Consistency",
            "PASS",
            "info",
            0,
            f"ELA residual appears reasonably consistent across regions (mean={ela_mean:.2f}, P95={ela_p95:.2f}, CV={ela_block_cv:.2f}).",
        )

    # 3. High-Frequency Noise Variance Analysis (Laplacian residual via NumPy)
    gray = 0.299 * orig_arr[:, :, 0] + 0.587 * orig_arr[:, :, 1] + 0.114 * orig_arr[:, :, 2]
    if gray.shape[0] >= 3 and gray.shape[1] >= 3:
        lap = (
            -4.0 * gray[1:-1, 1:-1]
            + gray[:-2, 1:-1]
            + gray[2:, 1:-1]
            + gray[1:-1, :-2]
            + gray[1:-1, 2:]
        )
        noise_variance = float(np.var(lap))
        noise_std = float(np.std(lap))

        tile_noise_stds: list[float] = []
        lh, lw = max(1, lap.shape[0] // grid), max(1, lap.shape[1] // grid)
        for gy in range(grid):
            for gx in range(grid):
                tile = lap[gy * lh : (gy + 1) * lh, gx * lw : (gx + 1) * lw]
                if tile.size > 0:
                    tile_noise_stds.append(float(np.std(tile)))
        noise_block_cv = (
            float(np.std(tile_noise_stds) / (np.mean(tile_noise_stds) + 1e-6))
            if tile_noise_stds
            else 0.0
        )
    else:
        noise_variance = 0.0
        noise_std = 0.0
        noise_block_cv = 0.0

    if noise_variance < 12.0:
        add_indicator(
            "DF_LOW_NOISE",
            "Unusually Low High-Frequency Noise Variance",
            "WARNING",
            "medium",
            15,
            f"Laplacian noise variance is very low ({noise_variance:.2f}), suggesting heavy denoising or AI diffusion smoothing.",
        )
    elif noise_block_cv > 0.85:
        add_indicator(
            "DF_NOISE_MISMATCH",
            "Regional Noise Inconsistency",
            "FAIL",
            "high",
            18,
            f"Spatial noise varies sharply across tiles (CV={noise_block_cv:.2f}, variance={noise_variance:.2f}), a possible sign of face-swap blending or splicing.",
        )
        recommendations.append("Compare skin texture sharpness against surrounding hair and background noise.")
    else:
        add_indicator(
            "DF_NOISE_CONSISTENT",
            "Noise Residual Distribution",
            "PASS",
            "info",
            0,
            f"High-frequency noise variance ({noise_variance:.2f}) and spatial consistency (CV={noise_block_cv:.2f}) are within typical photographic ranges.",
        )

    final_score = max(0, min(100, risk_score))
    verdict = classify_risk(final_score)

    if not recommendations:
        recommendations.append("No strong heuristic tampering markers found; corroborate image provenance independently for critical decisions.")

    metrics = {
        "exif_tags_count": len(exif_map),
        "camera_exif_fields": camera_tags,
        "ai_metadata_matches": ai_tags_found,
        "editor_metadata_matches": editor_tags_found,
        "ela_mean": round(ela_mean, 3),
        "ela_std": round(ela_std, 3),
        "ela_p95": round(ela_p95, 3),
        "ela_max": round(ela_max, 3),
        "ela_block_cv": round(ela_block_cv, 3),
        "noise_variance": round(noise_variance, 3),
        "noise_std": round(noise_std, 3),
        "noise_block_cv": round(noise_block_cv, 3),
    }

    disclaimer = (
        "Forensic heuristic indicators (EXIF/metadata, Error Level Analysis, and Laplacian noise variance) "
        "assist triage and do not constitute definitive proof of authenticity or synthetic origin."
    )

    record = database.insert_scan_record(
        user_id=user["id"] if user else None,
        tool_name="deepfake_detector",
        target_summary=f"{filename} ({width}x{height}, {img_format})",
        risk_score=final_score,
        verdict=verdict,
        details={
            "filename": filename,
            "format": img_format,
            "dimensions": {"width": width, "height": height},
            "file_size_bytes": len(raw_bytes),
            "metrics": metrics,
            "indicators": indicators,
            "recommendations": list(dict.fromkeys(recommendations)),
        },
    )

    return {
        "id": record["id"],
        "tool_name": record["tool_name"],
        "created_at": record["created_at"],
        "filename": filename,
        "format": img_format,
        "dimensions": {"width": width, "height": height},
        "file_size_bytes": len(raw_bytes),
        "risk_score": final_score,
        "verdict": verdict,
        "metrics": metrics,
        "indicators": indicators,
        "recommendations": list(dict.fromkeys(recommendations)),
        "disclaimer": disclaimer,
    }


@app.get("/api/history")
def get_history(
    limit: int = Query(default=100, ge=1, le=500),
    tool_name: str | None = Query(default=None),
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    user_id = user["id"] if user else None
    records = database.list_scan_records(limit=limit, tool_name=tool_name, user_id=user_id)
    return {
        "count": len(records),
        "scope": "user" if user else "guest",
        "items": records,
    }


@app.delete("/api/history")
def clear_history(
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    user_id = user["id"] if user else None
    deleted = database.clear_scan_records(user_id=user_id)
    return {
        "status": "cleared",
        "scope": "user" if user else "guest",
        "deleted_count": deleted,
    }


@app.delete("/api/history/{record_id}")
def delete_history_item(
    record_id: int,
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    user_id = user["id"] if user else None
    removed = database.delete_scan_record(record_id, user_id=user_id)
    if not removed:
        raise HTTPException(status_code=404, detail=f"Scan record {record_id} not found.")
    return {
        "status": "deleted",
        "id": record_id,
    }
