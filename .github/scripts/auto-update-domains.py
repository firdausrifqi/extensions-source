#!/usr/bin/env python3
"""
Automated Indonesian (src/id/*) extension domain checker & updater.

Strategies (applied safely in order):
1. Official portal/hub rules (e.g. voratoon.id -> https://XX.voratoon.com + RSC check).
2. Live HTTP check with permanent/brand-verified domain redirect detection.
3. Numbered subdomain probing (e.g. v7 -> v8, 04 -> 05, s1 -> s2) ONLY when the
   current domain is dead (DNS/SSL/5xx/404) and the candidate passes strict validation.

Only modifies build.gradle.kts (baseUrl, deeplink host if applicable, versionCode + 1)
when a candidate domain is verified live and passes anti-parking/anti-hijack checks.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import json
import os
import re
import shutil
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

SRC_DIR = Path("src")
SRC_ID_DIR = SRC_DIR / "id"
EXTRA_EXTS_FILE = Path(".github/scripts/extra-extensions.txt")
STRIKES_FILE = Path(".github/scripts/dead-strikes.json")
DEFAULT_DELETE_THRESHOLD = 14  # 14 consecutive 12-hour failures = 7 full days dead
MAX_DEAD_FOR_STRIKES = 20  # Circuit breaker: skip strike/delete if runner network looks down
TIMEOUT_SECONDS = 12
MAX_WORKERS = 16

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
}

BLOCKED_REDIRECT_HOSTS = (
    "internet-positif",
    "internetsehat",
    "trustpositif",
    "nawala",
    "kominfo",
    "komdigi",
    "google.",
    "facebook.",
    "fb.com",
    "discord.",
    "t.me",
    "telegram.",
    "twitter.",
    "x.com",
    "instagram.",
    "youtube.",
    "linktr.ee",
    "bit.ly",
    "tinyurl.",
    "sedoparking",
    "hugedomains",
    "dan.com",
    "afternic",
    "godaddy",
    "namecheap",
    "bodis.com",
    "parkingcrew",
    "above.com",
    "cloudflare.com",
    "blogspot.com/b/",
)

BAD_TITLE_MARKERS = (
    "internet positif",
    "internetsehat",
    "trustpositif",
    "domain for sale",
    "buy this domain",
    "parked",
    "account suspended",
    "suspended",
    "404",
    "not found",
    "access denied",
    "attention required",
    "just a moment",
    "ddos-guard",
    "ssl handshake",
    "bad gateway",
    "service unavailable",
    "coming soon",
    "under construction",
    "default web site",
    "welcome to nginx",
    "apache2",
    "index of /",
    "redirecting...",
    "error 5",
    "error 4",
)

MANGA_KEYWORDS = (
    "komik",
    "manga",
    "manhwa",
    "manhua",
    "doujin",
    "scan",
    "toon",
    "baca",
    "comic",
    "hentai",
    "novel",
    "tl",
)

# Extensions with official permanent portal pages that publish their active mirror.
PORTAL_RULES = {
    "voratoon": {
        "portal_url": "https://voratoon.id",
        "pattern": re.compile(r"https://\d+\.voratoon\.com"),
        "verify_path": "/browse?page=1&sort=popular",
        "verify_headers": {"RSC": "1"},
        "verify_contains": "seriesMeta",
    },
}

SSL_CTX = ssl.create_default_context()


@dataclass
class ProbeResult:
    ok: bool
    code: int | None
    final_url: str | None
    title: str
    is_cf: bool
    dead: bool
    error: str


def normalize_host(url: str) -> str:
    return urllib.parse.urlparse(url).netloc.lower().removeprefix("www.")


def clean_origin(url: str) -> str:
    p = urllib.parse.urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def extract_title(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120]


def fetch_url(
    url: str,
    extra_headers: dict[str, str] | None = None,
    read_bytes: int = 32768,
) -> ProbeResult:
    hdrs = dict(HEADERS)
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS, context=SSL_CTX) as resp:
            code = resp.getcode()
            final_url = resp.geturl()
            body = resp.read(read_bytes).decode("utf-8", errors="ignore")
            title = extract_title(body)
            return ProbeResult(
                ok=(200 <= code < 300),
                code=code,
                final_url=final_url,
                title=title,
                is_cf=False,
                dead=False,
                error="",
            )
    except urllib.error.HTTPError as e:
        code = e.code
        final_url = e.geturl()
        body = ""
        try:
            body = e.read(16384).decode("utf-8", errors="ignore")
        except Exception:
            pass
        title = extract_title(body)
        is_cf = (
            "cloudflare" in body.lower()
            or "just a moment" in title.lower()
            or "cf-ray" in str(e.headers).lower()
        )
        dead = (not is_cf) and (code in (404, 410, 451) or code >= 500)
        if code in (520, 521, 522, 523, 525, 526):
            dead = True
            is_cf = False
        return ProbeResult(
            ok=False,
            code=code,
            final_url=final_url,
            title=title,
            is_cf=is_cf and code in (403, 503),
            dead=dead,
            error=f"HTTP {code}",
        )
    except Exception as e:
        return ProbeResult(
            ok=False,
            code=None,
            final_url=None,
            title="",
            is_cf=False,
            dead=True,
            error=str(e)[:120],
        )


def is_safe_destination(old_url: str, new_url: str, title: str, ext_name: str) -> bool:
    parsed_old = urllib.parse.urlparse(old_url)
    parsed_new = urllib.parse.urlparse(new_url)

    # Never downgrade HTTPS to HTTP
    if parsed_old.scheme == "https" and parsed_new.scheme != "https":
        return False

    # Must land on root/home path, not an error/login/parked path
    if parsed_new.path.strip("/") not in ("", "home", "index.php", "index.html", "id"):
        return False

    new_host = parsed_new.netloc.lower()
    if any(bad in new_host for bad in BLOCKED_REDIRECT_HOSTS):
        return False

    title_l = title.lower()
    if not title_l:
        return False
    if any(bad in title_l for bad in BAD_TITLE_MARKERS):
        return False

    # Brand overlap check: destination host or title must share a meaningful token
    # with the extension name/old host OR contain a manga keyword + same root domain.
    old_host = normalize_host(old_url)
    tokens = set(re.findall(r"[a-z]{3,}", ext_name.lower()))
    old_parts = [p for p in old_host.split(".") if len(p) >= 3 and p not in ("com", "net", "org", "site", "info", "top", "xyz", "app", "web", "new", "beta", "link", "project")]
    tokens.update(re.findall(r"[a-z]{3,}", " ".join(old_parts)))
    tokens -= {"the", "and", "for", "sub", "indo", "scans", "scan", "komik", "manga", "manhwa", "doujin"}

    haystack = f"{new_host} {title_l}"
    brand_match = any(tok in haystack for tok in tokens)
    manga_match = any(kw in title_l for kw in MANGA_KEYWORDS)

    # Require brand match, or (same registrable domain + manga keyword in title)
    same_root = old_host.split(".")[-2:] == new_host.removeprefix("www.").split(".")[-2:]
    return brand_match or (same_root and manga_match)


def generate_numbered_candidates(url: str) -> list[str]:
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc.lower()
    candidates: list[str] = []

    # Case 1: numbered subdomain like v7.kiryuu.to, 04.cosmicscans.to, s1.shinigami.mx, web1.mgkomik.cc
    m = re.match(r"^(?P<prefix>[a-z]*)(?P<num>\d+)\.(?P<rest>.+)$", host)
    if m:
        prefix, num_s, rest = m.group("prefix"), m.group("num"), m.group("rest")
        num = int(num_s)
        width = len(num_s) if num_s.startswith("0") else 0
        for step in (1, 2, 3):
            nxt = str(num + step).zfill(width) if width else str(num + step)
            candidates.append(f"{parsed.scheme}://{prefix}{nxt}.{rest}")
        return candidates

    # Case 2: numbered domain label like noromax02.my.id, iniotaku2.com
    m = re.match(r"^(?P<prefix>(?:www\.)?[a-z-]+?)(?P<num>\d+)\.(?P<rest>.+)$", host)
    if m:
        prefix, num_s, rest = m.group("prefix"), m.group("num"), m.group("rest")
        num = int(num_s)
        width = len(num_s) if num_s.startswith("0") else 0
        for step in (1, 2, 3):
            nxt = str(num + step).zfill(width) if width else str(num + step)
            candidates.append(f"{parsed.scheme}://{prefix}{nxt}.{rest}")

    return candidates


def resolve_via_portal(ext_dir: str, current_url: str) -> str | None:
    rule = PORTAL_RULES.get(ext_dir)
    if not rule:
        return None
    try:
        req = urllib.request.Request(rule["portal_url"], headers=HEADERS)
        with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS, context=SSL_CTX) as resp:
            html = resp.read(131072).decode("utf-8", errors="ignore")
    except Exception:
        return None

    matches = list(dict.fromkeys(rule["pattern"].findall(html)))
    for candidate in matches:
        if candidate.rstrip("/") == current_url.rstrip("/"):
            # Current URL is still listed on the official portal
            return None
        verify_url = candidate.rstrip("/") + rule["verify_path"]
        hdrs = dict(HEADERS)
        hdrs.update(rule.get("verify_headers", {}))
        try:
            req = urllib.request.Request(verify_url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS, context=SSL_CTX) as resp:
                body = resp.read(262144).decode("utf-8", errors="ignore")
                if resp.getcode() == 200 and rule["verify_contains"] in body:
                    return candidate.rstrip("/")
        except Exception:
            continue
    return None


def parse_gradle(gradle_file: Path) -> tuple[str, int, str, str] | None:
    text = gradle_file.read_text(encoding="utf-8")
    name_m = re.search(r'name\s*=\s*"([^"]+)"', text)
    ver_m = re.search(r"versionCode\s*=\s*(\d+)", text)
    if not name_m or not ver_m:
        return None

    direct_m = re.search(r'baseUrl\s*=\s*"(https?://[^"]+)"', text)
    if direct_m:
        return name_m.group(1), int(ver_m.group(1)), direct_m.group(1), "direct"

    custom_m = re.search(r'custom\(\s*"(https?://[^"]+)"\s*\)', text)
    if custom_m:
        return name_m.group(1), int(ver_m.group(1)), custom_m.group(1), "custom"

    mirrors_m = re.search(r'mirrors\(([^)]+)\)', text, re.S)
    if mirrors_m:
        urls = re.findall(r'"(https?://[^"]+)"', mirrors_m.group(1))
        if urls:
            return name_m.group(1), int(ver_m.group(1)), urls[0], "mirrors"

    return None


def apply_gradle_update(gradle_file: Path, old_url: str, new_url: str, mode: str) -> tuple[int, int]:
    text = gradle_file.read_text(encoding="utf-8")
    ver_m = re.search(r"(versionCode\s*=\s*)(\d+)", text)
    assert ver_m is not None
    old_ver = int(ver_m.group(2))
    new_ver = old_ver + 1

    if mode in ("direct", "custom"):
        updated = text.replace(f'"{old_url}"', f'"{new_url}"', 1)
    else:
        # mirrors: if new_url already listed, move it first; otherwise prepend it
        if f'"{new_url}"' in text:
            updated = text.replace(f'"{old_url}"', "__OLD_URL__", 1)
            updated = updated.replace(f'"{new_url}"', f'"{old_url}"', 1)
            updated = updated.replace("__OLD_URL__", f'"{new_url}"', 1)
        else:
            updated = text.replace(f'"{old_url}"', f'"{new_url}",\n                "{old_url}"', 1)

    # Also register new host in deeplink block if explicit host(...) entries exist
    old_host = urllib.parse.urlparse(old_url).netloc
    new_host = urllib.parse.urlparse(new_url).netloc
    if f'host("{old_host}")' in updated and f'host("{new_host}")' not in updated:
        updated = updated.replace(
            f'host("{old_host}")',
            f'host("{new_host}")\n        host("{old_host}")',
            1,
        )

    updated = re.sub(r"(versionCode\s*=\s*)\d+", rf"\g<1>{new_ver}", updated, count=1)
    gradle_file.write_text(updated, encoding="utf-8")
    return old_ver, new_ver


def check_extension(ext_dir: Path) -> dict:
    gradle = ext_dir / "build.gradle.kts"
    parsed = parse_gradle(gradle)
    if not parsed:
        return {"dir": ext_dir.name, "status": "SKIP"}

    name, ver, url, mode = parsed

    # Strategy 1: Official portal hub
    portal_new = resolve_via_portal(ext_dir.name, url)
    if portal_new and normalize_host(portal_new) != normalize_host(url):
        return {
            "dir": ext_dir.name,
            "name": name,
            "gradle": gradle,
            "mode": mode,
            "old_url": url,
            "new_url": portal_new,
            "status": "UPDATE_PORTAL",
            "detail": f"Official portal -> {portal_new}",
        }

    # Strategy 2: Live HTTP check & redirect detection
    res = fetch_url(url)
    if res.ok and res.final_url:
        if normalize_host(res.final_url) != normalize_host(url):
            if is_safe_destination(url, res.final_url, res.title, name):
                new_origin = clean_origin(res.final_url)
                return {
                    "dir": ext_dir.name,
                    "name": name,
                    "gradle": gradle,
                    "mode": mode,
                    "old_url": url,
                    "new_url": new_origin,
                    "status": "UPDATE_REDIRECT",
                    "detail": f"Redirected to {new_origin} (title: {res.title})",
                }
            return {
                "dir": ext_dir.name,
                "name": name,
                "old_url": url,
                "status": "WARN_UNSAFE_REDIRECT",
                "detail": f"Ignored redirect to {res.final_url} (title: {res.title})",
            }
        return {"dir": ext_dir.name, "name": name, "old_url": url, "status": "OK", "detail": res.title}

    if res.is_cf or res.code in (401, 403, 429):
        return {"dir": ext_dir.name, "name": name, "old_url": url, "status": "CF_LIVE", "detail": res.error}

    # Strategy 3: Numbered subdomain probing if current domain is dead
    if res.dead:
        for cand in generate_numbered_candidates(url):
            cand_res = fetch_url(cand)
            if cand_res.ok and cand_res.final_url:
                if is_safe_destination(url, cand_res.final_url, cand_res.title, name):
                    new_origin = clean_origin(cand_res.final_url)
                    return {
                        "dir": ext_dir.name,
                        "name": name,
                        "gradle": gradle,
                        "mode": mode,
                        "old_url": url,
                        "new_url": new_origin,
                        "status": "UPDATE_PROBE",
                        "detail": f"Dead ({res.error}) -> probed {new_origin} (title: {cand_res.title})",
                    }

    return {
        "dir": ext_dir.name,
        "name": name,
        "old_url": url,
        "status": "DEAD",
        "detail": res.error or f"HTTP {res.code}",
    }


def load_strikes() -> dict[str, dict]:
    if STRIKES_FILE.is_file():
        try:
            data = json.loads(STRIKES_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def save_strikes(strikes: dict[str, dict]) -> None:
    STRIKES_FILE.write_text(
        json.dumps(strikes, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def load_target_ext_dirs() -> list[tuple[str, Path]]:
    targets: list[tuple[str, Path]] = []
    if SRC_ID_DIR.is_dir():
        for d in sorted(SRC_ID_DIR.iterdir()):
            if d.is_dir() and (d / "build.gradle.kts").is_file():
                targets.append((d.name, d))
    if EXTRA_EXTS_FILE.is_file():
        for raw in EXTRA_EXTS_FILE.read_text(encoding="utf-8").splitlines():
            line = raw.split("#", 1)[0].strip()
            if ":" in line:
                lang, name = (p.strip() for p in line.split(":", 1))
                d = SRC_DIR / lang / name
                if d.is_dir() and (d / "build.gradle.kts").is_file():
                    targets.append((f"{lang}:{name}", d))
    return targets


def remove_from_extra_extensions(key: str) -> None:
    if not EXTRA_EXTS_FILE.is_file():
        return
    lines = EXTRA_EXTS_FILE.read_text(encoding="utf-8").splitlines()
    kept = [ln for ln in lines if ln.split("#", 1)[0].strip() != key]
    EXTRA_EXTS_FILE.write_text("\n".join(kept) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Auto-check, update, and prune dead extensions.")
    parser.add_argument("--dry-run", action="store_true", help="Check only; do not modify or delete files.")
    parser.add_argument(
        "--delete-threshold",
        type=int,
        default=DEFAULT_DELETE_THRESHOLD,
        help="Consecutive failed checks before deleting a dead extension (0 disables auto-delete).",
    )
    args = parser.parse_args()

    targets = load_target_ext_dirs()
    ext_dirs = [d for _, d in targets]
    key_by_dir = {d: k for k, d in targets}
    existing_keys = {k for k, _ in targets}
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        raw_results = list(ex.map(check_extension, ext_dirs))

    results: list[dict] = []
    for (_, d), r in zip(targets, raw_results):
        r["key"] = key_by_dir[d]
        r["path"] = d
        results.append(r)

    updated: list[dict] = []
    dead: list[dict] = []
    deleted: list[dict] = []
    warnings: list[dict] = []
    ok_count = 0

    for r in results:
        st = r["status"]
        if st.startswith("UPDATE_"):
            if not args.dry_run:
                old_v, new_v = apply_gradle_update(r["gradle"], r["old_url"], r["new_url"], r["mode"])
                r["ver_change"] = f"{old_v} -> {new_v}"
            else:
                r["ver_change"] = "dry-run"
            updated.append(r)
        elif st in ("OK", "CF_LIVE"):
            ok_count += 1
        elif st == "DEAD":
            dead.append(r)
        elif st.startswith("WARN_"):
            warnings.append(r)

    # Track consecutive dead strikes & auto-delete persistently dead extensions
    strikes = {k: v for k, v in load_strikes().items() if k in existing_keys}
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")

    if len(dead) <= MAX_DEAD_FOR_STRIKES:
        # Reset strikes for healthy or healed extensions
        for r in results:
            if r["status"] != "DEAD":
                strikes.pop(r["key"], None)

        remaining_dead: list[dict] = []
        for r in dead:
            k = r["key"]
            entry = strikes.get(k, {"strikes": 0, "first_dead": today})
            count = int(entry.get("strikes", 0)) + 1
            first_dead = entry.get("first_dead", today)
            r["strikes"] = count
            r["first_dead"] = first_dead

            if args.delete_threshold > 0 and count >= args.delete_threshold:
                if not args.dry_run:
                    if ":" in k:
                        remove_from_extra_extensions(k)
                    else:
                        shutil.rmtree(r["path"])
                strikes.pop(k, None)
                deleted.append(r)
            else:
                strikes[k] = {
                    "name": r["name"],
                    "url": r["old_url"],
                    "strikes": count,
                    "first_dead": first_dead,
                    "last_dead": today,
                    "last_error": r["detail"],
                }
                remaining_dead.append(r)
        dead = remaining_dead

        if not args.dry_run:
            save_strikes(strikes)
    else:
        print(
            f"[CIRCUIT BREAKER] {len(dead)} sites failed (> {MAX_DEAD_FOR_STRIKES}); "
            "skipping dead-strike updates and auto-deletion to protect against transient network outages."
        )

    print(
        f"Checked {len(ext_dirs)} tracked extensions: {ok_count} healthy, "
        f"{len(updated)} updated, {len(deleted)} deleted, {len(dead)} dead, {len(warnings)} warnings"
    )
    for r in updated:
        print(f"  [UPDATED] {r['name']} ({r['dir']}): {r['old_url']} -> {r['new_url']} ({r['ver_change']}) | {r['detail']}")
    for r in deleted:
        print(f"  [DELETED] {r['name']} ({r['dir']}): {r['old_url']} | dead {r['strikes']}x since {r['first_dead']} ({r['detail']})")
    for r in warnings:
        print(f"  [WARN]    {r['name']} ({r['dir']}): {r['old_url']} | {r['detail']}")
    for r in dead:
        st_info = f" [strike {r['strikes']}/{args.delete_threshold}]" if "strikes" in r else ""
        print(f"  [DEAD]    {r['name']} ({r['dir']}): {r['old_url']}{st_info} | {r['detail']}")

    summary_file = os.getenv("GITHUB_STEP_SUMMARY")
    if summary_file:
        lines = [
            "## Indonesian Domain Auto-Check Summary",
            f"- **Total checked:** {len(ext_dirs)}",
            f"- **Healthy (OK / CF):** {ok_count}",
            f"- **Auto-updated:** {len(updated)}",
            f"- **Auto-deleted (persistently dead):** {len(deleted)}",
            f"- **Dead (tracking strikes):** {len(dead)}",
            "",
        ]
        if updated:
            lines.append("### Auto-Updated Domains")
            lines.append("| Extension | Old URL | New URL | Version | Reason |")
            lines.append("|---|---|---|---|---|")
            for r in updated:
                lines.append(f"| {r['name']} | `{r['old_url']}` | `{r['new_url']}` | {r['ver_change']} | {r['detail']} |")
            lines.append("")
        if deleted:
            lines.append("### Auto-Deleted Dead Extensions")
            lines.append("| Extension | URL | Dead Since | Strikes | Last Error |")
            lines.append("|---|---|---|---|---|")
            for r in deleted:
                lines.append(f"| {r['name']} | `{r['old_url']}` | {r['first_dead']} | {r['strikes']} | {r['detail']} |")
            lines.append("")
        if dead:
            lines.append("### Unreachable / Dead Domains (Tracking)")
            lines.append("| Extension | URL | Strikes | Error |")
            lines.append("|---|---|---|---|")
            for r in dead:
                s_col = f"{r['strikes']}/{args.delete_threshold}" if "strikes" in r else "-"
                lines.append(f"| {r['name']} | `{r['old_url']}` | {s_col} | {r['detail']} |")
            lines.append("")
        with open(summary_file, "a", encoding="utf-8") as sf:
            sf.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
