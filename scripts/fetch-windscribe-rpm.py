#!/usr/bin/env python3
"""Resolve and fetch the latest stable (or requested) Windscribe CLI Fedora RPM from GitHub."""

import argparse
import hashlib
import html
import json
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET

REPO = "Windscribe/Desktop-App"
DOWNLOAD_PREFIX = f"https://github.com/{REPO}/releases/download/"
ATOM_NS = {"a": "http://www.w3.org/2005/Atom"}
USER_AGENT = "transmission-windscribe-build"
PRERELEASE_RE = re.compile(r"(?:^|[-_.])(alpha|beta|rc|guinea[_-]?pig)(?:[-_.\d]|$)", re.I)


def http_get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def is_prerelease(text: str) -> bool:
    return bool(PRERELEASE_RE.search(text))


def validate_url(tag: str, arch: str, url: str) -> bool:
    prefix = f"{DOWNLOAD_PREFIX}{tag}/windscribe-cli_"
    suffix = f"_{arch}_fedora.rpm"
    return url.startswith(prefix) and url.endswith(suffix) and ".." not in url


def parse_from_atom_html(tag: str, body: str, stable_only: bool = False) -> dict[str, tuple[str, str]]:
    found: dict[str, tuple[str, str]] = {}
    for arch in ("amd64", "arm64"):
        m = re.search(
            r'href="('
            + re.escape(DOWNLOAD_PREFIX + tag)
            + r'/windscribe-cli_[^"]+_'
            + arch
            + r'_fedora\.rpm)"[^>]*>.*?</a>\s*</td>\s*<td[^>]*>\s*([0-9a-f]{64})\s*</td>',
            body,
            re.S | re.I,
        )
        if not m or not validate_url(tag, arch, m.group(1)):
            continue
        if stable_only and is_prerelease(m.group(1).rsplit("/", 1)[-1]):
            continue
        found[arch] = (m.group(1), m.group(2).lower())
    return found


def parse_from_github_api_release(
    data: dict, stable_only: bool = False
) -> tuple[str, dict[str, tuple[str, str]]]:
    if data.get("draft"):
        return "", {}
    if stable_only and data.get("prerelease"):
        return "", {}
    tag = data.get("tag_name") or ""
    if not re.fullmatch(r"v[0-9][0-9A-Za-z._-]*", tag):
        return "", {}
    if stable_only and (is_prerelease(tag) or is_prerelease(data.get("name") or "")):
        return "", {}
    found: dict[str, tuple[str, str]] = {}
    for asset in data.get("assets", []):
        name = asset.get("name", "")
        url = asset.get("browser_download_url", "")
        digest = asset.get("digest") or ""
        if not digest.startswith("sha256:"):
            continue
        sha = digest.split(":", 1)[1].lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            continue
        if stable_only and is_prerelease(name):
            continue
        for arch in ("amd64", "arm64"):
            if name.startswith("windscribe-cli_") and name.endswith(f"_{arch}_fedora.rpm"):
                if validate_url(tag, arch, url):
                    found[arch] = (url, sha)
    return tag, found


def parse_from_github_api(tag: str, stable_only: bool = False) -> dict[str, tuple[str, str]]:
    data = json.loads(http_get(f"https://api.github.com/repos/{REPO}/releases/tags/{tag}"))
    _, found = parse_from_github_api_release(data, stable_only=stable_only)
    return found


def resolve_release(atom_path: str, version: str) -> tuple[str, dict[str, tuple[str, str]]]:
    want_tag = None if version == "latest" else ("v" + version.lstrip("v"))
    stable_only = want_tag is None
    root = ET.parse(atom_path).getroot()
    for entry in root.findall("a:entry", ATOM_NS):
        link_el = entry.find("a:link", ATOM_NS)
        if link_el is None or "href" not in link_el.attrib:
            continue
        tag = link_el.attrib["href"].rsplit("/", 1)[-1]
        if not re.fullmatch(r"v[0-9][0-9A-Za-z._-]*", tag):
            continue
        if want_tag and tag != want_tag:
            continue
        title_el = entry.find("a:title", ATOM_NS)
        title = (title_el.text or "").strip() if title_el is not None else ""
        if stable_only and (is_prerelease(tag) or is_prerelease(title)):
            continue
        content_el = entry.find("a:content", ATOM_NS)
        body = html.unescape(content_el.text or "") if content_el is not None else ""
        assets = parse_from_atom_html(tag, body, stable_only=stable_only)
        if "amd64" not in assets or "arm64" not in assets:
            assets = parse_from_github_api(tag, stable_only=stable_only)
        if "amd64" in assets and "arm64" in assets:
            return tag, assets
        if want_tag:
            break

    if stable_only:
        latest_data = json.loads(http_get(f"https://api.github.com/repos/{REPO}/releases/latest"))
        latest_tag, assets = parse_from_github_api_release(latest_data, stable_only=True)
        if latest_tag and "amd64" in assets and "arm64" in assets:
            return latest_tag, assets

    if want_tag:
        assets = parse_from_github_api(want_tag, stable_only=False)
        if "amd64" in assets and "arm64" in assets:
            return want_tag, assets

    raise SystemExit(f"failed to resolve Windscribe Fedora CLI RPMs for version={version!r}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--atom", required=True)
    parser.add_argument("--arch", choices=("amd64", "arm64"), required=True)
    parser.add_argument("--version", default="latest")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    tag, assets = resolve_release(args.atom, args.version)
    version = tag.lstrip("v")
    rpm_url, expected_sha = assets[args.arch]
    amd64_url = assets["amd64"][0]
    arm64_url = assets["arm64"][0]

    os.makedirs(args.out, exist_ok=True)
    rpm_path = os.path.join(args.out, "windscribe-cli.rpm")
    print(f"Downloading Windscribe {tag} ({args.arch}): {rpm_url}", file=sys.stderr)
    rpm_bytes = http_get(rpm_url)
    actual_sha = hashlib.sha256(rpm_bytes).hexdigest()
    if actual_sha != expected_sha:
        raise SystemExit(f"sha256 mismatch for {rpm_url}: got {actual_sha}, want {expected_sha}")
    with open(rpm_path, "wb") as fh:
        fh.write(rpm_bytes)

    license_bytes = http_get(f"https://raw.githubusercontent.com/{REPO}/{tag}/LICENSE")
    license_head = "\n".join(license_bytes.decode("utf-8", "replace").splitlines()[:30])
    if "GNU GENERAL PUBLIC LICENSE" not in license_head or "Version 2" not in license_head:
        raise SystemExit(f"unexpected LICENSE header at tag {tag}")
    with open(os.path.join(args.out, "LICENSE"), "wb") as fh:
        fh.write(license_bytes)

    meta_path = os.path.join(args.out, "meta.env")
    with open(meta_path, "w", encoding="utf-8") as fh:
        fh.write(f"WINDSCRIBE_TAG='{tag}'\n")
        fh.write(f"WINDSCRIBE_VERSION='{version}'\n")
        fh.write(f"WINDSCRIBE_AMD64_URL='{amd64_url}'\n")
        fh.write(f"WINDSCRIBE_ARM64_URL='{arm64_url}'\n")


if __name__ == "__main__":
    main()
