#!/usr/bin/env python3
"""Generate and EdDSA-sign a Sparkle 2 appcast.xml for Violet Agent for macOS.

Consumes the release chat's release-metadata.json schema plus the signed/notarized
Violet-Agent-<version>-macos-arm64.dmg (or .zip), signs the enclosure with Sparkle's
sign_update, emits a strict Sparkle 2 appcast.xml (no releaseNotesLink, no .pkg,
no informationalUpdate), signs appcast.xml itself (required by SURequireSignedFeed=YES),
and verifies the feed signature before returning.
"""
from __future__ import annotations

import argparse
import datetime
import email.utils
import html
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

PRODUCTION_BASE_URL = "https://downloads.tellviolet.com/mac"
DEFAULT_KEYCHAIN_ACCOUNT = "violet-agent-release"
ALLOWED_EXTENSIONS = (".dmg", ".zip", ".tar.xz", ".tar.gz", ".tar.bz2")


def validate_enclosure_url(url: str, allow_staging: bool = False) -> None:
    parsed = urlsplit(url)
    if parsed.username is not None or parsed.password is not None:
        raise SystemExit(f"Enclosure URL must not contain credentials: {url}")
    if not any(parsed.path.endswith(ext) for ext in ALLOWED_EXTENSIONS):
        raise SystemExit(f"Enclosure URL must end with one of {ALLOWED_EXTENSIONS}: {url}")
    if allow_staging:
        if parsed.scheme not in ("http", "https") or parsed.hostname not in ("127.0.0.1", "localhost"):
            raise SystemExit(f"Staging enclosure URL must target localhost/127.0.0.1: {url}")
        return
    if (
        parsed.scheme != "https"
        or parsed.hostname != "downloads.tellviolet.com"
        or parsed.port is not None
        or not parsed.path.startswith("/mac/")
    ):
        raise SystemExit(f"Production enclosure URL must be https://downloads.tellviolet.com/mac/...: {url}")


def sign_update_cmd(sign_update: Path, account: str | None, ed_key_file: Path | None) -> list[str]:
    cmd = [str(sign_update)]
    if ed_key_file is not None:
        cmd += ["--ed-key-file", str(ed_key_file)]
    elif account:
        cmd += ["--account", account]
    return cmd


def sign_archive_eddsa(sign_update: Path, archive: Path, account: str | None, ed_key_file: Path | None) -> str:
    cmd = [*sign_update_cmd(sign_update, account, ed_key_file), "-p", str(archive)]
    out = subprocess.check_output(cmd, text=True).strip()
    if not out:
        raise SystemExit(f"sign_update returned empty signature for {archive}")
    return out


def format_rfc2822(iso_timestamp: str | None) -> str:
    if iso_timestamp:
        ts = iso_timestamp.replace("Z", "+00:00")
        dt = datetime.datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
    else:
        dt = datetime.datetime.now(datetime.timezone.utc)
    return email.utils.format_datetime(dt, usegmt=True)


def render_appcast_xml(
    *,
    title: str,
    version: str,
    build: str,
    min_macos: str,
    enclosure_url: str,
    ed_signature: str,
    length: int,
    pub_date: str,
    beta: bool = False,
) -> str:
    esc_title = html.escape(title)
    esc_version = html.escape(str(version))
    esc_build = html.escape(str(build))
    esc_min_os = html.escape(str(min_macos))
    esc_url = html.escape(enclosure_url, quote=True)
    esc_sig = html.escape(ed_signature, quote=True)
    esc_date = html.escape(pub_date)
    channel = "      <sparkle:channel>beta</sparkle:channel>\n" if beta else ""

    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">\n'
        "  <channel>\n"
        f"    <title>{esc_title}</title>\n"
        "    <item>\n"
        f"      <title>Version {esc_version}</title>\n"
        f"{channel}"
        f"      <pubDate>{esc_date}</pubDate>\n"
        f"      <sparkle:version>{esc_build}</sparkle:version>\n"
        f"      <sparkle:shortVersionString>{esc_version}</sparkle:shortVersionString>\n"
        f"      <sparkle:minimumSystemVersion>{esc_min_os}</sparkle:minimumSystemVersion>\n"
        f'      <enclosure url="{esc_url}" sparkle:edSignature="{esc_sig}" length="{length}" type="application/octet-stream"/>\n'
        "    </item>\n"
        "  </channel>\n"
        "</rss>\n"
    )


def sign_and_verify_feed(sign_update: Path, appcast_path: Path, account: str | None, ed_key_file: Path | None) -> None:
    base = sign_update_cmd(sign_update, account, ed_key_file)
    subprocess.run([*base, str(appcast_path)], check=True, capture_output=True, text=True)
    subprocess.run([*base, "--verify", str(appcast_path)], check=True, capture_output=True, text=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate and EdDSA-sign a Sparkle 2 appcast.xml for Violet Agent.")
    ap.add_argument("--artifact", type=Path, required=True, help="Signed/notarized .dmg or .zip artifact")
    ap.add_argument("--output", type=Path, required=True, help="Output path for signed appcast.xml")
    ap.add_argument("--metadata", type=Path, default=None, help="Path to release-metadata.json from signing pipeline")
    ap.add_argument("--version", default=None, help="CFBundleShortVersionString (overrides metadata.version)")
    ap.add_argument("--build", default=None, help="CFBundleVersion (overrides metadata.build)")
    ap.add_argument("--min-macos", default=None, help="Minimum macOS version (overrides metadata.min_macos, default 15.0)")
    ap.add_argument("--channel", choices=("stable", "beta"), default="stable")
    ap.add_argument("--base-url", default=PRODUCTION_BASE_URL, help="Base URL for enclosure if --enclosure-url is not given")
    ap.add_argument("--enclosure-url", default=None, help="Explicit full URL to the artifact")
    ap.add_argument("--pub-date", default=None, help="ISO-8601 timestamp (overrides metadata.published_at)")
    ap.add_argument("--sign-update", type=Path, required=True, help="Path to Sparkle's sign_update binary")
    ap.add_argument("--account", default=DEFAULT_KEYCHAIN_ACCOUNT, help="Keychain account for Sparkle EdDSA key")
    ap.add_argument("--ed-key-file", type=Path, default=None, help="Private EdDSA key file (for staging/tests only)")
    ap.add_argument("--allow-staging", action="store_true", help="Allow localhost/127.0.0.1 enclosure URLs")
    args = ap.parse_args(argv)

    meta: dict = {}
    if args.metadata is not None:
        meta = json.loads(args.metadata.read_text(encoding="utf-8"))

    artifact: Path = args.artifact.resolve()
    if not artifact.is_file():
        raise SystemExit(f"Artifact not found: {artifact}")
    if not args.sign_update.is_file():
        raise SystemExit(f"sign_update binary not found: {args.sign_update}")

    version = str(args.version or meta.get("version") or "").strip()
    build = str(args.build or meta.get("build") or "").strip()
    min_macos = str(args.min_macos or meta.get("min_macos") or "15.0").strip()
    if not version or not build:
        raise SystemExit("Both --version and --build (or metadata.version and metadata.build) are required")

    enclosure_url = args.enclosure_url or meta.get("download_url")
    if args.channel == "beta":
        if not build.isascii() or not build.isdecimal():
            raise SystemExit("Beta builds require a numeric CFBundleVersion")
        enclosure_url = args.enclosure_url or f"{args.base_url.rstrip('/')}/beta/{build}/{artifact.name}"
    if not enclosure_url:
        filename = str(meta.get("filename") or artifact.name)
        enclosure_url = f"{args.base_url.rstrip('/')}/{filename}"

    validate_enclosure_url(enclosure_url, allow_staging=args.allow_staging)

    account = None if args.ed_key_file is not None else args.account
    ed_sig = sign_archive_eddsa(args.sign_update, artifact, account=account, ed_key_file=args.ed_key_file)
    pub_date = format_rfc2822(args.pub_date or meta.get("published_at") or meta.get("released_at"))

    xml_text = render_appcast_xml(
        title="Violet Agent Updates",
        version=version,
        build=build,
        min_macos=min_macos,
        enclosure_url=enclosure_url,
        ed_signature=ed_sig,
        length=artifact.stat().st_size,
        pub_date=pub_date,
        beta=args.channel == "beta",
    )

    out_path: Path = args.output.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(xml_text, encoding="utf-8")
    sign_and_verify_feed(args.sign_update, out_path, account=account, ed_key_file=args.ed_key_file)
    print(f"Generated and verified signed appcast at {out_path} ({version} build {build})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
