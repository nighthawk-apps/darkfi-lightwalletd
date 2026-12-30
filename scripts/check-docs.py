#!/usr/bin/env python3
"""Fail when the docs disagree with the code.

Checks every tracked Markdown file (except the changelog):

- links to other files in the repository point at something that exists;
- the versions, protocol number and pins in FACTS match the source they come from;
- the phrases in STALE, which describe things that are gone, do not come back;
- both CI workflows use the same blackhawk commit.
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Files that describe the past on purpose.
HISTORY = ("CHANGELOG.md",)
SKIP = ("third_party/", "vendor/", "changelog.d/", "node_modules/")


def read(path, pattern):
    match = re.search(pattern, (ROOT / path).read_text(), re.M)
    if not match:
        sys.exit(f"check-docs: no match for {pattern!r} in {path}")
    return match.group(1)


VERSION = read("Cargo.toml", r'^version = "(.+)"')
PROTO = read("src/server/helpers.rs", r'LIGHTWALLET_PROTO_VERSION: &str = "(.+)"')
PIN = read("scripts/darkfi.rev", r"^([0-9a-f]{40})$")
BLACKHAWK = read("Cargo.lock", r'name = "blackhawk-unifomr"\nversion = "(.+)"')

# (what, the value from the code, a pattern whose first group must equal it)
FACTS = [
    ("version", VERSION, r"^\*\*(\d+\.\d+\.\d+)\*\*"),
    ("version", VERSION, r"lightwalletd (\d+\.\d+\.\d+)"),
    ("blackhawk version", BLACKHAWK, r"`blackhawk(?:-unifomr)?`(?:\]\([^)]*\))? `?(0\.\d+\.\d+)"),
    ("proto version", PROTO, r"[Pp]roto(?:col)?(?: major| version)?(?: is)? `(\d+\.\d+\.\d+)`"),
    ("DarkFi pin", PIN[:9], r"(?:pin|testnet`) \(?`([0-9a-f]{9})`"),
]
STALE = [
    (r"UnifOMR v[23]|unifomr-v[23]", "the protocol is UnifOMR v4 (`unifomr-v4`)"),
    (r"RegisterDetectionKey|GetUnifOmrDigestFromPool|FetchPirMessages|RegisterOmrClue|GetClueKeyBucket",
     "the call is not in proto 4.0.0"),
    (r"unifomr_mvp_limits", "the reference is `docs/unifomr-v4.md`"),
    (r"--strict-omr-only|strict_omr_only|setStrictOmrOnly", "the flag/setting is --unifomr-v4 / unifomr_v4_enabled"),
    (r"max_detection_key_bytes", "the setting is gone: a session upload has one valid size"),
    (r"darkfi[-_]mobile[-_]ffi(?!-(?:android|ios)\.sh)", "the crate is `blackhawk`"),
    (r"ngrok", "the public server is behind a Cloudflare tunnel"),
    (r"directory_attest_pubkey|decoy PKs?", "clue-key entries are signed by the recipient"),
    (r"[Ss]upplemental trial", "a UnifOMR window is never trial-decrypted as well; quiet ranges are downloaded in full"),
]


def main():
    errors = []
    pins = {read(f".github/workflows/{name}.yml", r"BLACKHAWK_PIN: (\w+)") for name in ("ci", "fuzz")}
    if len(pins) != 1:
        errors.append(f"ci.yml and fuzz.yml use different blackhawk commits: {sorted(pins)}")
    files = subprocess.run(
        ["git", "-C", ROOT, "ls-files", "--cached", "--others", "--exclude-standard", "*.md"],
        capture_output=True, text=True, check=True,
    ).stdout.split("\n")
    for name in filter(None, files):
        path = ROOT / name
        if name.startswith(SKIP) or not path.exists():
            continue
        text = path.read_text()
        for match in re.finditer(r"\]\(<?([^)\s>]+)>?\)", text):
            target = match.group(1).split("#")[0]
            if not target or re.match(r"[a-z]+:", target):
                continue
            if not (path.parent / target).exists():
                errors.append(f"{name}:{line(text, match)}: broken link {match.group(1)}")
        if name in HISTORY:
            continue
        for what, value, pattern in FACTS:
            for match in re.finditer(pattern, text, re.M):
                if match.group(1) != value:
                    errors.append(f"{name}:{line(text, match)}: {what} {match.group(1)}, the code says {value}")
        for pattern, why in STALE:
            for match in re.finditer(pattern, text):
                errors.append(f"{name}:{line(text, match)}: '{match.group(0)}': {why}")
    print("\n".join(errors) if errors else f"check-docs: ok ({VERSION}, proto {PROTO}, DarkFi {PIN[:9]})")
    return 1 if errors else 0


def line(text, match):
    return text.count("\n", 0, match.start()) + 1


if __name__ == "__main__":
    sys.exit(main())
