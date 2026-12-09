#!/usr/bin/env python3
"""Check the text that a pull request publishes ("What public records hold"
in AGENTS.md).

    python3 .github/scripts/check_public_text.py BASE HEAD [--title-file F] [--body-file F]
    python3 .github/scripts/check_public_text.py --all

With BASE and HEAD, it reads:

- the lines that HEAD adds since its merge base with BASE, outside mruby/,
  dependence/ and configure (vendored or generated) and outside binary
  files, with the patterns of stage 1;
- the messages of the commits of BASE..HEAD that are not merges, with the
  patterns of stages 1 and 2;
- the title and the body of the pull request, from the files given, with
  the patterns of stages 1 and 2.

With --all, it reads every file that git tracks, outside mruby/,
dependence/ and configure and outside binary files, with the patterns of stage 1. That
shows whether a pattern matches text that the rules allow.

Stage 1 is for every public text: secrets, local absolute paths, e-mail
addresses, and wording that names who decided something. Stage 2 is for
prose only (commit messages, titles and bodies): paths under the home
directory, descriptions of the developer's machine, how the work was
divided among those who did it, and billing. Files are not read with
stage 2, because documentation for contributors may explain how to run a
check on each OS, and the product has sessions of its own.

For each finding it prints the place, the kind and how to rewrite it, never
the matched text, and it exits with 1. It exits with 0 when it finds
nothing, and with 2 on a usage or git error. There is no marker or setting
that turns a finding off: a finding is fixed by rewriting the text.

Only the standard library of Python 3 is used.
"""

import argparse
import os
import re
import subprocess
import sys

# The vendored trees, and configure, which autoconf writes from configure.in
# (AGENTS.md, "Do not"): their text is not written in this repository.
EXCLUDED_DIRS = ("mruby/", "dependence/")
EXCLUDED_FILES = ("configure",)


def _j(*parts):
    # Joins the parts of a pattern. Literal parts that would match the
    # pattern itself are split, so that this file passes its own check.
    return "".join(parts)


# A path segment: one or more characters that end at a slash, a space or a
# quote. "<" starts a placeholder such as /home/<name>/.
_SEG = r"[^/\\\s<>'\"`()]+"
# Not preceded by a part of a URL or of another path.
_START = r"(?<![\w.~/-])"

FIX_SECRET = ("make the credentials of a test at run time, and write a "
              "placeholder such as <your API key> in documentation")
FIX_PATH = ("write an example path such as /path/to/ngx_mruby, or a path "
            "relative to the repository")
FIX_EMAIL = ("remove the address; for contact, point to the channel that "
             "SECURITY.md gives")
FIX_ATTRIBUTION = "write what was decided and why, not who decided it"
FIX_HOME = ("write a path relative to the repository, or an example path "
            "such as /path/to/ngx_mruby")
FIX_MACHINE = ("write the conditions that the result depends on: the CPU "
               "architecture, the OS or container image, and the versions")
FIX_WORK = ("write the state of the work (what is done, what is left, the "
            "next step, the checks and their commits), not who does it")
FIX_BILLING = "leave out the keys, credits and billing used for the work"

# (kind, compiled pattern, how to fix)
STAGE1 = [
    ("secret", re.compile(r"AIza[0-9A-Za-z_-]{20,}"), FIX_SECRET),
    ("secret", re.compile(r"sk-ant-[a-z]+[0-9]*-[A-Za-z0-9_-]{8,}"), FIX_SECRET),
    ("secret", re.compile(r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{8,}"), FIX_SECRET),
    ("secret", re.compile(_j("T3Blbk", "FJ")), FIX_SECRET),
    ("secret", re.compile(r"ya29\.[A-Za-z0-9_-]{8,}"), FIX_SECRET),
    ("secret", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ"), FIX_SECRET),
    ("secret", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), FIX_SECRET),
    ("secret", re.compile(_j("github", "_pat_")), FIX_SECRET),
    ("secret", re.compile(r"AKIA[0-9A-Z]{16}"), FIX_SECRET),
    ("secret", re.compile(r"xox[abpr]-[0-9A-Za-z-]{10,}"), FIX_SECRET),
    ("secret", re.compile(_j("-----BEGIN ", r"[A-Z ]*", "PRIVATE KEY-----")), FIX_SECRET),
    ("local path", re.compile(_j(_START, "/", "Users", "/", r"(?!<)", _SEG, "/")), FIX_PATH),
    ("local path", re.compile(_j(_START, "/", "home", "/", r"(?!runner/|user/|<)", _SEG, "/")), FIX_PATH),
    ("local path", re.compile(_j(_START, "/", "private", "/(?:tmp|var)/")), FIX_PATH),
    ("local path", re.compile(_j(_START, "/", "var", "/folders/")), FIX_PATH),
    ("local path", re.compile(_j(_START, "/", "tmp", "/claude-")), FIX_PATH),
    ("local path", re.compile(_j(r"\b[A-Za-z]:\\", "Users", r"\\(?!<)[^\\\s<>'\"`]+\\")), FIX_PATH),
    ("e-mail address", re.compile(
        r"(?<![\w.%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"),
     FIX_EMAIL),
    ("who decided", re.compile(
        r"\b(?:the )?owner (?:decided|said|asked|chose|told|wants|instructed|prefers)\b",
        re.I), FIX_ATTRIBUTION),
    ("who decided", re.compile(
        r"\bowner'?s (?:decision|instruction|request|wish|choice|preference)s?\b", re.I),
     FIX_ATTRIBUTION),
    ("who decided", re.compile(_j(r"\bdecided by the ", r"owner\b"), re.I), FIX_ATTRIBUTION),
    ("who decided", re.compile(r"本人の(?:指示|決定|発言|意向|希望|判断)"), FIX_ATTRIBUTION),
    ("who decided", re.compile(r"(?:ユーザー|オーナー)の(?:指示|指摘|発言|決定)"), FIX_ATTRIBUTION),
]

STAGE2 = [
    ("home path", re.compile(r"(?<![\w~])~/"), FIX_HOME),
    ("developer's machine", re.compile(r"Docker Desktop", re.I), FIX_MACHINE),
    ("developer's machine", re.compile(r"\b(?:this|my|our|the author's) Mac\b", re.I), FIX_MACHINE),
    ("developer's machine", re.compile(r"MacBook", re.I), FIX_MACHINE),
    ("developer's machine", re.compile(
        r"\b(?:on|in) (?:an? )?(?:arm64 |Apple Silicon |M[1-9] )?Mac\b", re.I), FIX_MACHINE),
    ("developer's machine", re.compile(r"(?:この|手元の) ?Mac"), FIX_MACHINE),
    ("developer's machine", re.compile(r"Rosetta", re.I), FIX_MACHINE),
    ("division of the work", re.compile(r"\bthe leader\b", re.I), FIX_WORK),
    ("division of the work", re.compile(r"\bsub-?agents?\b", re.I), FIX_WORK),
    ("division of the work", re.compile(r"\bthe session that\b", re.I), FIX_WORK),
    ("division of the work", re.compile(r"\b(?:took|taking) over\b", re.I), FIX_WORK),
    ("division of the work", re.compile(r"\bhanded (?:it )?over\b", re.I), FIX_WORK),
    ("division of the work", re.compile(
        r"リーダー|サブエージェント|このセッション|別のセッション|引き取"), FIX_WORK),
    ("billing", re.compile(r"free tier", re.I), FIX_BILLING),
    ("billing", re.compile(r"granted credits?", re.I), FIX_BILLING),
    ("billing", re.compile(r"\bcredits? (?:balance|grant)", re.I), FIX_BILLING),
    ("billing", re.compile(r"無料枠|付与のクレジット|クレジット|課金"), FIX_BILLING),
]

EMAIL_KIND = "e-mail address"


def allowed_emails(root):
    """The addresses that the repository publishes as contacts, from
    SECURITY.md."""
    path = os.path.join(root, "SECURITY.md")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return set()
    pattern = [p for k, p, _ in STAGE1 if k == EMAIL_KIND][0]
    return {m.group(0).lower() for m in pattern.finditer(text)}


# Domains that cannot belong to anybody (RFC 2606 and RFC 6761): tests and
# examples use them for made-up addresses.
_RESERVED_DOMAIN = re.compile(
    r"(?:^|\.)(?:example\.(?:com|net|org)|example|invalid|test|localhost)$")


def email_allowed(line, match, allowed):
    a = match.group(0).lower()
    if "noreply" in a or a in allowed:
        return True
    if _RESERVED_DOMAIN.search(a.rsplit("@", 1)[1]):
        return True
    # The user information of a URL (https://user:pass@host/), not an
    # address; "mailto:" is followed by an address.
    before = line[:match.start()]
    if before.endswith(":") and not before.lower().endswith("mailto:"):
        return True
    return False


def scan_line(line, patterns, allowed):
    """The kinds found in one line, each with its fix, in the order of the
    patterns, without repeats."""
    found = []
    for kind, pattern, fix in patterns:
        for m in pattern.finditer(line):
            if kind == EMAIL_KIND and email_allowed(line, m, allowed):
                continue
            if (kind, fix) not in found:
                found.append((kind, fix))
            break
    return found


def scan_text(text, place, patterns, allowed, out):
    for number, line in enumerate(text.splitlines(), 1):
        for kind, fix in scan_line(line, patterns, allowed):
            out.append("%s, line %d: %s: %s" % (place, number, kind, fix))


def git(root, *args):
    result = subprocess.run(["git", "-C", root] + list(args),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != 0:
        sys.stderr.write("git %s failed: %s" % (
            " ".join(args), result.stderr.decode("utf-8", "replace")))
        sys.exit(2)
    return result.stdout


def excluded(path):
    return path.startswith(EXCLUDED_DIRS) or path in EXCLUDED_FILES


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def scan_added_lines(root, base, head, allowed, out):
    merge_base = git(root, "merge-base", base, head).decode().strip()
    diff = git(root, "diff", "--no-color", "--no-ext-diff", "--no-renames",
               "--no-textconv", "-U0", merge_base, head, "--")
    path = None
    number = 0
    for raw in diff.split(b"\n"):
        if raw.startswith(b"+++ "):
            name = raw[4:].decode("utf-8", "replace")
            path = name[2:] if name.startswith("b/") else None
            if path is not None and excluded(path):
                path = None
            continue
        if raw.startswith(b"--- ") or raw.startswith(b"diff --git "):
            continue
        line = raw.decode("utf-8", "replace")
        m = _HUNK.match(line)
        if m:
            number = int(m.group(1))
            continue
        if line.startswith("+") and path is not None:
            for kind, fix in scan_line(line[1:], STAGE1, allowed):
                out.append("%s, line %d: %s: %s" % (path, number, kind, fix))
            number += 1


def scan_commit_messages(root, base, head, allowed, out):
    commits = git(root, "rev-list", "--no-merges", "%s..%s" % (base, head)).decode().split()
    for commit in commits:
        message = git(root, "log", "-1", "--format=%B", commit).decode("utf-8", "replace")
        scan_text(message, "the message of commit %s" % commit[:12],
                  STAGE1 + STAGE2, allowed, out)


def scan_file(path, place, allowed, out):
    with open(path, encoding="utf-8", errors="replace") as f:
        scan_text(f.read(), place, STAGE1 + STAGE2, allowed, out)


def scan_all(root, allowed, out):
    names = git(root, "ls-files", "-z").split(b"\0")
    for raw in names:
        if not raw:
            continue
        path = raw.decode("utf-8", "replace")
        if excluded(path):
            continue
        full = os.path.join(root, path)
        if os.path.islink(full) or not os.path.isfile(full):
            continue
        with open(full, "rb") as f:
            data = f.read()
        if b"\0" in data[:8192]:
            continue
        scan_text(data.decode("utf-8", "replace"), path, STAGE1, allowed, out)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check the text that a pull request publishes "
                    "(\"What public records hold\" in AGENTS.md).")
    parser.add_argument("base", nargs="?", help="the base branch or commit")
    parser.add_argument("head", nargs="?", help="the head commit")
    parser.add_argument("--title-file", help="a file with the title of the pull request")
    parser.add_argument("--body-file", help="a file with the body of the pull request")
    parser.add_argument("--all", action="store_true",
                        help="read every tracked file with the patterns of stage 1")
    args = parser.parse_args(argv)

    root = git(os.getcwd(), "rev-parse", "--show-toplevel").decode().strip()
    allowed = allowed_emails(root)
    out = []
    if args.all:
        if args.base or args.head:
            parser.error("--all takes no BASE and HEAD")
        scan_all(root, allowed, out)
    else:
        if not (args.base and args.head):
            parser.error("BASE and HEAD are needed (or --all)")
        scan_added_lines(root, args.base, args.head, allowed, out)
        scan_commit_messages(root, args.base, args.head, allowed, out)
    if args.title_file:
        scan_file(args.title_file, "the title of the pull request", allowed, out)
    if args.body_file:
        scan_file(args.body_file, "the body of the pull request", allowed, out)

    for line in out:
        print(line)
    if out:
        print("%d finding(s). Rewrite each line as \"What public records hold\" "
              "in AGENTS.md says." % len(out), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
