#!/usr/bin/env python3
"""Check the text that a pull request publishes ("What public records hold"
in AGENTS.md).

    python3 .github/scripts/check_public_text.py BASE HEAD [--title-file F] [--body-file F]
    python3 .github/scripts/check_public_text.py BASE HEAD --event-file F
    python3 .github/scripts/check_public_text.py --all
    python3 .github/scripts/check_public_text.py --blobs F

With BASE and HEAD, it reads:

- the lines that HEAD adds since its merge base with BASE, outside mruby/,
  dependence/ and configure (vendored or generated) and outside binary
  files, with the patterns of stage 1;
- every commit of BASE..HEAD, merges included, that no published branch
  has yet (PUBLISHED_BRANCHES), because the merge commit of a pull request
  takes every commit of its branch to the base branch: the lines that the
  commit adds outside those files, also those that a later commit removes,
  with the patterns of stage 1, and its message, with the patterns of
  stages 1 and 2. Of a merge, the lines are those that none of its parents
  has: what the resolution of a conflict wrote. The lines of the commits
  that git subtree writes for a vendored tree are not read;
- the title and the body of the pull request, from the files given, or
  from the event payload of GitHub Actions (--event-file), with the
  patterns of stages 1 and 2.

With --all, it reads every file that git tracks, outside mruby/,
dependence/ and configure and outside binary files, with the patterns of stage 1. That
shows whether a pattern matches text that the rules allow.

With --blobs, it reads the contents of files that the repository holds as
blobs, binary files too, for secrets and local absolute paths. Each line of
F (- is the standard input) is the id of a blob, a tab and the name to print
for it. test/check_added_files.sh uses it for files that only an earlier
commit has.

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
that turns a finding off: a finding is fixed by rewriting the text, in a
new commit, except for what only a commit holds.

A line that only an earlier commit adds, and HEAD no longer, and a line of
the message of a commit are printed with the commit. A secret there is a
finding: it has to be revoked, and a new commit revokes nothing. A line of
the other kinds there does not change the exit status: no new commit takes
it away, and a check that stayed red would ask for a rewrite of the
history, which only the repository's owner permits.

Only the standard library of Python 3 is used.
"""

import argparse
import json
import os
import re
import subprocess
import sys

# The vendored trees, and configure, which autoconf writes from configure.in
# (AGENTS.md, "Do not"): their text is not written in this repository.
EXCLUDED_DIRS = ("mruby/", "dependence/")
EXCLUDED_FILES = ("configure",)

# The branches that everybody can read. The check stops a text before it is
# published, so a commit that one of them already has is not read: the pull
# request does not publish it, and it cannot be rewritten. For example, a
# pull request that merges master into next brings the commits of master.
PUBLISHED_BRANCHES = ("refs/remotes/origin/master", "refs/remotes/origin/next",
                      "refs/remotes/origin/v2.x")


def _j(*parts):
    # Joins the parts of a pattern. Literal parts that would match the
    # pattern itself are split, so that this file passes its own check.
    return "".join(parts)


# A path segment: one or more characters that end at a slash, a space or a
# quote. "<" starts a placeholder such as /home/<name>/.
_SEG = r"[^/\\\s<>'\"`()]+"
# Not preceded by a part of a URL or of another path, except after file://
# (file:///Users/...) and after a short option written without a space
# (-v/home/..., -I/Users/...).
_START = (r"(?:(?<=[Ff][Ii][Ll][Ee]://)|(?<=(?<![\w-])-[A-Za-z])"
          r"|(?<![\w.~/-]))")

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
# For a line that an earlier commit adds and the head does not.
FIX_KEPT_SECRET = ("the head does not add this line, but the merge takes the "
                   "commit to the base branch: revoke the value, then ask the "
                   "repository's owner what to do with the commit")
FIX_KEPT = ("the head does not add this line, but the merge takes the commit "
            "to the base branch: when the commit is pushed, name it in the "
            "pull request, without quoting the line")
# For the message of a commit, which no later commit changes.
FIX_MESSAGE_SECRET = ("revoke the value, then ask the repository's owner what "
                      "to do with the commit: no new commit changes its message")
FIX_KEPT_MESSAGE = ("no new commit changes this message, and the merge takes "
                    "it to the base branch: when the commit is pushed, name "
                    "it in the pull request, without quoting the line")
ADVICE = ("check_public_text: a new commit does not take a line or a message "
          "out of the commit that holds it, and the merge takes every commit "
          "of the branch to the base branch. Revoke a secret first: a branch "
          "that was pushed is public. Do not push a commit that is not pushed "
          "yet: \"What public records hold\" in AGENTS.md says what to do "
          "with it. Rewrite commits only when the repository's owner permits "
          "it, and ask without quoting the text.")

SECRET_KIND = "secret"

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
    # "resource owner" is a role of OAuth, not a person of this project.
    ("who decided", re.compile(
        r"\b(?:the )?(?<!resource )owner "
        r"(?:decided|said|asked|chose|told|wants|instructed|prefers"
        r"|answered|found|agreed|confirmed|replied|noted|requested|pointed out"
        r"|clarified|selected|authorized)\b",
        re.I), FIX_ATTRIBUTION),
    ("who decided", re.compile(
        r"(?<!resource )\bowner'?s (?:decision|instruction|request|wish|choice|preference)s?\b",
        re.I), FIX_ATTRIBUTION),
    ("who decided", re.compile(_j(r"\bdecided by the ", r"owner\b"), re.I), FIX_ATTRIBUTION),
    ("who decided", re.compile(r"本人の(?:指示|決定|発言|意向|希望|判断)"), FIX_ATTRIBUTION),
    # ユーザー not at the end of a longer katakana word (エンドユーザー, a
    # user of the product). オーナー is found also at the end of one
    # (プロジェクトオーナー, a person of this project).
    ("who decided", re.compile(
        r"(?:(?<![\u30a1-\u30fa\u30fc])ユーザー|オーナー)の(?:指示|指摘|発言|決定)"),
     FIX_ATTRIBUTION),
    # オーナー or 本人, marked by は or が, as the subject of a sentence that
    # says what that person decided, chose or answered, in the past or the
    # perfect, anywhere before the end of the sentence. A procedure in the
    # present tense, which names the role that acts (オーナーは…を判断します),
    # is not reported. ユーザー is left out: there it is a user of the product,
    # who chooses settings.
    ("who decided", re.compile(
        r"(?:(?<!リソース)オーナー|本人)[はが][^。\n]*?"
        r"(?:(?:決め|決定し|選び|判断し|答え|指示し|求め)(?:ました|た(?!い)|ている|ています)"
        r"|選ん(?:だ|でいる|でいます))"),
     FIX_ATTRIBUTION),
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
PATH_KIND = "local path"

# The patterns for the content of a whole file (--blobs).
BLOB_PATTERNS = [(k, p, fix) for k, p, fix in STAGE1 if k in (SECRET_KIND, PATH_KIND)]


# In a binary file, the type and the length of a string can stand right
# before it and look like one or two letters, as in Python's bytecode. So
# only three characters of a name before a path make it a part of another
# path or of a URL. A name has no control character, which ends a string.
def _in_binary(pattern):
    text = pattern.pattern.replace(_START, r"(?<![\w.~-]{3})")
    text = text.replace("[^", r"[^\x00-\x1f\x7f")
    return re.compile(text[2:] if text.startswith(r"\b") else text, re.A)


BINARY_PATTERNS = [(k, _in_binary(p), fix) for k, p, fix in BLOB_PATTERNS]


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

# The trailer that Dependabot puts at the end of the message of each of its
# commits. The address is GitHub's support address, not that of a person.
_DEPENDABOT_TRAILER = re.compile(
    r"^\s*Signed-off-by: dependabot\[bot\] <support@github\.com>\s*$")


def email_allowed(line, match, allowed):
    a = match.group(0).lower()
    if "noreply" in a or a in allowed:
        return True
    if _DEPENDABOT_TRAILER.match(line):
        return True
    if _RESERVED_DOMAIN.search(a.rsplit("@", 1)[1]):
        return True
    # The user information of a URL (https://user:pass@host/,
    # ssh://git@host/), not an address; "mailto:" is followed by an address.
    before = line[:match.start()]
    if before.endswith(":") and not before.lower().endswith("mailto:"):
        return True
    if before.endswith("://"):
        return True
    # A remote of git in the form of scp (user@host:path).
    after = line[match.end():match.end() + 2]
    if len(after) == 2 and after[0] == ":" and not after[1].isspace():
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


# git takes the attributes of files from a tree without any, and not from
# .gitattributes or the files of the user and the system: with -diff or
# binary, it would hide the lines of a text file. A file that holds a NUL
# byte near its start stays binary. Two limits: git before 2.41 does not know
# the variable and reads .gitattributes, and every version reads the file
# info/attributes of the git directory, which a new clone does not have.
NO_ATTRIBUTES = {"GIT_ATTR_SOURCE": "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
                 "GIT_ATTR_NOSYSTEM": "1"}


def git(root, *args):
    result = subprocess.run(["git", "-C", root, "-c", "core.attributesFile=" + os.devnull,
                             "-c", "core.bigFileThreshold=512m"] + list(args), env=dict(os.environ, **NO_ATTRIBUTES),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != 0:
        sys.stderr.write("git %s failed: %s" % (
            " ".join(args), result.stderr.decode("utf-8", "replace")))
        sys.exit(2)
    return result.stdout


def excluded(path):
    return path.startswith(EXCLUDED_DIRS) or path in EXCLUDED_FILES


# The header of a hunk, of a diff with one parent ("@@ -1 +1,2 @@") or of the
# diff of a merge, which has one "-" range and one more "@" for each parent.
_HUNK = re.compile(rb"^(@@+) (?:-\d+(?:,\d+)? )+\+(\d+)(?:,\d+)? \1")

_ESCAPES = {b"a": 7, b"b": 8, b"t": 9, b"n": 10, b"v": 11, b"f": 12, b"r": 13,
            b'"': 34, b"\\": 92}


def unquote_path(name):
    """The path of a "+++ " line of a diff, without the prefix "b/". git
    writes a name with a tab, a newline, a quote or a backslash in double
    quotes with C escapes (and, without core.quotePath=false, any byte
    outside ASCII as an octal escape), and adds a tab after a name that has
    a space. Returns None for /dev/null."""
    if name.startswith(b'"') and name.endswith(b'"'):
        body, out, i = name[1:-1], bytearray(), 0
        while i < len(body):
            c = body[i:i + 1]
            if c == b"\\" and i + 1 < len(body):
                n = body[i + 1:i + 2]
                if n in _ESCAPES:
                    out.append(_ESCAPES[n])
                    i += 2
                    continue
                if body[i + 1:i + 4].isdigit():
                    out.append(int(body[i + 1:i + 4], 8) & 0xff)
                    i += 4
                    continue
            out += c
            i += 1
        name = bytes(out)
    elif name.endswith(b"\t"):
        name = name[:-1]
    if not name.startswith(b"b/"):
        return None
    return name[2:].decode("utf-8", "replace")


# Starts the line that names a commit in the output of git log (COMMIT_LINE).
# No other line of that output starts with it: a line of a hunk starts with
# "+", "-", a space or a backslash, and a line of a header with a word.
COMMIT_MARK = b"\x1e"
COMMIT_LINE = "--format=%x1e%H"


def added_lines(diff):
    """Yields (commit, path, line number, text) for each line that a diff
    made with -U0 adds. The commit is None in the output of git diff. In the
    diff of a merge (--cc), a line has one mark for each parent, and it is
    added when no parent has it. A binary file has no added lines."""
    commit = path = None
    number = 0
    parents = 1
    # The header of a file runs from "diff --git" ("diff --cc" in a merge) to
    # its first hunk; only there is a line that starts with "+++ " the name of
    # the file. Inside a hunk, it is an added line whose text starts with "++ ".
    in_header = True
    for raw in diff.split(b"\n"):
        if raw.startswith(COMMIT_MARK):
            commit = raw[1:].decode("ascii")
            in_header, path = True, None
            continue
        if raw.startswith(b"diff --"):
            in_header, path = True, None
            continue
        m = _HUNK.match(raw)
        if m:
            in_header = False
            parents = len(m.group(1)) - 1
            number = int(m.group(2))
            continue
        if in_header:
            if raw.startswith(b"+++ "):
                path = unquote_path(raw[4:])
                if path is not None and excluded(path):
                    path = None
            continue
        marks = raw[:parents]
        if b"-" in marks or b"\\" in marks:
            continue
        if marks == b"+" * parents and path is not None:
            yield commit, path, number, raw[parents:].decode("utf-8", "replace")
        number += 1


# The options of a diff that added_lines reads, whatever the settings of git
# say: diff.noprefix, for example, takes away the "b/" before a path.
DIFF_OPTIONS = ["--no-color", "--no-ext-diff", "--no-renames", "--no-textconv",
                "-U0", "--src-prefix=a/", "--dst-prefix=b/"]
# The same for each git log, whose output is read as UTF-8.
LOG_OPTIONS = ["--no-show-signature", "--encoding=UTF-8"]


def scan_added_lines(root, base, head, allowed, out):
    """The lines that the head adds since the merge base. Returns the kind
    and the text of each line found."""
    merge_base = git(root, "merge-base", base, head).decode().strip()
    diff = git(root, "-c", "core.quotePath=false", "diff", *DIFF_OPTIONS,
               merge_base, head, "--")
    found = set()
    for _, path, number, text in added_lines(diff):
        for kind, fix in scan_line(text, STAGE1, allowed):
            out.append("%s, line %d: %s: %s" % (path, number, kind, fix))
            found.add((kind, text))
    return found


def new_commits(root, base, head):
    """The commits of BASE..HEAD that no published branch has, as the
    arguments of git log."""
    refs = git(root, "for-each-ref", "--format=%(refname)", *PUBLISHED_BRANCHES).decode().split()
    return ["%s..%s" % (base, head), "--not"] + [r for r in refs if r in PUBLISHED_BRANCHES]


_SUBTREE_DIR = re.compile(r"^git-subtree-dir: (\S+)$", re.M)
_SUBTREE_SPLIT = re.compile(r"^git-subtree-split: [0-9a-f]{40}$", re.M)


def vendored_dir(message):
    """The vendored tree whose squash git subtree wrote with this message."""
    m = _SUBTREE_DIR.search(message)
    if m and _SUBTREE_SPLIT.search(message) and (m.group(1) + "/").startswith(EXCLUDED_DIRS):
        return m.group(1)
    return None


def vendored_commits(root, commits):
    """The commits of git subtree --squash for a vendored tree. Their paths
    are those of that tree, without its prefix, so excluded() does not know
    them. The message alone does not tell one: each parent, if there is one,
    is the squash of an earlier update of the same tree."""
    log = git(root, "log", "-z", "--no-patch", *LOG_OPTIONS, "--basic-regexp",
              "--grep=^git-subtree-dir: ", "--format=%H %P%n%B", *commits, "--")
    found = set()
    for entry in log.decode("utf-8", "replace").split("\0"):
        ids, _, message = entry.partition("\n")
        tree = vendored_dir(message)
        if tree and all(
                vendored_dir(git(root, "log", "-1", *LOG_OPTIONS, "--format=%B", parent)
                             .decode("utf-8", "replace")) == tree
                for parent in ids.split()[1:]):
            found.add(ids.split()[0])
    return found


def scan_commit_lines(root, commits, at_head, allowed, out, kept):
    """The lines that each of the commits adds, without those that
    scan_added_lines reported (at_head). A secret goes to out, and a line of
    another kind to kept.

    The diff of a merge is --cc, not --remerge-diff: git skips a merge of more
    than two parents with --remerge-diff, and makes each merge again for it."""
    log = git(root, "-c", "core.quotePath=false", "-c", "log.showRoot=true",
              "log", "--cc", *DIFF_OPTIONS, *LOG_OPTIONS, COMMIT_LINE,
              *commits, "--")
    vendored = vendored_commits(root, commits)
    for commit, path, number, text in added_lines(log):
        if commit in vendored:
            continue
        for kind, _ in scan_line(text, STAGE1, allowed):
            if (kind, text) in at_head:
                continue
            place = "%s, line %d in commit %s: %s" % (path, number, commit[:12], kind)
            if kind == SECRET_KIND:
                out.append("%s: %s" % (place, FIX_KEPT_SECRET))
            else:
                kept.append("%s: %s" % (place, FIX_KEPT))


def scan_commit_messages(root, commits, allowed, out, kept):
    """A secret goes to out, and a line of another kind to kept."""
    # A message holds no NUL.
    log = git(root, "log", "-z", "--no-patch", *LOG_OPTIONS,
              "--format=%H%n%B", *commits, "--")
    for message in log.decode("utf-8", "replace").split("\0"):
        commit, _, text = message.partition("\n")
        for number, line in enumerate(text.splitlines(), 1):
            for kind, _ in scan_line(line, STAGE1 + STAGE2, allowed):
                place = "the message of commit %s, line %d: %s" % (commit[:12], number, kind)
                if kind == SECRET_KIND:
                    out.append("%s: %s" % (place, FIX_MESSAGE_SECRET))
                else:
                    kept.append("%s: %s" % (place, FIX_KEPT_MESSAGE))


def scan_file(path, place, allowed, out):
    with open(path, encoding="utf-8", errors="replace") as f:
        scan_text(f.read(), place, STAGE1 + STAGE2, allowed, out)


def scan_event(path, allowed, out):
    """The title and the body of the pull request in the event payload of
    GitHub Actions ($GITHUB_EVENT_PATH). They are read from the file, not
    passed through the environment, where Linux limits one string to
    128 KiB."""
    with open(path, encoding="utf-8") as f:
        event = json.load(f)
    pr = event.get("pull_request") or {}
    scan_text(pr.get("title") or "", "the title of the pull request",
              STAGE1 + STAGE2, allowed, out)
    scan_text(pr.get("body") or "", "the body of the pull request",
              STAGE1 + STAGE2, allowed, out)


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


def scan_blobs(root, lines, out):
    """Each of the lines is the id of a blob, a tab and a name. A name is
    printed once for each kind that one of its blobs holds."""
    with subprocess.Popen(["git", "-C", root, "cat-file", "--batch"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as cat:
        for line in lines:
            blob, _, name = line.rstrip(b"\n").partition(b"\t")
            cat.stdin.write(blob + b"\n")
            cat.stdin.flush()
            header = cat.stdout.readline().split()
            if len(header) != 3 or header[1] != b"blob":
                sys.stderr.write("check_public_text: %s is not a blob of this repository\n"
                                 % blob.decode("utf-8", "replace"))
                sys.exit(2)
            data = cat.stdout.read(int(header[2]))
            cat.stdout.read(1)
            if b"\0" in data:
                texts, patterns = [data.decode("latin-1")], BINARY_PATTERNS
            else:
                texts, patterns = data.decode("utf-8", "replace").splitlines(), BLOB_PATTERNS
            for text in texts:
                for kind, _ in scan_line(text, patterns, set()):
                    finding = "%s: holds a %s" % (name.decode("utf-8", "replace"), kind)
                    if finding not in out:
                        out.append(finding)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check the text that a pull request publishes "
                    "(\"What public records hold\" in AGENTS.md).")
    parser.add_argument("base", nargs="?", help="the base branch or commit")
    parser.add_argument("head", nargs="?", help="the head commit")
    parser.add_argument("--title-file", help="a file with the title of the pull request")
    parser.add_argument("--body-file", help="a file with the body of the pull request")
    parser.add_argument("--event-file",
                        help="the event payload of GitHub Actions, for the title and the "
                             "body of the pull request")
    parser.add_argument("--all", action="store_true",
                        help="read every tracked file with the patterns of stage 1")
    parser.add_argument("--blobs", metavar="F",
                        help="read the blobs that the file F lists for secrets and local "
                             "paths (each line: an id, a tab and a name; - is the standard "
                             "input)")
    args = parser.parse_args(argv)

    root = git(os.getcwd(), "rev-parse", "--show-toplevel").decode().strip()
    allowed = allowed_emails(root)
    # A name that the encoding of the output does not have stops nothing.
    sys.stdout.reconfigure(errors="backslashreplace")
    out = []
    if args.blobs:
        if args.base or args.head or args.all:
            parser.error("--blobs takes no BASE and HEAD, and no --all")
        if args.blobs == "-":
            scan_blobs(root, sys.stdin.buffer, out)
        else:
            with open(args.blobs, "rb") as f:
                scan_blobs(root, f, out)
        for line in out:
            print(line)
        return 1 if out else 0
    # The lines that only a commit holds, in its message or because a later
    # commit removes them, other than secrets.
    kept = []
    # Whether a commit holds what was found, and not only the title or the
    # body, which an edit changes.
    in_commits = False
    if args.all:
        if args.base or args.head:
            parser.error("--all takes no BASE and HEAD")
        scan_all(root, allowed, out)
    else:
        if not (args.base and args.head):
            parser.error("BASE and HEAD are needed (or --all)")
        at_head = scan_added_lines(root, args.base, args.head, allowed, out)
        commits = new_commits(root, args.base, args.head)
        scan_commit_lines(root, commits, at_head, allowed, out, kept)
        scan_commit_messages(root, commits, allowed, out, kept)
        in_commits = bool(out or kept)
    if args.title_file:
        scan_file(args.title_file, "the title of the pull request", allowed, out)
    if args.body_file:
        scan_file(args.body_file, "the body of the pull request", allowed, out)
    if args.event_file:
        scan_event(args.event_file, allowed, out)

    for line in out + kept:
        print(line)
    if in_commits:
        print(ADVICE, file=sys.stderr)
    if out:
        print("%d finding(s). Do what each line says; the rules are in "
              "\"What public records hold\" in AGENTS.md." % len(out), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
