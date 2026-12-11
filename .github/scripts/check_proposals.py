#!/usr/bin/env python3
"""Report the proposals that need a decision ("Proposals" in AGENTS.md).

    python3 .github/scripts/check_proposals.py [--dir DIR] [--today YYYY-MM-DD] [--days N]

It reads every Markdown file directly under DIR (default docs/proposals):
each one is a proposal in progress, and DIR/archive/ holds the finished and
the rejected ones, which it does not read. From the text before the first
"## " heading of each file it takes:

- the state: the paragraph that starts with "Status:";
- the next step or the wait: the paragraphs that start with "Next step:",
  "Next steps:" or "Waits for:" (a line that starts with one of these, or
  with "Status:", starts a paragraph of its own);
- the date that the proposal names: the latest date written as YYYY-MM-DD
  in those paragraphs. AGENTS.md lets them name a date only for work that
  can be done only at that time, so every date there is read as such a date;

and from git the date in UTC of the last commit that changed the file
(TZ=UTC0 git log -1 --date=format-local:%Y-%m-%d --format=%cd), so that
it and TODAY are dates of the same time zone. Lines inside a code fence
(```) are not read: a fenced line that starts with "Next step:" names no
next step, and a fenced line that starts with "## " is not a heading. It
prints, in Markdown, a table of the proposals
and then the list of those that need a decision, each with its reasons:

- its date has passed (the date is before TODAY);
- no commit changed it for more than N days (default 14);
- it names no next step and no wait.

TODAY is the date in UTC unless --today gives it. The report is
information for the session that reads it, not a gate: the script exits
with 0 whatever it finds. It exits with 2 on a usage error, and with 1 when
DIR or a proposal cannot be read or git cannot read the history of a file
(run it in a clone with the whole history: in a shallow clone every file
has the date of the last commit).

Only the standard library of Python 3 is used.
"""

import argparse
import datetime
import os
import re
import subprocess
import sys

STATUS = re.compile(r"^Status:\s*", re.IGNORECASE)
NEXT = re.compile(r"^(Next steps?|Waits for):\s*", re.IGNORECASE)
DATE = re.compile(r"(?<![0-9])([0-9]{4}-[0-9]{2}-[0-9]{2})(?![0-9])")
SUMMARY_CHARS = 160


class ReadError(Exception):
    pass


def preamble_paragraphs(text):
    """The paragraphs before the first "## " heading, each as one line."""
    paragraphs = []
    current = []
    in_code = False
    for line in text.splitlines():
        # A fenced block is an example, not a part of the proposal's
        # state: its lines, and the fences, are left out, and a fence ends
        # the paragraph before it.
        if line.startswith("```"):
            in_code = not in_code
            if current:
                paragraphs.append(" ".join(current))
                current = []
            continue
        if in_code:
            continue
        if line.startswith("## "):
            break
        stripped = line.strip()
        # A blank line ends a paragraph, and so does a line that starts
        # with "Status:", "Next step:" or "Waits for:": a proposal may
        # write its next step on the line after its status.
        if stripped == "" or (current and (STATUS.match(stripped) or NEXT.match(stripped))):
            if current:
                paragraphs.append(" ".join(current))
                current = []
            if stripped == "":
                continue
        current.append(stripped)
    if current:
        paragraphs.append(" ".join(current))
    return paragraphs


def shorten(text):
    if len(text) <= SUMMARY_CHARS:
        return text
    return text[: SUMMARY_CHARS - 3].rstrip() + "..."


def named_date(paragraphs):
    dates = []
    for paragraph in paragraphs:
        for match in DATE.finditer(paragraph):
            try:
                dates.append(datetime.date.fromisoformat(match.group(1)))
            except ValueError:
                continue
    return max(dates) if dates else None


def last_commit(path):
    directory, name = os.path.split(path)
    # %cs would give the date in the committer's own offset; the date in
    # UTC is of the same time zone as TODAY.
    env = dict(os.environ, TZ="UTC0")
    try:
        result = subprocess.run(
            [
                "git", "-C", directory or ".", "log", "-1",
                "--date=format-local:%Y-%m-%d", "--format=%cd", "--", name,
            ],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
    except OSError as error:
        raise ReadError("git: %s" % error)
    if result.returncode != 0:
        raise ReadError("git log %s: %s" % (path, result.stderr.strip()))
    value = result.stdout.strip()
    if not value:
        return None
    return datetime.date.fromisoformat(value)


def read_proposal(path):
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as error:
        raise ReadError("%s: %s" % (path, error))
    paragraphs = preamble_paragraphs(text)
    status = next((STATUS.sub("", p) for p in paragraphs if STATUS.match(p)), None)
    nexts = [p for p in paragraphs if NEXT.match(p)]
    return {
        "path": path,
        "status": status,
        "next": nexts,
        "date": named_date(nexts),
        "commit": last_commit(path),
    }


def reasons(proposal, today, days):
    found = []
    if proposal["date"] is not None and proposal["date"] < today:
        found.append("its date %s has passed" % proposal["date"].isoformat())
    if proposal["commit"] is not None:
        age = (today - proposal["commit"]).days
        if age > days:
            found.append(
                "no commit changed it for %d days (the last on %s)"
                % (age, proposal["commit"].isoformat())
            )
    if not proposal["next"]:
        found.append(
            "it names no next step and no wait (a paragraph that starts with"
            " `Next step:` or `Waits for:` before its first `##` heading)"
        )
    return found


def cell(text):
    return text.replace("|", "\\|")


def report(proposals, today, days, directory):
    out = []
    out.append("# Proposals in progress (%s)" % today.isoformat())
    out.append("")
    out.append(
        "Every file directly under `%s`; finished and rejected proposals are"
        " under `archive/`. A proposal needs a decision when its date has"
        " passed, when no commit changed it for more than %d days, or when it"
        " names no next step and no wait (\"Proposals\" in AGENTS.md)." % (directory, days)
    )
    out.append("")
    out.append("| Proposal | State | Last commit | Next step or wait | Date it names |")
    out.append("|---|---|---|---|---|")
    for p in proposals:
        out.append(
            "| `%s` | %s | %s | %s | %s |"
            % (
                os.path.basename(p["path"]),
                cell(shorten(p["status"])) if p["status"] else "(no `Status:` paragraph)",
                p["commit"].isoformat() if p["commit"] else "(not committed)",
                cell(shorten(" ".join(p["next"]))) if p["next"] else "(none)",
                p["date"].isoformat() if p["date"] else "(none)",
            )
        )
    out.append("")
    out.append("## Need a decision")
    out.append("")
    listed = 0
    for p in proposals:
        found = reasons(p, today, days)
        if found:
            listed += 1
            out.append("- `%s`: %s." % (os.path.basename(p["path"]), "; ".join(found)))
    if listed == 0:
        out.append("None.")
    else:
        out.append("")
        out.append(
            "For each proposal above, decide today to finish it (do the next"
            " step, or correct its paragraph) or to reject it (move it to"
            " `archive/` with the reason)."
        )
    return "\n".join(out) + "\n", listed


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Report the proposals that need a decision. Exits with 0 whatever it finds."
    )
    parser.add_argument("--dir", default="docs/proposals", help="the directory of the proposals")
    parser.add_argument("--today", help="the date of the report (YYYY-MM-DD); default: today in UTC, the time zone of the commit dates")
    parser.add_argument("--days", type=int, default=14, help="days without a commit before a proposal is listed")
    args = parser.parse_args(argv)
    if args.today:
        try:
            args.today = datetime.date.fromisoformat(args.today)
        except ValueError:
            parser.error("--today: not a date in the form YYYY-MM-DD: %s" % args.today)
    else:
        args.today = datetime.datetime.now(datetime.timezone.utc).date()
    if args.days < 0:
        parser.error("--days: must not be negative")
    return args


def main(argv):
    args = parse_args(argv)
    try:
        names = sorted(os.listdir(args.dir))
    except OSError as error:
        print("check_proposals: %s: %s" % (args.dir, error), file=sys.stderr)
        return 1
    try:
        proposals = [
            read_proposal(os.path.join(args.dir, name))
            for name in names
            if name.endswith(".md") and os.path.isfile(os.path.join(args.dir, name))
        ]
    except ReadError as error:
        print("check_proposals: %s" % error, file=sys.stderr)
        return 1
    text, _ = report(proposals, args.today, args.days, args.dir)
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
