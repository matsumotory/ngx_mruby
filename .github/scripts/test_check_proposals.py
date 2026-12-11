#!/usr/bin/env python3
"""Tests of check_proposals.py: python3 .github/scripts/test_check_proposals.py

Each test writes proposals into a temporary git repository, commits them
with a set date, and runs the script on it with a set --today.
"""

import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "check_proposals.py")
TODAY = "2026-12-12"


class Repo:
    def __init__(self, root):
        self.root = root
        self.dir = os.path.join(root, "docs", "proposals")
        os.makedirs(os.path.join(self.dir, "archive"))
        self.git("init", "-q")

    def git(self, *args, date=None):
        env = dict(os.environ)
        env.update(
            {
                "GIT_AUTHOR_NAME": "test",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "test",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
            }
        )
        if date:
            # A day alone is noon in UTC; a full time keeps its offset.
            if "T" not in date:
                date += "T12:00:00+00:00"
            env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
        subprocess.run(["git", "-C", self.root] + list(args), check=True, env=env, capture_output=True)

    def write(self, name, text, date):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(textwrap.dedent(text).lstrip())
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "add " + name, date=date)


def run(directory, *extra):
    return subprocess.run(
        [sys.executable, SCRIPT, "--dir", directory, "--today", TODAY] + list(extra),
        capture_output=True,
        text=True,
    )


def needs(output):
    """The names under "Need a decision", with their lines."""
    section = output.split("## Need a decision", 1)[1]
    found = {}
    for line in section.splitlines():
        if line.startswith("- `"):
            name = line[3 : line.index("`", 3)]
            found[name] = line
    return found


COMPLETE = """
    # A proposal

    Status: in progress.

    Next step: the first piece of work.

    ## 1. Body
    """


class CheckProposalsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Repo(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def check(self):
        result = run(self.repo.dir)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout, needs(result.stdout)

    def test_complete_proposal_is_not_listed(self):
        self.repo.write("a.md", COMPLETE, "2026-12-10")
        out, found = self.check()
        self.assertEqual(found, {})
        self.assertIn("None.", out)
        self.assertIn("| `a.md` | in progress. | 2026-12-10 | Next step: the first piece of work. | (none) |", out)

    def test_past_date_is_listed(self):
        self.repo.write(
            "a.md",
            """
            # A proposal

            Status: decided on 2026-10-01.

            Waits for: the release of a dependency, planned for 2026-12-11.

            ## 1. Body
            """,
            "2026-12-10",
        )
        out, found = self.check()
        self.assertIn("a.md", found)
        self.assertIn("its date 2026-12-11 has passed", found["a.md"])
        # The date of the Status paragraph is not the date that it names.
        self.assertIn("| 2026-12-11 |", out)

    def test_date_today_or_later_is_not_listed(self):
        self.repo.write(
            "a.md",
            """
            # A proposal

            Status: in progress.

            Waits for: two weeks of the release candidate, until 2026-12-26; it
            was published on 2026-12-12.

            ## 1. Body
            """,
            "2026-12-10",
        )
        out, found = self.check()
        self.assertEqual(found, {})
        self.assertIn("| 2026-12-26 |", out)

    def test_date_in_status_only_is_not_named(self):
        self.repo.write(
            "a.md",
            """
            # A proposal

            Status: decided on 2026-10-01.

            Next step: the first piece of work.

            ## 1. Body

            Waits for: something on 2026-01-01, after the first heading.
            """,
            "2026-12-10",
        )
        _, found = self.check()
        self.assertEqual(found, {})

    def test_stale_proposal_is_listed(self):
        self.repo.write("a.md", COMPLETE, "2026-11-27")
        _, found = self.check()
        self.assertIn("a.md", found)
        self.assertIn("no commit changed it for 15 days (the last on 2026-11-27)", found["a.md"])

    def test_fourteen_days_is_not_stale(self):
        self.repo.write("a.md", COMPLETE, "2026-11-28")
        _, found = self.check()
        self.assertEqual(found, {})

    def test_commit_date_is_in_utc(self):
        # 00:30 on 2026-11-28 at +09:00 is 15:30 on 2026-11-27 in UTC,
        # 15 days before TODAY, which is a day in UTC too. The date in the
        # committer's offset (2026-11-28) would make it 14 days.
        self.repo.write("a.md", COMPLETE, "2026-11-28T00:30:00+09:00")
        out, found = self.check()
        self.assertIn("a.md", found)
        self.assertIn("no commit changed it for 15 days (the last on 2026-11-27)", found["a.md"])
        self.assertIn("| `a.md` | in progress. | 2026-11-27 |", out)

    def test_fenced_next_step_does_not_count(self):
        self.repo.write(
            "a.md",
            """
            # A proposal

            Status: in progress.

            ```text
            Next step: an example inside a fence, so it does not count.
            ```

            ## 1. Body
            """,
            "2026-12-10",
        )
        out, found = self.check()
        self.assertIn("a.md", found)
        self.assertIn("it names no next step and no wait", found["a.md"])
        self.assertNotIn("an example inside a fence", out)

    def test_fenced_heading_does_not_end_the_preamble(self):
        self.repo.write(
            "a.md",
            """
            # A proposal

            Status: in progress.

            ```markdown
            ## An example heading inside a fence
            ```

            Next step: the first piece of work.

            ## 1. Body
            """,
            "2026-12-10",
        )
        out, found = self.check()
        self.assertEqual(found, {})
        self.assertIn("| `a.md` | in progress. | 2026-12-10 | Next step: the first piece of work. | (none) |", out)

    def test_fence_ends_the_paragraph_before_it(self):
        # The line after the fence starts a paragraph of its own: joined
        # to the "Waits for:" line before the fence, its date would be the
        # date that the proposal names, and that date has passed.
        self.repo.write(
            "a.md",
            """
            # A proposal

            Status: in progress.

            Waits for: a decision on the design.
            ```text
            an example
            ```
            The example was written on 2026-11-01.

            ## 1. Body
            """,
            "2026-12-10",
        )
        out, found = self.check()
        self.assertEqual(found, {})
        self.assertIn("| `a.md` | in progress. | 2026-12-10 | Waits for: a decision on the design. | (none) |", out)

    def test_days_option(self):
        self.repo.write("a.md", COMPLETE, "2026-12-10")
        result = run(self.repo.dir, "--days", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("no commit changed it for 2 days", needs(result.stdout)["a.md"])

    def test_no_next_step_is_listed(self):
        self.repo.write(
            "a.md",
            """
            # A proposal

            Status: in progress. What remains is in section 5.

            ## 1. Body

            Next step: written after the first heading, so it does not count.
            """,
            "2026-12-10",
        )
        out, found = self.check()
        self.assertIn("a.md", found)
        self.assertIn("it names no next step and no wait", found["a.md"])
        self.assertIn("| `a.md` | in progress. What remains is in section 5. | 2026-12-10 | (none) | (none) |", out)

    def test_three_reasons_on_one_line(self):
        self.repo.write(
            "a.md",
            """
            # A proposal

            Status: in progress.

            ## 1. Body
            """,
            "2026-10-01",
        )
        _, found = self.check()
        self.assertIn("no commit changed it", found["a.md"])
        self.assertIn("no next step", found["a.md"])

    def test_archive_and_other_files_are_not_read(self):
        self.repo.write("a.md", COMPLETE, "2026-12-10")
        with open(os.path.join(self.repo.dir, "archive", "old.md"), "w", encoding="utf-8") as f:
            f.write("# Old\n\nStatus: done.\n")
        with open(os.path.join(self.repo.dir, "notes.txt"), "w", encoding="utf-8") as f:
            f.write("not a proposal\n")
        self.repo.git("add", "-A")
        self.repo.git("commit", "-q", "-m", "archive", date="2026-01-01")
        out, found = self.check()
        self.assertEqual(found, {})
        self.assertNotIn("old.md", out)
        self.assertNotIn("notes.txt", out)

    def test_missing_status_is_shown(self):
        self.repo.write("a.md", "# A proposal\n\nNext step: the work.\n", "2026-12-10")
        out, _ = self.check()
        self.assertIn("(no `Status:` paragraph)", out)

    def test_next_step_on_the_line_after_status(self):
        self.repo.write(
            "a.md",
            """
            # A proposal

            Status: in progress since 2026-10-01.
            Next step: the first piece of work.

            ## 1. Body
            """,
            "2026-12-10",
        )
        out, found = self.check()
        self.assertEqual(found, {})
        self.assertIn("| `a.md` | in progress since 2026-10-01. | 2026-12-10 | Next step: the first piece of work. | (none) |", out)

    def test_uncommitted_proposal_has_no_age(self):
        self.repo.write("a.md", COMPLETE, "2026-12-10")
        with open(os.path.join(self.repo.dir, "new.md"), "w", encoding="utf-8") as f:
            f.write(textwrap.dedent(COMPLETE).lstrip())
        out, found = self.check()
        self.assertEqual(found, {})
        self.assertIn("(not committed)", out)

    def test_exits_zero_with_findings(self):
        self.repo.write("a.md", "# A proposal\n\nStatus: in progress.\n", "2026-01-01")
        result = run(self.repo.dir)
        self.assertEqual(result.returncode, 0)
        self.assertIn("a.md", needs(result.stdout))

    def test_usage_errors_exit_two(self):
        self.assertEqual(run(self.repo.dir, "--today", "12/12/2026").returncode, 2)
        self.assertEqual(run(self.repo.dir, "--days", "-1").returncode, 2)
        self.assertEqual(run(self.repo.dir, "--unknown").returncode, 2)

    def test_unreadable_directory_exits_one(self):
        self.assertEqual(run(os.path.join(self.repo.dir, "missing")).returncode, 1)

    def test_directory_outside_git_exits_one(self):
        with tempfile.TemporaryDirectory() as plain:
            with open(os.path.join(plain, "a.md"), "w", encoding="utf-8") as f:
                f.write(textwrap.dedent(COMPLETE).lstrip())
            env = dict(os.environ, GIT_CEILING_DIRECTORIES=os.path.dirname(plain))
            result = subprocess.run(
                [sys.executable, SCRIPT, "--dir", plain, "--today", TODAY],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(result.returncode, 1, result.stdout)


if __name__ == "__main__":
    unittest.main()
