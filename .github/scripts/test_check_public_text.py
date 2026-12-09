#!/usr/bin/env python3
"""Tests of check_public_text.py: python3 .github/scripts/test_check_public_text.py

The strings that the check must find (keys, local paths, addresses) are
put together at run time, so that this file holds none of them and passes
the check itself.
"""

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "check_public_text.py")

_spec = importlib.util.spec_from_file_location("check_public_text", SCRIPT)
cpt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cpt)


def j(*parts):
    return "".join(parts)


def kinds(line, stage2=False, allowed=()):
    patterns = cpt.STAGE1 + (cpt.STAGE2 if stage2 else [])
    return [k for k, _ in cpt.scan_line(line, patterns, set(allowed))]


A20 = "A1b2C3d4E5f6G7h8I9j0"


class SecretTest(unittest.TestCase):
    def test_key_shapes(self):
        samples = [
            j("AI", "za", A20),
            j("sk", "-ant-", "api03-", A20),
            j("sk", "-ant-", "oat01-", A20),
            j("sk", "-proj-", A20),
            j("T3Bl", "bkFJ"),
            j("ya", "29.", A20),
            j("ey", "J", A20, ".", "ey", "J", A20),
            j("gh", "p_", A20, A20),
            j("github", "_pat_", A20),
            j("AK", "IA", "ABCDEFGH12345678"),
            j("xo", "xb-", "1234567890-abc"),
            j("-----BEGIN ", "RSA PRIVATE", " KEY-----"),
            j("-----BEGIN ", "PRIVATE", " KEY-----"),
        ]
        for s in samples:
            with self.subTest(n=samples.index(s)):
                self.assertEqual(kinds("x = '%s'" % s), ["secret"])

    def test_prefix_without_key(self):
        # A prefix that code compares with holds no key.
        self.assertEqual(kinds("token.start_with?('%s')" % j("sk", "-ant-", "oat")), [])
        self.assertEqual(kinds("<your API key>"), [])


class LocalPathTest(unittest.TestCase):
    def test_paths(self):
        samples = [
            j("/", "Users", "/alice/src/x"),
            j("--add-module=/", "home", "/alice/x"),
            j("cd ~ && ls /", "home", "/bob/"),
            j("/", "private", "/tmp/x"),
            j("/", "private", "/var/x"),
            j("/", "var", "/folders/ab/x"),
            j("/", "tmp", "/claude-502/x"),
            j("C:", "\\", "Users", "\\", "alice", "\\", "x"),
        ]
        for s in samples:
            with self.subTest(s=samples.index(s)):
                self.assertEqual(kinds(s), ["local path"])

    def test_allowed_paths(self):
        for s in [
            j("/", "home", "/runner/work/ngx_mruby/"),
            j("/", "home", "/user/"),
            j("/", "home", "/<name>/x"),
            j("/", "Users", "/<you>/x"),
            "/path/to/ngx_mruby",
            j("https://example.com/", "home", "/alice/x"),
            j("https://example.com/", "Users", "/alice/x"),
            "/tmp/ngx_mruby-test/x",
        ]:
            with self.subTest(s=s):
                self.assertEqual(kinds(s), [])


class EmailTest(unittest.TestCase):
    def test_address(self):
        self.assertEqual(kinds(j("mail ", "alice", "@", "corp.co.jp")), ["e-mail address"])
        self.assertEqual(kinds(j("mailto:", "alice", "@", "corp.org")), ["e-mail address"])

    def test_allowed(self):
        for s in [
            j("Co-Authored-By: X <", "noreply", "@", "anthropic.com>"),
            j("1+x@", "users.", "noreply.", "github.com"),
            j("t", "@", "example.invalid"),
            j("a", "@", "example.com"),
            j("https://user:pass", "@", "api.example.net:8080/"),
            j("https://user:pass", "@", "host.io/"),
            "x = @ivar.method",
        ]:
            with self.subTest(s=s):
                self.assertEqual(kinds(s), [])

    def test_security_contact(self):
        contact = j("security", "@", "corp.io")
        self.assertEqual(kinds(contact), ["e-mail address"])
        self.assertEqual(kinds(contact, allowed={contact}), [])


class WhoDecidedTest(unittest.TestCase):
    def test_found(self):
        for s in [
            j("The ", "owner", " decided on 2026-10-04 that"),
            j("as the ", "owner", " said"),
            j("the ", "owner", "'s decision of 2026-11-02"),
            j("decided by ", "the ", "owner"),
            j("本人", "の指示で"),
            j("ユーザー", "の指摘により"),
        ]:
            with self.subTest(s=s):
                self.assertEqual(kinds(s), ["who decided"])

    def test_role_in_a_procedure(self):
        for s in [
            "the owner publishes the advisory",
            "the session asks the owner",
            "after the owner's go-ahead for that release",
            "the owner accepts the difference on the PR",
        ]:
            with self.subTest(s=s):
                self.assertEqual(kinds(s), [])


class Stage2Test(unittest.TestCase):
    def test_found(self):
        cases = [
            (j("~", "/code/x"), "home path"),
            (j("in Docker ", "Desktop"), "developer's machine"),
            (j("on an arm64 ", "Mac"), "developer's machine"),
            (j("on this ", "Mac"), "developer's machine"),
            (j("Mac", "Book"), "developer's machine"),
            (j("Ros", "etta"), "developer's machine"),
            (j("手元の", "Mac"), "developer's machine"),
            (j("the ", "leader"), "division of the work"),
            (j("a sub", "agent"), "division of the work"),
            (j("the session ", "that merged"), "division of the work"),
            (j("took ", "over the PR"), "division of the work"),
            (j("別の", "セッション"), "division of the work"),
            (j("free ", "tier"), "billing"),
            (j("granted ", "credits"), "billing"),
            (j("無料", "枠"), "billing"),
        ]
        for s, kind in cases:
            with self.subTest(s=s):
                self.assertEqual(kinds(s, stage2=True), [kind])
                # Files are read with stage 1 only.
                self.assertEqual(kinds(s), [])

    def test_product_words(self):
        for s in [
            "a stream session ends",
            "TLS session tickets",
            "macOS runs it in a Linux container",
            "in an ubuntu:22.04 container on linux/arm64",
        ]:
            with self.subTest(s=s):
                self.assertEqual(kinds(s, stage2=True), [])


def run(args, cwd):
    return subprocess.run([sys.executable, SCRIPT] + args, cwd=cwd,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True)


class CommandTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        self.git("init", "-q")
        self.write("README.md", "ngx_mruby\n")
        self.commit("base")
        self.base = self.git("rev-parse", "HEAD").strip()

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
             "-c", "commit.gpgsign=false"] + list(args),
            cwd=self.repo, check=True, stdout=subprocess.PIPE,
            universal_newlines=True).stdout

    def write(self, path, text):
        full = os.path.join(self.repo, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(text)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def test_clean(self):
        self.write("docs/a.md", "line one\nline two\n")
        self.commit("docs: add a page")
        result = run([self.base, "HEAD"], self.repo)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")

    def test_findings(self):
        key = j("sk", "-ant-", "api03-", A20)
        path = j("/", "Users", "/alice/x")
        self.write("docs/a.md", "line one\nkey %s\n" % key)
        self.write("mruby/b.md", "vendored %s\n" % path)
        self.commit(j("docs: checked in Docker ", "Desktop"))
        body = os.path.join(self.repo, "body.txt")
        with open(body, "w") as f:
            f.write("ok\n%s\n" % j("~", "/x"))
        result = run([self.base, "HEAD", "--body-file", body], self.repo)
        self.assertEqual(result.returncode, 1)
        out = result.stdout
        self.assertIn("docs/a.md, line 2: secret:", out)
        self.assertIn("line 1: developer's machine:", out)
        self.assertIn("the body of the pull request, line 2: home path:", out)
        self.assertNotIn("mruby/", out)
        self.assertNotIn(key, out)
        self.assertNotIn(path, out)
        self.assertEqual(len(out.splitlines()), 3, out)

    def test_stage2_is_not_for_files(self):
        self.write("docs/a.md", j("run it in Docker ", "Desktop\n"))
        self.commit("docs: add a page")
        self.assertEqual(run([self.base, "HEAD"], self.repo).returncode, 0)

    def test_merge_commits_are_skipped(self):
        self.git("checkout", "-q", "-b", "topic")
        self.write("docs/a.md", "a\n")
        self.commit("docs: a")
        self.git("checkout", "-q", "-")
        self.write("docs/b.md", "b\n")
        self.commit("docs: b")
        self.git("merge", "-q", "--no-ff", "-m", j("merge on this ", "Mac"), "topic")
        self.assertEqual(run([self.base, "HEAD"], self.repo).returncode, 0)

    def test_all(self):
        self.write("docs/a.md", j("The ", "owner", " decided this.\n"))
        self.commit("docs: add a page")
        result = run(["--all"], self.repo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("docs/a.md, line 1: who decided:", result.stdout)

    def test_usage(self):
        self.assertEqual(run([], self.repo).returncode, 2)


if __name__ == "__main__":
    unittest.main()
