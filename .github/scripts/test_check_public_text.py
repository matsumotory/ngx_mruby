#!/usr/bin/env python3
"""Tests of check_public_text.py: python3 .github/scripts/test_check_public_text.py

The strings that the check must find (keys, local paths, addresses) are
put together at run time, so that this file holds none of them and passes
the check itself.
"""

import importlib.util
import json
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
            j("file://", "/", "Users", "/alice/x"),
            j("docker run -v", "/", "home", "/alice/src:/src"),
            j("cc -I", "/", "Users", "/alice/include"),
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
            j("/srv/", "home", "/alice/x"),
            j("pre-v", "/", "home", "/alice/x"),
        ]:
            with self.subTest(s=s):
                self.assertEqual(kinds(s), [])


class EmailTest(unittest.TestCase):
    def test_address(self):
        self.assertEqual(kinds(j("mail ", "alice", "@", "corp.co.jp")), ["e-mail address"])
        self.assertEqual(kinds(j("mailto:", "alice", "@", "corp.org")), ["e-mail address"])
        self.assertEqual(kinds(j("write to ", "alice", "@", "corp.org", ": soon")),
                         ["e-mail address"])

    def test_allowed(self):
        for s in [
            j("Co-Authored-By: X <", "noreply", "@", "anthropic.com>"),
            j("1+x@", "users.", "noreply.", "github.com"),
            j("t", "@", "example.invalid"),
            j("a", "@", "example.com"),
            j("https://user:pass", "@", "api.example.net:8080/"),
            j("https://user:pass", "@", "host.io/"),
            "x = @ivar.method",
            j("git clone ", "git", "@", "github.com", ":matsumotory/ngx_mruby.git"),
            j("ssh://", "git", "@", "github.com", "/matsumotory/ngx_mruby.git"),
        ]:
            with self.subTest(s=s):
                self.assertEqual(kinds(s), [])

    def test_dependabot_trailer(self):
        address = j("support", "@", "github.com")
        self.assertEqual(kinds(j("Signed-off-by: dependabot[bot] <", address, ">")), [])
        for s in [
            j("write to ", address),
            j("Signed-off-by: alice <", address, ">"),
            j("Signed-off-by: dependabot[bot] <", "alice", "@", "corp.org", ">"),
            j("see Signed-off-by: dependabot[bot] <", address, ">"),
            j("Signed-off-by: dependabot[bot] <", address, "> ", "alice", "@", "corp.org"),
        ]:
            with self.subTest(s=s):
                self.assertEqual(kinds(s), ["e-mail address"])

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
            j("オーナー", "の決定で"),
            j("プロジェクト", "オーナー", "の指示で"),
            j("リポジトリ", "オーナー", "の決定により"),
            j("the ", "owner", " answered that"),
            j("as the ", "owner", " found"),
            j("オーナー", "は、この語を使うと決めました"),
            j("本人", "はv3系を先に出すことを選びました"),
            j("オーナー", "は質問にこう答えた"),
            j("オーナー", "が決めた範囲"),
            j("本人", "が選んだ版"),
            j("as the ", "owner", " clarified"),
            j("オーナー", "は、2026-10-31に、手元で流せる検査を CI で繰り返さないことと、その理由を書くことを決めました"),
        ]:
            with self.subTest(s=s):
                self.assertEqual(kinds(s), ["who decided"])

    def test_role_in_a_procedure(self):
        for s in [
            "the owner publishes the advisory",
            "the session asks the owner",
            "after the owner's go-ahead for that release",
            "the owner accepts the difference on the PR",
            j("the resource ", "owner", "'s choice"),
            j("the resource ", "owner", "'s request"),
            j("the resource ", "owner", " decided"),
            j("エンド", "ユーザー", "の指示に従う"),
            j("ユーザー", "は設定を選びます"),
            j("オーナー", "は、リリースを公開するかを決めます"),
            j("オーナー", "は、FAIL を受け入れるかを判断します"),
            j("本人", "が質問に答えます"),
            j("オーナー", "が決めることはありません"),
            j("リソース", "オーナー", "は同意を求められる"),
            "the owner accepts the difference on the PR and the run is kept",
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

    def test_added_line_that_starts_with_two_plus_signs(self):
        # In a hunk, "+++ " is an added line, not the header of a file.
        path = j("/", "Users", "/alice/x")
        self.write("src/a.c", "int c;\n")
        self.commit("src: a")
        base = self.git("rev-parse", "HEAD").strip()
        self.write("src/a.c", "int c;\n++ counter;\n// %s\n" % path)
        self.commit("src: count")
        result = run([base, "HEAD"], self.repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(),
                         ["src/a.c, line 3: local path: " + cpt.FIX_PATH])

    def test_file_names_that_git_quotes(self):
        path = j("/", "Users", "/alice/x")
        for name in ["docs/日本語.md", "docs/a b.md", 'docs/q"t.md']:
            with self.subTest(name=name):
                self.write(name, "x %s\n" % path)
                self.commit("docs: add a page")
                result = run([self.base, "HEAD"], self.repo)
                self.assertEqual(result.returncode, 1)
                self.assertIn("%s, line 1: local path:" % name, result.stdout)

    def test_event_file(self):
        event = os.path.join(self.repo, "event.json")
        with open(event, "w", encoding="utf-8") as f:
            json.dump({"pull_request": {"title": j("on this ", "Mac"),
                                        "body": "ok\n" + "\u3042" * 70000 + "\n" +
                                                j("~", "/x")}}, f)
        result = run([self.base, "HEAD", "--event-file", event], self.repo)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.splitlines(), [
            "the title of the pull request, line 1: developer's machine: " + cpt.FIX_MACHINE,
            "the body of the pull request, line 3: home path: " + cpt.FIX_HOME])
        with open(event, "w", encoding="utf-8") as f:
            json.dump({"pull_request": {"title": "docs: a page", "body": None}}, f)
        self.assertEqual(run([self.base, "HEAD", "--event-file", event],
                             self.repo).returncode, 0)

    def test_stage2_is_not_for_files(self):
        self.write("docs/a.md", j("run it in Docker ", "Desktop\n"))
        self.commit("docs: add a page")
        self.assertEqual(run([self.base, "HEAD"], self.repo).returncode, 0)

    def test_merge_commits_of_the_branch_are_read(self):
        # A branch that took in its base: the message of its own merge goes to
        # the base branch with the pull request and is read; the commits and
        # the merges that the base has already are not.
        main = self.git("rev-parse", "--abbrev-ref", "HEAD").strip()
        self.git("checkout", "-q", "-b", "other")
        self.write("docs/b.md", j("The ", "owner", " decided this.\n"))
        self.commit(j("docs: b, on this ", "Mac"))
        self.git("checkout", "-q", main)
        self.git("merge", "-q", "--no-ff", "-m", j("other, on this ", "Mac"), "other")
        for message, found in [("Merge the base", 0), (j("merge on this ", "Mac"), 1)]:
            with self.subTest(found=found):
                self.git("checkout", "-q", "-B", "topic", self.base)
                self.write("docs/a.md", "a\n")
                self.commit("docs: a")
                self.git("merge", "-q", "--no-ff", "-m", message, main)
                merge = self.git("rev-parse", "HEAD").strip()
                result = run([main, "topic"], self.repo)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout.splitlines(), [
                    "the message of commit %s, line 1: developer's machine: %s"
                    % (merge[:12], cpt.FIX_KEPT_MESSAGE)][:found])

    def test_message_that_no_commit_can_change(self):
        # A later commit does not change a message, so a check that failed
        # here could pass again only after a rewrite of the branch.
        self.write("docs/a.md", "a\n")
        self.commit(j("docs: a\n\nWritten in Docker ", "Desktop"))
        first = self.git("rev-parse", "HEAD").strip()
        self.write("docs/b.md", "b\n")
        self.commit("docs: b")
        result = run([self.base, "HEAD"], self.repo)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "the message of commit %s, line 3: developer's machine: %s"
            % (first[:12], cpt.FIX_KEPT_MESSAGE)], result.stdout)
        self.assertIn(cpt.ADVICE, result.stderr, result.stderr)

    def test_secret_in_a_message(self):
        # It has to be revoked, and no commit does that.
        self.write("docs/a.md", "a\n")
        self.commit("docs: a\n\nkey %s\n" % j("sk", "-ant-", "api03-", A20))
        first = self.git("rev-parse", "HEAD").strip()
        self.write("docs/b.md", "b\n")
        self.commit("docs: b")
        result = run([self.base, "HEAD"], self.repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "the message of commit %s, line 3: secret: %s"
            % (first[:12], cpt.FIX_MESSAGE_SECRET)], result.stdout)
        self.assertIn(cpt.ADVICE, result.stderr, result.stderr)
        self.assertFalse(A20 in result.stdout + result.stderr, "the output holds the made value")

    def test_secret_that_a_later_commit_removes(self):
        # The merge takes both commits to main, so the head is not enough.
        self.write("docs/a.md", "one\nkey %s\n" % j("sk", "-ant-", "api03-", A20))
        self.commit("docs: a")
        first = self.git("rev-parse", "HEAD").strip()
        self.write("docs/a.md", "one\n")
        self.commit("docs: a, without the line")
        result = run([self.base, "HEAD"], self.repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "docs/a.md, line 2 in commit %s: secret: %s" % (first[:12], cpt.FIX_KEPT_SECRET)],
            result.stdout)
        self.assertIn(cpt.ADVICE, result.stderr, result.stderr)
        self.assertNotIn(A20, result.stdout + result.stderr)

    def test_path_that_a_later_commit_removes(self):
        # A new commit has repaired the head, so the check passes; it still
        # names the commit that keeps the line.
        self.write("docs/a.md", "see %s\n" % j("/", "Users", "/alice/x"))
        self.commit("docs: a")
        first = self.git("rev-parse", "HEAD").strip()
        result = run([self.base, "HEAD"], self.repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        # A line of the head is reported once, not again for its commit.
        self.assertEqual(result.stdout.splitlines(),
                         ["docs/a.md, line 1: local path: " + cpt.FIX_PATH], result.stdout)
        self.write("docs/a.md", "see /path/to/x\n")
        self.commit("docs: a, with an example path")
        result = run([self.base, "HEAD"], self.repo)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "docs/a.md, line 1 in commit %s: local path: %s" % (first[:12], cpt.FIX_KEPT)],
            result.stdout)
        self.assertIn(cpt.ADVICE, result.stderr, result.stderr)

    def conflict(self):
        """A merge of main into topic that stops at a conflict in docs/a.md."""
        main = self.git("rev-parse", "--abbrev-ref", "HEAD").strip()
        self.write("docs/a.md", "one\ntwo\nthree\n")
        self.commit("docs: a")
        self.git("checkout", "-q", "-b", "topic")
        self.write("docs/a.md", "one\ntopic\nthree\n")
        self.commit("docs: topic")
        self.git("checkout", "-q", main)
        self.write("docs/a.md", "one\n%s\nthree\n" % j("/", "Users", "/bob/x"))
        self.commit("docs: main")
        self.git("checkout", "-q", "topic")
        with self.assertRaises(subprocess.CalledProcessError):
            self.git("merge", "-q", main)
        return main

    def test_line_written_in_a_merge(self):
        # What the resolution of a conflict writes is in no parent. What it
        # takes from main is published already.
        main = self.conflict()
        self.write("docs/a.md", "one\ntopic\n%s\nkey %s\nthree\n" % (
            j("/", "Users", "/bob/x"), j("sk", "-ant-", "api03-", A20)))
        self.commit("Merge branch 'main' into topic")
        merge = self.git("rev-parse", "HEAD").strip()
        result = run([main, "topic"], self.repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(),
                         ["docs/a.md, line 4: secret: " + cpt.FIX_SECRET], result.stdout)
        self.write("docs/a.md", "one\ntopic\nthree\n")
        self.commit("docs: a, without the line")
        result = run([main, "topic"], self.repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "docs/a.md, line 4 in commit %s: secret: %s" % (merge[:12], cpt.FIX_KEPT_SECRET)],
            result.stdout)

    def test_line_written_in_a_merge_of_three_parents(self):
        main = self.git("rev-parse", "--abbrev-ref", "HEAD").strip()
        for name in ["one", "two"]:
            self.git("checkout", "-q", "-b", name, self.base)
            self.write("docs/%s.md" % name, name + "\n")
            self.commit("docs: " + name)
        self.git("checkout", "-q", main)
        self.write("docs/three.md", "three\n")
        self.commit("docs: three")
        self.git("merge", "-q", "--no-commit", "one", "two")
        self.write("docs/four.md", "key %s\n" % j("sk", "-ant-", "api03-", A20))
        self.commit("Merge one and two")
        merge = self.git("rev-list", "--parents", "-n", "1", "HEAD").split()
        self.assertEqual(len(merge), 4, "the merge has three parents")
        os.remove(os.path.join(self.repo, "docs/four.md"))
        self.commit("docs: remove four")
        result = run([self.base, "HEAD"], self.repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "docs/four.md, line 1 in commit %s: secret: %s" % (merge[0][:12], cpt.FIX_KEPT_SECRET)],
            result.stdout)

    def test_settings_of_git_that_change_a_diff(self):
        for name, value in [("diff.noprefix", "true"), ("diff.mnemonicPrefix", "true"),
                            ("log.showRoot", "false"), ("color.ui", "always"),
                            ("log.showSignature", "true"), ("core.bigFileThreshold", "10")]:
            self.git("config", name, value)
        # A commit without a parent, whose whole tree is new.
        self.git("checkout", "-q", "--orphan", "topic")
        self.write("docs/a.md", "key %s\n" % j("sk", "-ant-", "api03-", A20))
        self.commit("docs: a")
        root = self.git("rev-parse", "HEAD").strip()
        self.write("docs/a.md", "see %s\n" % j("/", "Users", "/alice/x"))
        self.commit("docs: a, without the line")
        self.git("merge", "-q", "--allow-unrelated-histories", "-m", "Merge the base", self.base)
        result = run([self.base, "HEAD"], self.repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "docs/a.md, line 1: local path: " + cpt.FIX_PATH,
            "docs/a.md, line 1 in commit %s: secret: %s" % (root[:12], cpt.FIX_KEPT_SECRET)],
            result.stdout)

    def test_attributes_do_not_hide_lines(self):
        # git prints "Binary files differ" for a file with the attribute -diff
        # or binary, whatever it holds.
        for attribute in ["-diff", "binary"]:
            for name in [".gitattributes", "core.attributesFile"]:
                with self.subTest(attribute=attribute, name=name):
                    self.git("checkout", "-q", "-B", "topic", self.base)
                    rule = "*.md %s\n" % attribute
                    if name == ".gitattributes":
                        self.write(name, rule)
                    else:
                        self.write(".git/attributes-of-the-user", rule)
                        self.git("config", name, os.path.join(
                            self.repo, ".git", "attributes-of-the-user"))
                    self.write("docs/a.md", "key %s\n" % j("sk", "-ant-", "api03-", A20))
                    self.commit("docs: a")
                    first = self.git("rev-parse", "HEAD").strip()
                    self.write("docs/a.md", "see %s\n" % j("/", "Users", "/alice/x"))
                    self.commit("docs: a, without the line")
                    result = run([self.base, "HEAD"], self.repo)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertEqual(result.stdout.splitlines(), [
                        "docs/a.md, line 1: local path: " + cpt.FIX_PATH,
                        "docs/a.md, line 1 in commit %s: secret: %s"
                        % (first[:12], cpt.FIX_KEPT_SECRET)], result.stdout)

    def test_a_binary_file_is_not_read(self):
        self.write("docs/a.bin", "\0\nkey %s\n" % j("sk", "-ant-", "api03-", A20))
        self.commit("docs: a binary file")
        result = run([self.base, "HEAD"], self.repo)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")

    def test_settings_of_git_that_change_a_log(self):
        self.write("docs/a.md", "a\n")
        self.commit("docs: a\n\n" + j("オーナー", "の", "決定"))
        commit = self.git("rev-parse", "HEAD").strip()
        for encoding in ["EUC-JP", "UTF-16"]:
            with self.subTest(encoding=encoding):
                self.git("config", "i18n.logOutputEncoding", encoding)
                result = run([self.base, "HEAD"], self.repo)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout.splitlines(), [
                    "the message of commit %s, line 3: who decided: %s"
                    % (commit[:12], cpt.FIX_KEPT_MESSAGE)], result.stdout)

    def test_lines_of_published_commits_are_not_read(self):
        # A branch that took in master, which next does not have yet: a line
        # that a commit of master adds and a later one removes is published.
        self.git("checkout", "-q", "-b", "other")
        self.write("docs/a.md", "key %s\n" % j("sk", "-ant-", "api03-", A20))
        self.commit("docs: a")
        self.write("docs/a.md", "a\n")
        self.commit("docs: a, without the line")
        self.assertEqual(run([self.base, "HEAD"], self.repo).returncode, 1)
        self.git("update-ref", "refs/remotes/origin/master", "HEAD")
        self.git("checkout", "-q", "-b", "topic", self.base)
        self.write("docs/b.md", "b\n")
        self.commit("docs: b")
        self.git("merge", "-q", "--no-ff", "-m", "Merge master", "other")
        result = run([self.base, "HEAD"], self.repo)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")

    def test_squash_of_a_vendored_tree(self):
        # git subtree pull --squash writes a commit whose paths are those of
        # the vendored tree, without the prefix. Its parent is the squash of
        # the last update, or it has none.
        main = self.git("rev-parse", "--abbrev-ref", "HEAD").strip()
        message = "Squashed 'mruby/' content\n\ngit-subtree-dir: mruby\ngit-subtree-split: " + "0" * 40
        line = "by %s\n" % j("alice@", "mruby.", "org")
        self.git("checkout", "-q", "--orphan", "squash")
        os.remove(os.path.join(self.repo, "README.md"))
        self.write("AUTHORS", line)
        self.commit(message)
        self.write("NEWS", line)
        self.commit(message)
        self.git("checkout", "-q", main)
        self.git("merge", "-q", "-s", "ours", "--no-commit", "--allow-unrelated-histories", "squash")
        self.git("read-tree", "--prefix=mruby/", "-u", "squash")
        self.git("commit", "-q", "-m", "Update the bundled mruby")
        for patterns in ["default", "fixed"]:
            with self.subTest(patterns=patterns):
                self.git("config", "grep.patternType", patterns)
                result = run([self.base, "HEAD"], self.repo)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
        # The same lines in the message of another commit turn nothing off.
        self.write("docs/a.md", line)
        self.commit(message)
        head = self.git("rev-parse", "HEAD").strip()
        self.write("docs/a.md", "a\n")
        self.commit("docs: a, without the line")
        result = run([self.base, "HEAD"], self.repo)
        self.assertEqual(result.stdout.splitlines(), [
            "docs/a.md, line 1 in commit %s: e-mail address: %s" % (head[:12], cpt.FIX_KEPT)])

    def test_published_commits_are_skipped(self):
        # The message of a commit that a published branch has is not read; the
        # messages that only the head has are, also after such a commit. The
        # lines that the published commit adds are read: they are new in BASE.
        self.git("checkout", "-q", "-b", "topic")
        self.write("docs/a.md", "a\n")
        self.commit(j("docs: a, checked on this ", "Mac"))
        published = self.git("rev-parse", "HEAD").strip()
        found = ["the message of commit %s, line 1: developer's machine: %s"
                 % (published[:12], cpt.FIX_KEPT_MESSAGE)]
        self.assertEqual(run([self.base, "HEAD"], self.repo).stdout.splitlines(), found)
        for name in ["other", "next-2", "claude/next"]:
            self.git("update-ref", "refs/remotes/origin/" + name, published)
            self.assertEqual(run([self.base, "HEAD"], self.repo).stdout.splitlines(), found, name)
        self.git("update-ref", "refs/heads/next", published)
        self.assertEqual(run([self.base, "HEAD"], self.repo).stdout.splitlines(), found)
        for name in ["master", "next", "v2.x"]:
            with self.subTest(name=name):
                ref = "refs/remotes/origin/" + name
                self.git("update-ref", ref, published)
                result = run([self.base, "HEAD"], self.repo)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout, "", result.stdout)
                self.git("update-ref", "-d", ref)
        self.git("update-ref", "refs/remotes/origin/next", published)
        self.write("docs/b.md", "b %s\n" % j("/", "Users", "/alice/x"))
        self.commit(j("docs: b, checked on this ", "Mac"))
        head = self.git("rev-parse", "HEAD").strip()
        result = run([self.base, "HEAD"], self.repo)
        self.assertEqual(result.returncode, 1)
        self.assertEqual([line.split(":")[0] for line in result.stdout.splitlines()],
                         ["docs/b.md, line 1",
                          "the message of commit %s, line 1" % head[:12]])

    def test_all(self):
        self.write("docs/a.md", j("The ", "owner", " decided this.\n"))
        self.commit("docs: add a page")
        result = run(["--all"], self.repo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("docs/a.md, line 1: who decided:", result.stdout)

    def blobs(self, contents):
        # The output and the exit status of --blobs for files with these
        # contents, which no commit has to hold.
        lines = []
        for path, data in contents.items():
            blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=self.repo,
                                  input=data, check=True, stdout=subprocess.PIPE).stdout
            lines.append(blob.strip() + b"\t" + path.encode() + b"\n")
        result = subprocess.run([sys.executable, SCRIPT, "--blobs", "-"], cwd=self.repo,
                                input=b"".join(lines), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        return result.stdout.decode().splitlines(), result.returncode

    def test_blobs(self):
        home = j("/", "home", "/alice/a.py").encode()
        self.assertEqual(self.blobs({
            "clean.log": b"cc -I/work/src\n",
            "path.log": b"one\ncc -I" + home + b"\n",
            "key.bin": b"\0\xff" + j("AK", "IA", "ABCDEFGH12345678").encode() + b"\0",
            # Names, addresses and wording are for the lines of a change.
            "mail.log": j("by alice@", "mruby.", "org").encode(),
        }), (["path.log: holds a local path", "key.bin: holds a secret"], 1))
        self.assertEqual(self.blobs({"clean.log": b"ok\n", "empty.log": b""}), ([], 0))

    def test_blobs_with_a_local_path_in_a_binary_file(self):
        home = j("/", "home", "/alice/a.py").encode()
        windows = j("C:", chr(92), "Users", chr(92), "alice", chr(92), "a.py").encode()
        for before in [b"\xfaA", b"zA", b"\xe3\x10\0\0\0", b" "]:
            for path in [home, windows]:
                with self.subTest(before=before, path=path[:3]):
                    self.assertEqual(self.blobs({"a.pyc": b"\0" + before + path + b"\0"}),
                                     (["a.pyc: holds a local path"], 1))
        # Two strings, the first of which ends with the directory.
        two = j("/", "home", "/").encode() + b"\0\x07" + b"/work/a"
        self.assertEqual(self.blobs({"a.pyc": b"\0" + two + b"\0"}), ([], 0))
        # A part of a URL or of a path below another directory.
        for text in [j("https://example.com/", "home", "/alice/"), j("site/src/", "home", "/page/")]:
            with self.subTest(text=text):
                self.assertEqual(self.blobs({"a.pyc": b"\0" + text.encode() + b"\0"}), ([], 0))

    def test_usage(self):
        self.assertEqual(run([], self.repo).returncode, 2)


if __name__ == "__main__":
    unittest.main()
