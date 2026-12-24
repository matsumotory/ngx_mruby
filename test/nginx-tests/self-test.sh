#!/bin/sh

# Checks results.pl, compare.pl and run.sh without nginx, ngx_mruby or the
# suite. The first part reads real output of prove: the test files in
# self-test/ read NT_SELF_TEST_RUN and end, for each of the three runs, as
# this table says; prove runs them in parallel, as run.sh runs nginx-tests:
#
#   file                                  plain       mruby                  code
#   pass.t                                fails       passes                 passes
#   skip.t                                skipped     skipped                skipped
#   skip_mruby.t                          passes      skipped                skipped
#   skip_code.t                           passes      passes                 skipped
#   fail.t                                passes      subtest 3 fails        the same
#   todo.t                                passes, 2 TODO subtests pass, in every run
#   noplan.t                              dies before its plan, in every run
#   badplan.t                             passes      runs 3 of 4, exits 0   the same
#   failed_with_exit_0_and_a_long_name.t  passes      fails, exits with 0    the same
#   exit2.t                               passes      passes, exits with 2   the same
#   more.t                                1 fails     1-2 fail               1-3 fail
#   code.t                                passes      passes                 2 fails
#   known.t                               passes      passes                 1, 4-5 fail
#
# The long name makes prove pad the other names of its Test Summary Report.
# This part checks the results of results.pl, and the lists, the counts, the
# findings and the exit status of compare.pl for these results and for copies
# of them: equal runs, a known.txt or a skips.txt that does or does not fit,
# repeats of files that differ, an exception in the code or code that did not
# run, a process of nginx that a signal ended, a message of nginx, and what
# compare.pl cannot compare (status 2). It also checks that results.pl stops on a log that is not a
# complete run of prove.
#
# The second part runs run.sh in a stub checkout, whose test.sh and nginx
# build nothing, on a stub suite: the three runs, the order of the test
# files, the repeat of the files that differ, and each stop before the
# comparison (status 3).
#
# The nginx-tests job runs it before run.sh. It writes to
# NGINX_TESTS_OUT/self-test (default build_nginxtests/self-test).
#
#   sh test/nginx-tests/self-test.sh

set -e

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${NGINX_TESTS_OUT:-build_nginxtests}/self-test
case "$OUT" in /*) ;; *) OUT="$(pwd)/$OUT" ;; esac
rm -rf "$OUT"
mkdir -p "$OUT/plain" "$OUT/mruby" "$OUT/code"
# The results below stand for a run of the whole suite with the defaults.
unset NGINX_TESTS_FILES NGINX_TESTS_JOBS NGINX_TESTS_SRC

fail() {
    echo "self-test.sh: $1" >&2
    exit 1
}

for run in plain mruby code; do
    # prove exits with 1 here: test files fail on purpose.
    (cd "$HERE/self-test" && NT_SELF_TEST_RUN=$run PERL_TEST_HARNESS_DUMP_TAP="$OUT/$run/tap" prove -j 2 .) > "$OUT/$run/prove.log" 2>&1 || true
    perl "$HERE/results.pl" "$OUT/$run/prove.log" > "$OUT/$run/results.tsv"
done

# The nginx of the three runs: the same options, and the two modules of
# ngx_mruby in front of them.
echo "configure arguments: --with-debug --with-cc-opt='-g -O0'" > "$OUT/plain/nginx-V.txt"
echo "configure arguments: --add-module=/ngx_mruby --add-module=/ngx_mruby/dependence/ngx_devel_kit --with-debug --with-cc-opt='-g -O0'" > "$OUT/mruby/nginx-V.txt"
cp "$OUT/mruby/nginx-V.txt" "$OUT/code/nginx-V.txt"

check_results() {
    run=$1
    expected=$2
    actual=$(cut -f 1,2 "$OUT/$run/results.tsv" | tr '\t' ' ')
    [ "$actual" = "$expected" ] || {
        printf 'expected:\n%s\nresults.tsv:\n%s\n' "$expected" "$actual" >&2
        fail "results.pl: unexpected results of the run $run (see $OUT/$run/prove.log)"
    }
}
check_results plain "badplan.t passed
code.t passed
exit2.t passed
fail.t passed
failed_with_exit_0_and_a_long_name.t passed
known.t passed
more.t failed
noplan.t failed
pass.t failed
skip.t skipped
skip_code.t passed
skip_mruby.t passed
todo.t passed"
check_results mruby "badplan.t failed
code.t passed
exit2.t failed
fail.t failed
failed_with_exit_0_and_a_long_name.t failed
known.t passed
more.t failed
noplan.t failed
pass.t passed
skip.t skipped
skip_code.t passed
skip_mruby.t skipped
todo.t passed"
check_results code "badplan.t failed
code.t failed
exit2.t failed
fail.t failed
failed_with_exit_0_and_a_long_name.t failed
known.t failed
more.t failed
noplan.t failed
pass.t passed
skip.t skipped
skip_code.t skipped
skip_mruby.t skipped
todo.t passed"
grep -q "^skip.t	skipped	no http_v2 available$" "$OUT/mruby/results.tsv" || fail "results.pl: the reason of the skip of skip.t is missing"
grep -q "^todo.t	passed	TODO passed: " "$OUT/mruby/results.tsv" || fail "results.pl: the TODO subtests of todo.t are missing"

# The directory of the code and the lists of the comparison: two blocks of
# code, a file that fails with it, and one that is skipped in every run.
mkdir -p "$OUT/conf/code"
cat > "$OUT/conf/code/http.conf" <<'EOF'
mruby_access_handler_code 'CodeRun.run("access") { }';
EOF
cat > "$OUT/conf/code/stream.conf" <<'EOF'
mruby_stream_code 'CodeRun.run("stream session") { }';
EOF
cat > "$OUT/conf/code/known.txt" <<'EOF'
# file | failed subtests | reason
known.t | 1, 4-5 | by design: a reason
EOF
cat > "$OUT/conf/skips.txt" <<'EOF'
# file | reason
skip.t | no http_v2 available
EOF
printf 'access\t2\nstream session\t1\naccess\t3\n' > "$OUT/code/ran.tsv"

# compare DIR CONF STATUS TEXT: compare.pl on the runs in DIR with the code and
# the lists in CONF exits with STATUS.
compare() {
    status=0
    perl "$HERE/compare.pl" "$1" "$2" 0000000 nginx-0.0.0 0000000 > "$1/compare.out" 2> "$1/compare.err" || status=$?
    [ "$status" = "$3" ] || fail "compare.pl: exit status $status for $4, expected $3 (see $1/compare.out and $1/compare.err)"
}
# list FILE LINES: a file that the scripts wrote has these lines.
list() {
    [ "$(cat "$1")" = "$2" ] || fail "$1 is not: $(echo "$2" | tr '\n' ' ')"
}
# copy DIR PLAIN MRUBY CODE: the results of the named runs as those of
# plain, mruby and code in DIR.
copy() {
    dir=$1
    shift
    for run in plain mruby code; do
        mkdir -p "$dir/$run"
        cp -R "$OUT/$1/prove.log" "$OUT/$1/results.tsv" "$OUT/$1/tap" "$OUT/$run/nginx-V.txt" "$dir/$run/"
        shift
    done
    cp "$OUT/code/ran.tsv" "$dir/code/"
}

# Files fail with ngx_mruby only and with the code only: compare.pl writes
# its files and exits with 1.
compare "$OUT" "$OUT/conf" 1 "files that fail with ngx_mruby only and with the code only"
list "$OUT/only-mruby.txt" "badplan.t
exit2.t
fail.t
failed_with_exit_0_and_a_long_name.t
more.t
skip_mruby.t"
list "$OUT/both.txt" "more.t
noplan.t"
list "$OUT/only-plain.txt" "pass.t"
list "$OUT/only-code.txt" "code.t
more.t
skip_code.t"
list "$OUT/known-code.txt" "known.t"
[ "$(grep -c '^compare.pl: finding with ngx_mruby and not without it: `' "$OUT/compare.err")" = 6 ] || fail "compare.pl: not 6 messages on findings with ngx_mruby"
[ "$(grep -c '^compare.pl: finding with the code and not without it: `' "$OUT/compare.err")" = 3 ] || fail "compare.pl: not 3 messages on findings with the code"
grep -q '^| nginx without ngx_mruby | 13 | 9 | 3 | 1 | [0-9][0-9]* |$' "$OUT/summary.md" || fail "compare.pl: wrong counts of the run without ngx_mruby"
grep -q '^| nginx with ngx_mruby | 13 | 5 | 6 | 2 | [0-9][0-9]* |$' "$OUT/summary.md" || fail "compare.pl: wrong counts of the run with ngx_mruby"
grep -q '^| nginx with ngx_mruby and the code | 13 | 2 | 8 | 3 | [0-9][0-9]* |$' "$OUT/summary.md" || fail "compare.pl: wrong counts of the run with the code"
grep -q '^- `known.t`, subtests 1, 4-5: by design: a reason$' "$OUT/summary.md" || fail "compare.pl: the reason of known.t is missing"
grep -q '^access 5, stream session 1$' "$OUT/summary.md" || fail "compare.pl: the counts of the blocks of the code are missing"
grep -q '^### Messages of nginx .*: 0$' "$OUT/summary.md" || fail "compare.pl: messages of nginx in runs without any"

# Three equal runs: more.t, noplan.t and pass.t fail in each. A listed file
# that passes with the code is a finding, and so is one that the suite does
# not have, so known.txt is empty here.
cp -R "$OUT/conf" "$OUT/conf-empty"
: > "$OUT/conf-empty/code/known.txt"
copy "$OUT/same" plain plain plain
compare "$OUT/same" "$OUT/conf-empty" 0 "three equal runs"
[ ! -s "$OUT/same/only-mruby.txt" ] || fail "compare.pl: only-mruby.txt of equal runs is not empty"
[ ! -s "$OUT/same/only-code.txt" ] || fail "compare.pl: only-code.txt of equal runs is not empty"
list "$OUT/same/both.txt" "more.t
noplan.t
pass.t"
compare "$OUT/same" "$OUT/conf" 1 "a file of known.txt that passes with the code"
list "$OUT/same/only-code.txt" "known.t"

# A file fails with ngx_mruby and is skipped without it: a finding.
copy "$OUT/skipped" plain plain plain
for run in mruby code; do
    sed 's/^skip\.t	skipped	.*/skip.t	failed	Failed test: 1/' "$OUT/plain/results.tsv" > "$OUT/skipped/$run/results.tsv"
done
compare "$OUT/skipped" "$OUT/conf-empty" 1 "a file that fails with ngx_mruby and is skipped without it"
list "$OUT/skipped/only-mruby.txt" "skip.t"

# known.t alone differs with the code. known.txt has to name its failed
# subtests: with fewer or more of them, or with a file that ended in another
# way, it is a finding.
copy "$OUT/known" plain plain plain
grep -v '^known.t	' "$OUT/plain/results.tsv" > "$OUT/known/code/results.tsv"
grep '^known.t	' "$OUT/code/results.tsv" >> "$OUT/known/code/results.tsv"
compare "$OUT/known" "$OUT/conf" 0 "a file that fails as known.txt says"
cp -R "$OUT/conf" "$OUT/conf-other"
for subtests in "1, 4" "1, 4-6"; do
    echo "known.t | $subtests | by design: a reason" > "$OUT/conf-other/code/known.txt"
    compare "$OUT/known" "$OUT/conf-other" 1 "a file that fails in other subtests than known.txt says"
    list "$OUT/known/only-code.txt" "known.t"
done
sed 's/^known.t	.*/&; Non-zero wait status: 15/' "$OUT/known/code/results.tsv" > "$OUT/known/code/results.new"
mv "$OUT/known/code/results.new" "$OUT/known/code/results.tsv"
compare "$OUT/known" "$OUT/conf" 1 "a file of known.txt that a signal ended"
echo "known.t: a reason without subtests" > "$OUT/conf-other/code/known.txt"
compare "$OUT/known" "$OUT/conf-other" 2 "a line of known.txt that is not in its form"

# repeated DIR RUN BASE FILE RESULT DETAIL: the repeat of the comparison of
# RUN in DIR ran FILE, with this result in RUN and in BASE.
repeated() {
    echo "$4" > "$1/repeat/$2.txt"
    for side in "$2" "$3"; do
        mkdir -p "$1/repeat/$2/$side/tap"
        printf '%s\t%s\t%s\n' "$4" "$5" "$6" > "$1/repeat/$2/$side/results.tsv"
        : > "$1/repeat/$2/$side/prove.log"
        : > "$1/repeat/$2/$side/tap/$4"
    done
}

# A repeat that skips the file did not run it, so the difference stays a
# finding: with ngx_mruby, and with the code for a file of known.txt.
mkdir -p "$OUT/skipped/repeat"
repeated "$OUT/skipped" mruby plain skip.t passed ""
compare "$OUT/skipped" "$OUT/conf-empty" 0 "a file that does not differ when it is repeated"
list "$OUT/skipped/once-mruby.txt" "skip.t"
repeated "$OUT/skipped" mruby plain skip.t skipped "nginx did not start"
compare "$OUT/skipped" "$OUT/conf-empty" 1 "a file that is skipped when it is repeated"
list "$OUT/skipped/only-mruby.txt" "skip.t"
list "$OUT/skipped/once-mruby.txt" ""
mkdir -p "$OUT/known/repeat"
grep -v '^known.t	' "$OUT/plain/results.tsv" > "$OUT/known/code/results.tsv"
grep '^known.t	' "$OUT/code/results.tsv" >> "$OUT/known/code/results.tsv"
echo "known.t | 1, 4 | by design: a reason" > "$OUT/conf-other/code/known.txt"
repeated "$OUT/known" code mruby known.t skipped "nginx did not start"
compare "$OUT/known" "$OUT/conf-other" 1 "a file of known.txt that is skipped when it is repeated"
list "$OUT/known/only-code.txt" "known.t"

# A file that is skipped with and without ngx_mruby is a finding, unless
# skips.txt lists it with the reason that it prints.
cp -R "$OUT/conf-empty" "$OUT/conf-skips"
for line in "" "skip.t | no http_v3 available" "pass.t | no http_v2 available"; do
    echo "$line" > "$OUT/conf-skips/skips.txt"
    compare "$OUT/same" "$OUT/conf-skips" 1 "a skipped file and the line '$line' in skips.txt"
    grep -q '^- `skip.t`: no http_v2 available$' "$OUT/same/summary.md" || fail "compare.pl: the skip of skip.t is missing with the line '$line' in skips.txt"
done
echo "skip.t: no http_v2 available" > "$OUT/conf-skips/skips.txt"
compare "$OUT/same" "$OUT/conf-skips" 2 "a line of skips.txt that is not in its form"

# A process of nginx that a signal ended, in a test file that passes because
# it expects alerts: a finding when it happens more often than in the run it
# is compared with.
copy "$OUT/signal" plain plain plain
alert="#          got: '1970/01/01 00:00:00 [alert] 1#1: worker process 2 exited on signal 11'"
echo "$alert" >> "$OUT/signal/code/tap/todo.t"
compare "$OUT/signal" "$OUT/conf-empty" 1 "a worker that a signal ended with the code"
grep -q '^- worker process exited on signal 11: 1 times with the code (code/tap/todo.t), 0 times without$' "$OUT/signal/summary.md" || fail "compare.pl: the signal is missing in the summary"
echo "$alert" >> "$OUT/signal/mruby/tap/todo.t"
compare "$OUT/signal" "$OUT/conf-empty" 1 "a worker that a signal ended with ngx_mruby"
echo "$alert" >> "$OUT/signal/plain/tap/todo.t"
compare "$OUT/signal" "$OUT/conf-empty" 0 "a worker that a signal ended in every run"

# The counts are those of each log: a signal in one test file without
# ngx_mruby and in another one with it is a finding.
copy "$OUT/signal-moved" plain plain plain
echo "$alert" >> "$OUT/signal-moved/plain/tap/pass.t"
echo "$alert" >> "$OUT/signal-moved/mruby/tap/todo.t"
echo "$alert" >> "$OUT/signal-moved/code/tap/todo.t"
compare "$OUT/signal-moved" "$OUT/conf-empty" 1 "a signal in another test file than in the run it is compared with"
grep -q '^- worker process exited on signal 11: 1 times with ngx_mruby (mruby/tap/todo.t), 0 times without$' "$OUT/signal-moved/summary.md" || fail "compare.pl: the signal of the other test file is missing in the summary"

# A signal that only a repeat shows is a finding as well.
copy "$OUT/signal-repeat" plain plain plain
mkdir -p "$OUT/signal-repeat/repeat"
repeated "$OUT/signal-repeat" mruby plain todo.t passed ""
compare "$OUT/signal-repeat" "$OUT/conf-empty" 0 "a repeat without a signal"
echo "$alert" >> "$OUT/signal-repeat/repeat/mruby/mruby/tap/todo.t"
compare "$OUT/signal-repeat" "$OUT/conf-empty" 1 "a worker that a signal ended in a repeat only"
grep -q '^- worker process exited on signal 11: 1 times with ngx_mruby (repeat/mruby/mruby/tap/todo.t), 0 times without$' "$OUT/signal-repeat/summary.md" || fail "compare.pl: the signal of the repeat is missing in the summary"

# A message that nginx prints with ngx_mruby only is listed, and is no
# finding. The directory of the test file does not make it another message.
copy "$OUT/message" plain plain plain
echo "nginx: [warn] a message in /tmp/nginx-test-AbC123/nginx.conf:8" >> "$OUT/message/mruby/prove.log"
echo "nginx: [warn] a message in /tmp/nginx-test-DeF456/nginx.conf:8" >> "$OUT/message/code/prove.log"
compare "$OUT/message" "$OUT/conf-empty" 0 "a message that nginx prints with ngx_mruby only"
grep -q '^- `nginx: \[warn\] a message in TESTDIR/nginx.conf:8`: 0 times without ngx_mruby, 1 with it, 1 with the code$' "$OUT/message/summary.md" || fail "compare.pl: the message of nginx is missing in the summary"

# The blocks of the code: an exception that one of them raised and a block
# that never ran are findings, the latter only in a run of the whole suite.
# When none ran in such a run, there is nothing to compare.
printf 'access\t2\naccess: RuntimeError: a message\t1\nstream session\t1\n' > "$OUT/same/code/ran.tsv"
compare "$OUT/same" "$OUT/conf-empty" 1 "an exception in the code"
grep -q 'the block access: RuntimeError: a message, 1 times$' "$OUT/same/compare.err" || fail "compare.pl: the exception of the code is missing"
printf 'access\t2\n' > "$OUT/same/code/ran.tsv"
compare "$OUT/same" "$OUT/conf-empty" 1 "a block of the code that never ran"
(
    NGINX_TESTS_FILES=pass.t
    export NGINX_TESTS_FILES
    compare "$OUT/same" "$OUT/conf-empty" 0 "a block of the code that never ran in a run of some files"
)
rm "$OUT/same/code/ran.tsv"
compare "$OUT/same" "$OUT/conf-empty" 2 "code that never ran"
(
    NGINX_TESTS_FILES=pass.t
    export NGINX_TESTS_FILES
    compare "$OUT/same" "$OUT/conf-empty" 0 "code that never ran in a run of some files"
)

# The runs had different test files: compare.pl cannot compare and exits
# with 2, not with the 1 of a result.
copy "$OUT/differ" plain mruby mruby
grep -v '^todo.t	' "$OUT/mruby/results.tsv" > "$OUT/differ/mruby/results.tsv"
compare "$OUT/differ" "$OUT/conf" 2 "runs of different test files"

# Neither can it compare without the results of a run, and nothing when the
# two nginx are the same or differ by another option.
copy "$OUT/empty" plain mruby code
: > "$OUT/empty/code/results.tsv"
compare "$OUT/empty" "$OUT/conf" 2 "an empty result file"
mv "$OUT/empty/code/results.tsv" "$OUT/empty/code/results.other"
compare "$OUT/empty" "$OUT/conf" 2 "a missing result file"
copy "$OUT/builds" plain plain plain
cp "$OUT/mruby/nginx-V.txt" "$OUT/builds/plain/nginx-V.txt"
compare "$OUT/builds" "$OUT/conf-empty" 2 "a run without ngx_mruby that had the nginx with it"
echo "configure arguments: --with-debug" > "$OUT/builds/plain/nginx-V.txt"
compare "$OUT/builds" "$OUT/conf-empty" 2 "two nginx with different options"
cp "$OUT/plain/nginx-V.txt" "$OUT/builds/plain/nginx-V.txt"
cp "$OUT/plain/nginx-V.txt" "$OUT/builds/code/nginx-V.txt"
compare "$OUT/builds" "$OUT/conf-empty" 2 "a run with the code that had the nginx without ngx_mruby"

# The other lines of nginx -V, such as those of the compiler and of OpenSSL,
# are the same as well.
cp "$OUT/mruby/nginx-V.txt" "$OUT/builds/code/nginx-V.txt"
for run in plain mruby code; do
    echo "built by gcc 0.0.0" >> "$OUT/builds/$run/nginx-V.txt"
done
compare "$OUT/builds" "$OUT/conf-empty" 0 "nginx of one compiler"
for run in plain code; do
    cp "$OUT/builds/$run/nginx-V.txt" "$OUT/builds/$run/nginx-V.same"
    echo "built with OpenSSL 0.0.0" >> "$OUT/builds/$run/nginx-V.txt"
    compare "$OUT/builds" "$OUT/conf-empty" 2 "another OpenSSL in the run $run"
    cp "$OUT/builds/$run/nginx-V.same" "$OUT/builds/$run/nginx-V.txt"
done

# Logs that are not a complete run of prove: results.pl has to stop.
files=$(sed -n 's/^Files=\([0-9]*\),.*/\1/p' "$OUT/mruby/prove.log")
sed -n '1,3p' "$OUT/mruby/prove.log" > "$OUT/truncated.log"
sed "s/^Files=$files,/Files=$((files + 1)),/" "$OUT/mruby/prove.log" > "$OUT/count.log"
grep -v '^Result:' "$OUT/mruby/prove.log" > "$OUT/no-result.log"
for log in truncated count no-result; do
    if perl "$HERE/results.pl" "$OUT/$log.log" > /dev/null 2>&1; then
        fail "results.pl accepted $log.log"
    fi
done

# More files that differ than run.sh repeats: compare.pl --repeats writes no
# names for that comparison, and the names of the files for the other one.
copy "$OUT/many" plain mruby code
mkdir -p "$OUT/many/repeat"
perl "$HERE/compare.pl" --repeats "$OUT/many" "$OUT/conf" 0000000 nginx-0.0.0 0000000
list "$OUT/many/repeat/mruby.txt" "$(cat "$OUT/only-mruby.txt")"
list "$OUT/many/repeat/code.txt" "$(cat "$OUT/only-code.txt")"
for n in 1 2 3 4 5; do
    printf 'x%s.t\tpassed\t\n' "$n" >> "$OUT/many/plain/results.tsv"
    for run in mruby code; do
        printf 'x%s.t\tfailed\tFailed test: 1\n' "$n" >> "$OUT/many/$run/results.tsv"
    done
done
perl "$HERE/compare.pl" --repeats "$OUT/many" "$OUT/conf" 0000000 nginx-0.0.0 0000000
list "$OUT/many/repeat/mruby.txt" ""
list "$OUT/many/repeat/code.txt" "$(cat "$OUT/only-code.txt")"

# run.sh stops with 3, not with the 1 of a result, when it fails before the
# comparison: here, run from a directory that is not an ngx_mruby checkout.
status=0
(cd "$OUT" && sh "$HERE/run.sh") > "$OUT/run-outside.out" 2>&1 || status=$?
[ "$status" = 3 ] || fail "run.sh: exit status $status outside a checkout, expected 3 (see $OUT/run-outside.out)"

# run.sh in a stub checkout, on a stub suite (self-test/stub.pl). test.sh only
# writes the Makefile that run.sh reads the configure options from, and nginx
# only prints its configure arguments. The stub of id says which user runs
# run.sh, so that this part also works when root runs the self-test.
stub="$OUT/checkout"
suite="$OUT/suite"
state="$OUT/state"
mkdir -p "$stub/bin" "$stub/build/nginx-0.0.0" "$stub/test/nginx-tests/code" "$suite" "$state"
cp "$HERE/results.pl" "$HERE/compare.pl" "$HERE/rules.yml" "$stub/test/nginx-tests/"
cat > "$stub/test/nginx-tests/code/http.conf" <<'EOF'
mruby_init_code 'RAN = "@RAN@"';
mruby_access_handler_code 'CodeRun.run("access") { }';
EOF
cp "$OUT/conf/code/stream.conf" "$stub/test/nginx-tests/code/"
: > "$stub/test/nginx-tests/code/known.txt"
: > "$stub/test/nginx-tests/skips.txt"
echo 'NGINX_SRC_VER=nginx-0.0.0' > "$stub/nginx_version"
cat > "$stub/bin/id" <<'EOF'
#!/bin/sh
echo "${NT_SELF_TEST_UID:-1000}"
EOF
cat > "$stub/test.sh" <<'EOF'
[ -z "$NT_SELF_TEST_NO_BUILD" ] || exit 2
echo "NGX_CONFIG_OPT=--with-debug --with-cc-opt='-g -O0'" > Makefile
EOF
cat > "$stub/build/nginx-0.0.0/configure" <<'EOF'
#!/bin/sh
mkdir -p objs
cat > objs/nginx <<END
#!/bin/sh
echo "configure arguments: $*" >&2
END
chmod +x objs/nginx
echo 'all:' > Makefile
EOF
chmod +x "$stub/bin/id" "$stub/build/nginx-0.0.0/configure"
for file in http_listen pass once twice once_code; do
    cp "$HERE/self-test/stub.pl" "$suite/$file.t"
done
git init -q "$suite"
commit_suite() {
    git -C "$suite" add -A
    git -C "$suite" -c user.name=self-test -c user.email=self-test -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -q -m "$1"
}
commit_suite "The stub suite"
sed "s/^NGINX_TESTS_COMMIT=.*/NGINX_TESTS_COMMIT=$(git -C "$suite" rev-parse HEAD)/" "$HERE/run.sh" > "$stub/test/nginx-tests/run.sh"

# run STATUS TEXT: run.sh in the stub checkout exits with STATUS.
run() {
    status=0
    (
        cd "$stub"
        PATH="$stub/bin:$PATH"
        NGINX_TESTS_OUT="$stub/out"
        NGINX_TESTS_SRC="$suite"
        NT_SELF_TEST_STATE="$state"
        export PATH NGINX_TESTS_OUT NGINX_TESTS_SRC NT_SELF_TEST_STATE
        sh test/nginx-tests/run.sh
    ) > "$OUT/run.out" 2>&1 || status=$?
    [ "$status" = "$1" ] || fail "run.sh: exit status $status for $2, expected $1 (see $OUT/run.out)"
}
# in_summary LINE: the summary of run.sh has a line that matches LINE.
in_summary() {
    grep -q "^$1\$" "$stub/out/summary.md" || fail "run.sh: $stub/out/summary.md has no line '$1'"
}

# A file that differs counts when it differs again, repeated alone.
run 1 "a test file that fails each time with ngx_mruby"
list "$stub/out/only-mruby.txt" "twice.t"
list "$stub/out/once-mruby.txt" "once.t"
list "$stub/out/only-code.txt" ""
list "$stub/out/once-code.txt" "once_code.t"
in_summary '- `twice.t`: with ngx_mruby failed (.*); without passed. Repeated alone: with ngx_mruby failed (.*); without passed'
in_summary '- `once.t`: with ngx_mruby failed (.*); without passed. Repeated alone: with ngx_mruby passed; without passed'
in_summary 'access 1, stream session 1'
grep -q '^compare.pl: no finding, differed with ngx_mruby, and not when it was repeated alone: `once.t`: ' "$OUT/run.out" || fail "run.sh: no message on once.t (see $OUT/run.out)"
# In each run, http_listen.t starts and ends before the other files start.
# The three runs of five files wrote 30 lines; those of the repeats follow,
# and show one file after the other.
for run in plain mruby code; do
    grep "^$run " "$state/log" | sed -n '1,2p' > "$state/first"
    list "$state/first" "$run http_listen starts
$run http_listen ends"
done
sed -n '31,$p' "$state/log" > "$state/repeats"
list "$state/repeats" "mruby once starts
mruby once ends
mruby twice starts
mruby twice ends
plain once starts
plain once ends
plain twice starts
plain twice ends
code once_code starts
code once_code ends
mruby once_code starts
mruby once_code ends"

# The files that failed once pass now. Nothing is repeated, and compare.pl
# does not read the repeats of the run before, which get a signal here.
echo "$alert" >> "$stub/out/repeat/mruby/mruby/tap/once.t"
(
    NGINX_TESTS_FILES="http_listen.t pass.t once.t once_code.t"
    export NGINX_TESTS_FILES
    run 0 "test files that pass in every run"
)
for list in only-mruby only-code once-mruby once-code; do
    list "$stub/out/$list.txt" ""
done
in_summary 'access 1, stream session 1'

# stops TEXT: run.sh exits with 3, and the results of the run before cannot be
# taken for its own.
stops() {
    echo "the results of an earlier run" > "$stub/out/summary.md"
    run 3 "$1"
    in_summary 'No results: .*'
}
(
    NT_SELF_TEST_UID=0
    export NT_SELF_TEST_UID
    stops "root"
)
(
    NT_SELF_TEST_NO_BUILD=1
    export NT_SELF_TEST_NO_BUILD
    stops "a failed build"
)
echo "# a change" >> "$suite/pass.t"
stops "a suite with a change"
grep -q 'pass\.t$' "$OUT/run.out" || fail "run.sh: the changed file is not in its message (see $OUT/run.out)"
commit_suite "Another commit"
stops "the suite at another commit"

echo "self-test.sh: results.pl, compare.pl and run.sh gave the expected results and exit statuses"
