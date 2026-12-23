#!/bin/sh

# Checks results.pl and compare.pl on real output of prove, without nginx
# or the suite. The test files in self-test/ read NT_SELF_TEST_RUN and
# end, for each of the three runs, as this table says; prove runs them in
# parallel, as run.sh runs nginx-tests:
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
# The check covers the results of results.pl, and the lists, the counts, the
# findings and the exit status of compare.pl: for these results, where files
# fail with ngx_mruby only and with the code only, for copies in which the
# runs are equal, in which known.txt does or does not fit the results, in
# which the code raised an exception or did not run, and in which a run had
# other files; the status 3 of run.sh when it stops before the comparison,
# and the stops of results.pl on a log that is not a complete run of prove.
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
# compare.pl reads it: the results below stand for a run of the whole suite.
unset NGINX_TESTS_FILES

fail() {
    echo "self-test.sh: $1" >&2
    exit 1
}

for run in plain mruby code; do
    # prove exits with 1 here: test files fail on purpose.
    (cd "$HERE/self-test" && NT_SELF_TEST_RUN=$run prove -j 2 .) > "$OUT/$run/prove.log" 2>&1 || true
    echo "configure arguments: --with-debug" > "$OUT/$run/nginx-V.txt"
    perl "$HERE/results.pl" "$OUT/$run/prove.log" > "$OUT/$run/results.tsv"
done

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

# The code of the comparison: two blocks, and a list of known differences.
mkdir -p "$OUT/conf"
cat > "$OUT/conf/http.conf" <<'EOF'
mruby_access_handler_code 'CodeRun.run("access") { }';
EOF
cat > "$OUT/conf/stream.conf" <<'EOF'
mruby_stream_code 'CodeRun.run("stream session") { }';
EOF
cat > "$OUT/conf/known.txt" <<'EOF'
# file | failed subtests | reason
known.t | 1, 4-5 | by design: a reason
EOF
printf 'access\t2\nstream session\t1\naccess\t3\n' > "$OUT/code/ran.tsv"

# compare DIR CONF STATUS TEXT: compare.pl on the runs in DIR with the code
# directory CONF exits with STATUS.
compare() {
    status=0
    perl "$HERE/compare.pl" "$1" "$2" 0000000 nginx-0.0.0 0000000 > "$1/compare.out" 2> "$1/compare.err" || status=$?
    [ "$status" = "$3" ] || fail "compare.pl: exit status $status for $4, expected $3 (see $1/compare.out and $1/compare.err)"
}
# list FILE LINES: a list that compare.pl wrote has these lines.
list() {
    [ "$(cat "$1")" = "$2" ] || fail "compare.pl: $1 is not: $(echo "$2" | tr '\n' ' ')"
}
# copy DIR PLAIN MRUBY CODE: the results of the named runs as those of
# plain, mruby and code in DIR.
copy() {
    dir=$1
    shift
    for run in plain mruby code; do
        mkdir -p "$dir/$run"
        cp "$OUT/$1/prove.log" "$OUT/$1/results.tsv" "$OUT/$1/nginx-V.txt" "$dir/$run/"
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

# Three equal runs: more.t, noplan.t and pass.t fail in each. A listed file
# that passes with the code is a finding, and so is one that the suite does
# not have, so known.txt is empty here.
mkdir -p "$OUT/conf-empty"
cp "$OUT/conf/http.conf" "$OUT/conf/stream.conf" "$OUT/conf-empty/"
: > "$OUT/conf-empty/known.txt"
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
for subtests in "1, 4" "1, 4-6"; do
    mkdir -p "$OUT/conf-other"
    cp "$OUT/conf/http.conf" "$OUT/conf/stream.conf" "$OUT/conf-other/"
    echo "known.t | $subtests | by design: a reason" > "$OUT/conf-other/known.txt"
    compare "$OUT/known" "$OUT/conf-other" 1 "a file that fails in other subtests than known.txt says"
    list "$OUT/known/only-code.txt" "known.t"
done
sed 's/^known.t	.*/&; Non-zero wait status: 15/' "$OUT/known/code/results.tsv" > "$OUT/known/code/results.new"
mv "$OUT/known/code/results.new" "$OUT/known/code/results.tsv"
compare "$OUT/known" "$OUT/conf" 1 "a file of known.txt that a signal ended"
echo "known.t: a reason without subtests" > "$OUT/conf-other/known.txt"
compare "$OUT/known" "$OUT/conf-other" 2 "a line of known.txt that is not in its form"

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

# run.sh stops with 3, not with the 1 of a result, when it fails before the
# comparison: here, run from a directory that is not an ngx_mruby checkout.
status=0
(cd "$OUT" && sh "$HERE/run.sh") > "$OUT/run-outside.out" 2>&1 || status=$?
[ "$status" = 3 ] || fail "run.sh: exit status $status outside a checkout, expected 3 (see $OUT/run-outside.out)"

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

echo "self-test.sh: results.pl and compare.pl gave the expected results and exit statuses"
