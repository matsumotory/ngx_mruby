#!/bin/sh

# Reads the output of a run of the suite with TEST_SH_KEEP_GOING=1 and says
# whether everything that failed is in a list of known differences. run.sh
# calls it ("The suite against mruby master" in docs/test/README.md).
#
#   sh test/mruby-master/judge.sh LOG STATUS KNOWN
#
# LOG is the output of test.sh, STATUS its exit status, and KNOWN the list
# (test/mruby-master/known.txt). The first line of the output is the result,
# and the rest is Markdown with what there is to read about it. The exit
# status is 0 when the suite passed or only listed tests failed, and 1
# otherwise. A run that cannot be read in full counts as a failure.

if [ "$#" -ne 3 ] || [ ! -r "$1" ] || [ ! -r "$3" ]; then
    echo "usage: sh test/mruby-master/judge.sh LOG STATUS KNOWN" >&2
    exit 2
fi

# LC_ALL=C: the output has byte strings that are not UTF-8.
LC_ALL=C awk -v status="$2" '
function problem(text) { problems = problems "- " text "\n" }
function reset() { titles = 0; counted = 0; report = 0; keep = 0 }
# Judges the file that test.sh says has failed.
function judge(name, st,    i, key) {
    if (st != 1 || !report || titles == 0 || titles != counted) {
        problem("`" name "` ended with status " st " and its report does not account for that")
        return
    }
    for (i = 1; i <= titles; i++) {
        key = title[i]
        # Only the line of an exception ends with " => message"; the title
        # of a failed assertion is compared as it is.
        if (key !~ /^Fail: /) sub(/ => .*/, "", key)
        key = name ": " key
        if (key in known) {
            if (!(key in seen)) listed++
            seen[key] = 1
        } else {
            unknown = unknown name ": " title[i] "\n" detail[i]
        }
    }
}
FILENAME == ARGV[1] {
    if ($0 !~ /^[ \t]*(#|$)/) { known[$0] = 1; order[++entries] = $0 }
    next
}
/^ngx_mruby starting and logging$/ { reset(); next }
/^ngx_mruby testing case: / { reset(); next }
/^ngx_mruby testing failed: / {
    name = $0
    sub(/^ngx_mruby testing failed: /, "", name)
    st = name
    sub(/ \(status [0-9]+\)$/, "", name)
    sub(/.*\(status /, "", st)
    sub(/\)$/, "", st)
    failed_files++
    judge(name, st + 0)
    reset()
    next
}
/^ngx_mruby testing \.\.\. Done$/ { done = 1; keep = 0; next }
# test.sh names the failed files once, at the end. A line that another write
# to the same pipe came before is still found here.
index($0, "test.sh: failed files:") {
    named = $0
    sub(/.*test\.sh: failed files:/, "", named)
    named_files = split(named, unused, " ")
    keep = 0
    next
}
/^test\.sh: nginx \(pid [0-9]+\) had ended before the stop/ { problem("the test nginx had ended before test.sh stopped it"); next }
/^test\.sh: nginx \(pid [0-9]+\) exit status / { nginx_status = $NF; next }
/^(SimpleTest|Time):/ { keep = 0; next }
/^Total: / { report = 1; keep = 0; next }
/^ +KO: / { counted += $NF; next }
/^Crash: / { counted += $NF; next }
/^[A-Z][A-Za-z0-9_]*(::[A-Z][A-Za-z0-9_]*)*: / {
    title[++titles] = $0
    detail[titles] = ""
    keep = 1
    next
}
keep && /^ / { detail[titles] = detail[titles] $0 "\n"; next }
END {
    if (!done) problem("the suite did not run to its end")
    if (nginx_status != "0") problem("the test nginx did not end with status 0 (" (nginx_status == "" ? "no status" : nginx_status) ")")
    if (status != 0 && !failed_files) problem("test.sh ended with status " status " and names no failed file")
    if (failed_files + 0 != named_files + 0) problem("test.sh names " (named_files + 0) " failed file(s) at the end, and " (failed_files + 0) " could be judged")
    if (status != 0 && status != 1) problem("test.sh ended with status " status)
    if (status == 0 && failed_files) problem("test.sh ended with status 0 and names a failed file")
    bad = problems != "" || unknown != ""
    if (bad) print "the suite failed"
    else if (listed) print "the suite passed, with " listed " known difference" (listed > 1 ? "s" : "") " of mruby"
    else print "the suite passed"
    if (unknown != "") printf "\nFailures that are not in known.txt:\n\n```\n%s```\n", unknown
    if (problems != "") printf "\nWhat known.txt cannot account for:\n\n%s", problems
    for (i = 1; i <= entries; i++) if (!(order[i] in seen)) gone = gone order[i] "\n"
    if (gone != "") printf "\nLines of known.txt that did not fail (remove one whose test passed):\n\n```\n%s```\n", gone
    exit bad
}
' "$3" "$1"
