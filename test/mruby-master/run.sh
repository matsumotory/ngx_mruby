#!/bin/sh

# The suite of this checkout with the head of the master branch of
# mruby/mruby in place of the bundled mruby/ ("The suite against mruby
# master" in docs/test/README.md). The workflow mruby-master runs this
# script every night on next.
#
#   sh test/mruby-master/run.sh [configure options for test.sh]
#
# Run it from the top of the checkout, on Linux. It does not change the
# checkout: it copies the sources into its output directory, replaces mruby/
# in the copy, and builds and tests there with test.sh.
#
# Environment:
#   MRUBY_REF   what to fetch from mruby/mruby: a branch, a tag or a full
#               commit id (default master)
#   MRUBY_REPO  the repository to fetch it from (default
#               https://github.com/mruby/mruby)
#   MRUBY_OUT   output directory (default build/mruby-master); what is in
#               it is replaced. Inside the checkout, only under build/.
#
# Output, in MRUBY_OUT:
#   mruby-commit  the commit of mruby that was fetched
#   summary.md    that commit and the result
#   test.log      the output of the run of the suite
#   tree/         the copy, with the build in tree/build and the logs of
#                 nginx in tree/build/nginx/logs
#
# The exit status says how far the run got:
#
#   0  mruby and ngx_mruby built, and the suite passed, or only the tests of
#      test/mruby-master/known.txt failed (summary.md counts them)
#   1  a test that is not in known.txt failed, or the run of the suite cannot
#      be accounted for (nginx ended, a file stopped without its report)
#   2  ngx_mruby (or nginx) did not build against this mruby
#   3  mruby did not build
#   4  the run stopped before the build: the fetch of mruby or of nginx, or
#      the copy of the checkout

set -e

if [ ! -f ./nginx_version ] || [ ! -f ./test.sh ] || [ ! -d ./mruby ]; then
    echo "run.sh: run it from the top of the ngx_mruby checkout" >&2
    exit 4
fi

. ./nginx_version

TOP=$(pwd -P)
OUT=${MRUBY_OUT:-build/mruby-master}
case "$OUT" in /*) ;; *) OUT="$TOP/$OUT" ;; esac
# The script removes $OUT/mruby and $OUT/tree, so an output directory that is
# the checkout, holds it, or is among its sources is refused. The path is
# compared as the file system resolves it.
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd -P)
refuse() {
    echo "run.sh: MRUBY_OUT ($OUT) has to be under build/ or outside the checkout" >&2
    exit 4
}
case "$TOP/" in "${OUT%/}/"*) refuse ;; esac
case "$OUT/" in
    "$TOP/build/"*) ;;
    "$TOP/"*) refuse ;;
esac
MRUBY_REPO=${MRUBY_REPO:-https://github.com/mruby/mruby}
MRUBY_REF=${MRUBY_REF:-master}
TREE="$OUT/tree"
SRC="$OUT/mruby"

rm -rf "$TREE" "$SRC" "$OUT/mruby-commit" "$OUT/summary.md" "$OUT/test.log" "$OUT/test.status" "$OUT/judge.txt"

mruby_commit=unknown
fix_note=

# Writes summary.md and ends with the status of the result.
finish() {
    status=$1
    result=$2
    {
        echo "## ngx_mruby with mruby master"
        echo
        echo "- mruby/mruby (\`$MRUBY_REF\`): \`$mruby_commit\`"
        if [ -n "$fix_note" ]; then echo "- $fix_note"; fi
        echo "- Result: **$result**"
        if [ -s "$OUT/judge.txt" ]; then sed 1d "$OUT/judge.txt"; fi
    } > "$OUT/summary.md"
    echo "run.sh: mruby $mruby_commit: $result"
    exit "$status"
}

# mruby, with the submodules that its tree names (the Prism sources of the
# compiler among them). Without history: only one commit is built.
echo "run.sh: fetching $MRUBY_REF of $MRUBY_REPO"
git init -q "$SRC" &&
    git -C "$SRC" fetch -q --depth 1 "$MRUBY_REPO" "$MRUBY_REF" &&
    git -C "$SRC" -c advice.detachedHead=false checkout -q FETCH_HEAD &&
    git -C "$SRC" submodule --quiet update --init --recursive --depth 1 ||
    finish 4 "the fetch of mruby failed"
mruby_commit=$(git -C "$SRC" rev-parse HEAD)
echo "$mruby_commit" > "$OUT/mruby-commit"
echo "run.sh: mruby/mruby $mruby_commit, committed $(git -C "$SRC" log -1 --format=%cI)"

# The copy of the checkout, with the fetched mruby as mruby/. Left out: the
# bundled mruby, git's data, and what earlier builds wrote at the top. The
# files that are not committed are copied too.
echo "run.sh: copying the checkout to $TREE"
mkdir -p "$TREE"
for entry in "$TOP"/* "$TOP"/.[!.]*; do
    [ -e "$entry" ] || continue
    [ "$entry" != "$OUT" ] || continue
    case "${entry##*/}" in
        mruby | .git | .claude | site | build | build_dynamic | build_soak | build_perf | \
            build_nginxtests | mrbgems_config* | .mruby_version | \
            .openssl_* | autom4te.cache | config.status | config.log) continue ;;
    esac
    cp -Rp "$entry" "$TREE/" || finish 4 "the copy of the checkout failed"
done
cp -Rp "$SRC" "$TREE/mruby" || finish 4 "the copy of mruby failed"
# Without .git in it, the build of mruby records no commit of its own.
find "$TREE/mruby" -name .git -prune -exec rm -rf {} +

# The fixes of mruby that the bundled tree carries (AGENTS.md, "Do not").
# Those that mruby/mruby has published are in master. The one that it does
# not have is applied here, as the next update of mruby/ would apply it.
patch_file="$TOP/test/mruby-master/vm-break-vmexec.patch"
if (cd "$TREE/mruby" && patch -p1 -F0 -N -f --dry-run < "$patch_file") > /dev/null 2>&1; then
    (cd "$TREE/mruby" && patch -p1 -F0 -N -f --no-backup-if-mismatch < "$patch_file") || finish 4 "the fix of src/vm.c could not be applied"
    fix_note="The fix of \`src/vm.c\` that upstream mruby lacks was applied."
else
    fix_note="The fix of \`src/vm.c\` did not apply, so the run is without it: read \`mrb_vm_exec\` of this mruby, and remove the patch if it has a fix of its own."
fi
echo "run.sh: $fix_note"

cd "$TREE"
unset BUILD_DYNAMIC_MODULE

# First the build alone, so that a failed build and a failed test are told
# apart. The Makefile builds mruby before it configures nginx, so without
# nginx's objs/Makefile the build of mruby is what failed.
echo "run.sh: building (test.sh with TEST_SH_SKIP_TESTS=1)"
if ! TEST_SH_SKIP_TESTS=1 sh ./test.sh "$@"; then
    if [ ! -e "build/$NGINX_SRC_VER/configure" ] && [ ! -e "build/$NGINX_SRC_VER/auto/configure" ]; then
        finish 4 "the fetch of nginx failed"
    elif [ ! -e "build/$NGINX_SRC_VER/objs/Makefile" ]; then
        finish 3 "mruby did not build"
    fi
    finish 2 "ngx_mruby did not build"
fi

# rake writes build_config.rb.lock again at the end of a build. The gems are
# built at the commits of the lock, so only its mruby section should differ.
echo "run.sh: build_config.rb.lock against the checkout:"
diff "$TOP/build_config.rb.lock" build_config.rb.lock || true

# All the files run, so that a difference after a known one is seen.
echo "run.sh: running the suite (test.sh)"
{
    st=0
    TEST_SH_KEEP_GOING=1 ONLY_BUILD_NGX_MRUBY=1 sh ./test.sh "$@" || st=$?
    echo "$st" > "$OUT/test.status"
} 2>&1 | tee "$OUT/test.log"

judged=0
sh "$TOP/test/mruby-master/judge.sh" "$OUT/test.log" "$(cat "$OUT/test.status")" "$TOP/test/mruby-master/known.txt" > "$OUT/judge.txt" || judged=1
sed 1d "$OUT/judge.txt"
finish "$judged" "$(sed -n 1p "$OUT/judge.txt")"
