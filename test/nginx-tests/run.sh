#!/bin/sh

# nginx's own test suite (https://github.com/nginx/nginx-tests), three times:
#
#   plain  nginx without ngx_mruby
#   mruby  nginx of the same version and configure options with ngx_mruby,
#          and nothing configured for it
#   code   the same binary as mruby, with the ngx_mruby code of
#          test/nginx-tests/code/ in every configuration of the suite:
#          handlers and filters that read the request and the response and
#          change nothing
#
# A test file that fails with mruby and not with plain shows that the module
# changes nginx although nothing is configured for it, and one that fails
# with code and not with mruby that a handler or filter changes a response
# that its code does not change. See "nginx-tests" in docs/test/README.md.
#
#   sh test/nginx-tests/run.sh [configure options for test.sh]
#
# Run it from the top of the checkout, on Linux, as a user other than root
# (nginx-tests writes its configuration and files to directories that only
# that user can read, and nginx started by root runs its workers as nobody).
# The packages that it needs are in "Running nginx-tests" there.
#
# Environment:
#   NGINX_TESTS_OUT   output directory (default build_nginxtests)
#   NGINX_TESTS_SRC   an nginx-tests checkout at NGINX_TESTS_COMMIT, without
#                     changes, to use instead of fetching it (for example
#                     when github.com is unreachable)
#   NGINX_TESTS_JOBS  parallel test files of each prove (default: three times
#                     the number of CPUs that run.sh may use, at most 12)
#   NGINX_TESTS_FILES test files to run instead of all (for example "access.t")
#   NGX_MRUBY_COMMIT  the ngx_mruby commit that the summary names (default:
#                     GITHUB_SHA in GitHub Actions, else HEAD of the checkout)
#
# Output, in NGINX_TESTS_OUT:
#   plain/, mruby/, code/  for each run: prove.log (the output of prove),
#                          tap/ (what each test file printed to prove),
#                          results.tsv (one line per test file: file, result,
#                          detail) and nginx-V.txt
#   code/ran.tsv           how often each block of the code ran, by worker
#   repeat/                the files that differed between two runs, once
#                          more: mruby.txt and code.txt have their names,
#                          mruby/ and code/ the two runs of each comparison
#   summary.md             the counts and the lists of files below
#   only-mruby.txt, both.txt, only-plain.txt  the files that fail with
#                          ngx_mruby only (findings), with and without it,
#                          and without it only
#   only-code.txt, known-code.txt  the files that fail with the code only:
#                          the findings, and those of code/known.txt
#   once-mruby.txt, once-code.txt  the files that differed, and not when they
#                          were repeated
#
# When summary.md and the lists are there from an earlier run, run.sh first
# writes into them that there are no results, so that they are not taken for
# those of a run that stopped.
#
# The exit status:
#
#   0  the three runs were made, their results were compared, and there is
#      no finding; a file that fails in every run, one that failed as
#      code/known.txt says, and one that did not differ again when it was
#      repeated do not change it
#   1  there is a finding, for example a test file that fails with ngx_mruby
#      and not without it, or with the code and not without the code: the
#      check fails, and the author of the change fixes it. compare.pl says
#      what counts. The files above are written, as for 0.
#   2  compare.pl could not compare the results: a missing or empty result
#      file, runs of different test files, two nginx that do not differ by
#      ngx_mruby alone, a line of code/known.txt or skips.txt that is not in
#      its form, or code that never ran
#   3  run.sh stopped before it compared: run from the wrong directory or as
#      root, the suite at another commit or with changes, a failed fetch or
#      build of either nginx, or a log that is not a complete run of prove

set -e

# Every stop before the comparison exits with 3, whatever the status of the
# command that failed (test.sh, git, configure and make exit with 1 or 2 as
# well), so that 1 and 2 keep the meanings above.
stage=prepare
trap 'st=$?; if [ "$stage" = prepare ] && [ "$st" -ne 0 ]; then echo "run.sh: stopped with status $st before the results were compared" >&2; exit 3; fi' EXIT

# nginx-tests has no releases or tags. The commit is pinned so that a new test
# upstream does not change the results of this job without a change here; move
# it in a pull request of its own, with the results before and after.
# ec44bc80c4bf: the head of master on 2026-10-19 (committed 2026-10-16).
NGINX_TESTS_REPO=https://github.com/nginx/nginx-tests
NGINX_TESTS_COMMIT=ec44bc80c4bfac1dbd8ffee3875101285f8502ac

# The modules of nginx that test files of the suite need, also those that
# test.sh builds: a file whose module is missing is skipped. Both builds get
# them.
# --with-threads, which no file asks for by name, makes the files run nginx
# as distributions build it.
NGINX_MODULES="--with-mail --with-mail_ssl_module \
 --with-stream_ssl_module --with-stream_ssl_preread_module \
 --with-stream_realip_module --with-stream_geoip_module \
 --with-http_realip_module --with-http_addition_module \
 --with-http_xslt_module --with-http_image_filter_module \
 --with-http_geoip_module --with-http_sub_module --with-http_dav_module \
 --with-http_flv_module --with-http_mp4_module --with-http_gunzip_module \
 --with-http_gzip_static_module --with-http_random_index_module \
 --with-http_secure_link_module --with-http_slice_module \
 --with-http_json_module --with-http_perl_module --with-control-api \
 --with-threads"

if [ ! -f ./nginx_version ] || [ ! -f ./test.sh ]; then
    echo "run.sh: run it from the top of the ngx_mruby checkout" >&2
    exit 1
fi

. ./nginx_version

TOP=$(pwd)
HERE="$TOP/test/nginx-tests"
OUT=${NGINX_TESTS_OUT:-build_nginxtests}
case "$OUT" in /*) ;; *) OUT="$TOP/$OUT" ;; esac
for file in summary.md only-mruby.txt both.txt only-plain.txt only-code.txt known-code.txt once-mruby.txt once-code.txt; do
    if [ -e "$OUT/$file" ]; then
        echo "No results: the last run.sh has not compared its runs. It is still running, or it stopped, and its messages say why." > "$OUT/$file"
    fi
done

if [ "$(id -u)" = 0 ]; then
    echo "run.sh: run it as a user other than root (see the comment at the top)" >&2
    exit 1
fi

# The CPUs that run.sh may use: those of the machine, or fewer in a container
# with a limit, which cgroup v2 writes as "QUOTA PERIOD", both in
# microseconds, or as "max PERIOD" without a limit.
CPUS=$(getconf _NPROCESSORS_ONLN)
if [ -r /sys/fs/cgroup/cpu.max ]; then
    read -r quota period < /sys/fs/cgroup/cpu.max
    if [ "$quota" != max ] && [ $(((quota + period - 1) / period)) -lt "$CPUS" ]; then
        CPUS=$(((quota + period - 1) / period))
    fi
fi
mkdir -p "$OUT"
# The test files wait (for timeouts, and for nginx to start and to stop) far
# more than they compute, so more of them than CPUs run at a time. The bound
# is for the ports: the suite takes them from 8000 to 8999, and a test file
# dies when ten tries find no free one.
JOBS=${NGINX_TESTS_JOBS:-$((CPUS * 3 < 12 ? CPUS * 3 : 12))}

# nginx-tests at the pinned commit.
if [ -n "$NGINX_TESTS_SRC" ]; then
    SUITE=$NGINX_TESTS_SRC
else
    SUITE="$OUT/nginx-tests"
    if [ "$(git -C "$SUITE" rev-parse HEAD 2>/dev/null)" != "$NGINX_TESTS_COMMIT" ]; then
        rm -rf "$SUITE"
        git init -q "$SUITE"
        git -C "$SUITE" fetch -q --depth 1 "$NGINX_TESTS_REPO" "$NGINX_TESTS_COMMIT"
        git -C "$SUITE" -c advice.detachedHead=false checkout -q FETCH_HEAD
    fi
fi
suite_commit=$(git -C "$SUITE" rev-parse HEAD)
if [ "$suite_commit" != "$NGINX_TESTS_COMMIT" ]; then
    echo "run.sh: $SUITE is at $suite_commit, expected $NGINX_TESTS_COMMIT" >&2
    exit 1
fi
suite_changes=$(git -C "$SUITE" status --porcelain)
if [ -n "$suite_changes" ]; then
    echo "run.sh: $SUITE is not the commit that the summary would name; it has changes:" >&2
    echo "$suite_changes" >&2
    exit 1
fi

# mruby and its gems, and nginx with ngx_mruby as test.sh builds it: the
# static module and -DMRB_GC_STRESS, installed to build/nginx. The two nginx
# of the runs are built below from the same source, with NGINX_MODULES, in
# directories of their own, so that build/ stays what test.sh makes of it.
# BUILD_DYNAMIC_MODULE would make test.sh build into build_dynamic/, so it is
# unset: the runs are of the static module.
echo "run.sh: building mruby and nginx with ngx_mruby (test.sh)"
unset BUILD_DYNAMIC_MODULE
# nginx-tests runs the mruby that a build has by default, with its limit of
# runtime symbols, not the lower one of the suite of test.sh.
NGX_MRUBY_SYMBOL_MAX="${NGX_MRUBY_SYMBOL_MAX:-65536}" TEST_SH_SKIP_TESTS=1 sh ./test.sh "$@"

# The configure options that test.sh gave nginx (NGX_CONFIG_OPT of the
# generated Makefile), without the two --add-module options that the Makefile
# adds. make runs that configure line in sh, so the value is split below by
# sh in the same way.
config_opt=$(sed -n 's/^NGX_CONFIG_OPT=//p' Makefile)
if [ -z "$config_opt" ]; then
    echo "run.sh: no NGX_CONFIG_OPT in Makefile" >&2
    exit 1
fi

# build_nginx DIR [--add-module options]: nginx in DIR/src. The binary stays
# in objs/, where the test files look for the perl module of the same build.
build_nginx() (
    dir=$1
    shift
    rm -rf "$dir/src"
    mkdir -p "$dir"
    cp -R "$TOP/build/$NGINX_SRC_VER" "$dir/src"
    rm -rf "$dir/src/objs" "$dir/src/Makefile"
    cd "$dir/src"
    if [ -x ./configure ]; then configure=./configure; else configure=./auto/configure; fi
    eval "set -- \"\$@\" $config_opt $NGINX_MODULES"
    $configure "$@" > "$dir/configure.log" 2>&1 || { tail -n 50 "$dir/configure.log"; exit 1; }
    make -j "$CPUS" > "$dir/make.log" 2>&1 || { tail -n 50 "$dir/make.log"; exit 1; }
)

# One build after the other: each uses all CPUs, and with
# --with-openssl-src=DIR both build OpenSSL in DIR. nginx without ngx_mruby
# is kept while its version and options stay the same. nginx with ngx_mruby
# is built each time, because the headers of ngx_mruby and libmruby.a are not
# dependencies of its Makefile.
stamp="$NGINX_SRC_VER $config_opt $NGINX_MODULES"
if [ ! -x "$OUT/plain/src/objs/nginx" ] || [ "$(cat "$OUT/plain/build_stamp" 2>/dev/null)" != "$stamp" ]; then
    echo "run.sh: building nginx without ngx_mruby"
    rm -rf "$OUT/plain"
    build_nginx "$OUT/plain"
    printf '%s\n' "$stamp" > "$OUT/plain/build_stamp"
fi
echo "run.sh: building nginx with ngx_mruby and the modules of the suite"
build_nginx "$OUT/mruby" "--add-module=$TOP" "--add-module=$TOP/dependence/ngx_devel_kit"

# The code of a run, without its comments, and with the file in the directory
# DIR that the workers add their counts to.
code_conf() {
    sed -e '/^#/d' -e "s|@RAN@|$2/ran.tsv|" "$HERE/code/$1.conf"
}

# run_suite DIR RUN JOBS FILE...: the test files with the nginx of RUN, and
# with the code when RUN is code; the results go to OUT/DIR. Each file starts
# its own nginx (TEST_NGINX_BINARY) in a temporary directory, on ports that it
# locks, so files run in parallel, but for those that rules.yml puts first.
run_suite() (
    dir="$OUT/$1"
    run=$2
    jobs=$3
    shift 3
    mkdir -p "$dir"
    if [ "$run" = plain ]; then
        TEST_NGINX_BINARY="$OUT/plain/src/objs/nginx"
    else
        TEST_NGINX_BINARY="$OUT/mruby/src/objs/nginx"
    fi
    "$TEST_NGINX_BINARY" -V > "$dir/nginx-V.txt" 2>&1
    if [ "$run" = code ]; then
        : > "$dir/ran.tsv"
        TEST_NGINX_GLOBALS_HTTP="$(code_conf http "$dir")
"
        TEST_NGINX_GLOBALS_STREAM="$(code_conf stream "$dir")
"
        export TEST_NGINX_GLOBALS_HTTP TEST_NGINX_GLOBALS_STREAM
    fi
    HARNESS_RULESFILE="$HERE/rules.yml"
    PERL_TEST_HARNESS_DUMP_TAP="$dir/tap"
    export TEST_NGINX_BINARY HARNESS_RULESFILE PERL_TEST_HARNESS_DUMP_TAP
    echo "run.sh: prove for the run $run, $jobs jobs: $*"
    start=$(date +%s)
    status=0
    (cd "$SUITE" && prove -j "$jobs" "$@") > "$dir/prove.log" 2>&1 || status=$?
    echo "run.sh: prove for the run $run exited with $status after $(($(date +%s) - start)) seconds"
    perl "$HERE/results.pl" "$dir/prove.log" > "$dir/results.tsv"
)

# One run after the other. The ports would allow runs at the same time, but
# test files that measure time do not: two or three runs beside each other
# had failures that came from the load alone.
for run in plain mruby code; do
    # shellcheck disable=SC2086
    run_suite "$run" "$run" "$JOBS" ${NGINX_TESTS_FILES:-.}
done

head=${NGX_MRUBY_COMMIT:-${GITHUB_SHA:-}}
if [ -z "$head" ]; then
    if [ "$(git -C "$TOP" rev-parse --show-toplevel 2>/dev/null)" = "$TOP" ]; then
        head=$(git -C "$TOP" rev-parse HEAD)
    else
        head="unknown (not a git checkout)"
    fi
fi

# compare [--repeats]: compare.pl on the results. Its exit status is in
# $status, 0 or 1; run.sh stops here when compare.pl could not compare.
compare() {
    stage=compare
    status=0
    perl "$HERE/compare.pl" "$@" "$OUT" "$HERE" "$suite_commit" "$NGINX_SRC_VER" "$head" || status=$?
    if [ "$status" -gt 1 ]; then
        echo "run.sh: compare.pl could not compare the results (exit status $status)" >&2
        exit 2
    fi
}

# repeat RUN BASE: the files that differ between the two runs once more, one
# at a time, in both. A file can differ because the machine was loaded: it
# measures time, or nginx did not start within the five seconds that the suite
# waits. compare.pl counts a file that differs again, and lists the others.
repeat() {
    files=$(cat "$OUT/repeat/$1.txt")
    for run in "$1" "$2"; do
        if [ -n "$files" ]; then
            # shellcheck disable=SC2086
            run_suite "repeat/$1/$run" "$run" 1 $files
        fi
    done
}

mkdir -p "$OUT/repeat"
compare --repeats
stage=prepare
repeat mruby plain
repeat code mruby
compare

if [ "$status" = 0 ]; then
    echo "run.sh: no finding; $OUT/summary.md lists the test files that fail in every run, that fail with the code as test/nginx-tests/code/known.txt says, or that differed only once"
else
    echo "run.sh: findings: see the messages of compare.pl above and $OUT/summary.md" >&2
fi
exit "$status"
