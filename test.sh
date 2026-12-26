#!/bin/sh

# Default install and test
#   download nginx into ./build/
#   build into ./build/nginx
#   test on ./build/nginx

set -e

. ./nginx_version

# OS specific configuration
# The suite checks pending timers and held fibers through Nginx::Debug.stats.
NGINX_CC_OPT='-g -O0 -fno-common -DNGX_MRUBY_DEBUG_STATS'
NGINX_LD_OPT=''
if [ `uname -s` = "NetBSD" ]; then
    NPROCESSORS_ONLN="NPROCESSORS_ONLN"
    NGINX_LD_OPT='-L/usr/pkg/lib -Wl,-R/usr/pkg/lib'
    MAKE=gmake
elif [ `uname -s` = "FreeBSD" ]; then
    NPROCESSORS_ONLN="NPROCESSORS_ONLN"
    MAKE=gmake
else
    NPROCESSORS_ONLN="_NPROCESSORS_ONLN"
    MAKE=make
fi

# Extra compiler and linker flags for nginx, which also compiles ngx_mruby,
# for example for the sanitizer build in CI:
#   NGINX_EXTRA_CC_OPT='-fsanitize=address,undefined -fno-omit-frame-pointer -DNGX_DEBUG_PALLOC -DNGX_DEBUG_MALLOC'
#   NGINX_EXTRA_LD_OPT='-fsanitize=address,undefined'
# mruby takes its extra flags from NGX_MRUBY_CFLAGS and NGX_MRUBY_LDFLAGS
# (see build_config.rb). A build with -fsanitize=undefined also links
# test/ubsan_options.c into nginx, so that test/ubsan.supp applies in worker
# processes as well.
UBSAN_OPTIONS_OBJ=''
case "$NGINX_EXTRA_LD_OPT" in
    *-fsanitize=*undefined*) UBSAN_OPTIONS_OBJ=`pwd`/build${BUILD_DYNAMIC_MODULE:+_dynamic}/ubsan_options.o ;;
esac
NGINX_CC_OPT="$NGINX_CC_OPT $NGINX_EXTRA_CC_OPT"
NGINX_LD_OPT="$NGINX_LD_OPT $NGINX_EXTRA_LD_OPT $UBSAN_OPTIONS_OBJ"

# The configure options are split again by the shell that make runs, so the
# spaces inside one option value are escaped.
escape_spaces() {
    printf '%s\n' "$1" | sed -e 's/^  *//' -e 's/  *$//' -e 's/  */\\ /g'
}
# The tests use these modules of nginx besides the default ones:
# http_auth_request lets a test run a phase handler of nginx that waits for a
# subrequest after an mruby handler (test/t/cases/request_body_later.rb).
# http_realip changes the address of the client between two mruby handlers
# (test/t/cases/client_address.rb).
# http_v2 and http_v3 let the tests send the same requests over HTTP/2 and
# HTTP/3 (test/t/cases/http2_http3.rb), where a request can have a body without
# a header that says so (test/t/cases/rack_env.rb); http_v3 needs OpenSSL 1.1.1 or later
# ("HTTP/2 and HTTP/3" in docs/test/README.md). http_slice, http_dav,
# http_addition, http_sub and http_gunzip make or change responses that the
# output filters of ngx_mruby run on (test/t/cases/response_framing.rb).
# test/nginx_module has a header filter that answers with a status, as the image
# filter of nginx does (test/t/cases/body_filter_status.rb).
NGINX_FILTER_MODULES="--add-module=`pwd`/test/nginx_module --with-http_slice_module --with-http_dav_module --with-http_addition_module --with-http_sub_module --with-http_gunzip_module"
NGINX_DEFAULT_OPT="--with-debug --with-http_stub_status_module --with-http_ssl_module --with-http_auth_request_module --with-http_realip_module --with-http_v2_module --with-http_v3_module $NGINX_FILTER_MODULES --with-cc-opt=`escape_spaces "$NGINX_CC_OPT"`"
if [ -n "`escape_spaces "$NGINX_LD_OPT"`" ]; then
    NGINX_DEFAULT_OPT="$NGINX_DEFAULT_OPT --with-ld-opt=`escape_spaces "$NGINX_LD_OPT"`"
fi

# The dynamic build also builds NDK as a dynamic module, ndk_http_module.so,
# and the test configuration loads it before ngx_http_mruby_module.so, as
# the images on the official nginx images do (dist/Dockerfile; "Images and
# the source tarball" in docs/test/README.md). build.sh links NDK into
# nginx in both builds; NDK_LINKED=1 makes the dynamic build of test.sh do
# the same, and the test configuration and the helpers of the suite then
# load ngx_http_mruby_module.so alone.
if [ -n "$BUILD_DYNAMIC_MODULE" ]; then
    BUILD_DIR='build_dynamic'
    NGINX_INSTALL_DIR=`pwd`'/build_dynamic/nginx'
    CONFIG_OPT="--enable-dynamic-module --with-build-dir=$BUILD_DIR"
    if [ -n "$NDK_LINKED" ]; then
        NDK_MAKE_OPT=
        NDK_CONFIGURE_OPT=--add-module
    else
        NDK_MAKE_OPT='NDK_CONFIG_ADD_MODULE_OPT_NAME=--add-dynamic-module'
        NDK_CONFIGURE_OPT=--add-dynamic-module
    fi
else
    BUILD_DIR='build'
    NGINX_INSTALL_DIR=`pwd`'/build/nginx'
    CONFIG_OPT="--with-build-dir=$BUILD_DIR"
    NDK_MAKE_OPT=
    NDK_CONFIGURE_OPT=--add-module
    NDK_LINKED=
fi
export NGINX_INSTALL_DIR # for test/t/ngx_mruby.rb
export NDK_LINKED # for the helpers that write load_module lines (test/t/cases/_dynamic_modules.rb)

# Same encoding as nginx's own nginx_version macro (1.11.5 -> 1011005), so
# that versions are compared as a whole instead of minor and patch separately.
NGINX_SRC_VERSION_NUM=$((NGINX_SRC_MAJOR * 1000000 + NGINX_SRC_MINOR * 1000 + NGINX_SRC_PATCH))

# stream_ssl_preread lets a test choose a stream server by the name in the TLS
# handshake (test/t/cases/stream_server_name.rb).
if [ "$NGINX_SRC_VERSION_NUM" -ge 1011005 ]; then
    NGINX_CONFIG_OPT="--prefix=${NGINX_INSTALL_DIR} ${NGINX_DEFAULT_OPT} --with-stream --with-stream_ssl_preread_module"
elif [ "$NGINX_SRC_VERSION_NUM" -ge 1009006 ]; then
    NGINX_CONFIG_OPT="--prefix=${NGINX_INSTALL_DIR} ${NGINX_DEFAULT_OPT} --with-stream --without-stream_access_module"
else
    NGINX_CONFIG_OPT="--prefix=${NGINX_INSTALL_DIR} ${NGINX_DEFAULT_OPT}"
fi

if [ "$NUM_THREADS_ENV" != "" ]; then
    NUM_THREADS=$NUM_THREADS_ENV
else
    NUM_PROCESSORS=`getconf $NPROCESSORS_ONLN`
    if [ $NUM_PROCESSORS -gt 1 ]; then
        NUM_THREADS=$(expr $NUM_PROCESSORS / 2)
    else
        NUM_THREADS=1
    fi
fi

echo "NGINX_CONFIG_OPT=$NGINX_CONFIG_OPT"
echo "NUM_THREADS=$NUM_THREADS"

export NGX_MRUBY_CFLAGS="-DMRB_GC_STRESS $NGX_MRUBY_CFLAGS"
# The limit of runtime symbols of the mruby that the suite tests (65536 in
# every other build, build_config.rb). test/t/cases/core_ext.rb reaches it. An
# existing mruby build is not rebuilt when only this value changes: remove
# mruby/build first.
: ${NGX_MRUBY_SYMBOL_MAX:=8192}
export NGX_MRUBY_SYMBOL_MAX

# TEST_SH_PART=K/N runs a part of the suite, so that CI can run the suite
# under valgrind in N jobs: part 1 runs test/t/ngx_mruby.rb, and part K runs
# the K-th of N groups of the case files (test/t/cases/_part.rb). Unset or
# empty: everything. A value that is not K/N with 1 <= K <= N stops here,
# before the build.
if [ -n "$TEST_SH_PART" ]; then
    ruby test/t/cases/_part.rb "$TEST_SH_PART"
    # The part without the case of the observability guide does not build
    # ngx_otel_module for it.
    if [ -n "$TEST_SH_OTEL" ] && ! ruby test/t/cases/_part.rb "$TEST_SH_PART" test/t/cases | grep -qx guide_observability.rb; then
        echo "test.sh: part $TEST_SH_PART does not run guide_observability.rb: no build of ngx_otel_module for TEST_SH_OTEL"
        TEST_SH_OTEL=
    fi
fi

if [ -n "$UBSAN_OPTIONS_OBJ" ]; then
    mkdir -p ${BUILD_DIR}
    ${CC:-cc} -DNGX_MRUBY_UBSAN_SUPP="\"`pwd`/test/ubsan.supp\"" -c -o "$UBSAN_OPTIONS_OBJ" test/ubsan_options.c
fi

if [ "$ONLY_BUILD_NGX_MRUBY" = "" ]; then

  echo "nginx Downloading ..."
  if [ -d "./${BUILD_DIR}" ]; then
      echo "build directory was found"
  else
      mkdir ${BUILD_DIR}
  fi
  if [ ! -e ${BUILD_DIR}/${NGINX_SRC_VER} ]; then
      sh ./fetch_source.sh ${NGINX_SRC_VER}.tar.gz ${BUILD_DIR}
      echo "nginx Downloading ... Done"
      tar xzf ${BUILD_DIR}/${NGINX_SRC_VER}.tar.gz -C ${BUILD_DIR}
  fi
  cd ${BUILD_DIR}
  ln -snf ${NGINX_SRC_VER} nginx_src
  NGINX_SRC=`pwd`'/nginx_src'
  cd ..

  echo "ngx_mruby configure ..."
  ./configure ${CONFIG_OPT} --with-ngx-src-root=${NGINX_SRC} --with-ngx-config-opt="${NGINX_CONFIG_OPT}" $@
  echo "ngx_mruby configure ... Done"
fi

echo "ngx_mruby building ..."
$MAKE NUM_THREADS=$NUM_THREADS -j $NUM_THREADS $NDK_MAKE_OPT
echo "ngx_mruby building ... Done"

echo "ngx_mruby testing ..."
$MAKE install
# TEST_SH_SKIP_TESTS=1 stops after the build and the install, before the test
# configuration is written and nginx is started: test/nginx-tests/run.sh
# builds mruby and its gems this way, and takes the configure options from
# this build for the nginx that it runs nginx's own test suite on.
if [ -n "$TEST_SH_SKIP_TESTS" ]; then
    echo "test.sh ... built and installed to ${NGINX_INSTALL_DIR}; tests skipped (TEST_SH_SKIP_TESTS)"
    exit 0
fi

# A build directory whose nginx was configured before test.sh added the
# http_v2, http_v3 and later modules keeps that configuration: the Makefile
# configures nginx again only when objs/Makefile is missing, and the test
# configuration would stop nginx with "unknown directive". nginx -V lists
# the configure options; LeakSanitizer is off for this run, as for nginx -t.
nginx_v=`ASAN_OPTIONS=detect_leaks=0 ${NGINX_INSTALL_DIR}/sbin/nginx -V 2>&1` || true
for m in --with-http_realip_module --with-http_v2_module --with-http_v3_module $NGINX_FILTER_MODULES; do
    case "$nginx_v" in
        *"$m"*) ;;
        *)
            echo "test.sh: ${NGINX_INSTALL_DIR}/sbin/nginx was configured without $m; remove ${BUILD_DIR}/${NGINX_SRC_VER}/objs/Makefile and run test.sh without ONLY_BUILD_NGX_MRUBY, so that nginx is configured again (\"Testing\" in docs/test/README.md)" >&2
            exit 1 ;;
    esac
done

# A build directory keeps the way NDK was added when nginx was last
# configured: linked into nginx (--add-module) by an older test.sh, by
# NDK_LINKED or by the static build, or as ndk_http_module.so
# (--add-dynamic-module). The test configuration loads ndk_http_module.so
# only in the second case, so the run stops when the build did not
# configure nginx again for the way it asks for.
ndk_opt=`printf '%s\n' "$nginx_v" | tr ' ' '\n' | grep 'ngx_devel_kit$' | sed 's/=.*//'` || true
if [ "$ndk_opt" != "$NDK_CONFIGURE_OPT" ]; then
    echo "test.sh: ${NGINX_INSTALL_DIR}/sbin/nginx was configured with '${ndk_opt}' for NDK, not '${NDK_CONFIGURE_OPT}' (NDK_LINKED is '${NDK_LINKED}'); remove ${BUILD_DIR}/${NGINX_SRC_VER}/objs/Makefile and run test.sh without ONLY_BUILD_NGX_MRUBY, so that nginx is configured again (\"Testing\" in docs/test/README.md)" >&2
    exit 1
fi

# The HTTP/3 client of the tests (test/t/cases/_h3_client.py) runs on
# aioquic, which pip installs here from test/h3/requirements.txt: wheels
# only (--only-binary), each file checked by its hash. The directory is kept
# with a copy of the requirements, and installed again when they change.
# HTTP/2 goes through curl ("HTTP/2 and HTTP/3" in docs/test/README.md).
# Without python3 3.10 or later and its pip, test.sh stops here and says
# what is missing; it does not skip the HTTP/3 case.
H3_PYDIR=`pwd`/${BUILD_DIR}/h3client
if ! cmp -s test/h3/requirements.txt ${H3_PYDIR}/requirements.txt; then
    h3_missing=
    if ! command -v python3 >/dev/null 2>&1; then
        h3_missing="python3 is not on PATH"
    elif ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1; then
        h3_missing="python3 is `python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>&1`, older than 3.10"
    elif ! python3 -m pip --version >/dev/null 2>&1; then
        h3_missing="python3 has no pip (python3-pip on Ubuntu)"
    fi
    if [ -n "$h3_missing" ]; then
        echo "test.sh: the HTTP/3 client needs python3 3.10 or later with pip: $h3_missing (\"HTTP/2 and HTTP/3\" in docs/test/README.md)" >&2
        exit 1
    fi
    echo "test.sh: installing the HTTP/3 client (aioquic) into ${H3_PYDIR}"
    rm -rf ${H3_PYDIR}
    python3 -m pip install --quiet --disable-pip-version-check --no-cache-dir --only-binary :all: --require-hashes --target ${H3_PYDIR} -r test/h3/requirements.txt
    cp test/h3/requirements.txt ${H3_PYDIR}/requirements.txt
fi
export TEST_SH_H3_PYTHONPATH=${H3_PYDIR}

# TEST_SH_OTEL=1 runs the case of the observability guide
# (test/t/cases/guide_observability.rb): nginx's ngx_otel_module, built here
# from nginx/nginx-otel at the pinned commit against the objs directory of
# this nginx, exports a span for each request of its server to an OTLP
# receiver (test/t/cases/_otel_receiver.py) that test.sh starts before nginx.
# The build fetches gRPC and opentelemetry-cpp (about 630 MB) the first time
# and needs CMake, a C++ compiler, pkg-config, the c-ares headers and the
# OpenSSL that nginx uses; the receiver runs on the packages of
# test/otel/requirements.txt. Without TEST_SH_OTEL, nothing of this is built
# or started, test.sh leaves the fragment of the case
# (test/conf/conf.d/101-guide-observability.conf) out of the configuration,
# and the case says that it did not run. CI runs it only in one cell of the
# runs of the full matrix ("OpenTelemetry" in docs/test/README.md).
# e3b6c98b1556: the head of main on 2026-12-08 (committed 2026-06-04), which
# pins gRPC v1.49.4 and opentelemetry-cpp v1.23.0 in its CMakeLists.txt. Move
# it in a pull request of its own, with the run of the case.
NGX_OTEL_REPO=https://github.com/nginx/nginx-otel
NGX_OTEL_COMMIT=e3b6c98b1556e4c82cec39acc7be91a62449fa84
OTEL_DIR=`pwd`/${BUILD_DIR}/nginx-otel
OTEL_PYDIR=`pwd`/${BUILD_DIR}/otelreceiver
if [ -n "$TEST_SH_OTEL" ]; then
    for tool in cmake git pkg-config; do
        if ! command -v $tool >/dev/null 2>&1; then
            echo "test.sh: TEST_SH_OTEL needs $tool to build ngx_otel_module (\"OpenTelemetry\" in docs/test/README.md)" >&2
            exit 1
        fi
    done
    if [ "`git -C ${OTEL_DIR}/src rev-parse HEAD 2>/dev/null`" != "$NGX_OTEL_COMMIT" ]; then
        echo "test.sh: fetching nginx-otel at ${NGX_OTEL_COMMIT} into ${OTEL_DIR}"
        rm -rf ${OTEL_DIR}
        git init -q ${OTEL_DIR}/src
        git -C ${OTEL_DIR}/src fetch -q --depth 1 ${NGX_OTEL_REPO} ${NGX_OTEL_COMMIT}
        git -C ${OTEL_DIR}/src -c advice.detachedHead=false checkout -q FETCH_HEAD
    fi
    # cmake runs each time with the objs directory of this build, so that a
    # nginx configured again rebuilds the module; the sources that it fetched
    # (gRPC, opentelemetry-cpp) are not fetched again.
    echo "test.sh: building ngx_otel_module against ${BUILD_DIR}/${NGINX_SRC_VER}/objs"
    otel_start=`date +%s`
    cmake -S ${OTEL_DIR}/src -B ${OTEL_DIR}/build -DNGX_OTEL_NGINX_BUILD_DIR=`pwd`/${BUILD_DIR}/${NGINX_SRC_VER}/objs -DFETCHCONTENT_UPDATES_DISCONNECTED=ON > ${OTEL_DIR}/cmake.log 2>&1 || { tail -n 40 ${OTEL_DIR}/cmake.log >&2; echo "test.sh: cmake of ngx_otel_module failed (the whole output is in ${OTEL_DIR}/cmake.log)" >&2; exit 1; }
    $MAKE -C ${OTEL_DIR}/build -j $NUM_THREADS ngx_otel_module > ${OTEL_DIR}/make.log 2>&1 || { tail -n 40 ${OTEL_DIR}/make.log >&2; echo "test.sh: the build of ngx_otel_module failed (the whole output is in ${OTEL_DIR}/make.log)" >&2; exit 1; }
    mkdir -p ${NGINX_INSTALL_DIR}/modules
    cp ${OTEL_DIR}/build/ngx_otel_module.so ${NGINX_INSTALL_DIR}/modules/ngx_otel_module.so
    echo "test.sh: ngx_otel_module built and installed in $((`date +%s` - otel_start)) seconds"
    if ! cmp -s test/otel/requirements.txt ${OTEL_PYDIR}/requirements.txt; then
        echo "test.sh: installing the OTLP receiver (grpcio) into ${OTEL_PYDIR}"
        rm -rf ${OTEL_PYDIR}
        python3 -m pip install --quiet --disable-pip-version-check --no-cache-dir --only-binary :all: --require-hashes --target ${OTEL_PYDIR} -r test/otel/requirements.txt
        cp test/otel/requirements.txt ${OTEL_PYDIR}/requirements.txt
    fi
    export TEST_SH_OTEL
    export TEST_SH_OTEL_SPANS=${NGINX_INSTALL_DIR}/logs/otel_spans.jsonl
else
    unset TEST_SH_OTEL_SPANS
fi

# test.sh stops only the nginx processes that it started, by their pid (see
# "Stopping nginx" in docs/test/README.md). It never signals an nginx by its
# name, so the nginx processes of other checkouts and of other users stay.

# The upper bound, in seconds, of each stop of an nginx below.
: ${NGINX_STOPTIME:=60}

# True when process $1 is gone, or has ended and waits to be collected (a
# zombie): kill -0 still succeeds for a zombie.
nginx_ended() {
    nginx_stat=`ps -o stat= -p "$1" 2>/dev/null | tr -d ' '` || nginx_stat=
    case "$nginx_stat" in
        ''|Z*) return 0 ;;
        *) return 1 ;;
    esac
}

# True when process $1 runs the nginx of this build directory: its command
# line contains the absolute path of sbin/nginx (also under valgrind). The
# shell may have collected an nginx that ended, and its pid may then belong
# to another process, so test.sh checks this before each signal. -ww keeps
# ps from cutting the line at COLUMNS.
nginx_is_ours() {
    ps -ww -o args= -p "$1" 2>/dev/null | grep -F "${NGINX_INSTALL_DIR}/sbin/nginx" >/dev/null
}

# Sends SIGTERM to the nginx with pid $1 and waits until it has ended. A
# single nginx process (master_process off) checks for the signal only after
# it has handled its events, so a SIGTERM that arrives after that check and
# before it waits for events again stays unseen until the next event, which
# may never come (ngx_single_process_cycle). The signal is therefore sent
# again 1, 3, 7, 15 and 31 seconds after the first one, as the master
# process of nginx sends it again to its workers with a delay that doubles.
# After NGINX_STOPTIME seconds the process gets SIGKILL and the stop fails.
# The times are counted in rounds of "sleep 0.1" and a ps, so the real times
# are somewhat longer. A pid that no longer runs this build's nginx counts as
# ended and gets no signal.
stop_nginx() {
    stop_pid=$1
    stop_signals=0
    stop_ticks=0
    stop_next=10
    stop_step=10
    if nginx_is_ours "$stop_pid"; then
        kill -TERM "$stop_pid" 2>/dev/null || true
        stop_signals=1
    fi
    while ! nginx_ended "$stop_pid" && nginx_is_ours "$stop_pid"; do
        if [ "$stop_ticks" -ge $((NGINX_STOPTIME * 10)) ]; then
            if nginx_is_ours "$stop_pid"; then
                kill -KILL "$stop_pid" 2>/dev/null || true
                echo "test.sh: nginx (pid $stop_pid) did not end within ${NGINX_STOPTIME} seconds (NGINX_STOPTIME) after $stop_signals SIGTERM; sent SIGKILL"
                return 1
            fi
            break
        fi
        sleep 0.1
        stop_ticks=$((stop_ticks + 1))
        if [ "$stop_ticks" -eq "$stop_next" ] && nginx_is_ours "$stop_pid"; then
            kill -TERM "$stop_pid" 2>/dev/null || true
            stop_signals=$((stop_signals + 1))
            stop_step=$((stop_step * 2))
            stop_next=$((stop_next + stop_step))
        fi
    done
    if [ "$stop_signals" -eq 0 ]; then
        echo "test.sh: nginx (pid $stop_pid) had ended before the stop; no signal sent"
    else
        echo "test.sh: nginx (pid $stop_pid) ended within about $((stop_ticks / 10)).$((stop_ticks % 10)) seconds of the first SIGTERM; SIGTERM sent $stop_signals times"
    fi
}

# An earlier run of test.sh that was killed before it could stop its nginx
# leaves that nginx running, with its pid in logs/nginx.pid. Stop it if the
# process still runs the nginx of this build directory; the pid may belong to
# another process by now.
if [ -s ${NGINX_INSTALL_DIR}/logs/nginx.pid ]; then
    old_pid=`cat ${NGINX_INSTALL_DIR}/logs/nginx.pid`
    if nginx_is_ours "$old_pid"; then
        echo "test.sh: stopping the nginx (pid $old_pid) that an earlier run left running"
        stop_nginx "$old_pid"
    elif ! nginx_ended "$old_pid"; then
        echo "test.sh: logs/nginx.pid names pid $old_pid, which does not run ${NGINX_INSTALL_DIR}/sbin/nginx; left running"
    fi
fi
# The tests run from a copy of the suite in the build directory, in which
# every port of the suite is moved by TEST_SH_PORT_OFFSET (default 0), so
# that two checkouts can run test.sh at the same time with different offsets
# (see "Ports" in docs/test/README.md). The steps below read the
# configuration, the hook scripts and the tests from that copy.
: ${TEST_SH_PORT_OFFSET:=0}
STAGE_DIR=${NGINX_INSTALL_DIR}/harness
STAGED=${STAGE_DIR}/test
ruby test/t/cases/_stage.rb "${TEST_SH_PORT_OFFSET}" ${STAGE_DIR}
# The fragment of the OpenTelemetry case has directives of ngx_otel_module,
# which only a run with TEST_SH_OTEL loads (above).
OTEL_CONF=${STAGED}/conf/conf.d/101-guide-observability.conf
if [ -z "$TEST_SH_OTEL" ]; then
    rm -f ${OTEL_CONF}
fi
# nginx has tunnel_pass since 1.31.0.
if [ "$NGINX_SRC_VERSION_NUM" -lt 1031000 ]; then
    rm -f ${STAGED}/conf/conf.d/131-response-framing-tunnel.conf
fi

sed -e "s|__NGXDOCROOT__|${NGINX_INSTALL_DIR}/html/|g" ${STAGED}/conf/nginx.conf > ${NGINX_INSTALL_DIR}/conf/nginx.conf
rm -rf ${NGINX_INSTALL_DIR}/conf/conf.d
mkdir -p ${NGINX_INSTALL_DIR}/conf/conf.d/stream
for f in ${STAGED}/conf/conf.d/*.conf ${STAGED}/conf/conf.d/stream/*.conf; do
    [ -e "$f" ] || continue
    case "$f" in */stream/*) d=${NGINX_INSTALL_DIR}/conf/conf.d/stream ;; *) d=${NGINX_INSTALL_DIR}/conf/conf.d ;; esac
    sed -e "s|__NGXDOCROOT__|${NGINX_INSTALL_DIR}/html/|g" "$f" > "$d/$(basename "$f")"
done
(
    cd ${NGINX_INSTALL_DIR}/html || exit 1
    sh -c 'yes "" | openssl req -new -days 365 -x509 -nodes -keyout localhost.key -out localhost.crt' || { echo "test.sh: openssl req failed while making the localhost certificate" >&2; exit 1; }
    sh -c 'yes "" | openssl req -new -days 1 -x509 -nodes -keyout dummy.key -out dummy.crt' || { echo "test.sh: openssl req failed while making the dummy certificate" >&2; exit 1; }
    # The certificates of the guide "Choose the certificate by server name"
    # (test/conf/conf.d/86-guide-certificate.conf): one for each name of its
    # table and the default one, each with the name as the CN of its subject.
    for n in a b default; do
        openssl req -new -days 365 -x509 -nodes -subj "/CN=${n}.example.test" -keyout guide_certificate_${n}.key -out guide_certificate_${n}.crt < /dev/null || { echo "test.sh: openssl req failed while making the certificate guide_certificate_${n}" >&2; exit 1; }
    done
    # The key pair of the issuer of the guide "Verify access tokens in nginx"
    # (test/conf/conf.d/113-guide-verify-tokens.conf). nginx reads the public
    # key when it starts, and the case signs its tokens with the private one.
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out guide_verify_tokens.key || { echo "test.sh: openssl genpkey failed while making guide_verify_tokens.key" >&2; exit 1; }
    openssl pkey -in guide_verify_tokens.key -pubout -out guide_verify_tokens.pem || { echo "test.sh: openssl pkey failed while making guide_verify_tokens.pem" >&2; exit 1; }
)

if [ "$NGINX_SRC_VERSION_NUM" -ge 1009006 ]; then
  cat ${STAGED}/conf/nginx.stream.conf >> ${NGINX_INSTALL_DIR}/conf/nginx.conf
fi

if [ -n "$BUILD_DYNAMIC_MODULE" ]; then
    sed -e "s|build/nginx|build_dynamic/nginx|g" ${NGINX_INSTALL_DIR}/conf/nginx.conf | tee ${NGINX_INSTALL_DIR}/conf/nginx.conf.tmp
    : > ${NGINX_INSTALL_DIR}/conf/nginx.conf
    if [ -z "$NDK_LINKED" ]; then
        echo "load_module modules/ndk_http_module.so;" >> ${NGINX_INSTALL_DIR}/conf/nginx.conf
    fi
    echo "load_module modules/ngx_http_mruby_module.so;" >> ${NGINX_INSTALL_DIR}/conf/nginx.conf
    if [ -n "$TEST_SH_OTEL" ]; then
        echo "load_module modules/ngx_otel_module.so;" >> ${NGINX_INSTALL_DIR}/conf/nginx.conf
    fi
    cat ${NGINX_INSTALL_DIR}/conf/nginx.conf.tmp >> ${NGINX_INSTALL_DIR}/conf/nginx.conf
    for f in ${NGINX_INSTALL_DIR}/conf/conf.d/*.conf ${NGINX_INSTALL_DIR}/conf/conf.d/stream/*.conf; do
        [ -e "$f" ] || continue
        sed -e "s|build/nginx|build_dynamic/nginx|g" "$f" > "$f.tmp" && mv "$f.tmp" "$f"
    done
fi

# ngx_otel_module is loaded after ngx_mruby (in the dynamic build, by the
# lines above), as a configuration would load it. The order of the log phase
# does not depend on it: ngx_mruby puts its log handlers at the front of the
# phase, before the log handler of ngx_otel_module, which reads the span
# attributes.
if [ -n "$TEST_SH_OTEL" ] && [ -z "$BUILD_DYNAMIC_MODULE" ]; then
    { echo "load_module modules/ngx_otel_module.so;"; cat ${NGINX_INSTALL_DIR}/conf/nginx.conf; } > ${NGINX_INSTALL_DIR}/conf/nginx.conf.otel
    mv ${NGINX_INSTALL_DIR}/conf/nginx.conf.otel ${NGINX_INSTALL_DIR}/conf/nginx.conf
fi

cp -pr ${STAGED}/html/* ${NGINX_INSTALL_DIR}/html/.
sed -e "s|__NGXDOCROOT__|${NGINX_INSTALL_DIR}/html/|g" ${STAGED}/html/set_ssl_cert_and_key.rb > ${NGINX_INSTALL_DIR}/html/set_ssl_cert_and_key.rb

for f in error.log access.log stderr.log async_sleep_many.error.log
do
    if [ -e ${NGINX_INSTALL_DIR}/logs/${f} ]; then
        touch ${NGINX_INSTALL_DIR}/logs/${f}.bak 
        cat ${NGINX_INSTALL_DIR}/logs/${f} >> ${NGINX_INSTALL_DIR}/logs/${f}.bak
        cp /dev/null ${NGINX_INSTALL_DIR}/logs/${f}
    fi
done

: ${NGINX_RUNNER:=exec}
# The upper bound, in seconds, of each wait for the ports of the test nginx
# below; test.sh goes on as soon as nginx accepts connections. See "Waiting
# for nginx to listen" in docs/test/README.md for what the value is based on.
: ${NGINX_HEATTIME:=60}

# The ports to wait for are those of the listen directives of the http {}
# configuration (see test/t/cases/_wait_for_listen.rb). They must be free
# before nginx starts, so that the wait cannot take another process for it.
ruby test/t/cases/_wait_for_listen.rb free ${NGINX_HEATTIME} ${STAGED}/conf/nginx.conf ${STAGED}/conf/conf.d/*.conf

echo "====================================="
echo ""
echo "ngx_mruby starting and logging"
echo ""
echo "====================================="
echo ""
echo ""
# The OTLP receiver of the OpenTelemetry case listens before nginx starts,
# so that the first export of ngx_otel_module finds it. It writes the spans
# that it receives to TEST_SH_OTEL_SPANS, and creates its ready file once it
# listens; test.sh waits for that file up to NGINX_HEATTIME seconds, and
# stops the receiver by its pid when it exits.
otel_pid=
stop_otel_receiver() {
    if [ -n "$otel_pid" ]; then
        kill -TERM "$otel_pid" 2>/dev/null || true
        wait "$otel_pid" 2>/dev/null || true
        otel_pid=
    fi
}
if [ -n "$TEST_SH_OTEL" ]; then
    otel_port=$((18229 + TEST_SH_PORT_OFFSET))
    otel_ready=${NGINX_INSTALL_DIR}/logs/otel_receiver.ready
    rm -f ${TEST_SH_OTEL_SPANS} ${otel_ready}
    PYTHONPATH=${OTEL_PYDIR} python3 ${STAGED}/t/cases/_otel_receiver.py ${otel_port} ${TEST_SH_OTEL_SPANS} ${otel_ready} 2> ${NGINX_INSTALL_DIR}/logs/otel_receiver.log &
    otel_pid=$!
    otel_ticks=0
    while [ ! -e ${otel_ready} ]; do
        if ! kill -0 "$otel_pid" 2>/dev/null || [ "$otel_ticks" -ge $((NGINX_HEATTIME * 10)) ]; then
            cat ${NGINX_INSTALL_DIR}/logs/otel_receiver.log >&2
            echo "test.sh: the OTLP receiver (test/t/cases/_otel_receiver.py) did not listen on ${otel_port} within ${NGINX_HEATTIME} seconds" >&2
            stop_otel_receiver
            exit 1
        fi
        sleep 0.1
        otel_ticks=$((otel_ticks + 1))
    done
    echo "test.sh: the OTLP receiver (pid $otel_pid) listens on ${otel_port}"
fi

${NGINX_RUNNER} ${NGINX_INSTALL_DIR}/sbin/nginx &
nginx_pid=$!
# Stop nginx when test.sh exits, also after a failure or a signal, and keep
# the exit status of test.sh unless the stop itself fails. The exit status of
# nginx is printed and does not change it.
on_exit() {
    exit_status=$1
    trap - EXIT
    if stop_nginx "$nginx_pid"; then
        nginx_status=0
        wait "$nginx_pid" || nginx_status=$?
        echo "test.sh: nginx (pid $nginx_pid) exit status $nginx_status"
    else
        wait "$nginx_pid" || true
        exit_status=1
    fi
    stop_otel_receiver
    exit "$exit_status"
}
trap 'on_exit $?' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
echo ""
echo ""
ruby test/t/cases/_wait_for_listen.rb listen ${NGINX_HEATTIME} $nginx_pid ${STAGED}/conf/nginx.conf ${STAGED}/conf/conf.d/*.conf
# The tests run with CRuby, which loads the test client of the copy first
# (test/t/client.rb: HttpRequest, SimpleHttp and SimpleTest). -E ASCII-8BIT
# makes File.read and the output of commands byte strings, and the magic
# comment at the top of test/t/ngx_mruby.rb and test/t/cases/_prelude.rb does
# the same for the string literals (see "Add test" in docs/test/README.md).
# The tests run the CRuby helpers of the copy (suite_path in
# test/t/cases/_prelude.rb and test/t/ngx_mruby.rb). They run from the root
# of the checkout, as nginx does, because the configuration names the hook
# scripts with paths relative to it (build/nginx/html/...).
export TEST_SH_STAGE_DIR=${STAGE_DIR}
TEST_RUBY="ruby -E ASCII-8BIT -r ${STAGED}/t/client.rb"
# Runs a file of tests: $1 names it, the rest is the command. The first file
# that fails stops test.sh. With TEST_SH_KEEP_GOING=1, the files after it run
# as well, and test.sh names the failed files at the end and exits with 1
# (test/mruby-master/judge.sh reads these lines).
failed_files=
run_test_file() {
    test_file=$1
    shift
    if [ -z "$TEST_SH_KEEP_GOING" ]; then
        "$@"
    else
        test_status=0
        "$@" || test_status=$?
        if [ "$test_status" -ne 0 ]; then
            echo "ngx_mruby testing failed: ${test_file} (status ${test_status})"
            failed_files="${failed_files} ${test_file}"
        fi
    fi
}
case "$TEST_SH_PART" in
    ''|1/*) run_test_file test/t/ngx_mruby.rb ${TEST_RUBY} ${STAGED}/t/ngx_mruby.rb 2> ${NGINX_INSTALL_DIR}/logs/stderr.log ;;
esac
part_cases=
if [ -n "$TEST_SH_PART" ]; then
    part_cases=`ruby test/t/cases/_part.rb "$TEST_SH_PART" ${STAGED}/t/cases`
    echo "test.sh: TEST_SH_PART=${TEST_SH_PART} runs these cases:" $part_cases
fi
for f in ${STAGED}/t/cases/*.rb; do
    [ -e "$f" ] || continue
    case "${f##*/}" in _*) continue ;; esac
    if [ -n "$TEST_SH_PART" ]; then
        printf '%s\n' "$part_cases" | grep -qxF "${f##*/}" || continue
    fi
    echo "ngx_mruby testing case: ${f#${STAGE_DIR}/}"
    cat ${STAGED}/t/cases/_prelude.rb "$f" > ${NGINX_INSTALL_DIR}/logs/case.rb
    run_test_file "${f#${STAGE_DIR}/}" ${TEST_RUBY} ${NGINX_INSTALL_DIR}/logs/case.rb 2>> ${NGINX_INSTALL_DIR}/logs/stderr.log
done
echo "ngx_mruby testing ... Done"
if [ -n "$failed_files" ]; then
    echo "test.sh: failed files:${failed_files}" >&2
    exit 1
fi

echo "test.sh ... successful"
