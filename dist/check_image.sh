#!/bin/sh
#
# Check an image of dist/Dockerfile before it is published: that the
# modules load and answer in it. It does not test ngx_mruby itself; the
# suite of test.sh does (its dynamic cell loads NDK as a module, as the
# image does).
#
#   sh dist/check_image.sh IMAGE VERSION
#
# VERSION is the version of the image (3.0.0, 3.0.0-beta.1); the module
# reports it without the pre-release part (MODULE_VERSION, "Before the
# tag" in docs/releases/README.md). The checks, each of which ends the
# script with an error:
#
# 1. ldd of both modules finds every library in the image;
# 2. nginx -t passes with the load_module lines of the image;
# 3. nginx, started in a container with a server of this script, answers
#    the version of the module from mruby_content_handler_code, and a
#    variable that mruby_set_code sets (through NDK) from return 200;
# 4. bundled_sources.json of the image lists the sources that the default
#    build links into the modules, and every license file that it names is
#    in the image.
#
# Needs docker and curl. The container gets a port of 127.0.0.1 chosen by
# docker, and is removed at the end.

set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: sh dist/check_image.sh IMAGE VERSION" >&2
    exit 2
fi
image=$1
want=${2%%-*}
modules=/usr/lib/nginx/modules
fail() {
    echo "check_image.sh: FAIL: $*" >&2
    exit 1
}

echo "check_image.sh: $image"
docker run --rm --entrypoint nginx "$image" -V 2>&1 | head -n 1

# 1. Libraries. A library that the image lacks is "=> not found" in the
# output of glibc's ldd and "Error loading shared library" in that of
# musl's. musl's ldd also reports the symbols that the nginx binary
# provides when it loads the module ("Error relocating ...: symbol not
# found") and then exits with 127, so neither those lines nor the exit
# status count.
for so in ndk_http_module.so ngx_http_mruby_module.so; do
    docker run --rm --entrypoint test "$image" -f "$modules/$so" ||
        fail "the image has no $modules/$so"
    out=$(docker run --rm --entrypoint ldd "$image" "$modules/$so" 2>&1) || true
    libs=$(printf '%s\n' "$out" | grep -v 'symbol not found') || true
    echo "ldd $so:"
    printf '%s\n' "$libs"
    [ -n "$libs" ] || fail "ldd printed no library for $so"
    case "$libs" in
        *'=> not found'* | *'Error loading shared library'*)
            fail "$so needs a library that the image does not have" ;;
    esac
done

# 2. The configuration of the image, with its load_module lines.
head=$(docker run --rm --entrypoint head "$image" -n 2 /etc/nginx/nginx.conf)
[ "$head" = "load_module modules/ndk_http_module.so;
load_module modules/ngx_http_mruby_module.so;" ] ||
    fail "the first lines of /etc/nginx/nginx.conf are not the two load_module lines: $head"
docker run --rm --entrypoint nginx "$image" -t || fail "nginx -t"

# 3. Answers.
conf=$(mktemp)
name="ngx-mruby-check-$$"
trap 'rm -f "$conf"; docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
cat > "$conf" <<'EOF'
server {
    listen 8080;
    location = /version {
        mruby_content_handler_code 'Nginx.rputs Nginx.module_version';
    }
    location = /set {
        mruby_set_code $ngx_mruby_check '"set:" + Nginx.module_version';
        return 200 $ngx_mruby_check;
    }
}
EOF
docker create --name "$name" -p 127.0.0.1::8080 "$image" >/dev/null
docker cp "$conf" "$name:/etc/nginx/conf.d/ngx_mruby_check.conf"
docker start "$name" >/dev/null
port=$(docker port "$name" 8080/tcp | head -n 1 | sed 's/.*://')
[ -n "$port" ] || fail "docker gave no port for 8080"

# get PATH: the body of http://127.0.0.1:$port/PATH, after nginx listens
# (up to 30 seconds).
get() {
    i=0
    while [ "$i" -lt 60 ]; do
        if body=$(curl -fsS --max-time 5 "http://127.0.0.1:$port$1" 2>/dev/null); then
            printf '%s' "$body"
            return 0
        fi
        i=$((i + 1))
        sleep 0.5
    done
    docker logs "$name" >&2 || true
    fail "no answer from $1"
}
got=$(get /version)
[ "$got" = "$want" ] || fail "Nginx.module_version is '$got', not '$want'"
echo "mruby_content_handler_code: $got"
got=$(get /set)
[ "$got" = "set:$want" ] || fail "mruby_set_code gave '$got', not 'set:$want'"
echo "mruby_set_code: $got"
if docker logs "$name" 2>&1 | grep -E '\[(emerg|alert|crit)\]'; then
    fail "nginx logged the errors above"
fi

# 4. The list of the bundled sources, which the SBOM of the image is made
# from, and their licenses.
doc=/usr/share/doc/ngx_mruby
list=$(docker run --rm --entrypoint cat "$image" "$doc/bundled_sources.json") ||
    fail "the image has no $doc/bundled_sources.json"
unlisted=
for repo in mruby/mruby ruby/prism WojciechMula/sse4-strstr vision5/ngx_devel_kit \
    mattn/mruby-json kgabis/parson mattn/mruby-onig-regexp mrbgems/Onigmo \
    ksss/mruby-stringio matsumotory/mruby-userdata matsumotory/mruby-uname \
    matsumotory/mruby-mutex matsumotory/mruby-pointer matsumotory/mruby-redis \
    redis/hiredis; do
    case "$list" in
        *"\"repository\": \"https://github.com/$repo\""*) ;;
        *) unlisted="$unlisted $repo" ;;
    esac
done
[ -z "$unlisted" ] || fail "the modules contain sources that bundled_sources.json does not list:$unlisted"
licenses=$(printf '%s\n' "$list" | sed -n 's/^ *"license_file": "\(.*\)",\{0,1\}$/\1/p')
[ -n "$licenses" ] || fail "bundled_sources.json names no license file"
missing=$(printf '%s\n' "$licenses" | docker run --rm -i --entrypoint sh "$image" -c \
    'while read -r f; do [ -s "$0/licenses/$f" ] || echo "$f"; done' "$doc")
[ -z "$missing" ] || fail "the image lacks license files that bundled_sources.json names: $missing"
echo "bundled_sources.json: $(printf '%s\n' "$list" | grep -c '"path"') sources, with their licenses"
echo "check_image.sh: $image: ok"
