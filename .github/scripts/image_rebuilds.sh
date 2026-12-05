#!/usr/bin/env bash
#
# Decides which images of the newest 3.x release to build again on a new
# base image, and with --dispatch starts those builds. The workflow
# .github/workflows/image-rebuilds.yml runs it every day; it also runs on a
# machine (bash 3.2 or newer, curl, jq and gh):
#
#   bash .github/scripts/image_rebuilds.sh              # print what it would start
#   bash .github/scripts/image_rebuilds.sh --tag TAG    # the same, for TAG instead of the newest 3.x tag
#   bash .github/scripts/image_rebuilds.sh --dispatch   # start the builds and wait for them
#
# The images of a 3.x release are built by .github/workflows/images.yml of
# its tag ("The tarball and the images of a 3.x release" in
# docs/releases/README.md on next). Each image carries the label
# org.opencontainers.image.base.digest, the digest of the manifest list of
# the official nginx image that it was built on. For each nginx line
# (mainline, stable) and each base (debian, alpine), the script reads the
# nginx version of nginx:<line> and the digest of nginx:<version>[-alpine]
# from Docker Hub, as images.yml does, and the label of both architectures
# of ghcr.io/matsumotory/ngx_mruby:<release>-nginx<version>[-alpine]. A cell
# is built again when the image is missing (a new nginx patch) or a label
# differs from the digest (the official image was rebuilt for its base).
#
# It starts nothing when:
# - no 3.x tag exists, or the newest has no .github/workflows/images.yml
#   (the releases before the images, up to v3.0.0-alpha.5);
# - a run of images.yml on that tag has not finished (the run that the push
#   of the tag starts, or an earlier rebuild);
# - every image is built on the current base.
# It fails when a registry or the GitHub API does not answer as expected, so
# that a failed read never counts as a missing image or a changed base.
#
# --dispatch runs `gh workflow run images.yml --ref <tag> -f lines=... -f
# libcs=... -f publish=true`, one run at a time (the lines that need the
# same bases share a run), waits for each run and fails when one does not
# pass. When RUNNER_TEMP is set, the ids of the runs are appended to
# $RUNNER_TEMP/dispatched-runs, so that the workflow can cancel them.
#
# The environment: REPO (default matsumotory/ngx_mruby); GH_TOKEN or the
# login of gh for the GitHub API; GHCR_TOKEN, a token that can read the
# package (the GITHUB_TOKEN with packages: read in the workflow), and
# GHCR_USER, its user. Without GHCR_TOKEN the read of GHCR is anonymous,
# which works only once the package is public. IMAGE_REPO (default
# matsumotory/ngx_mruby) reads another public repository on GHCR instead,
# to try the reads in a dry run.

set -euo pipefail

REPO=${REPO:-matsumotory/ngx_mruby}
# Another public repository on GHCR, only to try the reads of a dry run.
IMAGE_REPO=${IMAGE_REPO:-matsumotory/ngx_mruby}
LABEL=org.opencontainers.image.base.digest
INDEX_TYPES='application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json'
MANIFEST_TYPES='application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'

usage() {
    echo "usage: bash .github/scripts/image_rebuilds.sh [--dispatch | --tag TAG]" >&2
    exit 2
}

dispatch=false
tag=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --dispatch) dispatch=true; shift ;;
        --tag)
            [ "$#" -ge 2 ] || usage
            tag=$2
            shift 2 ;;
        *) usage ;;
    esac
done
if [ "$dispatch" = true ] && { [ -n "$tag" ] || [ "$IMAGE_REPO" != matsumotory/ngx_mruby ]; }; then
    echo "image_rebuilds: --tag and IMAGE_REPO are for a dry run; --dispatch takes the newest 3.x tag and the images of ngx_mruby" >&2
    usage
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() {
    echo "image_rebuilds: $*" >&2
    exit 1
}

# status URL TOKEN ACCEPT: the HTTP status of a GET (redirects followed),
# with the body in $work/body and the headers in $work/headers.
status() {
    local url=$1 token=$2 accept=$3
    if [ -n "$token" ]; then
        curl -sS -L -o "$work/body" -D "$work/headers" -w '%{http_code}' \
            -H "Authorization: Bearer ${token}" -H "Accept: ${accept}" "$url" || fail "GET $url failed"
    else
        curl -sS -L -o "$work/body" -D "$work/headers" -w '%{http_code}' \
            -H "Accept: ${accept}" "$url" || fail "GET $url failed"
    fi
}

# get URL TOKEN ACCEPT: the body of a GET to stdout. A status other than 200
# fails.
get() {
    local code
    code=$(status "$@")
    [ "$code" = 200 ] || fail "GET $1: HTTP $code: $(head -c 300 "$work/body")"
    cat "$work/body"
}

# The Docker-Content-Digest of the last response (of the last redirect).
header_digest() {
    tr -d '\r' < "$work/headers" | awk 'tolower($1) == "docker-content-digest:" { d = $2 } END { print d }'
}

# --- The tag ---------------------------------------------------------------

# The newest 3.x tag by its version: a pre-release (alpha, beta, rc) comes
# before the release of the same version.
newest_3x_tag() {
    gh api "repos/${REPO}/git/matching-refs/tags/v3." --paginate --jq '.[].ref' |
        sed 's|^refs/tags/||' |
        { grep -E '^v3\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$' || true; } |
        awk '{
            v = substr($0, 2); pre = "release"; n = 0
            i = index(v, "-")
            if (i > 0) { split(substr(v, i + 1), p, "."); pre = p[1]; n = p[2]; v = substr(v, 1, i - 1) }
            split(v, x, ".")
            rank = (pre == "alpha") ? 1 : (pre == "beta") ? 2 : (pre == "rc") ? 3 : 4
            printf "%d %d %d %d %d %s\n", x[1], x[2], x[3], rank, n, $0
        }' |
        sort -k1,1n -k2,2n -k3,3n -k4,4n -k5,5n | tail -n 1 | cut -d ' ' -f 6
}

if [ -z "$tag" ]; then
    tag=$(newest_3x_tag)
    if [ -z "$tag" ]; then
        echo "no 3.x tag: nothing to build"
        exit 0
    fi
    echo "the newest 3.x tag: ${tag}"
    if ! gh api "repos/${REPO}/contents/.github/workflows/images.yml?ref=${tag}" --jq .sha > /dev/null 2> "$work/err"; then
        if grep -q 'HTTP 404' "$work/err"; then
            echo "${tag} has no .github/workflows/images.yml: nothing to build"
            exit 0
        fi
        cat "$work/err" >&2
        fail "the read of .github/workflows/images.yml at ${tag} failed"
    fi
    open=$(gh run list -R "$REPO" --workflow images.yml --branch "$tag" --limit 20 --json status \
        --jq '[.[] | select(.status != "completed")] | length')
    if [ "$open" != 0 ]; then
        echo "${open} run(s) of images.yml on ${tag} have not finished: nothing to build today"
        exit 0
    fi
else
    echo "the tag of --tag: ${tag}"
fi
version=${tag#v}

# --- Docker Hub: the base images ------------------------------------------

hub_token=$(get "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/nginx:pull" "" \
    application/json | jq -r '.token // empty')
[ -n "$hub_token" ] || fail "no token from auth.docker.io"
hub=https://registry-1.docker.io/v2/library/nginx

# The NGINX_VERSION of the linux/amd64 image of nginx:<line>, as images.yml
# reads it.
nginx_version() {
    local line=$1 manifest config
    manifest=$(get "$hub/manifests/${line}" "$hub_token" "$INDEX_TYPES" |
        jq -r '[.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64")][0].digest // empty')
    [ -n "$manifest" ] || fail "nginx:${line} has no linux/amd64 image"
    config=$(get "$hub/manifests/${manifest}" "$hub_token" "$MANIFEST_TYPES" | jq -r .config.digest)
    get "$hub/blobs/${config}" "$hub_token" '*/*' |
        jq -r '[.config.Env[] | select(startswith("NGINX_VERSION=")) | sub("NGINX_VERSION="; "")][0] // empty'
}

# The digest of the manifest list of nginx:<tag>, which images.yml writes
# into the label.
hub_digest() {
    local d
    get "$hub/manifests/$1" "$hub_token" "$INDEX_TYPES" > /dev/null
    d=$(header_digest)
    [ -n "$d" ] || fail "no digest for nginx:$1"
    echo "$d"
}

# --- GHCR: the labels of the images of the release ------------------------

if [ -n "${GHCR_TOKEN:-}" ]; then
    code=$(curl -sS -o "$work/token" -w '%{http_code}' -u "${GHCR_USER:-x}:${GHCR_TOKEN}" \
        "https://ghcr.io/token?service=ghcr.io&scope=repository:${IMAGE_REPO}:pull") || fail "the token request to ghcr.io failed"
else
    code=$(curl -sS -o "$work/token" -w '%{http_code}' \
        "https://ghcr.io/token?service=ghcr.io&scope=repository:${IMAGE_REPO}:pull") || fail "the token request to ghcr.io failed"
fi
ghcr_token=$(jq -r '.token // empty' "$work/token" 2> /dev/null || true)
if [ "$code" != 200 ] || [ -z "$ghcr_token" ]; then
    fail "ghcr.io gave no token to read ${IMAGE_REPO} (HTTP ${code}: $(head -c 200 "$work/token")): the package is private and GHCR_TOKEN is not set, or the package does not exist"
fi
ghcr=https://ghcr.io/v2/${IMAGE_REPO}

# The labels of the linux/amd64 and linux/arm64 images of
# ghcr.io/matsumotory/ngx_mruby:<tag>, one line "<arch> <label>" each
# ("none" for an image or a label that is not there), or "missing" when the
# tag does not exist.
ghcr_labels() {
    local ref=$1 code arch manifest config
    code=$(status "$ghcr/manifests/${ref}" "$ghcr_token" "$INDEX_TYPES")
    if [ "$code" = 404 ]; then
        echo missing
        return
    fi
    [ "$code" = 200 ] || fail "GET $ghcr/manifests/${ref}: HTTP ${code}: $(head -c 300 "$work/body")"
    cp "$work/body" "$work/index"
    for arch in amd64 arm64; do
        manifest=$(jq -r --arg a "$arch" \
            '[.manifests[]? | select(.platform.os == "linux" and .platform.architecture == $a)][0].digest // empty' "$work/index")
        if [ -z "$manifest" ]; then
            echo "$arch none"
            continue
        fi
        config=$(get "$ghcr/manifests/${manifest}" "$ghcr_token" "$MANIFEST_TYPES" | jq -r .config.digest)
        echo "$arch $(get "$ghcr/blobs/${config}" "$ghcr_token" '*/*' | jq -r --arg l "$LABEL" '.config.Labels[$l] // "none"')"
    done
}

# --- The comparison ---------------------------------------------------------

# For each line, the bases whose cells are built again: "debian alpine",
# "debian", "alpine" or "".
rebuild_mainline=
rebuild_stable=
for line in mainline stable; do
    nginx=$(nginx_version "$line")
    case "$nginx" in
        [0-9]*.[0-9]*.[0-9]*) ;;
        *) fail "no NGINX_VERSION in nginx:${line}" ;;
    esac
    libcs=
    for libc in debian alpine; do
        suffix=
        [ "$libc" = alpine ] && suffix=-alpine
        base=$(hub_digest "${nginx}${suffix}")
        image="${version}-nginx${nginx}${suffix}"
        labels=$(ghcr_labels "$image")
        if [ "$labels" = missing ]; then
            why="ghcr.io/${IMAGE_REPO}:${image} does not exist"
        elif [ -n "$(echo "$labels" | awk -v b="$base" '$2 != b')" ]; then
            why="the base of ghcr.io/${IMAGE_REPO}:${image} differs: $(echo "$labels" | tr '\n' ' ' | sed 's/ $//')"
        else
            echo "${line} ${libc}: ghcr.io/${IMAGE_REPO}:${image} is built on nginx:${nginx}${suffix}@${base}"
            continue
        fi
        echo "${line} ${libc}: build again on nginx:${nginx}${suffix}@${base}: ${why}"
        libcs="${libcs:+${libcs} }${libc}"
    done
    if [ "$line" = mainline ]; then
        rebuild_mainline=$libcs
    else
        rebuild_stable=$libcs
    fi
done

# The runs, "<lines>|<libcs>": one when both lines need the same bases,
# else one per line that needs any.
runs=
if [ -n "$rebuild_mainline" ] && [ "$rebuild_mainline" = "$rebuild_stable" ]; then
    runs="mainline stable|${rebuild_mainline}"
else
    [ -z "$rebuild_mainline" ] || runs="mainline|${rebuild_mainline}"
    [ -z "$rebuild_stable" ] || runs="${runs:+${runs}
}stable|${rebuild_stable}"
fi
if [ -z "$runs" ]; then
    echo "every image of ${tag} is built on the current base: nothing to build"
    exit 0
fi

while IFS= read -r run; do
    echo "to start: gh workflow run images.yml --repo ${REPO} --ref ${tag} -f lines='${run%%|*}' -f libcs='${run#*|}' -f publish=true"
done <<EOF
$runs
EOF
if [ "$dispatch" = false ]; then
    echo "a dry run: nothing started (--dispatch starts the runs above)"
    exit 0
fi

# --- The dispatch -----------------------------------------------------------

# One run at a time: images.yml lets a second run of the same tag wait, but
# a third would cancel the waiting one.
while IFS= read -r run; do
    lines=${run%%|*}
    libcs=${run#*|}
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    out=$(gh workflow run images.yml --repo "$REPO" --ref "$tag" \
        -f "lines=${lines}" -f "libcs=${libcs}" -f publish=true)
    echo "$out"
    # gh workflow run prints the URL of the run it started; with an older gh
    # the run is the newest manual run on the tag since the dispatch.
    id=
    if [[ "$out" =~ /actions/runs/([0-9]+) ]]; then
        id=${BASH_REMATCH[1]}
    fi
    for _ in $(seq 1 30); do
        [ -z "$id" ] || break
        sleep 10
        id=$(gh run list -R "$REPO" --workflow images.yml --branch "$tag" --event workflow_dispatch \
            --created ">=${since}" --limit 1 --json databaseId --jq '.[0].databaseId // empty')
    done
    [ -n "$id" ] || fail "no run of images.yml on ${tag} appeared within 300 seconds of the dispatch"
    if [ -n "${RUNNER_TEMP:-}" ]; then
        echo "$id" >> "${RUNNER_TEMP}/dispatched-runs"
    fi
    url="https://github.com/${REPO}/actions/runs/${id}"
    echo "the run of images.yml on ${tag} for the lines '${lines}' and the libcs '${libcs}': ${url}"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        echo "images.yml on \`${tag}\`, lines \`${lines}\`, libcs \`${libcs}\`: ${url}" >> "$GITHUB_STEP_SUMMARY"
    fi
    # gh run watch ends when the run ends, or earlier when a call of the API
    # fails; the result is read afterwards, with retries, as in
    # nginx-tests-nightly.yml.
    gh run watch "$id" -R "$REPO" --interval 60 > /dev/null < /dev/null ||
        echo "gh run watch exited with $?; reading the result of the run"
    result=
    for _ in $(seq 1 60); do
        state=$(gh run view "$id" -R "$REPO" --json status,conclusion \
            --jq '"\(.status) \(.conclusion)"' 2> /dev/null < /dev/null) || state=
        case "$state" in
            "completed "*) result=${state#completed }; break ;;
        esac
        sleep 60
    done
    [ "$result" = success ] || fail "the run of images.yml on ${tag} did not pass (result: '${result:-unknown after 60 minutes}'): ${url}"
    echo "the run of images.yml on ${tag} passed: ${url}"
done <<EOF
$runs
EOF
