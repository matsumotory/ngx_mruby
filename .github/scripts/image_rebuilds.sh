#!/usr/bin/env bash
#
# Decides which images of the 3.x releases to build again on a new base
# image, and with --dispatch starts those builds. The workflow
# .github/workflows/image-rebuilds.yml runs it every day; it also runs on a
# machine (bash 3.2 or newer, curl, jq and gh):
#
#   bash .github/scripts/image_rebuilds.sh              # print what it would start
#   bash .github/scripts/image_rebuilds.sh --tag TAG    # the comparison alone, for TAG
#   bash .github/scripts/image_rebuilds.sh --dispatch   # start the builds and wait for them
#
# The images of a v3 release are built by .github/workflows/images.yml of
# its tag ("The tarball and the images of a v3 release" in
# docs/releases/README.md on next). Each image carries the label
# org.opencontainers.image.base.digest, the digest of the manifest list of
# the official nginx image that it was built on.
#
# The tags it keeps up to date, among the 3.x tags that have
# .github/workflows/images.yml: the newest, and the newest without a
# pre-release part, whose images also carry the tags that move (mainline,
# latest, stable and their -alpine forms). Before 3.0.0 both are the newest
# pre-release; once a pre-release follows a release, they are two tags.
#
# For each nginx line (mainline, stable) and each base (debian, alpine), it
# reads the nginx version of nginx:<line> and the digest of
# nginx:<version>[-alpine] from Docker Hub, as images.yml does, and for each
# of those tags the label of both architectures of
# ghcr.io/matsumotory/ngx_mruby:<release>-nginx<version>[-alpine]. A cell is
# built again when the image is missing (a new nginx patch) or a label
# differs from the digest (the official image was rebuilt for its base). A
# cell of the newest tag without a pre-release part is also built again when
# a tag that moves is missing or names another image than that cell's: the
# run moves the tags to its images.
#
# It starts nothing when:
# - no 3.x tag has .github/workflows/images.yml (the releases up to
#   v3.0.0-alpha.5 came before the images);
# - for a tag, the newest run of images.yml on it has not finished (the run
#   that the push of the tag starts, or an earlier rebuild): that tag waits
#   for the next day;
# - every image is built on the current base, and every tag that moves names
#   the image of its cell.
# It fails, and starts nothing, when the newest run of images.yml on one of
# the tags failed, was cancelled or timed out: such a run may have moved the
# tags to new images before it attested them, so that the labels are
# already new and the next comparison would find nothing to do. The run is
# finished by running its failed jobs again (gh run rerun <id> --failed),
# whose URL the error names; until then every daily run fails.
# It also fails when a registry or the GitHub API does not answer as
# expected, or answers something that is not a digest, so that a failed
# read never counts as a missing image or a changed base. Every read in a
# command substitution is checked by its status: bash does not apply set -e
# inside one.
#
# --dispatch runs `gh workflow run images.yml --ref <tag> -f lines=... -f
# libcs=... -f publish=true`, one run per tag with the lines and the bases
# of its cells to build (a cell of those lines and bases whose base did not
# change is built again too, on the same base), one run at a time; it waits
# for each run and fails when one does not pass. When RUNNER_TEMP is set, the ids of the runs are appended
# to $RUNNER_TEMP/dispatched-runs, so that the workflow can cancel them.
#
# The environment: REPO (default matsumotory/ngx_mruby); GH_TOKEN or the
# login of gh for the GitHub API; GHCR_TOKEN, a token that can read the
# package (the GITHUB_TOKEN with packages: read in the workflow), and
# GHCR_USER, its user. Without GHCR_TOKEN the read of GHCR is anonymous,
# which works only once the package is public. IMAGE_REPO (default
# matsumotory/ngx_mruby) reads another public repository on GHCR instead,
# to try the reads in a dry run. --tag compares the bases of the images of
# TAG and nothing else: it reads neither the other tags, the tags that move
# among them, nor the runs of images.yml.

set -euo pipefail

REPO=${REPO:-matsumotory/ngx_mruby}
IMAGE_REPO=${IMAGE_REPO:-matsumotory/ngx_mruby}
LABEL=org.opencontainers.image.base.digest
INDEX_TYPES='application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json'
MANIFEST_TYPES='application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'

usage() {
    echo "usage: bash .github/scripts/image_rebuilds.sh [--dispatch | --tag TAG]" >&2
    exit 2
}

dispatch=false
only_tag=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --dispatch) dispatch=true; shift ;;
        --tag)
            [ "$#" -ge 2 ] || usage
            only_tag=$2
            shift 2 ;;
        *) usage ;;
    esac
done
if [ "$dispatch" = true ] && { [ -n "$only_tag" ] || [ "$IMAGE_REPO" != matsumotory/ngx_mruby ]; }; then
    echo "image_rebuilds: --tag and IMAGE_REPO are for a dry run; --dispatch takes the tags above and the images of ngx_mruby" >&2
    usage
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# fail prints its message and ends the shell it runs in. In a command
# substitution that is only the subshell: the caller checks the status
# (x=$(...) || exit 1).
fail() {
    echo "image_rebuilds: $*" >&2
    exit 1
}

is_digest() {
    [[ $1 =~ ^sha256:[0-9a-f]{64}$ ]]
}

# status METHOD URL TOKEN ACCEPT: the HTTP status of a GET or a HEAD
# (redirects followed), with the body in $work/body and the headers in
# $work/headers.
status() {
    local method=$1 url=$2 token=$3 accept=$4
    local opts=(-sS -L -o "$work/body" -D "$work/headers" -w '%{http_code}' -H "Accept: ${accept}")
    [ "$method" = GET ] || opts+=(-I)
    [ -z "$token" ] || opts+=(-H "Authorization: Bearer ${token}")
    curl "${opts[@]}" "$url" || fail "$method $url failed"
}

# get URL TOKEN ACCEPT: the body of a GET to stdout. A status other than 200
# fails.
get() {
    local code
    code=$(status GET "$@") || exit 1
    [ "$code" = 200 ] || fail "GET $1: HTTP $code: $(head -c 300 "$work/body")"
    cat "$work/body"
}

# list_digest URL TOKEN: the digest of the manifest list that a tag names,
# or "missing" when the tag does not exist. A HEAD, which Docker Hub does
# not count as a pull.
list_digest() {
    local code d
    code=$(status HEAD "$1" "$2" "$INDEX_TYPES") || exit 1
    if [ "$code" = 404 ]; then
        echo missing
        return 0
    fi
    [ "$code" = 200 ] || fail "HEAD $1: HTTP $code"
    d=$(tr -d '\r' < "$work/headers" | awk 'tolower($1) == "docker-content-digest:" { d = $2 } END { print d }') || exit 1
    is_digest "$d" || fail "no digest at $1 (read '${d}')"
    echo "$d"
}

# --- The tags ----------------------------------------------------------------

# The 3.x tags, newest first: a pre-release (alpha, beta, rc) comes before
# the release of the same version.
sorted_3x_tags() {
    local refs
    refs=$(gh api "repos/${REPO}/git/matching-refs/tags/v3." --paginate --jq '.[].ref') ||
        fail "the read of the 3.x tags failed"
    printf '%s\n' "$refs" |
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
        sort -k1,1nr -k2,2nr -k3,3nr -k4,4nr -k5,5nr | cut -d ' ' -f 6
}

# has_images TAG: 0 when TAG has .github/workflows/images.yml, 1 when it
# has not; any other answer of the API fails.
has_images() {
    if gh api "repos/${REPO}/contents/.github/workflows/images.yml?ref=$1" --jq .sha > /dev/null 2> "$work/err" < /dev/null; then
        return 0
    fi
    if grep -q 'HTTP 404' "$work/err"; then
        return 1
    fi
    cat "$work/err" >&2
    fail "the read of .github/workflows/images.yml at $1 failed"
}

newest_release=
if [ -n "$only_tag" ]; then
    echo "the tag of --tag: ${only_tag}"
    targets=$only_tag
else
    tags=$(sorted_3x_tags) || exit 1
    newest=
    while IFS= read -r t; do
        [ -n "$t" ] || continue
        if has_images "$t"; then
            [ -n "$newest" ] || newest=$t
            case "$t" in *-*) ;; *) newest_release=$t ;; esac
        fi
        # Older tags are not needed once both are known; without a
        # release, every tag is read.
        [ -z "$newest_release" ] || break
    done <<EOF
$tags
EOF
    if [ -z "$newest" ]; then
        echo "no 3.x tag has .github/workflows/images.yml: nothing to build (the newest 3.x tag: $(printf '%s\n' "$tags" | head -n 1))"
        exit 0
    fi
    echo "the newest 3.x tag with images.yml: ${newest}; the newest without a pre-release part: ${newest_release:-none}"
    targets=$newest
    if [ -n "$newest_release" ] && [ "$newest_release" != "$newest" ]; then
        targets="${newest}
${newest_release}"
    fi

    # The newest run of images.yml on each tag.
    ready=
    failed=false
    while IFS= read -r t; do
        last=$(gh run list -R "$REPO" --workflow images.yml --branch "$t" --limit 1 \
            --json databaseId,status,conclusion,url --jq '.[0] // empty | "\(.status) \(.conclusion) \(.url)"' < /dev/null) ||
            fail "the read of the runs of images.yml on ${t} failed"
        state=${last%% *}
        rest=${last#* }
        conclusion=${rest%% *}
        url=${rest#* }
        if [ -z "$last" ]; then
            echo "${t}: no run of images.yml yet"
        elif [ "$state" != completed ]; then
            echo "${t}: the run ${url} of images.yml has not finished (${state}): nothing for ${t} today"
            continue
        else
            case "$conclusion" in
                failure | cancelled | timed_out | startup_failure)
                    echo "::error title=image-rebuilds::the newest run of images.yml on ${t} ended with ${conclusion}: ${url}. Run its failed jobs again (gh run rerun <id> --failed) or start images.yml on ${t} again; until a run on ${t} passes, this job fails and starts nothing."
                    failed=true
                    continue ;;
            esac
            echo "${t}: the newest run of images.yml ended with ${conclusion}: ${url}"
        fi
        ready="${ready:+${ready}
}${t}"
    done <<EOF
$targets
EOF
    [ "$failed" = false ] || fail "a run of images.yml failed: nothing is started"
    if [ -z "$ready" ]; then
        echo "nothing to build today"
        exit 0
    fi
    targets=$ready
fi

# --- Docker Hub: the base images ----------------------------------------------

hub_token=$(get "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/nginx:pull" "" \
    application/json | jq -r '.token // empty') || exit 1
[ -n "$hub_token" ] || fail "no token from auth.docker.io"
hub=https://registry-1.docker.io/v2/library/nginx

# The NGINX_VERSION of the linux/amd64 image of nginx:<line>, as images.yml
# reads it.
nginx_version() {
    local line=$1 manifest config version
    manifest=$(get "$hub/manifests/${line}" "$hub_token" "$INDEX_TYPES" |
        jq -r '[.manifests[]? | select(.platform.os == "linux" and .platform.architecture == "amd64")][0].digest // empty') || exit 1
    is_digest "$manifest" || fail "nginx:${line} has no linux/amd64 image (read '${manifest}')"
    config=$(get "$hub/manifests/${manifest}" "$hub_token" "$MANIFEST_TYPES" | jq -r '.config.digest // empty') || exit 1
    is_digest "$config" || fail "no config digest in the linux/amd64 image of nginx:${line} (read '${config}')"
    version=$(get "$hub/blobs/${config}" "$hub_token" '*/*' |
        jq -r '[.config.Env[]? | select(startswith("NGINX_VERSION=")) | sub("NGINX_VERSION="; "")][0] // empty') || exit 1
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "no NGINX_VERSION in nginx:${line} (read '${version}')"
    echo "$version"
}

# One line per cell: "<line> <libc> <nginx version> <digest of the base>",
# the digest that images.yml writes into the label.
: > "$work/bases"
for line in mainline stable; do
    nginx=$(nginx_version "$line") || exit 1
    for libc in debian alpine; do
        suffix=
        [ "$libc" = alpine ] && suffix=-alpine
        base=$(list_digest "$hub/manifests/${nginx}${suffix}" "$hub_token") || exit 1
        [ "$base" != missing ] || fail "nginx:${nginx}${suffix} does not exist"
        echo "${line} ${libc} ${nginx} ${base}" >> "$work/bases"
    done
done

# --- GHCR: the labels of the images ----------------------------------------------

token_opts=(-sS -o "$work/token" -w '%{http_code}')
[ -z "${GHCR_TOKEN:-}" ] || token_opts+=(-u "${GHCR_USER:-x}:${GHCR_TOKEN}")
code=$(curl "${token_opts[@]}" "https://ghcr.io/token?service=ghcr.io&scope=repository:${IMAGE_REPO}:pull") ||
    fail "the token request to ghcr.io failed"
ghcr_token=$(jq -r '.token // empty' "$work/token" 2> /dev/null) || ghcr_token=
if [ "$code" != 200 ] || [ -z "$ghcr_token" ]; then
    fail "ghcr.io gave no token to read ${IMAGE_REPO} (HTTP ${code}: $(head -c 200 "$work/token")): the package is private and GHCR_TOKEN is not set, or the package does not exist"
fi
ghcr=https://ghcr.io/v2/${IMAGE_REPO}

# The labels of the linux/amd64 and linux/arm64 images of
# ghcr.io/matsumotory/ngx_mruby:<tag>, one line "<arch> <label>" each
# ("none" for an image or a label that is not there), or "missing" when the
# tag does not exist. A label that is not a digest fails.
ghcr_labels() {
    local ref=$1 code arch manifest config label
    code=$(status GET "$ghcr/manifests/${ref}" "$ghcr_token" "$INDEX_TYPES") || exit 1
    if [ "$code" = 404 ]; then
        echo missing
        return 0
    fi
    [ "$code" = 200 ] || fail "GET $ghcr/manifests/${ref}: HTTP ${code}: $(head -c 300 "$work/body")"
    cp "$work/body" "$work/index"
    for arch in amd64 arm64; do
        manifest=$(jq -r --arg a "$arch" \
            '[.manifests[]? | select(.platform.os == "linux" and .platform.architecture == $a)][0].digest // empty' \
            "$work/index") || fail "the index of ${ref} is not JSON"
        if [ -z "$manifest" ]; then
            echo "$arch none"
            continue
        fi
        is_digest "$manifest" || fail "the ${arch} image of ${ref} has no digest (read '${manifest}')"
        config=$(get "$ghcr/manifests/${manifest}" "$ghcr_token" "$MANIFEST_TYPES" | jq -r '.config.digest // empty') || exit 1
        is_digest "$config" || fail "no config digest in the ${arch} image of ${ref} (read '${config}')"
        label=$(get "$ghcr/blobs/${config}" "$ghcr_token" '*/*' | jq -r --arg l "$LABEL" '.config.Labels[$l] // "none"') || exit 1
        [ "$label" = none ] || is_digest "$label" || fail "the label ${LABEL} of the ${arch} image of ${ref} is not a digest (read '${label}')"
        echo "$arch $label"
    done
}

# The tags that move of a line and a base, as the job manifest of images.yml
# names them.
moving_tags() {
    case "$1-$2" in
        mainline-debian) echo mainline latest ;;
        mainline-alpine) echo mainline-alpine alpine ;;
        stable-debian) echo stable ;;
        stable-alpine) echo stable-alpine ;;
    esac
}

# --- The comparison ---------------------------------------------------------------

# The runs, one per tag that has a cell to build: "<tag>|<lines>|<libcs>",
# the lines and the bases of those cells. images.yml builds every line with
# every base of its inputs, so one run per tag at most, and at most two runs
# in all, keeps the wait of the job below its timeout.
runs=
while IFS= read -r tag; do
    version=${tag#v}
    need_lines=
    need_libcs=
    while read -r line libc nginx base; do
        suffix=
        [ "$libc" = alpine ] && suffix=-alpine
        image="${version}-nginx${nginx}${suffix}"
        labels=$(ghcr_labels "$image") || exit 1
        why=
        if [ "$labels" = missing ]; then
            why="ghcr.io/${IMAGE_REPO}:${image} does not exist"
        elif [ -n "$(printf '%s\n' "$labels" | awk -v b="$base" '$2 != b')" ]; then
            why="the base of ghcr.io/${IMAGE_REPO}:${image} differs: $(printf '%s\n' "$labels" | tr '\n' ' ' | sed 's/ $//')"
        elif [ "$tag" = "$newest_release" ]; then
            list=$(list_digest "$ghcr/manifests/${image}" "$ghcr_token") || exit 1
            for name in $(moving_tags "$line" "$libc"); do
                named=$(list_digest "$ghcr/manifests/${name}" "$ghcr_token") || exit 1
                [ "$named" = "$list" ] || why="ghcr.io/${IMAGE_REPO}:${name} is not that image (${image} is ${list}, ${name} is ${named})"
            done
        fi
        if [ -z "$why" ]; then
            echo "${tag} ${line} ${libc}: ghcr.io/${IMAGE_REPO}:${image} is built on nginx:${nginx}${suffix}@${base}"
            continue
        fi
        echo "${tag} ${line} ${libc}: build again on nginx:${nginx}${suffix}@${base}: ${why}"
        case " ${need_lines} " in *" ${line} "*) ;; *) need_lines="${need_lines:+${need_lines} }${line}" ;; esac
        case " ${need_libcs} " in *" ${libc} "*) ;; *) need_libcs="${need_libcs:+${need_libcs} }${libc}" ;; esac
    done < "$work/bases"
    [ -z "$need_lines" ] || runs="${runs:+${runs}
}${tag}|${need_lines}|${need_libcs}"
done <<EOF
$targets
EOF
if [ -z "$runs" ]; then
    echo "every image and every tag that moves is up to date: nothing to build"
    exit 0
fi

while IFS='|' read -r tag lines libcs; do
    echo "to start: gh workflow run images.yml --repo ${REPO} --ref ${tag} -f lines='${lines}' -f libcs='${libcs}' -f publish=true"
done <<EOF
$runs
EOF
if [ "$dispatch" = false ]; then
    echo "a dry run: nothing started (--dispatch starts the runs above)"
    exit 0
fi

# --- The dispatch -------------------------------------------------------------------

# One run at a time, so that the job waits for at most two runs, one after
# the other.
while IFS='|' read -r tag lines libcs; do
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    out=$(gh workflow run images.yml --repo "$REPO" --ref "$tag" \
        -f "lines=${lines}" -f "libcs=${libcs}" -f publish=true < /dev/null) ||
        fail "the dispatch of images.yml on ${tag} failed"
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
            --created ">=${since}" --limit 1 --json databaseId --jq '.[0].databaseId // empty' < /dev/null) || id=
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
    if [ "$result" != success ]; then
        echo "::error title=image-rebuilds::the run of images.yml on ${tag} did not pass (result: '${result:-unknown after 60 minutes}'): ${url}. Run its failed jobs again (gh run rerun ${id} --failed); until a run on ${tag} passes, the daily run fails and starts nothing."
        exit 1
    fi
    echo "the run of images.yml on ${tag} passed: ${url}"
done <<EOF
$runs
EOF
