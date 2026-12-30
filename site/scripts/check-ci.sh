#!/bin/sh
#
# The checks of the site that a pull request runs locally before it is
# marked ready ("Site CI" in docs/test/README.md). Pull requests do not run
# site.yml, because CI does not repeat the checks that run locally
# ("Decisions" of docs/HANDOFF.md, 2026-11-02). This script runs the checks of the build job of
# site.yml, and every browser check, which no CI job runs, on every page.
#
#   npm run check:ci        # in site/: everything below
#   npm run check:browser   # in site/: the browser checks only, on the
#                           # dist/ of an earlier build (with dist/v2/)
#   npm run check:home      # in site/: for a pull request that changes only
#                           # what the home pages alone use: every check that
#                           # needs no browser, and the browser checks of the
#                           # home pages. It stops when another file differs
#                           # from origin/next.
#
# The 2.x pages under /v2/ are built from a work tree of master:
# NGX_MRUBY_V2_TREE names one. Without it, the script makes a clone of
# origin/master of this repository in site/generated/v2-tree (ignored by
# git; run git fetch origin master first), as site.yml checks out master.
# The Ruby blocks of the pages are compiled with the mrbc of the bundled
# mruby: MRBC names it, or mruby/build/host/bin/mrbc of this checkout is
# used when it exists; without either, that check is skipped and the
# script says so at the end. The browser checks need Chromium and WebKit
# for the playwright of package-lock.json (npx playwright install chromium
# webkit). Japanese text is measured in the served Noto Sans JP
# (--ja-face noto), as CI on Linux renders it.
#
# The fresh-clone build and the build with network access blocked stay in
# the run of site.yml on the push to next. Run them locally
# (sh scripts/check-fresh-clone.sh, npm run check:offline) when a change
# touches package.json, package-lock.json or the build scripts.
#
# It stops at the first failed check, with its exit status. It prints the
# commit that it checks and whether the work tree is clean: the evidence of
# a pull request is a run on its committed head.

set -eu

# A page set of a quicker local loop (lib/ci-pages.mjs) would make the run
# partial.
unset SITE_CI_PAGES SITE_CI_VERSION

site=$(cd "$(dirname "$0")/.." && pwd)
repo=$(cd "$site/.." && pwd)
cd "$site"

mode=all
case "${1-}" in
    '') ;;
    --browser) mode=browser ;;
    --home) mode=home ;;
    *) echo "usage: sh scripts/check-ci.sh [--browser | --home]" >&2; exit 2 ;;
esac

if [ "$mode" = home ]; then
    # What no other page uses, and the records of the work. A file that goes
    # into the folder counts with its old name, too, and the work tree counts
    # with what is not committed.
    # After the merge, HEAD is on next, and the change is what its merge commit
    # has brought, or, for several of them, what came after SITE_CI_SINCE.
    base=$(git -C "$repo" merge-base origin/next HEAD) || {
        echo "check:home: no origin/next in $repo: run git fetch origin next" >&2
        exit 2
    }
    if [ "$base" = "$(git -C "$repo" rev-parse HEAD)" ]; then base=$(git -C "$repo" rev-parse 'HEAD^1'); fi
    base=$(git -C "$repo" rev-parse --verify "${SITE_CI_SINCE:-$base}^{commit}") || exit 2
    changed=$(git -C "$repo" diff --no-renames --name-only "$base"; git -C "$repo" ls-files --others --exclude-standard)
    others=$(printf '%s\n' "$changed" | grep -vE '^$|^(site/src/home-page/|site/src/pages/(ja/)?index\.astro$|site/art/|site/scripts/((check|test)-home[^/]*|home-lab\.mjs|check-design-md\.mjs|lib/home-[^/]*)$|site/DESIGN\.md$)' || true)
    if [ -n "$others" ]; then
        echo "check:home: these files are not only of the home pages. Run npm run check:ci:" >&2
        echo "$others" >&2
        exit 2
    fi
fi

started=$(date +%s)
head=$(git -C "$repo" rev-parse HEAD)
if [ -z "$(git -C "$repo" status --porcelain --untracked-files=normal)" ]; then
    tree_state=clean
else
    tree_state='not clean (uncommitted or untracked files)'
fi
echo "check:ci: $head, work tree $tree_state"
skipped=''
run() {
    echo
    echo "== check:ci: $*"
    "$@"
}
skip() {
    echo
    echo "== check:ci: SKIP $1"
    skipped="$skipped
  - $1"
}

static_checks() {
    run npm run build
    # The 2.x pages, from the tree of NGX_MRUBY_V2_TREE or a clone of
    # origin/master.
    if [ -n "${NGX_MRUBY_V2_TREE-}" ]; then
        tree=$NGX_MRUBY_V2_TREE
    else
        sha=$(git -C "$repo" rev-parse --verify --quiet 'origin/master^{commit}') || {
            echo "check:ci: no origin/master in $repo: run git fetch origin master, or set NGX_MRUBY_V2_TREE to a work tree of master" >&2
            exit 2
        }
        tree=$site/generated/v2-tree
        if [ ! -d "$tree/.git" ]; then
            rm -rf "$tree"
            git clone --quiet --shared --no-checkout "$repo" "$tree"
        fi
        git -C "$tree" checkout --quiet --force --detach "$sha"
        echo "check:ci: the 2.x pages from origin/master $sha"
    fi
    run node scripts/build-v2.mjs --tree "$tree"
    run python3 scripts/test_check_links.py
    run npm test
    # The relative links and anchors of the Markdown files that git
    # tracks, outside the vendored trees.
    echo
    echo "== check:ci: check_links.py on the Markdown files that git tracks"
    (cd "$repo" && git ls-files -z -- '*.md' ':!:mruby/' ':!:dependence/' | xargs -0 python3 site/scripts/check_links.py .)
    # check-built-links, check-project-badges, check-pages, check-japanese,
    # check-no-js, check-css, check-home, check-diagrams, check-samples,
    # check-reference, check-deploy, check-docs-export and
    # check-page-actions.
    run npm run check
    run python3 scripts/contrast.py
    # site/DESIGN.md states the values of tokens.css
    run node scripts/check-design-md.mjs
    mrbc=${MRBC-}
    if [ -z "$mrbc" ] && [ -x "$repo/mruby/build/host/bin/mrbc" ]; then
        mrbc=$repo/mruby/build/host/bin/mrbc
    fi
    if [ -n "$mrbc" ]; then
        run node scripts/check-ruby-blocks.mjs --mrbc "$mrbc"
    else
        skip "check-ruby-blocks.mjs: no mrbc (set MRBC, or build one in about ten seconds: cd mruby && MRUBY_CONFIG=build_config/mrbc.rb MRUBY_BUILD_DIR=DIR rake, then MRBC=DIR/mrbc/bin/mrbc)"
    fi
    run node scripts/check-v2.mjs --no-browser
}

# Runs the checks of its input, one in each line, at the same time: as many as
# SITE_CI_TOGETHER says, 3 without it, and 1 on a machine with little memory.
# The output of each follows as a whole. It ends with the first failure.
together() {
    logs=$(mktemp -d)
    grep . > "$logs/list"
    xargs -P "${SITE_CI_TOGETHER:-3}" -I '{}' sh -c '
        name=$(printf %s "$2" | tr -c "a-zA-Z0-9" -)
        if $2 > "$1/$name.log" 2>&1; then end=ok; else end=failed; fi
        { echo; echo "== check:ci: $2"; cat "$1/$name.log"; } > "$1/$name.$end"
        cat "$1/$name.$end"
        [ "$end" = ok ]
    ' sh "$logs" '{}' < "$logs/list" && status=0 || status=1
    failed=$(find "$logs" -name '*.failed')
    rm -rf "$logs"
    [ "$status" = 0 ] && [ -z "$failed" ] || { echo "check:ci: failed" >&2; exit 1; }
}
# The film of the home pages measures time, so it runs alone. It needs a
# graphics processor. Without one the check exits with 77, and the last lines
# say that nobody has looked at it.
film_check() {
    echo
    echo "== check:ci: node scripts/check-home-film.mjs"
    status=0
    node scripts/check-home-film.mjs || status=$?
    case $status in
        0) ;;
        77) skip "check-home-film.mjs: no graphics processor here, so the film of the home pages was not looked at" ;;
        *) exit "$status" ;;
    esac
}

# Every check that the browser lanes of site.yml ran until 2026-11-02, on
# every page.
browser_checks() {
    film_check
    together <<'LIST'
node scripts/check-styles.mjs --ja-face noto
node scripts/check-page-actions.mjs --browser
node scripts/screenshots.mjs --out build-screenshots
node scripts/check-japanese-lines.mjs --ja-face noto
node scripts/check-home-interaction.mjs
node scripts/check-japanese-lines.mjs --ja-face noto --pages /v2/ja/
node scripts/check-copy-idle.mjs
node scripts/check-cta-edges.mjs
node scripts/check-code-layout.mjs
node scripts/check-focus.mjs
node scripts/check-language-links.mjs
node scripts/check-lighthouse.mjs
node scripts/check-project-badges.mjs --browser
node scripts/check-search-identifiers.mjs
node scripts/check-v2.mjs
node scripts/test-read-only-browser.mjs
node scripts/screenshots-live.mjs --local --out build-screenshots/predeploy-smoke
node scripts/test-screenshots-live.mjs
LIST
}
# Those of the home pages alone. After a deployment, the published site is
# looked at with Lighthouse and with screenshots-live.mjs, so both are here.
home_checks() {
    film_check
    together <<'LIST'
node scripts/check-styles.mjs --ja-face noto --pages /,/ja/
node scripts/check-home-interaction.mjs
node scripts/check-focus.mjs
node scripts/check-cta-edges.mjs
node scripts/check-lighthouse.mjs --page / --page /ja/
node scripts/check-language-links.mjs
node scripts/screenshots-live.mjs --local --out build-screenshots/predeploy-smoke
LIST
}

[ "$mode" = browser ] || static_checks
if [ "$mode" = home ]; then home_checks; else browser_checks; fi

echo
echo "check:ci: passed in $(( $(date +%s) - started )) s ($mode) on $head, work tree $tree_state"
if [ -n "$skipped" ]; then
    echo "check:ci: skipped:$skipped"
fi
