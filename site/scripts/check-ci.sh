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
    *) echo "usage: sh scripts/check-ci.sh [--browser]" >&2; exit 2 ;;
esac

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

# Every check that the browser lanes of site.yml ran until 2026-11-02, on
# every page.
browser_checks() {
    run node scripts/check-styles.mjs --ja-face noto
    run node scripts/check-japanese-lines.mjs --ja-face noto
    run node scripts/check-japanese-lines.mjs --ja-face noto --pages /v2/ja/
    run node scripts/check-copy-idle.mjs
    run node scripts/check-home-interaction.mjs
    # The drawn engine needs a graphics processor. Without one the check
    # exits with 77, and the last lines say that nobody has looked at it.
    echo
    echo "== check:ci: node scripts/check-home-3d.mjs"
    status=0
    node scripts/check-home-3d.mjs || status=$?
    case $status in
        0) ;;
        77) skip "check-home-3d.mjs: no graphics processor here, so the drawn engine of the home pages was not looked at" ;;
        *) exit "$status" ;;
    esac
    run node scripts/check-cta-edges.mjs
    run node scripts/check-code-layout.mjs
    run node scripts/check-focus.mjs
    run node scripts/check-page-actions.mjs --browser
    run node scripts/check-language-links.mjs
    run node scripts/check-lighthouse.mjs
    run node scripts/check-project-badges.mjs --browser
    run node scripts/check-search-identifiers.mjs
    run node scripts/check-v2.mjs
    run node scripts/test-read-only-browser.mjs
    run node scripts/screenshots.mjs --out build-screenshots
    run node scripts/screenshots-live.mjs --local --out build-screenshots/predeploy-smoke
    run node scripts/test-screenshots-live.mjs
}

if [ "$mode" = all ]; then
    static_checks
fi
browser_checks

echo
echo "check:ci: passed in $(( $(date +%s) - started )) s ($mode) on $head, work tree $tree_state"
if [ -n "$skipped" ]; then
    echo "check:ci: skipped:$skipped"
fi
