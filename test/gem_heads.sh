#!/bin/bash
# Reports the gems of the default build whose repository on GitHub has commits
# after the one that this checkout builds (docs/test/README.md, "Heads of the
# GitHub gems"):
#
# - the gems in the list of commits of mrbgems/v2-build.rb;
# - the copies under mrbgems/, whose README.md names the repository and the
#   commit.
#
# Each of them is a candidate for a pull request that moves the commit or the
# copy. A build takes nothing from GitHub that is not in this checkout, so the
# script also checks that every gem that build_config.rb and the gems name is
# in the list, in mrbgems/ or a core gem of mruby. It reads the mrbgem.rake
# files as text and runs none of their code, so a dependency under a condition
# counts as if the condition held.
#
#   bash test/gem_heads.sh [SUMMARY]
#
# SUMMARY, when given, gets a Markdown table of the result appended (the
# workflow passes $GITHUB_STEP_SUMMARY). The heads and the number of commits
# come from `gh api` (GH_TOKEN or a `gh auth login` is needed).
#
# Exit status: 0 when every gem was read, also when there are candidates; 1 when
# a gem could not be read or has no commit in this checkout; 2 on a usage error.
set -euo pipefail

if [ "$#" -gt 1 ]; then
  echo "usage: bash test/gem_heads.sh [SUMMARY]" >&2
  exit 2
fi
summary=${1:-}
cd "$(dirname "$0")/.."

errors=0
annotate() {
  # GitHub Actions turns these lines into annotations of the run. An
  # annotation ends at the end of its line, so newlines become spaces.
  local message=${2//$'\n'/ }
  if [ "$1" = error ]; then errors=$((errors + 1)); fi
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    echo "::$1 title=gem heads::${message}"
  else
    echo "$1: ${message}"
  fi
}

# "owner/name<TAB>commit<TAB>place" of each gem.
listed=$(sed -n -E "s#^ *'([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)' => '([0-9a-f]{40})',?\$#\1"$'\t'"\2"$'\t'"list#p" mrbgems/v2-build.rb)
copies=$(for readme in mrbgems/*/README.md; do
  gem=$(basename "$(dirname "${readme}")")
  text=$(tr '\n' ' ' < "${readme}")
  if [[ "${text}" =~ This\ directory\ is\ +\[([A-Za-z0-9._-]+/${gem})\]\([^\)]*\)\ at\ commit\ \`([0-9a-f]{40})\` ]]; then
    printf '%s\t%s\tmrbgems/%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${gem}"
  fi
done)
if [ -z "${listed}" ] || [ -z "${copies}" ]; then
  echo "gem_heads: no commit in mrbgems/v2-build.rb, or none in mrbgems/*/README.md" >&2
  exit 2
fi

in_checkout() {
  # Whether the gem $1 has its commit in this checkout.
  [ -d "mrbgems/$1" ] || [ -d "mruby/mrbgems/$1" ] || [[ "${listed}" == *"/$1"$'\t'* ]]
}

check_dependencies() {
  # Reports what the mrbgem.rake with the text $2, of the gem $1, takes from
  # GitHub without a commit.
  local gem=$1 name line
  while IFS= read -r name; do
    if ! in_checkout "${name}"; then
      annotate error "${gem} depends on ${name}, which has no commit in mrbgems/v2-build.rb and no copy in mrbgems/"
    fi
  done < <(printf '%s\n' "$2" | sed -n -E "s/^[[:space:]]*[A-Za-z_]+\.add_dependency[[:space:](]+['\"]([A-Za-z0-9._-]+)['\"].*/\1/p")
  # hiredis of mruby-redis is cloned at a tag, whose commit the gem checks.
  while IFS= read -r line; do
    annotate error "${gem} clones a repository without a tag: ${line}"
  done < <(printf '%s\n' "$2" | grep -E '^[^#]*git clone' | grep -v -e '--branch' || true)
}

while IFS= read -r repo; do
  if ! in_checkout "${repo##*/}"; then
    annotate error "build_config.rb names ${repo}, which has no commit in mrbgems/v2-build.rb and no copy in mrbgems/"
  fi
done < <(sed -n -E "s/^[[:space:]]*conf\.gem[[:space:]]*\(?[[:space:]]*(github:|:github[[:space:]]*=>)[[:space:]]*['\"]([^'\"]+)['\"].*/\2/p" build_config.rb | sort -u)
for rake in mrbgems/*/mrbgem.rake; do
  check_dependencies "${rake%/mrbgem.rake}" "$(cat "${rake}")"
done

count=0
candidates=0
rows=""
while IFS=$'\t' read -r repo commit place; do
  count=$((count + 1))
  before=${errors}
  status=""
  notes=""

  if meta=$(gh api "repos/${repo}" --jq '[.full_name, .default_branch, (.archived | tostring)] | @tsv' 2>&1); then
    IFS=$'\t' read -r full_name default_branch archived <<< "${meta}"
    if [ "$(printf '%s' "${full_name}" | tr '[:upper:]' '[:lower:]')" != "$(printf '%s' "${repo}" | tr '[:upper:]' '[:lower:]')" ]; then
      notes+="; renamed to ${full_name}"
    fi
    if [ "${archived}" = true ]; then notes+="; archived"; fi
    if compare=$(gh api "repos/${repo}/compare/${commit}...${default_branch}" --jq '[.status, .ahead_by, .behind_by] | @tsv' 2>&1); then
      IFS=$'\t' read -r relation ahead behind <<< "${compare}"
      link="https://github.com/${repo}/compare/${commit}...${default_branch}"
      case "${relation}" in
        identical) status="the head of ${default_branch}" ;;
        ahead) status="candidate: ${default_branch} has ${ahead} later commits: ${link}" ;;
        *) status="candidate: ${default_branch} does not have ${behind} of its commits, and has ${ahead} others: ${link}" ;;
      esac
    else
      annotate error "${repo}: ${commit} could not be compared with ${default_branch}: ${compare}"
    fi
  else
    annotate error "${repo}: gh api repos/${repo} failed: ${meta}"
  fi
  if [ "${place}" = list ]; then
    if rake=$(gh api -H 'Accept: application/vnd.github.raw' "repos/${repo}/contents/mrbgem.rake?ref=${commit}" 2>&1); then
      check_dependencies "${repo}" "${rake}"
    else
      annotate error "${repo}: mrbgem.rake could not be read: ${rake}"
    fi
  fi

  if [ "${errors}" -gt "${before}" ]; then status=${status:-error}; fi
  case "${status}" in
    candidate:*)
      candidates=$((candidates + 1))
      annotate warning "${repo} (${place}) at ${commit:0:12}: ${status}" ;;
  esac
  notes=${notes#; }
  echo "${repo} ${commit} (${place}): ${status}${notes:+ (${notes})}"
  rows+="| [${repo}](https://github.com/${repo}) | ${place} | \`${commit:0:12}\` | ${status} | ${notes} |"$'\n'
done <<< "${listed}"$'\n'"${copies}"

echo "gems: ${count}, candidates: ${candidates}, errors: ${errors}"
if [ -n "${summary}" ]; then
  {
    echo "## Heads of the GitHub gems"
    echo
    echo "Gems: ${count}. Candidates: ${candidates}. Errors: ${errors}."
    echo
    echo "| Repository | Place in this checkout | Commit | Default branch | Notes |"
    echo "|---|---|---|---|---|"
    printf '%s' "${rows}"
  } >> "${summary}"
fi

if [ "${errors}" -gt 0 ]; then
  exit 1
fi
