#!/bin/bash
# Reports the GitHub repositories that a build of this checkout clones, the
# commit that it takes from each today, and whether that commit moved since a
# previous report (docs/test/README.md, "Heads of the GitHub gems"):
#
# - the gem of each `conf.gem github:` line of build_config.rb;
# - the gems that these gems, and those of mrbgems/, depend on
#   (`add_dependency` in mrbgem.rake). As in the build of mruby, a gem with
#   the name that the build already has is taken first (one of
#   build_config.rb, of a gembox or of mrbgems/), then the `github:` of the
#   dependency, then the core gem of mruby/mrbgems/, then the entry of
#   mruby/mgem-list;
# - mruby/mgem-list, when a name was looked up there;
# - a library that an mrbgem.rake clones with `git clone` and no `--branch`.
#   (One with a `--branch`, as hiredis of mruby-redis, is at a tag, whose
#   commit the gem checks.)
#
# It reads the mrbgem.rake files as text and runs none of their code, so a
# dependency under a condition is reported as if the condition held.
#
#   bash test/gem_heads.sh BUILD_CONFIG PREVIOUS REPORT [SUMMARY]
#
# BUILD_CONFIG is the build_config.rb at the top of a checkout. PREVIOUS is
# the report of an earlier run; when it is empty or the file does not exist,
# every gem is reported as "new". REPORT is the file that this run writes, in
# the same format as PREVIOUS. SUMMARY, when given, gets a Markdown table of
# the result appended (the workflow passes $GITHUB_STEP_SUMMARY).
#
# mruby clones a `github:` gem from https://github.com/<owner>/<repo>.git,
# at the branch named by the `branch:` option of the line, and at "master"
# when the line has none (mruby/lib/mruby/build/load_gems.rb). Without a
# lock file, which master does not commit, the build takes the head of that
# branch. This script reads that head with `git ls-remote`, and reads the
# repository's current name and whether it is archived with `gh api`
# (GH_TOKEN or a `gh auth login` is needed).
#
# The report is tab-separated, one gem per line:
#   repo, branch, head, default_branch, default_head, full_name, archived, from
# branch is HEAD for a library that is cloned without a branch. from is where
# the build gets the name: the lines of BUILD_CONFIG, or the gem that asks
# for it. Lines that start with "#" are comments.
#
# Exit status: 0 when every gem was read, also when gems moved; 1 when the
# head or the metadata of a gem could not be read; 2 on a usage error.
set -euo pipefail

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
  echo "usage: bash test/gem_heads.sh BUILD_CONFIG PREVIOUS REPORT [SUMMARY]" >&2
  exit 2
fi
config=$1
previous=$2
report=$3
summary=${4:-}

if [ ! -f "${config}" ]; then
  echo "gem_heads: ${config} does not exist" >&2
  exit 2
fi
top=$(dirname "${config}")

annotate() {
  # GitHub Actions turns these lines into annotations of the run. An
  # annotation ends at the end of its line, so newlines become spaces.
  local message=${2//$'\n'/ }
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    echo "::$1 title=gem heads::${message}"
  else
    echo "$1: ${message}"
  fi
}

# The repository and the branch that a line of Ruby names with `github:` and
# `branch:`, also as `:github =>`; nothing when it names none.
github_of() {
  printf '%s\n' "$1" | sed -n -E "s/.*github(:|[[:space:]]*=>)[[:space:]]*['\"]([^'\"]+)['\"].*/\2/p"
}
branch_of() {
  printf '%s\n' "$1" | sed -n -E "s/.*branch(:|[[:space:]]*=>)[[:space:]]*['\"]([^'\"]+)['\"].*/\2/p"
}

# Every `conf.gem github: 'owner/repo'` line that is not a comment, also in
# the older `conf.gem :github => 'owner/repo'` form, with its line number
# and its `branch:` option, as "repo<TAB>branch<TAB>line".
# A trailing Ruby comment is dropped first, so that a "branch:" in it is not
# read as the option. A quoted string that contains "#" is not expected in
# these lines.
gems=$(
  { grep -n -E "^[[:space:]]*conf\.gem[[:space:]]+(github:|:github[[:space:]]*=>)" "${config}" || true; } |
  while IFS= read -r entry; do
    line=${entry%%:*}
    text=${entry#*:}
    text=${text%%#*}
    repo=$(github_of "${text}")
    branch=$(branch_of "${text}")
    if [ -z "${repo}" ]; then
      echo "gem_heads: cannot read the repository of line ${line}: ${text}" >&2
      exit 1
    fi
    printf '%s\t%s\t%s\n' "${repo}" "${branch:-master}" "${line}"
  done
)
if [ -z "${gems}" ]; then
  echo "gem_heads: no conf.gem github: line in ${config}" >&2
  exit 1
fi

# One entry per repository and branch, with all of its line numbers.
gems=$(printf '%s\n' "${gems}" | awk -F '\t' '
  { key = $1 "\t" $2; if (!(key in lines)) { order[++n] = key; lines[key] = $3 } else { lines[key] = lines[key] "," $3 } }
  END { for (i = 1; i <= n; i++) print order[i] "\tline " lines[order[i]] }')

# The repositories to report, one "repo<TAB>branch<TAB>from" each. The loop
# below reads the mrbgem.rake of each and appends what it finds there. names
# has the gems that are already named, with a space around each.
queue=()
names=" "
while IFS= read -r entry; do
  queue+=("${entry}")
  repo=${entry%%$'\t'*}
  names+="${repo##*/} "
done <<< "${gems}"

raw_file() {
  # The file $2 of the repository $1 at the commit or branch $3.
  gh api -H 'Accept: application/vnd.github.raw' "repos/$1/contents/$2?ref=$3"
}

enqueue() {
  # Appends the repository $1 at the branch $2, named by $3. The names come
  # from other repositories and go to the log and the summary.
  if [[ "$1" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ && "$2" =~ ^[A-Za-z0-9._/-]+$ ]]; then
    queue+=("$1"$'\t'"$2"$'\t'"$3")
  else
    annotate error "the repository or the branch $3 is not a name of GitHub"
    errors=$((errors + 1))
  fi
}

add_dependencies() {
  # Appends what the mrbgem.rake with the text $2, of the gem $1, clones.
  local gem=$1 text=$2 line name repo branch entry
  while IFS= read -r line; do
    name=$(printf '%s\n' "${line}" | sed -n -E "s/.*add_dependency[[:space:](]+['\"]([A-Za-z0-9._-]+)['\"].*/\1/p")
    if [ -z "${name}" ]; then
      continue
    fi
    case "${names}" in
      *" ${name} "*) continue ;;
    esac
    names+="${name} "
    if [ -d "${top}/mrbgems/${name}" ]; then
      add_dependencies "${name}" "$(cat "${top}/mrbgems/${name}/mrbgem.rake")"
      continue
    fi
    repo=$(github_of "${line}")
    branch=$(branch_of "${line}")
    if [ -z "${repo}" ] && [ -d "${top}/mruby/mrbgems/${name}" ]; then
      continue
    fi
    if [ -z "${repo}" ]; then
      case "${names}" in
        *" mgem-list "*) ;;
        *)
          names+="mgem-list "
          enqueue mruby/mgem-list master "for ${name} of ${gem}" ;;
      esac
      if ! entry=$(raw_file mruby/mgem-list "${name}.gem" master 2>&1); then
        case "${entry}" in
          *"HTTP 404"*)
            # mruby stops here. A dependency under a condition that does not
            # hold in the build can still name such a gem.
            annotate warning "${name}, which ${gem} depends on, is not in mruby/mgem-list" ;;
          *)
            annotate error "${name}, which ${gem} depends on, could not be looked up in mruby/mgem-list: ${entry}"
            errors=$((errors + 1)) ;;
        esac
        continue
      fi
      repo=$(printf '%s\n' "${entry}" | sed -n -E 's#^repository:[[:space:]]*https://github\.com/([^[:space:]]+)$#\1#p')
      repo=${repo%.git}
      branch=$(printf '%s\n' "${entry}" | sed -n -E 's/^branch:[[:space:]]*([^[:space:]]+)$/\1/p')
      if [ -z "${repo}" ]; then
        annotate warning "${name}, which ${gem} depends on, is not on GitHub: ${entry}"
        continue
      fi
    fi
    enqueue "${repo}" "${branch:-master}" "for ${gem}"
  done < <(printf '%s\n' "${text}" | grep -E '^[[:space:]]*[A-Za-z_]+\.add_dependency[[:space:](]' || true)

  while IFS= read -r line; do
    repo=$(printf '%s\n' "${line}" | sed -n -E "s#.*https://github\.com/([^/]+/[^/'\"[:space:]]+).*#\1#p")
    if [ -n "${repo}" ]; then
      enqueue "${repo%.git}" HEAD "for ${gem}"
    fi
  done < <(printf '%s\n' "${text}" | grep -E '^[^#]*git clone' | grep -v -e '--branch' || true)
}

prev_head() {
  # The head that the previous report recorded for repo $1 and branch $2.
  if [ -n "${previous}" ] && [ -f "${previous}" ]; then
    awk -F '\t' -v r="$1" -v b="$2" '!/^#/ && $1 == r && $2 == b { print $3; exit }' "${previous}"
  fi
}

tmp=$(mktemp)
trap 'rm -f "${tmp}"' EXIT
{
  printf '# gem heads of %s, %s\n' "${config}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '# repo\tbranch\thead\tdefault_branch\tdefault_head\tfull_name\tarchived\tfrom\n'
} > "${tmp}"

# errors counts the gems that could not be read, not the failed commands.
errors=0
moved=0
count=0
rows=""

# The core gems that build_config.rb or a gembox of mrbgems/ names.
core_gems=$(cat "${config}" "${top}"/mrbgems/*.gembox 2>/dev/null | sed 's/#.*//' | grep -o -E 'mruby-[A-Za-z0-9_-]+' | sort -u || true)
for gem in ${core_gems}; do
  if [ -d "${top}/mruby/mrbgems/${gem}" ]; then
    names+="${gem} "
  fi
done

# The gems of mrbgems/ that build_config.rb names. All of them are named
# before their dependencies are read.
local_gems=$(sed -n -E "s#^[[:space:]]*conf\.gem[[:space:]]+['\"]\./mrbgems/([^'\"/]+)['\"].*#\1#p" "${config}" | sort -u)
for gem in ${local_gems}; do
  names+="${gem} "
done
for gem in ${local_gems}; do
  add_dependencies "${gem}" "$(cat "${top}/mrbgems/${gem}/mrbgem.rake")"
done

# The queue grows while it is read.
for ((i = 0; i < ${#queue[@]}; i++)); do
  IFS=$'\t' read -r repo branch from <<< "${queue[$i]}"
  count=$((count + 1))
  url="https://github.com/${repo}.git"
  head=""
  default_branch=""
  default_head=""
  full_name=""
  archived=""
  notes=()
  status=""

  ref="refs/heads/${branch}"
  if [ "${branch}" = HEAD ]; then
    ref=HEAD
  fi
  if ! refs=$(git ls-remote --symref "${url}" HEAD "${ref}" 2>&1); then
    annotate error "${repo}: git ls-remote ${url} failed: ${refs}"
    status="error: the repository could not be read"
  else
    head=$(printf '%s\n' "${refs}" | awk -v ref="${ref}" '$1 != "ref:" && $2 == ref { print $1 }')
    default_branch=$(printf '%s\n' "${refs}" | awk '$1 == "ref:" && $3 == "HEAD" { sub("^refs/heads/", "", $2); print $2 }')
    default_head=$(printf '%s\n' "${refs}" | awk '$1 != "ref:" && $2 == "HEAD" { print $1 }')
    if [ -z "${head}" ]; then
      annotate error "${repo}: the branch ${branch}, which the build clones, does not exist (default branch: ${default_branch:-unknown})"
      status="error: no branch ${branch}"
    fi
  fi

  if meta=$(gh api "repos/${repo}" --jq '[.full_name, .default_branch, (.archived | tostring)] | @tsv' 2>&1); then
    IFS=$'\t' read -r full_name api_default archived <<< "${meta}"
    default_branch=${default_branch:-${api_default}}
  else
    annotate error "${repo}: gh api repos/${repo} failed: ${meta}"
    status=${status:-"error: the metadata could not be read"}
  fi
  case "${status}" in
    error:*) errors=$((errors + 1)) ;;
  esac

  if [ -n "${full_name}" ] && [ "$(printf '%s' "${full_name}" | tr '[:upper:]' '[:lower:]')" != "$(printf '%s' "${repo}" | tr '[:upper:]' '[:lower:]')" ]; then
    notes+=("renamed to ${full_name}; GitHub redirects the old name")
  fi
  if [ "${archived}" = true ]; then
    notes+=("archived")
  fi
  gem=${repo##*/}
  if [ -d "${top}/mrbgems/${gem}" ]; then
    # mrbgems/v2-build.rb
    notes+=("the build takes mrbgems/${gem} in its place")
  elif [ -n "${head}" ] && [ "${branch}" != HEAD ] && [ "${repo}" != mruby/mgem-list ]; then
    if rake=$(raw_file "${repo}" mrbgem.rake "${head}" 2>&1); then
      add_dependencies "${gem}" "${rake}"
    else
      annotate error "${repo}: mrbgem.rake could not be read: ${rake}"
      status=${status:-"error: mrbgem.rake could not be read"}
      errors=$((errors + 1))
    fi
  fi
  if [ -n "${default_branch}" ] && [ "${default_branch}" != "${branch}" ] && [ "${branch}" != HEAD ]; then
    notes+=("the default branch is ${default_branch} (head ${default_head:0:12}); the build clones ${branch}")
  fi

  if [ -z "${status}" ]; then
    old=$(prev_head "${repo}" "${branch}")
    if [ -z "${old}" ]; then
      status="new"
    elif [ "${old}" = "${head}" ]; then
      status="unchanged"
    else
      status="moved from ${old:0:12}: https://github.com/${repo}/compare/${old}...${head}"
      moved=$((moved + 1))
      annotate warning "${repo} ${branch} moved from ${old} to ${head}: https://github.com/${repo}/compare/${old}...${head}"
    fi
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "${repo}" "${branch}" "${head}" "${default_branch}" "${default_head}" "${full_name}" "${archived}" "${from}" >> "${tmp}"
  note_text=""
  if [ "${#notes[@]}" -gt 0 ]; then
    note_text=$(printf '%s; ' "${notes[@]}")
    note_text=${note_text%; }
  fi
  echo "${repo} ${branch} ${head:-?} (${from}): ${status}${note_text:+ (${note_text})}"
  rows+="| [${repo}](https://github.com/${repo}) | ${from} | ${branch} | \`${head:0:12}\` | ${status} | ${note_text} |"$'\n'
done

mv "${tmp}" "${report}"
trap - EXIT

if [ -n "${previous}" ] && [ -f "${previous}" ]; then
  since="the previous report ($(sed -n '1s/^# gem heads of [^,]*, //p' "${previous}"))"
else
  since="no previous report, so every gem is new"
fi
echo "gems: ${count}, compared with ${since}, moved: ${moved}, errors: ${errors}"

if [ -n "${summary}" ]; then
  {
    echo "## Heads of the GitHub gems of ${config}"
    echo
    echo "Compared with ${since}. Moved: ${moved}. Errors: ${errors}."
    echo
    echo "| Repository | Named by | Branch the build clones | Head | Since the previous report | Notes |"
    echo "|---|---|---|---|---|---|"
    printf '%s' "${rows}"
  } >> "${summary}"
fi

if [ "${errors}" -gt 0 ]; then
  exit 1
fi
