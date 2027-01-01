#!/bin/sh
# Fails when a change adds a file that does not belong in the repository
# (docs/test/README.md, "Files that do not belong in the repository").
#
#   sh test/check_added_files.sh BASE HEAD [TIP]
#
# BASE and HEAD are commits (or trees) of the git repository in the current
# directory, and TIP is a commit. Two lists of files are checked:
#
#   - The files that the change adds: the paths that HEAD has and BASE does
#     not have (git diff --no-renames --diff-filter=A), so a file that is
#     renamed or moved counts as added at its new path.
#   - The files that its commits add: each commit from TIP back along first
#     parents to BASE (git log --first-parent BASE..TIP), compared with its
#     first parent. A file that one commit adds and a later one removes stays
#     in the history, so it is checked as well. TIP is HEAD when it is not
#     given; this list is left out when BASE or HEAD is a tree and TIP is not
#     given. It needs the whole history: the script exits 2 in a shallow
#     clone.
#
# A path is forbidden when the last line of forbidden_paths.txt (next to this
# script) that it matches is a pattern, not an exception (a line starting
# with "!"). A pattern that starts with "+" (below) decides over the patterns
# after it, and only an exception after it takes it back. A file of the first list fails when its path is forbidden, or
# when it is empty (0 bytes) and its name is not .gitkeep or .keep.
#
# A file with a forbidden path that only the second list has is not in HEAD,
# and no later commit takes it out of the history. So it fails only for what
# the history must not take:
#
#   - the pattern starts with "+": files of this kind hold secrets, or what
#     no pattern finds in them;
#   - a version of it holds a secret or a local absolute path, in a binary
#     file too (.github/scripts/check_public_text.py --blobs);
#   - all such files together add more than history_limit bytes to a clone.
#
# Any other one is printed, and does not change the exit status.
#
# Exit status: 0 when every file passes (the number of checked files is
# printed), 1 when one fails (each failing path is printed with the pattern
# that matched it, "empty file" or what it holds, and with the commit that
# added it when a commit of the second list did), 2 on a usage error, a
# missing pattern file or check_public_text.py, an invalid pattern, a shallow
# clone or a failed git command.
#
# The script reads the pattern file and the git repository, and writes
# nothing but the contents that a clone without them (git clone
# --filter=blob:none) fetches when they are read.

set -u
set -f

me=check_added_files.sh
pattern_file=$(dirname "$0")/forbidden_paths.txt
content_check=$(dirname "$0")/../.github/scripts/check_public_text.py
# What the files that only earlier commits have may add to a clone, together,
# in bytes of a pack: docs/test/README.md gives the reason for the value.
history_limit=1048576
tab=$(printf '\t')

usage() {
  echo "usage: sh test/check_added_files.sh BASE HEAD [TIP]" >&2
  exit 2
}

is_commit() {
  git rev-parse --verify --quiet "$1^{commit}" >/dev/null 2>&1
}

[ "$#" -eq 2 ] || [ "$#" -eq 3 ] || usage
base=$1
head=$2
tip=${3-}
for rev in "$@"; do
  case $rev in
    '' | -*) usage ;;
  esac
  if ! git rev-parse --verify --quiet "$rev^{tree}" >/dev/null; then
    echo "$me: $rev is not a commit or tree of this repository" >&2
    exit 2
  fi
done

if [ -n "$tip" ]; then
  for rev in "$base" "$tip"; do
    if ! is_commit "$rev"; then
      echo "$me: $rev is not a commit, so the commits of $base..$tip cannot be listed" >&2
      exit 2
    fi
  done
elif is_commit "$base" && is_commit "$head"; then
  tip=$head
fi

if [ -n "$tip" ]; then
  # A shallow clone ends the history at its boundary, so git cannot tell
  # which commits BASE already has, or which commits lie beyond it.
  shallow=$(git rev-parse --is-shallow-repository) || exit 2
  if [ "$shallow" != false ]; then
    echo "$me: the repository is a shallow clone, so the commits of $base..$tip cannot be listed;" >&2
    echo "fetch the whole history (git fetch --unshallow) and run the check again" >&2
    exit 2
  fi
fi

if [ ! -f "$pattern_file" ] || [ ! -r "$pattern_file" ]; then
  echo "$me: pattern file $pattern_file is missing" >&2
  exit 2
fi

# Checked on every run, so that a checkout without it does not pass until the
# first file whose content has to be read.
if [ ! -f "$content_check" ]; then
  echo "$me: $content_check is missing" >&2
  exit 2
fi

empty_blob=$(printf '' | git hash-object -t blob --stdin) || exit 2

# The options keep the user's git configuration from changing the output:
# paths from the top of the repository, UTF-8 left unquoted, no rename
# detection, submodule entries (gitlinks) listed whatever the configuration
# or .gitmodules says, no external diff, color or signature lines.
raw=$(git -c core.quotePath=false diff --raw --no-abbrev --no-renames \
  --no-relative --no-ext-diff --no-color --ignore-submodules=none \
  --diff-filter=A "$base" "$head" --) || {
  echo "$me: git diff $base $head failed" >&2
  exit 2
}

# The commits follow first parents only: a merge commit is compared with its
# first parent, so the files that it brings in from its second parent are
# checked with the paths they have in the repository. (The second parent of
# a subtree merge, ./update-mruby-subtree, holds the paths of mruby/ without
# the prefix.)
ncommits=0
log=
if [ -n "$tip" ]; then
  ncommits=$(git rev-list --first-parent --count "$base..$tip") || {
    echo "$me: git rev-list $base..$tip failed" >&2
    exit 2
  }
  log=$(git -c core.quotePath=false log --first-parent \
    --diff-merges=first-parent --reverse --root --format='commit %H' \
    --raw --no-abbrev --no-renames --no-relative --no-ext-diff --no-color \
    --no-show-signature --ignore-submodules=none --diff-filter=AMT \
    "$base..$tip" --) || {
    echo "$me: git log $base..$tip failed" >&2
    exit 2
  }
fi

# git prints one line per added file: ":000000 <mode> <zero id> <blob id>
# A<TAB><path>", and for the commits also the files that they change, with M
# or T. The files that the change adds come first, then the files that only
# its commits add, each path once. Each line of the list is "<mode> <blob id>
# <1 when the change adds it, else 0> <the oldest commit that adds it, or ->
# <the blobs that the commits give it, with commas, or -> <1 when HEAD has it,
# else 0><TAB><path>". HEAD can have a path that the change does not add: one
# of BASE that was removed and added again. The id of a submodule entry is
# that of a commit, which has no content here.
at_head=$(git -c core.quotePath=false ls-tree -r --full-tree "$head") || {
  echo "$me: git ls-tree $head failed" >&2
  exit 2
}
list=$({
  printf '%s\n' "$at_head"
  printf '%s\n' "$raw"
  printf '%s\n' "$log"
} | LC_ALL=C awk -F "$tab" '
  /^[0-7]/ { at_head[substr($0, length($1) + 2)] = 1; next }
  /^commit / { c = substr($0, 8); next }
  /^:/ {
    p = substr($0, length($1) + 2)
    split($1, m, " ")
    if (!(p in seen)) {
      if (m[5] != "A") next
      seen[p] = ++n; path[n] = p; mode[n] = m[2]; blob[n] = m[4]
      added[n] = (c == "") ? 1 : 0; by[n] = "-"; all[n] = "-"
    }
    if (c == "") next
    i = seen[p]
    if (by[i] == "-" && m[5] == "A") by[i] = c
    if (m[2] != "160000") all[i] = (all[i] == "-") ? m[4] : all[i] "," m[4]
  }
  END {
    for (i = 1; i <= n; i++)
      printf "%s %s %s %s %s %d\t%s\n", mode[i], blob[i], added[i], by[i], all[i], (path[i] in at_head), path[i]
  }') || {
  echo "$me: awk failed" >&2
  exit 2
}

# git quotes a path that holds a control character, a double quote or a
# backslash; such a path is matched without the surrounding quotes.
count=0
names=
while IFS= read -r line; do
  [ -n "$line" ] || continue
  meta=${line%%"$tab"*}
  path=${line#*"$tab"}
  set -- $meta
  mode=$1
  blob=$2
  added=$3
  by=$4
  versions=$5
  has=$6
  case $path in
    \"*\") name=${path#\"}; name=${name%\"} ;;
    *) name=$path ;;
  esac
  count=$((count + 1))
  eval "path_$count=\$path; added_$count=\$added; by_$count=\$by; versions_$count=\$versions; has_$count=\$has"
  names="$names$name
"
  if [ "$added" = 1 ]; then
    case $mode in
      100*)
        if [ "$blob" = "$empty_blob" ]; then
          case ${name##*/} in
            .gitkeep | .keep) ;;
            *) eval "empty_$count=1" ;;
          esac
        fi
        ;;
    esac
  fi
done <<LIST
$list
LIST

# Each line of the pattern file, in order, becomes the deciding line of the
# paths it matches: decided_<n> holds the number of the last line that the
# n-th path matched, or that of a "+" line with only patterns after it.
lineno=0
npat=0
while read -r pat || [ -n "$pat" ]; do
  lineno=$((lineno + 1))
  case $pat in
    '' | '#'*) continue ;;
  esac
  npat=$((npat + 1))
  case $pat in
    '!'*) kind=exception; re=${pat#!} ;;
    '+'*) kind=secret; re=${pat#+} ;;
    *) kind=pattern; re=$pat ;;
  esac
  if [ -z "$re" ]; then
    echo "$me: $pattern_file:$lineno: empty expression" >&2
    exit 2
  fi
  eval "kind_$npat=\$kind; pat_$npat=\$pat; line_$npat=\$lineno"
  # grep compiles the expression even when no file was added, so an invalid
  # pattern fails every run. -a and LC_ALL=C keep a path that is not valid
  # UTF-8 from turning the output into "Binary file matches".
  hits=$(printf '%s' "$names" | LC_ALL=C grep -a -n -E -e "$re")
  case $? in
    0 | 1) ;;
    *)
      echo "$me: $pattern_file:$lineno: invalid pattern: $pat" >&2
      exit 2
      ;;
  esac
  while IFS= read -r hit; do
    [ -n "$hit" ] || continue
    n=${hit%%:*}
    case $n in
      '' | *[!0-9]*)
        echo "$me: unexpected output of grep: $hit" >&2
        exit 2
        ;;
    esac
    if [ "$kind" = pattern ]; then
      eval "before=\${decided_$n:-}"
      [ -z "$before" ] || eval "before=\$kind_$before"
      [ "$before" != secret ] || continue
    fi
    eval "decided_$n=\$npat"
  done <<HITS
$hits
HITS
done <"$pattern_file"

if [ "$npat" -eq 0 ]; then
  echo "$me: pattern file $pattern_file has no pattern" >&2
  exit 2
fi

failed=0
in_history=0
# The files that only an earlier commit has and whose kind does not fail: how
# many there are, and "<blob id><TAB><path>" for each of their versions.
nkept=0
kept=
i=0
while [ "$i" -lt "$count" ]; do
  i=$((i + 1))
  eval "path=\$path_$i; added=\$added_$i; by=\$by_$i; versions=\$versions_$i; has=\$has_$i"
  eval "decided=\${decided_$i:-}; empty=\${empty_$i:-}"
  if [ "$by" = - ]; then
    from=
  else
    from=", added by commit $by"
  fi
  if [ -n "$decided" ]; then
    eval "kind=\$kind_$decided; pat=\$pat_$decided; line=\$line_$decided"
    if [ "$kind" = pattern ] && [ "$has" = 0 ]; then
      echo "$path: only in the history$from; its path matches '$pat' ($pattern_file:$line)"
      nkept=$((nkept + 1))
      while [ "$versions" != - ]; do
        kept="$kept${versions%%,*}$tab$path
"
        case $versions in
          *,*) versions=${versions#*,} ;;
          *) versions=- ;;
        esac
      done
    elif [ "$kind" != exception ]; then
      echo "$path: matches the forbidden pattern '$pat' ($pattern_file:$line)$from"
      failed=$((failed + 1))
      [ "$has" = 1 ] || in_history=$((in_history + 1))
    fi
  fi
  if [ -n "$empty" ]; then
    echo "$path: empty file (0 bytes)"
    failed=$((failed + 1))
  fi
done

if [ -n "$kept" ]; then
  # In a clone without contents, git pack-objects fetches all that it is given
  # at once, and git cat-file, which the scan below uses, one at a time.
  printf '%s' "$kept" | cut -f 1 | git pack-objects --stdout -q >/dev/null || {
    echo "$me: git pack-objects failed" >&2
    exit 2
  }
  # The size of a pack with the contents that neither BASE nor HEAD has.
  at_base=$(git ls-tree -r --full-tree "$base") || {
    echo "$me: git ls-tree $base failed" >&2
    exit 2
  }
  new=$({
    printf '%s\n' "$at_base" "$at_head"
    printf '%s' "$kept"
  } | LC_ALL=C awk '
    length($1) == 6 { have[$3] = 1; next }
    NF && !($1 in have) { have[$1] = 1; print $1 }')
  if [ -n "$new" ]; then
    # The exit status of git goes past wc, and comes first.
    size=$({ {
      printf '%s\n' "$new" | git -c pack.compression=-1 pack-objects --stdout -q --no-reuse-object
      echo "$?" >&3
    } | wc -c; } 3>&1)
    set -- $size
    if [ "$#" -ne 2 ] || [ "$1" != 0 ]; then
      echo "$me: git pack-objects failed" >&2
      exit 2
    fi
    if [ "$2" -gt "$history_limit" ]; then
      echo "the files that are only in the history add $2 bytes to every clone, more than the limit of $history_limit"
      failed=$((failed + 1))
      in_history=$((in_history + 1))
    fi
  fi
  # Python also exits with 1 after an error that it does not expect, but
  # without a finding.
  found=$(printf '%s' "$kept" | python3 -B "$content_check" --blobs -)
  case $?:$found in
    0:) ;;
    1:?*)
      printf '%s\n' "$found"
      n=$(printf '%s\n' "$found" | wc -l)
      failed=$((failed + n))
      in_history=$((in_history + n))
      ;;
    *)
      echo "$me: $content_check failed" >&2
      exit 2
      ;;
  esac
fi

if [ -n "$tip" ]; then
  scope="between $base and $head and in the $ncommits commit(s) of $base..$tip"
else
  scope="between $base and $head"
fi
if [ "$failed" -ne 0 ]; then
  echo "$me: $failed problem(s) in the $count file(s) added $scope."
  if [ "$failed" -gt "$in_history" ]; then
    echo "Remove the files that the head has from the change. If one belongs in the repository,"
    echo "change $pattern_file (or, for an empty file, this script) in the same change"
    echo "and say why."
  fi
  if [ "$in_history" -ne 0 ]; then
    echo "A file that a commit adds stays in the history after a later commit removes it."
    echo "Do not rewrite the commits to make this check pass. When the file holds something"
    echo "that must not be public, revoke that first. Then ask the repository's owner, as"
    echo "\"Files that do not belong in the repository\" in docs/test/README.md says."
  fi
  exit 1
fi
if [ "$nkept" -ne 0 ]; then
  echo "$me: $count added file(s) checked $scope, none fails."
  echo "A later commit removes the $nkept file(s) above. The history keeps them: leave the commits as they are."
  exit 0
fi
echo "$me: $count added file(s) checked $scope, none forbidden or empty"
