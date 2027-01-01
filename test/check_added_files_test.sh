#!/bin/sh
# Tests test/check_added_files.sh (docs/test/README.md, "Files that do not
# belong in the repository") on git repositories that it makes in a
# temporary directory and removes at the end.
#
#   sh test/check_added_files_test.sh
#
# It needs git and Python 3, no network and no build, and takes a few
# seconds. Exit status: 0 when every case passes, 1 when one fails.

set -u

here=$(cd "$(dirname "$0")" && pwd)
script=$here/check_added_files.sh
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT

GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid
GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
export GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL
export GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL

# Put together here, so that this file holds no path and no key.
home=/home
local_path=$home/alice/ngx_mruby
key=$(printf '%s%s' 'AK' 'IAABCDEFGH12345678')

ncases=0
nfailed=0

# A new repository with one commit, tagged base.
start() {
  name=$1
  repo=$tmp/$name
  git init -q "$repo" && cd "$repo" || exit 2
  echo ngx_mruby >README.md
  commit base
  git tag base
}

commit() {
  git add -A -f && git commit -q -m "$1" || exit 2
}

# Random bytes, which do not get smaller in a pack.
random() {
  dd if=/dev/urandom bs=1024 count="$1" 2>/dev/null
}

# check STATUS [TEXT]: the script exits with STATUS for base..HEAD and its
# output holds TEXT, and neither the made path nor the made key.
check() {
  ncases=$((ncases + 1))
  out=$(sh "${run:-$script}" base HEAD 2>&1)
  status=$?
  why=
  [ "$status" -eq "$1" ] || why="exit status $status, not $1"
  case $out in
    *"${2-}"*) ;;
    *) why="$why; no \"$2\" in the output" ;;
  esac
  case $out in
    *alice* | *"$key"*) why="$why; the output quotes what it found" ;;
  esac
  if [ -n "$why" ]; then
    nfailed=$((nfailed + 1))
    echo "FAIL: $name: ${why#; }"
    printf '%s\n' "$out" | sed 's/^/    /'
  else
    echo "ok: $name"
  fi
}

# --- What the head has

start clean
echo text >a.txt
commit 'add a.txt'
check 0 'none forbidden or empty'

start log_at_the_head
echo built >build.log
commit 'add a log'
check 1 'build.log: matches the forbidden pattern'

start empty_at_the_head
: >a.txt
commit 'add an empty file'
check 1 'a.txt: empty file'

# --- What only an earlier commit has

start log_removed_again
echo built >build.log
commit 'add a log'
added=$(git rev-parse HEAD)
git rm -q build.log
commit 'remove the log'
check 0 "build.log: only in the history, added by commit $added"

start log_with_a_local_path
echo "cc -I$local_path/src" >build.log
commit 'add a log'
git rm -q build.log
commit 'remove the log'
check 1 'build.log: holds a local path'

# A later version of the file has the key, not the one that was added.
start log_with_a_key_in_its_second_version
echo built >build.log
commit 'add a log'
echo "key $key" >>build.log
commit 'more of the log'
git rm -q build.log
commit 'remove the log'
check 1 'build.log: holds a secret'

# As in a .pyc file: the type and the length of the string come before it.
start bytecode_with_a_local_path
mkdir __pycache__
printf '\000\001\372A%s/a.py\000' "$local_path" >__pycache__/a.pyc
commit 'add bytecode'
git rm -q -r __pycache__
commit 'remove the bytecode'
check 1 '__pycache__/a.pyc: holds a local path'

start bytecode_without_a_local_path
mkdir __pycache__
printf '\000\001\372A/work/a.py\000' >__pycache__/a.pyc
commit 'add bytecode'
git rm -q -r __pycache__
commit 'remove the bytecode'
check 0 '__pycache__/a.pyc: only in the history'

# Kinds of files that fail by their path, whatever a pattern finds in them.
# Some of them match a later line of the pattern file as well.
for path in .env server.key .claude/settings.local.json core.123 config.log \
  .a.c.swp .vagrant/machines/default/virtualbox/id .env~ .env.orig .env.local~ \
  .claude/tmp/session.log .claude/x/node_modules/a.js node_modules/x/.env \
  docs/.DS_Store docs/Thumbs.db GPATH GTAGS src/tags \
  node_modules/.cache/a.json.gz site/node_modules/.cache/b/c \
  mruby/build/host/mrbgems/a/libtool \
  api.key~ api.key.orig a.p12~ a.gpg.rej id_rsa~ config.log~ tags.orig \
  .a.c.swo .a.c.swg; do
  start "kept_from_view_$(printf %s "$path" | tr -c 'A-Za-z0-9' _)"
  mkdir -p "$(dirname "$path")"
  echo x >"$path"
  commit 'add a file'
  git rm -q "$path"
  commit 'remove the file'
  check 1 "$path: matches the forbidden pattern"
done

start copy_of_a_source_file
echo 'int a;' >a.c~
commit 'add a copy'
git rm -q a.c~
commit 'remove the copy'
check 0 'a.c~: only in the history'

# An exception after such a pattern still holds.
start log_below_an_exception
mkdir -p .claude/skills/a
echo built >.claude/skills/a/build.log
commit 'add a log'
git rm -q -r .claude
commit 'remove the log'
check 0 '.claude/skills/a/build.log: only in the history'

start log_that_was_a_link
ln -s README.md build.log
commit 'add a link'
rm build.log
echo "cc -I$local_path/src" >build.log
commit 'a file in its place'
git rm -q build.log
commit 'remove the log'
check 1 'build.log: holds a local path'

start log_that_a_merge_adds
git checkout -q -b topic
echo text >a.txt
commit 'add a.txt'
git checkout -q -b side base
echo text >b.txt
commit 'add b.txt'
git checkout -q topic
git merge -q --no-commit side
echo "cc -I$local_path/src" >build.log
commit 'merge side, with a log'
git rm -q build.log
commit 'remove the log'
check 1 'build.log: holds a local path'

start log_with_a_japanese_name
echo "cc -I$local_path/src" >記録.log
commit 'add a log'
git rm -q 記録.log
commit 'remove the log'
PYTHONIOENCODING=ascii
export PYTHONIOENCODING
check 1 'holds a local path'
unset PYTHONIOENCODING
check 1 '記録.log: holds a local path'

# BASE has it, and the head has it again.
start log_of_the_base_added_again
echo built >build.log
commit 'a log in the base'
git tag -f base >/dev/null
git rm -q build.log
commit 'remove the log'
echo built again >build.log
commit 'add the log again'
check 1 'build.log: matches the forbidden pattern'

# --- What makes every later clone larger

start large_file_removed_again
mkdir build
random 1100 >build/a.bin
commit 'add a picture'
git rm -q -r build
commit 'remove the picture'
check 1 'more than the limit of'

start large_together
mkdir build
for i in 1 2 3; do random 400 >build/$i.bin; done
commit 'add pictures'
git rm -q -r build
commit 'remove the pictures'
check 1 'more than the limit of'

# Five megabytes that a pack holds in a few kilobytes.
start large_but_small_in_a_pack
awk 'BEGIN { for (i = 0; i < 100000; i++) print "the same line of a log, again and again and again" }' >build.log
commit 'add a log'
git rm -q build.log
commit 'remove the log'
check 0 'build.log: only in the history'

# The head has the content at another path, so it adds nothing to a clone.
start large_file_moved
mkdir build docs
random 1100 >build/a.bin
commit 'add a picture'
git mv build/a.bin docs/a.bin
commit 'move the picture'
check 0 'build/a.bin: only in the history'
mkdir empty && cd empty || exit 2
name=large_file_moved_from_a_subdirectory
check 0 'build/a.bin: only in the history'

# --- How it runs

# The job "files" of next fetches the history without the contents.
start without_contents
echo built >build.log
echo "cc -I$local_path/src" >path.log
commit 'add two logs'
git rm -q build.log path.log
commit 'remove the logs'
git config uploadpack.allowFilter true
git config uploadpack.allowAnySHA1InWant true
git clone -q --filter=blob:none "file://$repo" "$tmp/partial" || exit 2
cd "$tmp/partial" || exit 2
check 1 'path.log: holds a local path'

# A python3 that is missing, or that was killed, has found nothing.
for status in 127 137; do
  start "python_that_exits_with_$status"
  echo built >build.log
  commit 'add a log'
  git rm -q build.log
  commit 'remove the log'
  mkdir "$tmp/python$status"
  printf '#!/bin/sh\nexit %s\n' "$status" >"$tmp/python$status/python3"
  chmod 755 "$tmp/python$status/python3"
  saved=$PATH
  PATH=$tmp/python$status:$PATH
  check 2 'check_public_text.py failed'
  PATH=$saved
done

# Without the script that reads contents, no run passes.
start without_the_script_that_reads_contents
mkdir "$tmp/alone"
cp "$script" "$here/forbidden_paths.txt" "$tmp/alone/"
echo text >a.txt
commit 'add a.txt'
run=$tmp/alone/check_added_files.sh
check 2 'check_public_text.py is missing'
run=

echo "check_added_files_test.sh: $ncases cases, $nfailed failed"
[ "$nfailed" -eq 0 ]
