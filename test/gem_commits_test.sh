#!/bin/sh
#
# Cases for the versions of the gems that mrbgems/v2-build.rb gives to a build:
# the commits of its list, the copies under mrbgems/, what a build_config.rb can
# name itself, and a build on top of an earlier one with its build_config.rb.lock
# and its clones. Exits 1 when an answer is wrong.
#
#   sh test/gem_commits_test.sh
#
# It runs the rakefile of mruby up to the point where every gem is in place, and
# compiles nothing. Small git repositories in a directory of its own stand for
# those of GitHub, so it needs no network. It needs git 2.32 or later, Ruby with
# rake, and a C compiler.

set -u

root=$(cd "$(dirname "$0")/.." && pwd)
RAKE=${RAKE:-rake}
failed=0
cases=0

# Physical paths: /tmp is a symbolic link on macOS.
work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/ngx_mruby_gems.XXXXXX")" && pwd -P)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
cd "$work" || exit 1

# git reads its settings from here, and takes github/ for GitHub.
GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=$work/.gitconfig
GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com
GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com
export GIT_CONFIG_NOSYSTEM GIT_CONFIG_GLOBAL
export GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL
git_user=git@
# github DIR: the directory that stands for GitHub from now on.
github() {
    git config --file "$work/.gitconfig" --remove-section "url.$address" 2>/dev/null
    address=file://$work/$1/
    for name in https://github.com/ "${git_user}github.com:" "ssh://${git_user}github.com/"; do
        git config --file "$work/.gitconfig" --add "url.$address.insteadOf" "$name"
    done
}
address=none
github github

# repository OWNER/NAME [LINE]: a gem with the commits "old", "listed" and "new"
# on master and "dev" on the branch dev, and with LINE in its mrbgem.rake. The
# files commits/OWNER/NAME.* have the commits.
repository() {
    dir=$work/github/$1.git
    mkdir -p "$dir" "$work/commits/$1"
    git init -q "$dir" && git -C "$dir" symbolic-ref HEAD refs/heads/master
    for name in old listed new dev; do
        [ "$name" = dev ] && git -C "$dir" checkout -q -b dev
        cat > "$dir/mrbgem.rake" <<RAKE
# $name
MRuby::Gem::Specification.new('${1#*/}') do |spec|
  spec.license = 'MIT'
  spec.authors = 'test'
  ${2:-}
end
RAKE
        git -C "$dir" add mrbgem.rake
        git -C "$dir" commit -q -m "$name"
        git -C "$dir" rev-parse HEAD > "$work/commits/$1/$name"
    done
    git -C "$dir" checkout -q master
}
commit() { cat "$work/commits/$1/$2"; }

listed='matsumotory/mruby-localmemcache matsumotory/mruby-mutex matsumotory/mruby-pointer
    matsumotory/mruby-redis matsumotory/mruby-simpletest matsumotory/mruby-uname
    matsumotory/mruby-userdata matsumotory/mruby-vedis'
copied='ksss/mruby-stringio mattn/mruby-base64 monochromegane/mruby-secure-random
    takahashim/mruby-forwardable'
for gem in $listed $copied fork/mruby-redis fork/mruby-stringio other/mruby-other; do
    case $gem in
    matsumotory/mruby-redis)
        repository "$gem" "spec.add_dependency 'mruby-pointer', github: 'matsumotory/mruby-pointer'" ;;
    *) repository "$gem" ;;
    esac
done

# The mrbgems/ under test, with the commits of these repositories in the list.
mkdir tree
cp -R "$root/mrbgems" tree/mrbgems
missing=
for gem in $listed; do
    grep -Eq "'$gem' => '[0-9a-f]{40}'" tree/mrbgems/v2-build.rb || missing="$missing $gem"
    sed "s#'$gem' => '[0-9a-f]*'#'$gem' => '$(commit "$gem" listed)'#" tree/mrbgems/v2-build.rb > v2-build.rb &&
        mv v2-build.rb tree/mrbgems/v2-build.rb
done

cat > Rakefile <<'RAKE'
load File.join(ENV['TREE_MRUBY'], 'Rakefile')
task :versions do
  MRuby.targets['host'].gems.each do |gem|
    puts "gem: #{gem.name} #{gem.dir.squeeze('/').sub("#{ENV['MRUBY_BUILD_DIR']}/repos/host/", 'clone:')}"
  end
  MRuby::Lockfile.write
end
RAKE

# build LINE...: a build with these lines in its build_config.rb, on top of what
# earlier builds left. The file out has its output, and status its result.
build() {
    {
        echo "MRuby::Build.new('host') do |conf|"
        echo '  conf.toolchain :gcc'
        printf '  %s\n' "$@"
        echo 'end'
    } > build_config.rb
    status=0
    TREE_MRUBY=$root/mruby MRUBY_CONFIG=$work/build_config.rb MRUBY_BUILD_DIR=$work/build \
        "$RAKE" -r "$work/tree/mrbgems/v2-build.rb" -f "$work/Rakefile" versions > out 2>&1 || status=$?
}
fresh() {
    rm -rf build build_config.rb.lock
    build "$@"
}

result() {
    cases=$((cases + 1))
    if [ -z "$2" ]; then
        echo "ok: $1"
    else
        echo "FAIL: $1: $2"
        sed 's/^/  | /' out | tail -8
        failed=1
    fi
}

# difference GEM COMMIT: what is wrong when the last build did not build the
# clone of the gem at this commit and did not write it to the lock.
difference() {
    name=${1#*/}
    if [ "$status" -ne 0 ]; then
        echo "the build exited with $status"
    elif ! grep -Fx "gem: $name clone:$name" out > /dev/null; then
        echo "the clone of $1 is not built"
    elif [ "$(git -C "build/repos/host/$name" rev-parse HEAD)" != "$2" ]; then
        echo "$1 is at $(git -C "build/repos/host/$name" log -1 --format=%s)"
    elif ! tr -d "'" < build_config.rb.lock | grep -F "commit: $2" > /dev/null; then
        echo "build_config.rb.lock does not have the commit of $1"
    fi
}
at() { result "$1" "$(difference "$2" "$(commit "$2" "$3")")"; }

# notices NAME TEXT: the last build printed one line about the lock, with TEXT;
# none when TEXT is empty.
notices() {
    lines=$(grep -c 'build_config.rb.lock' out)
    if [ -z "$2" ]; then
        result "$1" "$([ "$lines" -eq 0 ] || echo "the build prints a line about the lock")"
    elif [ "$lines" -ne 1 ]; then
        result "$1" "$lines lines about the lock"
    else
        result "$1" "$(grep -F -- "$2" out > /dev/null || echo "the line does not have: $2")"
    fi
}

redis="conf.gem github: 'matsumotory/mruby-redis'"
uname="conf.gem github: 'matsumotory/mruby-uname'"

: > out
result 'the list has every gem of matsumotory that the default build clones' "${missing:+no commit for$missing}"
unlisted=
for gem in $(sed -n "s/^ *conf\.gem github: '\([^']*\)'.*/\1/p" "$root/build_config.rb"); do
    [ -d "tree/mrbgems/${gem#*/}" ] || case " $(echo $listed) " in *" $gem "*) ;; *) unlisted="$unlisted $gem" ;; esac
done
result 'build_config.rb names no other gem of GitHub' "${unlisted:+$unlisted}"

set --
for gem in $listed; do set -- "$@" "conf.gem github: '$gem'"; done
fresh "$@"
for gem in $listed; do at "github: '$gem'" "$gem" listed; done
fresh "$redis"
at 'the dependency of a gem' matsumotory/mruby-pointer listed
notices 'a build without a lock says nothing about it' ''
fresh "conf.gem git: 'https://github.com/matsumotory/mruby-uname.git'" \
    "conf.gem git: 'https://github.com/matsumotory/mruby-mutex'" \
    "conf.gem git: 'git@github.com:matsumotory/mruby-vedis.git'" \
    "conf.gem git: 'ssh://git@github.com/matsumotory/mruby-userdata.git'"
at "git: 'https://github.com/OWNER/NAME.git'" matsumotory/mruby-uname listed
at "git: 'https://github.com/OWNER/NAME'" matsumotory/mruby-mutex listed
at "git: 'git@github.com:OWNER/NAME.git'" matsumotory/mruby-vedis listed
at "git: 'ssh://git@github.com/OWNER/NAME.git'" matsumotory/mruby-userdata listed
# github/ has no mruby/mgem-list, so a build that needs it stops.
fresh "conf.gem mgem: 'mruby-uname'" "conf.gem mgem: 'mutex'"
at "mgem: 'mruby-uname'" matsumotory/mruby-uname listed
at "mgem: 'mutex'" matsumotory/mruby-mutex listed

fresh "$redis, checksum_hash: '$(commit matsumotory/mruby-redis old)'"
at 'checksum_hash: names another commit' matsumotory/mruby-redis old
fresh "$redis, branch: 'dev'"
at 'branch: names a branch' matsumotory/mruby-redis dev
fresh "$redis, branch: 'master'"
at "branch: 'master' takes the head of the branch" matsumotory/mruby-redis new
fresh "conf.gem github: 'fork/mruby-redis'"
at 'a fork of another owner' fork/mruby-redis new
fresh "conf.gem git: 'https://github.com/fork/mruby-redis.git'"
at 'a fork of another owner with git:' fork/mruby-redis new
fresh "conf.gem github: 'other/mruby-other'"
at 'a gem that is not in the list' other/mruby-other new
fresh "$uname" "$uname" "$uname, branch: 'master'"
at 'the same gem three times' matsumotory/mruby-uname listed
fresh "$uname, branch: 'master'" "$uname"
at 'the same gem twice, first with its branch' matsumotory/mruby-uname new

# mruby builds the first line of a gem when it has canonical: true, whatever a
# later line has, and the later line changes neither the lock nor the clone.
fresh "$uname, canonical: true" "$uname, branch: 'dev'"
at 'canonical: true and a later line with a branch' matsumotory/mruby-uname listed
build "$uname, canonical: true" "$uname, branch: 'dev'"
at 'the next build with canonical: true and a later line with a branch' matsumotory/mruby-uname listed
notices 'the next build with canonical: true says nothing about the lock' ''
fresh "$uname, checksum_hash: '$(commit matsumotory/mruby-uname old)', canonical: true" "$uname"
at 'canonical: true with a commit and a later line without one' matsumotory/mruby-uname old
notices 'a later line without a commit says nothing about the lock' ''
fresh "$redis"
rm -rf build
build "conf.gem github: 'fork/mruby-redis', canonical: true" "$redis, branch: 'dev'"
at 'canonical: true for a fork and a later line with a branch' fork/mruby-redis new
fresh "conf.gem_clone_dir = '$work/build/repos/host/'" "$uname, canonical: true" "$uname, branch: 'dev'"
at 'canonical: true and a later line with a branch, in a gem_clone_dir that ends with a slash' matsumotory/mruby-uname listed

# A build on top of an earlier one. A build with branch: 'master' leaves what a
# version of ngx_mruby without the list left: a clone at depth 1 of the head of
# the day, and its commit in the lock.
fresh "$uname, branch: 'master'"
build "$uname"
at 'a clone at depth 1 of a later commit' matsumotory/mruby-uname listed
new=$(commit matsumotory/mruby-uname new)
notices 'the line about the lock' "conf.gem github: 'matsumotory/mruby-uname', checksum_hash: '$new'"
notices 'the line about the lock has both commits' \
    "matsumotory/mruby-uname is built at $(commit matsumotory/mruby-uname listed | cut -c 1-12), the commit of this version of ngx_mruby, not at $(echo "$new" | cut -c 1-12) of"
build "$uname"
at 'the next build' matsumotory/mruby-uname listed
notices 'the next build says nothing about the lock' ''
build "$uname, checksum_hash: '$new'"
at 'what that line says builds the commit of the lock' matsumotory/mruby-uname new
build "$uname, branch: 'dev'"
at 'a branch in place of a commit' matsumotory/mruby-uname dev
notices 'a branch in place of a commit says nothing about the lock' ''
build "$uname, branch: 'dev'"
at 'the next build of the branch' matsumotory/mruby-uname dev

# branch: with the commit of an earlier build of the same branch.
head_of_branch='remove mruby/build and the entry of the gem in build_config.rb.lock'
fresh "$uname"
build "$uname, branch: 'master'"
at "branch: 'master' after a build without it" matsumotory/mruby-uname listed
notices "branch: 'master' after a build without it says how to build the head" "$head_of_branch"
rm build_config.rb.lock
build "$uname, branch: 'master'"
at "branch: 'master' with the clone and no lock" matsumotory/mruby-uname listed
notices "branch: 'master' with the clone and no lock says how to build the head" "$head_of_branch"
rm -rf build
build "$uname, branch: 'master'"
at "branch: 'master' with the lock and no clone" matsumotory/mruby-uname listed
notices "branch: 'master' with the lock and no clone says how to build the head" "$head_of_branch"
rm -rf build build_config.rb.lock
build "$uname, branch: 'master'"
at "branch: 'master' without both" matsumotory/mruby-uname new
notices "branch: 'master' without both says nothing about the lock" ''

# earlier: clones at depth 1 of the first commit, with its lock.
earlier() {
    rm -rf build build_config.rb.lock
    mkdir -p build/repos/host
    git -C github/matsumotory/mruby-uname.git branch -f day "$(commit matsumotory/mruby-uname old)"
    git clone -q --depth 1 --branch day https://github.com/matsumotory/mruby-uname.git build/repos/host/mruby-uname 2> /dev/null
    cat > build_config.rb.lock <<LOCK
---
builds:
  host:
    https://github.com/matsumotory/mruby-uname.git:
      url: https://github.com/matsumotory/mruby-uname.git
      branch: master
      commit: '$(commit matsumotory/mruby-uname old)'
LOCK
}
earlier
build "$uname"
at 'a clone at depth 1 of an earlier commit' matsumotory/mruby-uname listed
earlier
rm build_config.rb.lock
build "$uname"
at 'a clone at depth 1 without the lock' matsumotory/mruby-uname listed
earlier
rm -rf build
build "$uname"
at 'the lock without the clone' matsumotory/mruby-uname listed
earlier
build "$uname, checksum_hash: '$(commit matsumotory/mruby-uname dev)'"
at 'a commit of build_config.rb that the clone does not have' matsumotory/mruby-uname dev

# Clones of another user, such as those of a source tree that root builds in a
# container. git has this variable for its own tests. safe.directory has the
# repositories that stand for GitHub, where the fetch reads.
for gem in $listed; do
    git config --file "$work/.gitconfig" --add safe.directory "$work/github/$gem.git"
    git config --file "$work/.gitconfig" --add safe.directory "$work/github/$gem.git/.git"
done
earlier
GIT_TEST_ASSUME_DIFFERENT_OWNER=1
export GIT_TEST_ASSUME_DIFFERENT_OWNER
build "$uname"
unset GIT_TEST_ASSUME_DIFFERENT_OWNER
at 'a clone of another user without the commit' matsumotory/mruby-uname listed
# Without network. git takes a commit that the clone has without a connection,
# so the line about the fetch tells whether the build saw the commit there.
github nowhere
GIT_TEST_ASSUME_DIFFERENT_OWNER=1
export GIT_TEST_ASSUME_DIFFERENT_OWNER
build "$uname"
unset GIT_TEST_ASSUME_DIFFERENT_OWNER
at 'a clone of another user with the commit' matsumotory/mruby-uname listed
result 'a clone of another user with the commit is not fetched' \
    "$(grep '^ngx_mruby: fetching' out > /dev/null && echo 'the build fetches it')"
github github

# Without network.
earlier
github nowhere
build "$uname"
result 'a clone without the commit and no network: the build stops' "$([ "$status" -ne 0 ] || echo 'the build went on')"
for text in "$work/build/repos/host/mruby-uname" "$(commit matsumotory/mruby-uname listed)" \
    https://github.com/matsumotory/mruby-uname.git 'rm -rf mruby/build'; do
    result "the error has ${text#"$work"/}" "$(grep 'ngx_mruby: .*could not fetch' out | grep -F -- "$text" > /dev/null || echo 'it does not')"
done
github github
build "$redis"
github nowhere
build "$redis"
at 'a clone with the commit and no network' matsumotory/mruby-redis listed
github github

# The copies under mrbgems/.
copy_is() {
    result "$1" "$(
        if [ "$status" -ne 0 ]; then
            echo "the build exited with $status"
        elif ! grep -Fx "gem: $2 $work/tree/mrbgems/$2" out > /dev/null; then
            echo "mrbgems/$2 is not built"
        elif [ -d "build/repos/host/$2" ] || [ -d build/repos/host/mgem-list ]; then
            echo "the build makes a clone"
        fi
    )"
}
for kind in github git mgem; do
    set --
    for gem in $copied; do
        case $kind in
        github) set -- "$@" "conf.gem github: '$gem'" ;;
        git) set -- "$@" "conf.gem git: 'https://github.com/$gem.git'" ;;
        mgem) set -- "$@" "conf.gem mgem: '${gem#*/}'" ;;
        esac
    done
    fresh "$@"
    for gem in $copied; do copy_is "the copy of $gem for $kind:" "${gem#*/}"; done
done
for gem in $copied; do
    result "the README of mrbgems/${gem#*/} names its commit" \
        "$(grep -Eq '^at commit `[0-9a-f]{40}`' "tree/mrbgems/${gem#*/}/README.md" 2> /dev/null || echo 'it does not')"
done
fresh "conf.gem './tree/mrbgems/mruby-acme-client'"
copy_is 'the copy for a dependency without a repository' mruby-forwardable
fresh "conf.gem github: 'fork/mruby-stringio'"
at 'a fork of a gem that has a copy' fork/mruby-stringio new
fresh "conf.gem github: 'ksss/mruby-stringio', checksum_hash: '$(commit ksss/mruby-stringio old)'"
at 'checksum_hash: of a gem that has a copy' ksss/mruby-stringio old
fresh "conf.gem github: 'ksss/mruby-stringio', branch: 'dev'"
at 'branch: of a gem that has a copy' ksss/mruby-stringio dev
build "conf.gem github: 'ksss/mruby-stringio', branch: 'master'"
at 'another branch of a gem that has a copy' ksss/mruby-stringio new

# Two lines for a gem that has a copy.
stringio="conf.gem github: 'ksss/mruby-stringio'"
fresh "$stringio, branch: 'dev'" "$stringio"
at 'a gem that has a copy, first with a branch and then without one' ksss/mruby-stringio dev
# The last line prints the gems before mruby keeps one for each name.
fresh "$stringio" "$stringio, branch: 'dev'" 'puts "directories: #{conf.gems.map(&:dir).grep(/stringio/).size}"'
at 'a gem that has a copy, first without a branch and then with one' ksss/mruby-stringio dev
result 'the build does not have the copy as well' \
    "$(grep -Fx 'directories: 1' out > /dev/null || echo 'it does not have one directory for the gem')"
fresh "$stringio, checksum_hash: '$(commit ksss/mruby-stringio old)', canonical: true" "conf.gem mgem: 'mruby-stringio'"
at 'a gem that has a copy, first with a commit and then without one' ksss/mruby-stringio old
fresh "$stringio, branch: 'dev', canonical: true" "$stringio, branch: 'master'"
at 'a gem that has a copy, with canonical: true and two branches' ksss/mruby-stringio dev
fresh "conf.gem mgem: 'mruby-secure-random', canonical: true" \
    "conf.gem github: 'monochromegane/mruby-secure-random', branch: 'dev'"
copy_is 'the copy with canonical: true and a later line with a branch' mruby-secure-random
fork="conf.gem github: 'fork/mruby-stringio'"
fresh "$stringio, canonical: true" "$fork"
copy_is 'the copy with canonical: true and a later line with a fork' mruby-stringio
fresh "conf.gem mgem: 'mruby-stringio', canonical: true" "$fork" "$fork, branch: 'dev'"
copy_is 'the copy with canonical: true and two later lines with a fork' mruby-stringio
fresh "$stringio, canonical: true" "conf.gem bitbucket: 'fork/mruby-stringio'"
copy_is 'the copy with canonical: true and a later line with bitbucket:' mruby-stringio
# Without canonical: true, mruby stops, as it does for two clones.
fresh "$stringio" "$fork"
result 'the copy and a later line with a fork: the build stops' \
    "$(grep -F 'Conflicting gem definitions' out > /dev/null || echo 'it does not name the conflict')"

echo "$cases cases, $([ "$failed" -eq 0 ] && echo 'all passed' || echo 'some failed')"
exit "$failed"
