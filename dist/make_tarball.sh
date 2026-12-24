#!/bin/sh
#
# Make the source tarball of a 3.x release: the tree of a commit, with the
# sources that its build would otherwise download from GitHub
# ("Building from the source tarball" in docs/install/README.md):
#
# - each third-party mrbgem of build_config.rb.lock, at the commit that the
#   lock records, in the directory where mruby's build clones it
#   (mruby/build/repos/<build>/<gem>);
# - the hiredis that matsumotory/mruby-redis builds, at the tag and the
#   commit that the gem's mrbgem.rake names, in the directory where the gem
#   clones it (mruby/build/host/mrbgems/mruby-redis/hiredis-<tag>).
#
# Each of them is a git repository that holds only that commit, because
# mruby's build checks a gem out at the commit of the lock and mruby-redis
# checks the commit of hiredis: with the repositories in place, the build
# clones nothing and needs no network. bundled_sources.json at the top of
# the tree lists the sources of other projects that the tarball holds: these
# repositories, mruby, NDK, and those of dist/vendored_sources.json, which
# are inside the tree of ngx_mruby or of a gem. An entry has the path, the
# repository, the commit or the version where it is known, the license with
# its file, and "linked": whether the modules contain it (the gems of
# mruby's test build are only in the client of the suite). The license file
# of an archive is named by the place where the archive unpacks it.
#
# dist/vendored_sources.json is written by hand. The script stops when it
# has no entry for a gem of another author in mrbgems/, when an entry names
# a commit that the README.md of its gem does not, when a path or a license
# file is not there, or when the files of Prism are not those of the commit
# of its entry.
#
#   sh dist/make_tarball.sh COMMIT VERSION OUT_DIR
#
# COMMIT is a commit of the checkout that runs the script, VERSION the
# version in the name (3.0.0, 3.0.0-beta.1). Writes
# OUT_DIR/ngx_mruby-VERSION.tar.gz, whose top directory is
# ngx_mruby-VERSION/, and prints its path and its sha256. Needs git, ruby,
# GNU tar, gzip, sha256sum and access to github.com. dist/Dockerfile builds
# the tree of the tarball without network.

set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: sh dist/make_tarball.sh COMMIT VERSION OUT_DIR" >&2
    exit 2
fi
commit=$(git rev-parse --verify "$1^{commit}")
version=$2
case "$version" in
    '' | *[!A-Za-z0-9.+-]*)
        echo "make_tarball.sh: VERSION must be like 3.0.0 or 3.0.0-beta.1, not '$version'" >&2
        exit 2 ;;
esac
mkdir -p "$3"
out=$(cd "$3" && pwd)
top=ngx_mruby-$version
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

git archive --format=tar --prefix="$top/" "$commit" | tar -x -C "$stage"
tree=$stage/$top
if [ ! -f "$tree/build_config.rb.lock" ]; then
    echo "make_tarball.sh: $commit has no build_config.rb.lock; the tarball bundles the gems at the commits of the lock" >&2
    exit 1
fi

# fetch_commit DIR URL REF COMMIT: a repository in DIR that holds COMMIT
# alone, checked out (detached). REF is what is fetched (a commit or a
# tag); the commit that it gives must be COMMIT.
fetch_commit() {
    dir=$1 url=$2 ref=$3 want=$4
    mkdir -p "$dir"
    git -C "$dir" init -q
    git -C "$dir" fetch -q --depth 1 "$url" "$ref"
    git -C "$dir" -c advice.detachedHead=false checkout -q --detach FETCH_HEAD
    got=$(git -C "$dir" rev-parse HEAD)
    if [ "$got" != "$want" ]; then
        echo "make_tarball.sh: $url $ref gave $got, not $want" >&2
        exit 1
    fi
    if [ -f "$dir/.gitmodules" ]; then
        echo "make_tarball.sh: $url has submodules, which the tarball does not bundle" >&2
        exit 1
    fi
    # The sample hooks of git init are not part of the source.
    rm -rf "$dir/.git/hooks"
}

# license_file DIR: the first license file at the top of DIR, or else the
# README at the top that states the license (some gems state it there and
# in the license field of their mrbgem.rake only), or nothing.
license_file() {
    f=$(find "$1" -maxdepth 1 -type f \( -iname 'license*' -o -iname 'licence*' \
        -o -iname 'copying*' -o -iname 'mit-license*' \) | LC_ALL=C sort | head -n 1)
    if [ -z "$f" ]; then
        f=$(find "$1" -maxdepth 1 -type f -iname 'readme*' -exec grep -il 'license' {} + | LC_ALL=C sort | head -n 1)
    fi
    printf '%s\n' "$f"
}

# The gems of the lock, one line per build and gem: the build, the URL,
# the commit and the directory name that mruby's build gives the clone
# (the last word of the URL without .git, as in fromGit! of
# mruby/lib/mruby/build/load_gems.rb).
gems=$(ruby -ryaml -e '
  lock = YAML.load_file(ARGV[0])
  lock.fetch("builds").each do |build, gems|
    gems.each do |url, entry|
      name = url.match(/([-\w]+)(\.[-\w]+|)$/).to_a[1]
      puts [build, url, entry.fetch("commit"), name].join(" ")
    end
  end' "$tree/build_config.rb.lock")

manifest=$stage/manifest.tsv
mruby_version=$(ruby -ryaml -e 'puts YAML.load_file(ARGV[0]).dig("mruby", "version")' "$tree/build_config.rb.lock")
ndk_version=$(sed -n 's/^#define[[:space:]]*NDK_VERSION[[:space:]]*"\(.*\)".*/\1/p' "$tree/dependence/ngx_devel_kit/src/ndk.h")
printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    mruby https://github.com/mruby/mruby "" "$mruby_version" MIT mruby/LICENSE \
    dependence/ngx_devel_kit https://github.com/vision5/ngx_devel_kit "" "$ndk_version" BSD-3-Clause dependence/ngx_devel_kit/LICENSE \
    > "$manifest"

while read -r build url gem_commit name; do
    [ -n "$build" ] || continue
    rel=mruby/build/repos/$build/$name
    echo "make_tarball.sh: $rel: $url $gem_commit"
    fetch_commit "$tree/$rel" "$url" "$gem_commit" "$gem_commit"
    lic=$(sed -n "s/^[[:space:]]*spec\.license[[:space:]]*=[[:space:]]*['\"]\([^'\"]*\)['\"].*/\1/p" "$tree/$rel/mrbgem.rake" | head -n 1)
    file=$(license_file "$tree/$rel")
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$rel" "${url%.git}" "$gem_commit" "" "$lic" "${file#"$tree/"}" >> "$manifest"
done <<EOF
$gems
EOF

# hiredis, as mrbgem.rake of mruby-redis names it.
redis_rake=$tree/mruby/build/repos/host/mruby-redis/mrbgem.rake
if [ -f "$redis_rake" ]; then
    hiredis_tag=$(sed -n "s/^[[:space:]]*hiredis_default_version[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" "$redis_rake")
    hiredis_commit=$(sed -n "s/^[[:space:]]*hiredis_default_commit[[:space:]]*=[[:space:]]*'\([0-9a-f]*\)'.*/\1/p" "$redis_rake")
    if [ -z "$hiredis_tag" ] || [ -z "$hiredis_commit" ]; then
        echo "make_tarball.sh: $redis_rake names no hiredis tag and commit (hiredis_default_version, hiredis_default_commit)" >&2
        exit 1
    fi
    rel=mruby/build/host/mrbgems/mruby-redis/hiredis-$hiredis_tag
    echo "make_tarball.sh: $rel: https://github.com/redis/hiredis $hiredis_tag $hiredis_commit"
    fetch_commit "$tree/$rel" https://github.com/redis/hiredis.git "refs/tags/$hiredis_tag" "$hiredis_commit"
    file=$(license_file "$tree/$rel")
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$rel" https://github.com/redis/hiredis "$hiredis_commit" "$hiredis_tag" BSD-3-Clause "${file#"$tree/"}" >> "$manifest"
fi

# The sources inside the tree of ngx_mruby or of a gem, which no lock
# records (dist/vendored_sources.json).
vendored=$tree/dist/vendored_sources.json
for rake in "$tree"/mrbgems/*/mrbgem.rake; do
    gem=${rake#"$tree/"}
    gem=${gem%/mrbgem.rake}
    if ! grep -q "spec.authors = 'MATSUMOTO Ryosuke'" "$rake" && ! grep -qF "\"path\": \"$gem\"" "$vendored"; then
        echo "make_tarball.sh: dist/vendored_sources.json has no entry for $gem, a gem of another author" >&2
        exit 1
    fi
done
ruby -rjson -e '
  tree = ARGV[1]
  JSON.parse(File.read(ARGV[0])).each do |row|
    path, commit, license = row.values_at("path", "commit", "license_file")
    problem =
      if !File.exist?("#{tree}/#{path}")
        "is not in the tree"
      elsif !File.file?("#{tree}/#{license}") &&
            !system("tar", "-tzf", "#{tree}/#{path}", license.delete_prefix("#{File.dirname(path)}/"),
                    %i[out err] => File::NULL)
        "has no license file #{license}"
      elsif commit && path =~ %r{\Amrbgems/[^/]+} && !File.read("#{tree}/#{$&}/README.md").include?(commit[0, 12])
        "names the commit #{commit}, and #{$&}/README.md does not"
      end
    abort "make_tarball.sh: dist/vendored_sources.json: #{path} #{problem}" if problem
  end' "$vendored" "$tree"

# vendor-mruby-prism copies the files of one commit of ruby/prism unchanged.
prism=mruby/mrbgems/mruby-compiler/lib/prism
prism_commit=$(ruby -rjson -e 'puts JSON.parse(File.read(ARGV[0])).find { |r| r["path"] == ARGV[1] }.fetch("commit")' "$vendored" "$prism")
echo "make_tarball.sh: $prism: https://github.com/ruby/prism $prism_commit"
fetch_commit "$stage/prism" https://github.com/ruby/prism "$prism_commit" "$prism_commit"
git ls-tree -r --full-tree "$commit:$prism" | LC_ALL=C sort > "$stage/prism-tree"
git -C "$stage/prism" ls-tree -r --full-tree HEAD | LC_ALL=C sort > "$stage/prism-upstream"
differs=$(LC_ALL=C comm -23 "$stage/prism-tree" "$stage/prism-upstream")
if [ -n "$differs" ]; then
    echo "make_tarball.sh: files of $prism are not those of the commit $prism_commit in dist/vendored_sources.json:" >&2
    printf '%s\n' "$differs" >&2
    exit 1
fi

ruby -rjson -e '
  keys = %w[path repository commit version license license_file]
  rows = File.readlines(ARGV[0], chomp: true).map do |line|
    row = keys.zip(line.split("\t", -1)).to_h.reject { |_, v| v.empty? }
    row.merge("linked" => !row["path"].start_with?("mruby/build/repos/test/"))
  end
  rows += JSON.parse(File.read(ARGV[4]))
  missing = rows.reject { |r| r["license_file"] }.map { |r| r["path"] }
  warn "make_tarball.sh: no license file in #{missing.join(", ")}" unless missing.empty?
  doc = { "ngx_mruby" => ARGV[1], "commit" => ARGV[2], "bundled" => rows }
  File.write(ARGV[3], JSON.pretty_generate(doc) + "\n")' \
    "$manifest" "$version" "$commit" "$tree/bundled_sources.json" "$vendored"

# The order of the files, their owners and the gzip header do not depend on
# the machine. The files of the gems' .git directories carry the time of
# the run, so two runs do not give the same bytes.
tarball=$out/$top.tar.gz
tar --sort=name --owner=0 --group=0 --numeric-owner -C "$stage" -cf - "$top" | gzip -9n > "$tarball"
echo "make_tarball.sh: $tarball"
sha256sum "$tarball"
