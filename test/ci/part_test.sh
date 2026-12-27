#!/bin/sh
#
# Cases for test/t/cases/_part.rb, which splits the case files for TEST_SH_PART
# of test.sh, and for the parts that .github/workflows/test.yml runs. Exits 1
# when one of them is wrong.
#
#   sh test/ci/part_test.sh

set -u

cd "$(dirname "$0")/../.."
part=test/t/cases/_part.rb
failed=0
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT

ok() { echo "ok: $1"; }
fail() { echo "FAIL: $1"; failed=1; }

# The cases that test.sh runs.
(cd test/t/cases && ls -- *.rb | grep -v '^_') | LC_ALL=C sort > "$tmp/all"

# Every case is in exactly one of the N parts, also with more parts than
# some of the weights would fill.
for n in 1 2 3 7; do
    : > "$tmp/parts"
    k=1
    while [ "$k" -le "$n" ]; do
        ruby "$part" "$k/$n" test/t/cases >> "$tmp/parts" || fail "$k/$n fails"
        k=$((k + 1))
    done
    if LC_ALL=C sort "$tmp/parts" | cmp -s - "$tmp/all"; then
        ok "every case is in exactly one of $n parts"
    else
        fail "the $n parts are not the case files, each once"
        LC_ALL=C sort "$tmp/parts" | diff "$tmp/all" -
    fi
done

# A file that the table does not list is in a part, and a helper is in none.
mkdir "$tmp/cases"
: > "$tmp/cases/a.rb"
: > "$tmp/cases/b.rb"
: > "$tmp/cases/_helper.rb"
: > "$tmp/cases/c.txt"
got=$( (ruby "$part" 1/2 "$tmp/cases"; ruby "$part" 2/2 "$tmp/cases") | LC_ALL=C sort | tr '\n' ' ')
if [ "$got" = "a.rb b.rb " ]; then
    ok "unlisted cases are split, helpers are not"
else
    fail "unlisted cases: got '$got'"
fi

# The names of the table are case files, so that a renamed case keeps its
# weight.
missing=$(ruby -e 'require File.expand_path(ARGV[0]); puts SuitePart::WEIGHTS.keys - SuitePart.cases("test/t/cases")' "$part")
if [ -z "$missing" ]; then
    ok "every name of the table is a case file"
else
    fail "no case file for: $missing"
fi

# test.yml writes the parts of the cells under valgrind one by one: each list
# has every part of the suite, or some cases would run in no job. And these
# parts take about the same time by the weights: the longest one takes at most
# 1.3 times the average.
if parts=$(ruby -e '
  lines = File.readlines(ARGV[0]).reject { |line| line.lstrip.start_with?("#") }
  listed = lines.join.scan(/"(\d+)\/(\d+)"/).map { |k, n| [n.to_i, k.to_i] }.tally
  n = listed.keys.map(&:first).max.to_i
  puts n
  exit n > 0 && listed.keys.sort == (1..n).map { |k| [n, k] } && listed.values.uniq.size == 1
' .github/workflows/test.yml); then
    ok "test.yml runs each of the $parts parts of a cell under valgrind"
    if seconds=$(ruby -e '
      require File.expand_path(ARGV[0])
      loads = SuitePart.split(SuitePart.cases("test/t/cases"), ARGV[1].to_i).map do |names|
        names.sum { |name| SuitePart::WEIGHTS.fetch(name, SuitePart::DEFAULT_WEIGHT) }
      end
      loads[0] += SuitePart::MAIN_WEIGHT
      puts loads.join(", ")
      exit loads.max * loads.size <= loads.sum * 1.3
    ' "$part" "$parts"); then
        ok "the $parts parts take about the same time by the weights: $seconds seconds"
    else
        fail "the $parts parts differ too much by the weights: $seconds seconds"
    fi
else
    fail "test.yml does not list each part of the suite as often as the others"
fi

# A value that is not K/N with 1 <= K <= N stops.
for v in 0/2 3/2 1/0 0/0 1 1/ /2 a/2 1/b -1/2 1/2/3 01/2 ' 1/2' '1/2 '; do
    if ruby "$part" "$v" > /dev/null 2>&1; then
        fail "'$v' is accepted"
    else
        ok "'$v' stops"
    fi
done
for v in 1/1 1/2 2/2 10/10; do
    if ruby "$part" "$v" > /dev/null 2>&1; then
        ok "'$v' is accepted"
    else
        fail "'$v' stops"
    fi
done

exit "$failed"
