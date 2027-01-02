#!/bin/sh
#
# Cases for test/ci/apt_install.sh, with programs of the names sudo, timeout
# and apt-get that only write down how they were called. Exits 1 when an
# answer is wrong.
#
#   sh test/ci/apt_install_test.sh

set -eu

cd "$(dirname "$0")/../.."
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
failed=0

mkdir "$dir/bin"
# timeout -k 10 LIMIT apt-get ...: the tries whose numbers are in $SLOW reach
# their limit (exit status 124), the others run the command.
cat > "$dir/bin/timeout" <<'END'
#!/bin/sh
shift 2
limit=$1; shift
echo x >> "$CALLS.tries"
n=$(wc -l < "$CALLS.tries" | tr -d ' ')
echo "limit $limit, $(wc -l < "$APT_MIRRORS" | tr -d ' ') mirrors" >> "$CALLS"
case " $SLOW " in *" $n "*) echo "  stopped: $*" >> "$CALLS"; exit 124 ;; esac
exec "$@"
END
cat > "$dir/bin/apt-get" <<'END'
#!/bin/sh
echo "  apt-get $*" >> "$CALLS"
END
# BSD sed wants an argument after -i
cat > "$dir/bin/sudo" <<'END'
#!/bin/sh
if [ "$1" = sed ]; then shift 2; sed "$1" "$2" > "$2.new" && mv "$2.new" "$2"; else exec "$@"; fi
END
chmod +x "$dir"/bin/*

# expect NAME SLOW STATUS: runs the script for two packages and compares what
# it called with the lines on standard input.
expect() {
    name=$1 slow=$2 status=$3
    cat > "$dir/expected"
    : > "$dir/calls"; : > "$dir/calls.tries"
    printf 'http://a.example/\tpriority:1\nhttps://b.example/\tpriority:2\n' > "$dir/mirrors"
    got=0
    PATH="$dir/bin:$PATH" CALLS="$dir/calls" APT_MIRRORS="$dir/mirrors" SLOW=$slow \
        sh test/ci/apt_install.sh one two > "$dir/out" 2>&1 || got=$?
    if [ "$got" = "$status" ] && diff "$dir/expected" "$dir/calls" > "$dir/diff"; then
        echo "ok: $name"
    else
        echo "FAIL: $name (exit status $got, expected $status)"
        cat "$dir/diff" "$dir/out"
        failed=1
    fi
}

expect "a fast mirror: one try each, and the installation without a limit" "" 0 <<'END'
limit 60, 2 mirrors
  apt-get -q -y update
limit 60, 2 mirrors
  apt-get -q -y install --download-only one two
  apt-get -qq -y install --no-download one two
END

expect "a slow first mirror: it is left out from the second try on" "2" 0 <<'END'
limit 60, 2 mirrors
  apt-get -q -y update
limit 60, 2 mirrors
  stopped: apt-get -q -y install --download-only one two
limit 180, 1 mirrors
  apt-get -q -y install --download-only one two
  apt-get -qq -y install --no-download one two
END

expect "the list without the first mirror stays for the next command" "1" 0 <<'END'
limit 60, 2 mirrors
  stopped: apt-get -q -y update
limit 180, 1 mirrors
  apt-get -q -y update
limit 60, 1 mirrors
  apt-get -q -y install --download-only one two
  apt-get -qq -y install --no-download one two
END

expect "every try too slow: the script fails, and nothing is installed" "2 3 4" 1 <<'END'
limit 60, 2 mirrors
  apt-get -q -y update
limit 60, 2 mirrors
  stopped: apt-get -q -y install --download-only one two
limit 180, 1 mirrors
  stopped: apt-get -q -y install --download-only one two
limit 180, 1 mirrors
  stopped: apt-get -q -y install --download-only one two
END

exit "$failed"
