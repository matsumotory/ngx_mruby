#!/bin/sh
#
# Download the source tarball of an nginx or OpenSSL version and check it.
# build.sh and test.sh call it.
#
#   sh fetch_source.sh NAME DIR      # nginx-1.31.11.tar.gz or openssl-1.1.1w.tar.gz, to DIR/NAME
#   sh fetch_source.sh --check FILE  # check a downloaded file; a version that is not in the table fails
#
# The table below has the SHA-256 of the versions that this repository
# names. A tarball of the table must have its SHA-256: another one is
# removed, and the script fails. A tarball of another version is downloaded
# as well, and one line says that it was not checked.
#
# The downloads are over https. When https fails, an nginx version of the
# table is downloaded over http, because its content is checked. An OpenSSL
# source needs https: www.openssl.org redirects http to https.
#
# To add a version, check the signature of its tarball with the keys of the
# publisher (https://nginx.org/en/pgp_keys.html,
# https://openssl-library.org/source/), and add its line of sha256sum.

set -eu

table() {
    cat <<'SUMS'
70a9423c0adb82c6092ce2aed7b724c0fb5a50ca15749b1be36f5d76eb19915e  nginx-1.31.11.tar.gz
ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039  nginx-1.30.9.tar.gz
2c96a946bfb0882a21744ed429770a2123ae1828c7c48665092993ddee91a918  nginx-1.28.3.tar.gz
69ee2b237744036e61d24b836668aad3040dda461fe6f570f1787eab570c75aa  nginx-1.26.3.tar.gz
77a2541637b92a621e3ee76776c8b7b40cf6d707e69ba53a940283e30ff2f55d  nginx-1.24.0.tar.gz
cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62  openssl-4.1.1.tar.gz
809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03  openssl-3.5.10.tar.gz
603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a  openssl-3.5.9.tar.gz
cf3098950cb4d853ad95c0841f1f9c6d3dc102dccfcacd521d93925208b76ac8  openssl-1.1.1w.tar.gz
SUMS
}

say() {
    echo "fetch_source.sh: $*" >&2
}

usage() {
    echo "usage: sh fetch_source.sh NAME DIR, or sh fetch_source.sh --check FILE" >&2
    exit 2
}

# The last form needs only ruby, which the build needs as well.
sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum < "$1" | cut -d ' ' -f 1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 < "$1" | cut -d ' ' -f 1
    else
        ruby -rdigest -e 'puts Digest::SHA256.file(ARGV[0]).hexdigest' "$1"
    fi
}

# download URL FILE. Both commands give up when nothing arrives for 20
# seconds: without a limit, wget would try for over 40 minutes where packets
# to port 443 are dropped. After a download over https, GNU wget remembers
# that nginx.org asks for https (HSTS) and turns http into https, unless it
# has --no-hsts. wget2 does the same; its help names only --hsts.
download() {
    if command -v wget >/dev/null 2>&1; then
        hsts=
        case "$1 $(wget --help 2>&1)" in
            http:*-hsts*) hsts=--no-hsts ;;
        esac
        wget $hsts -T 20 -t 2 -O "$2" "$1"
    else
        curl --connect-timeout 20 --speed-time 20 -fL -o "$2" "$1"
    fi
}

# check FILE NAME: FILE has the SHA-256 that the table has for NAME.
check() {
    actual=$(sha256 "$1")
    if [ "$actual" != "$expected" ]; then
        say "the SHA-256 of $2 is $actual, not $expected: the source is not used"
        return 1
    fi
    say "$2 has the SHA-256 of the table"
}

[ "$#" -eq 2 ] || usage
if [ "$1" = --check ]; then
    name=${2##*/}
else
    name=$1
fi
expected=$(table | awk -v name="$name" '$2 == name { print $1 }')

if [ "$1" = --check ]; then
    if [ -z "$expected" ]; then
        say "$name is not in the table of SHA-256 sums"
        exit 1
    fi
    check "$2" "$name"
    exit
fi

case "$name" in
    nginx-*.tar.gz) url=nginx.org/download/$name http=yes ;;
    openssl-*.tar.gz) url=www.openssl.org/source/$name http=no ;;
    *) usage ;;
esac

# The file gets its name only when it may be used.
part=$2/$name.part
trap 'rm -f "$part"' EXIT
if ! download "https://$url" "$part"; then
    if [ "$http" = no ]; then
        say "$name could not be downloaded over https"
        exit 1
    elif [ -z "$expected" ]; then
        say "$name could not be downloaded over https, and it is not in the table of SHA-256 sums, so it is not downloaded over http"
        exit 1
    fi
    say "$name could not be downloaded over https; trying http, its SHA-256 is checked"
    download "http://$url" "$part"
fi
if [ -n "$expected" ]; then
    check "$part" "$name"
else
    say "$name is not in the table of SHA-256 sums: it was not checked"
fi
mv "$part" "$2/$name"
