#!/bin/sh
#
# Runs build.sh or test.sh of this checkout up to nginx's configure, with
# commands of its own in place of wget, curl, make and ./configure, and
# prints what they did. test/t/cases/source_download.rb runs it; it uses no
# network and changes nothing in the checkout.
#
#   sh test/t/cases/_source_download.sh SCRIPT NAME CONTENT [HTTPS [WGET]]
#
# SCRIPT is build.sh or test.sh. NAME is the source to download, as
# nginx-1.31.11 or openssl-1.1.1w; with an OpenSSL source, the nginx source
# is already there. The downloads return a tarball made here: CONTENT
# "other" is a tarball that the publisher did not make, and "known" the
# same tarball with its SHA-256 in the table of fetch_source.sh. HTTPS "off"
# makes every download over https fail. WGET "wget2" gives --help the line of
# wget2, which names --hsts only, although it takes --no-hsts as well.
#
# The output, one key=value line each:
#   exit        the exit status of SCRIPT
#   urls        the URLs that were requested, in order
#   extracted   yes when the source was extracted
#   configured  yes when SCRIPT went on to ./configure
#   left        the files that the download left in the build directory
#   message     the lines of fetch_source.sh
set -eu

script=$1 name=$2 content=$3 https=${4:-on}
case "${5:-wget}" in
    wget2) help='  --hsts  Use HTTP Strict Transport Security (HSTS). (default: on)' ;;
    *) help='  --no-hsts  disable HSTS' ;;
esac
root=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/tree/build" "$work/served/$name"

# The environment of the run of test.sh, or of the job, that runs this case.
unset BUILD_DYNAMIC_MODULE NGINX_SRC_ENV OPENSSL_SRC_VERSION NGINX_CONFIG_OPT_ENV \
    ONLY_BUILD_NGX_MRUBY TEST_SH_PART NGINX_EXTRA_LD_OPT

cp "$script" "$work/tree/"
if [ -e fetch_source.sh ]; then
    cp fetch_source.sh "$work/tree/"
fi
echo 'exit 0' > "$work/served/$name/config"
echo 'exit 0' > "$work/served/$name/configure"
chmod +x "$work/served/$name/config" "$work/served/$name/configure"
(cd "$work/served" && tar czf "$name.tar.gz" "$name")

nginx=1.31.11
case "$name" in
    nginx-*) nginx=${name#nginx-} ;;
    openssl-*)
        OPENSSL_SRC_VERSION=${name#openssl-}
        export OPENSSL_SRC_VERSION
        mkdir "$work/tree/build/nginx-$nginx" ;;
esac
{
    echo "NGINX_SRC_MAJOR=$(echo "$nginx" | cut -d. -f1)"
    echo "NGINX_SRC_MINOR=$(echo "$nginx" | cut -d. -f2)"
    echo "NGINX_SRC_PATCH=$(echo "$nginx" | cut -d. -f3)"
    echo "NGINX_SRC_VER=nginx-$nginx"
} > "$work/tree/nginx_version"

if [ "$content" = known ]; then
    sum=$(ruby -rdigest -e 'puts Digest::SHA256.file(ARGV[0]).hexdigest' "$work/served/$name.tar.gz")
    sed "s/^[0-9a-f]*  $name\.tar\.gz\$/$sum  $name.tar.gz/" fetch_source.sh > "$work/tree/fetch_source.sh"
fi

# wget and curl: the options that take a value, and the URL. Like GNU wget
# after a download over https from nginx.org, whose answers ask for it
# (HSTS), wget asks for a URL of http over https, unless it has --no-hsts.
cat > "$work/bin/wget" <<STUB
#!/bin/sh
out= hsts=on
while [ "\$#" -gt 0 ]; do
    case "\$1" in
        -O | -o) out=\$2; shift 2 ;;
        -T | -t | --connect-timeout | --speed-time) shift 2 ;;
        --help) echo '$help'; exit 0 ;;
        --no-hsts) hsts=off; shift ;;
        -*) shift ;;
        *) url=\$1; shift ;;
    esac
done
case "\$hsts \$url" in "on http:"*) url=https:\${url#http:} ;; esac
echo "\$url" >> "$work/urls"
case "$https \$url" in "off https:"*) exit 4 ;; esac
cp "$work/served/\${url##*/}" "\${out:-\${url##*/}}"
STUB
cp "$work/bin/wget" "$work/bin/curl"
echo 'exit 0' > "$work/bin/make"
cp "$work/bin/make" "$work/bin/gmake"
echo "touch '$work/configured'; exit 1" > "$work/tree/configure"
chmod +x "$work"/bin/* "$work/tree/configure"
: > "$work/urls"

status=0
(cd "$work/tree" && PATH="$work/bin:$PATH" NUM_THREADS_ENV=1 sh "$script") > "$work/log" 2>&1 || status=$?

# ./configure of this script fails, so that SCRIPT stops there. Its exit
# status then counts as 0: the download did not stop SCRIPT.
configured=no
if [ -e "$work/configured" ]; then
    configured=yes
    status=0
fi
extracted=no
if [ -e "$work/tree/build/$name/configure" ]; then
    extracted=yes
fi
echo "exit=$status"
echo "urls=$(tr '\n' ' ' < "$work/urls" | sed 's/ $//')"
echo "extracted=$extracted"
echo "configured=$configured"
echo "left=$(cd "$work/tree/build" && find . -type f -name "$name*" -not -path '*/*/*' | sed 's/^\.\///' | sort | tr '\n' ' ' | sed 's/ $//')"
echo "message=$(grep '^fetch_source.sh: ' "$work/log" | tr '\n' ' ' | sed 's/ $//')"
