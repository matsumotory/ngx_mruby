#!/bin/sh
#
# Cases for the options --with-openssl-src and --with-openssl-rpath of
# ./configure: which directory a dynamic build gives to nginx for the shared
# libraries of OpenSSL, when configure stops, the options for the build of
# OpenSSL, and what make builds again after a change of the options. Exits 1
# when an answer is wrong.
#
#   sh test/configure_openssl_src_test.sh
#
# It runs configure in a directory of its own, on trees that hold only the
# version of OpenSSL and a config that builds nothing. It needs a C compiler and
# GNU make. The cases with a tree of root need root (they make a directory under
# SAFE_BASE, /opt by default) and are left out for another user: run it as root
# in a container.

set -u

root=$(cd "$(dirname "$0")/.." && pwd)
MAKE=${MAKE:-make}
failed=0
cases=0

# Physical paths: /tmp is a symbolic link on macOS.
work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/ngx_mruby_configure.XXXXXX")" && pwd -P)
safe=
trap 'rm -rf "$work" ${safe:+"$safe"}' EXIT
trap 'exit 1' HUP INT TERM
cp "$root/configure" "$root/Makefile.in" "$root/config.in" "$work/"
cd "$work" || exit 1
mkdir nginx
cat > nginx/configure <<'EOF'
#!/bin/sh
mkdir -p objs && printf '%s\n' "$@" > configure.args && : > objs/Makefile
EOF
chmod +x nginx/configure

# tree VERSION DIR: a source tree of OpenSSL 1.1.1 or 3.x with its version, the
# name of an option, and a config that leaves its arguments in config.args.
tree() {
    mkdir -p "$2"
    echo '    "autoload-config",' > "$2/Configure"
    cat > "$2/config" <<'EOF'
#!/bin/sh
printf '%s\n' "$@" > config.args
echo 'clean depend build_sw build_all_generated install_sw:' > Makefile
EOF
    chmod +x "$2/config"
    case $1 in
    3.*) echo "$1" | awk -F. '{ print "MAJOR=" $1 "\nMINOR=" $2 "\nPATCH=" $3 }' > "$2/VERSION.dat" ;;
    *)
        mkdir -p "$2/include/openssl"
        echo "# define OPENSSL_VERSION_TEXT    \"OpenSSL $1  11 Sep 2023\"" > "$2/include/openssl/opensslv.h"
        ;;
    esac
}

# configure ARGS...: runs configure; status and the file out have the result.
configure() {
    rm -f Makefile config
    status=0
    ./configure --cache-file=config.cache --with-ngx-src-root="$work/nginx" "$@" > out 2>&1 || status=$?
}

# arguments NAME: the shell words of a variable of the Makefile, one per line, as
# the commands of the Makefile get them.
arguments() {
    printf 'include Makefile\nprint:\n\t@for a in $(%s); do printf "%%s\\n" "$$a"; done\n' "$1" |
        "$MAKE" -s -f - print 2>&1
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

# rpath_is NAME DIR: the last configure went on, and nginx and the module get
# DIR, and no other directory, for their shared libraries.
rpath_is() {
    if [ "$status" -ne 0 ]; then
        result "$1" "configure exited with $status"
        return
    fi
    # generate_gems_config_dynamic writes the "\ " of the value as a space
    actual=$(arguments NGX_LDFLAGS | tr ' ' '\n' | sed -n 's/^-Wl,-rpath,//p')
    if [ "$actual" != "$2" ]; then
        result "$1" "the directory is '$actual', not '$2'"
    elif [ -n "$2" ] && ! grep -F "will look for shared libraries in $2 first" out > /dev/null; then
        result "$1" "configure does not print the directory"
    else
        result "$1" ""
    fi
}

# stops NAME TEXT: the last configure ended with an error that has TEXT.
stops() {
    if [ "$status" -eq 0 ]; then
        result "$1" "configure went on"
    elif [ -e Makefile ]; then
        result "$1" "configure wrote a Makefile"
    elif ! grep -F -- "$2" out > /dev/null; then
        result "$1" "the error does not have: $2"
    else
        result "$1" ""
    fi
}

# openssl_options_are NAME OPTIONS [OPTIONS]: the options for the build of OpenSSL
# in the Makefile, and those for nginx when it gets others. The configure of nginx
# uses the last --with-openssl-opt.
openssl_options_are() {
    actual=$(arguments NGX_CONFIG_OPT | sed -n 's/^--with-openssl-opt=//p' | tail -1 | sed 's/ *$//')
    own=$(arguments NGX_OPENSSL_OPT | tr '\n' ' ' | sed 's/ *$//')
    if [ "$status" -ne 0 ]; then
        result "$1" "configure exited with $status"
    elif [ "$actual" != "${3-$2}" ] || [ "$own" != "$2" ]; then
        result "$1" "nginx gets '$actual', and the Makefile '$own', not '${3-$2}' and '$2'"
    else
        result "$1" ""
    fi
}

tree 1.1.1w "$work/openssl-1.1.1w"
tree 3.5.10 "$work/openssl-3.5.10"

# What configure adds to the options of OpenSSL, so that it takes neither its
# configuration file nor the default CA certificates from the source tree.
added="no-autoload-config --openssldir=/etc/ssl"

# A static build has the libraries inside.
configure --with-openssl-src="$work/openssl-1.1.1w"
rpath_is "static, 1.1.1: no directory" ""
openssl_options_are "static, 1.1.1, a tree in a temporary directory: no file of the tree" "$added"
configure --with-openssl-src="$work/openssl-1.1.1w" --with-openssl-opt=no-tests
openssl_options_are "static, 1.1.1, a tree in a temporary directory: --with-openssl-opt comes last" "$added no-tests"
tree 1.1.0l "$work/openssl-1.1.0l"
echo '    "async",' > "$work/openssl-1.1.0l/Configure"
configure --with-openssl-src="$work/openssl-1.1.0l"
openssl_options_are "static, 1.1.0, which has no option no-autoload-config" "--openssldir=/etc/ssl"
configure --with-openssl-src="$work/openssl-3.5.10"
rpath_is "static, 3.5.10: no directory" ""
openssl_options_are "static, 3.5.10: no file of the tree" "$added"
configure --with-openssl-src="$work/openssl-3.5.10" --with-openssl-opt="no-tests enable-ktls"
openssl_options_are "static, 3.5.10: the options of --with-openssl-opt come last" "$added no-tests enable-ktls"

# --with-openssl-opt among the options of nginx (NGINX_CONFIG_OPT_ENV of build.sh)
# is for the OpenSSL that nginx builds.
# nginx_options OPTIONS ARGS...: configure with these options of nginx
nginx_options() {
    options=$1
    shift
    configure --with-openssl-src="$work/openssl-3.5.10" --with-ngx-config-opt="$options" "$@"
}
nginx_options "--with-http_ssl_module --with-openssl-opt=no-weak-ssl-ciphers --with-stream"
openssl_options_are "an option for OpenSSL among those of nginx" "$added" "$added no-weak-ssl-ciphers"
nginx_options "--with-openssl-opt=\"no-tls1 no-tls1_1\" --with-cc-opt='-O2 -g'"
openssl_options_are "two options for OpenSSL in quotes" "$added" "$added no-tls1 no-tls1_1"
nginx_options "'--with-openssl-opt=no-tls1 no-tls1_1'"
openssl_options_are "two options for OpenSSL, the argument in quotes" "$added" "$added no-tls1 no-tls1_1"
nginx_options "--with-ld-opt=-L/lib\\ -Wl,-E --with-openssl-opt=no-tls1\\ -DNAME=\\\"a\'b\\\""
openssl_options_are "options for OpenSSL with a backslash" "$added" "$added no-tls1 -DNAME=\"a'b\""
nginx_options "--with-openssl-opt=no-tls1 --with-openssl-opt=no-tls1_1"
openssl_options_are "the last one, as nginx takes it" "$added" "$added no-tls1_1"
nginx_options "--with-openssl-opt=no-tls1" --with-openssl-opt=no-tests
openssl_options_are "--with-openssl-opt of this configure takes its place" "$added no-tests"

configure
rpath_is "static, the OpenSSL of the system" ""
openssl_options_are "static, the OpenSSL of the system: no option" ""
configure --with-ngx-config-opt="--with-openssl-opt=no-tls1"
openssl_options_are "static, the OpenSSL of the system: the options of nginx stay" "" "no-tls1"

# A dynamic build with a tree in the temporary directory of this script.
configure --enable-dynamic-module --with-openssl-src="$work/openssl-1.1.1w"
stops "dynamic: a tree in a temporary directory" "a user other than root can write to /"
stops "dynamic: the error names the option" "--with-openssl-rpath=DIR"
configure --enable-dynamic-module --with-openssl-src="$work/openssl-3.5.10" --with-openssl-rpath=/opt/openssl/lib
rpath_is "dynamic: --with-openssl-rpath" /opt/openssl/lib
openssl_options_are "dynamic, 3.5.10: no file of the tree" "$added"
configure --enable-dynamic-module --with-openssl-src="$work/openssl-1.1.1w" --with-openssl-rpath="$work/openssl-1.1.1w/.openssl/lib"
rpath_is "dynamic: --with-openssl-rpath can name the tree" "$work/openssl-1.1.1w/.openssl/lib"
configure --enable-dynamic-module
rpath_is "dynamic, the OpenSSL of the system" ""

# Mistakes in --with-openssl-rpath.
configure --enable-dynamic-module --with-openssl-src="$work/openssl-3.5.10" --with-openssl-rpath=lib
stops "--with-openssl-rpath with a relative path" "--with-openssl-rpath needs"
configure --enable-dynamic-module --with-openssl-src="$work/openssl-3.5.10" --with-openssl-rpath
stops "--with-openssl-rpath without a directory" "--with-openssl-rpath needs"
configure --enable-dynamic-module --with-openssl-src="$work/openssl-3.5.10" --with-openssl-rpath=/opt/openssl/lib:
stops "--with-openssl-rpath with a list" "--with-openssl-rpath needs"
configure --with-openssl-src="$work/openssl-3.5.10" --with-openssl-rpath=/opt/openssl/lib
stops "--with-openssl-rpath in a static build" "--with-openssl-rpath needs"
configure --enable-dynamic-module --with-openssl-rpath=/opt/openssl/lib
stops "--with-openssl-rpath without --with-openssl-src" "--with-openssl-rpath needs"

# A checkout that has built its OpenSSL and its nginx: every file is from 2020.
built() {
    configure "$@"
    mkdir -p mruby/build/host/lib nginx/objs
    minute=0
    for file in .openssl_options .openssl_configure_done .openssl_build_done mruby/build/host/lib/libmruby.flags.mak \
        mrbgems_config_dynamic nginx/objs/Makefile; do
        [ "$file" = .openssl_options ] || : > "$file"
        minute=$((minute + 1))
        [ ! -e "$file" ] || touch -t "20200101000$minute" "$file"
    done
}

# made_again NAME EXPECTED ARGS...: which of the two make configures again after
# a configure with ARGS.
made_again() {
    name=$1 expected=$2
    shift 2
    configure "$@"
    rm -f openssl-*/config.args nginx/configure.args
    "$MAKE" RAKE=: openssl "$work/nginx/objs/Makefile" > make.out 2>&1 || cat make.out
    rm -rf mruby
    actual=
    [ ! -e "$(arguments NGX_OPENSSL_SRC)/config.args" ] || actual="openssl"
    [ ! -e nginx/configure.args ] || actual="$actual nginx"
    if [ "$actual" = "$expected" ]; then
        result "$name" ""
    else
        result "$name" "make configures '$actual' again, not '$expected'"
    fi
}

set -- --enable-dynamic-module --with-openssl-src="$work/openssl-3.5.10" --with-openssl-rpath=/opt/openssl/lib
built "$@"
made_again "a built checkout, the same options: make keeps both" "" "$@"
built "$@"
made_again "a built checkout, another --with-openssl-rpath" "openssl nginx" "$@" --with-openssl-rpath=/opt/openssl-3.5/lib
built "$@"
made_again "a built checkout, another --with-openssl-opt" "openssl nginx" "$@" --with-openssl-opt=no-tests
built "$@"
made_again "a built checkout, another --with-openssl-opt among the options of nginx" "openssl nginx" "$@" --with-ngx-config-opt=--with-openssl-opt=no-tls1
built "$@"
tree 3.5.11 "$work/openssl-3.5.11"
made_again "a built checkout, another source tree" "openssl nginx" "$@" --with-openssl-src="$work/openssl-3.5.11"
built "$@"
rm -f .openssl_options
made_again "a checkout that an earlier version has built" "openssl nginx" "$@"

if [ "$(id -u)" -ne 0 ]; then
    echo "skipped: the cases with a tree of root (they need root)"
    echo "$cases cases, $([ "$failed" -eq 0 ] && echo "all ok" || echo "with failures")"
    exit "$failed"
fi

# A tree of root in a directory that only root can write to.
safe=$(cd "$(mktemp -d "${SAFE_BASE:-/opt}/ngx_mruby_configure.XXXXXX")" && pwd -P)
chmod 755 "$safe"
user=1234
umask 022

# dynamic TREE: a dynamic build with a tree
dynamic() { configure --enable-dynamic-module --with-openssl-src="$1"; }

tree 1.1.1w "$safe/openssl-1.1.1w"
dynamic "$safe/openssl-1.1.1w"
rpath_is "a tree of root, 1.1.1: the libraries of the tree" "$safe/openssl-1.1.1w/.openssl/lib"
openssl_options_are "a tree of root, 1.1.1: no option for OpenSSL" ""
configure --with-openssl-src="$safe/openssl-1.1.1w" --with-openssl-opt=no-tests
rpath_is "a tree of root, 1.1.1, static: no directory" ""
openssl_options_are "a tree of root, 1.1.1, static: only --with-openssl-opt" "no-tests"
configure --with-openssl-src="$safe/openssl-1.1.1w" --with-ngx-config-opt="--with-openssl-opt=no-tls1"
openssl_options_are "a tree of root, 1.1.1, static: the options of nginx stay" "" "no-tls1"
tree 3.5.10 "$safe/openssl-3.5.10"
dynamic "$safe/openssl-3.5.10"
rpath_is "a tree of root, 3.5.10: the libraries of the tree" "$safe/openssl-3.5.10/.openssl/lib"
openssl_options_are "a tree of root, 3.5.10: the same options" "$added"
mkdir -p "$safe/openssl-3.5.10/.openssl/lib"
dynamic "$safe/openssl-3.5.10"
rpath_is "a tree of root that has been built" "$safe/openssl-3.5.10/.openssl/lib"

# tar as root keeps the modes of the source tarballs of OpenSSL (775, 0:0)
chmod 775 "$safe/openssl-3.5.10"
chown 0:0 "$safe/openssl-3.5.10"
dynamic "$safe/openssl-3.5.10"
rpath_is "a tree of root that the group of root can write to" "$safe/openssl-3.5.10/.openssl/lib"
chgrp "$user" "$safe/openssl-3.5.10"
dynamic "$safe/openssl-3.5.10"
stops "a tree that another group can write to" "can write to $safe/openssl-3.5.10/ (drwxrwxr-x"
chgrp 0 "$safe/openssl-3.5.10"
chmod 757 "$safe/openssl-3.5.10"
dynamic "$safe/openssl-3.5.10"
stops "a tree that every user can write to" "can write to $safe/openssl-3.5.10/ ("
chmod 755 "$safe/openssl-3.5.10"

for dir in openssl-3.5.10 openssl-3.5.10/.openssl openssl-3.5.10/.openssl/lib .; do
    chown "$user" "$safe/$dir"
    dynamic "$safe/openssl-3.5.10"
    case $dir in
    .) stops "a tree of root in a directory of a user" "can write to $safe/ (" ;;
    *) stops "$dir belongs to a user" "can write to $safe/$dir/ (" ;;
    esac
    chown 0 "$safe/$dir"
done

# Symbolic links: the directories of a link count as well as those of the tree.
ln -s openssl-3.5.10 "$safe/openssl"
dynamic "$safe/openssl"
rpath_is "a link of root to a tree of root" "$safe/openssl/.openssl/lib"
dynamic "$safe/openssl-1.1.1w/.././openssl"
rpath_is "a path with a link and .." "$safe/openssl-1.1.1w/.././openssl/.openssl/lib"
mkdir "$safe/home"
ln -s "$safe/openssl-3.5.10" "$safe/home/openssl"
ln -s "$safe/home/openssl" "$safe/openssl-by-home"
chown "$user" "$safe/home"
dynamic "$safe/home/openssl"
stops "a link in a directory of a user to a tree of root" "can write to $safe/home/ ("
dynamic "$safe/openssl-by-home"
stops "a link to a link in a directory of a user" "can write to $safe/home/ ("
tree 3.5.10 "$safe/home/openssl-3.5.10"
ln -s home/openssl-3.5.10 "$safe/openssl-of-user"
dynamic "$safe/openssl-of-user"
stops "a link of root to a tree in a directory of a user" "can write to $safe/home/ ("
ln -s "$safe/home/none" "$safe/openssl-1.1.1w/.openssl"
dynamic "$safe/openssl-1.1.1w"
stops "a link to a directory that a user can make" "can write to $safe/home/ ("
rm "$safe/openssl-1.1.1w/.openssl"

mkdir "$safe/tmp"
chmod 1777 "$safe/tmp"
tree 3.5.10 "$safe/tmp/openssl-3.5.10"
dynamic "$safe/tmp/openssl-3.5.10"
stops "a tree of root in a directory like /tmp" "can write to $safe/tmp/ (drwxrwxrwt"

echo "$cases cases, $([ "$failed" -eq 0 ] && echo "all ok" || echo "with failures")"
exit "$failed"
