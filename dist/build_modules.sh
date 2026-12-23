#!/bin/sh
#
# Build ndk_http_module.so and ngx_http_mruby_module.so for the nginx of
# the image that runs the script, as the official packages build their
# dynamic modules: nginx is configured with the arguments that `nginx -V`
# of the image prints (so with --with-compat and the compiler and linker
# flags of the official binary), plus --add-dynamic-module for NDK and for
# ngx_mruby, and `make modules` builds the two modules. mruby is built as
# by test/build_release.sh: the -O3 -g of its gcc toolchain, without
# MRB_GC_STRESS. Runs in the builder stage of dist/Dockerfile, from the
# top of the tree of the source tarball (dist/make_tarball.sh), whose
# bundled gems and hiredis let the build run without network.
#
#   sh dist/build_modules.sh NGINX_SRC OUT_DIR
#
# NGINX_SRC is the nginx source of the version of the image
# (dist/fetch_nginx.sh). OUT_DIR receives modules/ (the two .so files) and
# doc/ (bundled_sources.json and the license files it names, and the
# license of ngx_mruby).

set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: sh dist/build_modules.sh NGINX_SRC OUT_DIR" >&2
    exit 2
fi
nginx_src=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)

# The configure arguments of the official binary. They are split as the
# shell that printed them would (eval of the quoted words), and each one is
# written again with its spaces escaped, because the Makefile passes
# --with-ngx-config-opt to nginx's configure through another shell (as
# test.sh does with its options).
args=$(nginx -V 2>&1 | sed -n 's/^configure arguments: //p')
if [ -z "$args" ]; then
    echo "build_modules.sh: nginx -V printed no configure arguments" >&2
    exit 1
fi
eval "set -- $args"
opts=
for a in "$@"; do
    opts="$opts $(printf '%s\n' "$a" | sed -e 's/ /\\ /g')"
done
echo "build_modules.sh: nginx configure arguments:$opts"

jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
./configure --enable-dynamic-module --with-build-dir=build_image \
    --with-ngx-src-root="$nginx_src" --with-ngx-config-opt="$opts"
make NUM_THREADS="$jobs" NDK_CONFIG_ADD_MODULE_OPT_NAME=--add-dynamic-module \
    build_mruby "$nginx_src/objs/Makefile"
make -C "$nginx_src" -j "$jobs" modules

mkdir -p "$out/modules" "$out/doc"
cp "$nginx_src/objs/ndk_http_module.so" "$nginx_src/objs/ngx_http_mruby_module.so" "$out/modules/"
cp LICENSE "$out/doc/LICENSE"
cp bundled_sources.json "$out/doc/"
ruby -rjson -rfileutils -e '
  JSON.parse(File.read("bundled_sources.json")).fetch("bundled").each do |b|
    next unless b["license_file"]
    dest = File.join(ARGV[0], "licenses", b["license_file"])
    FileUtils.mkdir_p(File.dirname(dest))
    if File.file?(b["license_file"])
      FileUtils.cp(b["license_file"], dest)
    else
      # In the archive of the entry (dist/make_tarball.sh).
      member = b["license_file"].delete_prefix("#{File.dirname(b["path"])}/")
      system("tar", "-xzOf", b["path"], member, out: dest, err: File::NULL) or
        abort "build_modules.sh: no #{member} in #{b["path"]}"
    end
  end' "$out/doc"
ls -l "$out/modules"
