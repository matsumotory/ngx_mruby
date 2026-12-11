# An image of ngx_mruby on an official nginx image (Debian or Alpine):
# the base image, ndk_http_module.so and ngx_http_mruby_module.so in
# /usr/lib/nginx/modules/, and two load_module lines at the top of
# /etc/nginx/nginx.conf ("Installing the image" in docs/install/README.md).
#
# The build context is a directory that holds the source tarball of
# dist/make_tarball.sh and nothing else:
#
#   docker build -f dist/Dockerfile \
#     --build-arg NGINX_IMAGE=nginx:1.31.11-alpine \
#     --build-arg NGX_MRUBY_VERSION=3.0.0 \
#     -t ngx_mruby:3.0.0-nginx1.31.11-alpine DIR_WITH_THE_TARBALL
#
# The builder stage installs the build requirements, downloads the nginx
# source of the image's version and checks its signature
# (dist/fetch_nginx.sh), and builds the two modules from the tarball
# without network (dist/build_modules.sh), so a build that would need a gem
# or hiredis that the tarball lacks fails here. The final stage is the same
# base image with the modules, the list of bundled sources and their
# licenses in /usr/share/doc/ngx_mruby/, and the load_module lines.
# dist/check_image.sh checks the result. .github/workflows/images.yml
# builds the images of a release, and .github/workflows/tarball.yml builds
# the builder stage to check the tarball.

# The base: an official nginx image, best with its digest
# (nginx:1.31.11@sha256:...).
ARG NGINX_IMAGE=nginx:mainline

FROM ${NGINX_IMAGE} AS builder
# The build requirements of docs/install/README.md, from the package
# manager of the base (apt on Debian, apk on Alpine). The headers of
# OpenSSL, PCRE2 and zlib are those of the libraries that the official
# nginx links.
RUN set -eu; \
    if command -v apk >/dev/null; then \
      apk add --no-cache build-base bison curl git gnupg linux-headers \
        openssl-dev pcre2-dev ruby ruby-rake zlib-dev; \
    else \
      apt-get update; \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        bison ca-certificates curl gcc git gnupg libc6-dev libpcre2-dev \
        libssl-dev make rake ruby zlib1g-dev; \
      rm -rf /var/lib/apt/lists/*; \
    fi
ADD ngx_mruby-*.tar.gz /usr/src/
RUN cd /usr/src/ngx_mruby-* && sh dist/fetch_nginx.sh /usr/src
RUN --network=none cd /usr/src/ngx_mruby-* && \
    sh dist/build_modules.sh "/usr/src/nginx-$NGINX_VERSION" /out

FROM ${NGINX_IMAGE}
ARG NGX_MRUBY_VERSION
ARG NGX_MRUBY_REVISION=
ARG BASE_DIGEST=
COPY --from=builder /out/modules/ /usr/lib/nginx/modules/
COPY --from=builder /out/doc/ /usr/share/doc/ngx_mruby/
# NDK first: ngx_http_mruby_module.so takes its symbols from it.
RUN set -eu; \
    conf=/etc/nginx/nginx.conf; \
    { echo 'load_module modules/ndk_http_module.so;'; \
      echo 'load_module modules/ngx_http_mruby_module.so;'; \
      cat "$conf"; } > "$conf.new"; \
    mv "$conf.new" "$conf"
LABEL org.opencontainers.image.title="ngx_mruby" \
      org.opencontainers.image.description="The official nginx image with ngx_mruby loaded as a dynamic module" \
      org.opencontainers.image.source="https://github.com/matsumotory/ngx_mruby" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${NGX_MRUBY_VERSION}" \
      org.opencontainers.image.revision="${NGX_MRUBY_REVISION}" \
      org.opencontainers.image.base.digest="${BASE_DIGEST}"
