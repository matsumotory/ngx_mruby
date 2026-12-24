# nginx with ngx_mruby, built from this checkout on Ubuntu 22.04, with the
# example configuration of docker/conf/ and its scripts in docker/hook/.
#
#   docker build -t ngx_mruby .
#   docker run --rm -d -p 127.0.0.1:10080:80 --name ngx_mruby ngx_mruby
#   curl http://127.0.0.1:10080/mruby-hello
#   docker stop ngx_mruby
#
# An image built FROM this one takes docker/hook/ and docker/conf/ of its own
# build context (the ONBUILD lines).

# The digest is that of the multi-platform index of ubuntu:22.04, so that
# the pin holds on every platform that the index lists.
FROM ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb

# The first two lines of packages have the build requirements of
# docs/install/README.md. The others are the libraries of the gems that
# build_config.rb names in comments, and libcurl and hiredis for the gems
# that you add to it.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential bison ca-certificates curl git rake ruby ruby-dev wget \
      libssl-dev libpcre3-dev zlib1g-dev \
      libcurl4-openssl-dev libhiredis-dev libmarkdown2-dev libcap-dev \
      libcgroup-dev libmysqlclient-dev \
 && rm -rf /var/lib/apt/lists/*

COPY . /usr/local/src/ngx_mruby
ENV NGINX_CONFIG_OPT_ENV="--with-http_stub_status_module --with-http_ssl_module --prefix=/usr/local/nginx --with-http_realip_module --with-http_addition_module --with-http_sub_module --with-http_gunzip_module --with-http_gzip_static_module --with-http_random_index_module --with-http_secure_link_module"
RUN cd /usr/local/src/ngx_mruby && sh build.sh && make install

COPY docker/hook /usr/local/nginx/hook
COPY docker/conf /usr/local/nginx/conf

EXPOSE 80
EXPOSE 443

ONBUILD ADD docker/hook /usr/local/nginx/hook
ONBUILD ADD docker/conf /usr/local/nginx/conf
ONBUILD ADD docker/conf/nginx.conf /usr/local/nginx/conf/nginx.conf

CMD ["/usr/local/nginx/sbin/nginx"]
