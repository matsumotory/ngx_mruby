MRuby::Gem::Specification.new('mruby-polarssl') do |spec|
  spec.license = 'MIT'
  spec.authors = 'ngx_mruby'
  spec.summary = 'The PolarSSL module, carried out with OpenSSL'

  # src/polarssl.c is the whole gem; it is written for ngx_mruby and has the
  # license of the repository.

  # mruby-io gives the socket whose file descriptor PolarSSL::SSL reads and
  # writes through.
  spec.add_dependency('mruby-io', core: 'mruby-io')
  # Array#pack("H*") reads the hex text of Cipher#key=, #source= and #iv=.
  spec.add_dependency('mruby-pack', core: 'mruby-pack')

  # libssl holds SSL_* and TLS_client_method; libcrypto holds the certificate,
  # EC and cipher work (X509_*, EC_*, EVP_*). The nginx that embeds this build
  # links both through --with-http_ssl_module, but the host build also builds
  # the standalone mruby binaries (mirb, mruby) from the same libmruby, and
  # they link neither on their own. ssl comes before crypto because libssl
  # depends on libcrypto. The build that uses OpenSSL from its own prefix
  # (--with-openssl-src) tolerates these the same way it already does the
  # -lcrypto that mruby-digest adds.
  spec.linker.libraries << 'ssl' << 'crypto'
end
