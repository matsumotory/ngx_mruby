# Nginx::Signature: verify the signature of a JWT, of a request (RFC 9421), or
# an RSA, ECDSA or Ed25519 signature over bytes, with public keys
# (docs/class_and_method/README.md, "Nginx::Signature module";
# docs/proposals/archive/signature-verification.md). C on the EVP API of OpenSSL 3
# (src/) and Ruby (mrblib/). The gem needs no header of nginx, so it works in
# http {} and in stream {}. Only the signature of a request, whose values
# src/http/ngx_http_mruby_request.c gives, is for http {} alone.
#
# It calls JSON.parse of mrbgems/mruby-json, which the default build has: a
# build_config.rb of your own that takes this gem takes that one as well.
MRuby::Gem::Specification.new('mruby-ngx-signature') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.summary = 'Verification of JWTs, signed requests and signatures with public keys for ngx_mruby'
  spec.add_dependency('mruby-enum-ext', core: 'mruby-enum-ext')
  spec.add_dependency('mruby-io', core: 'mruby-io')
  spec.add_dependency('mruby-string-ext', core: 'mruby-string-ext')
  spec.add_dependency('mruby-time', core: 'mruby-time')

  spec.linker.libraries << 'crypto'
end
