# Nginx::MCP: the parts of an MCP gateway in Ruby (docs/guides/mcp-gateway.md,
# docs/class_and_method/README.md#nginxmcp-module). The gem has no C: it calls
# Nginx::Request#body_json, Nginx::Filter::Body, Nginx::SharedDict and
# Nginx::Request#store of ngx_mruby, JSON of mattn/mruby-json, Digest::SHA256
# of mrbgems/digest, String#unpack of mruby-pack and Time of mruby-time, which
# the default build has, when a handler calls its methods.
MRuby::Gem::Specification.new('mruby-ngx-mcp') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.summary = 'The parts of an MCP gateway for ngx_mruby'
end
