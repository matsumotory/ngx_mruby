# Nginx::MCP: the parts of an MCP gateway in Ruby (docs/guides/mcp-gateway.md,
# docs/class_and_method/README.md#nginxmcp-module). The gem has no C. Its
# methods call Nginx::Request#body_json, Nginx::Filter::Body,
# Nginx::SharedDict and Nginx::Request#store of ngx_mruby, and the core gems
# below, which a build without them would miss only at the first request.
# They also call JSON of mrbgems/mruby-json and Digest::SHA256 of
# mrbgems/digest, which the default build has: a build_config.rb of your own
# that takes this gem takes those two as well.
MRuby::Gem::Specification.new('mruby-ngx-mcp') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.summary = 'The parts of an MCP gateway for ngx_mruby'
  spec.add_dependency('mruby-pack', core: 'mruby-pack')
  spec.add_dependency('mruby-time', core: 'mruby-time')
  spec.add_dependency('mruby-string-ext', core: 'mruby-string-ext')
end
