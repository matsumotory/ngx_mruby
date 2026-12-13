require "#{MRUBY_ROOT}/lib/mruby/source"

MRuby::Gem::Specification.new('mruby-simplehttp') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.version = '0.0.1'
  spec.add_dependency('mruby-env')
  spec.add_test_dependency('mruby-sprintf', core: 'mruby-sprintf')
  # No dependency on mruby-polarssl. An https request uses PolarSSL::SSL when
  # the build has it (the nginx build does, through OpenSSL); a build without
  # it, such as the standalone test build with no OpenSSL, raises on an https
  # request instead of sending in the clear.
  spec.add_test_dependency('mruby-simplehttpserver')
  spec.add_test_dependency('mruby-sleep')
  spec.add_test_dependency('mruby-json')

  # need mruby-socket or mruby-uv
  if MRuby::Source::MRUBY_VERSION >= '1.4.0'
    spec.add_dependency('mruby-io', core: 'mruby-io')
    spec.add_dependency('mruby-socket', core: 'mruby-socket')
  else
    spec.add_dependency('mruby-io')
    spec.add_dependency('mruby-socket')
  end
end
