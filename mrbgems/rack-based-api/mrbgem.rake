MRuby::Gem::Specification.new('rack-based-api') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  # The copy in this repository, unless the build_config.rb names a
  # mruby-stringio of its own.
  spec.add_dependency('mruby-stringio', :gemdir => File.expand_path('../mruby-stringio', __dir__))
end
