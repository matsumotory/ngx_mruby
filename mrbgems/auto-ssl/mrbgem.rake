MRuby::Gem::Specification.new('auto-ssl') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.add_dependency('mruby-io', :github => 'iij/mruby-io')
  spec.add_dependency('mruby-acme-client', :github => 'pyama86/mruby-acme-client')
  # for mruby-onig-regexp, which mruby-acme-client depends on
  spec.add_dependency('onig-regexp-compat', :gemdir => File.expand_path('../onig-regexp-compat', __dir__))
  spec.add_dependency('mruby-sleep', :github => 'matsumotory/mruby-sleep')
end
