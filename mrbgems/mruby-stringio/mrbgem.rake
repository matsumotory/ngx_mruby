MRuby::Gem::Specification.new('mruby-stringio') do |spec|
  spec.license = 'MIT'
  spec.author  = 'ksss'
  spec.summary = 'StringIO class'

  spec.add_dependency('mruby-enumerator', core: 'mruby-enumerator')
  spec.add_test_dependency('mruby-sprintf', core: 'mruby-sprintf')
end
