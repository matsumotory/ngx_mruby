# mruby 3.4 removed the core gem mruby-print: Kernel#print, #puts and #p come
# from mruby-io (from the core without it). This gem has no code. It keeps
# the name, so that a gem that declares a dependency on mruby-print, such as
# mruby-polarssl (HTTPS of mruby-simplehttp), still builds.
MRuby::Gem::Specification.new('mruby-print') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.summary = 'the name of the core gem that mruby 3.4 removed'
  spec.add_dependency 'mruby-io', core: 'mruby-io'
end
