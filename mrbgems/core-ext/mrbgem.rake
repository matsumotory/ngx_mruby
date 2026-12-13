# Methods of the core classes of mruby 4.1 that ngx_mruby changes, so that
# they give what Ruby gives (mrblib/core_ext.rb, src/core_ext.c).
MRuby::Gem::Specification.new('core-ext') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.summary = 'core methods of mruby 4.1 that behave as in Ruby for ngx_mruby'
end
