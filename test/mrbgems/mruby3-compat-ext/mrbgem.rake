# A C extension as one for mruby 3.3 was written, for the case
# test/t/cases/mruby3_compat.rb. Only the mruby that runs the tests has it.
MRuby::Gem::Specification.new('mruby3-compat-ext') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.summary = 'a C extension for mruby 3.3, used by test/t/cases/mruby3_compat.rb'
end
