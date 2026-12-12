# $1, $& and the like after a match of mattn/mruby-onig-regexp, with the
# compiler of mruby 4.1 (mrblib/onig_regexp.rb).
MRuby::Gem::Specification.new('onig-regexp-compat') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.summary = 'match variables for mruby-onig-regexp on mruby 4.1'
  spec.add_dependency 'mruby-onig-regexp', github: 'mattn/mruby-onig-regexp'
end
