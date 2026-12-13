# What ENV and Process had in ngx_mruby 2.x up to 2.7.22 and do not have in
# the core gems of mruby 4.1, and Kernel#exit, #fork, #sleep and #system.
#
# Up to 2.7.22, ENV, Dir and Process came from iij/mruby-env, iij/mruby-dir
# and iij/mruby-process, which have had no commit since 2018 and 2019.
# mruby-dir does not compile with mruby 4.1, mruby-process ends the process
# with a segmentation fault in `sleep nil`, and mruby-env passes an object that
# is not a class to mrb_include_module(). The core gems of mruby have the same
# classes.
MRuby::Gem::Specification.new('v2-compat') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.summary = 'the API that iij/mruby-env and iij/mruby-process had'

  # A gem is initialized after the gems that it depends on, so the
  # definitions here replace those of these gems.
  spec.add_dependency 'mruby-env', core: 'mruby-env'
  spec.add_dependency 'mruby-process', core: 'mruby-process'
  spec.add_dependency 'mruby-errno', core: 'mruby-errno'
  spec.add_dependency 'mruby-exit', core: 'mruby-exit'
  spec.add_dependency 'mruby-sleep', core: 'mruby-sleep'
end
