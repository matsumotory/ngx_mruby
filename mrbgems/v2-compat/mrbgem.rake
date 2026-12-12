# What the gems of the default build gave to the scripts of ngx_mruby 2.x up
# to 2.7.21, with mruby 3.3, and do not give with mruby 4.1:
#
# - ENV, Dir and Process came from iij/mruby-env, iij/mruby-dir and
#   iij/mruby-process, which have had no commit since 2018 and 2019.
#   mruby-dir does not compile with mruby 4.1, mruby-process ends the process
#   with a segmentation fault in `sleep nil`, and mruby-env passes an object
#   that is not a class to mrb_include_module(). The core gems of mruby have
#   the same classes; mrblib/env.rb, mrblib/process.rb and src/process.c add
#   the methods that only the gems of iij had.
# - mrblib/onig_regexp.rb: $1, $& and the like with mruby-onig-regexp.
# - src/v2_compat.c: OpenSSL::PKey::RSA#export of mruby-acme-client.
#
# Gems are initialized in the order of build_config.rb, each after the gems
# that it depends on. This gem replaces definitions of other gems, so
# build_config.rb names it last.
MRuby::Gem::Specification.new('v2-compat') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.summary = 'the API that the gems of ngx_mruby 2.x had with mruby 3.3'

  spec.add_dependency 'mruby-env', core: 'mruby-env'
  spec.add_dependency 'mruby-process', core: 'mruby-process'
  spec.add_dependency 'mruby-errno', core: 'mruby-errno'
  spec.add_dependency 'mruby-exit', core: 'mruby-exit'
  spec.add_dependency 'mruby-sleep', core: 'mruby-sleep'
end
