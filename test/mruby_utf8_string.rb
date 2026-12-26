# Builds the bundled mruby with MRB_UTF8_STRING, for
# test/t/cases/mruby_utf8_string.rb: the core gems of the default build,
# mrbgems/mruby3-compat and mrbgems/mruby-onig-regexp, with the command mruby.
# -O0 keeps the build short. The mrbc of the build of build_config.rb compiles
# the Ruby files of mruby.
require 'fileutils'

MRuby::Lockfile.disable

# The configure and the compilation of Onigmo take longer than the rest: the
# one of the build of build_config.rb is copied, where that build has made one.
# mrbgem.rake then has nothing to make.
onigmo = 'mrbgems/mruby-onig-regexp/onigmo-6.2.0'
built = File.join(MRUBY_ROOT, 'build/host', onigmo)
copy = File.join(ENV['MRUBY_BUILD_DIR'], 'utf8_string', onigmo)
if Dir.exist?(built)
  FileUtils.rm_rf(copy)
  FileUtils.mkdir_p(File.dirname(copy))
  FileUtils.cp_r(built, copy, preserve: true)
end

MRuby::Build.new('utf8_string') do |conf|
  conf.toolchain :gcc
  conf.cc.flags << '-O0'
  conf.defines << 'MRB_UTF8_STRING'
  conf.mrbcfile = File.join(MRUBY_ROOT, 'build/host/bin/mrbc')
  conf.gembox '../../mrbgems/ngx-mruby-core'
  conf.gem '../mrbgems/mruby3-compat'
  conf.gem '../mrbgems/mruby-onig-regexp'
  # that Onigmo can have been made with the sanitizers
  conf.linker.flags << ENV['NGX_MRUBY_LDFLAGS'] if ENV['NGX_MRUBY_LDFLAGS']
end
