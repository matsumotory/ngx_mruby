# Builds the bundled mruby with MRB_UTF8_STRING, for
# test/t/cases/mruby_utf8_string.rb: mrbgems/mruby-onig-regexp and the gems that
# the script of the case needs, with the command mruby. -O0 keeps the build
# short. The mrbc of the build of build_config.rb compiles the Ruby files of
# mruby.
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
  conf.gem core: 'mruby-bin-mruby'
  conf.gem core: 'mruby-os-memsize'
  conf.gem core: 'mruby-sprintf'
  conf.gem core: 'mruby-string-ext'
  conf.gem core: 'mruby-time'
  conf.gem '../mrbgems/mruby-onig-regexp'
  # that Onigmo can have been made with the sanitizers
  conf.linker.flags << ENV['NGX_MRUBY_LDFLAGS'] if ENV['NGX_MRUBY_LDFLAGS']
end
