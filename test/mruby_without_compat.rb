# Builds the bundled mruby without mrbgems/mruby3-compat, for
# test/t/cases/mruby_without_compat.rb: the core, the compiler and the command
# mruby. -O0 keeps the build short. The mrbc of the build of build_config.rb
# compiles the Ruby files of mruby.
MRuby::Lockfile.disable

MRuby::Build.new('without_compat') do |conf|
  conf.toolchain :gcc
  conf.cc.flags << '-O0'
  conf.mrbcfile = File.join(MRUBY_ROOT, 'build/host/bin/mrbc')
  conf.gem core: 'mruby-bin-mruby'
end
