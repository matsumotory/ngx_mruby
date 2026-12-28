# Builds the bundled mruby with MRB_UTF8_STRING, for
# test/t/cases/mruby_utf8_string.rb: the core gems of the default build and
# mrbgems/mruby3-compat, with the command mruby. -O0 keeps the build short. The
# mrbc of the build of build_config.rb compiles the Ruby files of mruby.
MRuby::Lockfile.disable

MRuby::Build.new('utf8_string') do |conf|
  conf.toolchain :gcc
  conf.cc.flags << '-O0'
  conf.defines << 'MRB_UTF8_STRING'
  conf.mrbcfile = File.join(MRUBY_ROOT, 'build/host/bin/mrbc')
  conf.gembox '../../mrbgems/ngx-mruby-core'
  conf.gem '../mrbgems/mruby3-compat'
end
