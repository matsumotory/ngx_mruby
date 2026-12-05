# The load_module lines that a configuration of the suite needs in a
# dynamic module build, for the helpers that start an nginx of their own
# (test/t/cases/_second_instance.rb and the others that load this file).
# test.sh builds NDK as a dynamic module there too, and nginx must load
# ndk_http_module.so before ngx_http_mruby_module.so, which takes its
# symbols from it ("Images and the source tarball" in docs/test/README.md).
# In a static build the modules directory has neither file, and the lines
# are empty. With NDK_LINKED, which test.sh exports, NDK is linked into
# nginx as build.sh does, and only the line of ngx_http_mruby_module.so is
# written, even when an earlier build left ndk_http_module.so behind.
def ndk_linked?
  !ENV['NDK_LINKED'].to_s.empty?
end

def dynamic_module_lines(install)
  dir = File.join(install, 'modules')
  mruby = File.join(dir, 'ngx_http_mruby_module.so')
  return '' unless File.exist?(mruby)

  ndk = File.join(dir, 'ndk_http_module.so')
  [File.exist?(ndk) && !ndk_linked? ? "load_module #{ndk};" : nil, "load_module #{mruby};"].compact.join("\n")
end
