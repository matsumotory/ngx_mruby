# Ruby code that was written for mruby 3.3, which ngx_mruby 2.x had up to
# 2.7.21, behaves the same with mruby 4.1 (README.md has the list).
#
# headers/ stands in front of the headers of mruby and of Prism for the whole
# build, so it is added here, when build_config.rb names this gem: each gem,
# and the mrbc that compiles the Ruby files of the gems, takes a copy of the
# include paths later.
[MRuby::Build.current.cc, MRuby::Build.current.cxx].each do |compiler|
  compiler.include_paths.unshift(File.expand_path('headers', __dir__))
  compiler.include_paths.uniq!
end
# Complex(1, 2) holds two Float, as in mruby 3.3.
MRuby::Build.current.defines << 'MRB_COMPLEX_FLOAT_ONLY'

# The gems that are not mruby's own: headers/mruby.h has what changes for them.
MRuby::Gem::Specification.class_eval do
  unless method_defined?(:setup_compilers_without_mruby3_compat)
    alias_method :setup_compilers_without_mruby3_compat, :setup_compilers
    def setup_compilers
      if build.gems['mruby3-compat'] && !dir.start_with?("#{MRUBY_ROOT}/mrbgems/")
        compilers.each { |compiler| compiler.defines << 'NGX_MRUBY_COMPAT_GEM' }
      end
      setup_compilers_without_mruby3_compat
    end
  end
end

MRuby::Gem::Specification.new('mruby3-compat') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.summary = 'the behavior of mruby 3.3 for the scripts of ngx_mruby 2.x'

  # The definitions here replace those of the core gems of this build, so this
  # gem is initialized after them, wherever build_config.rb names it.
  spec.build.gems.each do |gem|
    next if gem.name == spec.name || !gem.dir.start_with?("#{MRUBY_ROOT}/mrbgems/")

    spec.add_dependency gem.name, core: gem.name
  end
end
