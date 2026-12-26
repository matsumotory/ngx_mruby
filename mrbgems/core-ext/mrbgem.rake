# Methods of the core classes of mruby 4.1 that ngx_mruby changes, so that
# they give what Ruby gives (mrblib/core_ext.rb, src/).
MRuby::Gem::Specification.new('core-ext') do |spec|
  spec.license = 'MIT'
  spec.authors = 'MATSUMOTO Ryosuke'
  spec.summary = 'core methods of mruby 4.1 that behave as in Ruby for ngx_mruby'

  # The methods here take the place of those of the gems of mruby that the
  # build has, so this gem comes after them, wherever build_config.rb names it.
  spec.build.gems.each do |gem|
    next if gem.name == spec.name || !gem.dir.start_with?("#{MRUBY_ROOT}/mrbgems/")

    spec.add_dependency gem.name, core: gem.name
  end
end
