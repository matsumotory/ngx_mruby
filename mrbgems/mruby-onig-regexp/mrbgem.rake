MRuby::Gem::Specification.new('mruby-onig-regexp') do |spec|
  spec.license = 'MIT'
  spec.authors = 'mattn'
  spec.add_dependency 'mruby-string-ext', core: 'mruby-string-ext'

  def spec.bundle_onigmo
    return if @onigmo_bundled
    @onigmo_bundled = true

    visualcpp = ENV['VisualStudioVersion'] || ENV['VSINSTALLDIR']

    require 'open3'

    # remove libonig, instead link directly against pthread
    unless ENV['OS'] == 'Windows_NT' || build.kind_of?(MRuby::CrossBuild)
      linker.libraries = ['pthread']
    end

    version = '6.2.0'
    oniguruma_dir = "#{build_dir}/onigmo-#{version}"
    oniguruma_lib = libfile "#{oniguruma_dir}/.libs/libonigmo"
    unless ENV['OS'] == 'Windows_NT'
      oniguruma_lib = libfile "#{oniguruma_dir}/.libs/libonigmo"
    else
      if ENV['PROCESSOR_ARCHITECTURE'] == 'AMD64'
        oniguruma_lib = libfile "#{oniguruma_dir}/build_x86-64/libonigmo"
      else
        oniguruma_lib = libfile "#{oniguruma_dir}/build_i686/libonigmo"
      end
    end
    header = "#{oniguruma_dir}/onigmo.h"

    task :clean do
      FileUtils.rm_rf [oniguruma_dir]
    end

    tarball = "#{dir}/onigmo-#{version}.tar.gz"
    diffs = %w[step-limit case-fold text-end].map { |name| "#{dir}/onigmo-#{version}-#{name}.patch" }

    # Applies the unified diff to the files under the directory to. Its paths
    # begin with a/ and b/, and each place that it changes is found by its text,
    # so that the build needs no patch(1).
    def apply_diff(diff, to)
      File.binread(diff).split(/^--- a\/.*\n/n).drop(1).each do |part|
        name, hunks = part.split("\n", 2)
        path = File.join(to, name[%r{\A\+\+\+ b/(\S+)}, 1])
        text = File.binread(path)
        hunks.split(/^@@ .*\n/n).drop(1).each do |hunk|
          before = hunk.lines.reject { |line| line.start_with?('+') }.map { |line| line[1..-1] }.join
          after = hunk.lines.reject { |line| line.start_with?('-') }.map { |line| line[1..-1] }.join
          at = text.index(before)
          fail "#{diff} does not apply to #{path}" if at.nil? || text.index(before, at + 1)
          text[at, before.size] = after
        end
        File.binwrite(path, text)
      end
    end

    # The sources are extracted again when the tarball or a diff is newer, so
    # that a build directory from before a change of them gets the change.
    file header => [tarball, *diffs] do |t|
      FileUtils.rm_rf oniguruma_dir
      FileUtils.mkdir_p oniguruma_dir
      Dir.chdir(build_dir) do
        _pp 'extracting', "onigmo-#{version}"
        `gzip -dc "#{tarball}" | tar xf -`
      end
      diffs.each { |diff| apply_diff(diff, oniguruma_dir) }
      FileUtils.touch header
    end

    def run_command(env, command)
      unless system(env, command)
        fail "#{command} failed"
      end
    end

    libonig_objs_dir = "#{oniguruma_dir}/libonig_objs"
    libmruby_a = libfile("#{build.build_dir}/lib/libmruby")
    objext = visualcpp ? '.obj' : '.o'

    file oniguruma_lib => header do |t|
      Dir.chdir(oniguruma_dir) do
        e = {
          'CC' => "#{build.cc.command} #{build.cc.flags.join(' ')}",
          'CXX' => "#{build.cxx.command} #{build.cxx.flags.join(' ')}",
          'LD' => "#{build.linker.command} #{build.linker.flags.join(' ')}",
          'AR' => build.archiver.command }
        unless ENV['OS'] == 'Windows_NT'
          if build.kind_of? MRuby::CrossBuild
            host = "--host #{build.host_target ? build.host_target : build.name}"
          end

          _pp 'autotools', oniguruma_dir
          run_command e, './autogen.sh' if File.exist? 'autogen.sh'
          run_command e, "./configure --disable-shared --enable-static #{host}"
          run_command e, "make -j#{$rake_jobs || 1} libonigmo.la onigmo.pc"
        else
          run_command e, 'cmd /c "copy /Y win32 > NUL"'
          if visualcpp
            run_command e, 'nmake -f Makefile'
          else
            run_command e, 'make -f Makefile.mingw'
          end
        end
      end

      FileUtils.mkdir_p libonig_objs_dir
      Dir.chdir(libonig_objs_dir) do
        unless visualcpp
          `ar x #{oniguruma_lib}`
        else
          winname = oniguruma_lib.gsub(%'/', '\\')
          `lib -nologo -list #{winname}`.each_line do |line|
            line.chomp!
            `lib -nologo -extract:#{line} #{winname}`
          end
        end
      end
      file libmruby_a => Dir.glob("#{libonig_objs_dir}/*#{objext}")
    end

    if File.exist? oniguruma_lib
      objs = Dir.glob("#{libonig_objs_dir}/*#{objext}")
      file libmruby_a => objs
      objs.each{|obj| file obj => oniguruma_lib }
    end

    cc.include_paths << oniguruma_dir
    cc.defines += ['HAVE_ONIGMO_H']
    file "#{dir}/src/mruby_onig_regexp.c" => oniguruma_lib
  end

  # The library that the machine has for development, when there is one. The
  # block of a build_config.rb can call bundle_onigmo instead, so this runs
  # after it.
  spec.post_user_config do
    next if @onigmo_bundled

    if spec.search_package 'onigmo'
      spec.cc.defines += ['HAVE_ONIGMO_H']
      spec.linker.libraries << 'onigmo'
    elsif spec.search_package 'oniguruma'
      spec.cc.defines += ['HAVE_ONIGURUMA_H']
      spec.linker.libraries << 'onig'
    elsif build.cc.search_header_path 'onigmo.h'
      spec.cc.defines += ['HAVE_ONIGMO_H']
      spec.linker.libraries << 'onigmo'
    elsif build.cc.search_header_path 'oniguruma.h'
      spec.cc.defines += ['HAVE_ONIGURUMA_H']
      spec.linker.libraries << 'onig'
    else
      spec.bundle_onigmo
      next
    end

    # It does not have the changes of the diffs above.
    library = spec.linker.libraries.include?('onig') ? 'Oniguruma' : 'Onigmo'
    $stderr.puts "ngx_mruby: mruby-onig-regexp is built with the #{library} of this machine, without the fixes and " \
                 "the limit of the steps that the onigmo of mrbgems/mruby-onig-regexp has (docs/install/README.md)"
  end
end
