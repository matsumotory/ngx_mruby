# Lets a build_config.rb of ngx_mruby 2.x up to 2.7.22 build with mruby 4.1.
#
# The Makefile loads this file into rake (`rake -r`) before mruby's rakefile.
# It prepends to MRuby::LoadGems, whose methods a build_config.rb calls, and to
# MRuby::Command, before mruby defines them. A build_config.rb that names what
# it needs, such as the one of this repository, is read as it is written; the
# changes apply to names whose meaning changed between mruby 3.3 and 4.1.
#
# It also has the commits of the gems that the default build clones, so that a
# version of ngx_mruby builds the same gems whenever it is built.

module MRuby
  module LoadGems
    # Fetches a commit, a branch or a tag of url into the clone dir. A clone at
    # depth 1 gets the commits that lead to it as well. git refuses a clone of
    # another user unless it gets the clone with --git-dir, as mruby gives it.
    def self.ngx_mruby_fetch(git, url, dir, name)
      $stderr.puts "ngx_mruby: fetching #{name} of #{url}"
      return if system(git.command, '--git-dir', File.join(dir, '.git'), 'fetch', '--no-tags', url, name)

      fail "ngx_mruby: #{dir}, a clone of an earlier build, does not have #{name} of #{url}, and git could not " \
           'fetch it. With a connection to that address, build again, or remove mruby/build (rm -rf mruby/build) ' \
           'first so that the build clones the gems again. Without one, put a clone that has it in the place of ' \
           'that directory.'
    end

    class GemLoader
      prepend(Module.new do
        private

        # mruby checks the commit out in the clone of an earlier build, and does
        # not fetch it. That clone can be of an earlier day, and it is at depth 1
        # when it was made without a commit.
        def git_clone_dependency(url, repo_dir, commit, branch)
          super
          return unless commit.to_s =~ /\A\h{40}\z/
          return if system(@build.git.command, '--git-dir', File.join(repo_dir, '.git'), 'cat-file', '-e',
                           "#{commit}^{commit}", err: File::NULL)

          LoadGems.ngx_mruby_fetch(@build.git, url, repo_dir, commit)
        end
      end)
    end

    prepend(Module.new do
      mrbgems_dir = File.expand_path(__dir__)

      # The commits of the gems of matsumotory that the default build clones. A
      # build_config.rb and the dependency of a gem get them when they name the
      # gem without `checksum_hash:` and `branch:`. test/gem_heads.sh and
      # test/perf/compare.sh read these lines.
      gem_commits = {
        'matsumotory/mruby-localmemcache' => 'b262d53c71bcb03bd25c58247544a2e7dce0f74f',
        'matsumotory/mruby-mutex' => '032a06887523b5c4d1ee6ba7914e98aa3474288d',
        'matsumotory/mruby-pointer' => '8b46506dfdb12a79a16be1d1172ef3c9324bef96',
        'matsumotory/mruby-redis' => '71622cbcc39e5d4fc2be1dc8ffbc2bbd5b0653c7',
        'matsumotory/mruby-simpletest' => 'dbc7605ea83260a0a014101faa51bfb953100a13',
        'matsumotory/mruby-uname' => 'b8476a95a4b9f2bb9453495ea808fdd47ad601a6',
        'matsumotory/mruby-userdata' => '622542b134f8927700dd94163325154160f6109c',
        'matsumotory/mruby-vedis' => '5b822f61d50bcf0131f8908a9bcc5f2a4990c0cd'
      }.freeze

      # Gems whose copy under mrbgems/ is built in their place, unless
      # `checksum_hash:` or `branch:` names another version.
      copied_gems = %w[
        ksss/mruby-stringio mattn/mruby-base64 monochromegane/mruby-secure-random
        takahashim/mruby-forwardable
      ].freeze

      # The one of the repositories that a build_config.rb names with `github:`,
      # `git:` or `mgem:`. mruby looks for `mgem: 'redis'` as mruby-redis too.
      define_method(:ngx_mruby_repository) do |src, repositories|
        if src[:mgem]
          names = [src[:mgem].to_s, "mruby-#{src[:mgem]}"]
          return repositories.find { |repository| names.include?(File.basename(repository)) }
        end
        name = src[:github] ||
               src[:git].to_s[%r{\A(?:\w+://)?(?:[^/@]+@)?(?:www\.)?github\.com(?::\d+/|[:/])/*([^/]+/[^/]+)/*\z}i, 1]
        repositories.find { |repository| repository.casecmp?(name.to_s.sub(/\.git\z/, '')) }
      end
      private :ngx_mruby_repository

      # What an earlier line of the build_config.rb gave the gem of url. mruby
      # ignores a later line when the earlier one has `canonical: true` or names
      # the same version, and stops at another version. The key is that of
      # mruby, the directory of the clone.
      define_method(:ngx_mruby_earlier_gem) do |url|
        (@gem_checkouts || {})["#{gem_clone_dir}/#{url[/([-\w]+)(\.[-\w]+|)$/, 1]}"]
      end
      private :ngx_mruby_earlier_gem

      # The arguments of `conf.gem` with the commit of gem_commits. A gem of
      # copied_gems gets here with a version of its own.
      define_method(:ngx_mruby_gem_at_commit) do |src|
        repository = ngx_mruby_repository(src, gem_commits.keys + copied_gems)
        return src unless repository

        # mruby/mgem-list has the same repositories, and is not cloned for them.
        src = src.reject { |key, _| key == :mgem }.merge(github: repository) if src[:mgem]
        url = src[:git] || "https://github.com/#{src[:github]}.git"

        # mruby ignores a second line for the same version of a gem. A line
        # without a branch and one with `branch: 'master'` are such lines.
        named = [src[:branch] || 'master', src[:checksum_hash]]
        @ngx_mruby_gem_versions ||= {}
        earlier_named, earlier_commit = @ngx_mruby_gem_versions[url]
        return src.merge(checksum_hash: earlier_commit) if earlier_named == named

        # A second line leaves the clone and the lock of the first one alone.
        second = ngx_mruby_earlier_gem(url)
        lock = locks[url] if lock_enabled? && !second
        if src[:branch] && !src[:checksum_hash]
          ngx_mruby_branch(repository, url, src[:branch], lock) unless second
        elsif !src[:checksum_hash]
          commit = gem_commits[repository]
          if lock && lock['commit'] != commit
            ngx_mruby_notice("#{repository} is built at #{commit[0, 12]}, the commit of this version of ngx_mruby, " \
                             "not at #{lock['commit'].to_s[0, 12]} of build_config.rb.lock. To build that one, write " \
                             "conf.gem github: '#{repository}', checksum_hash: '#{lock['commit']}'")
          end
          src = src.merge(checksum_hash: commit)
        end
        @ngx_mruby_gem_versions[url] = [named, src[:checksum_hash]]
        src
      end
      private :ngx_mruby_gem_at_commit

      # mruby builds the commit of build_config.rb.lock, also when the
      # build_config.rb names another branch than the build that wrote it. For
      # the same branch, it keeps the commit of the earlier build.
      define_method(:ngx_mruby_branch) do |repository, url, branch, lock|
        dir = File.join(gem_clone_dir, File.basename(url, '.git'))
        clone = File.exist?(File.join(dir, '.git'))
        if lock && lock['branch'] != branch
          locks.delete(url)
          next unless clone

          LoadGems.ngx_mruby_fetch(git, url, dir, branch)
          git.run_checkout_detach(dir, 'FETCH_HEAD')
        elsif lock || clone
          commit = lock ? lock['commit'] : git.commit_hash(dir)
          ngx_mruby_notice("#{repository} with branch: '#{branch}' stays at #{commit.to_s[0, 12]}, the commit of an " \
                           'earlier build. To build the head of the branch, remove mruby/build and the entry of the ' \
                           'gem in build_config.rb.lock (or the whole file) first')
        end
      end
      private :ngx_mruby_branch

      # Core gems of mruby 4.1 that mruby 3.3 did not have. The gemboxes of
      # mruby 4.1 take some of them, which would replace classes and methods
      # that scripts of 2.x use (ngx-mruby-core.gembox has the reasons). A
      # build_config.rb can still name them with `conf.gem core:`.
      new_core_gems = %w[
        mruby-benchmark mruby-bin-mrb mruby-encoding mruby-env mruby-process
        mruby-regexp mruby-signal mruby-strftime mruby-string-bitops mruby-task
      ].freeze

      # Gems of iij that do not work with mruby 4.1. The core gems of the same
      # names are built instead, with mrbgems/v2-compat for the rest of the API.
      iij_gems = %w[mruby-env mruby-dir mruby-process].freeze

      # The owners whose mruby-polarssl, mruby-simplehttp and mruby-httprequest
      # a default 2.x build used. Only a gem of one of these owners is replaced
      # by the version under mrbgems/ (on OpenSSL); a fork under another owner
      # is built as the build_config named it.
      bundled_tls_owners = %w[matsumotory pyama86 luisbebop].freeze

      notices = {}
      define_method(:ngx_mruby_notice) do |text|
        $stderr.puts "ngx_mruby: build_config.rb (#{name}): #{text}" unless notices[[name, text]]
        notices[[name, text]] = true
      end
      private :ngx_mruby_notice

      # A setting of mrbconf.h that a build_config.rb can still choose itself
      define_method(:ngx_mruby_default_define) do |name, value|
        defines << "#{name}=#{value}" if defines.flatten.grep(/\A#{name}\b/).empty?
      end
      private :ngx_mruby_default_define

      # A build_config.rb for mruby 3.3 does not name mrbgems/mruby3-compat,
      # which gives its scripts and its gems the behavior of mruby 3.3. One that
      # takes mrbgems/ngx-mruby-core.gembox decides for itself.
      define_method(:ngx_mruby_compat_gem) do
        return if @ngx_mruby_core_named || gems['mruby3-compat']

        ngx_mruby_notice('mrbgems/mruby3-compat is built, for scripts that were written for mruby 3.3')
        gem(gemdir: File.join(mrbgems_dir, 'mruby3-compat'))
      end
      private :ngx_mruby_compat_gem

      # mruby 4.1 also takes a directory /a to /z of the root directory for a
      # drive of Windows, and links mruby-io and mruby-socket with ws2_32. The
      # condition is the one of mruby 3.3.
      specification_changed = false
      define_method(:ngx_mruby_windows_condition) do
        next if specification_changed

        specification_changed = true
        MRuby::Gem::Specification.prepend(Module.new do
          def for_windows?
            return super if build.is_a?(MRuby::CrossBuild) || !build.is_a?(MRuby::Build)

            ('A'..'Z').any? { |drive| Dir.exist?("#{drive}:") }
          end
        end)
      end
      private :ngx_mruby_windows_condition

      # mruby 3.3 could number its symbols when it runs, and mruby 4.1 always does
      # it when it is built.
      define_method(:disable_presym) do
        ngx_mruby_notice('disable_presym changes nothing: mruby 4.1 has no build without presym')
      end
      define_method(:presym_enabled?) { true }

      # The bundled mruby-simplehttp and mruby-httprequest use PolarSSL::SSL for
      # an https request but do not depend on mruby-polarssl, so a build_config
      # that replaced them and dropped auto-ssl would have no TLS client. When
      # one of them is substituted, add the bundled mruby-polarssl so https
      # still works. The standalone unit-test build (named 'test') has no
      # OpenSSL by design (mrbgems/mruby-simplehttp/mrbgem.rake), so it is left
      # alone: an https request there raises instead of linking OpenSSL.
      define_method(:ngx_mruby_add_polarssl) do
        return if name == 'test' || @ngx_mruby_added_polarssl || gems['mruby-polarssl']

        @ngx_mruby_added_polarssl = true
        ngx_mruby_notice('mruby-polarssl (bundled, on OpenSSL) is added so the bundled https client has PolarSSL::SSL')
        gem(gemdir: File.join(mrbgems_dir, 'mruby-polarssl'))
      end
      private :ngx_mruby_add_polarssl

      define_method(:gembox) do |box|
        @ngx_mruby_core_named = true if File.basename(box, '.gembox') == 'ngx-mruby-core'
        if box == 'full-core'
          ngx_mruby_notice("gembox 'full-core' is mrbgems/ngx-mruby-core.gembox, the gems that it had in mruby 3.3")
          super(File.join(mrbgems_dir, 'ngx-mruby-core'))
        else
          super(box)
        end
        # A gembox of mruby; a path names a file of the user's own.
        ngx_mruby_compat_gem unless box.include?('/')
      end

      define_method(:gem) do |src, &block|
        ngx_mruby_windows_condition
        # The headers that gems for mruby 3.3 include under their former names.
        # ngx-mruby-core.gembox adds them as well.
        cc.include_paths |= [File.join(mrbgems_dir, 'include')]
        # mruby 4.1 searches its table of symbols from the start until the table
        # has 256 of them, and mruby 3.3 always had a hash table. The default
        # build stays below 256, so each name that C code looks up (a class, a
        # method) would walk through the whole table, for every request.
        ngx_mruby_default_define('MRB_SYMBOL_LINEAR_THRESHOLD', 1)
        # mruby 4.1 raises "symbol table overflow" when a script has more than
        # 4096 symbols that are not in the code of mruby, and mruby 3.3 had no
        # limit. The symbols that nothing refers to are freed when the limit is
        # reached, which keeps the table of a worker bounded.
        ngx_mruby_default_define('MRB_SYMBOL_MAX', 65_536)

        # The https of ngx_mruby 2.x goes through mruby-simplehttp and
        # mruby-httprequest, and they and auto-ssl's acme-client name
        # mruby-polarssl. The published versions do no certificate check, and
        # mruby-polarssl carries mbed TLS. The versions under mrbgems/ check the
        # chain and the host name by default and use the OpenSSL that nginx
        # links, so a build_config.rb that names one of these gems under an
        # owner a default 2.x build used (bundled_tls_owners), and acme-client's
        # dependency on mruby-polarssl, build the bundled ones instead. A fork
        # under another owner is left as named, with a notice. mruby's
        # dependency resolution dedups by gem name, so a gem named
        # mruby-polarssl here satisfies acme-client's dependency without
        # fetching pyama86's.
        if src.is_a?(Hash)
          bundled_repo = (src[:github] || src[:git]).to_s.sub(/\.git\z/, '')
          bundled_name = src[:mgem] || (bundled_repo.empty? ? nil : File.basename(bundled_repo))
          if %w[mruby-polarssl mruby-simplehttp mruby-httprequest].include?(bundled_name)
            # The owner is the part before the gem's name, after a '/' of a URL
            # or the ':' of git@github.com:owner/name.
            owner = bundled_repo[%r{(?:\A|[/:])([^/:]+)/[^/:]+\z}, 1]
            if owner.nil? || bundled_tls_owners.include?(owner)
              ngx_mruby_notice("#{bundled_name} is built from mrbgems/#{bundled_name} (the bundled version, on OpenSSL)")
              src = { gemdir: File.join(mrbgems_dir, bundled_name) }
              ngx_mruby_add_polarssl if %w[mruby-simplehttp mruby-httprequest].include?(bundled_name)
            else
              ngx_mruby_notice("#{owner}/#{bundled_name} is NOT replaced by the bundled version on OpenSSL; it is " \
                               'built as the build_config names it, and its https may do no certificate check')
            end
          end
        end

        # `conf.gem './dir'` is relative to the file that calls it. The method
        # of mruby looks at its caller, which is this file.
        dir = src.is_a?(String) ? src : src[:gemdir]
        if dir && !MRuby::GemBox.path
          dir = File.expand_path(dir, File.dirname(caller_locations(1, 1)[0].path))
          src = src.is_a?(String) ? { gemdir: dir } : src.merge(gemdir: dir)
        end
        return super(src, &block) unless src.is_a?(Hash)

        if MRuby::GemBox.path.to_s.start_with?("#{MRUBY_ROOT}/mrbgems/") && new_core_gems.include?(src[:core])
          return nil
        end
        if [src[:core], src[:mgem]].include?('mruby-print')
          return super({ gemdir: File.join(mrbgems_dir, 'mruby-print') }, &block)
        end

        repo = (src[:github] || src[:git]).to_s.sub(/\.git\z/, '')
        if src[:mgem] == 'mruby-digest' || repo[%r{(?:\A|[/:])iij/mruby-digest\z}]
          # mrbgems/mruby-digest is a copy of the gem with changes of this
          # repository. A fork of another owner is built as it is named.
          return super({ gemdir: File.join(mrbgems_dir, 'mruby-digest') }, &block)
        end
        if src[:mgem] == 'mruby-acme-client' || repo[%r{(?:\A|[/:])pyama86/mruby-acme-client\z}]
          # mrbgems/auto-ssl depends on it. mrbgems/mruby-acme-client is a copy
          # of the gem with changes of this repository.
          return super({ gemdir: File.join(mrbgems_dir, 'mruby-acme-client') }, &block)
        end
        if src[:mgem] == 'mruby-tempfile' || repo[%r{(?:\A|[/:])iij/mruby-tempfile\z}]
          # mruby-acme-client depends on it. mrbgems/mruby-tempfile is a copy of
          # the gem with changes of this repository.
          return super({ gemdir: File.join(mrbgems_dir, 'mruby-tempfile') }, &block)
        end
        if src[:mgem] == 'mruby-http' || repo.end_with?('/mruby-http')
          # mattn/mruby-http bundles an http_parser that labels itself 2.9.4
          # but does not have the fix for CVE-2020-8287: a second
          # Transfer-Encoding header field no longer keeps the chunked flag.
          # mrbgems/mruby-http vendors the gem with that fix.
          return super({ gemdir: File.join(mrbgems_dir, 'mruby-http') }, &block)
        end
        if src[:mgem] == 'mruby-onig-regexp' || repo.end_with?('/mruby-onig-regexp')
          # mattn/mruby-onig-regexp bundles onigmo 6.2.0.
          # mrbgems/mruby-onig-regexp vendors the gem with that onigmo
          # replaced by the one from mrbgems/Onigmo, which carries the
          # upstream fixes for the regexp security defects (see that
          # directory's README.md and the release notes). It then adds
          # onig-regexp-compat, as the GitHub build did below.
          spec = super({ gemdir: File.join(mrbgems_dir, 'mruby-onig-regexp') }, &block)
          super({ gemdir: File.join(mrbgems_dir, 'onig-regexp-compat') })
          return spec
        end
        if src[:mgem] == 'mruby-json' || repo[%r{(?:\A|[/:])mattn/mruby-json\z}]
          # mrbgems/mruby-json is a copy of the gem with changes of this
          # repository. A fork of another owner is built as it is named.
          return super({ gemdir: File.join(mrbgems_dir, 'mruby-json') }, &block)
        end
        copied = ngx_mruby_repository(src, copied_gems)
        if copied
          copy_dir = File.join(mrbgems_dir, File.basename(copied))
          clone_dir = "#{gem_clone_dir}/#{File.basename(copied)}"
          earlier = (@gem_checkouts ||= {})[clone_dir]
          return nil if earlier&.canonical?

          # Of two lines, the one that names a version counts.
          if src[:checksum_hash] || src[:branch]
            gems.reject! { |spec| spec.dir == copy_dir }
            @gem_checkouts.delete(clone_dir) if earlier&.gemdir == copy_dir
          else
            return nil if earlier

            spec = super({ gemdir: copy_dir }, &block)
            # For mruby, the copy is in the place of the clone: it ignores a
            # later line for a fork after `canonical: true`, and stops at it
            # otherwise.
            @gem_checkouts[clone_dir] = LoadGems::GemCheckout.new(copy_dir, nil, nil, nil, src[:canonical] || false)
            return spec
          end
        end

        name = src[:mgem] || repo[%r{(?:\A|/)iij/([^/]+)\z}, 1]
        if iij_gems.include?(name)
          ngx_mruby_notice("iij/#{name} does not work with mruby 4.1; the core gem #{name} and mrbgems/v2-compat " \
                           'are built instead')
          super({ gemdir: File.join(mrbgems_dir, 'v2-compat') })
          return super({ core: name }, &block)
        end

        ngx_mruby_compat_gem if dir && File.basename(dir) == 'ngx_mruby_mrblib'

        super(ngx_mruby_gem_at_commit(src), &block)
      end
    end)
  end

  # The rake files of mruby 4.1 call filter_map, which Ruby 2.7 added.
  unless ::Enumerable.method_defined?(:filter_map)
    ::Enumerable.module_eval do
      def filter_map(&block)
        map(&block).select { |e| e }
      end
    end
  end

  # mruby 4.1 calls _run(options, params={}, chdir: nil) with a Hash of Symbol
  # keys as params. Ruby 2.6 and 2.7 read such a last argument as keywords and
  # stop with "unknown keywords". Ruby 2.5 does not parse the rake files.
  if RUBY_VERSION.to_i < 3
    class Command
      prepend(Module.new do
        def _run(options, params = nil, **keywords)
          chdir = keywords.delete(:chdir)
          super(options, params || keywords, chdir: chdir)
        end
        private :_run
      end)
    end
  end
end
