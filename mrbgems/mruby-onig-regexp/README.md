# mruby-onig-regexp (vendored)

This directory is [mattn/mruby-onig-regexp](https://github.com/mattn/mruby-onig-regexp)
at commit `4962d7eb42de079f6b3faec4b40560eb2941eeec`, vendored so that the
build does not fetch it from GitHub and so that the onigmo it bundles carries
the upstream fixes for the regexp security defects (see the release notes).

On `next`, the default build of `build_config.rb` names this directory
(`conf.gem './mrbgems/mruby-onig-regexp'`) and adds `onig-regexp-compat`
after it. On the v2 line, `mrbgems/v2-build.rb` builds this directory in
place of `conf.gem github: 'mattn/mruby-onig-regexp'` of `build_config.rb`
and adds `onig-regexp-compat` after it, as the GitHub build did.

`mrbgem.rake`, `mrblib/onig_regexp.rb`, `src/mruby_onig_regexp.c` and
`test/mruby_onig_regexp.rb` are mattn's files with changes of this repository:
`git log -- mrbgems/mruby-onig-regexp` shows them. `mrbgem.rake`
extracts `onigmo-6.2.0.tar.gz`, applies the `.patch` files of this directory to
it, and builds it with its pre-generated `configure` (no autotools are run,
because the tarball ships no `autogen.sh`).

`onigmo-6.2.0.tar.gz` is **not** the onigmo 6.2.0 release. It is the onigmo of
[mrbgems/Onigmo](https://github.com/mrbgems/Onigmo) at commit
`aecae04baf98`, packaged as a release-style tarball so that it builds the same
way as the release did:

- the sources are the fork's tree at that commit;
- the generated autotools files that a release tarball ships and a git tree
  does not (`configure`, `Makefile.in`, `aclocal.m4`, `config.guess`,
  `config.sub`, `config.h.in`, `compile`, `depcomp`, `install-sh`,
  `ltmain.sh`, `m4/*.m4`, `missing`, `test-driver`, `sample/Makefile.in`)
  are taken from the onigmo 6.2.0 release. `configure.ac` and `Makefile.am`
  are byte-for-byte identical between the release and the fork at this
  commit, so the release's generated files are valid for the fork's sources;
- the fork's `autogen.sh`, `.github/`, `.travis.yml`, `appveyor.yml`,
  `build_nmake.cmd` and `m4/.gitkeep` are left out, so the build needs no
  autoconf, automake or libtool and never regenerates `configure`.

The extracted directory is named `onigmo-6.2.0`, the name `mrbgem.rake`
expects. The internal version string of the fork's sources is unchanged; only
the tarball and its top directory keep the `6.2.0` name.

## All the searches

A match ends at the end of the String at the latest, also in a String that ends
inside of a character. An expression with `/i` compares all the bytes of a
character. `test/t/cases/regexp_bounds.rb` of ngx_mruby tests both.

## A limit for the steps of a search

`onig_search_with_step_limit()` counts the steps of a search and ends it with
`ONIGERR_SEARCH_STEP_LIMIT_OVER` when they exceed the number that it was given.
`OnigRegexp.step_limit` has the limit: 100,000,000 steps by default, with 100
more for each byte of the String, for the searches of one method call together.

## A build with MRB_UTF8_STRING

The parts of a String that the methods give (`pre_match`, `post_match`, the
groups, the elements of `String#scan` and `#split`) share the memory of the
String, as in the other builds, so that the time and the memory of a call stay
in proportion to its length. `test/t/cases/mruby_utf8_string.rb` of ngx_mruby
tests it. In every build, a part of 28 bytes or more keeps the memory of the
whole String for as long as a script keeps the part; `part + ''` is a copy.
`MatchData#begin`, `#end` and `#offset` count bytes in every build.

## License

The gem keeps the MIT license of mattn/mruby-onig-regexp (see `mrbgem.rake`);
onigmo keeps its own license (`COPYING` inside the tarball).
