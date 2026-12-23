# mruby-acme-client (vendored)

This directory is
[pyama86/mruby-acme-client](https://github.com/pyama86/mruby-acme-client) at
commit `b2e1fdad724c0f88c12d813e4ff4b64d68218456`, with changes of this
repository: `git log -- mrbgems/mruby-acme-client` shows them. It is vendored
so that the build does not fetch it from GitHub. `mrbgems/auto-ssl` depends on
it, for `Acme::Client` and the classes of `OpenSSL` that the client uses. The
changes are in `src/` and `mrblib/`, and `test/t/cases/openssl_classes.rb` of
ngx_mruby tests them.

`mrbgems/v2-build.rb` builds this directory in place of the gem on GitHub. A
fork of another owner is built as the `build_config.rb` names it.

The examples, the build files for the tests of the repository and its README are
left out.

## License

The gem is under the MIT License, by pyama86, and the files of `src/` are based
on those of [ruby/openssl](https://github.com/ruby/openssl), whose license
(`LICENSE.txt` there) they name.
