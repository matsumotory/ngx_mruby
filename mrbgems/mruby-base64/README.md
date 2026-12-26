# mruby-base64 (vendored)

This directory is [mattn/mruby-base64](https://github.com/mattn/mruby-base64)
at commit `0e613fc86feb993aac59b922e273cef8914f11b0`, without changes. It is
vendored so that a version of ngx_mruby builds the same gem whenever it is
built. `mrbgems/mruby-acme-client` depends on it.

`mrbgems/v2-build.rb` builds this directory in place of the gem on GitHub. A
fork of another owner, and a version that `checksum_hash:` or `branch:` names,
are built as the `build_config.rb` names them.

## License

The gem keeps the MIT license of mattn/mruby-base64 (see `mrbgem.rake`).
