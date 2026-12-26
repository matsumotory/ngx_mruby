#!/usr/bin/env ruby
# frozen_string_literal: true

# Reads build_config.rb as rake does, without building anything, and prints the
# MRB_SYMBOL_MAX that the nginx side of the build (the build "host") gets, or
# the error that stops the build. It runs with CRuby, like the other helpers in
# this directory, for test/t/cases/core_ext.rb: test.sh builds mruby with a
# limit of its own, so no answer of the test nginx shows the default.
#
# Usage: ruby test/t/cases/_build_defines.rb BUILD_CONFIG
#
# NGX_MRUBY_SYMBOL_MAX is read from the environment, as in a build.

MRUBY_ROOT = File.expand_path('mruby', File.dirname(File.expand_path(ARGV[0])))

module MRuby
  # A build that takes every setting and keeps the defines.
  class Build
    attr_reader :defines

    def initialize(name, &block)
      @defines = []
      instance_exec(self, &block)
      puts @defines.grep(/\AMRB_SYMBOL_MAX=/) if name == 'host'
    end

    # conf.cc and conf.linker have flags and libraries, which are lists.
    def cc
      yield Struct.new(:flags, :libraries).new([], [])
    end
    alias linker cc

    def gem(*, **); end
    def toolchain(*); end
    def enable_debug; end
  end

  class CrossBuild < Build; end

  module Gem
    class Specification; end
  end
end

begin
  load File.expand_path(ARGV[0])
rescue StandardError => e
  puts e.class
end
