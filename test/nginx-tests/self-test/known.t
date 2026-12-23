#!/usr/bin/perl

# A test file of test/nginx-tests/self-test.sh. NT_SELF_TEST_RUN (plain, mruby
# or code) picks its outcome; see the table in self-test.sh.

use strict;
use warnings;
use Test::More;
use POSIX ();

my $run = $ENV{NT_SELF_TEST_RUN} // "plain";

plan(tests => 6);
ok(!($_ == 1 || $_ == 4 || $_ == 5) || $run ne "code", "subtest $_") for 1 .. 6;
