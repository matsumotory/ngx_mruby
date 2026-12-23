#!/usr/bin/perl

# A test file of test/nginx-tests/self-test.sh. NT_SELF_TEST_RUN (plain, mruby
# or code) picks its outcome; see the table in self-test.sh.

use strict;
use warnings;
use Test::More;
use POSIX ();

my $run = $ENV{NT_SELF_TEST_RUN} // "plain";

plan(tests => 3);
ok($_ != 2 || $run ne "code", "subtest $_") for 1 .. 3;
