#!/usr/bin/perl

# A test file of test/nginx-tests/self-test.sh. NT_SELF_TEST_RUN (plain, mruby
# or code) picks its outcome; see the table in self-test.sh.

use strict;
use warnings;
use Test::More;
use POSIX ();

my $mruby = ($ENV{NT_SELF_TEST_RUN} // "plain") ne "plain";

plan(tests => 12);
for my $n (1 .. 12) {
	ok($n != 3 || !$mruby, "subtest $n");
}
