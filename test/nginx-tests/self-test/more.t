#!/usr/bin/perl

# A test file of test/nginx-tests/self-test.sh. NT_SELF_TEST_RUN (plain, mruby
# or code) picks its outcome; see the table in self-test.sh.

use strict;
use warnings;
use Test::More;
use POSIX ();

my $run = $ENV{NT_SELF_TEST_RUN} // "plain";

plan(tests => 4);
# Subtest 1 fails in every run, and one more in each of the others.
ok(1 < $_ && !($_ == 2 && $run ne "plain") && !($_ == 3 && $run eq "code"),
	"subtest $_") for 1 .. 4;
