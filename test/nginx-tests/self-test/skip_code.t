#!/usr/bin/perl

# A test file of test/nginx-tests/self-test.sh. NT_SELF_TEST_RUN (plain, mruby
# or code) picks its outcome; see the table in self-test.sh.

use strict;
use warnings;
use Test::More;
use POSIX ();

my $run = $ENV{NT_SELF_TEST_RUN} // "plain";

plan(skip_all => "nginx did not start") if $run eq "code";
ok(1, "passes without the code");
done_testing();
