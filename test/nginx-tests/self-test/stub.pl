# A test file of the stub suite on which self-test.sh runs run.sh: it copies
# this file to each of the names below. run.sh makes its three runs and
# repeats the files that differ; the files end as this table says:
#
#   file           plain    mruby                 code
#   http_listen.t  passes   passes                passes
#   pass.t         passes   passes                passes, and writes ran.tsv
#   once.t         passes   fails the first time  passes
#   twice.t        passes   fails                 fails
#   once_code.t    passes   passes                fails the first time
#
# Each file writes its start and its end to the file log in
# NT_SELF_TEST_STATE, for the order in which the files ran.

use strict;
use warnings;

use Test::More tests => 1;

my $state = $ENV{NT_SELF_TEST_STATE};
my $code = $ENV{TEST_NGINX_GLOBALS_HTTP};
my $run = defined $code ? 'code'
	: $ENV{TEST_NGINX_BINARY} =~ m!/plain/src/objs/nginx$! ? 'plain' : 'mruby';
my ($file) = $0 =~ /(\w+)\.t$/;

sub append {
	my ($path, $text) = @_;
	open my $fh, '>>', $path or die "$path: $!";
	syswrite $fh, $text;
	close $fh;
}

append("$state/log", "$run $file starts\n");
# Files that run in parallel overlap.
select undef, undef, undef, 0.2;

my $first_time = mkdir "$state/$run-$file";
my %fails = (
	once => $run eq 'mruby' && $first_time,
	twice => $run ne 'plain',
	once_code => $run eq 'code' && $first_time,
);
ok(!$fails{$file}, $file);

if ($run eq 'code' && $file eq 'pass') {
	my ($ran) = $code =~ /RAN = "(.+)"/;
	append($ran, "access\t1\nstream session\t1\n");
}
append("$state/log", "$run $file ends\n");
