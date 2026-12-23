#!/usr/bin/perl

# Compares the results of the three runs of nginx-tests that
# test/nginx-tests/run.sh made (OUT/plain, OUT/mruby and OUT/code, each with
# results.tsv of results.pl, prove.log, tap/ and nginx-V.txt): the run with
# ngx_mruby (mruby) with the one without it (plain), and the run with
# ngx_mruby code (code) with the one without code (mruby). A test file
# differs in a comparison when
#
#   - it fails, and does not fail in the run it is compared with
#   - it fails in both, with a failed subtest or an end (a missing or wrong
#     plan, a signal, an exit status) that the other run does not have
#   - it is skipped, and is not skipped in the other run: nginx did not
#     start, or the file did not get what it needs of the machine, as
#     http_listen.t when another program holds one of its ports
#
# In the comparison of the code, the failed subtests that DIR/code/known.txt
# lists for a file are no difference (its first lines say how it is written).
# A listed file that passes, or in which other subtests fail, does differ.
#
# A loaded machine makes files differ as well: some measure time, and the
# suite waits five seconds for nginx to start. So run.sh runs the files that
# differ once more, one at a time, in both runs of the comparison.
# "compare.pl --repeats" writes their names, and none when more than
# $MAX_REPEATS files differ, because the repeats would take long. The results
# of the repeats are in OUT/repeat/mruby and OUT/repeat/code. These are
# findings:
#
#   - a file that differs, unless it was repeated and did not differ then; a
#     repeat that skips the file in the run that is compared does not clear
#     the difference
#   - a process of nginx that a signal ended, more often than in the run it
#     is compared with, whatever the repeat gives; counted for each log, the
#     tap/ file of each test file and prove.log
#   - a file that is skipped with and without ngx_mruby, unless DIR/skips.txt
#     lists it with that reason: it checks nothing, for example because the
#     machine lacks a package
#   - an exception that a block of the code raised
#   - in a run of the whole suite (NGINX_TESTS_FILES is not set), a block of
#     the code that never ran, and a file of known.txt that the suite does
#     not have
#
# It writes:
#
#   OUT/summary.md       the counts of the three runs and the lists below,
#                        for the job summary
#   OUT/only-mruby.txt   the files of the findings with ngx_mruby
#   OUT/both.txt         files that fail with and without ngx_mruby
#   OUT/only-plain.txt   files that pass with ngx_mruby and not without it
#   OUT/only-code.txt    the files of the findings with the code
#   OUT/known-code.txt   files that fail with the code as known.txt says
#   OUT/once-mruby.txt, OUT/once-code.txt
#                        files that differed, and not when they were repeated
#   OUT/repeat/mruby.txt, OUT/repeat/code.txt
#                        with --repeats, and nothing else: the files that
#                        run.sh repeats
#
# In GitHub Actions (GITHUB_ACTIONS=true) it also prints an error annotation
# for each finding, and a warning for each file of once-*.txt. The exit
# status:
#
#   0  the results were compared and there is no finding
#   1  the results were compared, the files above are written, and there is
#      at least one finding: the check fails, as the author of a change has
#      to fix it
#   2  the results could not be compared: a result file is missing or
#      empty, the runs had different sets of files, the two nginx do not
#      differ by ngx_mruby alone (nginx -V), known.txt or skips.txt has a line that is
#      not in its form, or no block of the code ran in a run of the whole
#      suite

use strict;
use warnings;

# A failure to compare exits with 2, so that it is told from the result 1
# (findings).
$SIG{__DIE__} = sub {
	die @_ if $^S;
	print STDERR @_;
	exit 2;
};

my $only_repeats = @ARGV && $ARGV[0] eq '--repeats' && shift @ARGV;
my ($out, $dir, $suite_commit, $nginx_ver, $head) = @ARGV;
die "usage: compare.pl [--repeats] OUT DIR NGINX_TESTS_COMMIT NGINX_SRC_VER"
	. " NGX_MRUBY_COMMIT\n" unless defined $head;

my $MAX_REPEATS = 10;

my @runs = qw/plain mruby code/;
my %title = (
	plain => 'nginx without ngx_mruby',
	mruby => 'nginx with ngx_mruby',
	code => 'nginx with ngx_mruby and the code',
);
# The two comparisons, by the run that is compared: the run it is compared
# with, and what the lists call it.
my @compared = qw/mruby code/;
my %base = (mruby => 'plain', code => 'mruby');
my %with = (mruby => 'with ngx_mruby', code => 'with the code');

# The numbers of a list of subtests as prove prints it ("1-3, 7").
sub numbers {
	my ($list) = @_;
	return map { /^(\d+)-(\d+)$/ ? ($1 .. $2) : $_ }
		grep { $_ ne '' } split /[,; ]+/, $list;
}

# The results of a run. For a failed file: the failed subtests, and what the
# detail says besides them (a wrong plan, a signal, another exit status).
sub read_results {
	my ($run) = @_;
	local $_;
	my $tsv = "$out/$run/results.tsv";
	my %r;
	open my $fh, '<', $tsv or die "compare.pl: cannot open $tsv: $!\n";
	while (<$fh>) {
		chomp;
		my ($file, $result, $detail) = split /\t/, $_, 3;
		$detail //= '';
		my $ended = $detail;
		my $subtests = '';
		$subtests = $1 if $ended =~ s/Failed tests?: (\d[\d,; -]*)//;
		my %failed = map { $_ => 1 } numbers($subtests);
		# A test file exits with the number of its failed subtests.
		$ended =~ s/Non-zero exit status: (\d+)/$1 == keys %failed ? '' : $&/e;
		$ended =~ s/^[; ]+|[; ]+$//g;
		$r{$file} = { result => $result, detail => $detail,
			failed => \%failed, ended => $result eq 'failed' ? $ended : '' };
	}
	close $fh;
	die "compare.pl: $tsv is empty\n" unless %r;
	return \%r;
}

# By run, and further down also those of the repeats.
my %r = map { $_ => read_results($_) } @runs;
my @files = sort keys %{$r{plain}};
for my $run (@runs) {
	die "compare.pl: the runs plain and $run had different test files\n"
		if "@files" ne join ' ', sort keys %{$r{$run}};
}

# The lines of known.txt or skips.txt that are no comment, each as its
# fields.
sub read_list {
	my ($path, $line, $form) = @_;
	local $_;
	my @list;
	open my $fh, '<', $path or die "compare.pl: cannot open $path: $!\n";
	while (<$fh>) {
		next if /^\s*(#|$)/;
		my @fields = /$line/
			or die "compare.pl: $path line $.: not \"$form\"\n";
		push @list, \@fields;
	}
	close $fh;
	return @list;
}

my %known;
for (read_list("$dir/code/known.txt",
	qr/^(\S+\.t) \| (\d[\d, -]*) \| (\S.*)$/,
	'file | failed subtests | reason'))
{
	my ($file, $subtests, $reason) = @$_;
	$known{$file} = { subtests => $subtests, reason => $reason,
		failed => { map { $_ => 1 } numbers($subtests) } };
}

my %skip;
for (read_list("$dir/skips.txt", qr/^(\S+\.t) \| (\S.*)$/, 'file | reason')) {
	my ($file, $reason) = @$_;
	$skip{$file}{$reason} = 1;
}

# What the result $h has and the result $b, which it is compared with, has
# not.
sub difference {
	my ($h, $b) = @_;
	return if $h->{result} eq 'passed';
	return { new => 'skipped' }
		if $h->{result} eq 'skipped' && $b->{result} ne 'skipped';
	return if $h->{result} eq 'skipped';
	my %failed = map { $_ => 1 } grep { !$b->{failed}{$_} } keys %{$h->{failed}};
	my $ended = $h->{ended} ne $b->{ended} ? $h->{ended} : '';
	return if $b->{result} eq 'failed' && !%failed && $ended eq '';
	return { new => 'failed', failed => \%failed, ended => $ended };
}

sub same {
	my ($x, $y) = @_;
	return join(',', sort keys %$x) eq join(',', sort keys %$y);
}

# Whether a file with the results $h and $b differs in the comparison of
# $run: undef when it does not, else a note for the lists, which may be
# empty.
sub differs {
	my ($run, $file, $h, $b) = @_;
	my $d = difference($h, $b);
	my $k = $run eq 'code' ? $known{$file} : undef;
	if (!$k) {
		return $d ? '' : undef;
	}
	if (!$d) {
		# A file that did not run says nothing about its line.
		return $h->{result} eq 'skipped' ? undef
			: "known.txt lists the subtests $k->{subtests}, which do not"
				. ' fail with the code only';
	}
	return undef if $d->{new} eq 'failed' && $d->{ended} eq ''
		&& same($d->{failed}, $k->{failed});
	return "known.txt lists the subtests $k->{subtests}";
}

# The files that differ, by comparison: [file, note].
my %differ = map { $_ => [] } @compared;
for my $run (@compared) {
	for my $file (@files) {
		my $note = differs($run, $file, $r{$run}{$file},
			$r{$base{$run}}{$file});
		push @{$differ{$run}}, [$file, $note] if defined $note;
	}
}

sub write_list {
	my ($name, @list) = @_;
	open my $fh, '>', "$out/$name" or die "compare.pl: $out/$name: $!\n";
	print $fh "$_\n" for @list;
	close $fh or die "compare.pl: $out/$name: $!\n";
}

if ($only_repeats) {
	for my $run (@compared) {
		my @list = map { $_->[0] } @{$differ{$run}};
		write_list("repeat/$run.txt", @list > $MAX_REPEATS ? () : @list);
	}
	exit 0;
}

# What nginx -V of a run prints: the configure arguments, and the other lines,
# which name the nginx version, the compiler and OpenSSL. The two nginx have
# the same, but for the two modules that run.sh puts before the configure
# arguments of the one with ngx_mruby.
sub nginx_v {
	my ($run) = @_;
	local $_;
	my $path = "$out/$run/nginx-V.txt";
	open my $fh, '<', $path or die "compare.pl: cannot open $path: $!\n";
	my ($args, $other) = (undef, '');
	while (<$fh>) {
		if (/^configure arguments: (.*)$/) {
			$args = $1;
		} else {
			$other .= $_;
		}
	}
	close $fh;
	die "compare.pl: $path has no configure arguments\n" unless defined $args;
	return { args => $args, other => $other };
}

my %v = map { $_ => nginx_v($_) } @runs;
my %args = map { $_ => $v{$_}{args} } @runs;
{
	my $path = qr/'[^']*'|\S+/;
	my $added = $args{mruby} =~ /^(--add-module=$path --add-module=$path )/
		? $1 : '';
	die "compare.pl: the nginx of the runs plain and mruby do not differ by"
		. " ngx_mruby alone (see nginx-V.txt of both; run.sh keeps the nginx"
		. " without ngx_mruby in plain/ of the output directory, so remove"
		. " that to build it again)\n"
		if $added eq '' || $args{mruby} ne $added . $args{plain}
		|| $v{mruby}{other} ne $v{plain}{other};
	die "compare.pl: the runs mruby and code had different nginx (see"
		. " nginx-V.txt of both)\n"
		if $args{code} ne $args{mruby} || $v{code}{other} ne $v{mruby}{other};
}

# The two results of a file in a comparison, in words.
sub in_words {
	my ($run, $h, $b) = @_;
	my ($x, $y) = map {
		$_->{result} . ($_->{detail} ne '' ? " ($_->{detail})" : '')
	} $h, $b;
	return "$with{$run} $x; without $y";
}

# The findings by comparison, and of the files that are skipped with and
# without ngx_mruby: [file, or '', text]. %once has the files that did not
# differ when they were repeated.
my %findings = map { $_ => [] } @compared, 'skips';
my %once = map { $_ => [] } @compared;

# What is compared: the two runs, and the two of the repeat. The list of
# --repeats is of this run, and the files in OUT/repeat can be older when it
# is empty.
my %pairs = map { $_ => { runs => [$_, $base{$_}] } } @compared;
for my $run (@compared) {
	next unless -s "$out/repeat/$run.txt";
	$pairs{$run}{repeat} = ["repeat/$run/$run", "repeat/$run/$base{$run}"];
	$r{$_} = read_results($_) for @{$pairs{$run}{repeat}};
}

for my $run (@compared) {
	for (@{$differ{$run}}) {
		my ($file, $note) = @$_;
		my $text = "`$file`: "
			. in_words($run, $r{$run}{$file}, $r{$base{$run}}{$file});
		my ($h, $b) = map { $r{$_}{$file} } @{$pairs{$run}{repeat} // []};
		my $list = \%findings;
		if ($h && $b) {
			$text .= '. Repeated alone: ' . in_words($run, $h, $b);
			# A file that the repeat skips in the compared run did not
			# run again.
			$list = \%once unless $h->{result} eq 'skipped'
				|| defined differs($run, $file, $h, $b);
		}
		$text .= " ($note)" if $note ne '';
		push @{$list->{$run}}, [$file, $text];
	}
}

# The processes of nginx that a signal ended, by the alert that the master
# logs ("worker process 123 exited on signal 11"), and how often each log has
# it. A test file with an alert in its error log fails a
# subtest and prints the alert to its standard error, which is in prove.log.
# In a file that expects alerts (todo_alerts() of the suite), that subtest
# does not count, and prints it to the standard output, which is in tap/.
sub signals {
	my ($run) = @_;
	local $_;
	my %signals;
	for my $log ('prove.log', map { "tap/$_" } sort keys %{$r{$run}}) {
		my $path = "$out/$run/$log";
		open my $fh, '<', $path or die "compare.pl: cannot open $path: $!\n";
		while (<$fh>) {
			while (/([a-z][a-z ]*) \d+ (exited on signal \d+)/g) {
				$signals{"$1 $2"}{$log}++;
			}
		}
		close $fh;
	}
	return \%signals;
}

# The counts are compared log by log: a signal that moves from one test file
# to another is one.
for my $run (@compared) {
	for my $pair (grep { $_ } @{$pairs{$run}}{qw/runs repeat/}) {
		my ($h, $b) = map { signals($_) } @$pair;
		for my $what (sort keys %$h) {
			my ($n, $m, @logs) = (0, 0);
			for my $log (sort keys %{$h->{$what}}) {
				my $other = $b->{$what}{$log} // 0;
				next unless $h->{$what}{$log} > $other;
				$n += $h->{$what}{$log};
				$m += $other;
				push @logs, "$pair->[0]/$log";
			}
			push @{$findings{$run}}, ['', "$what: $n times $with{$run} ("
				. join(', ', @logs) . "), $m times without"]
				if @logs;
		}
	}
}

# A file that is skipped with and without ngx_mruby.
for my $file (@files) {
	my @skipped = grep { $_->{result} eq 'skipped' }
		map { $r{$_}{$file} } qw/plain mruby/;
	next if @skipped < 2;
	my ($other) = grep { !$skip{$file}{$_->{detail}} } @skipped;
	push @{$findings{skips}}, [$file, "`$file`: $other->{detail}"] if $other;
}

# A listed file that the suite no longer has.
my $whole = ($ENV{NGINX_TESTS_FILES} // '') eq '';
if ($whole) {
	push @{$findings{code}}, [$_, "`$_`: known.txt lists it, and the suite"
		. ' does not have it'] for sort grep { !$r{code}{$_} } keys %known;
}

# The counts of the blocks of the code: the names that http.conf and
# stream.conf give to CodeRun.run, and what the workers added to ran.tsv.
my (%ran, %raised, @blocks);
for my $conf (qw/http stream/) {
	my $path = "$dir/code/$conf.conf";
	open my $fh, '<', $path or die "compare.pl: cannot open $path: $!\n";
	while (<$fh>) {
		push @blocks, $1 if /CodeRun\.run\("([^"]+)"\)/;
	}
	close $fh;
}
my %is_block = map { $_ => 1 } @blocks;
for my $run (grep { $r{$_} } 'code', 'repeat/code/code') {
	open my $fh, '<', "$out/$run/ran.tsv" or next;
	while (<$fh>) {
		my ($name, $n) = /^(.*)\t(\d+)$/ or next;
		$raised{$name} += $n if !$is_block{$name};
		$ran{$name} += $n if $is_block{$name} && $run eq 'code';
	}
	close $fh;
}
die "compare.pl: no block of the code ran ($out/code/ran.tsv)\n"
	if $whole && !%ran;
push @{$findings{code}}, ['', "the block $_, $raised{$_} times"]
	for sort keys %raised;
if ($whole) {
	push @{$findings{code}}, ['', "the block $_ of the code never ran"]
		for grep { !$ran{$_} } @blocks;
}

my @both = grep { $r{mruby}{$_}{result} eq 'failed'
	&& $r{plain}{$_}{result} eq 'failed' } @files;
my @only_plain = grep { $r{mruby}{$_}{result} eq 'passed'
	&& $r{plain}{$_}{result} ne 'passed' } @files;
my %code_differs = map { $_->[0] => 1 } @{$differ{code}};
my @known_seen = grep { $known{$_} && $r{code}{$_}{result} eq 'failed'
	&& !$code_differs{$_} } @files;

for my $run (@compared) {
	write_list("only-$run.txt",
		grep { $_ ne '' } map { $_->[0] } @{$findings{$run}});
	write_list("once-$run.txt", map { $_->[0] } @{$once{$run}});
}
write_list('both.txt', @both);
write_list('only-plain.txt', @only_plain);
write_list('known-code.txt', @known_seen);

sub count {
	my ($run, $result) = @_;
	return scalar grep { $r{$run}{$_}{result} eq $result } @files;
}

# Reads prove.log of a run: the number of subtests, and how often nginx
# printed each message to the standard error of the test files, without the
# directory and the ports of the test file.
sub read_log {
	my ($run) = @_;
	local $_;
	my ($subtests, %messages) = ('?');
	open my $fh, '<', "$out/$run/prove.log"
		or die "compare.pl: cannot open $out/$run/prove.log: $!\n";
	while (<$fh>) {
		$subtests = $1 if /^Files=\d+, Tests=(\d+)/;
		my ($message) = /(nginx: \[[a-z]+\] .*\S)/ or next;
		$message =~ s{[^\s"']*nginx-test-\w+}{TESTDIR}g;
		$message =~ s{:8\d{3}\b}{:PORT}g;
		$messages{$message}++;
	}
	close $fh;
	return { subtests => $subtests, messages => \%messages };
}

my %log = map { $_ => read_log($_) } @runs;
my %seen = map { map { $_ => 1 } keys %{$log{$_}{messages}} } @runs;
my @messages;
for my $message (sort keys %seen) {
	my ($plain, $mruby, $code) = map { $log{$_}{messages}{$message} // 0 } @runs;
	push @messages, "`$message`: $plain times without ngx_mruby, $mruby with"
		. " it, $code with the code" if $mruby != $plain || $code != $plain;
}

sub list_md {
	my ($title, @lines) = @_;
	return "### $title: " . scalar(@lines) . "\n\n"
		. (@lines ? join('', map { "- $_\n" } @lines) . "\n" : "none\n\n");
}

chomp(my $date = `date -u '+%Y-%m-%d %H:%M UTC'`);
chomp(my $machine = `uname -sm`);

my $md = '';
$md .= "## nginx-tests\n\n";
$md .= "nginx-tests `$suite_commit` on $nginx_ver, ngx_mruby `$head`,"
	. " $machine, $date.\n\n";
$md .= "| Run | Test files | Passed | Failed | Skipped | Subtests run |\n";
$md .= "|---|---|---|---|---|---|\n";
for my $run (@runs) {
	$md .= "| $title{$run} | " . scalar(@files) . " | " . count($run, 'passed')
		. " | " . count($run, 'failed') . " | " . count($run, 'skipped')
		. " | $log{$run}{subtests} |\n";
}
$md .= "\n";

$md .= list_md('Findings with ngx_mruby (against nginx without it)',
	map { $_->[1] } @{$findings{mruby}});
$md .= list_md('Findings with the code (against ngx_mruby without code)',
	map { $_->[1] } @{$findings{code}});
$md .= list_md('Skipped with and without ngx_mruby, and not listed in'
	. ' skips.txt', map { $_->[1] } @{$findings{skips}});
for my $run (@compared) {
	my $n = @{$differ{$run}};
	$md .= "$n files differ $with{$run}: too many to repeat them (at most"
		. " $MAX_REPEATS).\n\n" if $n > $MAX_REPEATS;
}
$md .= list_md('Differed once, and not when the file was repeated alone',
	map { $_->[1] } map { @{$once{$_}} } @compared);
$md .= list_md('Fail with the code only, as code/known.txt lists them',
	map { "`$_`, subtests $known{$_}{subtests}: $known{$_}{reason}" }
		@known_seen);
$md .= list_md('Failed with and without ngx_mruby', map { "`$_`: "
	. in_words('mruby', $r{mruby}{$_}, $r{plain}{$_}) } @both);
$md .= list_md('Passed with ngx_mruby only', map { "`$_`: "
	. in_words('mruby', $r{mruby}{$_}, $r{plain}{$_}) } @only_plain);
$md .= list_md('Messages of nginx that one run printed more often than'
	. ' another', @messages);

$md .= "### How often the code ran\n\n";
$md .= join(', ', map { "$_ " . ($ran{$_} // 0) } @blocks) . "\n\n";

# The reasons of the skips, as the test files print them (the counts are
# those of the run with ngx_mruby).
my %reasons;
$reasons{$r{mruby}{$_}{detail}}++
	for grep { $r{mruby}{$_}{result} eq 'skipped' } @files;
if (%reasons) {
	$md .= "### Reasons of the skips with ngx_mruby\n\n";
	$md .= join(', ', map { "$_ ($reasons{$_})" }
		sort { $reasons{$b} <=> $reasons{$a} || $a cmp $b } keys %reasons)
		. "\n\n";
}

$md .= "Configure arguments with ngx_mruby: `$args{mruby}`\n\n";
$md .= "Configure arguments without: `$args{plain}`\n";

open my $fh, '>', "$out/summary.md" or die "compare.pl: $out/summary.md: $!\n";
print $fh $md;
close $fh or die "compare.pl: $out/summary.md: $!\n";
print $md;

my %what = (
	mruby => 'with ngx_mruby and not without it',
	code => 'with the code and not without it',
	skips => 'skipped with and without ngx_mruby, not listed in skips.txt',
);
my @found = map {
	my $what = $what{$_};
	map { "$what: $_->[1]" } @{$findings{$_}};
} @compared, 'skips';
my @warned = map {
	my $what = $with{$_};
	map { "differed $what, and not when it was repeated alone: $_->[1]" }
		@{$once{$_}};
} @compared;
if (($ENV{GITHUB_ACTIONS} // '') eq 'true') {
	my $see = '(see the job summary and the artifact nginx-tests)';
	print "::error title=nginx-tests::$_ $see\n" for @found;
	print "::warning title=nginx-tests::$_ $see\n" for @warned;
}
print STDERR "compare.pl: finding $_\n" for @found;
print STDERR "compare.pl: no finding, $_\n" for @warned;
exit(@found ? 1 : 0);
