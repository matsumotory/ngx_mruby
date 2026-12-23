#!/usr/bin/perl

# Compares the results of the three runs of nginx-tests that
# test/nginx-tests/run.sh made (results.tsv of results.pl, nginx-V.txt and
# prove.log in OUT/plain, OUT/mruby and OUT/code): the run with ngx_mruby
# (mruby) with the one without it (plain), and the run with ngx_mruby code
# (code) with the one without code (mruby). In each comparison these are
# findings:
#
#   - a test file that fails, and does not fail in the run it is compared
#     with
#   - a test file that fails in both, with a failed subtest or an end (a
#     missing or wrong plan, a signal, an exit status) that the other run
#     does not have
#   - a test file that is skipped, and is not skipped in the other run: the
#     builds have the same modules, so nginx did not start
#
# In the comparison of the code, the failed subtests that CODE_DIR/known.txt
# lists for a file are no finding (its first lines say how it is written).
# A listed file that passes, or in which other subtests fail, is one, and so
# is an exception that a block of the code raised, and, in a run of the whole
# suite (NGINX_TESTS_FILES is not set), a block of the code that never ran.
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
#
# In GitHub Actions (GITHUB_ACTIONS=true) it also prints an error annotation
# for each finding. The exit status:
#
#   0  the results were compared and there is no finding
#   1  the results were compared, the files above are written, and there is
#      at least one finding: the check fails, as the author of a change has
#      to fix it
#   2  the results could not be compared: a result file is missing or
#      empty, the runs had different sets of files, known.txt has a line
#      that is not "file | failed subtests | reason", or no block of the
#      code ran in a run of the whole suite

use strict;
use warnings;

# A failure to compare exits with 2, so that it is told from the result 1
# (findings).
$SIG{__DIE__} = sub {
	die @_ if $^S;
	print STDERR @_;
	exit 2;
};

my ($out, $code_dir, $suite_commit, $nginx_ver, $head) = @ARGV;
die "usage: compare.pl OUT CODE_DIR NGINX_TESTS_COMMIT NGINX_SRC_VER"
	. " NGX_MRUBY_COMMIT\n" unless defined $head;

my @runs = qw/plain mruby code/;
my %title = (
	plain => 'nginx without ngx_mruby',
	mruby => 'nginx with ngx_mruby',
	code => 'nginx with ngx_mruby and the code',
);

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

my %r = map { $_ => read_results($_) } @runs;
my @files = sort keys %{$r{plain}};
for my $run (@runs) {
	die "compare.pl: the runs plain and $run had different test files\n"
		if "@files" ne join ' ', sort keys %{$r{$run}};
}

# known.txt.
my %known;
{
	my $path = "$code_dir/known.txt";
	open my $fh, '<', $path or die "compare.pl: cannot open $path: $!\n";
	while (<$fh>) {
		next if /^\s*(#|$)/;
		/^(\S+\.t) \| (\d[\d, -]*) \| (\S.*)$/
			or die "compare.pl: $path line $.: not"
				. " \"file | failed subtests | reason\"\n";
		$known{$1} = { subtests => $2, reason => $3,
			failed => { map { $_ => 1 } numbers($2) } };
	}
	close $fh;
}

# What a run has and the run that it is compared with has not.
sub difference {
	my ($file, $run, $base) = @_;
	my ($h, $b) = ($r{$run}{$file}, $r{$base}{$file});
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

# The findings, by comparison: [file, what].
my %findings = (mruby => [], code => []);
my (@both, @only_plain, @known_seen);

for my $file (@files) {
	my ($m, $p) = map { $r{$_}{$file}{result} } qw/mruby plain/;
	push @both, $file if $m eq 'failed' && $p eq 'failed';
	push @only_plain, $file if $m eq 'passed' && $p ne 'passed';
	push @{$findings{mruby}}, [$file, ''] if difference($file, 'mruby', 'plain');

	my $d = difference($file, 'code', 'mruby');
	my $k = $known{$file};
	if (!$k) {
		push @{$findings{code}}, [$file, ''] if $d;
	} elsif (!$d) {
		# A file that did not run says nothing about its line.
		push @{$findings{code}}, [$file, "known.txt lists the subtests"
			. " $k->{subtests}, which do not fail with the code only"]
			if $r{code}{$file}{result} ne 'skipped';
	} elsif ($d->{new} eq 'failed' && $d->{ended} eq ''
		&& same($d->{failed}, $k->{failed}))
	{
		push @known_seen, $file;
	} else {
		push @{$findings{code}}, [$file, "known.txt lists the subtests"
			. " $k->{subtests}"];
	}
}

# A listed file that the suite no longer has.
my $whole = ($ENV{NGINX_TESTS_FILES} // '') eq '';
if ($whole) {
	for my $file (sort grep { !$r{code}{$_} } keys %known) {
		push @{$findings{code}}, [$file, 'known.txt lists it, and the'
			. ' suite does not have it'];
	}
}

# The counts of the blocks of the code: the names that http.conf and
# stream.conf give to CodeRun.run, and what the workers added to ran.tsv.
my (%ran, @blocks);
for my $conf (qw/http stream/) {
	open my $fh, '<', "$code_dir/$conf.conf"
		or die "compare.pl: cannot open $code_dir/$conf.conf: $!\n";
	while (<$fh>) {
		push @blocks, $1 if /CodeRun\.run\("([^"]+)"\)/;
	}
	close $fh;
}
if (open my $fh, '<', "$out/code/ran.tsv") {
	while (<$fh>) {
		$ran{$1} += $2 if /^(.*)\t(\d+)$/;
	}
	close $fh;
}
die "compare.pl: no block of the code ran ($out/code/ran.tsv)\n"
	if $whole && !grep { $ran{$_} } @blocks;
my %is_block = map { $_ => 1 } @blocks;
my @raised = sort grep { !$is_block{$_} } keys %ran;
my @idle = grep { !$ran{$_} } @blocks;
push @{$findings{code}}, ['', "the block $_, $ran{$_} times"] for @raised;
if ($whole) {
	push @{$findings{code}}, ['', "the block $_ of the code never ran"]
		for @idle;
}

sub write_list {
	my ($name, @list) = @_;
	open my $fh, '>', "$out/$name" or die "compare.pl: $out/$name: $!\n";
	print $fh "$_\n" for @list;
	close $fh;
}
sub finding_files {
	return map { $_->[0] } grep { $_->[0] ne '' } @{$findings{$_[0]}};
}
write_list('only-mruby.txt', finding_files('mruby'));
write_list('both.txt', @both);
write_list('only-plain.txt', @only_plain);
write_list('only-code.txt', finding_files('code'));
write_list('known-code.txt', @known_seen);

sub count {
	my ($run, $result) = @_;
	return scalar grep { $r{$run}{$_}{result} eq $result } @files;
}

sub subtests {
	my ($run) = @_;
	local $_;
	open my $fh, '<', "$out/$run/prove.log" or return '?';
	while (<$fh>) {
		return $1 if /^Files=\d+, Tests=(\d+)/;
	}
	return '?';
}

sub configure_args {
	my ($run) = @_;
	local $_;
	open my $fh, '<', "$out/$run/nginx-V.txt" or return '?';
	while (<$fh>) {
		return $1 if /^configure arguments: (.*)$/;
	}
	return '?';
}

# The result of a file in a run, for the lists of the summary.
sub result {
	my ($file, $run) = @_;
	my $x = $r{$run}{$file} or return 'not in the suite';
	return $x->{result} . ($x->{detail} ne '' ? " ($x->{detail})" : '');
}

sub list_md {
	my ($title, @lines) = @_;
	return "### $title: " . scalar(@lines) . "\n\n"
		. (@lines ? join('', map { "- $_\n" } @lines) . "\n" : "none\n\n");
}

sub finding_md {
	my ($run, $with, $base, $without) = @_;
	return map {
		my ($file, $what) = @$_;
		$file eq '' ? $what
			: "`$file`: $with " . result($file, $run) . "; $without "
				. result($file, $base) . ($what ne '' ? " ($what)" : '');
	} @{$findings{$run}};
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
		. " | " . subtests($run) . " |\n";
}
$md .= "\n";

$md .= list_md('Findings with ngx_mruby (against nginx without it)',
	finding_md('mruby', 'with ngx_mruby', 'plain', 'without'));
$md .= list_md('Findings with the code (against ngx_mruby without code)',
	finding_md('code', 'with the code', 'mruby', 'without'));
$md .= list_md('Fail with the code only, as code/known.txt lists them',
	map { "`$_`, subtests $known{$_}{subtests}: $known{$_}{reason}" }
		@known_seen);
$md .= list_md('Failed with and without ngx_mruby',
	map { "`$_`: with ngx_mruby " . result($_, 'mruby') . "; without "
		. result($_, 'plain') } @both);
$md .= list_md('Passed with ngx_mruby only',
	map { "`$_`: with ngx_mruby " . result($_, 'mruby') . "; without "
		. result($_, 'plain') } @only_plain);

$md .= "### How often the code ran\n\n";
$md .= join(', ', map { "$_ " . ($ran{$_} // 0) } @blocks) . "\n\n";

# The reasons of the skips, as the test files print them; a file is skipped
# when the machine lacks a perl module, a program or a feature that it needs,
# or nginx a module (the counts are those of the run with ngx_mruby).
my %reasons;
$reasons{$r{mruby}{$_}{detail}}++
	for grep { $r{mruby}{$_}{result} eq 'skipped' } @files;
if (%reasons) {
	$md .= "### Reasons of the skips with ngx_mruby\n\n";
	$md .= join(', ', map { "$_ ($reasons{$_})" }
		sort { $reasons{$b} <=> $reasons{$a} || $a cmp $b } keys %reasons)
		. "\n\n";
}

$md .= "Configure arguments with ngx_mruby: `" . configure_args('mruby') . "`\n\n";
$md .= "Configure arguments without: `" . configure_args('plain') . "`\n";

open my $fh, '>', "$out/summary.md" or die "compare.pl: $out/summary.md: $!\n";
print $fh $md;
close $fh;
print $md;

my %what = (
	mruby => 'with ngx_mruby and not without it',
	code => 'with the code and not without it',
);
my @found = map {
	my $run = $_;
	my ($with, $base) = $run eq 'mruby' ? ('with ngx_mruby', 'plain')
		: ('with the code', 'mruby');
	map { "$what{$run}: $_" } finding_md($run, $with, $base, 'without')
} qw/mruby code/;
if (($ENV{GITHUB_ACTIONS} // '') eq 'true') {
	print "::error title=nginx-tests::$_ (see the job summary and the"
		. " artifact nginx-tests)\n" for @found;
}
print STDERR "compare.pl: finding $_\n" for @found;
exit(@found ? 1 : 0);
