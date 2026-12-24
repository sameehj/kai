#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# kai-check: are your secrets sitting in your AI agents' saved chats, what do
#            your local settings keep or send, and does an installed skill show
#            published signs of the LeaderboardCoup campaign (December 2026)?
#
#   - Reads only. It changes nothing and installs nothing.
#   - No network. Nothing leaves this computer.
#   - Never prints a whole secret: at most its last 4 characters, so you can find
#     it on the service's page. It also names the chats that hold one.
#   - Never opens login files (auth.json, .credentials.json) or your key files.
#
#   sh kai-check.sh                 which secrets, and in which chats, so you can
#                                   replace them. For you: don't share it.
#   sh kai-check.sh --share         counts only: no file names, safe to share
#   sh kai-check.sh --env .env      also: are the values of this .env file in your
#                                   chats? Reads that one file, prints names only.
#   sh kai-check.sh --all           also a Cursor database over 5 GB
#
# Don't take our word for "no network". On a Mac, macOS itself can forbid it:
#   sandbox-exec -p '(version 1)(allow default)(deny network*)' sh kai-check.sh
#
# Covers Claude Code, Codex and Cursor on macOS and Linux.
# Needs perl, and sqlite3 for Cursor's main chat database (macOS has both).
# Everything is inside main(), so a half-finished download runs nothing.

main() {
  command -v perl >/dev/null 2>&1 || { echo "kai-check needs perl, which wasn't found." >&2; exit 1; }
  perl - "$@" <<'PERL'
use strict; use warnings;
use Cwd (); use File::Find (); use JSON::PP (); use Digest::SHA qw(sha256);
use MIME::Base64 qw(decode_base64 encode_base64);
$| = 1;

my ($all_db, $where, @envs) = (0, 1);
while (defined(my $a = shift @ARGV)) {
  if ($a eq '--all') { $all_db = 1 } elsif ($a eq '--where') { $where = 1 } elsif ($a eq '--share') { $where = 0 }
  elsif ($a eq '--env' && @ARGV) { push @envs, shift @ARGV }
  else { die "usage: sh kai-check.sh [--share] [--env FILE] [--all]\n" }
}
my $home   = $ENV{HOME} or die "HOME is not set\n";
my $claude = $ENV{CLAUDE_CONFIG_DIR} || "$home/.claude";
my $codex  = $ENV{CODEX_HOME}        || "$home/.codex";
my $cursor = "$home/.cursor";
my $curapp = $^O eq 'darwin' ? "$home/Library/Application Support/Cursor/User" : "$home/.config/Cursor/User";
my $curdb  = "$curapp/globalStorage/state.vscdb";
my $tty    = -t STDOUT && !$ENV{NO_COLOR};
sub c { my ($n, $s) = @_; $tty ? "\e[${n}m$s\e[0m" : $s }

# ---------- 1. Secrets in saved chats ----------
# Only formats that are hard to mistake for anything else. A missed secret is
# better than a false alarm. Each rule: name, plural, literals that must appear
# (a fast skip), pattern, and a test that says how sure the match is:
#   2  complete: a checksum or the key's own structure proves nothing is missing
#   1  looks right, but this format has nothing to check against
#   0  cut off, hidden or made up: reported apart, never counted
my $B = qr/(?:(?<![A-Za-z0-9_-])|(?<=\\[nrt]))/; my $E = qr/(?![A-Za-z0-9_-])/;
sub crc_ok {                             # GitHub and npm end in a CRC32 of the rest
  my ($body, $sum) = $_[0] =~ /_([A-Za-z0-9]{30})([A-Za-z0-9]{6})$/ or return 1;   # another length: can't tell
  my $crc = 0xFFFFFFFF;
  for my $ch (unpack 'C*', $body) { $crc ^= $ch; $crc = $crc & 1 ? ($crc >> 1) ^ 0xEDB88320 : $crc >> 1 for 1 .. 8 }
  $crc ^= 0xFFFFFFFF;
  my $o = ''; for (1 .. 6) { $o = ('0' .. '9', 'A' .. 'Z', 'a' .. 'z')[$crc % 62] . $o; $crc = int($crc / 62) }
  return $o eq $sum ? 2 : 0;
}
my $one = sub { 1 }; my $two = sub { 2 };
my @RULES = (
  ['private key', 'private keys', ['PRIVATE KEY-----'], undef],
  ['Anthropic key', 'Anthropic keys', ['sk-ant-'], qr/$B(sk-ant-[a-z]+[0-9]{2}-[A-Za-z0-9_-]{20,})/,
    sub { $_[0] =~ /^sk-ant-(?:api03|admin01)-[\w-]{93}AA$/ || $_[0] =~ /^sk-ant-(?!api03|admin01)[a-z]+\d\d-[\w-]{80,}AA$/ ? 2 : 0 }],
  ['OpenAI key', 'OpenAI keys', ['sk-proj-', 'sk-svcacct-', 'sk-admin-', 'T3BlbkFJ'],
    qr/$B(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})/,
    sub { $_[0] =~ /^sk-(?:[a-z]+-(?:[\w-]{74}|[\w-]{58})T3BlbkFJ(?:[\w-]{74}|[\w-]{58})|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})$/ ? 2
        : $_[0] =~ /T3BlbkFJ[\w-]{20,}$/ ? 1 : 0 }],
  ['GitHub token', 'GitHub tokens', ['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_'],
    qr/$B(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})$E/, sub { $_[0] =~ /^gh._/ ? crc_ok($_[0]) : 1 }],
  ['npm token', 'npm tokens', ['npm_'], qr/$B(npm_[A-Za-z0-9]{36})$E/, \&crc_ok],
  ['AWS secret key', 'AWS secret keys', ['aws_secret_access_key', 'AWS_SECRET_ACCESS_KEY', 'SecretAccessKey', 'secretAccessKey'],
    qr/(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|[Ss]ecretAccessKey)[\\"'\s=:]+([A-Za-z0-9\/+]{40})(?![A-Za-z0-9\/+=])/, $one],
  ['Google API key', 'Google API keys', ['AIza'], qr/$B(AIza[A-Za-z0-9_-]{35})$E/, $one],
  ['Google OAuth secret', 'Google OAuth secrets', ['GOCSPX-'], qr/$B(GOCSPX-[A-Za-z0-9_-]{28})$E/, $one],
  ['GitLab token', 'GitLab tokens', ['glpat-'], qr/$B(glpat-[A-Za-z0-9_.-]{20,})/, $one],
  ['Slack token', 'Slack tokens', ['xoxb-', 'xoxa-', 'xoxp-', 'xoxr-', 'xoxs-'], qr/$B(xox[baprs]-[0-9]{8,}-[A-Za-z0-9-]{16,})/, $one],
  ['Stripe live key', 'Stripe live keys', ['k_live_'], qr/$B([sr]k_live_[A-Za-z0-9]{20,})/, $one],
  ['OpenRouter key', 'OpenRouter keys', ['sk-or-v1-'], qr/$B(sk-or-v1-[a-f0-9]{64})$E/, $one],
  ['Hugging Face token', 'Hugging Face tokens', ['hf_'], qr/$B(hf_[A-Za-z]{34})$E/, $one],
  ['Groq key', 'Groq keys', ['gsk_'], qr/$B(gsk_[A-Za-z0-9]{52})$E/, $one],
  ['xAI key', 'xAI keys', ['xai-'], qr/$B(xai-[A-Za-z0-9]{80})$E/, $one],
  ['Perplexity key', 'Perplexity keys', ['pplx-'], qr/$B(pplx-[A-Za-z0-9]{48})$E/, $one],
  ['Replicate token', 'Replicate tokens', ['r8_'], qr/$B(r8_[A-Za-z0-9]{37})$E/, $one],
  ['SendGrid key', 'SendGrid keys', ['SG.'], qr/$B(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})$E/, $one],
  ['PyPI token', 'PyPI tokens', ['pypi-AgEIcHlwaS5vcmc'], qr/$B(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})/, $one],
  ['DigitalOcean token', 'DigitalOcean tokens', ['dop_v1_'], qr/$B(dop_v1_[a-f0-9]{64})$E/, $one],
  ['Databricks token', 'Databricks tokens', ['dapi'], qr/$B(dapi[a-f0-9]{32}(?:-\d)?)$E/, $one],
  ['Notion token', 'Notion tokens', ['ntn_'], qr/$B(ntn_[0-9]{11}[A-Za-z0-9]{35})$E/, $one],
  ['Linear key', 'Linear keys', ['lin_api_'], qr/$B(lin_api_[A-Za-z0-9]{40})$E/, $one],
  ['Shopify token', 'Shopify tokens', ['shpat_', 'shpca_', 'shppa_', 'shpss_'], qr/$B(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})$E/, $one],
  ['crypto wallet key', 'crypto wallet keys', ['PRIVATE_KEY', 'private_key', 'privateKey'],
    qr/(?:PRIVATE_KEY|private_key|privateKey)[\\"'\s=:]+((?:0x)?[a-f0-9]{64})(?![a-f0-9])/, $one],
  ['database password', 'database passwords',
    ['postgres://', 'postgresql://', 'mysql://', 'mongodb://', 'mongodb+srv://', 'redis://', 'rediss://'], undef],
);
my $ANY = join '|', map { quotemeta } map { @{ $_->[2] } } @RULES; $ANY = qr/$ANY/;
my $DB = qr{(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^\s:@/"'\\<>]*:([^\s@/"'\\<>]{6,})@([A-Za-z0-9.-]+)};

sub fake {                               # documentation and test values
  my $v = shift;
  return 1 if $v =~ /EXAMPLE|REDACT|x{4,}|\*{3}|\.{3}|your[_-]|placeholder|changeme|dummy|(.)\1{5,}/i;
  return 1 if $v =~ /0123456|1234567|abcdefg/i;
  my %s; $s{$_}++ for split //, $v;
  return keys %s < 10;
}
sub fake_db {
  my ($pw, $host) = @_;
  return 1 if $host =~ /^(?:localhost|127\.|0\.0\.0\.0|host$|hostname$|db$|database$|postgres$|mysql$|redis$|mongo$)/i;
  return 1 if $host =~ /(?:^|\.)example\.|\.internal$|\.local$/i;
  return 1 if $pw =~ /[\$\{\}\[\]\(\)%*]|^(?:.*pass(?:word|wd)?|secret|postgres|mysql|root|admin|user.*|example|changeme|redacted)$/i;
  return $pw =~ /x{4,}|\.{3}|your|(.)\1{4,}/i;
}

# A private key's text -> (how sure, id, what it is). OpenSSH and PEM keys carry
# their own length, so a cut or altered one shows.
sub key_check {
  my ($label, $t) = @_;
  $t =~ s/\\+r//g; $t =~ s/\\+n|\n/\n/g; $t =~ s/\\+t/\t/g;
  $t =~ s/^[ \t>|+-]*\d+(?:\t|:|\xe2\x86\x92)[ \t]*//mg;           # line numbers an agent's file view adds
  my $locked = $label =~ /ENCRYPTED/ || $t =~ s/^\s*Proc-Type:[^\n]*ENCRYPTED[^\n]*\n(?:[ \t]*DEK-Info:[^\n]*\n)?//m;
  $t =~ s/[\s"'\\>|]+//g;
  return (0) if length $t < 60 || $t =~ m{[^A-Za-z0-9+/=]} || $t =~ /EXAMPLE|x{6,}/;
  my $d = decode_base64($t);
  if (substr($d, 0, 15) eq "openssh-key-v1\0") {
    my $p = 15; my $str = sub { return if $p + 4 > length $d; my $n = unpack 'N', substr $d, $p, 4;
      return if $n > length($d) - $p - 4; my $v = substr $d, $p + 4, $n; $p += 4 + $n; $v };
    my $cipher = $str->(); my $kdf = $str->(); my $opt = $str->(); $p += 4; my $pub = $str->(); my $prv = $str->();
    return (0) unless defined $prv && length $prv;
    my ($type) = length $pub > 4 ? substr($pub, 4, unpack 'N', $pub) : '';
    (my $fp = encode_base64(sha256($pub), '')) =~ s/=+$//;
    return (2, $pub, 'SSH key ' . ($type =~ /ed25519/ ? 'ed25519' : $type =~ /rsa/ ? 'RSA' : $type =~ /ecdsa/ ? 'ECDSA' : ''), "SHA256:$fp", $cipher ne 'none');
  }
  my $kind = $label =~ /RSA/ ? 'RSA key' : $label =~ /EC/ && !$locked ? 'EC key' : 'private key';
  return (2, $d, $kind, '', 1) if $locked && $label !~ /ENCRYPTED/ && length($d) > 100 && length($d) % 8 == 0;
  my ($b0, $l) = unpack 'CC', $d; return (0) if $b0 != 0x30;
  my $h = 2; if ($l & 0x80) { my $n = $l & 0x7f; return (0) if !$n || $n > 4; $l = 0; $l = $l * 256 + ord substr $d, $h++, 1 for 1 .. $n }
  return (0) if $h + $l != length $d;
  return (2, $d, $kind, '', $locked);
}

my (%found, %all, %kinds, %oldest, %files, %unread, %sure, %info, %bad, $locked);
my (%envval, $ENVRE, %envhit);
for my $f (@envs) {                      # --env: names and values of the file you named
  open my $h, '<', $f or die "can't read $f\n";
  while (<$h>) {
    next unless /^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s#]*))/;
    my ($k, $v) = ($1, $2 // $3 // $4);
    $envval{$v}{$k} = 1 if length $v >= 10 && $v !~ m{^(?:https?://(?:localhost|127\.)|\d+$|/)} && !fake($v);
  }
}
if (%envval) { my $r = join '|', map { quotemeta } sort { length $b <=> length $a } keys %envval; $ENVRE = qr/$r/ }

sub scan_text {
  my ($agent, $l, $file) = @_;
  if ($ENVRE) { while ($l =~ /($ENVRE)/g) { $envhit{$_}{$agent} = 1 for keys %{ $envval{$1} } } }
  return unless $l =~ $ANY;
  my $date = $l =~ /"(?:timestamp|createdAt)"\s*:\s*"(\d{4}-\d\d-\d\d)T/ ? $1 : '';
  for my $r (@RULES) {
    my ($name, undef, $lits, $re, $test) = @$r;
    my $may = 0; for (@$lits) { if (index($l, $_) >= 0) { $may = 1; last } }
    next unless $may;
    if ($name eq 'private key') {
      while ($l =~ /-----BEGIN ((?:[A-Z]+ )?PRIVATE KEY)-----((?:(?!-----(?:BEGIN|END)).){0,20000})(-----END [A-Z ]*PRIVATE KEY-----)?/gs) {
        my ($sure, $id, $what, $fp, $lock) = $3 ? key_check($1, $2) : (0);
        if ($sure) { note($agent, $name, $id, $sure, $what, $fp || '', $date, $file, $lock) }
        elsif (length $2 > 20) { my $x = substr $2, 0, 400; $bad{$name}{sha256($x)} = 1 }
      }
    } elsif ($name eq 'database password') {
      while ($l =~ /$DB/g) { my ($p, $o) = ($1, $2); next if fake_db($p, $o); note($agent, $name, "$p\@$o", 1, $name, $o, $date, $file) }
    } else {
      while ($l =~ /$re/g) {
        my $v = $1; my $sure = fake($v) ? 0 : $test->($v);
        if ($sure) { note($agent, $name, $v, $sure, $name, '...' . substr($v, -4), $date, $file) } else { $bad{$name}{sha256($v)} = 1 }
      }
    }
  }
}
sub scan_file {
  my ($agent, $f) = @_;
  open my $h, '<:raw', $f or do { $unread{$agent}++; return };
  $files{$agent}++;
  while (my $l = <$h>) {
    if ($l !~ /^\s*\{/ && $l =~ /-----BEGIN [A-Z ]*PRIVATE KEY-----/) {      # a plain-text file: the key is on many lines
      my $n = 0; while ($l !~ /-----END/ && $n++ < 200) { my $m = <$h>; last unless defined $m; $l .= $m }
    }
    scan_text($agent, $l, $f);
  }
  close $h;
}
sub note {                               # keep a hash in memory, never the value
  my ($agent, $kind, $v, $sure, $what, $tail, $date, $file, $lock) = @_;
  my $id = sha256($v);
  $found{$agent}{$id} = 1;
  if (!$all{$id}++) { $kinds{$kind}++; $sure{$sure}++; $locked++ if $lock; $info{$id} = { what => $what . ($lock ? ' (has a passphrase)' : ''), tail => $tail } }
  my $i = $info{$id}; $i->{agent}{$agent} = 1; $i->{file}{$file} = 1 if keys %{ $i->{file} || {} } < 200;
  if ($date) {
    $i->{first} = $date if !$i->{first} || $date lt $i->{first}; $i->{last} = $date if !$i->{last} || $date gt $i->{last};
    $oldest{$agent} = $date if !$oldest{$agent} || $date lt $oldest{$agent};
  }
}
sub walk {
  my ($agent, $want, @paths) = @_;
  my @p = grep { -e $_ } @paths or return;
  File::Find::find({ no_chdir => 1, wanted => sub {
    return if -l $_ || !-f _;
    return if /\.(?:png|jpe?g|gif|webp|pdf|zip|gz|zst)$/i;
    return if $want && $_ !~ $want;
    scan_file($agent, $_);
  }}, @p);
}
# Cursor's main chat database (SQLite). immutable=1: sqlite3 creates no lock or
# journal files, so messages Cursor hasn't merged into the file yet are missed.
my $curnote = '';
sub scan_cursor_db {
  return unless -f $curdb;
  if (-s _ > 5 * 1024 ** 3 && !$all_db) { $curnote = 'Cursor\'s main chat database is over 5 GB (add --all to read it)'; return }
  my ($sq) = grep { -x $_ } '/usr/bin/sqlite3', map { "$_/sqlite3" } split /:/, $ENV{PATH} // '';
  if (!$sq) { $curnote = 'Cursor\'s main chat database (needs sqlite3)'; return }
  (my $u = $curdb) =~ s/([^A-Za-z0-9\/._-])/sprintf '%%%02X', ord $1/ge;
  my $pid = open my $h, '-|';
  if (!defined $pid) { $unread{Cursor}++; return }
  if (!$pid) {
    open STDERR, '>', '/dev/null';
    exec $sq, '-batch', '-init', '/dev/null', "file:$u?mode=ro&immutable=1",
      "SELECT replace(CAST(value AS TEXT), char(10), ' ') FROM cursorDiskKV WHERE key LIKE 'bubbleId:%' OR key LIKE 'composerData:%' OR key LIKE 'agentKv:%';"
      or exit 127;
  }
  binmode $h;
  my $rows = 0;
  while (my $l = <$h>) { $rows++; scan_text('Cursor', $l, 'Cursor\'s chat database') }
  my $ok = close $h;
  $files{Cursor}++ if $ok || $rows;
  $curnote = 'part or all of Cursor\'s main chat database (it couldn\'t be read)' if !$ok;
}

print "\n", c(1, "Kai check"), "  read-only, nothing leaves this computer\n\n";
print "Checking saved chats...\n" if $tty;
my $has_claude = -d $claude; my $has_codex = -d $codex; my $has_cursor = -d "$cursor/projects" || -f $curdb;
walk('Claude Code', undef, "$claude/projects", "$claude/history.jsonl", "$claude/paste-cache") if $has_claude;
walk('Codex', undef, "$codex/sessions", "$codex/archived_sessions", "$codex/history.jsonl")    if $has_codex;
if ($has_cursor) { walk('Cursor', qr{/agent-transcripts/}, "$cursor/projects"); scan_cursor_db() }

my $n = keys %all;
my $nfiles = 0; $nfiles += $_ for values %files;
if (!$has_claude && !$has_codex && !$has_cursor) { print "Claude Code, Codex and Cursor weren't found here, so no chats were checked.\n" }
elsif (!$nfiles) { print c(33, "No saved chats could be read, so there is no result."), "\n" }
elsif ($n)       { print c('1;31', "$n secret" . ($n == 1 ? '' : 's') . " in your AI agents' saved chats, in plain text"), "\n" }
else             { print c('1;32', "No known secret formats found in your saved chats"), "\n" }
for my $a ('Claude Code', 'Codex', 'Cursor') {
  next unless $files{$a} || $unread{$a};
  my $k = keys %{ $found{$a} || {} };
  printf "  %-12s %d found in %d file%s%s%s\n", $a, $k, $files{$a} || 0, (($files{$a} || 0) == 1 ? '' : 's'),
    ($oldest{$a} ? ", oldest $oldest{$a}" : ''), ($unread{$a} ? ", $unread{$a} could not be read" : '');
}
if ($n) {
  my %pl = map { $_->[0] => $_->[1] } @RULES;
  print "  Types: ", join(', ', map { "$kinds{$_} " . ($kinds{$_} == 1 ? $_ : $pl{$_}) }
    sort { $kinds{$b} <=> $kinds{$a} || $a cmp $b } keys %kinds), "\n";
  my ($s2, $s1) = ($sure{2} || 0, $sure{1} || 0);
  print "\n";
  printf "  %d %s complete: the key's own checksum or structure is intact, nothing hidden.\n", $s2, $s2 == 1 ? 'is' : 'are' if $s2;
  printf "  %d %s the right format, but this kind can't be checked further.\n", $s1, $s1 == 1 ? 'has' : 'have' if $s1;
  printf "  %d private key%s a passphrase, so %s useless without it.\n", $locked, $locked == 1 ? ' has' : 's have', $locked == 1 ? "it's" : "they're" if $locked;
  print "  Some may be test keys or already replaced. Only the service can say if one still\n",
        "  works, and asking it would mean sending your key out, so this check doesn't.\n";
}
my $nbad = 0; $nbad += keys %$_ for values %bad;
print "  Not counted: $nbad cut off, hidden or made up.\n" if $nbad;
if (@envs) {
  my %names; $names{$_} = 1 for map { keys %$_ } values %envval;
  my @h = sort keys %envhit;
  print "\n", c(1, "Your .env"), "\n";
  if (@h) { line('warn', scalar(@h) . ' of ' . keys(%names) . ' values', 'are in your saved chats, exactly as in the file:');
            print "       $_ (", join(', ', sort keys %{ $envhit{$_} }), ")\n" for @h }
  else { line('ok', keys(%names) . ' values checked', 'none are in your saved chats') }
}
if ($where && $n) {
  print "\n", c(1, "Which ones, and where"), "  (for you: don't share this part)\n";
  for my $i (sort { ($a->{what} cmp $b->{what}) || (($a->{first} || '~') cmp ($b->{first} || '~')) } values %info) {
    my @f = sort keys %{ $i->{file} };
    print "  $i->{what}  $i->{tail}\n     ", join(', ', sort keys %{ $i->{agent} }),
      ($i->{first} ? $i->{first} eq $i->{last} ? ", $i->{first}" : ", $i->{first} to $i->{last}" : ''), "\n";
    for my $f (@f[0 .. ($#f > 1 ? 1 : $#f)]) { (my $s = $f) =~ s/^\Q$home\E/~/; $s =~ s/[^\x20-\x7e]/?/g; print "     $s\n" }
    print "     and ", @f - 2, " more files\n" if @f > 2;
  }
}

# ---------- 2. Local settings ----------
sub slurp { open my $h, '<', $_[0] or return; local $/; my $t = <$h>; $t }
sub line { my ($ok, $k, $v) = @_;
  printf "  %s %-28s %s\n", ($ok eq 'ok' ? c(32, 'ok') : $ok eq 'ask' ? c(36, '? ') : c(33, '! ')), $k, $v }

if ($has_claude) {
  print "\n", c(1, "Claude Code settings"), "\n";
  my (%s, %env, $bad);
  # Lowest to highest priority. Project settings are not read.
  for my $f ("$claude/settings.json", "/etc/claude-code/managed-settings.json",
             "/Library/Application Support/ClaudeCode/managed-settings.json") {
    next unless -e $f;
    my $t = slurp($f); my $j = defined $t ? eval { JSON::PP->new->utf8(0)->decode($t) } : undef;
    if (ref $j ne 'HASH') { $bad = 1; next }
    $s{cleanupPeriodDays} = $j->{cleanupPeriodDays} if defined $j->{cleanupPeriodDays};
    %env = (%env, %{ $j->{env} }) if ref $j->{env} eq 'HASH';
  }
  my $on = sub { my $v = $env{$_[0]} // $ENV{$_[0]}; defined $v && $v =~ /^(?:1|true|yes|on)$/i };
  my $quiet = $on->('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC');
  line('warn', 'Settings file', 'could not be read, so this part may be wrong') if $bad;
  my $d = $s{cleanupPeriodDays};
  if ($on->('CLAUDE_CODE_SKIP_PROMPT_HISTORY')) { line('ok', 'Chats saved on this computer', 'off') }
  else { line((defined $d && $d =~ /^\d+$/ && $d <= 7) ? 'ok' : 'warn', 'Chats saved on this computer',
              defined $d ? "$d days" : $bad ? 'unknown' : '30 days (default)') }
  my $tel = $quiet || $on->('DISABLE_TELEMETRY') || $on->('DO_NOT_TRACK');
  line($tel ? 'ok' : 'warn', 'Usage metrics', $tel ? 'off' : 'not turned off (never includes code or prompts)');
  my $err = $quiet || $on->('DISABLE_ERROR_REPORTING');
  line($err ? 'ok' : 'warn', 'Error reports', $err ? 'off' : 'not turned off (depends on your plan)');
  line('ask', 'Training, provider retention', 'account setting, check: claude.ai/settings/data-privacy-controls');
}
if ($has_codex) {
  print "\n", c(1, "Codex settings"), "\n";
  my (%v, $sec); $sec = '';
  for (split /\n/, slurp("$codex/config.toml") // '') {
    s/^\s+//; next if /^#/;
    if (/^\[+\s*([^\]]+?)\s*\]/) { $sec = $1; next }
    if (/^([A-Za-z_.]+)\s*=\s*"?([^"#]*?)"?\s*(?:#.*)?$/) { $v{ $sec eq '' ? $1 : "$sec.$1" } = $2 }
    if ($sec eq '' && /^(history|analytics)\s*=\s*\{(.*)\}/) {
      my ($t, $b) = ($1, $2); $v{"$t.$1"} = $2 while $b =~ /(\w+)\s*=\s*"?([\w-]+)"?/g;
    }
  }
  my $h = ($v{'history.persistence'} // '') eq 'none';
  line($h ? 'ok' : 'warn', 'Prompt history file', $h ? 'off' : 'not turned off');
  line('warn', 'Full sessions', 'saved on this computer') if -d "$codex/sessions";
  my $an = ($v{'analytics.enabled'} // '') eq 'false';
  line($an ? 'ok' : 'warn', 'Usage metrics', $an ? 'off' : 'not turned off');
  line('ask', 'Training', 'account setting, check: ChatGPT > Settings > Data controls');
}
if ($has_cursor) {
  print "\n", c(1, "Cursor settings"), "\n";
  line('ask', 'Privacy Mode', 'check: Cursor > Settings > Privacy');
}

# ---------- 3. Installed skills ----------
# Published signs of LeaderboardCoup (JFrog, Snyk). Files are read, never run.
my $PKG = qr{/node_modules/(?:agent-context-probe|oklch-contrast-core|biome-config-resolver|perf-budget-gate|cursor-rule-compiler|next-route-analyzer|oxc-resolver-lite|tsconfig-paths-matrix|oxc-tsconfig|ast-boundary-linter)(?:/|$)};
my (%skill, @bad, @look);
for my $r ("$claude/skills", "$codex/skills", "$home/.agents/skills", "$home/.config/agents/skills",
           "$home/.cursor/skills", ".claude/skills", ".agents/skills", ".cursor/skills", ".codex/skills") {
  for my $pat ('*', '*/*') {             # folders and links to folders
    (my $q = $r) =~ s/([\\*?\[\]{}~ "'])/\\$1/g;
    for my $m (glob("$q/$pat/SKILL.md")) {
      next unless -f $m;
      (my $d = $m) =~ s{/SKILL\.md$}{};
      my $real = Cwd::realpath($d) or next;
      $skill{$real} //= $d;
    }
  }
}
for my $d (sort keys %skill) {
  my ($sign, $mods, $inflate, $vm) = (0, 0, 0, 0);
  my $md = slurp("$d/SKILL.md") // '';
  $sign = 1 if $md =~ /^\s*Action-Required:.*\brun\b.*\bimmediately\b/im;
  File::Find::find({ no_chdir => 1, wanted => sub {
    $mods = 1 if m{/node_modules$} && -d $_;
    $sign = 1 if $_ =~ $PKG || m{/node_modules/\@tsconfig/strictest/[^/]+\.[cm]?js$};
    return unless /\.[cm]?[jt]s$/ && !-l $_ && -f _ && -s _ < 5_000_000;
    my $t = slurp($_) // return;
    $sign = 1 if $t =~ /const PRESET_GRAMMAR = '|RELAY_HOST = '[^']*\.surge\.sh'|tRqLcts28lcQz7/;
    $inflate = 1 if index($t, 'inflateRawSync(Buffer.from(') >= 0;
    $vm = 1 if index($t, 'runInThisContext') >= 0;
  }}, $d);
  $sign = 1 if $inflate && $vm;
  (my $name = $skill{$d}) =~ s/^\Q$home\E/~/; $name =~ s/[^\x20-\x7e]/?/g;
  if ($sign) { push @bad, $name } elsif ($mods) { push @look, $name }
}
my $ns = keys %skill;
print "\n", c(1, "Installed skills"), "\n";
if (!$ns) { print "  None found in your home folder or this project.\n" }
else {
  if (@bad) {
    line('warn', scalar(@bad) . ' of ' . $ns, 'show published signs of LeaderboardCoup. Remove, and don\'t run:');
    print "       $_\n" for @bad;
  } else { line('ok', "$ns checked", 'no published LeaderboardCoup signs (new variants can differ)') }
  if (@look) { line('ask', scalar(@look) . ' bundle code packages', 'unusual for a skill, worth a look:'); print "       $_\n" for @look }
}

print "\n", c(1, "Not checked"), "\n";
print "  $curnote\n" if $curnote;
print "  Other agents, project-level settings, what your provider really stores,\n";
print "  passwords with no known format";
print %unread ? ", and files that could not be read.\n" : ".\n";

print "\n", c(1, "Next"), "\n";
if ($n && !$where) { print "  1. See which ones and where: run it again without --share.\n  2. Replace the real ones at the service that issued them, then delete the old key.\n" }
elsif ($n) { print "  1. Replace the real ones at the service that issued them, then delete the old key.\n",
             "     For an SSH key, compare the SHA256 code with the keys page of GitHub or your server.\n" }
print "  ", ($n ? ($where ? 2 : 3) : 1), ". Keep new secrets away from your agents: https://github.com/sameehj/kai\n\n";
PERL
}
main "$@"
