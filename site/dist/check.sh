#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# kai-check: are your secrets sitting in your AI agents' saved chats, what do
#            your local settings keep or send, and does an installed skill show
#            published signs of the LeaderboardCoup campaign (December 2026)?
#
#   - Reads only. It changes nothing and installs nothing.
#   - No network. Nothing leaves this computer.
#   - Never prints a secret, a file name or a project name. Only counts, plus
#     the folder name of any skill it flags, so you can remove it.
#   - Never opens login files (auth.json, .credentials.json).
#
# Covers Claude Code, Codex and Cursor on macOS and Linux.
# Needs perl, and sqlite3 for Cursor's main chat database (macOS has both).
# A Cursor database over 5 GB is skipped; add --all to read it anyway.
# Everything is inside main(), so a half-finished download runs nothing.

main() {
  command -v perl >/dev/null 2>&1 || { echo "kai-check needs perl, which wasn't found." >&2; exit 1; }
  perl - "$@" <<'PERL'
use strict; use warnings;
use Cwd (); use File::Find (); use JSON::PP (); use Digest::SHA qw(sha256);
$| = 1;

my $all_db = grep { $_ eq '--all' } @ARGV;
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
# better than a false alarm. Quotes and newlines may be JSON-escaped, hence \\.
my @RULES = (
  ['private key', 'private keys', ['PRIVATE KEY-----'],
    qr/-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:\\+[nr]|\s)+([A-Za-z0-9+\/=]{40,})/],
  ['AWS secret key', 'AWS secret keys', ['aws_secret_access_key', 'AWS_SECRET_ACCESS_KEY'],
    qr/(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)[\\"'\s=:]+([A-Za-z0-9\/+]{40})(?![A-Za-z0-9\/+=])/],
  ['GitHub token', 'GitHub tokens', ['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_'],
    qr/(?<![A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})/],
  ['GitLab token', 'GitLab tokens', ['glpat-'], qr/(?<![A-Za-z0-9_])(glpat-[A-Za-z0-9_-]{20,})/],
  ['Slack token', 'Slack tokens', ['xoxb-', 'xoxa-', 'xoxp-', 'xoxr-', 'xoxs-'],
    qr/(?<![A-Za-z0-9_])(xox[baprs]-[0-9]{8,}-[A-Za-z0-9-]{16,})/],
  ['Stripe live key', 'Stripe live keys', ['k_live_'], qr/(?<![A-Za-z0-9_])([sr]k_live_[A-Za-z0-9]{20,})/],
  ['Anthropic key', 'Anthropic keys', ['sk-ant-'], qr/(?<![A-Za-z0-9_-])(sk-ant-(?:api|admin|oat)[0-9]{2}-[A-Za-z0-9_-]{40,})/],
  ['OpenAI key', 'OpenAI keys', ['sk-proj-', 'sk-svcacct-', 'sk-admin-', 'T3BlbkFJ'],
    qr/(?<![A-Za-z0-9_-])(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})/],
  ['OpenRouter key', 'OpenRouter keys', ['sk-or-v1-'], qr/(?<![A-Za-z0-9_-])(sk-or-v1-[a-f0-9]{48,})/],
  ['database password', 'database passwords',
    ['postgres://', 'postgresql://', 'mysql://', 'mongodb://', 'mongodb+srv://', 'redis://', 'rediss://'], undef],
);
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

my (%found, %all, %kinds, %oldest, %files, %unread);
sub scan_text {
  my ($agent, $l) = @_;
  my $hit = 0;
  for my $r (@RULES) {
    my ($one, undef, $lits, $re) = @$r;
    my $may = 0; for (@$lits) { if (index($l, $_) >= 0) { $may = 1; last } }   # fast skip
    next unless $may;
    if (!$re) {
      while ($l =~ /$DB/g) { my ($p, $o) = ($1, $2); next if fake_db($p, $o); note($agent, $one, "$p\@$o"); $hit = 1 }
      next;
    }
    while ($l =~ /$re/g) { my $v = $1; next if fake($v); note($agent, $one, $v); $hit = 1 }
  }
  if ($hit && $l =~ /"(?:timestamp|createdAt)"\s*:\s*"(\d{4}-\d\d-\d\d)T/) {
    $oldest{$agent} = $1 if !$oldest{$agent} || $1 lt $oldest{$agent};
  }
}
sub scan_file {
  my ($agent, $f) = @_;
  open my $h, '<:raw', $f or do { $unread{$agent}++; return };
  $files{$agent}++;
  while (my $l = <$h>) { scan_text($agent, $l) }
  close $h;
}
sub note {                               # keep a hash in memory, never the value
  my ($agent, $kind, $v) = @_;
  my $id = sha256($v);
  $found{$agent}{$id} = 1;
  $kinds{$kind}++ unless $all{$id}++;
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
  while (my $l = <$h>) { $rows++; scan_text('Cursor', $l) }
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
elsif ($n)       { print c('1;31', "$n secret" . ($n == 1 ? '' : 's') . " found in your AI agents' saved chats, in plain text"), "\n" }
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
  print "  Saved chats usually hold what was sent to the AI provider. Replace these keys.\n";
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
print "  1. Replace any exposed key at the service that issued it.\n" if $n;
print "  ", ($n ? 2 : 1), ". Keep new secrets away from your agents: https://github.com/sameehj/kai\n\n";
PERL
}
main "$@"
