#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# kai-check: are your secrets sitting in your AI agents' saved chats?
#
#   sh kai-check.sh              counts only: no names, no paths. Safe to share.
#   sh kai-check.sh --details    which secrets and in which chats. For you: don't share it.
#
#   - The check reads only. It changes nothing.
#   - The check uses no network. Nothing leaves this computer.
#   - On a Mac, when it's finished, it asks if you want Kai. Only if you type y does it go
#     online, to download Kai from GitHub (get_kai, at the end of this file).
#   - Never prints a whole secret: --details shows at most a token's last 4 characters,
#     or a key's public fingerprint, and the chat and file it was in.
#   - Never opens login files (auth.json, .credentials.json) or your key files.
#
# More:
#   --env .env      are the values of this .env file in your chats? Reads that one file.
#   --path FILE     also read this log or chats folder (.log .txt .md .json .jsonl)
#   --audit         also what your agents' local settings keep or send, and your skills
#   --json          the counts, for programs
#   --all           also a chat database over 5 GB
#   --install       skip the check and get Kai (Mac): download, verify, open Apple's installer
#   --help, --version
#
# Don't take our word for "no network". On a Mac, macOS itself can forbid it:
#   sandbox-exec -p '(version 1)(allow default)(deny network*)' sh kai-check.sh
#
# Covers Claude Code, Codex, Cursor, Pi, OpenCode, Gemini CLI, Goose, Ollama and LM
# Studio on macOS and Linux, and llama.cpp's web page in Chrome, Arc, Brave, Edge,
# Vivaldi and Chromium. vLLM and Baseten only run the model: the chats are in the agent
# that uses them. Needs perl, and sqlite3 for chats in a database (macOS has both).
# Windows: run it with Git for Windows (it has perl; Python stands in for sqlite3).
# There it doesn't read llama.cpp's web page in your browsers.
# Everything is inside main(), so a half-finished download runs nothing.

main() {
  ask=1
  for a in "$@"; do
    case "$a" in
      --install) get_kai; return $? ;;
      --json|--share|--help|-h|--version) ask=0 ;;
    esac
  done
  command -v perl >/dev/null 2>&1 || { echo "kai-check needs perl, which wasn't found." >&2; exit 1; }
  perl - "$@" <<'PERL'
use strict; use warnings;
use Time::HiRes (); use Cwd (); use File::Find (); use JSON::PP (); use Digest::SHA qw(sha256);
use MIME::Base64 qw(decode_base64 encode_base64);
$| = 1;

my $VERSION = '2026.12.24.4';
my ($all_db, $where, $share, $audit, $json, @envs, @paths) = (0, 0, 0, 0, 0);
my $USAGE = "usage: sh kai-check.sh [--details] [--env FILE] [--path FILE_OR_FOLDER] [--audit] [--json] [--all] [--install]\n";
while (defined(my $a = shift @ARGV)) {
  if ($a eq '--all') { $all_db = 1 }
  elsif ($a eq '--details' || $a eq '--where') { $where = 1 }
  elsif ($a eq '--share') { $share = 1 } elsif ($a eq '--audit') { $audit = 1 } elsif ($a eq '--json') { $json = 1 }
  elsif ($a eq '--version') { print "kai-check $VERSION\n"; exit 0 }
  elsif ($a eq '--help' || $a eq '-h') {
    print $USAGE, "\n  With no options: counts only, safe to share.\n  --details  which secrets, and in which chats. For you: don't share it.\n",
      "  --env      are the values of this .env file in your chats?\n  --path     also read this log or chats folder\n",
      "  --audit    also your agents' local settings and skills\n  --json     the counts, for programs\n  --all      also a chat database over 5 GB\n  --install  get Kai (Mac): download, verify, open Apple's installer\n";
    exit 0;
  }
  elsif ($a eq '--env' && @ARGV) { push @envs, shift @ARGV }
  elsif ($a eq '--path' && @ARGV) { my $p = shift @ARGV; -r $p or die "can't read $p\n"; push @paths, Cwd::realpath($p) }
  else { die $USAGE }
}
$where = $audit = 0 if $share || $json;  # counts only, whatever else was asked
my $home   = $ENV{HOME} or die "HOME is not set\n";
my $claude = $ENV{CLAUDE_CONFIG_DIR} || "$home/.claude";
my $codex  = $ENV{CODEX_HOME}        || "$home/.codex";
my $cursor = "$home/.cursor";
my $curapp = $^O eq 'darwin' ? "$home/Library/Application Support/Cursor/User" : "$home/.config/Cursor/User";
my $win    = $^O =~ /^(?:msys|cygwin)$/;      # Git Bash on Windows
$curapp    = "$home/AppData/Roaming/Cursor/User" if $win;
my $curdb  = "$curapp/globalStorage/state.vscdb";
sub tilde { my $p = shift; $p =~ s{^~(?=/|$)}{$home}; $p }
my $data   = $ENV{XDG_DATA_HOME}     || "$home/.local/share";
my $state  = $ENV{XDG_STATE_HOME}    || "$home/.local/state";
my $pi     = tilde($ENV{PI_CODING_AGENT_DIR} || "$home/.pi/agent");
my $oc     = "$data/opencode";
my $gem    = ($ENV{GEMINI_CLI_HOME}  || $home) . '/.gemini';
my $ollama = "$home/.ollama";
my $oldb   = $win ? "$home/AppData/Local/Ollama/db.sqlite" : "$home/Library/Application Support/Ollama/db.sqlite";
my @goose  = $ENV{GOOSE_PATH_ROOT} ? "$ENV{GOOSE_PATH_ROOT}/data/sessions"
  : ("$data/goose/sessions", "$home/Library/Application Support/Block/goose/sessions", "$home/Library/Application Support/Block.goose/sessions");
push @goose, "$home/AppData/Roaming/Block/goose/data/sessions" if $win && !$ENV{GOOSE_PATH_ROOT};
my $gooselog = ($ENV{GOOSE_PATH_ROOT} ? "$ENV{GOOSE_PATH_ROOT}/state" : "$state/goose") . '/logs';
my $llama  = $ENV{LLAMA_HOME}        || "$home/.llama";
my $lms    = "$home/.lmstudio/conversations";
my $tty    = -t STDOUT && !$ENV{NO_COLOR};
my $LOGIN = qr{(?:^|/)(?:\.?credentials(?:\.json)?|auth\.json|id_(?:rsa|dsa|ecdsa|ed25519)|\.env[^/]*|\.netrc|\.npmrc|\.pypirc|[^/]*(?:wallet|keystore|secret|credential|keychain)[^/]*)$}i;
my $KEYEXT = qr{\.(?:pem|key|p12|pfx|p8|ppk|jks|kdbx?|keychain(?:-db)?|asc|gpg|crt|cer|der)$}i;
for my $p (@paths) {                     # --path is for logs and chats, not for searching a computer
  my $rh = Cwd::realpath($home);
  die "--path takes one log or chats folder, not a whole home folder or disk\n"
    if -d $p && (index("$rh/", $p eq '/' ? '/' : "$p/") == 0 || $p eq "$rh/Library" || $p =~ m{^/(?:Users|home|etc|var|private|System|Volumes)?$});
  die "--path doesn't read logins, keys or wallets\n"
    if $p =~ $LOGIN || $p =~ $KEYEXT || $p =~ m{/(?:\.ssh|\.gnupg|\.aws|\.kube|\.config/solana|\.bitcoin|\.ethereum|\.electrum|Keychains|Bitcoin|Ethereum|Electrum|Exodus|Ledger Live)(?:/|$)}i;
}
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
sub b58_ok {                             # a wallet master key ends in a checksum of the rest
  my @b = (0) x 82; my $i = 0; my %d = map { $_ => $i++ } split //, '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  for my $ch (split //, $_[0]) { my $c = $d{$ch}; for (reverse @b) { $c += $_ * 58; $_ = $c & 255; $c >>= 8 } return 0 if $c }
  my $r = pack 'C*', @b; return substr(sha256(sha256(substr $r, 0, 78)), 0, 4) eq substr($r, 78) ? 2 : 0;
}
my $one = sub { 1 };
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
  ['Baseten key', 'Baseten keys', ['b10_', 'BASETEN_API_KEY'],     # b10_ since October 2026; older ones only by name
    qr/(?:$B(?=b10_)|BASETEN_API_KEY[\\"'\s=:]+)((?:b10_)?[A-Za-z0-9]{6,}\.?[A-Za-z0-9]{20,})/,
    sub { my $v = $_[0]; $v =~ s/^b10_//; $v =~ /\d/ && $v =~ /[A-Za-z]/ ? 1 : 0 }],
  ['Replicate token', 'Replicate tokens', ['r8_'], qr/$B(r8_[A-Za-z0-9]{37})$E/, $one],
  ['SendGrid key', 'SendGrid keys', ['SG.'], qr/$B(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})$E/, $one],
  ['PyPI token', 'PyPI tokens', ['pypi-AgEIcHlwaS5vcmc'], qr/$B(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})/, $one],
  ['DigitalOcean token', 'DigitalOcean tokens', ['dop_v1_'], qr/$B(dop_v1_[a-f0-9]{64})$E/, $one],
  ['Databricks token', 'Databricks tokens', ['dapi'], qr/$B(dapi[a-f0-9]{32}(?:-\d)?)$E/, $one],
  ['Notion token', 'Notion tokens', ['ntn_'], qr/$B(ntn_[0-9]{11}[A-Za-z0-9]{35})$E/, $one],
  ['Linear key', 'Linear keys', ['lin_api_'], qr/$B(lin_api_[A-Za-z0-9]{40})$E/, $one],
  ['Shopify token', 'Shopify tokens', ['shpat_', 'shpca_', 'shppa_', 'shpss_'], qr/$B(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})$E/, $one],
  ['crypto wallet key', 'crypto wallet keys', ['PRIVATE_KEY', 'private_key', 'privateKey', 'rivate key'],
    qr/(?:PRIVATE_KEY|private_key|privateKey|[Pp]rivate key(?: is)?)[\\"'\s=:]+((?:0x)?[A-Fa-f0-9]{64})(?![A-Fa-f0-9])/, $one],
  ['wallet master key', 'wallet master keys', ['xprv'], qr/$B(xprv[1-9A-HJ-NP-Za-km-z]{107})$E/, \&b58_ok],
  ['wallet recovery phrase', 'wallet recovery phrases', [], undef],
  ['database password', 'database passwords',
    ['postgres://', 'postgresql://', 'mysql://', 'mongodb://', 'mongodb+srv://', 'redis://', 'rediss://'], undef],
);
my $ANY = join '|', map { quotemeta } map { @{ $_->[2] } } @RULES; $ANY = qr/$ANY/;
my $DB = qr{(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^\s:@/"'\\<>]*:([^\s@/"'\\<>]{4,})@([A-Za-z0-9.-]+)};

sub fake {                               # documentation and test values
  my $v = shift;
  return 1 if $v =~ /EXAMPLE|REDACT|x{4,}|\*{3}|\.{3}|your[_-]|placeholder|changeme|dummy|(.)\1{5,}/i;
  return 1 if $v =~ /0123456|1234567|abcdefg/i;
  my %s; $s{$_}++ for split //, $v;
  return keys %s < 10;
}
sub db_sure {                            # 0 a placeholder, 0.5 possible, 1 likely
  my ($pw, $host) = @_;
  return 0 if $host =~ /^(?:host|hostname|server)$/i || $host =~ /(?:^|\.)example\./i;
  return 0 if $pw =~ /^\$|\$\{|\{\{|[{}\[\]]|^%|\*{3}|x{4,}|\.{3}|your|(.)\1{4,}/i;
  return 0 if $pw =~ /^(?:.*pass(?:word|wd)?|secret|postgres|mysql|root|admin|user.*|example|changeme|redacted|hidden)$/i;
  return 0.5 if length $pw < 8 || $host !~ /\./ || $host =~ /^(?:127\.|0\.0\.0\.0|10\.|192\.168\.)|\.(?:internal|local|localhost|lan|corp)$/i;
  return 1;
}

# A private key's text -> (how sure, id, what it is). OpenSSH and PEM keys carry
# their own length, so a cut or altered one shows.
sub der { my ($d, $p) = @_;               # one piece of a key file: its tag, its content, where the next starts
  return if $p + 2 > length $d; my ($t, $l) = unpack 'CC', substr $d, $p, 2; $p += 2;
  if ($l & 0x80) { my $n = $l & 0x7f; return if !$n || $n > 4 || $p + $n > length $d; $l = 0; $l = $l * 256 + ord substr $d, $p++, 1 for 1 .. $n }
  return if $p + $l > length $d; return ($t, substr($d, $p, $l), $p + $l);
}
sub der_list { my ($d) = @_; my ($p, @o) = (0); while ($p < length $d) { my ($t, $c, $n) = der($d, $p) or last; push @o, [$t, $c]; $p = $n } @o }
sub ssh_fp { (my $f = encode_base64(sha256($_[0]), '')) =~ s/=+$//; "SHA256:$f" }
my %CURVE = ("\x2a\x86\x48\xce\x3d\x03\x01\x07" => 'nistp256', "\x2b\x81\x04\x00\x22" => 'nistp384', "\x2b\x81\x04\x00\x23" => 'nistp521', "\x2b\x81\x04\x00\x0a" => 'secp256k1');
# What a key without a passphrase is, and its public half, which is what GitHub or a
# server knows it by: (what, public half in SSH form or '').
sub key_kind {
  my ($d, $curve) = @_; my (undef, $in) = der($d, 0); my @p = der_list($in // ''); return ('private key', '') if @p < 2;
  if ($p[1][0] == 0x30 && $p[2]) {       # PKCS#8: a type, then the key itself
    my @alg = der_list($p[1][1]); my $oid = $alg[0] ? $alg[0][1] : '';
    return key_kind($p[2][1]) if $oid eq "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    return key_kind($p[2][1], $alg[1] ? $alg[1][1] : '') if $oid eq "\x2a\x86\x48\xce\x3d\x02\x01";
    return ('Ed25519 private key', '') if $oid eq "\x2b\x65\x70";
    return ('private key', '');
  }
  if (@p >= 9) {                         # RSA
    my ($n, $e) = ($p[1][1], $p[2][1]); (my $b = $n) =~ s/^\0//;
    return ('RSA private key, ' . 8 * length($b) . ' bits', pack('N/a* N/a* N/a*', 'ssh-rsa', $e, $n));
  }
  if ($p[1][0] == 4) {                   # EC
    my $pub = '';
    for (@p[2 .. $#p]) { my (undef, $c) = der($_->[1], 0); next if !defined $c; $curve = $c if $_->[0] == 0xa0; $pub = substr $c, 1 if $_->[0] == 0xa1 && length $c }
    my $c = $CURVE{ $curve // '' } or return ('EC private key', '');
    return ("EC private key, $c" . ($c eq 'secp256k1' ? ' (the kind crypto wallets use)' : ''), $c =~ /nist/ && $pub ne '' ? pack('N/a* N/a* N/a*', "ecdsa-sha2-$c", $c, $pub) : '');
  }
  return ('private key', '');
}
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
    my $name = '';                       # the name you gave it, often you@computer: only readable without a passphrase
    if ($cipher eq 'none') { my $q = 8; my @f; while ($q + 4 <= length $prv) { my $n = unpack 'N', substr $prv, $q, 4; last if $n > length($prv) - $q - 4; push @f, substr $prv, $q + 4, $n; $q += 4 + $n }
      my $k = $type =~ /ed25519$/ ? 3 : $type =~ /^ecdsa/ ? 4 : $type eq 'ssh-rsa' ? 7 : 99; $name = $f[$k] // '' }
    return (2, $pub, 'SSH private key, ' . ($type =~ /ed25519/ ? 'Ed25519' : $type =~ /rsa/ ? 'RSA' : $type =~ /ecdsa/ ? 'ECDSA' : 'other type'), ssh_fp($pub), $cipher ne 'none', $name);
  }
  my $kind = $label =~ /^RSA/ ? 'RSA private key' : $label =~ /^EC / ? 'EC private key' : 'private key';
  return (2, $d, $kind, '', 1) if $locked && $label !~ /ENCRYPTED/ && length($d) > 100 && length($d) % 8 == 0;
  my ($b0, $l) = unpack 'CC', $d; return (0) if $b0 != 0x30;
  my $h = 2; if ($l & 0x80) { my $n = $l & 0x7f; return (0) if !$n || $n > 4; $l = 0; $l = $l * 256 + ord substr $d, $h++, 1 for 1 .. $n }
  return (0) if $h + $l != length $d;
  return (2, $d, $kind, '', 1) if $locked;
  my ($what, $pub) = key_kind($d); return (2, $pub ne '' ? $pub : $d, $what, $pub ne '' ? ssh_fp($pub) : '', 0);
}

my (%found, %all, %poss, %kinds, %oldest, %files, %unread, %sure, %info, %bad, $locked);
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

# A wallet's recovery phrase: 12 to 24 words from the fixed BIP-39 list, whose last
# word holds a checksum of the others. Words that don't add up are not reported.
my (%BIP, $bipn);
my $SEP = qr/(?:\\+["nrt]|[\s,"'])+(?:\d{1,2}[.):]?\s*)?/;
my $PHRASE = qr/(?:(?<=\\n)|(?<![A-Za-z\\]))([a-z]{3,8}+(?![A-Za-z])(?:$SEP[a-z]{3,8}+(?![A-Za-z]))*+)/;
my $WALLET = qr/seed|mnemonic|recovery|wallet|phrase|bip-?39/i;
sub bip_ok {
  my @w = @_; my %u = map { $_ => 1 } @w; return 0 if keys %u < 10 || "@w[0 .. 2]" =~ /^(?:legal winner thank|letter advice cage)$/;
  my $bits = join '', map { sprintf '%011b', $BIP{$_} } @w; my $cs = @w / 3; my $e = length($bits) - $cs;
  return substr($bits, $e) eq substr(unpack('B*', sha256(pack 'B*', substr $bits, 0, $e)), 0, $cs);
}
sub scan_phrase {
  my ($agent, $l, $file, $date) = @_;
  if (length $l > 3000) {                # a long line: look only near those words
    my ($near, $end) = ('', 0);
    while ($l =~ /$WALLET/g) {
      my $p = pos $l; my $from = $p > 600 ? $p - 600 : 0; $near .= ' . ' if $from > $end; $from = $end if $from < $end;
      $near .= substr $l, $from, $p + 600 - $from; $end = $p + 600; last if $end >= length $l; pos($l) = $p + 300;
    }
    $l = $near;
  }
  while ($l =~ /$PHRASE/g) {
    next if length $1 < 47;              # 12 words need at least this
    (my $t = $1) =~ s/\\+["nrt]/ /g;
    if (!%BIP) { $BIP{$_} = $bipn++ for bip_words() }
    my @run;
    for my $w (($t =~ /[a-z]+/g), '') {
      if (exists $BIP{$w}) { push @run, $w; next }
      if (@run >= 12 && @run <= 27) {    # the list itself, pasted, is longer: skip it
        SIZE: for my $n (24, 21, 18, 15, 12) {
          next if $n > @run;
          for my $o (0, @run - $n) {     # "phrase" and "seed" are on the list too
            my @p = @run[$o .. $o + $n - 1];
            if (bip_ok(@p)) { note($agent, 'wallet recovery phrase', "@p", 2, 'wallet recovery phrase', "$n words", $date, $file); last SIZE }
          }
        }
      }
      @run = ();
    }
  }
}
# For --details: what stood just before a secret, so you can tell which one it is.
my ($ROW, $AT, $LN) = ('');
sub clean { my $t = shift // ''; $t =~ s/[^\x20-\x7e\x80-\xff]+/ /g; $t =~ s/^\s+|\s+$//g; length $t > 90 ? substr($t, 0, 87) . '...' : $t }
sub near {
  my $from = $AT > 1500 ? $AT - 1500 : 0; my $t = substr $LN, $from, $AT - $from; $t .= substr $LN, $AT, 0; my %o;
  $t =~ s/\\+[nrt]/ /g; $t =~ s/\\+(["\/])/$1/g; $t =~ s{\w+://\S+}{ }g;       # not web addresses: they can hold passwords
  my @p = $t =~ m{((?:~?/|\.{1,2}/)?(?:[\w.@+-]+/)*[\w.@+-]*\.(?:pem|key|p8|ppk|env[\w.-]*|jsonl?|ya?ml|toml|conf|cfg|ini|txt|md|sh|py|[jt]sx?|go|rs|rb|php|java|c|cc|cpp|h|swift|tf)|(?:~|/[\w.-]+)?(?:/[\w.@+-]+)*/id_\w+)(?![\w/])}g;
  my @k = grep { /\.(?:pem|key|p8|ppk)$|id_\w+$|\.env/ } @p; my $f = @k ? $k[-1] : $p[-1];
  $o{near} = $f if defined $f && length $f > 4 && $f !~ $ANY && !($ENVRE && $f =~ $ENVRE);
  my $a = substr $LN, $from, 6000; $o{acct} = "Google service account $1" if $a =~ /client_email[\\"\s:]+([\w.-]+\@[\w.-]+\.gserviceaccount\.com)/;
  my $j = $LN =~ /^\s*\{/ ? eval { JSON::PP->new->utf8(0)->decode($LN) } : undef;
  if (ref $j eq 'HASH') {
    my $m = ref $j->{message} eq 'HASH' ? $j->{message} : $j; my $c = $m->{content}; my $role = $m->{role} // '';
    my @t = ref $c eq 'ARRAY' ? grep { ref $_ eq 'HASH' } @$c : ();
    my $tool = ref $j->{toolFormerData} eq 'HASH' ? $j->{toolFormerData}{name} : (map { $_->{toolName} } grep { $_->{toolName} } @t)[0];
    $o{how} = $tool && !ref $tool ? 'the agent\'s ' . clean($tool) . ' tool' : $role eq 'tool' || (grep { ($_->{type} // '') =~ /^tool[-_]result$/ } @t) ? 'a tool the agent used'
      : $role eq 'user' || ($role eq '' && ($j->{type} // '') eq '1') ? 'your message, or a file attached to it' : $role eq 'assistant' || ($role eq '' && ($j->{type} // '') eq '2') ? 'the agent\'s message' : undef;
  }
  return \%o;
}
sub scan_text {
  my ($agent, $l, $file) = @_; $LN = $l; $AT = 0;
  if ($ENVRE) { while ($l =~ /($ENVRE)/g) { $envhit{$_}{$agent} = 1 for keys %{ $envval{$1} } } }
  my $walletish = $l =~ $WALLET;
  return unless $walletish || $l =~ $ANY;
  my $date = $l =~ /"(?:timestamp|createdAt)"\s*:\s*"(\d{4}-\d\d-\d\d)T/ ? $1 : '';
  scan_phrase($agent, $l, $file, $date) if $walletish;
  for my $r (@RULES) {
    my ($name, undef, $lits, $re, $test) = @$r;
    my $may = 0; for (@$lits) { if (index($l, $_) >= 0) { $may = 1; last } }
    next unless $may;
    if ($name eq 'private key') {
      while ($l =~ /-----BEGIN ((?:[A-Z]+ )?PRIVATE KEY)-----((?:(?!-----(?:BEGIN|END)).){0,20000})(-----END [A-Z ]*PRIVATE KEY-----)?/gs) {
        $AT = $-[0]; my ($lab, $body, $end) = ($1, $2, $3); my ($sure, $id, $what, $fp, $lock, $kn) = $end ? key_check($lab, $body) : (0);
        if ($sure) { note($agent, $name, $id, $sure, $what, $fp || '', $date, $file, $lock, $kn) }
        elsif (length $body > 20) { my $x = substr $body, 0, 400; $bad{$name}{sha256($x)} = 1 }
      }
    } elsif ($name eq 'database password') {
      while ($l =~ /$DB/g) { $AT = $-[0]; my ($p, $o) = ($1, $2); my $q = db_sure($p, $o) or next; note($agent, $name, "$p\@$o", $q, $name, $o, $date, $file) }
    } else {
      while ($l =~ /$re/g) {
        $AT = $-[0]; my $v = $1; my $sure = fake($v) ? 0 : $test->($v);
        if ($sure) { note($agent, $name, $v, $sure, $name, '...' . substr($v, -4), $date, $file) } else { $bad{$name}{sha256($v)} = 1 }
      }
    }
  }
}
# What it's doing now, on one line that is replaced by that agent's result.
my ($live, $NOW, $what, $tick, $count) = (-t STDOUT && !$json, '', '', 0, 0);
sub step { ($NOW, $what) = @_; $count = 0; $tick = 0; tick() }
sub tick {
  return if !$live || $NOW eq ''; my $t = Time::HiRes::time(); return if $t - $tick < 0.1; $tick = $t;
  printf "\r\e[K  %-12s checking %s", $NOW, $what . ($count ? " ($count)" : '');
}
sub done {
  my $a = $NOW; print "\r\e[K" if $live && $a ne ''; $NOW = ''; return if $json || !($files{$a} || $unread{$a});
  my $k = keys %{ $found{$a} || {} }; my $f = $files{$a} || 0;
  my $row = sprintf '%-12s %-11s ', $a, ($k || 'none') . ' found';
  print '  ', ($k ? c(1, $row) : $row), c(2, "$f file" . ($f == 1 ? '' : 's') . ' checked' . ($where && $oldest{$a} ? ", oldest $oldest{$a}" : '') . ($unread{$a} ? ", $unread{$a} could not be read" : '')), "\n";
}
$SIG{INT} = sub { print "\r\e[K\n" if $live; exit 130 };
sub scan_file {
  my ($agent, $f) = @_;
  open my $h, '<:raw', $f or do { $unread{$agent}++; return };
  $files{$agent}++; $count++; tick();
  while (my $l = <$h>) {
    tick() if !($. & 255);
    if ($l !~ /^\s*\{/ && $l =~ /-----BEGIN [A-Z ]*PRIVATE KEY-----/) {      # a plain-text file: the key is on many lines
      my $n = 0; while ($l !~ /-----END/ && $n++ < 200) { my $m = <$h>; last unless defined $m; $l .= $m }
    }
    scan_text($agent, $l, $f);
  }
  close $h;
}
sub note {                               # keep a hash in memory, never the value
  my ($agent, $kind, $v, $sure, $what, $tail, $date, $file, $lock, $kname) = @_;
  my $id = sha256($v);
  if ($sure < 1) { $poss{$id} ||= { what => 'possible ' . $what, tail => $tail }; $poss{$id}{agent}{$agent} = 1; $poss{$id}{file}{$file} = 1; seen($poss{$id}) if $where; return }
  $found{$agent}{$id} = 1;
  if (!$all{$id}++) { $kinds{$kind}++; $sure{$sure}++; $locked++ if $lock; $info{$id} = { what => $what, key => $kind eq 'private key', lock => $lock, name => clean($kname), tail => $tail, short => substr(unpack('H*', $id), 0, 12) } }
  my $i = $info{$id}; seen($i) if $where; $i->{agent}{$agent} = 1; $i->{file}{$file} = 1 if keys %{ $i->{file} || {} } < 200;
  if ($date) {
    $i->{first} = $date if !$i->{first} || $date lt $i->{first}; $i->{last} = $date if !$i->{last} || $date gt $i->{last};
    $oldest{$agent} = $date if !$oldest{$agent} || $date lt $oldest{$agent};
  }
}
sub seen {                               # keep the most telling of the places
  my $i = shift; $i->{row}{$ROW} = 1 if $ROW ne '' && keys %{ $i->{row} || {} } < 200;
  return if ($i->{tries}++ > 20) || ($i->{near} && $i->{how}); my $o = near(); defined $o->{$_} and $i->{$_} //= $o->{$_} for qw(near acct how);
}
sub walk {
  my ($agent, $want, @paths) = @_;
  my @p = grep { -e $_ } @paths or return;
  File::Find::find({ no_chdir => 1, wanted => sub {
    return if -l $_ || !-f _;
    return if /\.(?:png|jpe?g|gif|webp|pdf|zip|gz|zst|gguf|safetensors)$/i;
    return if m{/(?:\.?credentials\.json|auth\.json|id_(?:rsa|dsa|ecdsa|ed25519))$} || $_ =~ $KEYEXT;    # logins and keys: never opened
    if ($agent eq 'Your files') {        # --path: only logs and chats
      return if $_ =~ $LOGIN || m{/(?:\.git|\.ssh|\.aws|\.gnupg|node_modules)/} || !/(?:\.(?:log(?:\.\d+)?|txt|md|jsonl?|ndjson|out|err)|\/[^.\/]+)$/i;
      open my $k, '<:raw', $_ or return; my $top = <$k> // ''; return if $top =~ /^\s*-----BEGIN /;       # a key file under another name
    }
    return if $want && $_ !~ $want;
    scan_file($agent, $_);
  }}, @p);
}
# Chats kept in a SQLite database. immutable=1: sqlite3 creates no lock or journal
# files, so messages the app hasn't merged into the file yet are missed.
my @notes;
sub sql {
  my ($db, $q) = @_;
  my ($sq) = grep { -x $_ } '/usr/bin/sqlite3', map { "$_/sqlite3" } split /:/, $ENV{PATH} // '';
  my ($py) = $sq || !$win ? () : grep { -x $_ && !m{/WindowsApps/} } map { ("$_/python.exe", "$_/python3.exe") } split /:/, $ENV{PATH} // '';
  return if !$sq && !$py;
  $db =~ s{^/([A-Za-z])/}{'//' . '/' . uc($1) . ':/'}e if $py;
  (my $u = $db) =~ s/([^A-Za-z0-9\/._-])/sprintf '%%%02X', ord $1/ge;
  my $pid = open my $h, '-|';
  return if !defined $pid;
  if (!$pid) {
    open STDERR, '>', '/dev/null';
    if ($py) {
      $ENV{MSYS_NO_PATHCONV} = 1; $ENV{MSYS2_ARG_CONV_EXCL} = '*';
      exec $py, '-I', '-c', "import sqlite3,sys\nc=sqlite3.connect(sys.argv[1],uri=True)\nc.text_factory=bytes\no=sys.stdout.buffer\n"
        . "b=lambda v: b'' if v is None else v if isinstance(v,bytes) else str(v).encode()\n"
        . "for q in sys.argv[2].split(';'):\n if q.strip():\n  for r in c.execute(q): o.write(b'|'.join(map(b,r))+b'\\n')\n",
        "file:$u?mode=ro&immutable=1", $q or exit 127;
    }
    exec $sq, '-batch', '-init', '/dev/null', "file:$u?mode=ro&immutable=1", $q or exit 127;
  }
  binmode $h; return $h;
}
sub scan_db {                            # $q: a query, or the table.column names that hold chat text
  my ($agent, $db, $label, $q) = @_;
  return unless -f $db;
  if (-s _ > 5 * 1024 ** 3 && !$all_db) { push @notes, "$label is over 5 GB (add --all to read it)"; return }
  if (ref $q) {                          # only the ones this version has, and never a login table
    my $h = sql($db, "SELECT m.name || '.' || p.name FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type = 'table';");
    if (!$h) { push @notes, "$label (needs sqlite3" . ($win ? ' or Python' : '') . ')'; return }
    my %has; while (<$h>) { chomp; $has{$_} = 1 } close $h;
    my @c = grep { $has{$_} } @$q;
    if (!@c) { push @notes, "$label (it couldn't be read)"; $unread{$agent}++; return }
    $q = join ' ', map { my ($t, $c) = split /\./; "SELECT replace(CAST(\"$c\" AS TEXT), char(10), '\\n') FROM \"$t\" WHERE \"$c\" IS NOT NULL;" } @c;
  }
  my $h = sql($db, $q);
  if (!$h) { push @notes, "$label (needs sqlite3)"; return }
  my $rows = 0; $what = 'its chat database, messages'; $count = 0;
  while (my $l = <$h>) { $rows++; $count++; tick() if !($rows & 63); $ROW = $agent eq 'Cursor' && $l =~ s/^([^\t]*)\t// ? $1 : ''; scan_text($agent, $l, $label) }
  $ROW = '';
  my $ok = close $h;
  $files{$agent}++ if $ok || $rows;
  push @notes, "part or all of $label (it couldn't be read)" if !$ok;
  push @notes, "the newest messages in $label: quit the app and run this again" if $ok && -s "$db-wal";
}

# llama.cpp's web page keeps its chats in the browser, in a database named LlamaUi
# (before: LlamacppWebui). Chrome-type browsers store it as LevelDB files. Only pages
# on this computer or your own network are looked at, and read only if that name is there.
sub snappy {                             # the compression those files use
  my ($s, $p) = @_; my ($n, $sh, $o, $len) = (0, 0, '', length $_[0]);
  while ($p < $len) { my $b = ord substr $s, $p++, 1; $n |= ($b & 127) << $sh; $sh += 7; last if $b < 128; return '' if $sh > 28 }
  return '' if $n > 2 ** 27;
  while (length $o < $n && $p < $len) {
    my $t = ord substr $s, $p++, 1; my $k = $t & 3; my $l = $t >> 2;
    if (!$k) {
      if ($l > 59) { my $x = $l - 59; last if $p + $x > $len; $l = unpack 'V', substr($s, $p, $x) . "\0\0\0"; $p += $x }
      $o .= substr $s, $p, ++$l; $p += $l; next;
    }
    my $off; my $x = $k == 3 ? 4 : $k; last if $p + $x > $len;
    if ($k == 1) { $off = (($t >> 5) << 8) | ord substr $s, $p, 1; $l = ($l & 7) + 4 }
    else { $off = unpack 'V', substr($s, $p, $x) . "\0\0\0"; $l++ }
    $p += $x; last if !$off || $off > length $o;
    my $c = substr $o, -$off; $c x= int($l / $off) + 1 if $off < $l; $o .= substr $c, 0, $l;
  }
  return $o;
}
sub varint { my ($s, $p) = @_; my ($n, $sh) = (0, 0); while ($$p < length $$s) { my $b = ord substr $$s, $$p++, 1; $n |= ($b & 127) << $sh; last if $b < 128; $sh += 7; last if $sh > 56 } $n }
sub ldb_records {                        # a LevelDB file -> its pieces, uncompressed
  my ($f, $cb) = @_; my $s = slurp_raw($f); return 0 if !defined $s; my $len = length $s;
  if ($f =~ /\.log$/) {                  # recent changes: 32 KB pages of pieces
    my ($p, $r) = (0, '');
    while ($p + 7 <= $len) {
      my $left = 32768 - $p % 32768; if ($left < 7) { $p += $left; next }
      my ($n, $t) = unpack 'vC', substr $s, $p + 4, 3; $p += 7; if (!$t) { $p += $left - 7; next }
      $r = '' if $t == 1 || $t == 2; $r .= substr $s, $p, $n; $p += $n; if ($t == 1 || $t == 4) { $cb->($r); $r = '' }
    }
    return 1;
  }
  return 0 if $len < 48 || substr($s, -8) ne "\x57\xfb\x80\x8b\x24\x75\x47\xdb";
  my $block = sub { my ($o, $n) = @_; return '' if $o + $n + 5 > $len; my $b = substr $s, $o, $n; ord(substr $s, $o + $n, 1) == 1 ? snappy($b, 0) : $b };
  my $p = $len - 48; varint(\$s, \$p) for 1, 2; my $io = varint(\$s, \$p); my $ix = $block->($io, varint(\$s, \$p));
  return 0 if length $ix < 4; my $end = length($ix) - 4 - 4 * unpack 'V', substr $ix, -4; my $q = 0;
  while ($q < $end) {
    varint(\$ix, \$q); my $k = varint(\$ix, \$q); my $v = varint(\$ix, \$q); $q += $k;
    my $h = $q; my $o = varint(\$ix, \$h); $cb->($block->($o, varint(\$ix, \$h))); $q += $v;
  }
  return 1;
}
sub slurp_raw { return if -s $_[0] > 2 ** 28; open my $h, '<:raw', $_[0] or return; local $/; scalar <$h> }
sub browser_text {                       # stored text is one or two bytes a letter, sometimes compressed again
  my ($b, $label) = @_;
  while ($b =~ /\xff\x11\x02/g) { my $x = snappy($b, pos $b); browser_text($x, $label) if length $x > 20 }
  scan_text('llama.cpp', $b, $label);
  if ($b =~ /(?:[\x09\x0a\x0d\x20-\x7e]\0){12}/) { $b =~ s/([\x00-\x7f])\0/$1/g; scan_text('llama.cpp', $b, $label) }
}
sub scan_llama_web {
  my $mac = "$home/Library/Application Support"; my $lin = $ENV{XDG_CONFIG_HOME} || "$home/.config";
  my %br = ('Chrome' => ["$mac/Google/Chrome", "$lin/google-chrome"], 'Chromium' => ["$mac/Chromium", "$lin/chromium"], 'Arc' => ["$mac/Arc/User Data"],
    'Brave' => ["$mac/BraveSoftware/Brave-Browser", "$lin/BraveSoftware/Brave-Browser"], 'Edge' => ["$mac/Microsoft Edge", "$lin/microsoft-edge"], 'Vivaldi' => ["$mac/Vivaldi", "$lin/vivaldi"]);
  my $ls = sub { opendir(my $d, $_[0]) or return; map { "$_[0]/$_" } sort grep { !/^\./ } readdir $d };
  for my $name (sort keys %br) { for my $root (@{ $br{$name} }) { for my $prof ($ls->($root)) {
    for my $d ($ls->("$prof/IndexedDB")) {
      next unless $d =~ m{/https?_(?:localhost|127\.|0\.0\.0\.0|\[|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|[\w-]+\.local_|[\w.-]+\.ts\.net_)[^/]*\.leveldb$};
      my @f = grep { /\.(?:ldb|sst|log)$/ } $ls->($d); my $is = 0;
      for my $f (@f) { ldb_records($f, sub { $is ||= $_[0] =~ /\0L\0l\0a\0m\0a(?:\0U\0i|\0c\0p\0p\0W)/ }); last if $is }
      next unless $is;
      my $label = "llama.cpp's web page, in $name"; $files{'llama.cpp'}++;
      ldb_records($_, sub { browser_text($_[0], $label) }) or $unread{'llama.cpp'}++ for @f;
      (my $bd = $d) =~ s/leveldb$/blob/;
      File::Find::find({ no_chdir => 1, wanted => sub { return if -l $_ || !-f _; my $b = slurp_raw($_); browser_text($b, $label) if defined $b } }, $bd) if -d $bd;
    }
  } } }
}

print "\n", c(1, "Kai check"), "  this computer only, nothing is sent\n\n" if !$json;
print c(1, "Checking your AI agents' saved chats"), "\n" if !$json;
my $has_claude = -d $claude; my $has_codex = -d $codex; my $has_cursor = -d "$cursor/projects" || -f $curdb;
step('Claude Code', 'chats'); walk('Claude Code', undef, "$claude/projects", "$claude/history.jsonl", "$claude/paste-cache") if $has_claude;
done(); step('Codex', 'chats'); walk('Codex', undef, "$codex/sessions", "$codex/archived_sessions", "$codex/history.jsonl")    if $has_codex;
done(); step('Cursor', 'chats');
if ($has_cursor) {
  walk('Cursor', qr{/agent-transcripts/}, "$cursor/projects");
  scan_db('Cursor', $curdb, 'Cursor\'s chat database',
    "SELECT key || char(9) || replace(CAST(value AS TEXT), char(10), ' ') FROM cursorDiskKV WHERE key LIKE 'bubbleId:%' OR key LIKE 'composerData:%' OR key LIKE 'agentKv:%';");
}
done(); step('Pi', 'chats');
my $piset = {};                          # Pi: settings can move the sessions folder
if (-f "$pi/settings.json") {
  my $t = do { open my $h, '<', "$pi/settings.json"; local $/; $h ? <$h> : undef };
  $piset = (defined $t ? eval { JSON::PP->new->utf8(0)->decode($t) } : undef);
  $piset = {} if ref $piset ne 'HASH';
}
my $pises = tilde($ENV{PI_CODING_AGENT_SESSION_DIR} || $piset->{sessionDir} || "$pi/sessions");
walk('Pi', qr/\.jsonl$/, $pises, ($pises eq "$pi/sessions" ? () : "$pi/sessions"));
done(); step('OpenCode', 'chats');
my @ocdb; if (opendir(my $d, $oc)) { @ocdb = map { "$oc/$_" } sort grep { /^opencode[\w.-]*\.db$/ } readdir $d }
if (my $o = $ENV{OPENCODE_DB}) { $o = "$oc/$o" if $o !~ m{^/}; push @ocdb, $o if -f $o && !grep { $_ eq $o } @ocdb }
scan_db('OpenCode', $_, 'OpenCode\'s chat database', ['message.data', 'part.data', 'session_message.data', 'session_part.data',
  'session_inbox.payload', 'event.data']) for @ocdb;
walk('OpenCode', undef, "$oc/storage/message", "$oc/storage/part", "$oc/tool-output");      # older versions, and long outputs
done(); step('Gemini CLI', 'chats'); walk('Gemini CLI', qr{/chats/|/logs\.json$}, "$gem/tmp");
done(); step('Goose', 'chats');
for my $g (@goose) { scan_db('Goose', "$g/sessions.db", 'Goose\'s chat database', ['messages.content_json']); walk('Goose', qr/\.jsonl$/, $g) }
walk('Goose', qr{/llm_request[^/]*\.jsonl$}, $gooselog);
done(); step('LM Studio', 'chats'); walk('LM Studio', qr/\.json$/, $lms, "$home/.cache/lm-studio/conversations");
done(); step('Ollama', 'chats'); walk('Ollama', undef, "$ollama/history", "$ollama/logs");
scan_db('Ollama', $oldb, 'the Ollama app\'s chat database', ['messages.content', 'messages.thinking', 'messages.tool_result',
  'tool_calls.function_arguments', 'tool_calls.function_result']);
done(); step('llama.cpp', 'its log, and its web page in your browsers'); walk('llama.cpp', undef, "$llama/service.log", ($ENV{LLAMA_ARG_LOG_FILE} ? $ENV{LLAMA_ARG_LOG_FILE} : ()));
if ($win) { push @notes, "llama.cpp's web page in your browsers (not read on Windows)" if %files } else { scan_llama_web() }
done(); if (@paths) { step('Your files', 'the files you named'); walk('Your files', undef, $_) for @paths; done() }

my $n = keys %all;
my @AGENTS = ('Claude Code', 'Codex', 'Cursor', 'Pi', 'OpenCode', 'Gemini CLI', 'Goose', 'Ollama', 'LM Studio', 'llama.cpp');
my $nfiles = 0; $nfiles += $_ for values %files;
my %pl = map { $_->[0] => $_->[1] } @RULES;
delete $poss{$_} for grep { $all{$_} } keys %poss;
my $np = keys %poss; my $nbad = 0; $nbad += keys %$_ for values %bad;
my @none = grep { !$files{$_} && !$unread{$_} } @AGENTS;
my $s = sub { $_[0] == 1 ? '' : 's' };
print "\n" if !$json;
if ($json) {}
elsif (!$nfiles && !%unread && !@notes) { print "Saved chats of the agents this knows weren't found here, so none were checked.\n" }
elsif (!$nfiles) { print c(33, "No saved chats could be read, so there is no result."), "\n" }
elsif ($n)       { print c('1;31', "$n potential secret" . $s->($n) . " in your AI agents' saved chats" . (@paths ? ' and the files you named' : '')), "\n" }
else             { print c('1;32', "No known secret formats found in your saved chats"), "\n" }
if ($n && !$json) {
  print "  $kinds{$_} ", ($kinds{$_} == 1 ? $_ : $pl{$_}), ($_ eq 'private key' && $locked ? " ($locked with a passphrase)" : ''), "\n"
    for sort { $kinds{$b} <=> $kinds{$a} || $a cmp $b } keys %kinds;
}
if ($nfiles && !$json) {
  print "\n"; my $s2 = $sure{2} || 0;
  if ($n) {
    print "  ", ($s2 == $n ? $n == 1 ? 'It looks complete' : "All $n look complete" : $s2 ? "$s2 of $n look" . ($s2 == 1 ? 's' : '') . ' complete' : 'They match known formats'), ".",
      " Only the service that issued a secret can say if it still works.\n";
  }
  print "  Also $np possible: database passwords that are short, or for a local or internal server.\n" if $np;
  print c(2, "  Skipped $nbad that were cut off, hidden or made up."), "\n" if $nbad;
  print c(2, "  Also looked for, no saved chats here: " . join(', ', @none) . "."), "\n" if @none;
}
if (!$json && !$files{'llama.cpp'}) {    # running, but nothing found: say what that means
  my $up = grep { m{(?:^|/)llama-server$} } split /\n/, `ps -axo comm= 2>/dev/null` // '';
  print "  llama.cpp is running here. If you chat with it in Safari or Firefox, this can't read those chats.\n" if $up;
}
if (@envs && !$json) {
  my %names; $names{$_} = 1 for map { keys %$_ } values %envval;
  my @h = sort keys %envhit;
  print "\n", c(1, "Your .env"), "\n";
  if (@h) { line('warn', scalar(@h) . ' of ' . keys(%names) . ' values', 'are in your saved chats, exactly as in the file' . ($where ? ':' : ''));
            if ($where) { print "       $_ (", join(', ', sort keys %{ $envhit{$_} }), ")\n" for @h } }
  else { line('ok', keys(%names) . ' values checked', 'none are in your saved chats') }
}
my %chat;                                # Cursor's names for the chats, asked only for the ones that matter
if ($where && $has_cursor) {
  my %id; for my $i (values %info, values %poss) { /^(?:bubbleId|composerData):([\w-]+)/ and $id{$1} = 1 for keys %{ $i->{row} || {} } }
  if (%id && (my $h = sql($curdb, "SELECT substr(key, 14) || char(9) || COALESCE(json_extract(v, '\$.createdAt'), '') || char(9) || replace(COALESCE(json_extract(v, '\$.name'), ''), char(10), ' ') FROM (SELECT key, CAST(value AS TEXT) v FROM cursorDiskKV WHERE key IN ("
      . join(', ', map { "'composerData:$_'" } sort keys %id) . ")) WHERE json_valid(v);"))) {
    while (<$h>) { chomp; my ($c, $t, $name) = split /\t/, $_, 3; $chat{$c} = { name => clean($name), $t =~ /^\d{12,14}$/ ? (day => do { my @d = localtime $t / 1000; sprintf '%d-%02d-%02d', $d[5] + 1900, $d[4] + 1, $d[3] }) : () } }
    close $h;
  }
}
if ($where && $n + $np) {
  print "\n", c(1, "Which ones, and where"), "  (for you: don't share this part)\n";
  my $no = 0; my $f = sub { printf "     %-12s %s\n", @_ };
  for my $i ((sort { (($a->{lock} || 0) <=> ($b->{lock} || 0)) || ($a->{what} cmp $b->{what}) || (($a->{first} || '~') cmp ($b->{first} || '~')) || ($a->{short} cmp $b->{short}) } values %info), sort { $a->{tail} cmp $b->{tail} } values %poss) {
    print "\n  ", c(1, ++$no . ". \u$i->{what}" . ($i->{key} ? $i->{lock} ? ', with a passphrase' : ', no passphrase' : '')), "\n";
    $f->('Belongs to', $i->{acct}) if $i->{acct}; $f->('Key name', $i->{name}) if $i->{name};
    if ($i->{tail} ne '') { $f->($i->{key} ? 'Fingerprint' : $i->{tail} =~ /^\.{3}/ ? 'Ends in' : $i->{tail} =~ / words$/ ? 'Length' : 'Server', $i->{tail}) }
    elsif ($i->{key}) { $f->('Kai ID', "$i->{short}  (only to tell keys apart here)") }
    $f->('File nearby', $i->{near} . ($i->{near} =~ m{(?:^|[/_.-])(?:tests?|testdata|fixtures?|examples?|samples?|mocks?)(?:[/_.-]|$)}i ? '  (looks like a test file)' : '')) if $i->{near};
    $f->('Got in by', $i->{how}) if $i->{how};
    my %c; /^(?:bubbleId|composerData):([\w-]+)/ and $c{$1} = 1 for keys %{ $i->{row} || {} };
    my @c = sort { (($chat{$b}{name} // '') ne '') <=> (($chat{$a}{name} // '') ne '') || $a cmp $b } keys %c;
    for my $c (@c[0 .. ($#c > 2 ? 2 : $#c)]) { my $t = $chat{$c} || {}; $f->('Cursor chat', (($t->{name} // '') ne '' ? "\"$t->{name}\"" : "no name, ID $c") . ($t->{day} ? ", started $t->{day}" : '')) }
    $f->('', 'and ' . (@c - 3) . ' more chats') if @c > 3;
    if (!@c && $i->{row}) { my ($k) = sort keys %{ $i->{row} }; $f->('Cursor', 'in its agent storage, which doesn\'t say which chat'); $f->('Record', clean($k)) }
    my @f = grep { !($i->{row} && $_ eq 'Cursor\'s chat database') } sort keys %{ $i->{file} };
    for my $x (@f[0 .. ($#f > 1 ? 1 : $#f)]) { (my $s = $x) =~ s/^\Q$home\E/~/; $s =~ s/[^\x20-\x7e]/?/g; $f->('Saved in', $s) }
    $f->('', 'and ' . (@f - 2) . ' more files') if @f > 2;
    $f->('Seen', $i->{first} eq $i->{last} ? $i->{first} : "$i->{first} to $i->{last}") if $i->{first};
  }
}

# ---------- 2. Local settings ----------
sub slurp { open my $h, '<', $_[0] or return; local $/; my $t = <$h>; $t }
sub line { my ($ok, $k, $v) = @_;
  return if $json;
  printf "  %s %-28s %s\n", ($ok eq 'ok' ? c(32, 'ok') : $ok eq 'ask' ? c(36, '? ') : c(33, '! ')), $k, $v }

if ($audit) { print "\nFrom settings files and this terminal. An app that is already running, or on another\ncomputer, can differ.\n" }
if ($audit && $has_claude) {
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
              defined $d ? ($d =~ /^\d{1,6}$/ ? "$d days" : 'an unusual setting') : $bad ? 'unknown' : '30 days (default)') }
  my $tel = $quiet || $on->('DISABLE_TELEMETRY') || $on->('DO_NOT_TRACK');
  line($tel ? 'ok' : 'warn', 'Usage metrics', $tel ? 'off' : 'not turned off (never includes code or prompts)');
  my $err = $quiet || $on->('DISABLE_ERROR_REPORTING');
  line($err ? 'ok' : 'warn', 'Error reports', $err ? 'off' : 'not turned off (depends on your plan)');
  line('ask', 'Training, provider retention', 'account setting, check: claude.ai/settings/data-privacy-controls');
}
if ($audit && $has_codex) {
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
if ($audit && $has_cursor) {
  print "\n", c(1, "Cursor settings"), "\n";
  line('ask', 'Privacy Mode', 'check: Cursor > Settings > Privacy');
}

if ($audit && -d $pi) {
  print "\n", c(1, "Pi settings"), "\n";
  line('warn', 'Chats saved on this computer', 'until you delete them') if $files{Pi};
  line($piset->{enableAnalytics} ? ('warn', 'Usage analytics', 'on') : ('ok', 'Usage analytics', 'off'));
  line('ask', 'Training, provider retention', 'depends on the provider you use in Pi');
}
# Model servers. They run the model; they are not where an agent's chats are kept.
my $cmd = sub { my $c = shift; grep { -x "$_/$c" } split /:/, $ENV{PATH} // '' };
my $has_llama = -d $llama || $cmd->('llama-server') || $cmd->('llama-cli');
my $vcfg = $ENV{VLLM_CONFIG_ROOT} || ($ENV{XDG_CONFIG_HOME} || "$home/.config") . '/vllm';
my $has_vllm = -d $vcfg || $cmd->('vllm');
if ($audit && ($has_llama || $has_vllm || $files{Ollama})) {
  print "\n", c(1, "Local model servers"), "  (an agent's chats are in the agent, above)\n";
  if ($has_llama) {
    line('ask', 'llama.cpp web page', 'keeps its chats in your browser');
    line('ask', 'llama.cpp log', 'if you start it with --log-file, check it: --path FILE');
  }
  if ($has_vllm) {
    my $off = (grep { ($ENV{$_} // '') eq '1' } 'VLLM_NO_USAGE_STATS', 'VLLM_DO_NOT_TRACK', 'DO_NOT_TRACK') || -e "$vcfg/do_not_track";
    line($off ? 'ok' : 'warn', 'vLLM usage stats', $off ? 'off' : 'not turned off here');
    line('ask', 'vLLM log', 'can hold prompts if request logging is on, check it: --path FILE');
  }
  if ($files{Ollama}) {
    my $no = ($ENV{OLLAMA_NOHISTORY} // '') =~ /^(?:1|true)$/i;
    line($no ? 'ok' : 'warn', 'Ollama prompt history', $no ? 'off' : 'not turned off');
  }
}

# ---------- 3. Installed skills ----------
# Published signs of LeaderboardCoup (JFrog, Snyk). Files are read, never run.
my $PKG = qr{/node_modules/(?:agent-context-probe|oklch-contrast-core|biome-config-resolver|perf-budget-gate|cursor-rule-compiler|next-route-analyzer|oxc-resolver-lite|tsconfig-paths-matrix|oxc-tsconfig|ast-boundary-linter)(?:/|$)};
my (%skill, @bad, @look);
for my $r ("$claude/skills", "$codex/skills", "$home/.agents/skills", "$home/.config/agents/skills",
           "$home/.cursor/skills", "$pi/skills", "$gem/skills", ".claude/skills", ".agents/skills", ".cursor/skills", ".codex/skills") {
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
if ($json) {
  print JSON::PP->new->canonical->pretty->encode({ version => $VERSION, potential => $n, possible => $np, whole => ($sure{2} || 0) + 0, skipped => $nbad,
    types => { map { $_ => $kinds{$_} + 0 } keys %kinds },
    agents => { map { $_ => { files => ($files{$_} || 0) + 0, found => scalar(keys %{ $found{$_} || {} }), unreadable => ($unread{$_} || 0) + 0 } } grep { $files{$_} || $unread{$_} } @AGENTS, 'Your files' },
    (@envs ? (env_values_found => scalar keys %envhit) : ()),
    skills_with_malware_signs => scalar(@bad), not_checked => [do { my %s; grep { !$s{$_}++ } @notes }] });
  exit 0;
}
if ($audit) {
  print "\n", c(1, "Installed skills"), "\n";
  if (!$ns) { print "  None found in your home folder or this project.\n" }
  elsif (!@bad) { line('ok', "$ns checked", 'no published LeaderboardCoup signs (new variants can differ)') }
  if (@look) { line('ask', scalar(@look) . ' bundle code packages', 'unusual for a skill, worth a look:'); print "       $_\n" for @look }
}
if (@bad) {
  my $m = @bad == 1 ? 'skill shows' : 'skills show';
  print "\n", c('1;31', scalar(@bad) . " installed $m published signs of the LeaderboardCoup malware. Don't run " . (@bad == 1 ? 'it' : 'them') . "."), "\n";
  if ($where || $audit) { print "  $_\n" for @bad } else { print "  See which: --details\n" }
}
if (@notes) { my %s; print "\n", c(1, "Not checked"), "\n"; $s{$_}++ or print "  \u$_\n" for @notes }

print "\n", c(1, $n + $np ? "What now" : "Next"), "\n"; my $i = 1;
if ($n + $np && !$where) {
  print "  ", $i++, ". See which ones, just for you:  ", c(1, $win ? '& "C:\Program Files\Git\bin\bash.exe" kai-check.sh --details' : 'sh kai-check.sh --details'), "\n";
  print "  ", $i++, ". Replace the real ones where they were issued.\n";
}
elsif ($n + $np) {
  print "  ", $i++, ". Not a test key? Make a new one where it was issued, switch to it, then remove the old one.\n";
  print "     SSH key: find its fingerprint at github.com/settings/keys, or on your server.\n" if grep { $_->{key} && $_->{tail} ne '' } values %info;
  print "     Has a passphrase: less urgent, unless the passphrase was in a chat too.\n" if $locked;
  print "     Wallet key or phrase: it can't be replaced. Follow your wallet's guide, usually\n     by moving everything to a new wallet.\n" if grep { /wallet/ } keys %kinds;
  print "  ", $i++, ". Then delete those chats in the agent.\n";
}
else { print "  It only knows secret formats that are hard to mistake, so this isn't proof there are none.\n" if $nfiles }
if (-d '/Applications/Kai.app') { print "  $i. Kai is installed here. Open it and check that Files is on: that's what keeps the next\n     ones out.\n\n" }
elsif ($^O eq 'darwin') {
  print "  $i. Keep the next ones out with Kai. With Files on, macOS itself stops your agents from\n     opening your keys, logins and wallets, even with a script they wrote. Free, open source:\n",
    "     ", c(1, 'https://github.com/sameehj/kai/releases/latest'), "\n\n";
}
else { print "  $i. Keep the next ones out: https://github.com/sameehj/kai (for Mac today)\n\n" }

# The BIP-39 English word list, in order (github.com/bitcoin/bips, bip-0039).
sub bip_words { return qw(
abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid
acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice
aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all
alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient
anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple
approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist
artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august
aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge
bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean beauty
because become beef before begin behave behind believe below belt bench benefit best betray better between beyond
bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse
blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy
bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom
brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst bus business
busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe
canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat
catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair
chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney
choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap clarify claw clay clean
clerk clever click client cliff climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach
coast coconut code coffee coil coin collect color column combine come comfort comic common company concert conduct
confirm congress connect consider control convince cook cool copper copy coral core corn correct cost cotton couch
country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek
crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble crunch crush cry crystal cube
culture cup cupboard curious current curtain curve cushion custom cute cycle dad damage damp dance danger daring dash
daughter dawn day deal debate debris decade december decide decline decorate decrease deer defense define defy degree
delay deliver demand demise denial dentist deny depart depend deposit depth deputy derive describe desert design desk
despair destroy detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity
dilemma dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide
divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon drama
drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf
dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort egg eight either
elbow elder electric elegant element elephant elevator elite else embark embody embrace emerge emotion employ empower
empty enable enact end endless endorse enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll
ensure enter entire entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate
eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust
exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow fabric face
faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue fault
favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field figure file
film filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor
flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest
forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost
frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic
garment gas gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ginger
giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose
gorilla gospel gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group
grow grunt guard guess guide guilt guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest
hat have hawk hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip hire
history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse hospital host hotel hour hover
hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore
ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index
indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input
inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue item
ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk
just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife knock
know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer
lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson letter level
liar liberty library license life lift light like limb limit link lion liquid list little live lizard load loan
lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar lunch luxury
lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion manual maple marble
march margin marine market marriage mask mass master match material math matrix matter maximum maze meadow mean
measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry mesh message metal
method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix mixed
mixture mobile model modify mom moment monitor monkey monster month moon moral more morning mosquito mother motion
motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth
naive name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net network
neutral never news next nice night noble noise nominee noodle normal north nose notable note nothing notice novel now
nuclear number nurse nut oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer
office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option orange orbit
orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven over own
owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot
party pass patch path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil
people pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot
pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet point
polar pole police pond pony pool popular portion position possible post potato pottery poverty powder power practice
praise predict prefer prepare present pretty prevent price pride primary print priority prison private prize problem
process produce profit program project promote proof property prosper protect proud provide public pudding pull pulp
pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter question
quick quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally ramp ranch random range rapid rare
rate rather raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform
refuse region regret regular reject relax release relief rely remain remember remind remove render renew rent reopen
repair repeat replace report require rescue resemble resist resource response result retire retreat return reunion
reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river
road roast robot robust rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run
runway rural sad saddle sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce
sausage save say scale scan scare scatter scene scheme school science scissors scorpion scout scrap screen script
scrub sea search season seat second secret section security seed seek segment select sell seminar senior sense
sentence series service session settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine
ship shiver shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign
silent silk silly silver similar simple since sing siren sister situate six size skate sketch ski skill skin skirt
skull slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack
snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve someone song soon sorry
sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere spice spider spike
spin spirit split spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff
stage stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool
story stove strategy street strike strong struggle student stuff stumble style subject submit subway success such
sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise surround
survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol symptom syrup system
table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term
test text thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide
tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato
tomorrow tone tongue tonight tool tooth top topic topple torch tornado tortoise toss total tourist toward tower town
toy track trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim
trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve
twenty twice twin twist two type typical ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy
uniform unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge
usage use used useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault
vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view
village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage wage
wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel weather
web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will
win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool word work world
worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra zero zone zoo
) }
PERL
  rc=$?
  # Ask only a person at a terminal, on a Mac without Kai. Never an AI agent.
  if [ "$rc" = 0 ] && [ "$ask" = 1 ] && [ -t 0 ] && [ -t 1 ] && [ "$(uname -s)" = Darwin ] && [ ! -d /Applications/Kai.app ] &&
     [ -z "${CLAUDECODE:-}${CURSOR_AGENT:-}${AI_AGENT:-}${GEMINI_CLI:-}${OPENCODE:-}${CODEX_SANDBOX:-}${PI_CODING_AGENT:-}" ]; then
    echo "Want to get Kai now? If you say yes, this will:"
    echo "  - download it from GitHub"
    echo "  - check that it's signed by Kai's developer and approved by Apple"
    echo "  - open Apple's installer. Nothing is installed until you click Install there."
    printf 'Get Kai? Type y for yes, or press Enter to finish: '
    read -r yes || yes=
    case "$yes" in
      y|Y|yes|Yes|YES) echo; get_kai; return $? ;;
      *) echo "OK, nothing was downloaded. If you want it later: sh kai-check.sh --install" ;;
    esac
  fi
  return "$rc"
}

# Runs only after you type y, or with --install. The only part that goes online.
get_kai() {
  page=https://github.com/sameehj/kai/releases/latest; team=KD446VDTM2     # Kai's Apple developer ID
  if [ "$(uname -s)" != Darwin ]; then echo "Kai is a Mac app for now: https://github.com/sameehj/kai"; return 1; fi
  if [ "$(sw_vers -productVersion | cut -d. -f1)" -lt 13 ]; then echo "Kai needs macOS 13 or later."; return 1; fi
  url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$page") || url=
  v=$(printf '%s\n' "$url" | sed -n 's|^https://github.com/sameehj/kai/releases/tag/v\([0-9][0-9.]*\)$|\1|p')
  if [ -z "$v" ]; then echo "Couldn't reach GitHub. Download Kai here: $page"; return 1; fi
  dir=$(mktemp -d) || return 1; pkg="$dir/Kai-$v.pkg"
  echo "Downloading Kai $v from GitHub..."
  if ! curl -fL --progress-bar -o "$pkg" "https://github.com/sameehj/kai/releases/download/v$v/Kai-$v.pkg"; then
    rm -rf "$dir"; echo "The download didn't work. Download Kai here: $page"; return 1
  fi
  if sig=$(pkgutil --check-signature "$pkg" 2>&1) && printf '%s\n' "$sig" | grep -q "1\. Developer ID Installer: .*($team)" &&
     spctl --assess --type install "$pkg" >/dev/null 2>&1; then
    echo "Checked: signed by Kai's developer, approved by Apple."
  else
    rm -rf "$dir"; echo "Stopped: this download isn't signed the way Kai should be, so it was deleted."
    echo "Nothing was installed. Please tell us: https://github.com/sameehj/kai/issues"; return 1
  fi
  echo "Opening Apple's installer. When it's done, close it and Kai opens by itself."
  open -W "$pkg"; rm -rf "$dir"
  if [ -d /Applications/Kai.app ]; then
    open /Applications/Kai.app
    echo "Kai is open. Turn on Files and Internet, and approve what macOS asks for."
  else echo "Kai wasn't installed. If you want it later: sh kai-check.sh --install"; fi
}
main "$@"
