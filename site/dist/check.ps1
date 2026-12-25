# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# kai-check for Windows: are your secrets sitting in your AI agents' saved chats?
#
#   (no options)   counts only: no names, no paths. Safe to share.
#   --details      which secrets and in which chats. For you: don't share it.
#   --json         the counts, for programs
#   --all          also a chat database over 5 GB
#   --help, --version
#
#   - It reads only. It changes none of your files.
#   - It uses no network. Nothing leaves this computer.
#   - It never prints a whole secret: --details shows at most a token's last 4
#     characters, or a key's public fingerprint, and the chat and file it was in.
#   - It never opens login files (auth.json, .credentials.json) or your key files.
#
# The same rules as check.sh (macOS, Linux). Needs nothing but Windows 10 or 11: PowerShell,
# and Windows' own SQLite (winsqlite3.dll) for chats kept in a database. PowerShell compiles
# the C# below in your temp folder when it starts.
#
# Covers Claude Code, Codex, Cursor, Pi, OpenCode, Gemini CLI, Goose, Ollama and LM Studio.
# Not in this version: llama.cpp's web page in your browsers, and installed skills.

$KaiCheckSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

public class KaiCheckWin {
  const string VERSION = "2026.12.24.4-win.1";

  // ---------- Windows' own SQLite, read only ----------
  [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_open_v2(byte[] f, out IntPtr db, int flags, IntPtr vfs);
  [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_close(IntPtr db);
  [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int n, out IntPtr st, IntPtr tail);
  [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_step(IntPtr st);
  [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_finalize(IntPtr st);
  [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_column_count(IntPtr st);
  [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)] static extern IntPtr sqlite3_column_blob(IntPtr st, int i);
  [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_column_bytes(IntPtr st, int i);

  // Text is handled as bytes (one char a byte), as the files are.
  static readonly Encoding L1 = Encoding.GetEncoding(28591);
  static byte[] Z(string s) { return Encoding.UTF8.GetBytes(s + "\0"); }
  static string Show(string s) { return Encoding.UTF8.GetString(L1.GetBytes(s)); }

  // Each row to cb. false: it couldn't be read to the end. immutable=1: SQLite creates no
  // lock or journal files, so messages the app hasn't merged into the file yet are missed.
  bool Sql(string file, string q, Action<string[]> cb) {
    var u = new StringBuilder("file:///");
    foreach (byte b in Encoding.UTF8.GetBytes(file.Replace('\\', '/')))
      if ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '/' || b == '.' || b == '_' || b == '-') u.Append((char)b);
      else u.Append('%').Append(b.ToString("X2"));
    IntPtr db;
    int rc = sqlite3_open_v2(Z(u + "?mode=ro&immutable=1"), out db, 0x1 | 0x40, IntPtr.Zero);
    try {
      if (rc != 0) return false;
      IntPtr st;
      if (sqlite3_prepare_v2(db, Z(q), -1, out st, IntPtr.Zero) != 0) return false;
      try {
        int n = sqlite3_column_count(st);
        while ((rc = sqlite3_step(st)) == 100) {
          var r = new string[n];
          for (int i = 0; i < n; i++) {
            IntPtr p = sqlite3_column_blob(st, i); int len = sqlite3_column_bytes(st, i);
            var buf = new byte[p == IntPtr.Zero ? 0 : len];
            if (buf.Length > 0) Marshal.Copy(p, buf, 0, buf.Length);
            r[i] = L1.GetString(buf);
          }
          cb(r);
        }
        return rc == 101;
      } finally { sqlite3_finalize(st); }
    } finally { if (db != IntPtr.Zero) sqlite3_close(db); }
  }

  // ---------- What a secret looks like ----------
  // Only formats that are hard to mistake for anything else. A missed secret is better than
  // a false alarm. A test says how sure a match is:
  //   2  complete: a checksum or the key's own structure proves nothing is missing
  //   1  looks right, but this format has nothing to check against
  //   0  cut off, hidden or made up: reported apart, never counted
  class Rule { public string Name, Plural; public string[] Lits; public Regex Re; public Func<string, double> Test; }
  const RegexOptions O = RegexOptions.CultureInvariant | RegexOptions.Compiled;
  const RegexOptions OI = O | RegexOptions.IgnoreCase;
  static Regex Rx(string p) { return new Regex(p, O); }
  static Regex RxI(string p) { return new Regex(p, OI); }
  const string B = @"(?:(?<![A-Za-z0-9_-])|(?<=\\[nrt]))", E = @"(?![A-Za-z0-9_-])";
  List<Rule> Rules = new List<Rule>();
  void R(string name, string plural, string lits, string re, Func<string, double> test) {
    Rules.Add(new Rule { Name = name, Plural = plural, Lits = lits.Split(new[] { ' ', '|' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Replace('~', ' ')).ToArray(),
      Re = re == null ? null : Rx(re), Test = test ?? (v => 1) });
  }
  static readonly Regex Ant1 = Rx(@"^sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{93}AA$"), Ant2 = Rx(@"^sk-ant-(?!api03|admin01)[a-z]+[0-9][0-9]-[A-Za-z0-9_-]{80,}AA$"),
    Oa2 = Rx(@"^sk-(?:[a-z]+-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})$"),
    Oa1 = Rx(@"T3BlbkFJ[A-Za-z0-9_-]{20,}$"), Crc = Rx(@"_([A-Za-z0-9]{30})([A-Za-z0-9]{6})$");
  void MakeRules() {
    R("private key", "private keys", "PRIVATE~KEY-----", null, null);
    R("Anthropic key", "Anthropic keys", "sk-ant-", B + @"(sk-ant-[a-z]+[0-9]{2}-[A-Za-z0-9_-]{20,})", v => Ant1.IsMatch(v) || Ant2.IsMatch(v) ? 2 : 0);
    R("OpenAI key", "OpenAI keys", "sk-proj- sk-svcacct- sk-admin- T3BlbkFJ", B + @"(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})",
      v => Oa2.IsMatch(v) ? 2 : Oa1.IsMatch(v) ? 1 : 0);
    R("GitHub token", "GitHub tokens", "ghp_ gho_ ghu_ ghs_ ghr_ github_pat_", B + @"(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})" + E,
      v => v[3] == '_' ? CrcOk(v) : 1);
    R("npm token", "npm tokens", "npm_", B + @"(npm_[A-Za-z0-9]{36})" + E, CrcOk);
    R("AWS secret key", "AWS secret keys", "aws_secret_access_key AWS_SECRET_ACCESS_KEY SecretAccessKey secretAccessKey",
      @"(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|[Ss]ecretAccessKey)[\\""'\s=:]+([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])", null);
    R("Google API key", "Google API keys", "AIza", B + @"(AIza[A-Za-z0-9_-]{35})" + E, null);
    R("Google OAuth secret", "Google OAuth secrets", "GOCSPX-", B + @"(GOCSPX-[A-Za-z0-9_-]{28})" + E, null);
    R("GitLab token", "GitLab tokens", "glpat-", B + @"(glpat-[A-Za-z0-9_.-]{20,})", null);
    R("Slack token", "Slack tokens", "xoxb- xoxa- xoxp- xoxr- xoxs-", B + @"(xox[baprs]-[0-9]{8,}-[A-Za-z0-9-]{16,})", null);
    R("Stripe live key", "Stripe live keys", "k_live_", B + @"([sr]k_live_[A-Za-z0-9]{20,})", null);
    R("OpenRouter key", "OpenRouter keys", "sk-or-v1-", B + @"(sk-or-v1-[a-f0-9]{64})" + E, null);
    R("Hugging Face token", "Hugging Face tokens", "hf_", B + @"(hf_[A-Za-z]{34})" + E, null);
    R("Groq key", "Groq keys", "gsk_", B + @"(gsk_[A-Za-z0-9]{52})" + E, null);
    R("xAI key", "xAI keys", "xai-", B + @"(xai-[A-Za-z0-9]{80})" + E, null);
    R("Perplexity key", "Perplexity keys", "pplx-", B + @"(pplx-[A-Za-z0-9]{48})" + E, null);
    R("Baseten key", "Baseten keys", "b10_ BASETEN_API_KEY", @"(?:" + B + @"(?=b10_)|BASETEN_API_KEY[\\""'\s=:]+)((?:b10_)?[A-Za-z0-9]{6,}\.?[A-Za-z0-9]{20,})",
      v => { string x = v.StartsWith("b10_", StringComparison.Ordinal) ? v.Substring(4) : v; return x.Any(c => c >= '0' && c <= '9') && x.Any(c => (c | 32) >= 'a' && (c | 32) <= 'z') ? 1 : 0; });
    R("Replicate token", "Replicate tokens", "r8_", B + @"(r8_[A-Za-z0-9]{37})" + E, null);
    R("SendGrid key", "SendGrid keys", "SG.", B + @"(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})" + E, null);
    R("PyPI token", "PyPI tokens", "pypi-AgEIcHlwaS5vcmc", B + @"(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})", null);
    R("DigitalOcean token", "DigitalOcean tokens", "dop_v1_", B + @"(dop_v1_[a-f0-9]{64})" + E, null);
    R("Databricks token", "Databricks tokens", "dapi", B + @"(dapi[a-f0-9]{32}(?:-[0-9])?)" + E, null);
    R("Notion token", "Notion tokens", "ntn_", B + @"(ntn_[0-9]{11}[A-Za-z0-9]{35})" + E, null);
    R("Linear key", "Linear keys", "lin_api_", B + @"(lin_api_[A-Za-z0-9]{40})" + E, null);
    R("Shopify token", "Shopify tokens", "shpat_ shpca_ shppa_ shpss_", B + @"(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})" + E, null);
    R("crypto wallet key", "crypto wallet keys", "PRIVATE_KEY|private_key|privateKey|rivate~key",
      @"(?:PRIVATE_KEY|private_key|privateKey|[Pp]rivate key(?: is)?)[\\""'\s=:]+((?:0x)?[A-Fa-f0-9]{64})(?![A-Fa-f0-9])", null);
    R("wallet master key", "wallet master keys", "xprv", B + @"(xprv[1-9A-HJ-NP-Za-km-z]{107})" + E, B58Ok);
    R("wallet recovery phrase", "wallet recovery phrases", "", null, null);
    R("database password", "database passwords", "postgres:// postgresql:// mysql:// mongodb:// mongodb+srv:// redis:// rediss://", null, null);
    AnyLit = Rx(string.Join("|", Rules.SelectMany(r => r.Lits).Select(Regex.Escape).ToArray()));
  }
  Regex AnyLit;
  static readonly Regex Db = Rx(@"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^\s:@/""'\\<>]*:([^\s@/""'\\<>]{4,})@([A-Za-z0-9.-]+)");
  static double CrcOk(string v) {              // GitHub and npm end in a CRC32 of the rest
    var m = Crc.Match(v); if (!m.Success) return 1;      // another length: can't tell
    uint c = 0xFFFFFFFF;
    foreach (char ch in m.Groups[1].Value) { c ^= ch; for (int i = 0; i < 8; i++) c = (c & 1) != 0 ? (c >> 1) ^ 0xEDB88320 : c >> 1; }
    c ^= 0xFFFFFFFF; string o = "";
    for (int i = 0; i < 6; i++) { o = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[(int)(c % 62)] + o; c /= 62; }
    return o == m.Groups[2].Value ? 2 : 0;
  }
  static double B58Ok(string v) {              // a wallet master key ends in a checksum of the rest
    var b = new byte[82];
    foreach (char ch in v) {
      int c = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".IndexOf(ch);
      for (int i = 81; i >= 0; i--) { c += b[i] * 58; b[i] = (byte)(c & 255); c >>= 8; }
      if (c != 0) return 0;
    }
    var h = Sha(Sha(b.Take(78).ToArray())); return h.Take(4).SequenceEqual(b.Skip(78)) ? 2 : 0;
  }
  static byte[] Sha(byte[] b) { using (var s = SHA256.Create()) return s.ComputeHash(b); }
  static string Id(string v) { return BitConverter.ToString(Sha(L1.GetBytes(v))).Replace("-", "").ToLowerInvariant(); }

  static readonly Regex Fake1 = RxI(@"EXAMPLE|REDACT|x{4,}|\*{3}|\.{3}|your[_-]|placeholder|changeme|dummy|(.)\1{5,}"), Fake2 = RxI("0123456|1234567|abcdefg");
  static bool Fake(string v) { return Fake1.IsMatch(v) || Fake2.IsMatch(v) || v.Distinct().Count() < 10; }     // documentation and test values
  static readonly Regex H1 = RxI(@"^(?:host|hostname|server)$"), H2 = RxI(@"(?:^|\.)example\."), P1 = RxI(@"^\$|\$\{|\{\{|[{}\[\]]|^%|\*{3}|x{4,}|\.{3}|your|(.)\1{4,}"),
    P2 = RxI(@"^(?:.*pass(?:word|wd)?|secret|postgres|mysql|root|admin|user.*|example|changeme|redacted|hidden)$"),
    H3 = RxI(@"^(?:127\.|0\.0\.0\.0|10\.|192\.168\.)|\.(?:internal|local|localhost|lan|corp)$");
  static double DbSure(string pw, string host) {       // 0 a placeholder, 0.5 possible, 1 likely
    if (H1.IsMatch(host) || H2.IsMatch(host) || P1.IsMatch(pw) || P2.IsMatch(pw)) return 0;
    return pw.Length < 8 || host.IndexOf('.') < 0 || H3.IsMatch(host) ? 0.5 : 1;
  }

  // ---------- Private keys: OpenSSH and PEM keys carry their own length, so a cut one shows ----------
  class Key { public double Sure; public string Id, What = "", Fp = "", Name = ""; public bool Lock; }
  static bool Der(string d, int p, out int t, out string c, out int next) {
    t = 0; c = null; next = 0;
    if (p + 2 > d.Length) return false;
    t = d[p]; long l = d[p + 1]; p += 2;
    if ((l & 0x80) != 0) { int n = (int)(l & 0x7f); if (n == 0 || n > 4 || p + n > d.Length) return false; l = 0; for (; n > 0; n--) l = l * 256 + d[p++]; }
    if (p + l > d.Length) return false;
    c = d.Substring(p, (int)l); next = p + (int)l; return true;
  }
  static List<KeyValuePair<int, string>> DerList(string d) {
    var o = new List<KeyValuePair<int, string>>(); int p = 0, t, n; string c;
    while (p < d.Length && Der(d, p, out t, out c, out n)) { o.Add(new KeyValuePair<int, string>(t, c)); p = n; }
    return o;
  }
  static long U4(string s, int p) { return ((long)s[p] << 24) | ((long)s[p + 1] << 16) | ((long)s[p + 2] << 8) | s[p + 3]; }
  static string N4(string s) { int n = s.Length; return "" + (char)(n >> 24 & 255) + (char)(n >> 16 & 255) + (char)(n >> 8 & 255) + (char)(n & 255) + s; }
  static string SshFp(string b) { return "SHA256:" + Convert.ToBase64String(Sha(L1.GetBytes(b))).TrimEnd('='); }
  static string Hex(string s) { return BitConverter.ToString(L1.GetBytes(s)); }
  static string Curve(string c) {
    switch (Hex(c)) { case "2A-86-48-CE-3D-03-01-07": return "nistp256"; case "2B-81-04-00-22": return "nistp384"; case "2B-81-04-00-23": return "nistp521"; case "2B-81-04-00-0A": return "secp256k1"; }
    return null;
  }
  // What a key without a passphrase is, and its public half, which is what a server knows it by.
  static void KeyKind(string d, string curve, out string what, out string pub) {
    what = "private key"; pub = ""; int t, n; string c;
    if (!Der(d, 0, out t, out c, out n)) return;
    var p = DerList(c); if (p.Count < 2) return;
    if (p[1].Key == 0x30 && p.Count > 2) {               // PKCS#8: a type, then the key itself
      var alg = DerList(p[1].Value); string oid = alg.Count > 0 ? Hex(alg[0].Value) : "";
      if (oid == "2A-86-48-86-F7-0D-01-01-01") KeyKind(p[2].Value, null, out what, out pub);
      else if (oid == "2A-86-48-CE-3D-02-01") KeyKind(p[2].Value, alg.Count > 1 ? alg[1].Value : "", out what, out pub);
      else if (oid == "2B-65-70") what = "Ed25519 private key";
      return;
    }
    if (p.Count >= 9) {                                  // RSA
      string m = p[1].Value, e = p[2].Value; int len = m.Length > 0 && m[0] == 0 ? m.Length - 1 : m.Length;
      what = "RSA private key, " + 8 * len + " bits"; pub = N4("ssh-rsa") + N4(e) + N4(m); return;
    }
    if (p[1].Key == 4) {                                 // EC
      string q = "";
      foreach (var x in p.Skip(2)) { if (!Der(x.Value, 0, out t, out c, out n)) continue; if (x.Key == 0xa0) curve = c; if (x.Key == 0xa1 && c.Length > 0) q = c.Substring(1); }
      string cv = Curve(curve ?? ""); if (cv == null) { what = "EC private key"; return; }
      what = "EC private key, " + cv + (cv == "secp256k1" ? " (the kind crypto wallets use)" : "");
      if (cv.StartsWith("nist", StringComparison.Ordinal) && q != "") pub = N4("ecdsa-sha2-" + cv) + N4(cv) + N4(q);
    }
  }
  static readonly Regex K1 = Rx(@"\\+r"), K2 = Rx(@"\\+n|\n"), K3 = Rx(@"\\+t"), K4 = new Regex("^[ \t>|+-]*[0-9]+(?:\t|:|\u00e2\u0086\u0092)[ \t]*", O | RegexOptions.Multiline),
    K5 = new Regex(@"^\s*Proc-Type:[^\n]*ENCRYPTED[^\n]*\n(?:[ \t]*DEK-Info:[^\n]*\n)?", O | RegexOptions.Multiline), K6 = Rx(@"[\s""'\\>|]+"), K7 = Rx(@"[^A-Za-z0-9+/=]"), K8 = Rx(@"EXAMPLE|x{6,}");
  static string B64(string t) {
    int e = t.IndexOf('='); if (e >= 0) t = t.Substring(0, e);
    if (t.Length % 4 == 1) t = t.Substring(0, t.Length - 1);
    return L1.GetString(Convert.FromBase64String(t.PadRight((t.Length + 3) / 4 * 4, '=')));
  }
  static Key KeyCheck(string label, string t) {
    var none = new Key();
    t = K4.Replace(K3.Replace(K2.Replace(K1.Replace(t, ""), "\n"), "\t"), "");            // and line numbers an agent's file view adds
    bool enc = label.Contains("ENCRYPTED"), lk = enc;
    if (!enc && K5.IsMatch(t)) { lk = true; t = K5.Replace(t, "", 1); }
    t = K6.Replace(t, "");
    if (t.Length < 60 || K7.IsMatch(t) || K8.IsMatch(t)) return none;
    string d = B64(t);
    if (d.StartsWith("openssh-key-v1\0", StringComparison.Ordinal)) {
      int p = 15; bool ok = true;
      Func<string> str = () => {
        if (!ok || p + 4 > d.Length) { ok = false; return ""; }
        long len = U4(d, p); if (len > d.Length - p - 4) { ok = false; return ""; }
        string v = d.Substring(p + 4, (int)len); p += 4 + (int)len; return v;
      };
      string cipher = str(); str(); str(); p += 4; string pub = str(), prv = str();
      if (!ok || prv.Length == 0) return none;
      string type = pub.Length > 4 ? pub.Substring(4, (int)Math.Min(U4(pub, 0), pub.Length - 4)) : "", name = "";
      if (cipher == "none") {                            // the name you gave it: only readable without a passphrase
        int q = 8; var f = new List<string>();
        while (q + 4 <= prv.Length) { long n = U4(prv, q); if (n > prv.Length - q - 4) break; f.Add(prv.Substring(q + 4, (int)n)); q += 4 + (int)n; }
        int k = type.EndsWith("ed25519", StringComparison.Ordinal) ? 3 : type.StartsWith("ecdsa", StringComparison.Ordinal) ? 4 : type == "ssh-rsa" ? 7 : 99; if (k < f.Count) name = f[k];
      }
      return new Key { Sure = 2, Id = pub, What = "SSH private key, " + (type.Contains("ed25519") ? "Ed25519" : type.Contains("rsa") ? "RSA" : type.Contains("ecdsa") ? "ECDSA" : "other type"),
        Fp = SshFp(pub), Lock = cipher != "none", Name = name };
    }
    string kind = label.StartsWith("RSA", StringComparison.Ordinal) ? "RSA private key" : label.StartsWith("EC ", StringComparison.Ordinal) ? "EC private key" : "private key";
    if (lk && !enc && d.Length > 100 && d.Length % 8 == 0) return new Key { Sure = 2, Id = d, What = kind, Lock = true };
    int tag, next; string c;
    if (d.Length < 2 || d[0] != 0x30 || !Der(d, 0, out tag, out c, out next) || next != d.Length) return none;
    if (lk) return new Key { Sure = 2, Id = d, What = kind, Lock = true };
    string what, pb; KeyKind(d, null, out what, out pb);
    return new Key { Sure = 2, Id = pb != "" ? pb : d, What = what, Fp = pb != "" ? SshFp(pb) : "" };
  }

  // ---------- What was found: a hash in memory, never the value ----------
  class Info { public string What = "", Tail = "", Name = "", Short = "", First, Last, Near, How, Acct; public bool Key, Lock; public int Tries; public HashSet<string> File = new HashSet<string>(), Row = new HashSet<string>(); }
  Dictionary<string, HashSet<string>> found = new Dictionary<string, HashSet<string>>(), bad = new Dictionary<string, HashSet<string>>();
  Dictionary<string, Info> info = new Dictionary<string, Info>(), poss = new Dictionary<string, Info>();
  Dictionary<string, int> kinds = new Dictionary<string, int>(), files = new Dictionary<string, int>(), unread = new Dictionary<string, int>();
  Dictionary<string, string> oldest = new Dictionary<string, string>();
  List<string> notes = new List<string>();
  int whole, locked, at; bool where, json, allDb;
  string row = "", ln = "";
  static void Inc(Dictionary<string, int> d, string k) { int n; d.TryGetValue(k, out n); d[k] = n + 1; }
  static int Get(Dictionary<string, int> d, string k) { int n; d.TryGetValue(k, out n); return n; }
  static void Put(Dictionary<string, HashSet<string>> d, string k, string v) { HashSet<string> s; if (!d.TryGetValue(k, out s)) d[k] = s = new HashSet<string>(); s.Add(v); }

  void Note(string agent, string kind, string v, double sure, string what, string tail, string date, string file, bool lk, string name) {
    string id = Id(v); Info i;
    if (sure < 1) {
      if (!poss.TryGetValue(id, out i)) poss[id] = i = new Info { What = "possible " + what, Tail = tail };
      i.File.Add(file); if (where) Seen(i); return;
    }
    Put(found, agent, id);
    if (!info.TryGetValue(id, out i)) {
      info[id] = i = new Info { What = what, Key = kind == "private key", Lock = lk, Name = Clean(name), Tail = tail, Short = id.Substring(0, 12) };
      Inc(kinds, kind); if (sure == 2) whole++; if (lk) locked++;
    }
    if (where) Seen(i);
    if (i.File.Count < 200) i.File.Add(file);
    if (date != "") {
      if (i.First == null || string.CompareOrdinal(date, i.First) < 0) i.First = date;
      if (i.Last == null || string.CompareOrdinal(date, i.Last) > 0) i.Last = date;
      string o; if (!oldest.TryGetValue(agent, out o) || string.CompareOrdinal(date, o) < 0) oldest[agent] = date;
    }
  }
  static string Clean(string t) { t = Regex.Replace(t ?? "", @"[^\x20-\x7e\x80-\xff]+", " ").Trim(' '); return t.Length > 90 ? t.Substring(0, 87) + "..." : t; }

  // For --details: what stood just before a secret, so you can tell which one it is.
  static readonly Regex N1 = Rx(@"\\+[nrt]"), N2 = Rx(@"\\+([""/])"), N3 = Rx(@"[A-Za-z0-9_]+://\S+"),
    N5 = Rx(@"((?:~?/|\.{1,2}/)?(?:[A-Za-z0-9_.@+-]+/)*[A-Za-z0-9_.@+-]*\.(?:pem|key|p8|ppk|env[A-Za-z0-9_.-]*|jsonl?|ya?ml|toml|conf|cfg|ini|txt|md|sh|py|[jt]sx?|go|rs|rb|php|java|c|cc|cpp|h|swift|tf)|(?:~|/[A-Za-z0-9_.-]+)?(?:/[A-Za-z0-9_.@+-]+)*/id_[A-Za-z0-9_]+)(?![A-Za-z0-9_/])"),
    N6 = Rx(@"\.(?:pem|key|p8|ppk)$|id_[A-Za-z0-9_]+$|\.env"), N7 = Rx(@"client_email[\\""\s:]+([A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+\.gserviceaccount\.com)"),
    J1 = Rx(@"""toolFormerData""\s*:\s*\{[^{}]*?""name""\s*:\s*""([^""\\]+)"""), J2 = Rx(@"(?<!\\)""role""\s*:\s*""tool""|(?<!\\)""type""\s*:\s*""tool[-_]result"""),
    J3 = Rx(@"(?<!\\)""role""\s*:\s*""(user|assistant)"""), J4 = Rx(@"^\s*\{[^{}]*?""type""\s*:\s*""?([12])(?![0-9])");
  void Seen(Info i) {                          // keep the most telling of the places
    if (row != "" && i.Row.Count < 200) i.Row.Add(row);
    if (i.Tries++ > 20 || (i.Near != null && i.How != null)) return;
    int from = Math.Max(0, at - 1500); string t = ln.Substring(from, at - from);
    t = N3.Replace(N2.Replace(N1.Replace(t, " "), "$1"), " ");                             // not web addresses: they can hold passwords
    var p = N5.Matches(t).Cast<Match>().Select(m => m.Groups[1].Value).ToList(); var k = p.Where(x => N6.IsMatch(x)).ToList();
    string f = k.Count > 0 ? k[k.Count - 1] : p.Count > 0 ? p[p.Count - 1] : null;
    if (i.Near == null && f != null && f.Length > 4 && !AnyLit.IsMatch(f)) i.Near = f;
    var a = N7.Match(ln.Substring(from, Math.Min(6000, ln.Length - from))); if (i.Acct == null && a.Success) i.Acct = "Google service account " + a.Groups[1].Value;
    if (i.How != null || !ln.TrimStart().StartsWith("{", StringComparison.Ordinal)) return;
    Match j = J1.Match(ln);
    if (j.Success) { i.How = "the agent's " + Clean(j.Groups[1].Value) + " tool"; return; }
    if (J2.IsMatch(ln)) { i.How = "a tool the agent used"; return; }
    string r = ""; j = J3.Match(ln);
    if (j.Success) r = j.Groups[1].Value; else { j = J4.Match(ln); if (j.Success) r = j.Groups[1].Value == "1" ? "user" : "assistant"; }
    if (r != "") i.How = r == "user" ? "your message, or a file attached to it" : "the agent's message";
  }

  // ---------- Reading a piece of text ----------
  static readonly Regex Wallet = RxI("seed|mnemonic|recovery|wallet|phrase|bip-?39"), Date = Rx(@"""(?:timestamp|createdAt)""\s*:\s*""([0-9]{4}-[0-9][0-9]-[0-9][0-9])T"),
    KeyText = new Regex(@"-----BEGIN ((?:[A-Z]+ )?PRIVATE KEY)-----((?:(?!-----(?:BEGIN|END)).){0,20000})(-----END [A-Z ]*PRIVATE KEY-----)?", O | RegexOptions.Singleline);
  const string SEP = @"(?:\\+[""nrt]|[\s,""'])+(?:[0-9]{1,2}[.):]?\s*)?";
  static readonly Regex Phrase = Rx(@"(?:(?<=\\n)|(?<![A-Za-z\\]))((?>[a-z]{3,8})(?![A-Za-z])(?>(?:" + SEP + @"(?>[a-z]{3,8})(?![A-Za-z]))*))"), Words = Rx("[a-z]+"), Esc = Rx(@"\\+[""nrt]");
  Dictionary<string, int> bip;
  // A wallet's recovery phrase: 12 to 24 words from the fixed BIP-39 list, whose last word
  // holds a checksum of the others. Words that don't add up are not reported.
  bool BipOk(List<string> w) {
    if (w.Distinct().Count() < 10) return false;
    string s = string.Join(" ", w.Take(3).ToArray()); if (s == "legal winner thank" || s == "letter advice cage") return false;
    var bits = new StringBuilder(); foreach (string x in w) bits.Append(Convert.ToString(bip[x], 2).PadLeft(11, '0'));
    int cs = w.Count / 3, e = bits.Length - cs; var b = new byte[e / 8];
    for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(bits.ToString(i * 8, 8), 2);
    return bits.ToString(e, cs) == Convert.ToString(Sha(b)[0], 2).PadLeft(8, '0').Substring(0, cs);
  }
  void ScanPhrase(string agent, string l, string file, string date) {
    if (l.Length > 3000) {                     // a long line: look only near those words
      var near = new StringBuilder(); int end = 0, start = 0;
      while (start <= l.Length) {
        Match h = Wallet.Match(l, start); if (!h.Success) break;
        int p = h.Index + h.Length, from = Math.Max(0, p - 600); if (from > end) near.Append(" . "); if (from < end) from = end;
        int to = Math.Min(l.Length, p + 600); if (to > from) near.Append(l, from, to - from);
        end = p + 600; if (end >= l.Length) break; start = p + 300;
      }
      l = near.ToString();
    }
    for (Match m = Phrase.Match(l); m.Success; m = m.NextMatch()) {
      if (m.Length < 47) continue;             // 12 words need at least this
      if (bip == null) { bip = new Dictionary<string, int>(); foreach (string b in BIP.Split(new[] { ' ', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries)) bip[b] = bip.Count; }
      var run = new List<string>();
      foreach (string w in Words.Matches(Esc.Replace(m.Groups[1].Value, " ")).Cast<Match>().Select(x => x.Value).Concat(new[] { "" })) {
        if (bip.ContainsKey(w)) { run.Add(w); continue; }
        if (run.Count >= 12 && run.Count <= 27) {        // the list itself, pasted, is longer: skip it
          bool hit = false;
          foreach (int n in new[] { 24, 21, 18, 15, 12 }) {
            if (hit || n > run.Count) continue;
            foreach (int o in new[] { 0, run.Count - n }) {
              var q = run.GetRange(o, n);
              if (BipOk(q)) { Note(agent, "wallet recovery phrase", string.Join(" ", q.ToArray()), 2, "wallet recovery phrase", n + " words", date, file, false, null); hit = true; break; }
            }
          }
        }
        run.Clear();
      }
    }
  }
  void ScanText(string agent, string l, string file) {
    ln = l; at = 0; bool w = Wallet.IsMatch(l);
    if (!w && !AnyLit.IsMatch(l)) return;
    Match dm = Date.Match(l); string date = dm.Success ? dm.Groups[1].Value : "";
    if (w) ScanPhrase(agent, l, file, date);
    foreach (Rule r in Rules) {
      bool may = false; foreach (string x in r.Lits) if (l.IndexOf(x, StringComparison.Ordinal) >= 0) { may = true; break; }
      if (!may) continue;
      if (r.Name == "private key") {
        for (Match m = KeyText.Match(l); m.Success; m = m.NextMatch()) {
          at = m.Index; string body = m.Groups[2].Value; Key k = m.Groups[3].Success ? KeyCheck(m.Groups[1].Value, body) : new Key();
          if (k.Sure > 0) Note(agent, r.Name, k.Id, k.Sure, k.What, k.Fp, date, file, k.Lock, k.Name);
          else if (body.Length > 20) Put(bad, r.Name, Id(body.Substring(0, Math.Min(400, body.Length))));
        }
      } else if (r.Name == "database password") {
        for (Match m = Db.Match(l); m.Success; m = m.NextMatch()) {
          at = m.Index; string p = m.Groups[1].Value, h = m.Groups[2].Value; double q = DbSure(p, h);
          if (q > 0) Note(agent, r.Name, p + "@" + h, q, r.Name, h, date, file, false, null);
        }
      } else {
        for (Match m = r.Re.Match(l); m.Success; m = m.NextMatch()) {
          at = m.Index; string v = m.Groups[1].Value; double s = Fake(v) ? 0 : r.Test(v);
          if (s > 0) Note(agent, r.Name, v, s, r.Name, "..." + v.Substring(v.Length - 4), date, file, false, null); else Put(bad, r.Name, Id(v));
        }
      }
    }
  }

  // ---------- Finding the chats ----------
  string now = "", doing = ""; int count, tick;
  bool live;
  static void C(ConsoleColor c, string s) { if (Console.IsOutputRedirected) { Console.Write(s); return; } var o = Console.ForegroundColor; Console.ForegroundColor = c; Console.Write(s); Console.ForegroundColor = o; }
  static void H(string s) { C(ConsoleColor.White, s); }
  static void Dim(string s) { C(ConsoleColor.DarkGray, s); }
  static void P(string s) { Console.WriteLine(s); }
  void Tick() {
    if (!live || now == "") return; int t = Environment.TickCount; if (tick != 0 && t - tick < 100) return; tick = t;
    Console.Write("\r" + ("  " + now.PadRight(12) + " checking " + doing + (count > 0 ? " (" + count + ")" : "")).PadRight(70));
  }
  void Step(string a, string w) { now = a; doing = w; count = 0; tick = 0; Tick(); }
  void Done() {
    string a = now; if (live && a != "") Console.Write("\r" + new string(' ', 70) + "\r"); now = "";
    int f = Get(files, a), u = Get(unread, a); if (json || (f == 0 && u == 0)) return;
    int k = found.ContainsKey(a) ? found[a].Count : 0; string s = a.PadRight(12) + " " + ((k > 0 ? k.ToString() : "none") + " found").PadRight(11) + " ";
    Console.Write("  "); if (k > 0) H(s); else Console.Write(s); string o; oldest.TryGetValue(a, out o);
    Dim(f + " file" + (f == 1 ? "" : "s") + " checked" + (where && o != null ? ", oldest " + o : "") + (u > 0 ? ", " + u + " could not be read" : "")); P("");
  }
  static readonly Regex Skip = RxI(@"\.(?:png|jpe?g|gif|webp|pdf|zip|gz|zst|gguf|safetensors)$"), Logins = Rx(@"/(?:\.?credentials\.json|auth\.json|id_(?:rsa|dsa|ecdsa|ed25519))$"),
    KeyExt = RxI(@"\.(?:pem|key|p12|pfx|p8|ppk|jks|kdbx?|keychain(?:-db)?|asc|gpg|crt|cer|der)$"), KeyHead = Rx("-----BEGIN [A-Z ]*PRIVATE KEY-----");
  void Walk(string agent, string want, params string[] paths) {
    foreach (string p in paths) { if (File.Exists(p)) ReadOne(agent, want, p); else if (Directory.Exists(p)) ReadDir(agent, want, p); }
  }
  static bool Link(string p) { return (File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0; }
  void ReadDir(string agent, string want, string d) {
    string[] fs, ds;
    try { fs = Directory.GetFiles(d); ds = Directory.GetDirectories(d).Where(x => !Link(x)).ToArray(); }
    catch (IOException) { Inc(unread, agent); return; }
    catch (UnauthorizedAccessException) { Inc(unread, agent); return; }
    foreach (string f in fs) ReadOne(agent, want, f);
    foreach (string s in ds) ReadDir(agent, want, s);
  }
  void ReadOne(string agent, string want, string f) {
    string p = f.Replace('\\', '/');
    if (Skip.IsMatch(p) || Logins.IsMatch(p) || KeyExt.IsMatch(p) || (want != null && !Regex.IsMatch(p, want))) return;     // logins and keys: never opened
    try {
      if (Link(f)) return;
      using (var s = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16)) using (var r = new StreamReader(s, L1, false, 1 << 16)) {
        Inc(files, agent); count++; Tick(); string l; int no = 0;
        while ((l = r.ReadLine()) != null) {
          if ((++no & 255) == 0) Tick();
          if (l.IndexOf("-----BEGIN ", StringComparison.Ordinal) >= 0 && !l.TrimStart().StartsWith("{", StringComparison.Ordinal) && KeyHead.IsMatch(l)) {     // a plain-text file: the key is on many lines
            var sb = new StringBuilder(l); int n = 0; string m = l;
            while (m.IndexOf("-----END", StringComparison.Ordinal) < 0 && n++ < 200) { m = r.ReadLine(); if (m == null) break; sb.Append('\n').Append(m); }
            l = sb.ToString();
          }
          ScanText(agent, l, p);
        }
      }
    }
    catch (IOException) { Inc(unread, agent); }
    catch (UnauthorizedAccessException) { Inc(unread, agent); }
  }
  void ScanDb(string agent, string db, string label, params string[] cols) {
    var fi = new FileInfo(db); if (!fi.Exists) return;
    if (fi.Length > 5L << 30 && !allDb) { notes.Add(label + " is over 5 GB (add --all to read it)"); return; }
    bool ok = true; int rows = 0; doing = "its chat database, messages"; count = 0;
    try {
      var qs = new List<string>();
      if (cols.Length == 1 && cols[0].StartsWith("SELECT", StringComparison.Ordinal)) qs.Add(cols[0]);
      else {                                   // only the ones this version has, and never a login table
        var has = new HashSet<string>();
        ok = Sql(db, "SELECT m.name || '.' || p.name FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type = 'table'", r => has.Add(r[0]));
        foreach (string c in cols) if (has.Contains(c)) { var x = c.Split('.'); qs.Add("SELECT '', replace(CAST(\"" + x[1] + "\" AS TEXT), char(10), '\\n') FROM \"" + x[0] + "\" WHERE \"" + x[1] + "\" IS NOT NULL"); }
        if (qs.Count == 0) { notes.Add(label + " (it couldn't be read)"); Inc(unread, agent); return; }
      }
      foreach (string q in qs) ok &= Sql(db, q, r => { rows++; count++; if ((rows & 63) == 0) Tick(); row = r[0]; ScanText(agent, r[1], label); });
    } catch (DllNotFoundException) { notes.Add(label + " (this Windows has no winsqlite3.dll)"); return; }
    row = "";
    if (ok || rows > 0) Inc(files, agent);
    if (!ok) notes.Add("part or all of " + label + " (it couldn't be read)");
    var wal = new FileInfo(db + "-wal"); if (ok && wal.Exists && wal.Length > 0) notes.Add("the newest messages in " + label + ": quit the app and run this again");
  }

  static string Env(string k, string or) { string v = Environment.GetEnvironmentVariable(k); return string.IsNullOrEmpty(v) ? or : v; }
  static string S(int n) { return n == 1 ? "" : "s"; }
  static string Q(string s) { return "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\""; }
  static readonly string[] Agents = { "Claude Code", "Codex", "Cursor", "Pi", "OpenCode", "Gemini CLI", "Goose", "Ollama", "LM Studio" };

  public int Run(string[] args, string again) {
    foreach (string a in args) {
      if (a == "--details" || a == "-details") where = true; else if (a == "--json") json = true; else if (a == "--all") allDb = true; else if (a == "--share") continue;
      else if (a == "--version") { P("kai-check " + VERSION); return 0; }
      else { P("usage: kai-check.ps1 [--details] [--json] [--all]\n\n  With no options: counts only, safe to share.\n  --details  which secrets, and in which chats. For you: don't share it.\n  --json     the counts, for programs\n  --all      also a chat database over 5 GB"); return a == "--help" || a == "-h" ? 0 : 2; }
    }
    if (json || args.Contains("--share")) where = false;
    MakeRules(); live = !json && !Console.IsOutputRedirected;
    string home = Env("USERPROFILE", null); if (home == null) { P("USERPROFILE is not set"); return 1; }
    string roam = Env("APPDATA", home + @"\AppData\Roaming"), local = Env("LOCALAPPDATA", home + @"\AppData\Local"), data = Env("XDG_DATA_HOME", home + @"\.local\share");
    string claude = Env("CLAUDE_CONFIG_DIR", home + @"\.claude"), codex = Env("CODEX_HOME", home + @"\.codex"), curdb = roam + @"\Cursor\User\globalStorage\state.vscdb";
    string pi = Env("PI_CODING_AGENT_DIR", home + @"\.pi\agent"), oc = data + @"\opencode", goose = Env("GOOSE_PATH_ROOT", null);
    if (!json) { P(""); H("Kai check"); P("  this computer only, nothing is sent\n"); H("Checking your AI agents' saved chats"); P(""); }
    Step("Claude Code", "chats"); Walk("Claude Code", null, claude + @"\projects", claude + @"\history.jsonl", claude + @"\paste-cache"); Done();
    Step("Codex", "chats"); Walk("Codex", null, codex + @"\sessions", codex + @"\archived_sessions", codex + @"\history.jsonl"); Done();
    Step("Cursor", "chats"); Walk("Cursor", "/agent-transcripts/", home + @"\.cursor\projects");
    ScanDb("Cursor", curdb, "Cursor's chat database", "SELECT key, replace(CAST(value AS TEXT), char(10), ' ') FROM cursorDiskKV WHERE key LIKE 'bubbleId:%' OR key LIKE 'composerData:%' OR key LIKE 'agentKv:%'"); Done();
    Step("Pi", "chats"); Walk("Pi", @"\.jsonl$", new[] { Env("PI_CODING_AGENT_SESSION_DIR", pi + @"\sessions"), pi + @"\sessions" }.Distinct().ToArray()); Done();
    Step("OpenCode", "chats");
    if (Directory.Exists(oc)) foreach (string f in Directory.GetFiles(oc, "opencode*.db")) ScanDb("OpenCode", f, "OpenCode's chat database", "message.data", "part.data", "session_message.data", "session_part.data", "session_inbox.payload", "event.data");
    Walk("OpenCode", null, oc + @"\storage\message", oc + @"\storage\part", oc + @"\tool-output"); Done();
    Step("Gemini CLI", "chats"); Walk("Gemini CLI", @"/chats/|/logs\.json$", Env("GEMINI_CLI_HOME", home) + @"\.gemini\tmp"); Done();
    Step("Goose", "chats");
    foreach (string g in goose != null ? new[] { goose + @"\data\sessions" } : new[] { data + @"\goose\sessions", roam + @"\Block\goose\data\sessions" }) { ScanDb("Goose", g + @"\sessions.db", "Goose's chat database", "messages.content_json"); Walk("Goose", @"\.jsonl$", g); }
    Walk("Goose", @"/llm_request[^/]*\.jsonl$", goose != null ? goose + @"\state\logs" : roam + @"\Block\goose\data\logs"); Done();
    Step("Ollama", "chats"); Walk("Ollama", null, home + @"\.ollama\history", home + @"\.ollama\logs");
    ScanDb("Ollama", local + @"\Ollama\db.sqlite", "the Ollama app's chat database", "messages.content", "messages.thinking", "messages.tool_result", "tool_calls.function_arguments", "tool_calls.function_result"); Done();
    Step("LM Studio", "chats"); Walk("LM Studio", @"\.json$", home + @"\.lmstudio\conversations", home + @"\.cache\lm-studio\conversations"); Done();

    int n = info.Count, nf = files.Values.Sum(), nbad = bad.Values.Sum(x => x.Count);
    foreach (string id in info.Keys) poss.Remove(id);
    int np = poss.Count; var none = Agents.Where(x => Get(files, x) == 0 && Get(unread, x) == 0).ToArray();
    if (json) {
      P("{\"version\":" + Q(VERSION) + ",\"potential\":" + n + ",\"possible\":" + np + ",\"whole\":" + whole + ",\"skipped\":" + nbad
        + ",\"types\":{" + string.Join(",", kinds.OrderBy(x => x.Key, StringComparer.Ordinal).Select(x => Q(x.Key) + ":" + x.Value).ToArray())
        + "},\"agents\":{" + string.Join(",", Agents.Where(x => !none.Contains(x)).Select(x => Q(x) + ":{\"files\":" + Get(files, x) + ",\"found\":" + (found.ContainsKey(x) ? found[x].Count : 0) + ",\"unreadable\":" + Get(unread, x) + "}").ToArray())
        + "},\"not_checked\":[" + string.Join(",", notes.Distinct().Select(Q).ToArray()) + "]}");
      return 0;
    }
    P("");
    if (nf == 0 && unread.Count == 0 && notes.Count == 0) P("Saved chats of the agents this knows weren't found here, so none were checked.");
    else if (nf == 0) { C(ConsoleColor.Yellow, "No saved chats could be read, so there is no result."); P(""); }
    else if (n > 0) { C(ConsoleColor.Red, n + " potential secret" + S(n) + " in your AI agents' saved chats"); P(""); }
    else { C(ConsoleColor.Green, "No known secret formats found in your saved chats"); P(""); }
    foreach (var k in kinds.OrderByDescending(x => x.Value).ThenBy(x => x.Key, StringComparer.Ordinal))
      P("  " + k.Value + " " + (k.Value == 1 ? k.Key : Rules.First(r => r.Name == k.Key).Plural) + (k.Key == "private key" && locked > 0 ? " (" + locked + " with a passphrase)" : ""));
    if (nf > 0) {
      P("");
      if (n > 0) P("  " + (whole == n ? n == 1 ? "It looks complete" : "All " + n + " look complete" : whole > 0 ? whole + " of " + n + " look" + (whole == 1 ? "s" : "") + " complete" : "They match known formats") + ". Only the service that issued a secret can say if it still works.");
      if (np > 0) P("  Also " + np + " possible: database passwords that are short, or for a local or internal server.");
      if (nbad > 0) { Dim("  Skipped " + nbad + " that were cut off, hidden or made up."); P(""); }
      if (none.Length > 0) { Dim("  Also looked for, no saved chats here: " + string.Join(", ", none) + "."); P(""); }
    }
    if (where && n + np > 0) Details(home, curdb);
    if (notes.Count > 0) { P(""); H("Not checked"); P(""); foreach (string x in notes.Distinct()) P("  " + char.ToUpperInvariant(x[0]) + x.Substring(1)); }
    P(""); H(n + np > 0 ? "What now" : "Next"); P(""); int no = 1;
    if (n + np > 0 && !where) { P("  " + no++ + ". See which ones, just for you:"); H("     " + again + " --details"); P(""); P("  " + no++ + ". Replace the real ones where they were issued."); }
    else if (n + np > 0) {
      P("  " + no++ + ". Not a test key? Make a new one where it was issued, switch to it, then remove the old one.");
      if (info.Values.Any(i => i.Key && i.Tail != "")) P("     SSH key: find its fingerprint at github.com/settings/keys, or on your server.");
      if (locked > 0) P("     Has a passphrase: less urgent, unless the passphrase was in a chat too.");
      if (kinds.Keys.Any(x => x.Contains("wallet"))) P("     Wallet key or phrase: it can't be replaced. Follow your wallet's guide, usually\n     by moving everything to a new wallet.");
      P("  " + no++ + ". Then delete those chats in the agent.");
    } else if (nf > 0) P("  It only knows secret formats that are hard to mistake, so this isn't proof there are none.");
    P("  " + no + ". Keep the next ones out: https://github.com/sameehj/kai (for Mac today)\n");
    return 0;
  }
  static readonly Regex Chat = Rx("^(?:bubbleId|composerData):([A-Za-z0-9_-]+)"), TestFile = RxI(@"(?:^|[/_.-])(?:tests?|testdata|fixtures?|examples?|samples?|mocks?)(?:[/_.-]|$)");
  static void F(string a, string b) { P("     " + a.PadRight(12) + " " + Show(b)); }
  static List<string> Chats(Info i) { return i.Row.Select(r => Chat.Match(r)).Where(m => m.Success).Select(m => m.Groups[1].Value).Distinct().ToList(); }
  void Details(string home, string curdb) {
    var all = info.Values.OrderBy(x => x.Lock).ThenBy(x => x.What, StringComparer.Ordinal).ThenBy(x => x.First ?? "~", StringComparer.Ordinal).ThenBy(x => x.Short, StringComparer.Ordinal).Concat(poss.Values.OrderBy(x => x.Tail, StringComparer.Ordinal)).ToList();
    var name = new Dictionary<string, string>();         // Cursor's names for the chats, asked only for the ones that matter
    var ids = all.SelectMany(x => Chats(x)).Distinct().ToArray();
    if (ids.Length > 0 && !Sql(curdb, "SELECT substr(key, 14), COALESCE(json_extract(v, '$.name'), '') FROM (SELECT key, CAST(value AS TEXT) v FROM cursorDiskKV WHERE key IN (" + string.Join(", ", ids.Select(x => "'composerData:" + x + "'").ToArray()) + ")) WHERE json_valid(v)", r => name[r[0]] = Clean(r[1])))
      notes.Add("the names of your Cursor chats (they couldn't be read, so only an ID is shown)");
    P(""); H("Which ones, and where"); P("  (for you: don't share this part)"); int no = 0; string hm = home.Replace('\\', '/') + "/";
    foreach (Info i in all) {
      P(""); H("  " + ++no + ". " + char.ToUpperInvariant(i.What[0]) + i.What.Substring(1) + (i.Key ? i.Lock ? ", with a passphrase" : ", no passphrase" : "")); P("");
      if (i.Acct != null) F("Belongs to", i.Acct); if (i.Name != "") F("Key name", i.Name);
      if (i.Tail != "") F(i.Key ? "Fingerprint" : i.Tail.StartsWith("...", StringComparison.Ordinal) ? "Ends in" : i.Tail.EndsWith(" words", StringComparison.Ordinal) ? "Length" : "Server", i.Tail); else if (i.Key) F("Kai ID", i.Short + "  (only to tell keys apart here)");
      if (i.Near != null) F("File nearby", i.Near + (TestFile.IsMatch(i.Near) ? "  (looks like a test file)" : "")); if (i.How != null) F("Got in by", i.How);
      var c = Chats(i).OrderBy(x => name.ContainsKey(x) && name[x] != "" ? 0 : 1).ThenBy(x => x, StringComparer.Ordinal).ToList();
      foreach (string id in c.Take(3)) F("Cursor chat", name.ContainsKey(id) && name[id] != "" ? "\"" + name[id] + "\"" : "no name, ID " + id);
      if (c.Count > 3) F("", "and " + (c.Count - 3) + " more chats");
      if (c.Count == 0 && i.Row.Count > 0) { F("Cursor", "in its agent storage, which doesn't say which chat"); F("Record", Clean(i.Row.OrderBy(x => x, StringComparer.Ordinal).First())); }
      var f = i.File.Where(x => !(i.Row.Count > 0 && x == "Cursor's chat database")).OrderBy(x => x, StringComparer.Ordinal).ToList();
      foreach (string s in f.Take(2)) P("     Saved in     " + (s.StartsWith(hm, StringComparison.OrdinalIgnoreCase) ? "~/" + s.Substring(hm.Length) : s));
      if (f.Count > 2) F("", "and " + (f.Count - 2) + " more files"); if (i.First != null) F("Seen", i.First == i.Last ? i.First : i.First + " to " + i.Last);
    }
  }

  // The BIP-39 English word list, in order (github.com/bitcoin/bips, bip-0039).
  const string BIP = @"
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
";
}
'@

$KaiCheckAgain = if ($PSCommandPath) { "powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`"" }
                 else { '& ([scriptblock]::Create((irm https://sameehj.github.io/kai/check.ps1)))' }
try {
    Add-Type -TypeDefinition $KaiCheckSource -Language CSharp -ErrorAction Stop
    $KaiCheckRc = (New-Object KaiCheckWin).Run([string[]]@($args), $KaiCheckAgain)
} catch {
    Write-Host "kai-check couldn't run here: $($_.Exception.Message)" -ForegroundColor Yellow
    $KaiCheckRc = 1
}
# Run as a file: say how it went. Pasted into a window: never close the window.
if ($PSCommandPath) { exit $KaiCheckRc }
