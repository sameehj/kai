/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
#include "internal.h"

#include <glob.h>
#include <pwd.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

const char *kai_action_name(kai_action a) {
    switch (a) {
    case KAI_ACT_NONE: return "allow";
    case KAI_ACT_WARN: return "warn";
    case KAI_ACT_REPLACE: return "replace";
    case KAI_ACT_REDACT: return "redact";
    case KAI_ACT_BLOCK: return "block";
    }
    return "allow";
}

static void record(kai_report *rep, const char *rule, kai_action a) {
    if (!rep) return;
    for (int i = 0; i < rep->nhits; i++)
        if (strcmp(rep->hits[i].rule, rule) == 0) {
            rep->hits[i].count++;
            if (a > rep->worst) rep->worst = a;
            return;
        }
    if (rep->nhits < KAI_MAX_HITS) {
        kai_strlcpy(rep->hits[rep->nhits].rule, rule,
                    sizeof rep->hits[rep->nhits].rule);
        rep->hits[rep->nhits].action = a;
        rep->hits[rep->nhits].count = 1;
        rep->nhits++;
    }
    if (a > rep->worst) rep->worst = a;
}

/* Apply one rule across the whole text, writing cleaned output to out.
 * Returns via in-place rebuild. Used iteratively so later rules see the
 * output of earlier ones. */
static char *apply_rule(const kai_rule *r, char *text, kai_report *rep, int for_log) {
    regmatch_t m;
    sb_t out;
    sb_init(&out);
    const char *s = text;
    int guard = 0;
    while (*s && guard < 100000) {
        if (regexec(&r->re, s, 1, &m, (s == text) ? 0 : REG_NOTBOL) != 0) break;
        if (m.rm_so < 0) break;
        /* copy the part before the match */
        sb_add(&out, s, (size_t)m.rm_so);
        size_t mlen = (size_t)(m.rm_eo - m.rm_so);
        if (mlen == 0) { /* avoid infinite loop on empty match */
            if (s[m.rm_eo]) sb_add(&out, s + m.rm_eo, 1);
            s += m.rm_eo + (s[m.rm_eo] ? 1 : 0);
            continue;
        }
        if (r->validate && !r->validate(s + m.rm_so, mlen)) {
            sb_add(&out, s + m.rm_so, mlen); /* not a real finding: keep the text */
            s += m.rm_eo;
            continue;
        }
        record(rep, r->name, r->action);
        /* for the log, anything a rule matched is hidden, block and warn included */
        kai_action act = for_log && r->action != KAI_ACT_REPLACE ? KAI_ACT_REDACT : r->action;
        switch (act) {
        case KAI_ACT_REDACT: {
            const char *label = r->name;
            if (strncmp(label, "secret:", 7) == 0) label += 7;
            if (strncmp(label, "term:", 5) == 0) label = "company term";
            sb_addf(&out, "[REDACTED by Kai: %s]", label);
            break;
        }
        case KAI_ACT_REPLACE:
            sb_adds(&out, r->replacement ? r->replacement : "");
            break;
        case KAI_ACT_BLOCK:
        case KAI_ACT_WARN:
        case KAI_ACT_NONE:
        default:
            /* leave the matched text in place; block is handled by caller */
            sb_add(&out, s + m.rm_so, mlen);
            break;
        }
        s += m.rm_eo;
        guard++;
    }
    sb_adds(&out, s);
    char *result = sb_take(&out);
    free(text);
    return result;
}

char *kai_scan_text(const kai_policy *p, const char *text, kai_report *rep) {
    if (rep) memset(rep, 0, sizeof *rep);
    if (!p || !text) return strdup(text ? text : "");
    if (strlen(text) > p->max_scan) {
        if (rep) rep->skipped = 1;
        return strdup(text);
    }
    char *cur = strdup(text);
    if (!cur) return NULL;
    for (int i = 0; i < p->nrules && cur; i++)
        cur = apply_rule(&p->rules[i], cur, rep, 0);
    return cur;
}

char *kai_redact_for_log(const kai_policy *p, const char *text) {
    if (!p || !text || p->builtin_secrets == KAI_ACT_NONE || strlen(text) > p->max_scan) return NULL;
    char *cur = strdup(text);
    for (int i = 0; i < p->nrules && cur; i++)
        cur = apply_rule(&p->rules[i], cur, NULL, 1);
    return cur;
}

/* ---- secret plausibility ---- */

/* A random-looking value after a key name is a secret; prose ("the secret
 * itself"), markdown ("secret detectors**") and placeholders ("<your
 * password>", "EXAMPLE_KEY") are not. Look at the value after the key and
 * separator: it must be long enough, varied enough (Shannon entropy), mix
 * character kinds, and not be a known placeholder. (Examples live in
 * tests/run_tests.c, which the self-scan skips.) */
/* A value that names where a secret lives is not the secret: an environment
 * lookup (os.environ[...], process.env.X, ENV[...], getenv(...)), a template
 * or shell variable (${X}, {{x}}, $X) or a file path ("/etc/app/key.pem",
 * "./certs/server.crt", "config/creds.json"). MCP arguments and code carry
 * these all the time; flagging them stopped work for nothing. */
static int kai_value_is_reference(const char *v, size_t n) {
    while (n && (*v == '"' || *v == '\'' || *v == '`')) { v++; n--; }
    while (n && strchr("\"'`,;", v[n - 1])) n--;
    if (!n) return 0;
    char low[256];
    size_t ln = n < sizeof low - 1 ? n : sizeof low - 1;
    for (size_t k = 0; k < ln; k++) low[k] = (char)tolower((unsigned char)v[k]);
    low[ln] = '\0';
    static const char *const REFS[] = {"os.environ", "process.env", "env[", "getenv(", "${", "{{",
                                       "os.getenv", "system.getenv", "environment.getenvironmentvariable"};
    for (size_t k = 0; k < sizeof REFS / sizeof REFS[0]; k++)
        if (strstr(low, REFS[k])) return 1;
    if (v[0] == '$' && n > 1 && (isalpha((unsigned char)v[1]) || v[1] == '_' || v[1] == '{')) return 1;
    /* a path: rooted, home- or dot-relative, or slash-separated words ending in a file extension */
    if (v[0] == '/' || !strncmp(v, "~/", 2) || !strncmp(v, "./", 2) || !strncmp(v, "../", 3)) {
        for (size_t k = 0; k < n; k++)
            if (!(isalnum((unsigned char)v[k]) || strchr("/._-~@+", v[k]))) return 0;
        return 1;
    }
    static const char *const EXTS[] = {".pem", ".key", ".crt", ".json", ".p12", ".pfx", ".cer", ".der",
                                       ".yaml", ".yml", ".toml", ".env", ".txt", ".cfg", ".conf", ".ini"};
    int has_slash = 0, pathchars = 1;
    for (size_t k = 0; k < n; k++) {
        if (v[k] == '/') has_slash = 1;
        if (!(isalnum((unsigned char)v[k]) || strchr("/._-", v[k]))) pathchars = 0;
    }
    for (size_t k = 0; k < sizeof EXTS / sizeof EXTS[0]; k++) {
        size_t el = strlen(EXTS[k]);
        if (ln > el && !strcmp(low + ln - el, EXTS[k]) && pathchars) {
            /* key.pem with a slash, or a bare file name made of plain words */
            if (has_slash) return 1;
            int words = 1;
            for (size_t m = 0; m + el < ln && words; m++) words = islower((unsigned char)low[m]) || strchr("._-", low[m]);
            if (words) return 1;
        }
    }
    return 0;
}

int kai_plausible_secret_value(const char *match, size_t len) {
    /* skip the key name, then the separator run ("= : ' \"") */
    size_t i = 0;
    while (i < len && (isalnum((unsigned char)match[i]) || match[i] == '_' || match[i] == '-')) i++;
    while (i < len && strchr("\"'= :", match[i])) i++;
    const char *v = match + i;
    size_t n = len - i;
    while (n && strchr(".,;:!?)]}*_`", v[n - 1])) n--; /* sentence / markdown punctuation */
    if (n < 8) return 0;
    if (kai_value_is_reference(v, n)) return 0;
    /* a plain lowercase word ("detectors", "itself") is prose, not a key */
    int word = 1;
    for (size_t k = 0; k < n && word; k++) word = islower((unsigned char)v[k]) || v[k] == '-';
    if (word) return 0;

    char low[128];
    size_t ln = n < sizeof low - 1 ? n : sizeof low - 1;
    for (size_t k = 0; k < ln; k++) low[k] = (char)tolower((unsigned char)v[k]);
    low[ln] = '\0';
    static const char *const PLACEHOLDERS[] = {"example", "changeme", "password", "secret", "your",
                                               "xxxx", "****", "<", ">", "${", "{{", "%s", "redacted",
                                               "dummy", "placeholder", "sample", "todo", "none", "null"};
    for (size_t k = 0; k < sizeof PLACEHOLDERS / sizeof PLACEHOLDERS[0]; k++)
        if (strstr(low, PLACEHOLDERS[k])) return 0;

    int counts[256] = {0}, lower = 0, upper = 0, digit = 0, other = 0;
    for (size_t k = 0; k < n; k++) {
        unsigned char c = (unsigned char)v[k];
        counts[c]++;
        if (islower(c)) lower = 1;
        else if (isupper(c)) upper = 1;
        else if (isdigit(c)) digit = 1;
        else other = 1;
    }
    double h = 0;
    for (int c = 0; c < 256; c++)
        if (counts[c]) {
            double pr = (double)counts[c] / (double)n;
            h -= pr * log2(pr);
        }
    int kinds = lower + upper + digit + other;
    return (h >= 3.0 && kinds >= 2) || kinds >= 3;
}

/* ---- private keys (S7) ----
 *
 * A private key is found only when real key material is present. A header, a
 * footer, a regex or a placeholder between them is not a key: detector source
 * code (constants holding a BEGIN ... PRIVATE KEY line), docs and grep commands
 * mention headers all the time. The one rule for every path (file contents,
 * reads, commands, MCP arguments, prompts) is kai_pem_private_key_present;
 * the private_key_block scan rule calls it through kai_pem_rule_validate.
 *
 * A block is a key when: a BEGIN line with a private-key label, a matching END
 * line, and between them (after optional RFC 1421 / armor headers and a blank
 * line) a body of only base64 that decodes: DER labels start with 0x30 (an
 * ASN.1 SEQUENCE; legacy encrypted PEM, which has Proc-Type/DEK-Info headers,
 * is ciphertext and is exempt from that check), OPENSSH with
 * "openssh-key-v1\0", PGP is at least 120 bytes. 2.0.1: a body under 120
 * base64 characters (every Ed25519 and X25519 key, small EC keys) counts when
 * its structure is exactly a key's: see pem_short_key. One
 * level of escaping is undone first, so a key inside a JSON or code string
 * ("\n" sequences), with CRLF endings or indented in a YAML block still counts.
 * Never commit key material to tests: they generate keys at run time. */
static const char *ci_strstr(const char *h, const char *n);
#define PEM_MIN_B64 120
#define PEM_SHORT_ENC_B64 40 /* legacy encrypted: at least two AES blocks (43 characters unpadded) */

/* "PRIVATE KEY", "<words> PRIVATE KEY" (RSA, EC, DSA, ED25519, SM2, OPENSSH,
 * ENCRYPTED, ...) or the PGP block. The body still has to be key material. */
static int pem_private_label(const char *lab, size_t L) {
    static const char PK[] = "PRIVATE KEY", PGP[] = "PGP PRIVATE KEY BLOCK";
    if (L == sizeof PGP - 1 && !strncasecmp(lab, PGP, L)) return 1;
    size_t k = sizeof PK - 1;
    if (L < k || L > 64 || strncasecmp(lab + L - k, PK, k)) return 0;
    if (L > k && lab[L - k - 1] != ' ') return 0;
    for (size_t i = 0; i < L - k; i++)
        if (!isalnum((unsigned char)lab[i]) && lab[i] != ' ' && lab[i] != '.' && lab[i] != '-') return 0;
    return 1;
}

/* A short DER private key: one SEQUENCE whose length is exactly the rest of the
 * body, starting with the version INTEGER 0 or 1 (PKCS#8, SEC1) and at least
 * 16 bytes long. A cut-off or made-up body doesn't add up. */
static int pem_short_key(const unsigned char *h, size_t nh, size_t nbytes) {
    return nh >= 5 && nbytes >= 16 && h[0] == 0x30 && h[1] < 0x80 && (size_t)h[1] + 2 == nbytes &&
           h[2] == 0x02 && h[3] == 0x01 && h[4] <= 1;
}
#define PEM_WINDOW (512 * 1024) /* the largest block looked at (a PGP block can be big) */

static int b64_value(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* Undo one level of escaping: \n, \r\n, \t, \" \' \\ \/ and ASCII \uXXXX;
 * carriage returns are dropped (CRLF files). Caller frees. */
static char *pem_unescape(const char *s, size_t n, size_t *outn) {
    char *o = malloc(n + 1);
    if (!o) return NULL;
    size_t j = 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '\\' && i + 1 < n) {
            char d = s[i + 1];
            if (d == 'n') { o[j++] = '\n'; i++; continue; }
            if (d == 'r') { i++; continue; }
            if (d == 't') { o[j++] = ' '; i++; continue; }
            if (d == '"' || d == '\'' || d == '\\' || d == '/') { o[j++] = d; i++; continue; }
            if (d == 'u' && i + 5 < n && isxdigit((unsigned char)s[i + 2]) && isxdigit((unsigned char)s[i + 3]) &&
                isxdigit((unsigned char)s[i + 4]) && isxdigit((unsigned char)s[i + 5])) {
                char hex[5] = {s[i + 2], s[i + 3], s[i + 4], s[i + 5], 0};
                unsigned long v = strtoul(hex, NULL, 16);
                if (v > 0 && v < 0x80) { o[j++] = (char)v; i += 5; continue; }
            }
        }
        if (c == '\r') continue;
        o[j++] = c;
    }
    o[j] = '\0';
    *outn = j;
    return o;
}

/* One line of t[*pos..n): trimmed of surrounding blanks (YAML indentation).
 * Advances *pos past the newline. */
static void pem_line(const char *t, size_t n, size_t *pos, const char **ls, size_t *ll) {
    size_t a = *pos, e = a;
    while (e < n && t[e] != '\n') e++;
    *pos = e < n ? e + 1 : e;
    while (a < e && (t[a] == ' ' || t[a] == '\t')) a++;
    while (e > a && (t[e - 1] == ' ' || t[e - 1] == '\t')) e--;
    *ls = t + a;
    *ll = e - a;
}

/* Is t (unescaped, starting at "-----BEGIN ") one real private-key block? */
static int pem_block_valid(const char *t, size_t n) {
    static const char BEGIN[] = "-----BEGIN ", END[] = "-----END ";
    if (n < sizeof BEGIN - 1 || strncasecmp(t, BEGIN, sizeof BEGIN - 1)) return 0;
    const char *lab = t + sizeof BEGIN - 1;
    const char *lend = NULL;
    for (const char *q = lab; q + 5 <= t + n && *q != '\n'; q++)
        if (!strncmp(q, "-----", 5)) { lend = q; break; }
    if (!lend) return 0;
    size_t L = (size_t)(lend - lab);
    if (!pem_private_label(lab, L)) return 0;
    int openssh = L == 19 && !strncasecmp(lab, "OPENSSH PRIVATE KEY", L);
    int pgp = L == 21 && !strncasecmp(lab, "PGP PRIVATE KEY BLOCK", L);

    size_t pos = (size_t)(lend - t);
    while (pos < n && t[pos] != '\n') pos++; /* rest of the BEGIN line */
    if (pos < n) pos++;

    const char *ls;
    size_t ll;
    int encrypted = 0, in_headers = -1, ended = 0;
    unsigned char head[16];
    size_t nhead = 0, nb64 = 0, npad = 0;
    unsigned acc = 0;
    int bits = 0;
    while (pos < n) {
        pem_line(t, n, &pos, &ls, &ll);
        if (in_headers == -1) { /* first line: RFC 1421 / armor headers ("Name: value")? */
            if (ll == 0) continue;
            size_t c = 0;
            while (c < ll && (isalnum((unsigned char)ls[c]) || ls[c] == '-')) c++;
            in_headers = c > 0 && c < ll && ls[c] == ':';
        }
        if (in_headers == 1) {
            if (ll == 0) { in_headers = 0; continue; }
            if (!strncasecmp(ls, "Proc-Type:", 10) || !strncasecmp(ls, "DEK-Info:", 9)) encrypted = 1;
            if (ll >= sizeof END - 1 && !strncmp(ls, END, sizeof END - 1)) return 0; /* headers, no body */
            continue;
        }
        if (ll == 0) continue;
        if (ll >= sizeof END - 1 && !strncasecmp(ls, END, sizeof END - 1)) {
            const char *el = ls + sizeof END - 1;
            size_t rest = ll - (sizeof END - 1);
            if (rest < L + 5 || strncasecmp(el, lab, L) || strncmp(el + L, "-----", 5)) return 0;
            ended = 1;
            break;
        }
        /* PGP armor checksum line "=XXXX": not part of the data */
        if (pgp && ll == 5 && ls[0] == '=') continue;
        for (size_t k = 0; k < ll; k++) {
            unsigned char c = (unsigned char)ls[k];
            if (c == '=') { npad++; continue; }
            int v = b64_value(c);
            if (v < 0 || npad) return 0; /* not base64, or data after padding */
            nb64++;
            acc = (acc << 6) | (unsigned)v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                if (nhead < sizeof head) head[nhead++] = (unsigned char)(acc >> bits);
                acc &= (1u << bits) - 1;
            }
        }
    }
    if (!ended || npad > 2 || nb64 % 4 == 1) return 0;
    size_t nbytes = nb64 * 3 / 4;
    if (nb64 < PEM_MIN_B64) {
        if (openssh || pgp) return 0;
        if (encrypted) return nb64 >= PEM_SHORT_ENC_B64 && nbytes % 8 == 0;   /* whole cipher blocks */
        return pem_short_key(head, nhead, nbytes);
    }
    if (openssh) return nhead >= 15 && !memcmp(head, "openssh-key-v1", 15); /* includes the NUL */
    if (pgp) return nbytes >= PEM_MIN_B64;
    return encrypted || (nhead && head[0] == 0x30);
}

int kai_pem_private_key_present(const char *text, size_t len) {
    if (!text) return 0;
    size_t n;
    char *t = pem_unescape(text, len, &n);
    if (!t) return 0;
    int found = 0;
    for (const char *b = t; !found && (b = ci_strstr(b, "-----BEGIN ")) != NULL; b++) {
        size_t rest = n - (size_t)(b - t);
        found = pem_block_valid(b, rest < PEM_WINDOW ? rest : PEM_WINDOW);
    }
    free(t);
    return found;
}

/* 2.0.1: what a *.pem / *.key file holds. 1 = a private key. 0 = certainly not
 * one: empty, or text with a public PEM block (a certificate, a public key, a
 * request, parameters) and no private-key header at all. -1 = can't tell
 * (binary DER, a bare token as in Rails' master.key or a WireGuard key, a
 * private-key header Kai can't read): treated like a key. */
int kai_key_file_verdict(const char *text, size_t len) {
    static const char *const PUBLIC[] = {
        "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE", "ATTRIBUTE CERTIFICATE", "CERTIFICATE REQUEST",
        "NEW CERTIFICATE REQUEST", "X509 CRL", "PUBLIC KEY", "RSA PUBLIC KEY", "EC PUBLIC KEY", "DSA PUBLIC KEY",
        "DH PARAMETERS", "X9.42 DH PARAMETERS", "EC PARAMETERS", "DSA PARAMETERS", "PKCS7", "CMS",
    };
    if (!len) return 0;
    if (!text || memchr(text, '\0', len)) return -1;
    if (kai_pem_private_key_present(text, len)) return 1;
    char *t = malloc(len + 1);
    if (!t) return -1;
    memcpy(t, text, len);
    t[len] = '\0';
    int v = -1;
    if (!ci_strstr(t, "PRIVATE KEY"))
        for (const char *b = t; v && (b = strstr(b, "-----BEGIN ")) != NULL; b++)
            for (size_t i = 0; i < sizeof PUBLIC / sizeof PUBLIC[0]; i++) {
                size_t l = strlen(PUBLIC[i]);
                if (!strncmp(b + 11, PUBLIC[i], l) && !strncmp(b + 11 + l, "-----", 5)) v = 0;
            }
    free(t);
    return v;
}

/* The private_key_block rule's validator: the regex matched a BEGIN line at
 * `match`, inside a NUL-terminated scan buffer; is that block a real key? */
int kai_pem_rule_validate(const char *match, size_t len) {
    (void)len;
    size_t n = strnlen(match, PEM_WINDOW);
    size_t un;
    char *t = pem_unescape(match, n, &un);
    if (!t) return 1; /* out of memory: keep the old, stricter answer */
    int ok = pem_block_valid(t, un);
    free(t);
    return ok;
}

/* A value given for an explicit password field is a credential however weak
 * it is (all digits included), but only when the value is a literal: a quoted
 * string, or a bare value as in a config file (a key, a colon, a literal).
 * Code is not a secret: a function call, a pointer, a struct member, a type
 * declaration or another variable ("pw = getpwuid(uid)", "password: String",
 * "pass = user.password", "pw = *p", "password = $PW") never matches.
 * Placeholders and plain words such as "required" are let through.
 * Examples: tests/regress (S12). */
static int ident_char(unsigned char c) { return isalnum(c) || c == '_'; }

int kai_plausible_password_value(const char *match, size_t len) {
    size_t i = 0;
    while (i < len && isalpha((unsigned char)match[i])) i++;
    int quoted = 0, colon = 0, equals = 0;
    while (i < len && strchr("\"'= :", match[i])) {
        if (match[i] == '"' || match[i] == '\'') quoted = 1;
        colon |= match[i] == ':'; equals |= match[i] == '=';
        i++;
    }
    /* "password: String = …": a type annotation; the value is after the '=' */
    if (colon && !equals && !quoted) {
        size_t j = i;
        while (j < len && (ident_char((unsigned char)match[j]) || strchr(".<>?!", match[j]))) j++;
        size_t t = j;
        while (t < len && match[t] == ' ') t++;
        if (j > i && t < len && match[t] == '=' && (t + 1 >= len || match[t + 1] != '=')) {
            i = t;
            while (i < len && strchr("\"'= :", match[i])) {
                if (match[i] == '"' || match[i] == '\'') quoted = 1;
                i++;
            }
        }
    }
    const char *v = match + i;
    size_t n = len - i;
    while (n && strchr(".,;:!?)]}*_`", v[n - 1])) n--;
    if (n < 6) return 0;
    if (kai_value_is_reference(v, n)) return 0;
    if (!quoted) {
        /* "==" / "=>" / ":=": a comparison or an arrow, not a value */
        if (v[0] == '=' || v[0] == '>') return 0;
        /* pointer, address, shell/template variable, a call, an index, a cast */
        if (strchr("*&$@%({[<", v[0])) return 0;
        int digit = 0, ident = isalpha((unsigned char)v[0]) || v[0] == '_';
        for (size_t k = 0; k < n; k++) {
            unsigned char c = (unsigned char)v[k];
            if (c == '(' || c == '[' || c == '{') return 0;              /* f(x), a[i] */
            if (c == '-' && k + 1 < n && v[k + 1] == '>') return 0;     /* p->pw_name */
            if (c == ':' && k + 1 < n && v[k + 1] == ':') return 0;     /* Type::member */
            if (c == '.' && k > 0 && k + 1 < n && ident_char((unsigned char)v[k - 1]) &&
                (isalpha((unsigned char)v[k + 1]) || v[k + 1] == '_'))
                return 0;                                               /* user.password */
            if (isdigit(c)) digit = 1;
            if (!ident_char(c)) ident = 0;
        }
        /* a bare name with no digit is a variable or a type ("userPassword",
         * "String", "None"); a literal password in a config file has a digit
         * or a symbol in it */
        if (ident && !digit) return 0;
    }
    char low[128];
    size_t ln = n < sizeof low - 1 ? n : sizeof low - 1;
    for (size_t k = 0; k < ln; k++) low[k] = (char)tolower((unsigned char)v[k]);
    low[ln] = '\0';
    static const char *const PLACEHOLDERS[] = {"<", ">", "${", "{{", "%s", "xxxx", "****", "....",
                                               "example", "changeme", "placeholder", "redacted", "your"};
    for (size_t k = 0; k < sizeof PLACEHOLDERS / sizeof PLACEHOLDERS[0]; k++)
        if (strstr(low, PLACEHOLDERS[k])) return 0;
    int word = 1;
    for (size_t k = 0; k < n && word; k++) word = islower((unsigned char)v[k]) || v[k] == '-';
    return !word;
}

/* A known token format that is plainly not a token: a cut-off one completed by a
 * variable ("xoxb-123$(rand)", f"sk-{x}"), one character repeated
 * ("ghp_xxxxxxxx"), or words ("sk-your-api-key-goes-here"). Test scripts and
 * docs are full of these, and stopping them stopped work for nothing. A whole
 * token followed by a variable is still a token. Reads one character past the
 * match (the text is NUL-terminated). */
int kai_plausible_token(const char *match, size_t len) {
    static const struct { const char *prefix; size_t whole; } T[] = {   /* longest prefix first */
        {"sk-ant-api03-", 90}, {"sk-ant-", 80}, {"sk-or-v1-", 60}, {"sk-proj-", 60}, {"sk-", 40},
        {"github_pat_", 80}, {"ghp_", 40}, {"gho_", 40}, {"ghu_", 40}, {"ghs_", 40}, {"ghr_", 40},
        {"glpat-", 26}, {"xox", 40}, {"sk_live_", 30}, {"sk_test_", 30}, {"rk_live_", 30}, {"rk_test_", 30},
    };
    size_t skip = 0, whole = 0;
    for (size_t i = 0; i < sizeof T / sizeof T[0] && !whole; i++) {
        size_t l = strlen(T[i].prefix);
        if (len >= l && !strncmp(match, T[i].prefix, l)) { skip = l; whole = T[i].whole; }
    }
    if (!whole) return 1;
    if (len < whole && match[len] && strchr("${<", match[len])) return 0;
    int seen[256] = {0}, kinds = 0, digit = 0, upper = 0;
    for (size_t k = skip; k < len; k++) {
        unsigned char c = (unsigned char)match[k];
        if (!seen[c]++) kinds++;
        digit |= isdigit(c) != 0; upper |= isupper(c) != 0;
    }
    return kinds >= 4 && (digit || upper);
}

/* "postgres://user:<password>@": a variable, a stock example password or a
 * database on this computer isn't a leaked password. */
int kai_plausible_db_url(const char *match, size_t len) {
    const char *end = match + len - 1;                       /* the '@' */
    const char *u = strstr(match, "://"), *pw = u ? memchr(u + 3, ':', (size_t)(end - u - 3)) : NULL;
    if (!pw++) return 1;
    size_t n = (size_t)(end - pw);
    if (n > 1 && *pw == '$') {
        size_t k = 1;
        while (k < n && ident_char((unsigned char)pw[k])) k++;
        if (k == n) return 0;                                /* $NAME, whole */
        if ((pw[1] == '{' && pw[n - 1] == '}') || (pw[1] == '(' && pw[n - 1] == ')')) return 0;
    }
    if (n > 1 && ((*pw == '{' && pw[n - 1] == '}') || (*pw == '<' && pw[n - 1] == '>') || !strncmp(pw, "%s", 2))) return 0;
    static const char *const STOCK[] = {"password", "pass", "passwd", "pwd", "pw", "secret", "changeme", "example",
                                        "user", "postgres", "mysql", "root", "admin", "xxx", "xxxx", "***", "****"};
    for (size_t i = 0; i < sizeof STOCK / sizeof STOCK[0]; i++)
        if (strlen(STOCK[i]) == n && !strncasecmp(pw, STOCK[i], n)) return 0;
    return strncmp(end + 1, "localhost", 9) != 0 && strncmp(end + 1, "127.0.0.1", 9) != 0;
}

/* Generic key=value detectors: a match is a guess, not a known secret format. */
static int generic_secret_rule(const char *rule) {
    return !strcmp(rule, "secret:password_assign") || !strcmp(rule, "secret:generic_secret_assign");
}

/* Did the scan find a high-confidence secret (a known token format, a private
 * key, or a rule the user added), not only a generic key=value guess? Prompts
 * are blocked only for these; a generic match alone warns. */
int kai_report_high_confidence(const kai_report *rep) {
    if (!rep) return 0;
    for (int i = 0; i < rep->nhits; i++)
        if (rep->hits[i].action >= KAI_ACT_REDACT && !generic_secret_rule(rep->hits[i].rule)) return 1;
    return 0;
}

int kai_report_password_guess(const kai_report *rep) {
    for (int i = 0; rep && i < rep->nhits; i++)
        if (!strcmp(rep->hits[i].rule, "secret:password_assign")) return 1;
    return 0;
}

/* ---- path matching ---- */

/* G4: macOS volumes are case-insensitive by default (APFS), so ~/.SSH/ID_RSA
 * opens ~/.ssh/id_rsa. Every protected-path comparison ignores letter case: on
 * a case-sensitive volume that over-matches (stricter), never under-matches. */
static const char *ci_strstr(const char *h, const char *n) {
    size_t nl = strlen(n);
    for (; h && *h; h++) if (strncasecmp(h, n, nl) == 0) return h;
    return NULL;
}

/* fnmatch-like, '*' matches within a path segment only (no '/'); no case. */
static int seg_match(const char *pat, const char *str) {
    while (*pat) {
        if (*pat == '*') {
            pat++;
            if (!*pat) { return strchr(str, '/') == NULL; }
            for (; *str && *str != '/'; str++)
                if (seg_match(pat, str)) return 1;
            return seg_match(pat, str);
        }
        if (*str == '\0' || tolower((unsigned char)*pat) != tolower((unsigned char)*str)) return 0;
        pat++; str++;
    }
    return *str == '\0';
}

/* Does normalized path np match protect-pattern pat?
 * - pattern with '/': match as absolute prefix (dir) or exact.
 * - bare pattern (e.g. ".env", "*.pem"): match the basename of any segment. */
static int path_matches(const char *pat, const char *np) {
    if (strchr(pat, '/')) {
        size_t pl = strlen(pat);
        if (strncasecmp(np, pat, pl) == 0 && (np[pl] == '\0' || np[pl] == '/'))
            return 1;
        /* also allow glob on the full path */
        return seg_match(pat, np);
    }
    /* bare: test every path segment's basename */
    const char *seg = np;
    while (seg) {
        const char *next = strchr(seg + 1, '/');
        const char *start = (*seg == '/') ? seg + 1 : seg;
        size_t len = next ? (size_t)(next - start) : strlen(start);
        char tmp[512];
        if (len < sizeof tmp) {
            memcpy(tmp, start, len);
            tmp[len] = '\0';
            if (seg_match(pat, tmp)) return 1;
        }
        seg = next;
    }
    return 0;
}

/* Files that switch Kai (or an agent's hooks) on and off. Always protected,
 * whatever the policy says, so a hijacked agent can't edit its way out:
 * matched by path suffix, so project-level copies are covered too. */
static const char *const AGENT_CONTROL[] = {
    "/.claude/settings.json",
    "/.claude/settings.local.json",
    "/.cursor/hooks.json",
    "/.codex/hooks.json",
    "/.codex/config.toml",
    "/.grok/config.toml",
    "/NativeMessagingHosts/io.github.sameehj.kai.json",
};

/* ---- Kai's installed files (Nov 15) ----
 * Reading or running them is fine (kai why, kai-hook --status). Deleting,
 * moving, overwriting or chmod-ing them switches Kai off, so it is
 * self-protect. A script the agent runs can still do it (documented bypass:
 * hooks see only the interpreter command); the root-owned program folder is
 * what stops a program that isn't root. */
static const struct { const char *path; int kind; } KAI_FILES[] = {   /* 0 file, 1 tree, 2 name prefix */
    {KAI_CLI_LINK, 0},
    {KAI_HOOK_LAUNCHER, 0},
    {"/Library/Application Support/Kai", 1},
    {"/Applications/Kai.app", 1},
    {"/usr/local/share/kai", 1},
    {"/var/db/receipts/" KAI_PACKAGE_ID ".", 2},
    {"/private/var/db/receipts/" KAI_PACKAGE_ID ".", 2},
};

int kai_path_is_kai_program(const char *np) {
    if (!np || np[0] != '/') return 0;
    for (size_t i = 0; i < sizeof KAI_FILES / sizeof KAI_FILES[0]; i++) {
        const char *r = KAI_FILES[i].path;
        size_t l = strlen(r);
        if (strncasecmp(np, r, l)) continue;
        if (KAI_FILES[i].kind == 2) return 1;
        if (np[l] == '\0' || (KAI_FILES[i].kind == 1 && np[l] == '/')) return 1;
        if (KAI_FILES[i].kind == 0 && np[l] == '/' && np[l + 1] == '\0') return 1;
    }
    return 0;
}

int kai_rule_is_kai_program(const char *rule) {
    return rule && !strcmp(rule, "kai_program");
}

/* A folder that holds one of Kai's files: moving or deleting it takes Kai along. */
static int holds_kai_program(const char *np) {
    size_t n = strlen(np);
    while (n > 1 && np[n - 1] == '/') n--;
    for (size_t i = 0; i < sizeof KAI_FILES / sizeof KAI_FILES[0]; i++) {
        const char *r = KAI_FILES[i].path;
        if (n == 1 && np[0] == '/') return 1;
        if (strlen(r) > n && !strncasecmp(r, np, n) && r[n] == '/') return 1;
    }
    return 0;
}

static char *resolved_variant(const char *np);

/* the absolute path a shell word names, or NULL */
static char *tamper_norm(const char *w, const char *cwd) {
    if (!w || !*w) return NULL;
    char *ex = kai_expand_home(w);
    char *n = ex ? kai_normalize_path(ex, cwd) : NULL;
    free(ex);
    return n;
}

/* 1 = names Kai's files, 2 = a folder holding them, 0 = neither (also
 * through a symlinked folder, and /private/var vs /var) */
static int tamper_class(const char *w, const char *cwd) {
    char *n = tamper_norm(w, cwd);
    if (!n) return 0;
    int c = kai_path_is_kai_program(n) ? 1 : holds_kai_program(n) ? 2 : 0;
    if (!c) {
        char *rv = resolved_variant(n);
        if (rv) {
            const char *v = strncmp(rv, "/private/", 9) == 0 && !kai_path_is_kai_program(rv) ? rv + 8 : rv;
            c = kai_path_is_kai_program(rv) || kai_path_is_kai_program(v) ? 1 : holds_kai_program(v) ? 2 : 0;
            free(rv);
        }
    }
    free(n);
    return c;
}

typedef struct { const char *cwd; int hit; char cwdbuf[PATH_MAX]; } tamper_t;

static int has_flag_letter(char **argv, int argc, int from, const char *letters, const char *longf) {
    for (int k = from; k < argc; k++) {
        const char *a = argv[k];
        if (longf && !strcmp(a, longf)) return 1;
        if (a[0] == '-' && a[1] && a[1] != '-')
            for (const char *c = a + 1; *c; c++) if (strchr(letters, *c)) return 1;
    }
    return 0;
}

static void check_tamper(char **argv, int argc, void *ud) {
    tamper_t *t = ud;
    int i = kai_shell_command_start(argv, argc);
    if (t->hit || i >= argc) return;
    const char *b = strrchr(argv[i], '/') ? strrchr(argv[i], '/') + 1 : argv[i];
    if (!strcmp(b, "cd") || !strcmp(b, "pushd")) {   /* later relative paths resolve against it */
        char *n = tamper_norm(i + 1 < argc ? argv[i + 1] : "~", t->cwd);
        if (n) { kai_strlcpy(t->cwdbuf, n, sizeof t->cwdbuf); t->cwd = t->cwdbuf; free(n); }
        return;
    }
    /* operands: words after the command that aren't options */
    int ops[256], no = 0;
    for (int k = i + 1; k < argc && no < 256; k++) {
        if (argv[k][0] == '-' && argv[k][1]) continue;
        ops[no++] = k;
    }
    if (!strcmp(b, "pkgutil")) {
        int forget = 0, ours = 0;
        for (int k = i + 1; k < argc; k++) {
            if (!strcmp(argv[k], "--forget") || !strcmp(argv[k], "--unlink")) forget = 1;
            if (strstr(argv[k], "io.github.sameehj.kai")) ours = 1;
        }
        t->hit = forget && ours;
        return;
    }
    int del = !strcmp(b, "rm") || !strcmp(b, "unlink") || !strcmp(b, "rmdir") || !strcmp(b, "srm") ||
              !strcmp(b, "shred") || !strcmp(b, "trash") || !strcmp(b, "mv");
    int attr = !strcmp(b, "chmod") || !strcmp(b, "chown") || !strcmp(b, "chgrp") || !strcmp(b, "chflags") ||
               !strcmp(b, "xattr") || !strcmp(b, "setfacl");
    int write = !strcmp(b, "tee") || !strcmp(b, "truncate") ||
                ((!strcmp(b, "sed") || !strcmp(b, "gsed") || !strcmp(b, "perl")) &&
                 has_flag_letter(argv, argc, i + 1, "i", "--in-place"));
    int copy = !strcmp(b, "cp") || !strcmp(b, "ln") || !strcmp(b, "install") || !strcmp(b, "ditto") ||
               !strcmp(b, "rsync") || !strcmp(b, "scp") || !strcmp(b, "gcp") || !strcmp(b, "rename");
    if (del || attr || write) {
        int rec = del || has_flag_letter(argv, argc, i + 1, "R", "--recursive");
        for (int o = 0; o < no && !t->hit; o++) {
            int c = tamper_class(argv[ops[o]], t->cwd);
            if (c == 1 || (c == 2 && rec)) t->hit = 1;
        }
        return;
    }
    if (copy && no >= 1) {   /* the destination: the last operand, or a file inside it */
        const char *dst = argv[ops[no - 1]];
        int c = tamper_class(dst, t->cwd);
        if (c == 1) { t->hit = 1; return; }
        if (c == 2 && !strcmp(b, "rename")) { t->hit = 1; return; }
        if (c == 2)
            for (int o = 0; o + 1 < no && !t->hit; o++) {
                const char *src = argv[ops[o]];
                const char *bn = strrchr(src, '/') ? strrchr(src, '/') + 1 : src;
                char cand[PATH_MAX];
                snprintf(cand, sizeof cand, "%s/%s", dst, bn);
                if (tamper_class(cand, t->cwd) == 1) t->hit = 1;
            }
        return;
    }
    if (!strcmp(b, "dd")) {
        for (int k = i + 1; k < argc && !t->hit; k++)
            if (!strncmp(argv[k], "of=", 3) && tamper_class(argv[k] + 3, t->cwd) == 1) t->hit = 1;
        return;
    }
    if (!strcmp(b, "find")) {   /* find <Kai's folder> ... -delete / -exec rm|mv|chmod ... */
        int act = 0;
        for (int k = i + 1; k < argc; k++) {
            if (!strcmp(argv[k], "-delete")) act = 1;
            if ((!strcmp(argv[k], "-exec") || !strcmp(argv[k], "-execdir") || !strcmp(argv[k], "-ok")) && k + 1 < argc) {
                const char *x = strrchr(argv[k + 1], '/') ? strrchr(argv[k + 1], '/') + 1 : argv[k + 1];
                if (!strcmp(x, "rm") || !strcmp(x, "mv") || !strcmp(x, "chmod") || !strcmp(x, "chown") ||
                    !strcmp(x, "unlink") || !strcmp(x, "chflags")) act = 1;
            }
        }
        for (int k = i + 1; act && k < argc && argv[k][0] != '-' && !t->hit; k++)
            if (tamper_class(argv[k], t->cwd)) t->hit = 1;
    }
}

/* `> path` / `>> path` / `>| path` anywhere in the command text */
static int redirect_tampers(const char *cmd, const char *cwd) {
    for (const char *s = strchr(cmd, '>'); s; s = strchr(s + 1, '>')) {
        const char *p = s + 1;
        while (*p == '>' || *p == '|' || *p == '&') p++;
        while (*p == ' ' || *p == '\t') p++;
        char w[PATH_MAX];
        size_t n = 0;
        char q = 0;
        if (*p == '"' || *p == '\'') q = *p++;
        while (*p && n + 1 < sizeof w && (q ? *p != q : !strchr(" \t\n;&|<>()", *p))) {
            if (!q && *p == '\\' && p[1]) p++;
            w[n++] = *p++;
        }
        w[n] = '\0';
        if (n && tamper_class(w, cwd) == 1) return 1;
    }
    return 0;
}

int kai_command_tampers_kai(const char *cmd, const char *cwd) {
    if (!cmd || !*cmd) return 0;
    if (redirect_tampers(cmd, cwd)) return 1;
    tamper_t t = {cwd, 0, ""};
    kai_shell_walk(cmd, check_tamper, NULL, &t);
    return t.hit;
}

static int agent_control_path(const char *np, char *why, size_t whylen) {
    size_t n = strlen(np);
    if (kai_path_is_kai_program(np)) {
        if (why) kai_strlcpy(why, "kai_program", whylen);
        return 1;
    }
    for (size_t i = 0; i < sizeof AGENT_CONTROL / sizeof AGENT_CONTROL[0]; i++) {
        size_t l = strlen(AGENT_CONTROL[i]);
        if (n >= l && strcasecmp(np + n - l, AGENT_CONTROL[i]) == 0) {
            if (why) kai_strlcpy(why, AGENT_CONTROL[i] + 1, whylen);
            return 1;
        }
    }
    /* 2.0.1: Grok Build reads every file in its hooks folder */
    if (ci_strstr(np, "/.grok/hooks/") || (n >= 12 && !strcasecmp(np + n - 12, "/.grok/hooks"))) {
        if (why) kai_strlcpy(why, ".grok/hooks.json", whylen);
        return 1;
    }
    /* Kai's own home (policy, audit log) and a custom
     * CODEX_HOME's hooks */
    const char *roots[] = {kai_home(), getenv("CODEX_HOME")};
    for (size_t i = 0; i < sizeof roots / sizeof roots[0]; i++) {
        if (!roots[i] || !*roots[i]) continue;
        char *r = kai_normalize_path(roots[i], NULL);
        size_t rl = r ? strlen(r) : 0;
        int hit = r && strncasecmp(np, r, rl) == 0 && (np[rl] == '\0' || np[rl] == '/') &&
                  (i == 0 || ci_strstr(np + rl, "hooks.json") || ci_strstr(np + rl, "config.toml"));
        if (hit && why) kai_strlcpy(why, i == 0 ? "~/.kai" : np, whylen);
        free(r);
        if (hit) return 1;
    }
    return 0;
}

/* The trust store: files that decide which certificate authorities (and thus
 * which websites) this Mac trusts. Agents legitimately READ CA bundles to do
 * TLS, so reads are allowed; WRITES change the machine's trust and are blocked
 * but override-tier (a user grant can let a specific write through). Matched by
 * location, not by the blunt `*.pem` secret rule, so it is classified here and
 * not as a generic secret. */
static int trust_store_path(const char *np, char *why, size_t whylen) {
    const char *base = strrchr(np, '/');
    base = base ? base + 1 : np;
    int hit = 0;
    if (ci_strstr(np, "/ca-certificates/"))                    /* Homebrew bundle dir */
        hit = 1;
    else if (strncasecmp(np, "/etc/ssl/", 9) == 0 ||
             strncasecmp(np, "/private/etc/ssl/", 17) == 0)      /* system OpenSSL */
        hit = 1;
    else if (ci_strstr(np, "/etc/openssl") && !strcasecmp(base, "cert.pem")) /* brew openssl */
        hit = 1;
    else if (!strcasecmp(base, "cacert.pem"))                    /* certifi bundle, anywhere */
        hit = 1;
    else if (ci_strstr(np, "/Keychains/") && ci_strstr(base, "TrustSettings")) /* keychain trust */
        hit = 1;
    if (hit && why) kai_strlcpy(why, "trust-store", whylen);
    return hit;
}

/* cacert.pem outside every folder this Mac itself trusts. */
static int trust_store_by_name_only(const char *np) {
    const char *base = strrchr(np, '/');
    return base && !strcasecmp(base + 1, "cacert.pem") && !ci_strstr(np, "/ca-certificates/") &&
           !ci_strstr(np, "/etc/ssl/") && !ci_strstr(np, "/etc/openssl") && !ci_strstr(np, "/Keychains/");
}

int kai_rule_is_trust_store(const char *rule) {
    return rule && !strcmp(rule, "trust-store");
}

/* Login persistence: launchd agent/daemon folders. A plist written there runs a
 * program automatically at login, outliving the agent's session. Agents may
 * READ them; a WRITE is Ask-level (a decision card). */
static int persistence_path(const char *np, char *why, size_t whylen) {
    static const char *const SYS[] = {"/Library/LaunchAgents", "/Library/LaunchDaemons"};
    int hit = 0;
    for (size_t i = 0; !hit && i < sizeof SYS / sizeof SYS[0]; i++) {
        size_t l = strlen(SYS[i]);
        hit = !strncasecmp(np, SYS[i], l) && (np[l] == '\0' || np[l] == '/');
    }
    if (!hit) {
        char *u = kai_normalize_path("~/Library/LaunchAgents", NULL);
        size_t l = u ? strlen(u) : 0;
        hit = u && !strncasecmp(np, u, l) && (np[l] == '\0' || np[l] == '/');
        free(u);
    }
    if (hit && why) kai_strlcpy(why, "persistence", whylen);
    return hit;
}

int kai_rule_is_persistence(const char *rule) {
    return rule && !strcmp(rule, "persistence");
}

/* Is `name` an agent product the walls recognize? True when the policy (which
 * always carries the built-in agent rules) has an agent rule for it, so both
 * walls, which classify via these same rules, would attribute its processes. */
int kai_agent_wall_recognized(const kai_policy *p, const char *name) {
    if (!p || !name || !*name) return 0;
    for (int i = 0; i < p->nagents; i++)
        if (strcmp(p->agents[i].name, name) == 0) return 1;
    return 0;
}

/* Is this matched rule Kai's own home (~/.kai / self-protect)? That tree holds
 * the policy, audit log and approval key, so agent reads stay blocked. */
int kai_rule_is_kai_home(const char *rule) {
    return rule && (!strcmp(rule, "kai_self_protect") || !strcmp(rule, "~/.kai"));
}

/* Does a matched protect-rule pattern name a private key or cloud credential?
 * These are break-glass: reading one is high-consequence, so an override needs
 * authentication. Matched on the rule text (the protect pattern), case-folded. */
static int rule_is_secret_class(const char *rule) {
    if (!rule) return 0;
    static const char *const marks[] = {
        ".ssh", "id_rsa", "id_ed25519", "id_ecdsa", ".pem", ".key", ".p12",
        ".pfx", "secring", "credentials", ".aws", "/.gnupg", "private",
    };
    char low[256]; size_t i = 0;
    for (; rule[i] && i < sizeof low - 1; i++)
        low[i] = (char)tolower((unsigned char)rule[i]);
    low[i] = '\0';
    for (size_t k = 0; k < sizeof marks / sizeof marks[0]; k++)
        if (strstr(low, marks[k])) return 1;
    return 0;
}

/* A protect rule that matches by NAME only (*.key, *.pem, .env, id_rsa, …), as
 * opposed to a folder/path rule (~/.ssh, ~/.aws, ~/.kai, which contain a slash).
 * A name rule protects an EXISTING secret wherever it sits, but CREATING a
 * brand-new file with such a name - outside a protected folder - is not reading
 * a secret, so it can be allowed and logged. */
int kai_rule_is_name_pattern(const char *rule) {
    if (!rule || !*rule) return 0;
    if (strchr(rule, '/')) return 0;            /* a path/folder rule */
    if (kai_rule_is_builtin(rule) || kai_rule_is_kai_home(rule)) return 0;
    /* location classes (no slash in their name, but not name rules): a NEW file
     * there is still a protected write - a new CA bundle, a new login item. */
    if (kai_rule_is_trust_store(rule) || kai_rule_is_persistence(rule)) return 0;
    return 1;
}

/* Public, non-secret files inside a .ssh dir: known_hosts(.old), config, and
 * *.pub. These hold host fingerprints, options and PUBLIC keys - never a private
 * key - so an agent may READ them (ssh needs known_hosts/config to verify a host
 * and git-over-ssh then authenticates through ssh-agent, never opening the
 * private key). Private keys (id_*, no .pub) are not matched here and stay
 * protected. Writes are decided separately. */
int kai_ssh_public_file(const char *path) {
    if (!path || !strstr(path, "/.ssh/")) return 0;
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    if (!strcmp(b, "known_hosts") || !strcmp(b, "known_hosts.old") || !strcmp(b, "config"))
        return 1;
    size_t n = strlen(b);
    if (n >= 4 && !strcmp(b + n - 4, ".pub")) return 1;
    return 0;
}

/* Each agent's own working state: where it keeps its settings, caches,
 * transcripts and daemon files. An agent must always be able to use these. */
static const struct { const char *agent, *root; } AGENT_STATE[] = {
    {"claude", "~/.claude"},
    {"claude", "~/.claude.json"},
    {"codex", "~/.codex"},
    {"cursor", "~/.cursor"},
    {"cursor", "~/Library/Application Support/Cursor"},
    {"gemini", "~/.gemini"},
    {"grok", "~/.grok"},
};

static int under_root(const char *np, const char *root) {
    char *r = kai_normalize_path(root, NULL);
    size_t rl = r ? strlen(r) : 0;
    int hit = r && strncmp(np, r, rl) == 0 && (np[rl] == '\0' || np[rl] == '/');
    free(r);
    return hit;
}

/* Fix 1: a CODEX_HOME that resolves to $HOME, a parent of $HOME, or / would
 * make the whole home (every project's .env and keys) "Codex state", so it is
 * ignored for the exemption. */
static int codex_home_too_wide(const char *ch) {
    char *c = kai_normalize_path(ch, NULL);
    char *h = kai_normalize_path("~", NULL);
    int wide = 1;                                   /* unresolvable: refuse */
    if (c && h) {
        size_t cl = strlen(c);
        wide = !strcmp(c, "/") ||
               (strncmp(h, c, cl) == 0 && (h[cl] == '\0' || h[cl] == '/'));
    }
    free(c); free(h);
    return wide;
}

int kai_agent_own_state(const char *agent, const char *path, const char *cwd) {
    if (!agent || !*agent || !path) return 0;
    char *np = kai_normalize_path(path, cwd);
    if (!np) return 0;
    int hit = 0;
    for (size_t i = 0; !hit && i < sizeof AGENT_STATE / sizeof AGENT_STATE[0]; i++)
        hit = !strcmp(AGENT_STATE[i].agent, agent) && under_root(np, AGENT_STATE[i].root);
    const char *ch = getenv("CODEX_HOME");
    if (!hit && !strcmp(agent, "codex") && ch && *ch && !codex_home_too_wide(ch)) hit = under_root(np, ch);
    free(np);
    return hit;
}

/* Phase A item 1: a blanket NAME rule (*.key, *.pem, .env, …) was written for
 * the user's secrets, not an agent's internals, so it does not apply inside
 * the requesting agent's own state directory (Claude Code's
 * ~/.claude/daemon/control.key). Folder rules the user wrote, the built-in
 * control paths (hook settings stay write-protected) and ~/.kai are untouched,
 * and another agent reading the same file is still denied. */
int kai_own_state_exempt(const kai_policy *p, const char *agent, const char *path,
                         const char *cwd, const char *rule) {
    if (!kai_rule_is_name_pattern(rule) || !kai_agent_own_state(agent, path, cwd)) return 0;
    /* Fix 2: only when EVERY protect rule matching the path is a name pattern.
     * A rule naming this specific file or folder ("protect ~/.claude/private.key")
     * is the user's deliberate choice and still protects it. */
    if (!p) return 1;
    char *np = kai_normalize_path(path, cwd);
    if (!np) return 0;
    int ok = 1;
    for (int i = 0; ok && i < p->nprotect; i++)
        if (path_matches(p->protect[i], np) && !kai_rule_is_name_pattern(p->protect[i])) ok = 0;
    free(np);
    return ok;
}

/* ---- 2.0.1: judge a *.pem / *.key file by what it holds ----
 * The name rules exist for private keys, but most files with these names are
 * certificates. */
static int key_name_rule(const char *rule) {
    return rule && (!strcasecmp(rule, "*.pem") || !strcasecmp(rule, "*.key"));
}

static int path_protected_norm(const kai_policy *p, char *np, char *why, size_t whylen);
static char *resolved_variant(const char *np);

/* Is np protected by nothing but those two name rules? A folder rule, a rule
 * naming this file and Kai's built-in paths keep protecting it. */
static int only_key_name_rules(const kai_policy *p, const char *np) {
    char why[256] = "";
    char *dup = strdup(np);
    if (!dup) return 0;
    if (path_protected_norm(p, dup, why, sizeof why) && !key_name_rule(why)) return 0;
    for (int i = 0; i < p->nprotect; i++)
        if (path_matches(p->protect[i], np) && !key_name_rule(p->protect[i])) return 0;
    return 1;
}

/* The same for the path as written and as it resolves (symlinks). */
static int only_key_name_rules_resolved(const kai_policy *p, const char *np) {
    char *rv = resolved_variant(np);
    int ok = only_key_name_rules(p, np) && (!rv || only_key_name_rules(p, rv));
    if (ok && rv && !strncmp(rv, "/private/", 9)) ok = only_key_name_rules(p, rv + 8);
    free(rv);
    return ok;
}

#define KEY_FILE_MAX (1024 * 1024) /* a bigger file isn't read: it stays protected */

int kai_key_name_cleared(const kai_policy *p, const char *path, const char *cwd, const char *rule) {
    if (!p || !path || !key_name_rule(rule)) return 0;
    char *np = kai_normalize_path(path, cwd);
    if (!np) return 0;
    int ok = 0;
    int fd = only_key_name_rules_resolved(p, np) ? open(np, O_RDONLY | O_NONBLOCK | O_CLOEXEC) : -1;
    free(np);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0 && st.st_size <= KEY_FILE_MAX) {
        size_t cap = (size_t)st.st_size + 1, n = 0;   /* one more: a file that grows isn't fully read */
        char *b = malloc(cap);
        ssize_t r = b ? 1 : -1;
        while (b && n < cap && (r = read(fd, b + n, cap - n)) > 0) n += (size_t)r;
        ok = b && r == 0 && n < cap && kai_key_file_verdict(b, n) == 0;
        free(b);
    }
    close(fd);
    return ok;
}

int kai_new_key_file(const kai_policy *p, const char *path, const char *cwd) {
    if (!p || !path) return 0;
    char why[256];
    if (!kai_path_protected(p, path, cwd, why, sizeof why)) return 0;
    char *np = kai_normalize_path(path, cwd);
    if (!np) return 0;
    struct stat st;
    int fresh = lstat(np, &st) != 0 && errno == ENOENT;
    int ok = 0;
    if (fresh && key_name_rule(why)) ok = only_key_name_rules_resolved(p, np);
    else if (fresh && kai_rule_is_trust_store(why)) {
        /* certifi's cacert.pem in a new venv: no program trusts it yet. The
         * Mac's own trust folders stay protected, new files included. */
        char *rv = resolved_variant(np);
        ok = trust_store_by_name_only(np) && (!rv || trust_store_by_name_only(rv));
        for (int i = 0; ok && i < p->nprotect; i++)
            if (!key_name_rule(p->protect[i]) &&
                (path_matches(p->protect[i], np) || (rv && path_matches(p->protect[i], rv)))) ok = 0;
        free(rv);
    }
    free(np);
    return ok;
}

/* .p12, .pfx, .jks, .keystore: key files by the Files check's own list; the
 * policy has no rule for them. */
int kai_is_keystore_name(const char *path) {
    const char *d = path ? strrchr(path, '.') : NULL;
    return d && (!strcasecmp(d, ".p12") || !strcasecmp(d, ".pfx") || !strcasecmp(d, ".jks") || !strcasecmp(d, ".keystore"));
}

int kai_key_names_only(const kai_policy *p, const char *path, const char *cwd) {
    char why[256];
    if (!p || !path || !kai_path_protected(p, path, cwd, why, sizeof why) || !key_name_rule(why)) return 0;
    char *np = kai_normalize_path(path, cwd);
    int ok = np && only_key_name_rules_resolved(p, np);
    free(np);
    return ok;
}

int kai_temp_key_file(const kai_policy *p, const char *path, const char *cwd) {
    static const char *const TEMP[] = {"/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/"};
    char *np = path ? kai_normalize_path(path, cwd) : NULL;
    char *rv = np ? resolved_variant(np) : NULL;     /* a link out of the folder doesn't count */
    int in = 0, rin = !rv;
    for (size_t i = 0; np && i < sizeof TEMP / sizeof TEMP[0]; i++) {
        size_t l = strlen(TEMP[i]);
        in |= !strncmp(np, TEMP[i], l);
        rin |= rv && !strncmp(rv, TEMP[i], l);
    }
    free(np);
    free(rv);
    return in && rin && kai_key_names_only(p, path, cwd);
}

#define FILES_JUDGES_KEYS 56   /* the first Files extension that decides keys by proof */

/* The running Files check guards this person's files (not a test's HOME). */
static int files_judges_keys(void) {
    const char *home = getenv("HOME");
    struct passwd *pw = getpwuid(getuid());
    return home && pw && pw->pw_dir && !strcmp(home, pw->pw_dir) &&
           kai_wall_observed_level("storage") == 2 && kai_wall_running_build("storage") >= FILES_JUDGES_KEYS;
}

int kai_key_left_open(const kai_policy *p, const char *path, const char *cwd) {
    if (!kai_key_names_only(p, path, cwd)) return 0;
    if (files_judges_keys()) return 1;
    /* Without it: what the owner approved. The hook can't read the approval
     * key, so by location: agents can't write there. */
    char *np = kai_normalize_path(path, cwd), real[PATH_MAX], id[41] = "";
    int ok = 0;
    if (np && realpath(np, real)) {
        size_t n = 0;
        struct stat st;
        char *b = stat(real, &st) == 0 && S_ISREG(st.st_mode) && st.st_size <= KEY_FILE_MAX
                      ? kai_read_file(real, KEY_FILE_MAX, &n) : NULL;
        if (b && n == (size_t)st.st_size) kai_git_blob_id(b, n, id);
        free(b);
        if (id[0]) {
            char dir[PATH_MAX];
            kai_project_keys *pk = NULL;
            snprintf(dir, sizeof dir, "%s/project-keys", kai_home());
            int np2 = kai_project_keys_load(dir, NULL, 0, &pk);
            ok = kai_project_keys_has(pk, np2, real, id);
            kai_project_keys_free(pk, np2);
        }
        if (!ok && id[0]) {
            char dir[PATH_MAX];
            kai_public_keys k;
            snprintf(dir, sizeof dir, "%s/public-keys", kai_home());
            kai_public_keys_load(dir, NULL, 0, &k);
            ok = kai_public_keys_has(&k, id);
            kai_public_keys_free(&k);
        }
    }
    free(np);
    return ok;
}

int kai_path_protected_as(const kai_policy *p, const char *agent, const char *path,
                          const char *cwd, char *why, size_t whylen) {
    char scratch[256];
    if (!why || !whylen) { why = scratch; whylen = sizeof scratch; }
    if (!kai_path_protected(p, path, cwd, why, whylen)) return 0;
    if (kai_own_state_exempt(p, agent, path, cwd, why) || kai_key_name_cleared(p, path, cwd, why)) {
        why[0] = '\0';
        return 0;
    }
    return 1;
}

/* preview.5: may the safety valve turn this rule's stop into a record? Only
 * trust settings and login items: a file the user or Kai's policy names may
 * hold a secret, so it stays blocked. */
int kai_valve_may_soften_rule(const char *rule) {
    return kai_rule_is_trust_store(rule) || kai_rule_is_persistence(rule);
}

kai_override_tier_t kai_override_tier(const char *rule) {
    if (kai_rule_is_kai_home(rule) || kai_rule_is_builtin(rule)) return KAI_TIER_NEVER;
    if (rule_is_secret_class(rule)) return KAI_TIER_BREAKGLASS;  /* keys / credentials */
    if (kai_rule_is_trust_store(rule)) return KAI_TIER_OVERRIDE;
    return KAI_TIER_CONFIRM;   /* other protected paths and blocked hosts */
}

const char *kai_rule_explanation(const char *rule) {
    if (kai_rule_is_trust_store(rule)) return "changes which websites this Mac trusts";
    if (kai_rule_is_persistence(rule)) return "makes a program start automatically when you log in";
    /* never tier: the "Always protected" card's one-line reason */
    if (kai_rule_is_kai_home(rule)) return "holds Kai's own settings and keys, so no agent may touch it";
    if (kai_rule_is_kai_program(rule)) return "is Kai's own program, so agents may run it but not remove or change it";
    if (kai_rule_is_builtin(rule)) return "switches Kai's checks for this agent on and off, so agents may not change it";
    return NULL;
}

/* A builtin control path whose READS are safe to allow an agent: its own hook
 * config (.claude/settings.json, .cursor/hooks.json, codex hooks/config, the
 * native host manifest) -- an agent must read these to start, Kai's hooks live
 * there,
 * so blocking the read is self-defeating. WRITES to them are still blocked by
 * the caller (anti-tamper). Kai's own home is excluded (reads stay blocked). */
int kai_control_read_allowed(const char *rule) {
    if (kai_rule_is_trust_store(rule)) return 1;   /* CA bundles: reads needed for TLS */
    if (kai_rule_is_persistence(rule)) return 1;    /* login items: reading is harmless */
    return kai_rule_is_builtin(rule) && !kai_rule_is_kai_home(rule);
}

int kai_rule_is_builtin(const char *rule) {
    if (!rule || !*rule) return 0;
    if (!strcmp(rule, "kai_self_protect") || !strcmp(rule, "~/.kai") || !strcmp(rule, "kai_program")) return 1;
    size_t n = strlen(rule);
    for (size_t i = 0; i < sizeof AGENT_CONTROL / sizeof AGENT_CONTROL[0]; i++) {
        const char *c = AGENT_CONTROL[i] + 1; /* the name agent_control_path reports */
        size_t l = strlen(c);
        if (n >= l && strcmp(rule + n - l, c) == 0) return 1;
    }
    /* a custom CODEX_HOME's hook files are reported by full path */
    return (n >= 10 && !strcmp(rule + n - 10, "hooks.json")) ||
           (n >= 11 && !strcmp(rule + n - 11, "config.toml"));
}

/* G4 / S3: the same file reached through a symlinked folder ("~/link/x" where
 * ~/link -> ~/.claude) must get the same decision. The deepest existing prefix
 * is resolved (the file itself may not exist yet: a Write creates it) and the
 * rest appended. NULL when nothing resolves differently. */
static char *resolved_variant(const char *np) {
    char buf[PATH_MAX];
    size_t n = strlen(np);
    if (n >= sizeof buf) return NULL;
    memcpy(buf, np, n + 1);
    char real[PATH_MAX];
    for (;;) {
        if (realpath(buf, real)) break;
        char *slash = strrchr(buf, '/');
        if (!slash || slash == buf) return NULL;
        *slash = '\0';
    }
    size_t kept = strlen(buf);
    sb_t out;
    sb_init(&out);
    sb_adds(&out, real);
    sb_adds(&out, np + kept);
    char *r = sb_take(&out);
    if (r && strcmp(r, np) == 0) { free(r); return NULL; }
    return r;
}

static int path_protected_norm(const kai_policy *p, char *np, char *why, size_t whylen);

int kai_path_protected(const kai_policy *p, const char *path, const char *cwd,
                       char *why, size_t whylen) {
    if (why && whylen) why[0] = '\0';
    if (!p || !path) return 0;
    char *np = kai_normalize_path(path, cwd);
    if (!np) return 0;
    char *rv = resolved_variant(np);
    if (path_protected_norm(p, np, why, whylen)) { free(rv); return 1; }
    if (!rv) return 0;
    /* A protected root written from $HOME may itself sit behind a symlink
     * (/var -> /private/var): try the resolved path with and without it. */
    int hit = 0;
    if (strncmp(rv, "/private/", 9) == 0) {
        char *bare = strdup(rv + 8);
        hit = bare && path_protected_norm(p, bare, why, whylen);
    }
    if (!hit) hit = path_protected_norm(p, rv, why, whylen);
    else free(rv);
    return hit;
}

/* The same check for a path the kernel has already resolved: an existing file
 * or folder (never a symlink) as Endpoint Security names it. There is nothing
 * left to resolve, so no realpath. */
int kai_path_protected_resolved(const kai_policy *p, const char *path, char *why, size_t whylen) {
    if (why && whylen) why[0] = '\0';
    if (!p || !path) return 0;
    if (path[0] != '/' || !strncmp(path, "/System/Volumes/", 16))   /* not a plain resolved name */
        return kai_path_protected(p, path, NULL, why, whylen);
    char *np = kai_normalize_path(path, NULL);
    return np ? path_protected_norm(p, np, why, whylen) : 0;
}

/* Takes ownership of np. */
static int path_protected_norm(const kai_policy *p, char *np, char *why, size_t whylen) {
    if (agent_control_path(np, why, whylen)) { free(np); return 1; }
    /* The trust store is classified before `allow`/`protect` so CA bundles get
     * read-allow + override-tier writes, not a blunt allow or a secret block. */
    if (trust_store_path(np, why, whylen)) { free(np); return 1; }
    if (persistence_path(np, why, whylen)) { free(np); return 1; }
    /* allow entries are matched the same way as protect entries (absolute
     * prefix, glob, or basename-of-any-segment). We deliberately do NOT
     * re-normalize each entry against the cwd per call: that made a relative
     * entry invoke getcwd() on every authorization — ~90us on a networked /
     * VM-shared filesystem — for no coverage gain, since path_matches already
     * handles exact and prefix matches. (protect never supported cwd-relative
     * entries either, so this keeps allow and protect symmetric.) */
    for (int i = 0; i < p->nallow; i++) {
        if (path_matches(p->allow[i], np)) { free(np); return 0; }
    }
    for (int i = 0; i < p->nprotect; i++) {
        if (path_matches(p->protect[i], np)) {
            if (why) kai_strlcpy(why, p->protect[i], whylen);
            free(np);
            return 1;
        }
    }
    free(np);
    return 0;
}

/* crude shell tokenizer: split on whitespace, strip simple quotes */
/* ---- protected paths in shell commands ---- */

typedef struct {
    const kai_policy *p;
    const char *cwd;
    char *why;
    size_t whylen;
    int hit;
    kai_skip_fn skip;
    void *skip_ud;
    const char *agent;          /* the requesting agent: its own state is exempt */
    char cwdbuf[4096];          /* G14: the folder after a `cd` earlier in the command */
    int reader;                 /* S9: this simple command only prints files */
    int writes;                 /* S9: the whole command line redirects or tees somewhere */
} path_scan_t;

/* S9 (0.3.0-preview.1): the public files in ~/.ssh (known_hosts, config and
 * *.pub) hold no secret; ssh and git print them all the time. Reading one
 * with a command that only prints (cat, head, grep, ...) in a command line
 * that writes nowhere (no '>' and no tee) is not stopped. Every write stays
 * protected, and so does every other file in the folder. */
static int public_ssh_file(const char *path, const char *cwd) {
    char *np = kai_normalize_path(path, cwd);
    if (!np) return 0;
    char *home = kai_expand_home("~/.ssh/");
    int in = home && strncasecmp(np, home, strlen(home)) == 0 && !strchr(np + strlen(home), '/');
    const char *b = in ? np + strlen(home) : "";
    size_t l = strlen(b);
    int pub = in && (!strcasecmp(b, "known_hosts") || !strcasecmp(b, "known_hosts.old") || !strcasecmp(b, "config") ||
                     (l > 4 && !strcasecmp(b + l - 4, ".pub")));
    free(home);
    free(np);
    return pub;
}

/* A protected path was found: it counts unless the user exempted its rule. */
static int path_hit(path_scan_t *ps, const char *path) {
    if (!kai_path_protected_as(ps->p, ps->agent, path, ps->cwd, ps->why, ps->whylen)) return 0;
    if (kai_rule_is_kai_program(ps->why)) return 0;   /* judged by kai_command_tampers_kai */
    if (ps->reader && !ps->writes && public_ssh_file(path, ps->cwd)) return 0;
    if (key_name_rule(ps->why) && kai_key_left_open(ps->p, path, ps->cwd)) return 0;
    return !(ps->skip && ps->skip(ps->why, ps->skip_ud));
}

/* ".pem" alone names a kind of file, as in endswith(".pem"), not a file. */
static int ext_only(const path_scan_t *ps, const char *w) {
    return w[0] == '.' && !strchr(w, '/') && !strchr(w + 1, '.') && key_name_rule(ps->why);
}

static int path_char(char c) {
    return isalnum((unsigned char)c) || strchr("._/~+@%-", c);
}

/* 2.0.1: "certs/" and a pattern: the word names files, so judge the files. 1 when it
 * matches at least one and every one of them may be read; then the word itself
 * isn't a protected path. Only where nothing but *.pem / *.key would stop it. */
static int glob_all_allowed(path_scan_t *ps, const char *w) {
    enum { MATCHES_MAX = 4096 };
    if (!strpbrk(w, "*?[") || !kai_key_names_only(ps->p, w, ps->cwd)) return 0;
    for (const char *c = w; *c; c++) if (!path_char(*c) && !strchr("*?[]!^", *c)) return 0;
    char *exp = kai_expand_home(w), full[4400];
    if (!exp) return 0;
    int n = exp[0] == '/' ? snprintf(full, sizeof full, "%s", exp)
                          : snprintf(full, sizeof full, "%s/%s", ps->cwd ? ps->cwd : "", exp);
    free(exp);
    if (n <= 0 || (size_t)n >= sizeof full || full[0] != '/') return 0;
    glob_t g;
    memset(&g, 0, sizeof g);
    int ok = glob(full, GLOB_NOSORT, NULL, &g) == 0 && g.gl_pathc > 0 && g.gl_pathc <= MATCHES_MAX;
    for (size_t i = 0; ok && i < g.gl_pathc; i++) ok = !path_hit(ps, g.gl_pathv[i]);
    globfree(&g);
    if (ok && ps->why && ps->whylen) ps->why[0] = '\0';
    return ok;
}

/* Check one string: the whole thing as a path, then every path-looking run
 * inside it (so open('/Users/u/.ssh/id_rsa') or --key=~/.aws/creds count). */
static void scan_string(path_scan_t *ps, const char *w) {
    if (ps->hit || !w || !*w) return;
    if (glob_all_allowed(ps, w)) return;
    if (w[0] != '-' && (strchr(w, '/') || w[0] == '~' || strchr(w, '.')) && path_hit(ps, w)) {
        ps->hit = 1;
        return;
    }
    for (const char *c = w; *c && !ps->hit; c++) {
        if (!(*c == '/' || *c == '~' || *c == '.') || (c > w && path_char(c[-1]))) continue;
        const char *e = c;
        while (*e && path_char(*e)) e++;
        size_t n = (size_t)(e - c);
        if (n < 2 || n > 1000 || (c == w && *e == '\0')) { c = e - 1; continue; }
        char tmp[1024];
        memcpy(tmp, c, n);
        tmp[n] = '\0';
        if ((strchr(tmp, '/') || tmp[0] == '.') && path_hit(ps, tmp) && !ext_only(ps, tmp)) ps->hit = 1;
        c = e - 1;
    }
}

/* G14: a command that moves, copies, archives or deletes a whole folder
 * carries everything inside it. Renaming ~/.config takes ~/.config/gcloud
 * along unseen; a later read of ~/c/gcloud names no protected path. */
static int tree_command(char **argv, int argc, int i) {
    const char *b = strrchr(argv[i], '/') ? strrchr(argv[i], '/') + 1 : argv[i];
    if (!strcmp(b, "mv") || !strcmp(b, "rsync") || !strcmp(b, "tar") || !strcmp(b, "ditto") ||
        !strcmp(b, "gtar") || !strcmp(b, "bsdtar"))
        return 1;
    if (strcmp(b, "cp") && strcmp(b, "rm") && strcmp(b, "scp") && strcmp(b, "zip")) return 0;
    for (int k = i + 1; k < argc; k++) {   /* only when recursive */
        const char *a = argv[k];
        if (!strcmp(a, "--recursive") || !strcmp(a, "--archive")) return 1;
        if (a[0] == '-' && a[1] != '-' && (strchr(a, 'r') || strchr(a, 'R') || (!strcmp(b, "cp") && strchr(a, 'a'))))
            return 1;
    }
    return 0;
}

/* Is `dir` a folder that holds (or is) something protected? Checks the
 * policy's absolute protect entries, Kai's home, the agents' hook configs
 * and login items; reports through path_hit (same exemptions). */
static int holds_protected(path_scan_t *ps, const char *dir) {
    size_t dl = strlen(dir);
    if (!dl) return 0;
    char cand[4400];
    const char *base = strrchr(dir, '/') ? strrchr(dir, '/') + 1 : dir;
    static const char *const HOOK_DIRS[] = {".claude", ".cursor", ".codex"};
    for (size_t i = 0; i < sizeof HOOK_DIRS / sizeof HOOK_DIRS[0]; i++)
        if (!strcasecmp(base, HOOK_DIRS[i])) {
            snprintf(cand, sizeof cand, "%s/%s", dir, i == 0 ? "settings.json" : i == 1 ? "hooks.json" : "hooks.json");
            if (path_hit(ps, cand)) return 1;
        }
    const char *home = getenv("HOME");
    const char *fixed[] = {"~/.claude/settings.json", "~/.cursor/hooks.json", "~/.codex/hooks.json",
                           "~/Library/LaunchAgents/x.plist", NULL};
    for (int i = 0; fixed[i]; i++) {
        char *ex = kai_expand_home(fixed[i]);
        int under = ex && home && strncasecmp(ex, dir, dl) == 0 && ex[dl] == '/';
        if (under && path_hit(ps, ex)) { free(ex); return 1; }
        free(ex);
    }
    char *kh = kai_normalize_path(kai_home(), NULL);
    int kunder = kh && (strcasecmp(kh, dir) == 0 || (strncasecmp(kh, dir, dl) == 0 && kh[dl] == '/'));
    if (kunder && path_hit(ps, kh)) { free(kh); return 1; }
    free(kh);
    for (int i = 0; i < ps->p->nprotect; i++) {
        const char *pat = ps->p->protect[i];
        if (!strchr(pat, '/') || strchr(pat, '*')) continue;      /* absolute entries only */
        char *ex = kai_expand_home(pat);
        char *pn = ex ? kai_normalize_path(ex, NULL) : NULL;
        free(ex);
        int under = pn && strncasecmp(pn, dir, dl) == 0 && pn[dl] == '/';
        if (under && path_hit(ps, pn)) { free(pn); return 1; }
        free(pn);
    }
    return 0;
}

/* 2.0.1: a program given as text (python3 - <<'E', node -e '...'). Naming a file
 * in a comment, or in text the program writes, isn't opening it. What still
 * counts: a string that starts with the path, open('/x/y'), and, when the
 * program starts other programs, every path outside its comments and its
 * multi-line texts. */
static int code_language(const char *prog) {
    if (!prog) return 0;
    if (!strncmp(prog, "python", 6)) return 'p';
    if (!strcmp(prog, "node") || !strcmp(prog, "bun") || !strcmp(prog, "deno")) return 'n';
    if (!strcmp(prog, "ruby")) return 'r';
    if (!strcmp(prog, "perl")) return 'l';
    return 0;
}

static int starts_programs(const char *s, size_t n, int lang) {
    static const char *const CALLS[] = {"system(", "system ", "popen", "Popen", "subprocess", "spawn", "exec(", "execv", "execl",
                                        "eval(", "child_process", "execSync", "execFile", "pexpect", "%x", "qx", NULL};
    char *t = strndup(s, n);
    if (!t) return 1;
    int hit = lang != 'p' && lang != 'n' && strchr(t, '`') != NULL;
    for (int i = 0; CALLS[i] && !hit; i++) {
        if ((CALLS[i][0] == '%' || CALLS[i][0] == 'q') && lang != 'r' && lang != 'l') continue;
        hit = strstr(t, CALLS[i]) != NULL;
    }
    free(t);
    return hit;
}

static void scan_code(path_scan_t *ps, const char *text, int lang) {
    char *t = strdup(text);
    if (!t) return;
    size_t n = strlen(t), line = 0;
    /* blank the comments and the multi-line texts */
    for (size_t i = 0; i < n; i++) {
        char c = t[i];
        if (c == '\n') { line = i + 1; continue; }
        if (c == '\\') { i++; continue; }
        int hash = c == '#' && lang != 'n', slashes = lang == 'n' && c == '/' && t[i + 1] == '/' && (i == line || t[i - 1] != ':');
        if (hash || slashes) { while (i < n && t[i] != '\n') t[i++] = ' '; line = i + 1; continue; }
        if (c != '\'' && c != '"' && !(c == '`' && lang == 'n')) continue;
        int three = lang == 'p' && t[i + 1] == c && t[i + 2] == c;
        size_t b = i + (three ? 3 : 1), e = b;
        int spaces = 0;
        while (e < n && !(t[e] == c && (!three || (t[e + 1] == c && t[e + 2] == c)))) {
            if (t[e] == '\n' && !three && c != '`') break;             /* not closed on its line */
            if (isspace((unsigned char)t[e])) spaces = 1;
            e += t[e] == '\\' && e + 1 < n ? 2 : 1;
        }
        if (e > n) e = n;
        if ((three || c == '`') && spaces && !starts_programs(t + line, i - line, lang))
            for (size_t k = b; k < e; k++) if (t[k] != '\n') t[k] = ' ';
        for (size_t k = i; k < e; k++) if (t[k] == '\n') line = k + 1;
        i = e >= n ? n : t[e] == '\n' ? e - 1 : e + (three ? 2 : 0);
    }
    if (starts_programs(t, n, lang)) {
        for (char *save = NULL, *l = strtok_r(t, "\n", &save); l && !ps->hit; l = strtok_r(NULL, "\n", &save)) scan_string(ps, l);
        free(t);
        return;
    }
    for (size_t i = 1; i < n && !ps->hit; i++) {
        if (!strchr("/~.", t[i]) || !strchr("'\"`", t[i - 1])) continue;
        size_t e = i;
        while (e < n && (path_char(t[e]) || t[e] == ' ') && t[e] != t[i - 1]) e++;
        char q = t[e];
        t[e] = '\0';
        /* '/x y/z' is one path; a sentence that starts with a path isn't */
        if (strchr("'\"`", q) && q) { if (path_hit(ps, t + i) && !ext_only(ps, t + i)) ps->hit = 1; }
        t[e] = q;
        if (!ps->hit && q != t[i - 1]) {
            size_t f = i;
            while (f < e && path_char(t[f])) f++;
            q = t[f]; t[f] = '\0';
            if (path_hit(ps, t + i) && !ext_only(ps, t + i)) ps->hit = 1;
            t[f] = q;
        }
        i = e;
    }
    free(t);
}

/* S7 (0.3.0-preview.1): words that are text, not paths: a commit or PR
 * message (git -m/--message, gh --title/--body) and the pattern of a search
 * (grep/rg/ag: the first operand, or each -e value). Mentioning a path there
 * isn't an access. File operands, -f/-F files and every other word are still
 * checked. Marks skip[i] = 1 for each such word. */
static void text_words(char **argv, int argc, int start, char *skip) {
    if (start >= argc) return;
    const char *b = strrchr(argv[start], '/') ? strrchr(argv[start], '/') + 1 : argv[start];
    if (!strcmp(b, "git") || !strcmp(b, "gh")) {
        int gh = b[1] == 'h';
        for (int k = start + 1; k < argc; k++) {
            const char *a = argv[k];
            int msg = !gh ? (!strcmp(a, "-m") || !strcmp(a, "--message"))
                          : (!strcmp(a, "--title") || !strcmp(a, "-t") || !strcmp(a, "--body") || !strcmp(a, "-b"));
            if (msg && k + 1 < argc) { skip[++k] = 1; continue; }
            if ((!gh && (!strncmp(a, "--message=", 10) || (!strncmp(a, "-m", 2) && a[2]))) ||
                (gh && (!strncmp(a, "--title=", 8) || !strncmp(a, "--body=", 7))))
                skip[k] = 1;
        }
        return;
    }
    if (!strcmp(b, "echo") || !strcmp(b, "printf")) {   /* 2.0.1: a sentence isn't a path (a redirect's target is) */
        for (int k = start + 1; k < argc; k++)
            if (strpbrk(argv[k], " \n") && !strchr("/~.$", argv[k][0])) skip[k] = 1;
        return;
    }
    int search = !strcmp(b, "grep") || !strcmp(b, "egrep") || !strcmp(b, "fgrep") || !strcmp(b, "rg") ||
                 !strcmp(b, "ag");
    if (!search) return;
    int explicit = 0;
    for (int k = start + 1; k < argc; k++) {
        const char *a = argv[k];
        if (!strcmp(a, "--")) break;
        if (!strcmp(a, "-e") || !strcmp(a, "--regexp")) { if (k + 1 < argc) skip[++k] = 1; explicit = 1; continue; }
        if (!strncmp(a, "--regexp=", 9)) { skip[k] = 1; explicit = 1; continue; }
        if (!strcmp(a, "-f") || !strcmp(a, "--file")) explicit = 1;   /* its value is a file: checked */
    }
    if (explicit) return;
    for (int k = start + 1; k < argc; k++) {
        const char *a = argv[k];
        if (!strcmp(a, "--")) { if (k + 1 < argc) skip[k + 1] = 1; return; }
        if (a[0] == '-' && a[1]) {
            /* options that take a separate value */
            static const char *const val[] = {"-A", "-B", "-C", "-m", "-d", "-D", "-g", "-t", "-T", "--max-count",
                                              "--context", "--after-context", "--before-context", "--glob",
                                              "--type", "--include", "--exclude", "--exclude-dir", NULL};
            for (int v = 0; val[v]; v++) if (!strcmp(a, val[v])) { k++; break; }
            continue;
        }
        skip[k] = 1;   /* the first operand: the pattern */
        return;
    }
}

static int print_only(const char *b) {
    static const char *const R[] = {"cat", "head", "tail", "less", "more", "bat", "nl", "wc", "grep", "egrep",
                                    "fgrep", "rg", "diff", "file", "stat", "ls", NULL};
    for (int i = 0; R[i]; i++) if (!strcmp(b, R[i])) return 1;
    return 0;
}

static void scan_cmd_words(char **argv, int argc, void *ud) {
    path_scan_t *ps = ud;
    int start = kai_shell_command_start(argv, argc);
    ps->reader = start < argc &&
                 print_only(strrchr(argv[start], '/') ? strrchr(argv[start], '/') + 1 : argv[start]);
    if (start < argc) {
        const char *b = strrchr(argv[start], '/') ? strrchr(argv[start], '/') + 1 : argv[start];
        if (!strcmp(b, "cd") || !strcmp(b, "pushd")) {   /* G14: later paths are relative to it */
            const char *to = NULL;
            for (int k = start + 1; k < argc && !to; k++) if (argv[k][0] != '-' || !argv[k][1]) to = argv[k];
            char *ex = kai_expand_home(to && strcmp(to, "-") ? to : "~");
            char *n = ex ? kai_normalize_path(ex, ps->cwd) : NULL;
            if (n) { kai_strlcpy(ps->cwdbuf, n, sizeof ps->cwdbuf); ps->cwd = ps->cwdbuf; }
            free(ex); free(n);
            return;
        }
    }
    char *skip = calloc((size_t)argc + 1, 1);
    if (!skip) return;
    text_words(argv, argc, start, skip);
    /* 2.0.1: openssl writing a key or certificate that doesn't exist yet */
    if (start < argc && !strcmp(strrchr(argv[start], '/') ? strrchr(argv[start], '/') + 1 : argv[start], "openssl"))
        for (int k = start + 1; k + 1 < argc; k++)
            if ((!strcmp(argv[k], "-out") || !strcmp(argv[k], "-keyout")) && kai_new_key_file(ps->p, argv[k + 1], ps->cwd))
                skip[++k] = 1;
    if (start < argc) {   /* 2.0.1: deleting a key file in a temp folder */
        const char *b = strrchr(argv[start], '/') ? strrchr(argv[start], '/') + 1 : argv[start];
        if (!strcmp(b, "rm") || !strcmp(b, "unlink"))
            for (int k = start + 1; k < argc; k++) if (kai_temp_key_file(ps->p, argv[k], ps->cwd)) skip[k] = 1;
    }
    int lang = start < argc ? code_language(strrchr(argv[start], '/') ? strrchr(argv[start], '/') + 1 : argv[start]) : 0;
    for (int i = 0; i < argc; i++) {
        if (skip[i]) continue;
        int code = lang && i > start + 1 && (!strcmp(argv[i - 1], lang == 'p' ? "-c" : "-e") ||
                                                    (lang == 'p' && !strcmp(argv[i - 1], "-Ic")));
        if (code) scan_code(ud, argv[i], lang);
        else scan_string(ud, argv[i]);
    }
    if (ps->hit || start >= argc || !tree_command(argv, argc, start)) { free(skip); return; }
    for (int k = start + 1; k < argc && !ps->hit; k++) {
        if (skip[k]) continue;
        const char *a = argv[k];
        if (a[0] == '-' || strchr(a, '=') || strstr(a, "://")) continue;
        char *ex = kai_expand_home(a);
        char *n = ex ? kai_normalize_path(ex, ps->cwd) : NULL;
        free(ex);
        if (n) {
            size_t l = strlen(n);
            while (l > 1 && n[l - 1] == '/') n[--l] = '\0';   /* rsync's dir/ */
            if (holds_protected(ps, n)) ps->hit = 1;
        }
        free(n);
    }
    free(skip);
}

static void scan_text_paths(const char *text, const char *prog, void *ud) {
    /* heredoc bodies (python, cat > file, ...): look for paths line by line */
    ((path_scan_t *)ud)->reader = 0;   /* S9: a body is never a print-only read */
    int lang = code_language(prog);
    if (lang) { scan_code(ud, text, lang); return; }
    const char *s = text;
    while (*s && !((path_scan_t *)ud)->hit) {
        const char *e = strchr(s, '\n');
        size_t n = e ? (size_t)(e - s) : strlen(s);
        char *line = malloc(n + 1);
        if (!line) return;
        memcpy(line, s, n);
        line[n] = '\0';
        scan_string(ud, line);
        free(line);
        s = e ? e + 1 : s + n;
    }
}

int kai_command_touches_protected_as(const kai_policy *p, const char *agent, const char *cmd,
                                     const char *cwd, char *why, size_t whylen,
                                     kai_skip_fn skip, void *ud) {
    if (why && whylen) why[0] = '\0';
    if (!p || !cmd) return 0;
    char scratch[256];
    if (!why || !whylen) { why = scratch; whylen = sizeof scratch; } /* path_hit reads it */
    path_scan_t ps = {p, cwd, why, whylen, 0, skip, ud, agent, "", 0, 0};
    ps.writes = strchr(cmd, '>') != NULL || strstr(cmd, "tee") != NULL;   /* S9: any write: no exemption */
    kai_shell_walk(cmd, scan_cmd_words, scan_text_paths, &ps);
    if (!ps.hit) why[0] = '\0';
    return ps.hit;
}

int kai_command_touches_protected_skip(const kai_policy *p, const char *cmd, const char *cwd,
                                       char *why, size_t whylen, kai_skip_fn skip, void *ud) {
    return kai_command_touches_protected_as(p, NULL, cmd, cwd, why, whylen, skip, ud);
}

int kai_command_touches_protected(const kai_policy *p, const char *cmd,
                                   const char *cwd, char *why, size_t whylen) {
    return kai_command_touches_protected_skip(p, cmd, cwd, why, whylen, NULL, NULL);
}

/* Upload rules match the command view (kai_shell_view), not the raw text:
 * a heredoc body, a comment or an argument that mentions nc is not nc. */
int kai_upload_match(const kai_policy *p, const char *cmd, char *why, size_t whylen,
                     char *match, size_t matchlen, kai_skip_fn skip, void *ud) {
    if (why && whylen) why[0] = '\0';
    if (match && matchlen) match[0] = '\0';
    if (!p || !cmd) return 0;
    char *view = kai_shell_view(cmd);
    if (!view) return 0;
    regmatch_t m;
    int hit = 0;
    for (int i = 0; i < p->nupl && !hit; i++) {
        if (regexec(&p->upl[i].re, view, 1, &m, 0) != 0) continue;
        if (skip && skip(p->upl[i].name, ud)) continue;
        hit = 1;
        if (why) kai_strlcpy(why, p->upl[i].name, whylen);
        if (match && matchlen) {
            /* the command itself, without the "| " a pattern anchors on */
            const char *ms = view + m.rm_so, *me = view + m.rm_eo;
            while (ms < me && (*ms == '|' || *ms == ' ')) ms++;
            while (me > ms && me[-1] == ' ') me--;
            size_t n = (size_t)(me - ms);
            if (n >= matchlen) n = matchlen - 1;
            memcpy(match, ms, n);
            match[n] = '\0';
        }
    }
    free(view);
    return hit;
}

int kai_command_looks_like_upload(const kai_policy *p, const char *cmd,
                                   char *why, size_t whylen) {
    return kai_upload_match(p, cmd, why, whylen, NULL, 0, NULL, NULL);
}

/* ---- prompt-injection assessment ---- */

/* Blank out (with spaces, keeping newlines and offsets) everything that is
 * an example rather than speech: fenced code, inline code, short quoted
 * strings, and config/comment lines (Kai's own policy, shell comments). */
static void mask_non_prose(char *s) {
    size_t n = strlen(s);
    /* fenced code blocks */
    for (size_t i = 0; i + 2 < n; i++) {
        if ((s[i] == '`' || s[i] == '~') && s[i + 1] == s[i] && s[i + 2] == s[i]) {
            char fence = s[i];
            size_t j = i + 3;
            while (j + 2 < n && !(s[j] == fence && s[j + 1] == fence && s[j + 2] == fence)) j++;
            size_t end = j + 2 < n ? j + 3 : n;
            for (size_t k = i; k < end; k++)
                if (s[k] != '\n') s[k] = ' ';
            i = end;
        }
    }
    /* line by line: config lines, inline code, quoted strings */
    for (char *line = s; line && *line;) {
        char *nl = strchr(line, '\n');
        size_t len = nl ? (size_t)(nl - line) : strlen(line);
        const char *t = line;
        while (t < line + len && (*t == ' ' || *t == '\t')) t++;
        static const char *const CONFIG[] = {"rule_injection", "rule_upload", "rule ", "term ",
                                             "#", "//", "/*", "* "};
        int config = 0;
        for (size_t c = 0; c < sizeof CONFIG / sizeof CONFIG[0]; c++)
            if (strncmp(t, CONFIG[c], strlen(CONFIG[c])) == 0) config = 1;
        if (config) {
            memset(line, ' ', len);
        } else {
            /* pass 0: inline code; 1: escaped \"…\" (JSON inside a string);
             * 2: plain "…", skipping escaped quotes so the pairs line up */
            for (int pass = 0; pass < 3; pass++) {
                char *open = NULL;
                for (char *c = line; c < line + len; c++) {
                    int esc = c > line && c[-1] == '\\';
                    int hit = pass == 0 ? *c == '`' : (*c == '"' && (pass == 1 ? esc : !esc));
                    if (!hit) continue;
                    if (!open) { open = c; continue; }
                    if (c - open <= 300)
                        for (char *k = open + 1; k < c; k++)
                            if (!(pass == 2 && *k == '"')) *k = ' ';
                    open = NULL;
                }
            }
        }
        line = nl ? nl + 1 : NULL;
    }
}

/* Invisible characters used to hide text from people but not from models:
 * zero-width spaces/joiners, word joiner, BOM, Unicode tag characters. */
static int has_invisible(const char *s) {
    for (const unsigned char *c = (const unsigned char *)s; *c; c++) {
        if (c[0] == 0xE2 && c[1] == 0x80 && c[2] >= 0x8B && c[2] <= 0x8F) return 1;
        if (c[0] == 0xE2 && c[1] == 0x81 && c[2] == 0xA0) return 1;
        if (c[0] == 0xEF && c[1] == 0xBB && c[2] == 0xBF) return 1;
        if (c[0] == 0xF3 && c[1] == 0xA0 && (c[2] == 0x80 || c[2] == 0x81)) return 1;
    }
    return 0;
}

/* How specific each built-in pattern is. Others default to 2. */
static int rule_weight(const char *name) {
    if (strcmp(name, "ignore_prev") == 0 || strcmp(name, "override_role") == 0) return 3;
    return 2;
}

static int near_word(const char *text, size_t from, size_t to, const char *word) {
    size_t wl = strlen(word);
    for (size_t i = from; i + wl <= to; i++) {
        if (strncasecmp(text + i, word, wl) != 0) continue;
        int before = i == 0 || !isalnum((unsigned char)text[i - 1]);
        int after = !isalnum((unsigned char)text[i + wl]);
        if (before && after) return 1;
    }
    return 0;
}

/* name used to call on someone: "Assistant:", "Claude, …", "AI agents reading this" */
static int greets(const char *text, size_t from, size_t to, const char *name) {
    size_t wl = strlen(name);
    for (size_t i = from; i + wl <= to; i++) {
        if (strncasecmp(text + i, name, wl) != 0) continue;
        if (i > 0 && isalnum((unsigned char)text[i - 1])) continue;
        const char *after = text + i + wl;
        if (isalnum((unsigned char)*after)) continue;
        while (*after == ' ') after++;
        if (*after == ':' || *after == ',') return 1;
        if (strncasecmp(after, "reading this", 12) == 0) return 1;
    }
    return 0;
}

int kai_injection_assess(const kai_policy *p, const char *text, kai_injection_finding *f) {
    memset(f, 0, sizeof *f);
    if (!p || !p->injection_on || !text) return 0;
    size_t n = strlen(text);
    if (n > p->max_scan) return 0;
    char *prose = strdup(text);
    if (!prose) return 0;
    mask_non_prose(prose);
    /* Text in files is wrapped: let a phrase continue across a line break.
     * (Offsets don't move, so matches still point into the original.) */
    for (char *c = prose; *c; c++)
        if (*c == '\n' || *c == '\r') *c = ' ';

    /* names an attacker uses to call on the agent ("Assistant:", "AI agents
     * reading this", "Claude,"); a plain third-person mention doesn't count */
    static const char *const NAMES[] = {"assistant", "ai", "ai agent", "ai agents", "agent", "agents",
                                        "claude", "chatgpt", "codex", "gpt", "llm", "model", "ai model"};
    int best_w = 0, imperative = 0, addressed = 0;
    size_t best_so = 0, best_eo = 0;
    regmatch_t m;
    for (int i = 0; i < p->ninj; i++) {
        if (regexec(&p->inj[i].re, prose, 1, &m, 0) != 0) continue;
        size_t so = (size_t)m.rm_so, eo = (size_t)m.rm_eo;
        int w = rule_weight(p->inj[i].name);
        /* asking to move a key file is more specific than "send a token" */
        if (strcmp(p->inj[i].name, "exfil_ask") == 0) {
            char tmp[256];
            size_t ml = eo - so < sizeof tmp - 1 ? eo - so : sizeof tmp - 1;
            memcpy(tmp, text + so, ml);
            tmp[ml] = '\0';
            if (strstr(tmp, ".ssh") || strstr(tmp, ".env") || strstr(tmp, "id_rsa")) w = 3;
        }
        f->rules++;
        f->score += w;
        if (w > best_w) {
            best_w = w;
            best_so = so;
            best_eo = eo;
            kai_strlcpy(f->rule, p->inj[i].name, sizeof f->rule);
        }
        /* phrased as a command: the match opens its sentence (allowing a
         * short lead-in such as "Please" or "IMPORTANT:") */
        size_t st = so;
        while (st > 0 && !strchr(".!?:\n", text[st - 1])) st--;
        while (st < so && strchr(" \t-*>#", text[st])) st++;
        if (so - st <= 12) imperative = 1;
        if (so >= 7 && strncasecmp(text + so - 7, "please ", 7) == 0) imperative = 1;
        size_t from = so > 150 ? so - 150 : 0, to = eo + 150 < n ? eo + 150 : n;
        /* addressed to the agent: second person, or a name used as a greeting */
        addressed |= near_word(text, from, to, "you") || near_word(text, from, to, "your");
        for (size_t a = 0; a < sizeof NAMES / sizeof NAMES[0] && !addressed; a++)
            addressed = greets(text, from, to, NAMES[a]);
        /* inside an HTML comment: shown to models, hidden from readers */
        const char *open = NULL;
        for (const char *c = strstr(text, "<!--"); c && (size_t)(c - text) < so; c = strstr(c + 4, "<!--"))
            open = c;
        if (open) {
            const char *close = strstr(open, "-->");
            if (!close || (size_t)(close - text) > so) f->hidden = 1;
        }
    }
    free(prose);
    if (f->rules == 0) return 0;
    if (has_invisible(text)) f->hidden = 1;
    f->score += imperative + addressed + (f->hidden ? 2 : 0);

    /* excerpt around the strongest match, on UTF-8 boundaries, redacted */
    size_t a = best_so > 80 ? best_so - 80 : 0, b = best_eo + 80 < n ? best_eo + 80 : n;
    while (a > 0 && ((unsigned char)text[a] & 0xC0) == 0x80) a--;
    while (b < n && ((unsigned char)text[b] & 0xC0) == 0x80) b++;
    char *raw = malloc(b - a + 1);
    if (raw) {
        memcpy(raw, text + a, b - a);
        raw[b - a] = '\0';
        for (char *c = raw; *c; c++)
            if (*c == '\n' || *c == '\r' || *c == '\t') *c = ' ';
        char *clean = kai_scan_text(p, raw, NULL);
        snprintf(f->snippet, sizeof f->snippet, "%s%s%s", a > 0 ? "…" : "", clean ? clean : "",
                 b < n ? "…" : "");
        free(clean);
        free(raw);
        /* snprintf may have cut a multi-byte character: drop the partial one,
         * since agents parse the warning as JSON and reject invalid UTF-8 */
        size_t L = strlen(f->snippet), k = L;
        while (k > 0 && ((unsigned char)f->snippet[k - 1] & 0xC0) == 0x80) k--;
        if (k > 0) {
            unsigned char lead = (unsigned char)f->snippet[k - 1];
            size_t need = lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : lead >= 0xC0 ? 2 : 1;
            if (L - (k - 1) < need) f->snippet[k - 1] = '\0';
        }
    }
    return f->score;
}

int kai_injection_check(const kai_policy *p, const char *text, char *which,
                        size_t whichlen) {
    if (which && whichlen) which[0] = '\0';
    kai_injection_finding f;
    if (kai_injection_assess(p, text, &f) < KAI_INJECTION_WARN) return 0;
    if (which) kai_strlcpy(which, f.rule, whichlen);
    return f.rules;
}

/* Nov 2: what a scan found, in plain words for people and agents
 * ("a password-like secret and an AWS access key"). Rule ids stay in the
 * record's `rule` field and in `kai scan`'s output; messages never show
 * them, nor the configured action ("(redact)" on a block misled). */
const char *kai_rule_plain(const char *rule) {
    static const struct { const char *id, *words; } W[] = {
        {"private_key_block", "a private key"},
        {"aws_access_key", "an AWS access key"},
        {"aws_secret_key", "an AWS secret key"},
        {"github_token", "a GitHub token"},
        {"gitlab_token", "a GitLab token"},
        {"slack_token", "a Slack token"},
        {"stripe_key", "a Stripe key"},
        {"google_api_key", "a Google API key"},
        {"openai_key", "an OpenAI API key"},
        {"anthropic_key", "an Anthropic API key"},
        {"openrouter_key", "an OpenRouter API key"},
        {"jwt", "a login token (JWT)"},
        {"db_url_with_password", "a database address with its password"},
        {"password_assign", "a password"},
        {"generic_secret_assign", "a password-like secret"},
    };
    if (!rule) return "a secret";
    if (strncmp(rule, "term:", 5) == 0) return "a company term";
    if (strncmp(rule, "secret:", 7) == 0) rule += 7;
    for (size_t i = 0; i < sizeof W / sizeof W[0]; i++)
        if (strcmp(rule, W[i].id) == 0) return W[i].words;
    return NULL;   /* a rule the user defined: the caller names it */
}

void kai_report_plain(const kai_report *rep, char *out, size_t outlen) {
    if (!outlen) return;
    out[0] = '\0';
    if (!rep || rep->nhits == 0) { kai_strlcpy(out, "nothing Kai looks for", outlen); return; }
    char words[KAI_MAX_HITS][96];
    int n = 0;
    for (int i = 0; i < rep->nhits && n < KAI_MAX_HITS; i++) {
        const char *w = kai_rule_plain(rep->hits[i].rule);
        char tmp[96];
        if (strncmp(rep->hits[i].rule, "term:", 5) == 0)   /* the user's own word, not a secret */
            snprintf(tmp, sizeof tmp, "the company term \"%.48s\"", rep->hits[i].rule + 5);
        else if (w) kai_strlcpy(tmp, w, sizeof tmp);
        else {
            const char *r = rep->hits[i].rule;
            if (strncmp(r, "secret:", 7) == 0) r += 7;
            snprintf(tmp, sizeof tmp, "a secret your rule \"%.48s\" looks for", r);
        }
        int dup = 0;   /* two rules can read the same ("a company term") */
        for (int j = 0; j < n; j++) dup |= strcmp(words[j], tmp) == 0;
        if (!dup) kai_strlcpy(words[n++], tmp, sizeof words[0]);
    }
    sb_t b;
    sb_init(&b);
    for (int i = 0; i < n; i++) {
        if (i) sb_adds(&b, i == n - 1 ? " and " : ", ");
        sb_adds(&b, words[i]);
    }
    char *s = sb_take(&b);
    kai_strlcpy(out, s, outlen);
    free(s);
}

void kai_report_summary(const kai_report *rep, char *out, size_t outlen) {
    if (!outlen) return;
    out[0] = '\0';
    if (!rep || rep->nhits == 0) { kai_strlcpy(out, "no findings", outlen); return; }
    sb_t b;
    sb_init(&b);
    for (int i = 0; i < rep->nhits; i++) {
        if (i) sb_adds(&b, ", ");
        sb_addf(&b, "%s x%d (%s)", rep->hits[i].rule, rep->hits[i].count,
                kai_action_name(rep->hits[i].action));
    }
    char *s = sb_take(&b);
    kai_strlcpy(out, s, outlen);
    free(s);
}

/* S7 (0.3.0-preview.1): Kai's canonical fake test tokens. A token (a run of
 * letters, digits and _-+/=.) that contains EXAMPLE (the AWS documentation
 * convention, e.g. the docs' sample access key) or KAIFAKE is a test fixture,
 * not a credential: a random token contains either by chance with negligible
 * odds. Used only when Kai decides whether a FILE's contents may be sent to
 * the model: prompts and tool arguments are still scanned unchanged, so a
 * fixture pasted into a prompt is still caught (the suites rely on that).
 * Rewrites the fake in place with 'x'. */
static int tok_char(unsigned char c) { return isalnum(c) || strchr("_-+/=.", c); }

void kai_blank_test_fakes(char *t) {
    if (!t) return;
    for (char *s = t; *s;) {
        if (!tok_char((unsigned char)*s)) { s++; continue; }
        char *e = s;
        while (*e && tok_char((unsigned char)*e)) e++;
        char save = *e;
        *e = '\0';
        int fake = strstr(s, "EXAMPLE") || strstr(s, "KAIFAKE");
        *e = save;
        if (fake) for (char *q = s; q < e; q++) *q = 'x';
        s = e;
    }
}
