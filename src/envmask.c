/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
/*
 * .env: use, not see (2.0, Claude Code). The masking engine behind kai-mask
 * and the hooks: the values of the project's .env files (and of secret-named
 * environment variables) are replaced by <kai-hidden:NAME> in what the agent
 * sees, while the programs the agent runs get the real values.
 *
 * Values live only in this process's memory (kai_mask_free wipes them). No
 * function here logs, prints or writes a value anywhere. No LLM, no guesses:
 * exact values the user's own files define, plus a fixed list of
 * high-confidence token formats.
 */
#include "kai.h"
#include "internal.h"
#include "platform.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define KAI_MASK_MIN 8          /* exact values shorter than this aren't matched in output */
#define KAI_MASK_LINE_MIN 20    /* a multi-line value: each line this long is matched */
#define KAI_MASK_MAX_FILES 32
#define KAI_MASK_MAX_DEPTH 4

typedef struct {
    char *pat;     /* bytes to find */
    size_t n;
    char name[64]; /* the variable's name (never secret) */
    int hit;       /* preview.3: replaced at least once (for the record) */
} mpat;

typedef struct {
    char path[1024];
    long long mtime, size;
} mfile;

struct kai_mask {
    mpat *p;
    size_t np, cap;
    size_t longest;
    unsigned char first[256];   /* first bytes of patterns, for a quick skip */
    mfile files[KAI_MASK_MAX_FILES];
    int nfiles;
    int hits;                   /* replacements made by kai_mask_apply */
    unsigned fmt_hit;           /* preview.3: which known formats were replaced (bit per FORMATS entry) */
};

/* ------------------------------------------------------------ names, files */

const char *kai_mask_env_name(void) {
    /* Test-only (dev/test builds): another file name, because the installed
     * Kai blocks agents from files named .env while these tests run. */
    const char *t = KAI_ENV_OVERRIDES ? getenv("KAI_TEST_ENV_NAME") : NULL;
    return t && *t && !strchr(t, '/') ? t : ".env";
}

static int ends_with_ci(const char *s, const char *suf) {
    size_t a = strlen(s), b = strlen(suf);
    return a >= b && strcasecmp(s + a - b, suf) == 0;
}

int kai_mask_is_example(const char *base) {
    static const char *const EX[] = {".example", ".sample", ".template", ".defaults", ".dist", ".tmpl"};
    for (size_t i = 0; i < sizeof EX / sizeof EX[0]; i++)
        if (ends_with_ci(base, EX[i])) return 1;
    return 0;
}

int kai_mask_is_env_file(const char *base) {
    if (!base) return 0;
    const char *b = strrchr(base, '/');
    b = b ? b + 1 : base;
    const char *name = kai_mask_env_name();
    size_t n = strlen(name);
    if (kai_plat_is_windows()) {   /* '\\', any letter case, ".env.", ".env::$DATA": all open .env */
        const char *bs = strrchr(b, '\\');
        if (bs) b = bs + 1;
        char c[300];
        if (strlen(b) >= sizeof c) return 0;
        kai_strlcpy(c, b, sizeof c);
        kai_plat_fix_component(c);
        if (strcasecmp(c, name) != 0 && !(strncasecmp(c, name, n) == 0 && c[n] == '.')) return 0;
        return !kai_mask_is_example(c);
    }
    if (strcmp(b, name) != 0 && !(strncmp(b, name, n) == 0 && b[n] == '.')) return 0;
    return !kai_mask_is_example(b);
}

int kai_env_is_secret_name(const char *name) {
    if (!name) return 0;
    char u[128];
    size_t i = 0;
    for (; name[i] && i < sizeof u - 1; i++) u[i] = (char)toupper((unsigned char)name[i]);
    u[i] = '\0';
    static const char *const W[] = {"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL"};
    for (size_t k = 0; k < sizeof W / sizeof W[0]; k++)
        if (strstr(u, W[k])) return 1;
    return 0;
}

/* Plainly safe values are never hidden: booleans, numbers, localhost
 * addresses, environment names. */
int kai_mask_safe_value(const char *v) {
    if (!v) return 1;
    while (*v == ' ' || *v == '\t') v++;
    size_t n = strlen(v);
    while (n && (v[n - 1] == ' ' || v[n - 1] == '\t' || v[n - 1] == '\r')) n--;
    if (n == 0) return 1;
    char l[128];
    if (n < sizeof l) {
        for (size_t i = 0; i < n; i++) l[i] = (char)tolower((unsigned char)v[i]);
        l[n] = '\0';
        static const char *const S[] = {"true", "false", "yes", "no", "on", "off", "null", "none",
                                        "development", "production", "staging", "test", "testing",
                                        "dev", "prod", "local", "debug", "info", "warn", "error"};
        for (size_t i = 0; i < sizeof S / sizeof S[0]; i++)
            if (!strcmp(l, S[i])) return 1;
        /* a number (int, decimal, negative) */
        size_t i = l[0] == '-' ? 1 : 0;
        int digits = 0, dot = 0;
        for (; i < n; i++) {
            if (isdigit((unsigned char)l[i])) digits++;
            else if (l[i] == '.' && !dot) dot = 1;
            else break;
        }
        if (i == n && digits) return 1;
        /* localhost, with an optional scheme and port and path, no password */
        const char *h = strstr(l, "://");
        h = h ? h + 3 : l;
        if (!strchr(h, '@') &&
            (!strncmp(h, "localhost", 9) || !strncmp(h, "127.0.0.1", 9) || !strncmp(h, "0.0.0.0", 7) ||
             !strncmp(h, "[::1]", 5) || !strcmp(h, "::1")))
            return 1;
    }
    return 0;
}

/* ------------------------------------------------------------- patterns */

static void add_raw(kai_mask *m, const char *name, const char *s, size_t n) {
    if (n < KAI_MASK_MIN) return;
    for (size_t i = 0; i < m->np; i++)
        if (m->p[i].n == n && !memcmp(m->p[i].pat, s, n)) return;   /* already known */
    if (m->np == m->cap) {
        size_t nc = m->cap ? m->cap * 2 : 32;
        mpat *np = realloc(m->p, nc * sizeof *np);
        if (!np) return;
        m->p = np;
        m->cap = nc;
    }
    mpat *p = &m->p[m->np];
    p->pat = malloc(n);
    if (!p->pat) return;
    memcpy(p->pat, s, n);
    p->n = n;
    kai_strlcpy(p->name, name && *name ? name : "secret", sizeof p->name);
    m->np++;
    if (n > m->longest) m->longest = n;
    m->first[(unsigned char)s[0]] = 1;
}

static void add_json_escaped(kai_mask *m, const char *name, const char *v) {
    size_t n = strlen(v);
    char *o = malloc(n * 6 + 1);
    if (!o) return;
    size_t k = 0;
    int changed = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)v[i];
        if (c == '"' || c == '\\') { o[k++] = '\\'; o[k++] = (char)c; changed = 1; }
        else if (c == '\n') { o[k++] = '\\'; o[k++] = 'n'; changed = 1; }
        else if (c == '\r') { o[k++] = '\\'; o[k++] = 'r'; changed = 1; }
        else if (c == '\t') { o[k++] = '\\'; o[k++] = 't'; changed = 1; }
        else if (c == '/') { o[k++] = '\\'; o[k++] = '/'; changed = 1; }   /* some encoders escape / */
        else o[k++] = (char)c;
    }
    if (changed) add_raw(m, name, o, k);
    /* the form without the optional \/ */
    if (strchr(v, '/')) {
        k = 0;
        changed = 0;
        for (size_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)v[i];
            if (c == '"' || c == '\\') { o[k++] = '\\'; o[k++] = (char)c; changed = 1; }
            else if (c == '\n') { o[k++] = '\\'; o[k++] = 'n'; changed = 1; }
            else o[k++] = (char)c;
        }
        if (changed) add_raw(m, name, o, k);
    }
    memset(o, 0, n * 6 + 1);
    free(o);
}

static void add_url_encoded(kai_mask *m, const char *name, const char *v) {
    size_t n = strlen(v);
    char *o = malloc(n * 3 + 1);
    if (!o) return;
    size_t k = 0;
    int changed = 0;
    static const char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)v[i];
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') o[k++] = (char)c;
        else { o[k++] = '%'; o[k++] = hex[c >> 4]; o[k++] = hex[c & 15]; changed = 1; }
    }
    if (changed) {
        add_raw(m, name, o, k);
        for (size_t i = 0; i < k; i++) o[i] = (char)tolower((unsigned char)o[i]);   /* %2f */
        add_raw(m, name, o, k);
    }
    memset(o, 0, n * 3 + 1);
    free(o);
}

/* The password of scheme://user:password@host, else NULL. */
static int url_password(const char *v, size_t *off, size_t *len) {
    const char *s = strstr(v, "://");
    if (!s) return 0;
    s += 3;
    const char *at = strchr(s, '@'), *slash = strchr(s, '/');
    if (!at || (slash && slash < at)) return 0;
    const char *colon = memchr(s, ':', (size_t)(at - s));
    if (!colon || colon + 1 >= at) return 0;
    *off = (size_t)(colon + 1 - v);
    *len = (size_t)(at - colon - 1);
    return 1;
}

/* Windows: programs that write UTF-16 (cmd /u, wsl.exe) would otherwise print
 * a value the byte patterns miss. ASCII values only (tokens and passwords). */
static void add_utf16(kai_mask *m, const char *name, const char *v) {
    size_t n = strlen(v);
    char *o = malloc(n * 2 + 1);
    if (!o) return;
    size_t i = 0;
    for (; i < n && (unsigned char)v[i] < 0x80; i++) { o[i * 2] = v[i]; o[i * 2 + 1] = '\0'; }
    if (i == n) add_raw(m, name, o, n * 2);
    memset(o, 0, n * 2 + 1);
    free(o);
}

int kai_mask_add(kai_mask *m, const char *name, const char *value) {
    if (!m || !value || kai_mask_safe_value(value)) return 0;
    size_t before = m->np;
    size_t off, len;
    if (url_password(value, &off, &len) && len >= KAI_MASK_MIN) {
        char *pw = strndup(value + off, len);
        if (pw) {
            add_raw(m, name, pw, len);
            add_url_encoded(m, name, pw);
            if (kai_plat_is_windows()) add_utf16(m, name, pw);
            memset(pw, 0, len);
            free(pw);
        }
    }
    if (kai_plat_is_windows() && strlen(value) >= KAI_MASK_MIN) add_utf16(m, name, value);
    add_raw(m, name, value, strlen(value));
    add_json_escaped(m, name, value);
    add_url_encoded(m, name, value);
    if (strchr(value, '\n')) {              /* a multi-line key: each long line on its own */
        const char *s = value;
        while (*s) {
            const char *e = strchr(s, '\n');
            size_t n = e ? (size_t)(e - s) : strlen(s);
            size_t t = n;
            while (t && (s[t - 1] == '\r' || s[t - 1] == ' ')) t--;
            if (t >= KAI_MASK_LINE_MIN) add_raw(m, name, s, t);
            if (!e) break;
            s = e + 1;
        }
    }
    return (int)(m->np - before);
}

kai_mask *kai_mask_new(void) { return calloc(1, sizeof(kai_mask)); }

void kai_mask_free(kai_mask *m) {
    if (!m) return;
    for (size_t i = 0; i < m->np; i++) {
        memset(m->p[i].pat, 0, m->p[i].n);
        free(m->p[i].pat);
    }
    free(m->p);
    memset(m, 0, sizeof *m);
    free(m);
}

size_t kai_mask_count(const kai_mask *m) { return m ? m->np : 0; }
size_t kai_mask_longest(const kai_mask *m) { return m ? m->longest : 0; }
int kai_mask_hits(const kai_mask *m) { return m ? m->hits : 0; }

/* preview.3 (the record of what kai-mask hid): the names of the variables and
 * formats it replaced, comma-separated, each once. Names only, never a value. */
static void name_add(char *out, size_t n, const char *name) {
    size_t l = strlen(out), nl = strlen(name);
    for (const char *s = out; (s = strstr(s, name)); s += nl)
        if ((s == out || s[-1] == ',') && (s[nl] == ',' || s[nl] == '\0')) return;   /* already listed */
    if (l + nl + 2 > n) return;
    if (l) out[l++] = ',';
    memcpy(out + l, name, nl + 1);
}
void kai_mask_hit_names(const kai_mask *m, char *out, size_t n) {
    if (!m || !out || !n) return;
    for (size_t k = 0; k < m->np; k++) if (m->p[k].hit) name_add(out, n, m->p[k].name);
}
void kai_mask_hit_formats(const kai_mask *m, char *out, size_t n);

/* -------------------------------------------------------- .env parsing */

/* One NAME=value assignment per call; *next is the rest. value is
 * allocated (caller frees, wiping it). Handles `export`, comments,
 * single quotes (literal), double quotes (\n escapes, may span lines). */
static int next_assign(const char *s, const char **next, char *name, size_t nn, char **value,
                       const char **val_ptr, size_t *val_len) {
    *value = NULL;
    while (*s) {
        const char *line = s;
        /* a UTF-8 byte-order mark (Notepad, PowerShell) isn't part of the name */
        if (!strncmp(s, "\xEF\xBB\xBF", 3)) s += 3;
        while (*s == ' ' || *s == '\t') s++;
        if (*s == '#' || *s == '\n' || *s == '\r') { s = strchr(s, '\n'); s = s ? s + 1 : line + strlen(line); continue; }
        if (!strncmp(s, "export ", 7)) s += 7;
        while (*s == ' ' || *s == '\t') s++;
        const char *ns = s;
        while (isalnum((unsigned char)*s) || *s == '_' || *s == '.' || *s == '-') s++;
        size_t nl = (size_t)(s - ns);
        while (*s == ' ' || *s == '\t') s++;
        if (!nl || *s != '=') { s = strchr(s, '\n'); s = s ? s + 1 : line + strlen(line); continue; }
        s++;
        while (*s == ' ' || *s == '\t') s++;
        if (nl >= nn) nl = nn - 1;
        memcpy(name, ns, nl);
        name[nl] = '\0';
        const char *vs = s;
        size_t cap = 256, k = 0;
        char *v = malloc(cap);
        if (!v) return 0;
        if (*s == '\'' || *s == '"') {
            char q = *s++;
            vs = s;
            while (*s && *s != q) {
                char c = *s;
                if (q == '"' && c == '\\' && s[1]) {
                    s++;
                    c = *s == 'n' ? '\n' : *s == 't' ? '\t' : *s == 'r' ? '\r' : *s;
                }
                if (k + 2 >= cap) { cap *= 2; char *nv = realloc(v, cap); if (!nv) { free(v); return 0; } v = nv; }
                v[k++] = c;
                s++;
            }
            *val_ptr = vs;
            *val_len = (size_t)(s - vs);
            if (*s == q) s++;
            const char *e = strchr(s, '\n');
            s = e ? e + 1 : s + strlen(s);
        } else {
            while (*s && *s != '\n' && *s != '\r' && !(*s == '#' && s > vs && (s[-1] == ' ' || s[-1] == '\t'))) {
                if (k + 2 >= cap) { cap *= 2; char *nv = realloc(v, cap); if (!nv) { free(v); return 0; } v = nv; }
                v[k++] = *s++;
            }
            while (k && (v[k - 1] == ' ' || v[k - 1] == '\t')) k--;
            *val_ptr = vs;
            *val_len = k;
            const char *e = strchr(s, '\n');
            s = e ? e + 1 : s + strlen(s);
        }
        v[k] = '\0';
        *value = v;
        *next = s;
        return 1;
    }
    *next = s;
    return 0;
}

/* UTF-16 with a byte-order mark (what `>` writes in Windows PowerShell) as
 * UTF-8. The buffer is never smaller than the file: callers wipe st_size bytes. */
static int is_utf16(const char *b, size_t n) {
    return n >= 2 && ((unsigned char)b[0] == 0xFF ? (unsigned char)b[1] == 0xFE
                                                  : (unsigned char)b[0] == 0xFE && (unsigned char)b[1] == 0xFF);
}
static char *from_utf16(const char *b, size_t n, size_t cap) {
    int be = (unsigned char)b[0] == 0xFE;
    size_t need = n * 2 + 4;
    char *o = calloc(1, need > cap ? need : cap);
    if (!o) return NULL;
    size_t k = 0;
#define U16(i) ((unsigned)(unsigned char)b[(i) + (be ? 0 : 1)] << 8 | (unsigned char)b[(i) + (be ? 1 : 0)])
    for (size_t i = 2; i + 1 < n; i += 2) {
        unsigned long c = U16(i);
        if (c >= 0xD800 && c < 0xDC00 && i + 3 < n) { c = 0x10000 + ((c - 0xD800) << 10) + (U16(i + 2) - 0xDC00); i += 2; }
        if (!c) continue;
        if (c < 0x80) o[k++] = (char)c;
        else if (c < 0x800) { o[k++] = (char)(0xC0 | c >> 6); o[k++] = (char)(0x80 | (c & 63)); }
        else if (c < 0x10000) { o[k++] = (char)(0xE0 | c >> 12); o[k++] = (char)(0x80 | (c >> 6 & 63)); o[k++] = (char)(0x80 | (c & 63)); }
        else { o[k++] = (char)(0xF0 | (c >> 18 & 7)); o[k++] = (char)(0x80 | (c >> 12 & 63)); o[k++] = (char)(0x80 | (c >> 6 & 63)); o[k++] = (char)(0x80 | (c & 63)); }
    }
#undef U16
    return o;
}

static char *read_file(const char *path, size_t max) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    char *b = malloc(max + 1);
    size_t n = b ? fread(b, 1, max, f) : 0;
    fclose(f);
    if (!b) return NULL;
    b[n] = '\0';
    if (is_utf16(b, n)) {
        char *u = from_utf16(b, n, max + 1);
        memset(b, 0, n);
        free(b);
        return u;
    }
    return b;
}

static void wipe_free(char *s) {
    if (!s) return;
    memset(s, 0, strlen(s));
    free(s);
}

/* The value an example file gives NAME (a value identical to the example's
 * is not a secret), or NULL. */
static char *example_value(const char *example_text, const char *name) {
    if (!example_text) return NULL;
    const char *s = example_text, *next;
    char n[128];
    char *v;
    const char *vo;
    size_t vl;
    while (next_assign(s, &next, n, sizeof n, &v, &vo, &vl)) {
        if (!strcmp(n, name)) return v;
        wipe_free(v);
        s = next;
    }
    return NULL;
}

static char *example_text_for(const char *path) {
    char ex[1100];
    const char *b = strrchr(path, '/');
    size_t dl = b ? (size_t)(b - path) : 0;
    static const char *const SUF[] = {".example", ".sample", ".template", ".defaults"};
    for (size_t i = 0; i < sizeof SUF / sizeof SUF[0]; i++) {
        snprintf(ex, sizeof ex, "%.*s%s%s%s", (int)dl, path, dl ? "/" : "", kai_mask_env_name(), SUF[i]);
        char *t = read_file(ex, 1 << 20);
        if (t) return t;
    }
    return NULL;
}

int kai_mask_load_env_file(kai_mask *m, const char *path) {
    if (!m || !path) return -1;
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > (4 << 20)) return -1;
    char *text = read_file(path, (size_t)st.st_size);
    if (!text) return -1;
    char *ex = example_text_for(path);
    const char *s = text, *next;
    char name[128];
    char *v;
    const char *vo;
    size_t vl;
    int added = 0;
    while (next_assign(s, &next, name, sizeof name, &v, &vo, &vl)) {
        char *exv = example_value(ex, name);
        if (!(exv && !strcmp(exv, v))) added += kai_mask_add(m, name, v);
        wipe_free(exv);
        wipe_free(v);
        s = next;
    }
    wipe_free(ex);
    memset(text, 0, (size_t)st.st_size);
    free(text);
    if (m->nfiles < KAI_MASK_MAX_FILES) {
        mfile *f = &m->files[m->nfiles++];
        kai_strlcpy(f->path, path, sizeof f->path);
        f->mtime = (long long)st.st_mtime;
        f->size = (long long)st.st_size;
    }
    return added;
}

int kai_mask_add_environ(kai_mask *m, char **envp) {
    int added = 0;
    for (char **e = envp; e && *e; e++) {
        const char *eq = strchr(*e, '=');
        if (!eq || eq == *e) continue;
        char name[128];
        size_t nl = (size_t)(eq - *e);
        if (nl >= sizeof name) continue;
        memcpy(name, *e, nl);
        name[nl] = '\0';
        if (kai_env_is_secret_name(name)) added += kai_mask_add(m, name, eq + 1);
    }
    return added;
}

/* ------------------------------------------------------------ discovery */

static int skip_dir(const char *b) {
    static const char *const SKIP[] = {"node_modules", ".git", "build", "dist", "out", "target", ".next",
                                       ".venv", "venv", "vendor", "__pycache__", ".cache", "DerivedData",
                                       "Pods", ".gradle", ".idea", "coverage", ".turbo", ".svelte-kit"};
    for (size_t i = 0; i < sizeof SKIP / sizeof SKIP[0]; i++)
        if (!strcmp(b, SKIP[i])) return 1;
    return 0;
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

/* preview.4: discovery is limited by the work done (CPU time), not by the
 * clock: on a busy Mac 45 ms can pass before anything is read, and a missed
 * .env is a value the agent sees. The clock limit is only a last resort. */
#define DISCOVER_CPU_MS 45.0
#define DISCOVER_WALL_MS 1500.0
#define DISCOVER_DIRS 4000

static double cpu_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static void load_once(kai_mask *m, const char *p) {
    for (int i = 0; i < m->nfiles; i++) if (!strcmp(m->files[i].path, p)) return;
    kai_mask_load_env_file(m, p);
}

typedef struct { char **v; int *depth; int n, head; } dirq;

static void dirq_add(dirq *q, const char *p, int depth) {
    if (q->n < DISCOVER_DIRS && (q->v[q->n] = strdup(p))) q->depth[q->n++] = depth;
}

/* One folder: its .env files now, its subfolders later (q; NULL = not). */
static void scan_dir(kai_mask *m, const char *dir, int depth, dirq *q) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    char p[1100];
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2]))) continue;
        snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
        if (e->d_type == DT_DIR) {
            if (q && depth < KAI_MASK_MAX_DEPTH && !skip_dir(e->d_name)) dirq_add(q, p, depth + 1);
        } else if ((e->d_type == DT_REG || e->d_type == DT_LNK) && kai_mask_is_env_file(e->d_name)) load_once(m, p);
    }
    closedir(d);
}

/* Shallow folders first, until the work limit. */
static void walk(kai_mask *m, const char *dir, double cpu_end, double wall_end) {
    dirq q = {calloc(DISCOVER_DIRS, sizeof(char *)), calloc(DISCOVER_DIRS, sizeof(int)), 0, 0};
    if (q.v && q.depth) {
        dirq_add(&q, dir, 0);
        while (q.head < q.n && cpu_ms() < cpu_end && now_ms() < wall_end) {
            scan_dir(m, q.v[q.head], q.depth[q.head], &q);
            q.head++;
        }
        for (int i = 0; i < q.n; i++) free(q.v[i]);
    }
    free(q.v);
    free(q.depth);
}

/* The git root above dir (the folder holding .git), or "" */
static void git_root(const char *dir, char *out, size_t n) {
    char cur[1024];
    kai_strlcpy(cur, dir, sizeof cur);
    out[0] = '\0';
    for (int i = 0; i < 40; i++) {
        char g[1100];
        struct stat st;
        snprintf(g, sizeof g, "%s/.git", cur);
        if (stat(g, &st) == 0) { kai_strlcpy(out, cur, n); return; }
        char *sl = strrchr(cur, '/');
        if (!sl || sl == cur) return;
        *sl = '\0';
    }
}

int kai_mask_discover(kai_mask *m, const char *cwd) {
    if (!m || !cwd) return 0;
    int before = m->nfiles;
    char root[1024], up[1024];
    git_root(cwd, root, sizeof root);
    /* This folder, and each one up to the git root: always, no limit. */
    scan_dir(m, cwd, 0, NULL);
    kai_strlcpy(up, cwd, sizeof up);
    while (root[0] && strcmp(up, root) != 0) {
        char *sl = strrchr(up, '/');
        if (!sl || sl == up) break;
        *sl = '\0';
        scan_dir(m, up, 0, NULL);
    }
    double cpu_end = cpu_ms() + DISCOVER_CPU_MS, wall_end = now_ms() + DISCOVER_WALL_MS;
    walk(m, cwd, cpu_end, wall_end);
    if (root[0] && strcmp(root, cwd) != 0) walk(m, root, cpu_end, wall_end);
    return m->nfiles - before;
}

int kai_mask_changed(const kai_mask *m) {
    for (int i = 0; m && i < m->nfiles; i++) {
        struct stat st;
        if (stat(m->files[i].path, &st) != 0) return 1;
        if ((long long)st.st_mtime != m->files[i].mtime || (long long)st.st_size != m->files[i].size) return 1;
    }
    return 0;
}

/* ------------------------------------------------- known token formats */

/* High-confidence formats only (no generic key=value guesses), from the
 * built-in secret detectors in policy.c. */
static const struct { const char *name, *re; } FORMATS[] = {
    {"github_token", "(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"},
    {"gitlab_token", "glpat-[A-Za-z0-9_-]{20,}"},
    {"slack_token", "xox[baprs]-[A-Za-z0-9-]{10,}"},
    {"stripe_key", "(sk|rk)_live_[A-Za-z0-9]{16,}"},
    {"google_api_key", "AIza[0-9A-Za-z_-]{35}"},
    {"anthropic_key", "sk-ant-[A-Za-z0-9_-]{20,}"},
    {"openrouter_key", "sk-or-v1-[A-Za-z0-9]{32,}"},
    {"openai_key", "sk-(proj-)?[A-Za-z0-9_-]{20,}"},
    {"aws_access_key", "(AKIA|ASIA)[0-9A-Z]{16}"},
};
static regex_t RX[sizeof FORMATS / sizeof FORMATS[0]];
static int rx_ok = 0;

static void rx_init(void) {
    if (rx_ok) return;
    for (size_t i = 0; i < sizeof FORMATS / sizeof FORMATS[0]; i++)
        if (regcomp(&RX[i], FORMATS[i].re, REG_EXTENDED) != 0) return;
    rx_ok = 1;
}

/* ------------------------------------------------------------- applying */

typedef struct { char *b; size_t n, cap; } sbuf;

static int sb_put(sbuf *s, const char *p, size_t n) {
    if (s->n + n + 1 > s->cap) {
        size_t nc = s->cap ? s->cap : 256;
        while (s->n + n + 1 > nc) nc *= 2;
        char *nb = realloc(s->b, nc);
        if (!nb) return -1;
        s->b = nb;
        s->cap = nc;
    }
    memcpy(s->b + s->n, p, n);
    s->n += n;
    s->b[s->n] = '\0';
    return 0;
}

static void sb_hidden(sbuf *s, const char *name) {
    sb_put(s, "<kai-hidden:", 12);
    sb_put(s, name, strlen(name));
    sb_put(s, ">", 1);
}

/* Exact values: longest match first at each position. */
static char *apply_exact(kai_mask *m, const char *in, size_t n, size_t *outn) {
    sbuf o = {0};
    size_t i = 0, run = 0;
    while (i < n) {
        const mpat *best = NULL;
        if (m->first[(unsigned char)in[i]])
            for (size_t k = 0; k < m->np; k++) {
                const mpat *p = &m->p[k];
                if (p->n <= n - i && (!best || p->n > best->n) && in[i] == p->pat[0] && !memcmp(in + i, p->pat, p->n))
                    best = p;
            }
        if (best) {
            if (i > run) sb_put(&o, in + run, i - run);
            sb_hidden(&o, best->name);
            m->hits++;
            ((mpat *)best)->hit = 1;
            i += best->n;
            run = i;
        } else i++;
    }
    if (n > run) sb_put(&o, in + run, n - run);
    if (!o.b) sb_put(&o, "", 0);
    *outn = o.n;
    return o.b;
}

/* Known formats, on text that holds no NUL (binary output passes as is). */
static char *apply_formats(kai_mask *m, char *in, size_t n, size_t *outn) {
    rx_init();
    if (!rx_ok || memchr(in, '\0', n)) { *outn = n; return in; }
    /* fast path: no format's literal start anywhere, no regex work */
    static const char *const LIT[] = {"gh", "github_pat_", "glpat-", "xox", "_live_", "AIza", "sk-", "AKIA", "ASIA"};
    int maybe = 0;
    for (size_t i = 0; i < sizeof LIT / sizeof LIT[0] && !maybe; i++) maybe = memmem(in, n, LIT[i], strlen(LIT[i])) != NULL;
    if (!maybe) { *outn = n; return in; }
    for (size_t f = 0; f < sizeof FORMATS / sizeof FORMATS[0]; f++) {
        sbuf o = {0};
        const char *s = in;
        regmatch_t mt;
        int any = 0;
        while (*s && regexec(&RX[f], s, 1, &mt, s == in ? 0 : REG_NOTBOL) == 0 && mt.rm_eo > mt.rm_so) {
            sb_put(&o, s, (size_t)mt.rm_so);
            sb_hidden(&o, FORMATS[f].name);
            m->hits++;
            m->fmt_hit |= 1u << f;
            any = 1;
            s += mt.rm_eo;
        }
        if (!any) { free(o.b); continue; }
        sb_put(&o, s, strlen(s));
        memset(in, 0, n);
        free(in);
        in = o.b;
        n = o.n;
    }
    *outn = n;
    return in;
}

char *kai_mask_apply(kai_mask *m, const char *in, size_t n, size_t *outn) {
    size_t k = 0;
    char *a = m ? apply_exact(m, in, n, &k) : NULL;
    if (!a) { a = malloc(n + 1); if (!a) return NULL; memcpy(a, in, n); a[n] = '\0'; k = n; }
    char *b = m ? apply_formats(m, a, k, outn) : (*outn = k, a);
    return b;
}

/* How many bytes of buf can go out now: all but the longest tail that could
 * still become a known value. */
size_t kai_mask_flushable(const kai_mask *m, const char *buf, size_t n) {
    if (!m || !m->np || !n) return n;
    size_t maxk = m->longest - 1 < n ? m->longest - 1 : n;
    for (size_t k = maxk; k > 0; k--) {
        const char *tail = buf + n - k;
        if (!m->first[(unsigned char)tail[0]]) continue;
        for (size_t i = 0; i < m->np; i++)
            if (m->p[i].n > k && !memcmp(m->p[i].pat, tail, k)) return n - k;
    }
    return n;
}

/* ----------------------------------------------------- the masked view */

/* A .env file as the agent may see it: names, comments and layout kept;
 * every value hidden except plainly safe ones and values identical to the
 * example file's; in a URL only the password. Ends with Kai's note. */
char *kai_mask_view_env(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size > (4 << 20)) return NULL;
    char *text = read_file(path, (size_t)st.st_size);
    if (!text) return NULL;
    char *ex = example_text_for(path);
    sbuf o = {0};
    const char *s = text;
    while (*s) {
        const char *e = strchr(s, '\n');
        size_t ll = e ? (size_t)(e - s) + 1 : strlen(s);
        const char *next;
        char name[128];
        char *v = NULL;
        const char *vo = NULL;
        size_t vl = 0;
        const char *t = s;
        while (*t == ' ' || *t == '\t') t++;
        if (*t != '#' && *t != '\n' && next_assign(s, &next, name, sizeof name, &v, &vo, &vl) && next > s) {
            const char *vstart = vo;
            size_t pre = (size_t)(vstart - s);
            char *exv = example_value(ex, name);
            int keep = kai_mask_safe_value(v) || (exv && !strcmp(exv, v));
            size_t uo, ul;
            sb_put(&o, s, pre);
            if (keep) sb_put(&o, vstart, vl);
            else if (url_password(v, &uo, &ul)) {
                /* the value as written up to the password, then hidden, then the rest */
                const char *at = strchr(vstart, '@');
                const char *colon = at ? vstart : NULL;
                for (const char *c = at ? at - 1 : NULL; c && c >= vstart; c--) if (*c == ':') { colon = c; break; }
                if (at && colon && colon < at) {
                    sb_put(&o, vstart, (size_t)(colon + 1 - vstart));
                    sb_hidden(&o, name);
                    sb_put(&o, at, (size_t)(vstart + vl - at));
                } else sb_hidden(&o, name);
            } else sb_hidden(&o, name);
            /* the rest after the value (closing quote, comment, newline) */
            sb_put(&o, vstart + vl, (size_t)(next - (vstart + vl)));
            wipe_free(exv);
            wipe_free(v);
            s = next;
            continue;
        }
        wipe_free(v);
        sb_put(&o, s, ll);
        s += ll;
    }
    if (o.n && o.b[o.n - 1] != '\n') sb_put(&o, "\n", 1);
    static const char NOTE[] = "# Values hidden by Kai. Programs you run get the real ones.\n";
    sb_put(&o, NOTE, sizeof NOTE - 1);
    wipe_free(ex);
    memset(text, 0, (size_t)st.st_size);
    free(text);
    return o.b;
}

/* --------------------------------------------------------- kai env add */

int kai_env_add(const char *path, const char *name, const char *value, char *msg, size_t mn) {
    if (msg && mn) msg[0] = '\0';
#define MSG(...) do { if (msg && mn) snprintf(msg, mn, __VA_ARGS__); } while (0)
    if (!path || !name || !value || !*name) { MSG("usage: kai env add NAME=value"); return -1; }
    for (const char *c = name; *c; c++)
        if (!(isalnum((unsigned char)*c) || *c == '_')) { MSG("%s isn't a variable name", name); return -1; }
    if (strchr(value, '\n') || strchr(value, '\r')) { MSG("a value can't span lines here"); return -1; }
    if (strstr(value, "<kai-hidden:")) { MSG("that's Kai's placeholder, not a value"); return 1; }
    struct stat st;
    char *text = NULL;
    size_t n = 0;
    mode_t mode = 0600;
    if (stat(path, &st) == 0) {
        if (!S_ISREG(st.st_mode) || st.st_size > (4 << 20)) { MSG("not a regular file"); return -1; }
        FILE *bf = fopen(path, "rb");
        char bom[2];
        int u16 = bf && fread(bom, 1, 2, bf) == 2 && is_utf16(bom, 2);
        if (bf) fclose(bf);
        if (u16) { MSG("the file is UTF-16, which most programs can't load; ask the user to save it as UTF-8"); return -1; }
        text = read_file(path, (size_t)st.st_size);
        if (!text) { MSG("can't read the file"); return -1; }
        n = (size_t)st.st_size;
        mode = st.st_mode & 0777;
    }
    sbuf o = {0};
    int done = 0;
    if (text) {
        const char *s = text, *next;
        char nm[128];
        char *v;
        const char *vp;
        size_t vl;
        const char *copied = text;
        while (next_assign(s, &next, nm, sizeof nm, &v, &vp, &vl)) {
            if (!strcmp(nm, name)) {
                if (!kai_mask_safe_value(v)) {
                    wipe_free(v);
                    memset(text, 0, n);
                    free(text);
                    free(o.b);
                    MSG("Kai hides the value of %s, so it can't be replaced from here. Ask the user to change it.", name);
                    return 1;
                }
                sb_put(&o, copied, (size_t)(vp - copied));
                sb_put(&o, value, strlen(value));
                copied = vp + vl;
                done = 1;
            }
            wipe_free(v);
            s = next;
        }
        sb_put(&o, copied, (size_t)(text + n - copied));
        memset(text, 0, n);
        free(text);
    }
    if (!done) {
        if (o.n && o.b[o.n - 1] != '\n') sb_put(&o, "\n", 1);
        sb_put(&o, name, strlen(name));
        sb_put(&o, "=", 1);
        sb_put(&o, value, strlen(value));
        sb_put(&o, "\n", 1);
    }
    char tmp[1200];
    snprintf(tmp, sizeof tmp, "%s.kai-tmp.%d", path, (int)getpid());
    FILE *f = fopen(tmp, "wb");
    int ok = f && fwrite(o.b ? o.b : "", 1, o.n, f) == o.n;
    if (f && fclose(f) != 0) ok = 0;
    if (o.b) { memset(o.b, 0, o.n); free(o.b); }
    if (!ok || chmod(tmp, mode) != 0 || rename(tmp, path) != 0) { unlink(tmp); MSG("can't write %s", path); return -1; }
    MSG("%s %s", done ? "changed" : "added", name);
    return 0;
#undef MSG
}

void kai_mask_hit_formats(const kai_mask *m, char *out, size_t n) {
    if (!m || !out || !n) return;
    for (size_t f = 0; f < sizeof FORMATS / sizeof FORMATS[0]; f++)
        if (m->fmt_hit & (1u << f)) name_add(out, n, FORMATS[f].name);
}
