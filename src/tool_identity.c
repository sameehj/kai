/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * 2.0.1: which program is really `gh`? A name and a folder prove nothing: an
 * agent can write a program called gh into ~/.local/bin or /opt/homebrew/bin.
 * What counts is a verified signature, or an exact copy the owner approved.
 *
 * The exact copy is the program AND every library it loads that isn't part of
 * macOS: Homebrew's gpg runs whatever is in libgcrypt.dylib. Its fingerprint is
 * one SHA-256 over all of them. A file that changed after the program started
 * (swapped back to look right) doesn't count: `before` is the start time, and
 * a file's change time can't be set back.
 *
 * Also here: the lists of keys anyone can download, by Git blob id, and what a
 * project folder is. Decisions stay in storage_wall.c; signatures in grant.c.
 */
#include "internal.h"
#include "kai.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

void kai_sha256_hex(const void *data, size_t n, char out[65]);

/* ------------------------------------------------------- Mach-O libraries */

#define TOOL_FILES_MAX 128
#define TOOL_FILE_MAX (1024LL * 1024 * 1024)
#define LOAD_CMDS_MAX (1u << 20)

typedef struct { char path[1024]; char hex[65]; } tool_file;
typedef struct {
    tool_file *f;
    int n;
    long long before;          /* ns; 0 = don't check */
    char exe_dir[1024];
    char why[160];
} tool_walk;

static uint32_t rd32(const unsigned char *p, int swap) {
    uint32_t v;
    memcpy(&v, p, 4);
    return swap ? ((v >> 24) | ((v >> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24)) : v;
}

static long long ctime_ns(const struct stat *st) {
#ifdef __APPLE__
    return (long long)st->st_ctimespec.tv_sec * 1000000000LL + st->st_ctimespec.tv_nsec;
#else
    return (long long)st->st_ctim.tv_sec * 1000000000LL + st->st_ctim.tv_nsec;
#endif
}

static int of_macos(const char *p) { return !strncmp(p, "/usr/lib/", 9) || !strncmp(p, "/System/", 8); }

/* Nothing on the way to this file (a folder, a symlink) was replaced since
 * `before`: a rename sets the change time of the thing renamed. A folder whose
 * parent only root can write (/Users/you, /opt/homebrew) can't be replaced by
 * an agent, and its change time moves with every file added to it, so it isn't
 * looked at; the home folder changes all the time. */
static int way_unchanged(const char *path, long long before) {
    if (!before) return 1;
    char b[1024];
    kai_strlcpy(b, path, sizeof b);
    int fixed_parent = 1;                                /* "/" */
    for (char *s = b; ; ) {
        char *e = strchr(s + 1, '/');
        if (e) *e = '\0';
        struct stat st;
        if (lstat(b, &st) != 0) return 0;
        if (!(fixed_parent && e && S_ISDIR(st.st_mode)) && ctime_ns(&st) >= before) return 0;
        if (!e) return 1;
        fixed_parent = S_ISDIR(st.st_mode) && st.st_uid == 0 && !(st.st_mode & (S_IWGRP | S_IWOTH));
        *e = '/';
        s = e;
    }
}

static int walk_file(tool_walk *w, const char *path, const char (*rpaths)[1024], int nr, int depth);

static void dir_of(const char *path, char *out, size_t n) {
    kai_strlcpy(out, path, n);
    char *s = strrchr(out, '/');
    if (s) *s = '\0';
}

/* @loader_path, @executable_path; @rpath is the caller's loop. 1 = absolute. */
static int expand_load(const char *name, const char *loader_dir, const char *exe_dir, char *out, size_t n) {
    const char *rest = NULL, *dir = NULL;
    if (!strncmp(name, "@loader_path", 12)) { rest = name + 12; dir = loader_dir; }
    else if (!strncmp(name, "@executable_path", 16)) { rest = name + 16; dir = exe_dir; }
    int w = dir ? snprintf(out, n, "%s%s", dir, rest) : snprintf(out, n, "%s", name);
    return w > 0 && (size_t)w < n && out[0] == '/';
}

/* One architecture's load commands: rpaths first, then each library. */
static int walk_commands(tool_walk *w, const char *path, const unsigned char *cmds, size_t len, uint32_t ncmds, int swap,
                         const char (*rpaths)[1024], int nr, int depth) {
    enum { LC_LOAD = 0xc, LC_WEAK = 0x80000018, LC_REEXPORT = 0x8000001f, LC_LAZY = 0x20, LC_UPWARD = 0x80000023,
           LC_RPATH_ = 0x8000001c, LC_DYLD_ENV = 0x27 };
    char dir[1024];
    dir_of(path, dir, sizeof dir);
    char (*rp)[1024] = calloc(32, sizeof *rp);
    if (!rp) return 0;
    int n = 0, ok = 1;
    for (int pass = 0; pass < 2 && ok; pass++) {
        size_t off = 0;
        if (pass == 1) for (int i = 0; i < nr && n < 32; i++) memcpy(rp[n++], rpaths[i], 1024);
        for (uint32_t i = 0; i < ncmds && ok; i++) {
            if (off + 8 > len) { ok = 0; break; }
            uint32_t c = rd32(cmds + off, swap), sz = rd32(cmds + off + 4, swap);
            if (sz < 8 || off + sz > len) { ok = 0; break; }
            if (c == LC_DYLD_ENV) ok = 0;                /* the file sets DYLD_ variables itself */
            int lib = c == LC_LOAD || c == LC_WEAK || c == LC_REEXPORT || c == LC_LAZY || c == LC_UPWARD;
            if ((pass == 0 && c == LC_RPATH_) || (pass == 1 && lib)) {
                uint32_t so = sz >= 12 ? rd32(cmds + off + 8, swap) : sz;
                char name[1024], full[2048];
                size_t max = so < sz ? sz - so : 0, l = max ? strnlen((const char *)cmds + off + so, max) : 0;
                if (!l || l == max || l >= sizeof name) { ok = 0; break; }
                memcpy(name, cmds + off + so, l + 1);
                if (pass == 0) {
                    if (n >= 32) ok = 0;
                    else if (expand_load(name, dir, w->exe_dir, full, sizeof full)) kai_strlcpy(rp[n++], full, 1024);
                } else if (!of_macos(name)) {
                    struct stat st;
                    int found = 0;
                    if (!strncmp(name, "@rpath/", 7)) {
                        for (int k = 0; k < n && !found; k++) {
                            if (snprintf(full, sizeof full, "%s/%s", rp[k], name + 7) >= (int)sizeof full) continue;
                            found = of_macos(full) ? 2 : stat(full, &st) == 0;
                        }
                    } else if (expand_load(name, dir, w->exe_dir, full, sizeof full)) found = stat(full, &st) == 0;
                    if (found == 1) ok = walk_file(w, full, (const char (*)[1024])rp, n, depth + 1);
                    else if (!found && c != LC_WEAK) ok = 0;
                    if (!ok && !w->why[0]) snprintf(w->why, sizeof w->why, "a library couldn't be checked");
                }
            }
            off += sz;
        }
    }
    free(rp);
    return ok;
}

static int walk_slice(tool_walk *w, int fd, const char *path, long long at, const char (*rpaths)[1024], int nr, int depth) {
    unsigned char h[32];
    if (pread(fd, h, sizeof h, at) != (ssize_t)sizeof h) return 0;
    uint32_t m = rd32(h, 0);
    int swap = m == 0xcffaedfeu || m == 0xcefaedfeu, is64 = m == 0xfeedfacfu || m == 0xcffaedfeu;
    if (!swap && m != 0xfeedfacfu && m != 0xfeedfaceu) return 0;
    uint32_t ncmds = rd32(h + 16, swap), sz = rd32(h + 20, swap);
    if (!sz || sz > LOAD_CMDS_MAX || ncmds > 4096) return 0;
    unsigned char *cmds = malloc(sz);
    int ok = cmds && pread(fd, cmds, sz, at + (is64 ? 32 : 28)) == (ssize_t)sz &&
             walk_commands(w, path, cmds, sz, ncmds, swap, rpaths, nr, depth);
    free(cmds);
    return ok;
}

static uint32_t be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static int walk_file(tool_walk *w, const char *path, const char (*rpaths)[1024], int nr, int depth) {
    char real[PATH_MAX];
    if (depth > 16 || !way_unchanged(path, w->before) || !realpath(path, real) || strlen(real) >= 1024 ||
        !way_unchanged(real, w->before)) {
        if (!w->why[0]) snprintf(w->why, sizeof w->why, "a file changed after it started");
        return 0;
    }
    for (int i = 0; i < w->n; i++) if (!strcmp(w->f[i].path, real)) return 1;
    if (w->n >= TOOL_FILES_MAX) return 0;
    int fd = open(real, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return 0;
    tool_file *me = &w->f[w->n++];
    kai_strlcpy(me->path, real, sizeof me->path);
    struct stat a, z;
    unsigned char h[8 + 20 * 16];
    int ok = fstat(fd, &a) == 0 && S_ISREG(a.st_mode) && a.st_size > 32 && a.st_size <= TOOL_FILE_MAX &&
             (!w->before || ctime_ns(&a) < w->before) && kai_sha256_fd_hex(fd, me->hex) &&
             pread(fd, h, 8, 0) == 8;
    if (ok && be32(h) == 0xcafebabeu) {             /* universal: every architecture's libraries */
        uint32_t n = be32(h + 4);
        ok = n && n <= 16 && pread(fd, h, 8 + 20 * n, 0) == (ssize_t)(8 + 20 * n);
        for (uint32_t i = 0; ok && i < n; i++) ok = walk_slice(w, fd, real, be32(h + 8 + 20 * i + 8), rpaths, nr, depth);
    } else if (ok) ok = walk_slice(w, fd, real, 0, rpaths, nr, depth);
    ok = ok && fstat(fd, &z) == 0 && ctime_ns(&a) == ctime_ns(&z) && a.st_size == z.st_size;
    close(fd);
    if (!ok && !w->why[0]) snprintf(w->why, sizeof w->why, "it isn't a program Kai can check");
    return ok;
}

static int by_path(const void *a, const void *b) { return strcmp(((const tool_file *)a)->path, ((const tool_file *)b)->path); }

int kai_tool_fingerprint(const char *exe, long long before, unsigned long long dev, unsigned long long ino,
                         char out[65], int *files) {
    out[0] = '\0';
    if (files) *files = 0;
    if (!exe || exe[0] != '/') return 0;
    struct stat st;
    if (ino && (lstat(exe, &st) != 0 || (unsigned long long)st.st_ino != ino ||
                (unsigned long long)(uint32_t)st.st_dev != (unsigned long long)(uint32_t)dev)) return 0;
    tool_walk w;
    memset(&w, 0, sizeof w);
    w.f = calloc(TOOL_FILES_MAX, sizeof *w.f);
    if (!w.f) return 0;
    w.before = before;
    dir_of(exe, w.exe_dir, sizeof w.exe_dir);
    int ok = walk_file(&w, exe, NULL, 0, 0);
    if (ok) {
        /* the program's bytes first, then its libraries by path */
        qsort(w.f + 1, (size_t)(w.n - 1), sizeof *w.f, by_path);
        sb_t b;
        sb_init(&b);
        sb_addf(&b, "tool1\n%s\n", w.f[0].hex);
        for (int i = 1; i < w.n; i++) sb_addf(&b, "%s %s\n", w.f[i].hex, w.f[i].path);
        ok = !b.oom;
        if (ok) kai_sha256_hex(b.p, b.len, out);
        sb_free(&b);
        if (files) *files = w.n;
    }
    free(w.f);
    return ok;
}

/* Where the owner finds it: /opt/homebrew/bin/gh for
 * /opt/homebrew/Cellar/gh/2.76.1/bin/gh, so an update is noticed. */
void kai_tool_command_path(const char *exe, char *out, size_t n) {
    kai_strlcpy(out, exe ? exe : "", n);
    const char *c = exe ? strstr(exe, "/Cellar/") : NULL;
    if (!c) c = exe ? strstr(exe, "/Caskroom/") : NULL;
    const char *b = exe ? strrchr(exe, '/') : NULL;
    if (!c || !b) return;
    static const char *const D[] = {"bin", "sbin"};
    for (int i = 0; i < 2; i++) {
        char p[1200], r[PATH_MAX];
        snprintf(p, sizeof p, "%.*s/%s%s", (int)(c - exe), exe, D[i], b);
        if (realpath(p, r) && !strcmp(r, exe)) { kai_strlcpy(out, p, n); return; }
    }
}

int kai_env_injects(const char *name) {
    if (!name) return 0;
    return !strncmp(name, "DYLD_", 5) || !strcmp(name, "LD_PRELOAD");
}

int kai_env_injects_value(const char *name, const char *value) {
    if (!name || !value || !*value) return kai_env_injects(name) && value && *value;
    if (kai_env_injects(name)) return 1;
    static const char *const ANY[] = {"PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "NODE_PATH", "RUBYLIB", "PERL5LIB",
                                      "PERL5OPT", "CLASSPATH"};
    for (size_t i = 0; i < sizeof ANY / sizeof ANY[0]; i++) if (!strcmp(name, ANY[i])) return 1;
    /* settings people do use: only the ones that name code to load */
    if (!strcmp(name, "NODE_OPTIONS"))
        return strstr(value, "-r") || strstr(value, "--import") || strstr(value, "loader") || strstr(value, "--inspect") ||
               strstr(value, "--env-file");
    if (!strcmp(name, "RUBYOPT")) return strstr(value, "-r") || strstr(value, "-I");
    if (!strcmp(name, "JAVA_TOOL_OPTIONS") || !strcmp(name, "_JAVA_OPTIONS") || !strcmp(name, "JDK_JAVA_OPTIONS"))
        return strstr(value, "agent") || strstr(value, "-cp") || strstr(value, "classpath") || strstr(value, "module-path");
    return 0;
}

int kai_tool_day_id(const char *name, const char *exe, const char *script, char out[65]) {
    out[0] = '\0';
    if (!name || !*name || !exe || exe[0] != '/') return 0;
    const char *f = script && strchr(script, '/') ? script : exe;   /* python -m azure.cli: its own python */
    char real[PATH_MAX], hex[65] = "";
    if (f[0] != '/' || !realpath(f, real)) return 0;
    int fd = open(real, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return 0;
    struct stat st;
    int ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size <= TOOL_FILE_MAX && kai_sha256_fd_hex(fd, hex);
    close(fd);
    if (!ok) return 0;
    const char *b = strrchr(real, '/');
    int wrapper = b && !strcmp(b + 1, "gradle-wrapper.jar");        /* the same file in every project */
    sb_t s;
    sb_init(&s);
    sb_addf(&s, "day1\n%s\n%s\n%s\n%s\n", name, wrapper ? "" : real, script && f == exe ? script : "", hex);
    ok = !s.oom;
    if (ok) kai_sha256_hex(s.p, s.len, out);
    sb_free(&s);
    return ok;
}

/* ------------------------------------------------------------- Git blobs */

typedef struct { uint32_t h[5]; uint64_t len; unsigned char b[64]; size_t n; } sha1_ctx;
static uint32_t rol(uint32_t x, int k) { return (x << k) | (x >> (32 - k)); }
static void sha1_block(sha1_ctx *c, const unsigned char *p) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) w[i] = be32(p + 4 * i);
    for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = c->h[0], b = c->h[1], d = c->h[2], e = c->h[3], f = c->h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t g = i < 20 ? ((b & d) | (~b & e)) + 0x5a827999u : i < 40 ? (b ^ d ^ e) + 0x6ed9eba1u
                   : i < 60 ? ((b & d) | (b & e) | (d & e)) + 0x8f1bbcdcu : (b ^ d ^ e) + 0xca62c1d6u;
        uint32_t t = rol(a, 5) + g + f + w[i];
        f = e; e = d; d = rol(b, 30); b = a; a = t;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += d; c->h[3] += e; c->h[4] += f;
}
static void sha1_add(sha1_ctx *c, const void *d, size_t n) {
    const unsigned char *p = d;
    c->len += n;
    while (n) {
        size_t k = 64 - c->n;
        if (k > n) k = n;
        memcpy(c->b + c->n, p, k);
        c->n += k; p += k; n -= k;
        if (c->n == 64) { sha1_block(c, c->b); c->n = 0; }
    }
}

/* Git's name for a file with this content: SHA-1 of "blob <size>\0<content>". */
void kai_git_blob_id(const void *data, size_t n, char out[41]) {
    sha1_ctx c = {{0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u}, 0, {0}, 0};
    char head[40];
    int l = snprintf(head, sizeof head, "blob %zu", n);
    sha1_add(&c, head, (size_t)l + 1);
    sha1_add(&c, data, n);
    uint64_t bits = c.len * 8;
    unsigned char one = 0x80, zero = 0, lb[8];
    sha1_add(&c, &one, 1);
    while (c.n != 56) sha1_add(&c, &zero, 1);
    for (int i = 0; i < 8; i++) lb[i] = (unsigned char)(bits >> (56 - 8 * i));
    sha1_add(&c, lb, 8);
    for (int i = 0; i < 5; i++) snprintf(out + 8 * i, 9, "%08x", c.h[i]);
}

/* ------------------------------------------------------------- projects */

/* A folder that may be one project without a .git: not a folder that holds
 * many things, nor a hidden one in the home folder. */
static int may_be_project(const char *b, const char *home, size_t hl) {
    static const char *const MANY[] = {"Downloads", "Documents", "Desktop", "Library", "Projects", "projects", "src", "code", "Developer"};
    if (hl && !strncasecmp(b, home, hl) && b[hl] == '/') {
        const char *r = b + hl + 1;
        if (*r == '.') return 0;
        for (size_t i = 0; i < sizeof MANY / sizeof MANY[0]; i++) if (!strcmp(r, MANY[i])) return 0;
        return 1;
    }
    int parts = 0;
    for (const char *c = b; *c; c++) parts += *c == '/';
    if (!strncmp(b, "/private/var/folders/", 21)) return parts >= 7;    /* below a temporary folder */
    if (!strncmp(b, "/private/tmp/", 13)) return parts >= 3;
    if (!strncmp(b, "/usr/", 5) || !strncmp(b, "/etc", 4) || !strncmp(b, "/private/etc", 12) || !strncmp(b, "/Library", 8) ||
        !strncmp(b, "/System", 7) || !strncmp(b, "/opt/homebrew", 13) || !strncmp(b, "/Applications", 13)) return 0;
    return parts >= 2;
}

/* The nearest folder at or above path with a .git in it. Never the home
 * folder or anything above it: "this project" must not mean everything. */
int kai_project_root(const char *home, const char *path, char *out, size_t n) {
    if (n) out[0] = '\0';
    if (!path || path[0] != '/') return 0;
    char b[2048], g[2100], archive[2048] = "";
    static const char *const BUILD[] = {"configure", "configure.ac", "CMakeLists.txt", "Makefile", "Makefile.am", "meson.build",
                                        "package.json", "Cargo.toml", "go.mod", "pyproject.toml", "setup.py", "pom.xml",
                                        "build.gradle", "Gemfile", "Configure"};
    if (strlen(path) >= sizeof b) return 0;
    kai_strlcpy(b, path, sizeof b);
    size_t hl = home ? strlen(home) : 0;
    while (hl > 1 && home[hl - 1] == '/') hl--;
    for (char *s; (s = strrchr(b, '/')) && s != b; ) {
        *s = '\0';
        size_t l = strlen(b);
        if (hl && l <= hl && !strncasecmp(b, home, l) && (l == hl || home[l] == '/')) break;
        struct stat st;
        snprintf(g, sizeof g, "%s/.git", b);
        if (lstat(g, &st) == 0 && (S_ISDIR(st.st_mode) || S_ISREG(st.st_mode))) {
            kai_strlcpy(out, b, n);
            return l < n;
        }
        if (may_be_project(b, home, hl))
            for (size_t i = 0; i < sizeof BUILD / sizeof BUILD[0]; i++) {
                snprintf(g, sizeof g, "%s/%s", b, BUILD[i]);
                if (lstat(g, &st) == 0 && S_ISREG(st.st_mode)) { kai_strlcpy(archive, b, sizeof archive); break; }
            }
    }
    if (!archive[0] || strlen(archive) >= n) return 0;
    kai_strlcpy(out, archive, n);
    return 1;
}

int kai_path_in_project(const char *root, const char *path) {
    size_t l = root ? strlen(root) : 0;
    return l > 1 && path && !strncmp(path, root, l) && path[l] == '/' && !strstr(path + l, "/../");
}
