/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * 2.0.1: does an MCP settings file hold a live API key? Text in, answer out: no
 * file is opened here, so every format is unit-tested (tests/run_tests.c).
 */
#include "internal.h"
#include "cJSON.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

static int ends_with(const char *s, const char *suf) {
    size_t a = strlen(s), b = strlen(suf);
    return a >= b && !strcmp(s + a - b, suf);
}

/* ---- 2.0.1: API keys in MCP settings files ----
 * These files hold live keys whose format no scanner knows ("FOO_API_KEY":
 * "9f2c..."), so here a secret's name with a literal value is enough. A
 * reference (${VAR}, {env:X}, op://...) or a placeholder isn't a key. */
int kai_mcp_settings_file(const char *path) {
    static const char *const BASES[] = {".mcp.json", "mcp.json", "mcp_config.json", "mcp_settings.json",
                                        "mcp-config.json", "cline_mcp_settings.json", "claude_desktop_config.json",
                                        ".claude.json", "opencode.json", "opencode.jsonc"};
    static const char *const ENDS[] = {"/.gemini/settings.json", "/.qwen/settings.json", "/.codex/config.toml",
                                       "/.grok/config.toml", "/zed/settings.json"};
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    for (size_t i = 0; i < sizeof BASES / sizeof BASES[0]; i++) if (!strcasecmp(b, BASES[i])) return 1;
    size_t l = strlen(path);
    for (size_t i = 0; i < sizeof ENDS / sizeof ENDS[0]; i++) {
        size_t e = strlen(ENDS[i]);
        if (l >= e && !strcasecmp(path + l - e, ENDS[i])) return 1;
    }
    return 0;
}

/* API_KEY, --auth-token, Authorization, x-api-key, GITHUB_PAT; not KEY_FILE. */
static int mcp_secret_name(const char *s, size_t n) {
    char u[96];
    while (n && *s == '-') { s++; n--; }
    if (!n || n >= sizeof u) return 0;
    for (size_t i = 0; i < n; i++) {
        u[i] = s[i] == '-' || s[i] == '.' ? '_' : (char)toupper((unsigned char)s[i]);
        if (!isalnum((unsigned char)u[i]) && u[i] != '_') return 0;
    }
    u[n] = '\0';
    static const char *const NOT[] = {"PUBLIC_KEY", "_VAR", "_VARS", "_ENV", "_FILE", "_PATH", "_DIR", "_URL", "_URI", "_NAME", "_ID", "_HELPER", "_TYPE"};
    for (size_t i = 0; i < sizeof NOT / sizeof NOT[0]; i++) if (ends_with(u, NOT[i])) return 0;
    static const char *const MARK[] = {"APIKEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE",
                                       "CREDENTIAL", "AUTHORIZATION", "COOKIE", "BEARER"};
    for (size_t i = 0; i < sizeof MARK / sizeof MARK[0]; i++) if (strstr(u, MARK[i])) return 1;
    return !strcmp(u, "KEY") || !strcmp(u, "AUTH") || ends_with(u, "_KEY") || ends_with(u, "_AUTH") ||
           ends_with(u, "_PAT") || ends_with(u, "_PASS");
}

/* Who gets each key found; NULL: the first one is answer enough. */
typedef struct { kai_mcp_value_fn fn; void *ctx; } mcp_sink;

static int mcp_literal_value(const char *v, size_t n) {
    static const char *const SCHEME[] = {"Bearer ", "Basic ", "Token "};
    while (n && *v == ' ') { v++; n--; }
    for (size_t i = 0; i < sizeof SCHEME / sizeof SCHEME[0]; i++) {
        size_t l = strlen(SCHEME[i]);
        if (n > l && !strncasecmp(v, SCHEME[i], l)) { v += l; n -= l; break; }
    }
    if (n < 8 || n > 8192 || strchr("$<{%/~.*", *v)) return 0;
    char t[128];
    size_t k = n < sizeof t - 1 ? n : sizeof t - 1;
    int same = 1;
    for (size_t i = 0; i < n; i++) {
        if (v[i] == ' ' || v[i] == '\n') return 0;   /* words, not a key */
        if (v[i] != v[0]) same = 0;
    }
    for (size_t i = 0; i < k; i++) t[i] = (char)tolower((unsigned char)v[i]);
    t[k] = '\0';
    if (same || strstr(t, "${") || strstr(t, "{{") || strstr(t, "://")) return 0;
    static const char *const FAKE[] = {"your", "xxxx", "replace", "changeme", "change-me", "placeholder", "example",
                                       "redacted", "insert", "undefined"};
    for (size_t i = 0; i < sizeof FAKE / sizeof FAKE[0]; i++) if (!strncmp(t, FAKE[i], strlen(FAKE[i]))) return 0;
    return !strstr(t, "your-") && !strstr(t, "your_") && !strstr(t, "-here") && !strstr(t, "_here");
}

/* A literal key: hand its value (without "Bearer ") to the sink. */
static int mcp_found(const mcp_sink *k, const char *name, size_t nn, const char *v, size_t n) {
    static const char *const SCHEME[] = {"Bearer ", "Basic ", "Token "};
    if (!mcp_literal_value(v, n)) return 0;
    if (!k) return 1;
    while (n && *v == ' ') { v++; n--; }
    for (size_t i = 0; i < sizeof SCHEME / sizeof SCHEME[0]; i++) {
        size_t l = strlen(SCHEME[i]);
        if (n > l && !strncasecmp(v, SCHEME[i], l)) { v += l; n -= l; break; }
    }
    char label[96], val[8200];
    while (nn && *name == '-') { name++; nn--; }
    snprintf(label, sizeof label, "%.*s", (int)(nn < sizeof label ? nn : sizeof label - 1), name);
    if (n >= sizeof val) return 1;
    memcpy(val, v, n);
    val[n] = '\0';
    k->fn(k->ctx, label[0] ? label : "key", val);
    memset(val, 0, n);
    return 1;
}

/* A string on its own (an argument, a URL): NAME=value, "Name: value", a URL's
 * query or user:password. */
static int mcp_string_holds_key(const char *s, const mcp_sink *k) {
    int hit = 0;
    const char *u = strstr(s, "://");
    if (u) {
        const char *host = u + 3, *end = host + strcspn(host, "/?#"), *at = memchr(host, '@', (size_t)(end - host));
        const char *colon = at ? memchr(host, ':', (size_t)(at - host)) : NULL;
        if (colon && mcp_found(k, "password", 8, colon + 1, (size_t)(at - colon - 1))) { if (!k) return 1; hit = 1; }
        for (const char *q = strchr(end, '?'); q; q = strchr(q, '&')) {
            q++;
            size_t l = strcspn(q, "=&#");
            if (q[l] == '=' && mcp_secret_name(q, l) && mcp_found(k, q, l, q + l + 1, strcspn(q + l + 1, "&#"))) {
                if (!k) return 1;
                hit = 1;
            }
        }
        return hit;
    }
    size_t l = strcspn(s, "=:");
    return s[l] && mcp_secret_name(s, l) && mcp_found(k, s, l, s + l + 1, strlen(s + l + 1));
}

static int mcp_pair_holds_key(const char *name, const char *v, const mcp_sink *k) {
    return (name && mcp_secret_name(name, strlen(name)) && mcp_found(k, name, strlen(name), v, strlen(v))) ||
           mcp_string_holds_key(v, k);
}

static int mcp_node_holds_key(const cJSON *o, int depth, const mcp_sink *k) {
    int hit = 0;
    if (depth > 12) return 0;
    const char *prev = NULL;   /* "--api-key", "value" */
    for (const cJSON *c = o ? o->child : NULL; c; c = c->next) {
        if (cJSON_IsString(c) && c->valuestring) {
            const char *name = c->string ? c->string : prev && prev[0] == '-' ? prev : NULL;
            if (mcp_pair_holds_key(name, c->valuestring, k)) { if (!k) return 1; hit = 1; }
            prev = c->valuestring;
        } else {
            prev = NULL;
            if (mcp_node_holds_key(c, depth + 1, k)) { if (!k) return 1; hit = 1; }
        }
    }
    return hit;
}

/* The server lists, wherever they sit (~/.claude.json has one per project). */
static int mcp_json_holds_key(const cJSON *o, int depth, const mcp_sink *k) {
    int hit = 0;
    if (depth > 12) return 0;
    for (const cJSON *c = o ? o->child : NULL; c; c = c->next) {
        if (!cJSON_IsObject(c) && !cJSON_IsArray(c)) continue;
        int servers = c->string && (!strcmp(c->string, "mcpServers") || !strcmp(c->string, "servers") ||
                                    !strcmp(c->string, "context_servers") || !strcmp(c->string, "mcp") ||
                                    !strcmp(c->string, "inputs"));
        if (servers ? mcp_node_holds_key(c, 0, k) : mcp_json_holds_key(c, depth + 1, k)) { if (!k) return 1; hit = 1; }
    }
    return hit;
}

/* TOML (Codex, its [mcp_servers.*] tables) and JSON with comments: every quoted
 * string, with the name before its '=' or ':' or the string before it. */
static int mcp_text_holds_key(const char *t, int toml, const mcp_sink *k) {
    int hit = 0;
    char name[96] = "", prev[96] = "", v[8200];
    int in = !toml;
    for (const char *line = t; *line;) {
        size_t ll = strcspn(line, "\n");
        const char *s = line, *e = line + ll;
        while (s < e && (*s == ' ' || *s == '\t')) s++;
        if (toml && s < e && *s == '[' && isalpha((unsigned char)s[strspn(s, "[")]))   /* a table, not an array */
            in = !strncmp(s + strspn(s, "["), "mcp_servers", 11);
        int comment = !k && s < e && (toml ? *s == '#' : s[0] == '/' && s + 1 < e && s[1] == '/');
        while (in && !comment && s < e) {
            if (*s == '"' || *s == '\'') {
                char q = *s++;
                size_t n = 0;
                while (s < e && *s != q) {
                    if (*s == '\\' && q == '"' && s + 1 < e) s++;
                    if (n + 1 < sizeof v) v[n++] = *s;
                    s++;
                }
                if (s < e) s++;
                v[n] = '\0';
                const char *a = s;
                while (a < e && *a == ' ') a++;
                if (a < e && (*a == ':' || *a == '=')) {   /* a quoted name */
                    kai_strlcpy(name, v, sizeof name);
                    s = a + 1;
                    continue;
                }
                if (mcp_pair_holds_key(name[0] ? name : prev[0] == '-' ? prev : NULL, v, k)) { if (!k) return 1; hit = 1; }
                kai_strlcpy(prev, v, sizeof prev);
                name[0] = '\0';
            } else if (isalnum((unsigned char)*s) || *s == '_') {   /* a bare name */
                size_t n = 0;
                while (s < e && (isalnum((unsigned char)*s) || strchr("_-.", *s))) {
                    if (n + 1 < sizeof name) name[n++] = *s;
                    s++;
                }
                name[n] = '\0';
                while (s < e && *s == ' ') s++;
                if (s < e && *s == '=') s++; else name[0] = '\0';
            } else {
                if (strchr("[]{}", *s)) { name[0] = '\0'; prev[0] = '\0'; }
                s++;
            }
        }
        line = *e ? e + 1 : e;
    }
    return hit;
}

static int mcp_settings_scan(const char *path, const char *txt, const mcp_sink *k) {
    size_t l = strlen(path);
    if (l > 5 && !strcasecmp(path + l - 5, ".toml")) return mcp_text_holds_key(txt, 1, k);
    cJSON *o = cJSON_Parse(txt);
    if (!o) return mcp_text_holds_key(txt, 0, k);
    int hit = mcp_json_holds_key(o, 0, k);
    cJSON_Delete(o);
    return hit;
}
int kai_mcp_settings_hold_key(const char *path, const char *txt) { return mcp_settings_scan(path, txt, NULL); }
int kai_mcp_settings_values(const char *path, const char *txt, kai_mcp_value_fn fn, void *ctx) {
    mcp_sink k = {fn, ctx};
    return mcp_settings_scan(path, txt, &k);
}

static const char *const HOME_FILES[] = {
    ".claude.json", ".cursor/mcp.json", ".codex/config.toml", ".grok/config.toml", ".gemini/settings.json",
    ".qwen/settings.json", ".codeium/windsurf/mcp_config.json",
    "Library/Application Support/Claude/claude_desktop_config.json", "Library/Application Support/Code/User/mcp.json",
};
static const char *const PROJECT_FILES[] = {".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".codex/config.toml",
                                            ".grok/config.toml"};

int kai_mcp_settings_list(const char *home, const char *cwd, char (*out)[1024], int max) {
    int n = 0;
    for (size_t i = 0; home && *home && i < sizeof HOME_FILES / sizeof HOME_FILES[0] && n < max; i++)
        snprintf(out[n++], 1024, "%s/%s", home, HOME_FILES[i]);
    char up[1024];
    kai_strlcpy(up, cwd ? cwd : "", sizeof up);
    for (int d = 0; d < 40 && up[0] == '/' && up[1]; d++) {
        if (home && !strcmp(up, home)) break;   /* the home's own files are listed above */
        for (size_t i = 0; i < sizeof PROJECT_FILES / sizeof PROJECT_FILES[0] && n < max; i++) {
            snprintf(out[n], 1024, "%s/%s", up, PROJECT_FILES[i]);
            struct stat st;
            if (stat(out[n], &st) == 0 && S_ISREG(st.st_mode)) n++;
        }
        char g[1100];
        struct stat st;
        snprintf(g, sizeof g, "%s/.git", up);
        if (stat(g, &st) == 0) break;   /* the project's top */
        char *sl = strrchr(up, '/');
        if (!sl || sl == up) break;
        *sl = '\0';
    }
    return n;
}

int kai_mcp_agent_settings(const char *home, const char *path) {
    size_t hl = home ? strlen(home) : 0;
    while (hl > 1 && home[hl - 1] == '/') hl--;
    if (!path) return 0;
    if (hl && !strncasecmp(path, home, hl) && path[hl] == '/') {
        const char *rel = path + hl + 1;
        for (size_t i = 0; i < sizeof HOME_FILES / sizeof HOME_FILES[0]; i++)
            if (!strcasecmp(rel, HOME_FILES[i])) return 1;
        /* Claude Code's own copies of ~/.claude.json */
        if (!strncasecmp(rel, ".claude.json.", 13) || !strncasecmp(rel, ".claude/backups/.claude.json.", 29)) return 1;
    }
    static const char *const ENDS[] = {"/.mcp.json", "/.vscode/mcp.json", "/.cursor/mcp.json", "/.codex/config.toml",
                                       "/.grok/config.toml"};
    size_t l = strlen(path);
    for (size_t i = 0; i < sizeof ENDS / sizeof ENDS[0]; i++) {
        size_t e = strlen(ENDS[i]);
        if (l > e && !strcasecmp(path + l - e, ENDS[i])) return 2;
    }
    return 0;
}

static int kai_codex_handler(const cJSON *h) {
    const char *c = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(h, "command"));
    return c && strstr(c, " hook codex");
}

/* Codex keeps the trust in config.toml, under "<hooks.json>:<event>:<group>:
 * <place>". Read only: Kai never writes it. */
int kai_codex_trust_in(const char *hooks, const char *hooks_path, const char *config) {
    cJSON *root = hooks ? cJSON_Parse(hooks) : NULL;
    const cJSON *list = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "hooks"), "PreToolUse"), *g, *h;
    int gi = 0, hi = 0, found = 0;
    cJSON_ArrayForEach(g, list) {
        hi = 0;
        cJSON_ArrayForEach(h, cJSON_GetObjectItemCaseSensitive(g, "hooks")) {
            if (kai_codex_handler(h)) { found = 1; break; }
            hi++;
        }
        if (found) break;
        gi++;
    }
    cJSON_Delete(root);
    if (!found) return KAI_CODEX_NO_HOOKS;
    char key[PATH_MAX + 64];
    snprintf(key, sizeof key, "%s:pre_tool_use:%d:%d", hooks_path ? hooks_path : "", gi, hi);
    for (const char *p = config ? strstr(config, key) : NULL; p; p = strstr(p + 1, key)) {
        const char *next = strstr(p, "\n["), *t = strstr(p, "trusted_hash");
        if (t && (!next || t < next)) return KAI_CODEX_WAITING;   /* trusted; whether it ran is hookseen's to say */
    }
    return KAI_CODEX_REVIEW;
}

/* ---- 2.0.1: an MCP server reads the .env in its own folder ----
 * The server is the program an agent started from its settings: same command
 * line, word for word. The settings are protected from what the AI runs, so
 * the AI can't add a line that makes its own script a server. */
static const char *leaf(const char *s) { const char *b = strrchr(s, '/'); return b ? b + 1 : s; }

/* argv is the server's own: [command, args...], or an interpreter in front of
 * it (npx is a node script, uvx a Python one). */
static int server_argv_matches(const char *cmd, const char *const *args, int na, const char *const *argv, int argc) {
    if (argc < na + 1) return 0;
    for (int i = 0; i < na; i++) if (strcmp(args[i], argv[argc - na + i])) return 0;
    int at = argc - na - 1;
    if (at > 1) return 0;
    const char *a = argv[at];
    return strchr(cmd, '/') ? !strcmp(a, cmd) || !strcmp(leaf(a), leaf(cmd)) : !strcmp(leaf(a), cmd);
}

/* The folder of the server: its script's (or the folder named in its
 * arguments, or its cwd setting), up to the nearest package file. */
static int server_folder(const char *word, const char *cwd, char *out, size_t n) {
    char full[PATH_MAX], real[PATH_MAX];
    struct stat st;
    if (!word || !*word || *word == '-') return 0;
    if (word[0] == '/') kai_strlcpy(full, word, sizeof full);
    else if (cwd && *cwd && (strchr(word, '/') || strchr(word, '.'))) snprintf(full, sizeof full, "%s/%s", cwd, word);
    else return 0;
    if (!realpath(full, real) || stat(real, &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode)) { char *sl = strrchr(real, '/'); if (!sl || sl == real) return 0; *sl = '\0'; }
    static const char *const TOP[] = {"package.json", "pyproject.toml", "requirements.txt", "go.mod", "Cargo.toml", ".git"};
    char up[PATH_MAX];
    kai_strlcpy(up, real, sizeof up);
    for (int d = 0; d < 5; d++) {
        for (size_t i = 0; i < sizeof TOP / sizeof TOP[0]; i++) {
            char t[PATH_MAX + 32];
            snprintf(t, sizeof t, "%s/%s", up, TOP[i]);
            if (stat(t, &st) == 0) { kai_strlcpy(out, up, n); return 1; }
        }
        char *sl = strrchr(up, '/');
        if (!sl || sl == up) break;
        *sl = '\0';
    }
    kai_strlcpy(out, real, n);
    return 1;
}

static int env_in_folder(const char *env, const char *dir, const char *home) {
    char rh[PATH_MAX];
    size_t l = strlen(dir);
    if (l < 2 || (home && (!strcmp(dir, home) || (realpath(home, rh) && !strcmp(dir, rh))))) return 0;
    if (strncmp(env, dir, l) || env[l] != '/') return 0;
    return !strstr(env + l, "/../");
}

#define MCP_ARGS 64
typedef struct { char *cmd, *cwd, *args[MCP_ARGS]; int na; } mcp_server;
static void server_free(mcp_server *s) {
    free(s->cmd); free(s->cwd);
    for (int i = 0; i < s->na; i++) free(s->args[i]);
    memset(s, 0, sizeof *s);
}

static int server_owns(const mcp_server *s, const char *home, const char *const *argv, int argc, const char *cwd, const char *env) {
    char dir[PATH_MAX];
    if (!s->cmd || !server_argv_matches(s->cmd, (const char *const *)s->args, s->na, argv, argc)) return 0;
    if (s->cwd && server_folder(s->cwd, NULL, dir, sizeof dir) && env_in_folder(env, dir, home)) return 1;
    if (strchr(s->cmd, '/') && server_folder(s->cmd, cwd, dir, sizeof dir) && env_in_folder(env, dir, home)) return 1;
    for (int i = 0; i < s->na; i++)
        if (server_folder(s->args[i], cwd, dir, sizeof dir) && env_in_folder(env, dir, home)) return 1;
    return 0;
}

static int json_server_owns(const cJSON *o, int depth, const char *home, const char *const *argv, int argc, const char *cwd,
                            const char *env) {
    for (const cJSON *c = o && depth < 12 ? o->child : NULL; c; c = c->next) {
        if (!cJSON_IsObject(c)) continue;
        int list = c->string && (!strcmp(c->string, "mcpServers") || !strcmp(c->string, "servers"));
        const cJSON *v;
        if (list) cJSON_ArrayForEach(v, c) {
            const cJSON *cmd = cJSON_GetObjectItemCaseSensitive(v, "command"), *w = cJSON_GetObjectItemCaseSensitive(v, "cwd"), *a;
            if (!cJSON_IsString(cmd)) continue;
            mcp_server s = {strdup(cmd->valuestring), cJSON_IsString(w) ? strdup(w->valuestring) : NULL, {0}, 0};
            int ok = 1;
            cJSON_ArrayForEach(a, cJSON_GetObjectItemCaseSensitive(v, "args")) {
                if (!cJSON_IsString(a) || s.na == MCP_ARGS) { ok = 0; break; }
                s.args[s.na++] = strdup(a->valuestring);
            }
            ok = ok && server_owns(&s, home, argv, argc, cwd, env);
            server_free(&s);
            if (ok) return 1;
        }
        else if (json_server_owns(c, depth + 1, home, argv, argc, cwd, env)) return 1;
    }
    return 0;
}

/* The strings of one TOML value ("x" or ["a", "b"], over several lines too). */
static int toml_strings(const char **pp, char **out, int max) {
    const char *p = *pp;
    int n = 0, depth = 0;
    for (; *p; p++) {
        if (*p == '[') depth++;
        else if (*p == ']') { if (--depth <= 0) { p++; break; } }
        else if (*p == '#') { while (p[1] && p[1] != '\n') p++; }
        else if (*p == '\n' && !depth) break;
        else if (*p == '"' || *p == '\'') {
            char q = *p++, buf[1024];
            size_t k = 0;
            while (*p && *p != q && *p != '\n') {
                if (*p == '\\' && q == '"' && p[1]) p++;
                if (k + 1 < sizeof buf) buf[k++] = *p;
                p++;
            }
            buf[k] = '\0';
            if (*p != q || n == max) { *pp = p; return -1; }
            out[n++] = strdup(buf);
            if (!depth) { p++; break; }
        }
    }
    *pp = p;
    return n;
}

static int toml_server_owns(const char *t, const char *home, const char *const *argv, int argc, const char *cwd, const char *env) {
    mcp_server s = {0};
    int in = 0, bad = 0, own = 0;
    for (const char *p = t; !own;) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p == '[' || !*p) {
            own = in && !bad && server_owns(&s, home, argv, argc, cwd, env);
            server_free(&s);
            if (!*p) break;
            in = !strncmp(p, "[mcp_servers.", 13);
            bad = 0;
        } else if (in) {
            size_t l = strcspn(p, " \t=\n");
            const char *v = p + l;
            while (*v == ' ' || *v == '\t') v++;
            if (*v == '=') {
                v++;
                char *one[1] = {NULL};
                if (l == 7 && !strncmp(p, "command", 7)) { if (toml_strings(&v, one, 1) == 1 && !s.cmd) s.cmd = one[0]; else { free(one[0]); bad = 1; } }
                else if (l == 3 && !strncmp(p, "cwd", 3)) { if (toml_strings(&v, one, 1) == 1 && !s.cwd) s.cwd = one[0]; else { free(one[0]); bad = 1; } }
                else if (l == 4 && !strncmp(p, "args", 4) && !s.na) {
                    int k = toml_strings(&v, s.args, MCP_ARGS);
                    if (k < 0) { bad = 1; for (int i = 0; i < MCP_ARGS; i++) { free(s.args[i]); s.args[i] = NULL; } } else s.na = k;
                }
                p = v;
            }
        }
        p += strcspn(p, "\n");
    }
    return own;
}

/* A command line without its quotes, backslashes and blanks. */
static size_t squeeze(char *out, size_t cap, size_t n, const char *s) {
    for (; *s; s++) if (!strchr("'\"\\ \t", *s) && n + 1 < cap) out[n++] = *s;
    out[n] = '\0';
    return n;
}
int kai_mcp_same_command(const char *line, const char *const *argv, int argc) {
    static const char BAD[] = ";&|<>()`$\n";
    char a[8192], b[8192];
    size_t n = 0;
    if (!line || argc < 1 || strlen(line) >= sizeof a || strpbrk(line, BAD)) return 0;   /* one plain command only */
    for (int from = 0; from < 2 && from < argc; from++) {   /* npx: "node .../npx -y srv" */
        n = squeeze(b, sizeof b, 0, leaf(argv[from]));
        for (int i = from + 1; i < argc; i++) n = squeeze(b, sizeof b, n, argv[i]);
        const char *l = line;
        while (*l == ' ' || *l == '\'' || *l == '"') l++;
        size_t w = strcspn(l, " '\"");
        const char *cmd = l;
        for (size_t i = 0; i < w; i++) if (l[i] == '/') cmd = l + i + 1;
        squeeze(a, sizeof a, 0, cmd);
        if (n && !strcmp(a, b)) return 1;
    }
    return 0;
}

int kai_mcp_server_owns_env(const char *settings, const char *text, const char *home, const char *const *argv, int argc,
                            const char *cwd, const char *env) {
    if (!settings || !text || !argv || argc < 1 || !env || env[0] != '/') return 0;
    size_t l = strlen(settings);
    if (l > 5 && !strcasecmp(settings + l - 5, ".toml")) return toml_server_owns(text, home, argv, argc, cwd, env);
    cJSON *o = cJSON_Parse(text);
    int own = o ? json_server_owns(o, 0, home, argv, argc, cwd, env) : 0;
    cJSON_Delete(o);
    return own;
}
