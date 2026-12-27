/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * 2.0.1: does an MCP settings file hold a live API key? Text in, answer out: no
 * file is opened here, so every format is unit-tested (tests/run_tests.c).
 */
#include "internal.h"
#include "cJSON.h"

#include <ctype.h>
#include <limits.h>
#include <string.h>
#include <strings.h>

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
                                       "/zed/settings.json"};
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

/* A string on its own (an argument, a URL): NAME=value, "Name: value", a URL's
 * query or user:password. */
static int mcp_string_holds_key(const char *s) {
    const char *u = strstr(s, "://");
    if (u) {
        const char *host = u + 3, *end = host + strcspn(host, "/?#"), *at = memchr(host, '@', (size_t)(end - host));
        const char *colon = at ? memchr(host, ':', (size_t)(at - host)) : NULL;
        if (colon && mcp_literal_value(colon + 1, (size_t)(at - colon - 1))) return 1;
        for (const char *q = strchr(end, '?'); q; q = strchr(q, '&')) {
            q++;
            size_t l = strcspn(q, "=&#");
            if (q[l] == '=' && mcp_secret_name(q, l) && mcp_literal_value(q + l + 1, strcspn(q + l + 1, "&#"))) return 1;
        }
        return 0;
    }
    size_t l = strcspn(s, "=:");
    return s[l] && mcp_secret_name(s, l) && mcp_literal_value(s + l + 1, strlen(s + l + 1));
}

static int mcp_pair_holds_key(const char *name, const char *v) {
    return (name && mcp_secret_name(name, strlen(name)) && mcp_literal_value(v, strlen(v))) || mcp_string_holds_key(v);
}

static int mcp_node_holds_key(const cJSON *o, int depth) {
    if (depth > 12) return 0;
    const char *prev = NULL;   /* "--api-key", "value" */
    for (const cJSON *c = o ? o->child : NULL; c; c = c->next) {
        if (cJSON_IsString(c) && c->valuestring) {
            const char *name = c->string ? c->string : prev && prev[0] == '-' ? prev : NULL;
            if (mcp_pair_holds_key(name, c->valuestring)) return 1;
            prev = c->valuestring;
        } else {
            prev = NULL;
            if (mcp_node_holds_key(c, depth + 1)) return 1;
        }
    }
    return 0;
}

/* The server lists, wherever they sit (~/.claude.json has one per project). */
static int mcp_json_holds_key(const cJSON *o, int depth) {
    if (depth > 12) return 0;
    for (const cJSON *c = o ? o->child : NULL; c; c = c->next) {
        if (!cJSON_IsObject(c) && !cJSON_IsArray(c)) continue;
        int servers = c->string && (!strcmp(c->string, "mcpServers") || !strcmp(c->string, "servers") ||
                                    !strcmp(c->string, "context_servers") || !strcmp(c->string, "mcp") ||
                                    !strcmp(c->string, "inputs"));
        if (servers ? mcp_node_holds_key(c, 0) : mcp_json_holds_key(c, depth + 1)) return 1;
    }
    return 0;
}

/* TOML (Codex, its [mcp_servers.*] tables) and JSON with comments: every quoted
 * string, with the name before its '=' or ':' or the string before it. */
static int mcp_text_holds_key(const char *t, int toml) {
    char name[96] = "", prev[96] = "", v[8200];
    int in = !toml;
    for (const char *line = t; *line;) {
        size_t ll = strcspn(line, "\n");
        const char *s = line, *e = line + ll;
        while (s < e && (*s == ' ' || *s == '\t')) s++;
        if (toml && s < e && *s == '[' && isalpha((unsigned char)s[strspn(s, "[")]))   /* a table, not an array */
            in = !strncmp(s + strspn(s, "["), "mcp_servers", 11);
        int comment = s < e && (toml ? *s == '#' : s[0] == '/' && s + 1 < e && s[1] == '/');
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
                if (mcp_pair_holds_key(name[0] ? name : prev[0] == '-' ? prev : NULL, v)) return 1;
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
    return 0;
}

int kai_mcp_settings_hold_key(const char *path, const char *txt) {
    size_t l = strlen(path);
    if (l > 5 && !strcasecmp(path + l - 5, ".toml")) return mcp_text_holds_key(txt, 1);
    cJSON *o = cJSON_Parse(txt);
    if (!o) return mcp_text_holds_key(txt, 0);
    int hit = mcp_json_holds_key(o, 0);
    cJSON_Delete(o);
    return hit;
}

int kai_mcp_agent_settings(const char *home, const char *path) {
    static const char *const HOME_FILES[] = {
        ".claude.json", ".cursor/mcp.json", ".codex/config.toml", ".gemini/settings.json", ".qwen/settings.json",
        ".codeium/windsurf/mcp_config.json", "Library/Application Support/Claude/claude_desktop_config.json",
        "Library/Application Support/Code/User/mcp.json",
    };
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
    static const char *const ENDS[] = {"/.mcp.json", "/.vscode/mcp.json", "/.cursor/mcp.json"};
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
