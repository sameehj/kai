/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
/*
 * 2.0 ".env: use, not see": the hook side, Claude Code only.
 *  - Read on a .env: Read is pointed at a masked copy (names kept, values
 *    hidden) that kai-mask makes; the copy is deleted after the call.
 *  - Edit / Write on a .env: denied, with `kai env add`.
 *  - A Write, Edit or Bash call holding a <kai-hidden: placeholder: denied,
 *    so a placeholder never overwrites a real value.
 *  - Bash reading .env: left to kai-mask (the hook's path check skips .env).
 *  - §3, PostToolUse: Grep, Glob, Read, WebFetch, WebSearch and MCP results
 *    with a value hidden (updatedToolOutput); Cursor's MCP results too
 *    (updated_mcp_tool_output, kai_envmask_mask_json). See the end of file.
 * Only when Claude Code runs its commands through Kai's kai-shell
 * (CLAUDE_CODE_SHELL_PREFIX). Only kai-mask reads .env: the hook never opens
 * one. No value reaches a record, a message or this process's output.
 */
#include "kai.h"
#include "internal.h"
#include "cJSON.h"

#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define KAI_SHELL_PATH "/usr/local/libexec/kai-shell"
#define KAI_MASK_PATH "/usr/local/libexec/kai-mask"

static const char *mask_bin(void) {
    const char *t = KAI_ENV_OVERRIDES ? getenv("KAI_MASK_BIN") : NULL;
    return t && *t == '/' ? t : KAI_MASK_PATH;
}

int kai_envmask_active(const char *source) {
    if (!source || strcmp(source, "claude") != 0) return 0;
    const char *pfx = getenv("CLAUDE_CODE_SHELL_PREFIX");
    if (!pfx || !*pfx) return 0;
    if (!strcmp(pfx, KAI_SHELL_PATH)) return 1;
    if (KAI_ENV_OVERRIDES) {   /* dev/test builds: a kai-shell from the checkout */
        const char *b = strrchr(pfx, '/');
        return b && !strcmp(b + 1, "kai-shell");
    }
    return 0;
}

static int is_env_rule(const char *rule) {
    if (!rule) return 0;
    const char *b = strrchr(rule, '/');
    b = b ? b + 1 : rule;
    return !strcmp(b, ".env") || !strcmp(b, ".env.*") || kai_mask_is_env_file(b);
}

int kai_envmask_skips_rule(const char *source, const char *rule) {
    return kai_envmask_active(source) && is_env_rule(rule);
}

/* any string in a JSON value holds needle */
static int json_has(const cJSON *v, const char *needle) {
    if (!v) return 0;
    if (cJSON_IsString(v) && v->valuestring && strstr(v->valuestring, needle)) return 1;
    for (const cJSON *c = v->child; c; c = c->next)
        if (json_has(c, needle)) return 1;
    return 0;
}

static void emit_pre(const char *decision, const char *reason, cJSON *updated) {
    cJSON *o = cJSON_CreateObject();
    cJSON *h = cJSON_CreateObject();
    cJSON_AddStringToObject(h, "hookEventName", "PreToolUse");
    cJSON_AddStringToObject(h, "permissionDecision", decision);
    if (reason) cJSON_AddStringToObject(h, "permissionDecisionReason", reason);
    if (updated) cJSON_AddItemToObject(h, "updatedInput", updated);
    cJSON_AddItemToObject(o, "hookSpecificOutput", h);
    char *s = cJSON_PrintUnformatted(o);
    if (s) { printf("%s\n", s); free(s); }
    cJSON_Delete(o);
}

static void record(const char *source, const char *decision, const char *rule, const char *detail,
                   const char *tool, const char *session, const char *cwd) {
    kai_audit_entry e = {source, "PreToolUse", decision, rule, detail, tool, NULL, NULL, session, cwd, NULL, NULL};
    kai_audit_write(&e);
}

/* Run kai-mask --view <path> into a new 0700 folder under /tmp; the copy's
 * path in out. 0 ok. The hook never reads the .env itself. */
static int masked_copy(const char *path, char *out, size_t n) {
    char dir[] = "/tmp/kai-masked-XXXXXX";
    if (!mkdtemp(dir)) return -1;
    chmod(dir, 0700);
    snprintf(out, n, "%s/env-values-hidden-by-kai.txt", dir);
    int fd = -1;
    pid_t c = fork();
    if (c < 0) { rmdir(dir); return -1; }
    if (c == 0) {
        fd = open(out, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd < 0) _exit(1);
        dup2(fd, 1);
        close(fd);
        execl(mask_bin(), "kai-mask", "--view", path, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    while (waitpid(c, &st, 0) < 0 && errno == EINTR) {}
    struct stat sb;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || stat(out, &sb) != 0 || sb.st_size == 0) {
        unlink(out);
        rmdir(dir);
        return -1;
    }
    return 0;
}

/* A masked copy made for an earlier Read: removed after use. */
void kai_envmask_cleanup(const char *path) {
    if (!path || strncmp(path, "/tmp/kai-masked-", 16) != 0 || strstr(path, "..")) return;
    const char *b = strrchr(path, '/');
    if (!b || strcmp(b + 1, "env-values-hidden-by-kai.txt") != 0) return;
    unlink(path);
    char dir[512];
    snprintf(dir, sizeof dir, "%.*s", (int)(b - path), path);
    rmdir(dir);
}

static const char *const ENV_EDIT_MSG =
    "Kai hides values in this file. To add a setting, run: `kai env add NAME=value`. "
    "To change a hidden value, ask the user.";

int kai_envmask_pretool(const cJSON *root, const char *source, const char *cwd, const char *session) {
    const cJSON *tv = cJSON_GetObjectItemCaseSensitive(root, "tool_name");
    const char *tool = cJSON_IsString(tv) ? tv->valuestring : NULL;
    const cJSON *ti = cJSON_GetObjectItemCaseSensitive(root, "tool_input");
    if (!tool || !kai_envmask_active(source)) return 0;
    int writes = !strcmp(tool, "Write") || !strcmp(tool, "Edit") || !strcmp(tool, "MultiEdit") ||
                 !strcmp(tool, "NotebookEdit");
    /* the placeholder guard */
    if ((writes || !strcmp(tool, "Bash")) && json_has(ti, "<kai-hidden:")) {
        emit_pre("deny", "Kai stopped this: it contains a <kai-hidden:...> placeholder, which stands for a value "
                         "Kai hides from you, not the value. Writing it would replace the real value. To add a "
                         "setting, run `kai env add NAME=value`; to change a hidden value, ask the user.", NULL);
        record(source, "block", "kai_hidden_placeholder", "a <kai-hidden:> placeholder in a write", tool, session, cwd);
        return 1;
    }
    const cJSON *fp = cJSON_GetObjectItemCaseSensitive(ti, "file_path");
    const char *path = cJSON_IsString(fp) ? fp->valuestring : NULL;
    if (!path || !kai_mask_is_env_file(path)) return 0;
    char full[2048];
    if (path[0] != '/' && cwd) snprintf(full, sizeof full, "%s/%s", cwd, path);
    else kai_strlcpy(full, path, sizeof full);
    if (writes) {
        emit_pre("deny", ENV_EDIT_MSG, NULL);
        record(source, "block", "env_values_hidden", "edit of a .env (values are hidden)", tool, session, cwd);
        return 1;
    }
    if (!strcmp(tool, "Read")) {
        char copy[600];
        if (masked_copy(full, copy, sizeof copy) != 0) return 0;   /* the old block decides */
        cJSON *u = cJSON_Duplicate(ti, 1);
        cJSON_ReplaceItemInObjectCaseSensitive(u, "file_path", cJSON_CreateString(copy));
        emit_pre("allow", "Kai shows this .env with its values hidden. Programs you run get the real ones.", u);
        record(source, "allow", "env_values_hidden", "read of a .env: names shown, values hidden", tool, session, cwd);
        return 1;
    }
    return 0;
}

/* kai env add NAME=value [--file <path>]: add a setting to this folder's
 * .env, or change one whose value isn't hidden. Never replaces a hidden
 * value; the rest of the file is kept byte for byte. Never prints a value. */
int kai_cmd_env(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[0], "add") != 0) {
        fprintf(stderr, "usage: kai env add NAME=value [--file <path>]\n");
        return 2;
    }
    const char *file = NULL;
    for (int i = 2; i + 1 < argc; i++) if (!strcmp(argv[i], "--file")) file = argv[i + 1];
    char path[1100];
    snprintf(path, sizeof path, "%s", file ? file : kai_mask_env_name());
    const char *eq = strchr(argv[1], '=');
    if (!eq || eq == argv[1]) { fprintf(stderr, "usage: kai env add NAME=value\n"); return 2; }
    char name[128];
    snprintf(name, sizeof name, "%.*s", (int)(eq - argv[1]), argv[1]);
    char msg[256];
    int rc = kai_env_add(path, name, eq + 1, msg, sizeof msg);
    if (rc == 0) printf("Kai %s in %s.\n", msg, path);
    else fprintf(stderr, "kai env add: %s\n", msg);
    return rc == 0 ? 0 : rc == 1 ? 3 : 1;
}

/* PostToolUse: the masked copy goes after the Read that used it. */
void kai_envmask_posttool(const cJSON *root) {
    const cJSON *ti = cJSON_GetObjectItemCaseSensitive(root, "tool_input");
    const cJSON *fp = cJSON_GetObjectItemCaseSensitive(ti, "file_path");
    if (cJSON_IsString(fp)) kai_envmask_cleanup(fp->valuestring);
}

/* ---- §3: values hidden in other tool results (PostToolUse) ----
 * Every string of a tool result goes through kai-mask --filter in one batch,
 * joined by a record separator (0x1e: in no value and no token format), so
 * the result keeps its shape. kai-mask, not the hook, reads the .env files
 * (the storage extension lets only a verified kai-mask read them for an
 * agent's tree). It gets no environment but the test-only file name: the
 * values hidden here are the project's .env values and the high-confidence
 * token formats, nothing guessed. If kai-mask can't run, the formats alone
 * are applied in-process. Nothing here prints, logs or records a value. */

#define MASK_SEP '\x1e'
#define MASK_MAX (16u << 20)

typedef struct { char *b; size_t n, cap; int ok, count; } mbuf;

static void mb_put(mbuf *s, const char *p, size_t n) {
    if (!s->ok) return;
    if (s->n + n + 1 > s->cap) {
        size_t c = s->cap ? s->cap : 4096;
        while (c < s->n + n + 1) c *= 2;
        if (c > MASK_MAX) { s->ok = 0; return; }
        char *nb = realloc(s->b, c);
        if (!nb) { s->ok = 0; return; }
        s->b = nb;
        s->cap = c;
    }
    memcpy(s->b + s->n, p, n);
    s->n += n;
    s->b[s->n] = '\0';
}

static void wipe(char *p, size_t n) {
    if (p) { memset(p, 0, n); free(p); }
}

/* the strings of v, in order (values only, not keys) */
static void collect(const cJSON *v, mbuf *s, int depth) {
    if (!v || depth > 64) { if (v) s->ok = 0; return; }
    if (cJSON_IsString(v) && v->valuestring) {
        if (strchr(v->valuestring, MASK_SEP)) { s->ok = 0; return; }
        if (s->count++) { char c = MASK_SEP; mb_put(s, &c, 1); }
        mb_put(s, v->valuestring, strlen(v->valuestring));
        return;
    }
    for (const cJSON *c = v->child; c; c = c->next) collect(c, s, depth + 1);
}

/* the masked strings back, in the same order; the number changed */
static int put_back(cJSON *v, char **cur, char *end, int depth) {
    int changed = 0;
    if (!v || depth > 64) return 0;
    if (cJSON_IsString(v) && v->valuestring) {
        char *sep = memchr(*cur, MASK_SEP, (size_t)(end - *cur));
        char *stop = sep ? sep : end;
        size_t n = (size_t)(stop - *cur);
        if (strlen(v->valuestring) != n || memcmp(v->valuestring, *cur, n) != 0) {
            char save = *stop;
            *stop = '\0';
            char *old = v->valuestring;
            size_t on = strlen(old);
            /* cJSON_SetValuestring may reuse the buffer; a new one is made here
             * so the old value can be wiped */
            char *nv = strdup(*cur);
            *stop = save;
            if (nv) {
                v->valuestring = nv;
                memset(old, 0, on);
                cJSON_free(old);
                changed = 1;
            }
        }
        *cur = sep ? sep + 1 : end;
        return changed;
    }
    for (cJSON *c = v->child; c; c = c->next) changed += put_back(c, cur, end, depth + 1);
    return changed;
}

/* kai-mask --filter in cwd: in -> *out (caller wipes). 0 ok. */
static int run_filter(const char *cwd, const char *in, size_t n, char **out, size_t *outn) {
    int pi[2], po[2];
    if (pipe(pi) != 0) return -1;
    if (pipe(po) != 0) { close(pi[0]); close(pi[1]); return -1; }
    char envname[300] = "";
    const char *t = KAI_ENV_OVERRIDES ? getenv("KAI_TEST_ENV_NAME") : NULL;
    if (t && *t && strlen(t) < 200) snprintf(envname, sizeof envname, "KAI_TEST_ENV_NAME=%s", t);
    char *envp[] = {envname[0] ? envname : NULL, NULL};
    fflush(NULL);
    pid_t c = fork();
    if (c < 0) { close(pi[0]); close(pi[1]); close(po[0]); close(po[1]); return -1; }
    if (c == 0) {
        dup2(pi[0], 0);
        dup2(po[1], 1);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 2); close(dn); }
        close(pi[0]); close(pi[1]); close(po[0]); close(po[1]);
        if (!cwd || chdir(cwd) != 0) _exit(126);
        execle(mask_bin(), "kai-mask", "--filter", (char *)NULL, envp);
        _exit(127);
    }
    close(pi[0]);
    close(po[1]);
    void (*old)(int) = signal(SIGPIPE, SIG_IGN);
    /* kai-mask reads all of its input before it writes: no deadlock */
    size_t w = 0;
    while (w < n) {
        ssize_t k = write(pi[1], in + w, n - w);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        w += (size_t)k;
    }
    close(pi[1]);
    mbuf r = {NULL, 0, 0, 1, 0};
    char tmp[16384];
    for (;;) {
        ssize_t k = read(po[0], tmp, sizeof tmp);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        mb_put(&r, tmp, (size_t)k);
    }
    memset(tmp, 0, sizeof tmp);
    close(po[0]);
    int st = 0;
    while (waitpid(c, &st, 0) < 0 && errno == EINTR) {}
    signal(SIGPIPE, old);
    if (w != n || !r.ok || !WIFEXITED(st) || WEXITSTATUS(st) != 0) { wipe(r.b, r.cap); return -1; }
    if (!r.b) { r.b = strdup(""); r.cap = 1; if (!r.b) return -1; }
    *out = r.b;
    *outn = r.n;
    return 0;
}

int kai_envmask_mask_json(cJSON *v, const char *cwd) {
    if (!v) return 0;
    int st = kai_state_observed();   /* paused or off: shown as is, like kai-mask's commands */
    if (st == KAI_STATE_PAUSED || st == KAI_STATE_OFF) return 0;
    mbuf s = {NULL, 0, 0, 1, 0};
    collect(v, &s, 0);
    if (!s.ok || !s.count || !s.b) { wipe(s.b, s.cap); return 0; }
    char *o = NULL;
    size_t on = 0;
    if (run_filter(cwd, s.b, s.n, &o, &on) != 0) {
        kai_mask *m = kai_mask_new();   /* formats only: this process reads no .env */
        o = m ? kai_mask_apply(m, s.b, s.n, &on) : NULL;
        kai_mask_free(m);
    }
    int changed = 0;
    if (o && (on != s.n || memcmp(o, s.b, on) != 0)) {
        /* as many strings back as went out, or nothing is changed */
        int parts = 1;
        for (size_t i = 0; i < on; i++) if (o[i] == MASK_SEP) parts++;
        if (parts == s.count && !memchr(o, '\0', on)) {
            char *cur = o;
            changed = put_back(v, &cur, o + on, 0);
        }
    }
    if (o) wipe(o, on);
    wipe(s.b, s.cap);
    return changed;
}

static int masks_tool(const char *tool, const cJSON *ti, const cJSON *resp) {
    if (!tool) return 0;
    if (!strncmp(tool, "mcp__", 5)) return 1;
    if (!strcmp(tool, "Grep") || !strcmp(tool, "Glob") || !strcmp(tool, "WebFetch") ||
        !strcmp(tool, "WebSearch"))
        return 1;
    if (!strcmp(tool, "Read")) {
        const cJSON *fp = cJSON_GetObjectItemCaseSensitive(ti, "file_path");
        if (cJSON_IsString(fp) && kai_mask_is_env_file(fp->valuestring)) return 0;   /* a masked copy already */
        /* text results only (the shape checked live): images, PDFs and notebooks are left alone */
        const cJSON *ty = cJSON_GetObjectItemCaseSensitive(resp, "type");
        return cJSON_IsString(ty) && !strcmp(ty->valuestring, "text");
    }
    return 0;
}

cJSON *kai_envmask_posttool_mask(const cJSON *root, const char *source, const char *cwd) {
    if (!kai_envmask_active(source) || !cwd) return NULL;
    const cJSON *tv = cJSON_GetObjectItemCaseSensitive(root, "tool_name");
    const cJSON *ti = cJSON_GetObjectItemCaseSensitive(root, "tool_input");
    const cJSON *resp = cJSON_GetObjectItemCaseSensitive(root, "tool_response");
    if (!resp || !masks_tool(cJSON_IsString(tv) ? tv->valuestring : NULL, ti, resp)) return NULL;
    cJSON *copy = cJSON_Duplicate(resp, 1);
    if (!copy) return NULL;
    if (kai_envmask_mask_json(copy, cwd) > 0) return copy;
    cJSON_Delete(copy);
    return NULL;
}
