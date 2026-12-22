/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
/*
 * 2.0 ".env: use, not see": the hook side, Claude Code only.
 *  - Read on a .env: Read is pointed at a masked copy (names kept, values
 *    hidden) that kai-mask makes; the copy is deleted after the call.
 *  - Edit / Write on a .env: denied, with `kai env add`.
 *  - A Write, Edit or Bash call holding a <kai-hidden: placeholder: denied,
 *    so a placeholder never overwrites a real value.
 *  - Bash reading .env: left to kai-mask (the hook's path check skips .env).
 * Only when Claude Code runs its commands through Kai's kai-shell
 * (CLAUDE_CODE_SHELL_PREFIX). Only kai-mask reads .env: the hook never opens
 * one. No value reaches a record, a message or this process's output.
 */
#include "kai.h"
#include "internal.h"
#include "cJSON.h"

#include <errno.h>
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
