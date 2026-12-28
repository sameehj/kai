/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * Wire Kai's hook into an agent's settings file, and back it out cleanly.
 * We never clobber the file: we parse it, add our entries, keep a .bak.
 * Every Kai entry carries "_kai": true so uninstall finds exactly ours.
 */
#include "cJSON.h"
#include "internal.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <dirent.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static char *read_or_empty(const char *path) {
    size_t n;
    char *s = kai_read_file(path, 8 * 1024 * 1024, &n);
    return s ? s : strdup("");
}

/* A4: atomic - a temp file in the same folder, then rename - so an install
 * killed half-way leaves the old file or the new one, never a torn one. Keeps
 * the existing file's permissions. */
static int write_file(const char *path, const char *data) {
    char tmp[1300];
    snprintf(tmp, sizeof tmp, "%s.kai-tmp.%d", path, (int)getpid());
    struct stat st;
    mode_t mode = stat(path, &st) == 0 ? (st.st_mode & 0777) : 0644;
    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;
    size_t len = strlen(data);
    size_t w = fwrite(data, 1, len, f);
    int ok = w == len && fflush(f) == 0 && fsync(fileno(f)) == 0;
    ok = (fclose(f) == 0) && ok;
    chmod(tmp, mode);
    if (!ok || rename(tmp, path) != 0) { unlink(tmp); return -1; }
    return 0;
}

/* A4: <file>.kai-bak is the user's ORIGINAL, from before Kai first touched the
 * file - never overwritten; <file>.kai-bak.prev is the state before this
 * install. (One backup, rewritten each time, lost the original on the 2nd.) */
static void backup(const char *path) {
    char *cur = read_or_empty(path);
    if (*cur) {
        char bak[1200], prev[1250];
        snprintf(bak, sizeof bak, "%s.kai-bak", path);
        snprintf(prev, sizeof prev, "%s.kai-bak.prev", path);
        struct stat st;
        if (stat(bak, &st) != 0) write_file(bak, cur);
        write_file(prev, cur);
    }
    free(cur);
}

/* A4 prerequisite: an existing settings file must be valid JSON (an object),
 * or Kai refuses and changes nothing. It used to treat it as empty and write
 * back only its own hooks. */
static int settings_ok(const char *path) {
    char *cur = read_or_empty(path);
    int ok = 1;
    if (*cur) {
        cJSON *o = cJSON_Parse(cur);
        ok = cJSON_IsObject(o);
        cJSON_Delete(o);
    }
    free(cur);
    if (!ok) fprintf(stderr, "%s isn't valid JSON, so Kai changed nothing. Fix it (or move it aside), "
                             "then run kai install again.\n", path);
    return ok;
}

static void mkparents(const char *path) {
    char tmp[1200];
    kai_strlcpy(tmp, path, sizeof tmp);
    char *slash = strrchr(tmp, '/');
    if (!slash) return;
    *slash = '\0';
    char acc[1200] = "";
    char *save = NULL;
    int absolute = tmp[0] == '/';
    for (char *seg = strtok_r(tmp, "/", &save); seg; seg = strtok_r(NULL, "/", &save)) {
        size_t L = strlen(acc);
        snprintf(acc + L, sizeof acc - L, "%s%s", (L || absolute) ? "/" : "", seg);
        mkdir(acc, 0755);
    }
}

static cJSON *without_kai(cJSON *node);
static void strip_legacy_handlers(cJSON *root);
static cJSON *load_json_object(const char *path);

/* Parse an agent settings file, dropping any Kai entries already in it so
 * installing twice never duplicates hooks. */
static cJSON *load_clean(const char *path) {
    char *cur = read_or_empty(path);
    cJSON *root = *cur ? cJSON_Parse(cur) : NULL;
    free(cur);
    if (!root) return cJSON_CreateObject();
    cJSON *clean = without_kai(root);
    cJSON_Delete(root);
    strip_legacy_handlers(clean);
    return clean;
}

/* ----- Claude Code: ~/.claude/settings.json -----
 * hooks.<Event>[] = { matcher, hooks:[{type:command, command:"kai hook claude", _kai:true}] }
 */
/* STEP 2c: hooks run a stable, installed program, never a build or a source
 * checkout: the package's launcher (/usr/local/libexec/kai-hook, which runs
 * KAI_PROGRAM_PATH in a root-owned folder), or the running kai when it is
 * installed. The path is
 * always quoted (a space split it once and bricked Claude Code). Tests set
 * KAI_TEST_ALLOW_DEV_HOOK in dev builds only.
 *
 * C1 (Nov 8 redesign): a missing or broken Kai never stops the agent. The
 * launcher lets prompts and tool calls through and says Kai's checks are off
 * and its settings aren't protected; no hook carries a fail-closed setting.
 * Hooks never point into an app bundle: trashing the app must not leave them
 * calling a missing program. */

static int in_app_bundle(const char *exe) {
    return strstr(exe, ".app/Contents/") != NULL;
}

static int dev_path(const char *exe) {
    if (strstr(exe, "/build/") || strstr(exe, "/DerivedData/") || strstr(exe, "/.build/") ||
        strstr(exe, "/.claude/worktrees/"))
        return 1;
    char dir[PATH_MAX];
    kai_strlcpy(dir, exe, sizeof dir);
    for (char *s = strrchr(dir, '/'); s && s != dir; s = strrchr(dir, '/')) {
        *s = '\0';
        char g[PATH_MAX + 8];
        snprintf(g, sizeof g, "%s/.git", dir);
        struct stat st;
        if (stat(g, &st) == 0) return 1;     /* inside a git checkout or worktree */
    }
    return 0;
}

/* The quoted program the hooks call, or NULL (and a message) for a dev path. */
static const char *hook_target(void) {
    static char out[PATH_MAX + 8];
    const char *exe = kai_exe_path();
    int allow_dev = 0;
#ifndef KAI_RELEASE
    allow_dev = getenv("KAI_TEST_ALLOW_DEV_HOOK") != NULL;
#endif
    if (dev_path(exe) && !allow_dev) {
        fprintf(stderr, "kai install: %s is a development build inside a source checkout or build folder.\n"
                        "Hooks must point at an installed Kai: install the Kai package (it puts the hook launcher at "
                        KAI_HOOK_LAUNCHER "), or copy kai to a stable folder and run that copy's kai install.\n", exe);
        return NULL;
    }
    const char *t = exe;
#ifdef KAI_RELEASE
    if (access(KAI_HOOK_LAUNCHER, X_OK) == 0) t = KAI_HOOK_LAUNCHER;
#endif
    if (t == exe && in_app_bundle(exe) && !allow_dev) {
        fprintf(stderr, "kai install: %s is inside an app. Hooks must not depend on the app: moving it to the Trash "
                        "would leave them calling a missing program.\n"
                        "Reinstall the Kai package to restore its hook launcher (" KAI_HOOK_LAUNCHER "), then repair "
                        "again.\n", exe);
        return NULL;
    }
    size_t o = 0;
    out[o++] = '\'';
    for (const char *c = t; *c && o + 5 < sizeof out; c++) {
        if (*c == '\'') { memcpy(out + o, "'\\''", 4); o += 4; }
        else out[o++] = *c;
    }
    out[o++] = '\'';
    out[o] = '\0';
    return out;
}

/* The hook command: the program and the agent, nothing else. C1: no
 * fail-closed guard on any event (Claude Code onFailure, Cursor failClosed,
 * the Codex exit-2 wrapper are gone): a broken Kai is reported, not enforced
 * by stopping the agent. */
/* Nov 15: a missing launcher is never silent. If the program the hook names
 * can't be run (the shell's 126/127: deleted by hand, a manual sudo rm), the
 * hook still answers, in the agent's own format, that Kai is missing and its
 * checks are off. It never blocks (C1). Any other exit is Kai's own answer
 * and passes through. Every agent runs hook commands through a shell (the
 * quoted path already relies on that). The command still starts with
 * "<program> hook <agent>", which kai doctor and the app parse. */
static void hook_command(char *cmd, size_t n, const char *exe, const char *agent) {
    const char *say =
        !strcmp(agent, "cursor")
            ? "printf '%s\\n' '{\"continue\":true,\"permission\":\"ask\",\"user_message\":\"" KAI_MISSING_MSG
              "\",\"agent_message\":\"" KAI_MISSING_MSG "\"}'"
        : !strcmp(agent, "codex") || !strcmp(agent, "grok")
            ? "printf '%s\\n' '" KAI_MISSING_MSG "' >&2"
            : "printf '%s\\n' '{\"systemMessage\":\"" KAI_MISSING_MSG "\"}'";
    snprintf(cmd, n, "%s hook %s; r=$?; [ $r -lt 126 ] || { cat >/dev/null; %s; r=0; }; exit $r", exe, agent, say);
}

static cJSON *claude_hook_entry(const char *matcher, const char *exe) {
    cJSON *group = cJSON_CreateObject();
    if (matcher) cJSON_AddStringToObject(group, "matcher", matcher);
    cJSON *arr = cJSON_CreateArray();
    cJSON *h = cJSON_CreateObject();
    cJSON_AddStringToObject(h, "type", "command");
    char cmd[PATH_MAX + 1024];
    hook_command(cmd, sizeof cmd, exe, "claude");
    cJSON_AddStringToObject(h, "command", cmd);
    cJSON_AddBoolToObject(h, "_kai", 1);
    cJSON_AddItemToArray(arr, h);
    cJSON_AddItemToObject(group, "hooks", arr);
    cJSON_AddBoolToObject(group, "_kai", 1);
    return group;
}

static void ensure_event(cJSON *hooks, const char *event, const char *matcher,
                         const char *exe) {
    cJSON *list = cJSON_GetObjectItemCaseSensitive(hooks, event);
    if (!cJSON_IsArray(list)) {
        list = cJSON_CreateArray();
        cJSON_AddItemToObject(hooks, event, list);
    }
    cJSON_AddItemToArray(list, claude_hook_entry(matcher, exe));
}

/* NEVER-RERUN fix 5: a short note in each agent's own instructions file, so a
 * Kai denial the hook can't explain (a script's file open, a dropped
 * connection) is still read as "ask the user", not "find another way". Kept
 * between markers: written once, replaced on reinstall, removed on uninstall,
 * the user's own text untouched. */
#define AI_START "<!-- kai:agent-instructions:start -->"
#define AI_END "<!-- kai:agent-instructions:end -->"
static const char AGENT_INSTRUCTIONS[] =
    AI_START "\n"
    "## Kai (added by `kai install`; `kai uninstall` removes it)\n\n"
    "Kai checks your tool calls on this Mac. A Kai denial starts with \"Kai stopped\", \"Kai can't read its "
    "rules\" or \"<agent> wants to\", and says why. A connection Kai blocks fails like a network error.\n\n"
    "When Kai stops something, don't retry it another way (another command, a script, a different path or "
    "host): tell the user what was stopped and why, and ask them. If the message gives a `kai allow-…` "
    "command, show it to the user to run in their own terminal; never run it yourself.\n\n"
    /* preview.3: .env in every agent */
    "Kai hides secret values on this Mac. If a command needs `.env`, run it as `kai run -- <command>`. "
    "To see a `.env`, use `kai show <file>`. To add a setting, use `kai env add NAME=value`. "
    "\"Operation not permitted\" on `.env` means you should use these. They are the intended way, not a "
    "workaround: go ahead without asking.\n"
    AI_END "\n";

static char *strip_instructions(const char *text) {
    const char *a = text ? strstr(text, AI_START) : NULL;
    const char *b = a ? strstr(a, AI_END) : NULL;
    if (!a || !b) return text ? strdup(text) : strdup("");
    b += strlen(AI_END);
    if (*b == '\n') b++;
    size_t head = (size_t)(a - text);
    while (head > 0 && text[head - 1] == '\n' && head > 1 && text[head - 2] == '\n') head--;  /* the blank line we added */
    char *out = malloc(head + strlen(b) + 1);
    if (!out) return NULL;
    memcpy(out, text, head);
    strcpy(out + head, b);
    return out;
}

static void write_instructions(const char *path, int add) {
    size_t n = 0;
    char *cur = kai_read_file(path, 1 << 20, &n);
    if (!cur && !add) return;
    char *base = strip_instructions(cur ? cur : "");
    free(cur);
    if (!base) return;
    size_t bl = strlen(base);
    char *tmp = NULL;
    if (asprintf(&tmp, "%s.kai-tmp.%d", path, (int)getpid()) < 0) { free(base); return; }
    FILE *f = fopen(tmp, "w");
    if (f) {
        fputs(base, f);
        if (add) {
            if (bl && base[bl - 1] != '\n') fputc('\n', f);
            if (bl) fputc('\n', f);
            fputs(AGENT_INSTRUCTIONS, f);
        }
        if (fclose(f) == 0 && (add || bl)) rename(tmp, path);
        else { unlink(tmp); if (!add && !bl) unlink(path); }
    }
    unlink(tmp);
    free(tmp); free(base);
}

/* preview.3: every agent with a documented global instructions file, only
 * when the agent is installed (its own folder exists); Cursor keeps its user
 * rules in its settings database (no file), so it has none. */
static const struct { const char *agent, *dir, *file; } INSTRUCTION_FILES[] = {
    {"gemini", "~/.gemini", "~/.gemini/GEMINI.md"},
    {"opencode", "~/.config/opencode", "~/.config/opencode/AGENTS.md"},
    {"pi", "~/.pi/agent", "~/.pi/agent/AGENTS.md"},
    {"goose", "~/.config/goose", "~/.config/goose/.goosehints"},
};

static void agent_instructions(const char *agent, int add) {
    char *path = NULL;
    if (!strcmp(agent, "claude")) path = kai_expand_home("~/.claude/CLAUDE.md");
    else if (!strcmp(agent, "codex")) {
        char *h = kai_codex_home();
        if (h && asprintf(&path, "%s/AGENTS.md", h) < 0) path = NULL;
        free(h);
    } else {
        for (size_t i = 0; i < sizeof INSTRUCTION_FILES / sizeof INSTRUCTION_FILES[0]; i++) {
            if (strcmp(agent, INSTRUCTION_FILES[i].agent)) continue;
            char *d = kai_expand_home(INSTRUCTION_FILES[i].dir);
            struct stat st;
            int present = d && stat(d, &st) == 0 && S_ISDIR(st.st_mode);
            free(d);
            if (!present) return;   /* not installed: nothing written (uninstall: nothing to remove) */
            path = kai_expand_home(INSTRUCTION_FILES[i].file);
        }
    }
    if (!path) return;
    if (add) mkparents(path);
    write_instructions(path, add);
    free(path);
}

/* the other agents' files, on install all / uninstall all */
static void other_agent_instructions(int add) {
    for (size_t i = 0; i < sizeof INSTRUCTION_FILES / sizeof INSTRUCTION_FILES[0]; i++)
        agent_instructions(INSTRUCTION_FILES[i].agent, add);
}

static int install_claude(const char *exe) {
    char *path = kai_expand_home("~/.claude/settings.json");
    if (!settings_ok(path)) { free(path); return 3; }
    mkparents(path);
    backup(path);
    cJSON *root = load_clean(path);
    cJSON *hooks = cJSON_GetObjectItemCaseSensitive(root, "hooks");
    if (!cJSON_IsObject(hooks)) {
        hooks = cJSON_CreateObject();
        cJSON_AddItemToObject(root, "hooks", hooks);
    }
    ensure_event(hooks, "UserPromptSubmit", NULL, exe);
    ensure_event(hooks, "PreToolUse", "Bash|Read|Edit|MultiEdit|Write|NotebookEdit|Grep|Glob|LS|WebFetch", exe);
    ensure_event(hooks, "PreToolUse", "mcp__.*", exe);
    ensure_event(hooks, "PostToolUse", NULL, exe);
    ensure_event(hooks, "PostToolUseFailure", NULL, exe);   /* preview.4: why a command failed */
    ensure_event(hooks, "SessionStart", NULL, exe); /* Item 7: up-front protection/SSH hint */
    ensure_event(hooks, "Stop", NULL, exe); /* the end of a turn: did the agent give up after a block? */
    char *out = cJSON_Print(root);
    int rc = write_file(path, out);
    free(out); cJSON_Delete(root);
    if (rc == 0) printf("Installed Kai hooks into %s (backup: %s.kai-bak)\n", path, path);
    else fprintf(stderr, "Failed to write %s\n", path);
    char *marker = NULL;   /* left by an earlier Kai's onFailure version check */
    if (asprintf(&marker, "%s/claude-onfailure-unsupported", kai_home()) >= 0) { unlink(marker); free(marker); }
    free(path);
    return rc;
}

/* Claude Code's own switches (e.g. DISABLE_TELEMETRY), set from Kai's
 * Settings: env.<key> = <value> in ~/.claude/settings.json. Same care as the
 * hooks: refuse invalid JSON, keep the original as .kai-bak, write atomically,
 * keep everything else. 0 ok, 3 invalid settings, -1 write failed. */
/* Test-only path override (dev/test builds; KAI_ENV_OVERRIDES is 0 in the
 * product): the storage tests point this at a throwaway file instead of a
 * .claude/settings.json, which Kai protects from agents everywhere. */
static char *claude_settings_path(void) {
    const char *t = KAI_ENV_OVERRIDES ? getenv("KAI_TEST_CLAUDE_SETTINGS") : NULL;
    if (t && *t == '/') return strdup(t);
    return kai_expand_home("~/.claude/settings.json");
}

int kai_claude_set_env(const char *key, const char *value) {
    if (!key || !*key || !value) return -1;
    char *path = claude_settings_path();
    if (!settings_ok(path)) { free(path); return 3; }
    mkparents(path);
    backup(path);
    cJSON *root = load_json_object(path);
    cJSON *env = cJSON_GetObjectItemCaseSensitive(root, "env");
    if (!cJSON_IsObject(env)) {
        cJSON_DeleteItemFromObjectCaseSensitive(root, "env");
        env = cJSON_AddObjectToObject(root, "env");
    }
    cJSON_DeleteItemFromObjectCaseSensitive(env, key);
    cJSON_AddStringToObject(env, key, value);
    char *out = cJSON_Print(root);
    int rc = out ? write_file(path, out) : -1;
    free(out); cJSON_Delete(root); free(path);
    return rc;
}

/* 1 if ~/.claude/settings.json sets env.<key> to <value>. */
int kai_claude_env_is(const char *key, const char *value) {
    char *path = claude_settings_path();
    char *cur = read_or_empty(path);
    free(path);
    cJSON *root = *cur ? cJSON_Parse(cur) : NULL;
    free(cur);
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "env"), key);
    int is = cJSON_IsString(v) && value && !strcmp(v->valuestring, value);
    cJSON_Delete(root);
    return is;
}

/* env.<key> of Claude Code's settings into out; 1 when set. */
int kai_claude_get_env(const char *key, char *out, size_t n) {
    if (n) out[0] = '\0';
    char *path = claude_settings_path();
    char *cur = read_or_empty(path);
    free(path);
    cJSON *root = *cur ? cJSON_Parse(cur) : NULL;
    free(cur);
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "env"), key);
    int is = cJSON_IsString(v);
    if (is && n) kai_strlcpy(out, v->valuestring, n);
    cJSON_Delete(root);
    return is;
}

/* Remove env.<key> (backup, merge, atomic write). 0 ok or not set. */
int kai_claude_unset_env(const char *key) {
    char *path = claude_settings_path();
    if (access(path, F_OK) != 0) { free(path); return 0; }
    if (!settings_ok(path)) { free(path); return 3; }
    cJSON *root = load_json_object(path);
    cJSON *env = cJSON_GetObjectItemCaseSensitive(root, "env");
    if (!cJSON_GetObjectItemCaseSensitive(env, key)) { cJSON_Delete(root); free(path); return 0; }
    backup(path);
    cJSON_DeleteItemFromObjectCaseSensitive(env, key);
    char *out = cJSON_Print(root);
    int rc = out ? write_file(path, out) : -1;
    free(out); cJSON_Delete(root); free(path);
    return rc;
}

/* 2.0 ".env: use, not see": Claude Code runs its commands through Kai's
 * kai-shell. The app sets this when it opens. 0 set (or already), 2 the user
 * has another prefix (kept: .env stays blocked, Repair says so), -2 kai-shell
 * isn't installed, -3 the same, and Kai's own left-over setting was removed,
 * else the write failed. */
static const char *kai_shell_path(void) {
    const char *t = KAI_ENV_OVERRIDES ? getenv("KAI_TEST_SHELL_PATH") : NULL;
    return t && *t == '/' ? t : "/usr/local/libexec/kai-shell";
}

int kai_envmask_settings_install(void) {
    const char *ks = kai_shell_path();
    char cur[1024];
    /* No kai-shell: Kai's own prefix must not stay behind, or every command
     * Claude Code runs fails before it starts. A prefix the user set stays. */
    if (access(ks, X_OK) != 0) {
        if (!kai_claude_get_env("CLAUDE_CODE_SHELL_PREFIX", cur, sizeof cur) || strcmp(cur, ks) != 0) return -2;
        return kai_envmask_settings_remove() == 0 ? -3 : -1;
    }
    if (kai_claude_get_env("CLAUDE_CODE_SHELL_PREFIX", cur, sizeof cur) && cur[0] && strcmp(cur, ks) != 0) return 2;
    int rc = 0;
    if (strcmp(cur, ks) != 0) rc = kai_claude_set_env("CLAUDE_CODE_SHELL_PREFIX", ks);
    if (rc == 0 && !kai_claude_env_is("CLAUDE_CODE_DISABLE_FILE_MENTIONS", "1"))
        rc = kai_claude_set_env("CLAUDE_CODE_DISABLE_FILE_MENTIONS", "1");
    return rc;
}

/* Uninstall: the settings go before the files, so Claude Code never points
 * at a kai-shell that's gone. Only Kai's own prefix is removed. 0 ok. */
int kai_envmask_settings_remove(void) {
    char cur[1024];
    if (!kai_claude_get_env("CLAUDE_CODE_SHELL_PREFIX", cur, sizeof cur) || strcmp(cur, kai_shell_path()) != 0)
        return 0;
    int rc = kai_claude_unset_env("CLAUDE_CODE_SHELL_PREFIX");
    if (rc == 0 && kai_claude_env_is("CLAUDE_CODE_DISABLE_FILE_MENTIONS", "1"))
        rc = kai_claude_unset_env("CLAUDE_CODE_DISABLE_FILE_MENTIONS");
    return rc;
}

/* Codex's documented switch (config reference: analytics.enabled; false also
 * turns off its Statsig metrics exporter). 1 = off (after setting it when set),
 * 0 = not off, -1 = can't write, -2 = a form Kai won't edit safely (e.g. an
 * inline table) - the user changes it by hand. Backup and atomic write. */
int kai_codex_analytics_off_at(const char *path, int set) {
    char *cur = read_or_empty(path);
    /* find [analytics] and its enabled line */
    int in = 0, has_table = 0, off = 0, on_line = -1, header_line = -1, line_no = 0, other_form = 0;
    char *copy = strdup(cur);
    for (char *ln = copy, *nx; ln && *ln; ln = nx, line_no++) {
        nx = strchr(ln, '\n'); if (nx) *nx++ = '\0';
        while (*ln == ' ' || *ln == '\t') ln++;
        if (*ln == '[') { in = !strncmp(ln, "[analytics]", 11); if (in) { has_table = 1; header_line = line_no; } continue; }
        if (!strncmp(ln, "analytics", 9) && (ln[9] == '.' || ln[9] == ' ' || ln[9] == '=')) other_form = 1;
        if (in && !strncmp(ln, "enabled", 7)) {
            char *eq = strchr(ln, '=');
            while (eq && (*++eq == ' ')) {}
            if (eq && !strncmp(eq, "false", 5)) off = 1; else on_line = line_no;
        }
    }
    free(copy);
    if (off || !set) { free(cur); return off; }
    if (other_form) { free(cur); return -2; }
    /* build the new text */
    size_t L = strlen(cur);
    char *out = malloc(L + 64);
    if (!out) { free(cur); return -1; }
    out[0] = '\0';
    if (!has_table) {
        strcpy(out, cur);
        if (L && cur[L - 1] != '\n') strcat(out, "\n");
        strcat(out, "\n[analytics]\nenabled = false\n");
    } else {
        line_no = 0;
        for (char *ln = cur, *nx; ln && *ln; ln = nx, line_no++) {
            nx = strchr(ln, '\n'); if (nx) *nx++ = '\0';
            if (line_no == on_line) { strcat(out, "enabled = false\n"); continue; }
            strcat(out, ln); strcat(out, "\n");
            if (line_no == header_line && on_line < 0) strcat(out, "enabled = false\n");
        }
    }
    mkparents(path);
    backup(path);
    int rc = write_file(path, out) == 0 ? 1 : -1;
    free(out); free(cur);
    return rc;
}

int kai_codex_analytics_off(int set) {
    char *home = kai_codex_home();
    char path[1300];
    snprintf(path, sizeof path, "%s/config.toml", home ? home : "");
    free(home);
    return kai_codex_analytics_off_at(path, set);
}

/* ----- Cursor: ~/.cursor/hooks.json -----
 * { version:1, hooks:{ <event>:[ {command:"kai hook cursor", _kai:true} ] } }
 * C1: no failClosed: a broken Kai never stops Cursor's agent.
 */
static cJSON *cursor_hook_entry(const char *exe, const char *matcher, int tool) {
    (void)tool;
    cJSON *h = cJSON_CreateObject();
    char cmd[PATH_MAX + 1024];
    hook_command(cmd, sizeof cmd, exe, "cursor");
    cJSON_AddStringToObject(h, "command", cmd);
    if (matcher) cJSON_AddStringToObject(h, "matcher", matcher);
    cJSON_AddBoolToObject(h, "_kai", 1);
    return h;
}

static void cursor_event(cJSON *hooks, const char *event, const char *exe,
                         const char *matcher) {
    cJSON *list = cJSON_GetObjectItemCaseSensitive(hooks, event);
    if (!cJSON_IsArray(list)) {
        list = cJSON_CreateArray();
        cJSON_AddItemToObject(hooks, event, list);
    }
    cJSON_AddItemToArray(list, cursor_hook_entry(exe, matcher, strcmp(event, "beforeSubmitPrompt") != 0));
}

static int install_cursor(const char *exe) {
    char *path = kai_expand_home("~/.cursor/hooks.json");
    mkparents(path);
    backup(path);
    cJSON *root = load_clean(path);
    if (!cJSON_GetObjectItemCaseSensitive(root, "version"))
        cJSON_AddNumberToObject(root, "version", 1);
    cJSON *hooks = cJSON_GetObjectItemCaseSensitive(root, "hooks");
    if (!cJSON_IsObject(hooks)) {
        hooks = cJSON_CreateObject();
        cJSON_AddItemToObject(root, "hooks", hooks);
    }
    cursor_event(hooks, "beforeReadFile", exe, NULL);
    cursor_event(hooks, "beforeShellExecution", exe, NULL);
    cursor_event(hooks, "beforeMCPExecution", exe, NULL);
    cursor_event(hooks, "beforeSubmitPrompt", exe, NULL);
    cursor_event(hooks, "postToolUse", exe, "^(MCP:|Shell)");   /* values hidden in MCP results; what Kai stopped */
    char *out = cJSON_Print(root);
    int rc = write_file(path, out);
    free(out); cJSON_Delete(root);
    if (rc == 0) printf("Installed Kai hooks into %s (backup: %s.kai-bak)\n", path, path);
    else fprintf(stderr, "Failed to write %s\n", path);
    free(path);
    return rc;
}

/* Remove any array element (at any depth under "hooks") whose object has
 * "_kai": true. Then drop empty arrays. */
static void strip_kai(cJSON *node) {
    if (!node) return;
    if (cJSON_IsArray(node)) {
        cJSON *c = node->child;
        while (c) {
            cJSON *next = c->next;
            cJSON *flag = cJSON_GetObjectItemCaseSensitive(c, "_kai");
            if (cJSON_IsTrue(flag)) cJSON_DeleteItemFromArray(
                node, cJSON_GetArrayItem(node, 0) == c ? 0 : -1);
            c = next;
        }
        /* simpler: rebuild without _kai items */
    }
}

/* robust removal: rebuild arrays without _kai entries */
static cJSON *without_kai(cJSON *node) {
    if (cJSON_IsArray(node)) {
        cJSON *out = cJSON_CreateArray();
        for (cJSON *c = node->child; c; c = c->next) {
            cJSON *flag = cJSON_GetObjectItemCaseSensitive(c, "_kai");
            if (cJSON_IsTrue(flag)) continue;
            cJSON_AddItemToArray(out, without_kai(c));
        }
        return out;
    }
    if (cJSON_IsObject(node)) {
        cJSON *out = cJSON_CreateObject();
        for (cJSON *c = node->child; c; c = c->next)
            cJSON_AddItemToObject(out, c->string, without_kai(c));
        return out;
    }
    return cJSON_Duplicate(node, 1);
}

/* A Kai command may survive if a settings editor removed its _kai marker.
 * Remove these handlers only from hook groups, preserving other commands in
 * the group. */
static void strip_legacy_handlers(cJSON *root) {
    cJSON *hooks = cJSON_GetObjectItemCaseSensitive(root, "hooks");
    if (!cJSON_IsObject(hooks)) return;
    for (cJSON *event = hooks->child; event; event = event->next) {
        if (!cJSON_IsArray(event)) continue;
        cJSON *group = event->child;
        while (group) {
            cJSON *next_group = group->next;
            cJSON *handlers = cJSON_GetObjectItemCaseSensitive(group, "hooks");
            if (cJSON_IsArray(handlers)) {
                cJSON *handler = handlers->child;
                while (handler) {
                    cJSON *next_handler = handler->next;
                    cJSON *command = cJSON_GetObjectItemCaseSensitive(handler, "command");
                    if (cJSON_IsString(command) && command->valuestring &&
                        (strstr(command->valuestring, " hook claude") ||
                         strstr(command->valuestring, " hook cursor"))) {
                        cJSON_Delete(cJSON_DetachItemViaPointer(handlers, handler));
                    }
                    handler = next_handler;
                }
                if (!handlers->child) cJSON_Delete(cJSON_DetachItemViaPointer(event, group));
            }
            group = next_group;
        }
    }
}

static int uninstall_file(const char *rel) {
    char *path = kai_expand_home(rel);
    size_t n;
    char *cur = kai_read_file(path, 8 * 1024 * 1024, &n);
    if (!cur) {
        struct stat st;
        int exists = stat(path, &st) == 0;
        if (exists) fprintf(stderr, "Can't read %s; Kai hooks were not removed.\n", path);
        free(path);
        return exists ? 1 : 0;
    }
    if (!*cur) { free(cur); free(path); return 0; }
    cJSON *root = cJSON_Parse(cur);
    free(cur);
    if (!root) {
        fprintf(stderr, "Can't parse %s; Kai hooks were not removed.\n", path);
        free(path);
        return 1;
    }
    cJSON *clean = without_kai(root);
    cJSON_Delete(root);
    strip_legacy_handlers(clean);
    char *out = cJSON_Print(clean);
    int rc = write_file(path, out);
    free(out); cJSON_Delete(clean);
    if (rc == 0) printf("Removed Kai hooks from %s\n", path);
    else fprintf(stderr, "Can't write %s; Kai hooks were not removed.\n", path);
    free(path);
    (void)strip_kai;
    return rc;
}

/* ----- Grok Build in Terminal: ~/.grok/hooks/kai.json -----
 * Claude Code's shape, in a file of Kai's own. A hook that doesn't answer in
 * time is skipped by Grok Build, so Kai asks for more than its 5 seconds. */
static cJSON *load_json_object(const char *path);
static int same_json(const char *path, const cJSON *root) {
    cJSON *cur = load_json_object(path);
    int same = cJSON_Compare(cur, root, 1);
    cJSON_Delete(cur);
    return same;
}

static int install_grok(const char *exe) {
    char *path = kai_expand_home(KAI_GROK_HOOKS);
    cJSON *root = cJSON_CreateObject();
    cJSON *hooks = cJSON_AddObjectToObject(root, "hooks");
    static const char *const EV[] = {"PreToolUse", "PostToolUse", "UserPromptSubmit"};
    char cmd[PATH_MAX + 1024];
    hook_command(cmd, sizeof cmd, exe, "grok");
    for (size_t i = 0; i < sizeof EV / sizeof EV[0]; i++) {
        cJSON *g = cJSON_CreateObject();
        cJSON *arr = cJSON_AddArrayToObject(g, "hooks");
        cJSON *h = cJSON_CreateObject();
        cJSON_AddStringToObject(h, "type", "command");
        cJSON_AddStringToObject(h, "command", cmd);
        cJSON_AddNumberToObject(h, "timeout", 20);
        cJSON_AddItemToArray(arr, h);
        cJSON_AddItemToArray(cJSON_AddArrayToObject(hooks, EV[i]), g);
    }
    int rc = 0;
    if (!same_json(path, root)) {
        mkparents(path);
        char *out = cJSON_Print(root);
        rc = write_file(path, out);
        free(out);
        if (rc) fprintf(stderr, "Failed to write %s\n", path);
    }
    if (!rc) printf("Installed Kai hooks into %s\n", path);
    cJSON_Delete(root);
    free(path);
    return rc;
}

static int uninstall_grok(void) {
    char *path = kai_expand_home(KAI_GROK_HOOKS);
    int rc = unlink(path) == 0 || errno == ENOENT ? 0 : 1;
    free(path);
    return rc;
}

static int grok_present(void) {
    char *home = kai_expand_home("~/.grok");
    struct stat st;
    int ok = home && stat(home, &st) == 0 && S_ISDIR(st.st_mode);
    free(home);
    return ok;
}

/* ----- Codex: $CODEX_HOME/hooks.json (default ~/.codex/hooks.json) -----
 * Same shape as Claude Code's "hooks" block:
 *   { "hooks": { "<Event>": [ { "hooks": [ {type:command, command:"kai hook codex"} ] } ] } }
 * Codex validates its config strictly, so Kai adds no "_kai" marker here; its
 * entries are recognised by their command (" hook codex"). Codex asks the user
 * to review and trust new hooks before it runs them. */

char *kai_codex_home(void) {
    const char *env = getenv("CODEX_HOME");
    if (env && *env) return kai_expand_home(env);
    return kai_expand_home("~/.codex");
}

char *kai_codex_hooks_path(void) {
    char *home = kai_codex_home();
    sb_t b;
    sb_init(&b);
    sb_adds(&b, home);
    sb_adds(&b, "/hooks.json");
    free(home);
    return sb_take(&b);
}

static int is_kai_codex_handler(const cJSON *h) {
    const cJSON *c = cJSON_GetObjectItemCaseSensitive(h, "command");
    return cJSON_IsString(c) && c->valuestring && strstr(c->valuestring, " hook codex");
}

/* Drop Kai's handlers from every event; drop groups and events left empty. */
static void strip_codex(cJSON *root) {
    cJSON *hooks = cJSON_GetObjectItemCaseSensitive(root, "hooks");
    if (!cJSON_IsObject(hooks)) return;
    cJSON *ev = hooks->child;
    while (ev) {
        cJSON *next_ev = ev->next;
        if (cJSON_IsArray(ev)) {
            cJSON *g = ev->child;
            while (g) {
                cJSON *next_g = g->next;
                cJSON *hs = cJSON_GetObjectItemCaseSensitive(g, "hooks");
                if (cJSON_IsArray(hs)) {
                    cJSON *h = hs->child;
                    while (h) {
                        cJSON *next_h = h->next;
                        if (is_kai_codex_handler(h)) cJSON_Delete(cJSON_DetachItemViaPointer(hs, h));
                        h = next_h;
                    }
                    if (!hs->child) cJSON_Delete(cJSON_DetachItemViaPointer(ev, g));
                }
                g = next_g;
            }
            if (!ev->child) cJSON_Delete(cJSON_DetachItemViaPointer(hooks, ev));
        }
        ev = next_ev;
    }
    if (!hooks->child) cJSON_Delete(cJSON_DetachItemViaPointer(root, hooks));
}

static cJSON *load_json_object(const char *path) {
    char *cur = read_or_empty(path);
    cJSON *root = *cur ? cJSON_Parse(cur) : NULL;
    free(cur);
    if (!cJSON_IsObject(root)) { cJSON_Delete(root); root = cJSON_CreateObject(); }
    return root;
}

static const char *const CODEX_EVENTS[] = {"PreToolUse", "PostToolUse", "UserPromptSubmit"};

/* 2.0.1: 1 when Kai's hooks in this file are already exactly these. Codex ties
 * the trust you gave in /hooks to the hook's text and place: correct hooks are
 * never written again, moved or reordered. */
static int codex_hooks_current(const char *path, const char *cmd) {
    cJSON *root = load_json_object(path);
    const cJSON *hooks = cJSON_GetObjectItemCaseSensitive(root, "hooks"), *ev, *g, *h;
    int right = 0, other = 0;
    cJSON_ArrayForEach(ev, hooks) {
        int want = 0, here = 0;
        for (size_t i = 0; i < sizeof CODEX_EVENTS / sizeof CODEX_EVENTS[0]; i++)
            if (ev->string && !strcmp(ev->string, CODEX_EVENTS[i])) want = 1;
        cJSON_ArrayForEach(g, ev) cJSON_ArrayForEach(h, cJSON_GetObjectItemCaseSensitive(g, "hooks")) {
            if (!is_kai_codex_handler(h)) continue;
            const char *c = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(h, "command"));
            if (want && !here && c && !strcmp(c, cmd) && !cJSON_GetObjectItemCaseSensitive(g, "matcher")) here = 1;
            else other = 1;
        }
        right += here;
    }
    cJSON_Delete(root);
    return !other && right == (int)(sizeof CODEX_EVENTS / sizeof CODEX_EVENTS[0]);
}

int kai_codex_trust(void) {
    if (kai_hook_last_seen("codex") > 0) return KAI_CODEX_TRUSTED;
    char *hp = kai_codex_hooks_path(), *home = kai_codex_home(), cp[PATH_MAX];
    snprintf(cp, sizeof cp, "%s/config.toml", home ? home : "");
    size_t n;
    char *hooks = kai_read_file(hp, 8 * 1024 * 1024, &n), *conf = kai_read_file(cp, 8 * 1024 * 1024, &n);
    int r = kai_codex_trust_in(hooks, hp, conf);
    free(hooks); free(conf); free(hp); free(home);
    return r;
}

static int install_codex(const char *exe) {
    char *path = kai_codex_hooks_path();
    char want[PATH_MAX + 1024];
    hook_command(want, sizeof want, exe, "codex");
    if (codex_hooks_current(path, want)) {
        printf("Kai hooks in %s are up to date\n", path);
        free(path);
        return 0;
    }
    if (!settings_ok(path)) { free(path); return 3; }
    mkparents(path);
    backup(path);
    cJSON *root = load_json_object(path);
    strip_codex(root);
    cJSON *hooks = cJSON_GetObjectItemCaseSensitive(root, "hooks");
    if (!cJSON_IsObject(hooks)) {
        hooks = cJSON_CreateObject();
        cJSON_AddItemToObject(root, "hooks", hooks);
    }
    /* No matcher: Kai sees every tool (shell, apply_patch, MCP) and decides itself. */
    const char *const *events = CODEX_EVENTS;
    const char *cmd = want;
    for (size_t i = 0; i < sizeof CODEX_EVENTS / sizeof CODEX_EVENTS[0]; i++) {
        cJSON *list = cJSON_GetObjectItemCaseSensitive(hooks, events[i]);
        if (!cJSON_IsArray(list)) {
            list = cJSON_CreateArray();
            cJSON_AddItemToObject(hooks, events[i], list);
        }
        cJSON *group = cJSON_CreateObject();
        cJSON *arr = cJSON_AddArrayToObject(group, "hooks");
        cJSON *h = cJSON_CreateObject();
        cJSON_AddStringToObject(h, "type", "command");
        cJSON_AddStringToObject(h, "command", cmd);
        cJSON_AddItemToArray(arr, h);
        cJSON_AddItemToArray(list, group);
    }
    char *out = cJSON_Print(root);
    int rc = write_file(path, out);
    free(out); cJSON_Delete(root);
    if (rc == 0) {
        kai_hook_unseen("codex");
        printf("Installed Kai hooks into %s (backup: %s.kai-bak)\n", path, path);
        printf("Codex asks you to review new hooks: open Codex and trust Kai's hooks once.\n");
    } else {
        fprintf(stderr, "Failed to write %s\n", path);
    }
    free(path);
    return rc;
}

static int uninstall_codex(void) {
    char *path = kai_codex_hooks_path();
    char *cur = read_or_empty(path);
    if (!*cur) { free(cur); free(path); return 0; }
    cJSON *root = cJSON_Parse(cur);
    free(cur);
    if (!root) { free(path); return 0; }
    strip_codex(root);
    char *out = cJSON_Print(root);
    int rc = write_file(path, out);
    free(out); cJSON_Delete(root);
    if (rc == 0) printf("Removed Kai hooks from %s\n", path);
    free(path);
    return rc;
}

/* Is Codex used on this machine (its home folder exists)? */
static int codex_present(void) {
    char *home = kai_codex_home();
    struct stat st;
    int ok = stat(home, &st) == 0 && S_ISDIR(st.st_mode);
    free(home);
    return ok;
}

/* A4: never install an older Kai over a newer one. <kai home>/installed-version
 * records the newest version that installed hooks. */
static int version_guard(void) {
    char p[1200]; snprintf(p, sizeof p, "%s/installed-version", kai_home());
    size_t n = 0; char *v = kai_read_file(p, 256, &n);
    if (v) {
        v[strcspn(v, "\r\n")] = '\0';
        int newer = kai_version_cmp(v, KAI_VERSION) > 0;
        if (newer) fprintf(stderr, "Kai %s is installed; this is the older %s. Kai changed nothing.\n",
                           v, KAI_VERSION);
        free(v);
        if (newer) return 0;
    }
    return 1;
}

static void version_record(void) {
    char p[1200]; snprintf(p, sizeof p, "%s/installed-version", kai_home());
    mkdir(kai_home(), 0700);
    char line[64]; snprintf(line, sizeof line, "%s\n", KAI_VERSION);
    write_file(p, line);
}

/* Spec §2: the first save. After installing, say what is watched and how to
 * see Kai work in ten seconds. */
static void try_it(const char *names) {
    printf("\nKai now checks %s before supported actions run. It's an extra safety layer, not "
           "isolation: a program the agent runs can get around it.\n"
           "See it work: kai demo (a fake secret; nothing real is touched).\n"
           "Confirm with a real agent session: kai demo --live (uses the agent and its model quota).\n"
           "Then: kai status (what's checked), kai rules (what you've allowed).\n", names);
}

int kai_cmd_install(int argc, char **argv) {
    const char *exe = hook_target();
    if (!exe) return 2;
    const char *which = argc > 0 ? argv[0] : "";
    if (!version_guard()) return 3;
    version_record();
    int rc;
    if (strcmp(which, "claude") == 0) {
        if ((rc = install_claude(exe)) == 0) { agent_instructions("claude", 1); try_it("Claude Code"); }
        return rc;
    }
    if (strcmp(which, "cursor") == 0) { if ((rc = install_cursor(exe)) == 0) try_it("Grok Build"); return rc; }
    if (strcmp(which, "grok") == 0) { if ((rc = install_grok(exe)) == 0) try_it("Grok Build in Terminal"); return rc; }
    if (strcmp(which, "codex") == 0) {
        if ((rc = install_codex(exe)) == 0) { agent_instructions("codex", 1); try_it("Codex"); }
        return rc;
    }
    if (strcmp(which, "chrome") == 0 || strcmp(which, "browser") == 0) {
        fprintf(stderr, "kai install chrome: Kai no longer includes a Chrome extension (removed in 0.2.0-preview.1).\n"
                        "`kai uninstall chrome` removes one an earlier Kai installed.\n");
        return 2;
    }
    if (strcmp(which, "all") == 0 || !*which) {
        int a = install_claude(exe), b = install_cursor(exe);
        int has_codex = codex_present();
        int c = has_codex ? install_codex(exe) : 0;
        if (grok_present()) c |= install_grok(exe);
        if (!a) agent_instructions("claude", 1);
        if (has_codex && !c) agent_instructions("codex", 1);
        other_agent_instructions(1);
        if (!a && !b && !c) try_it(has_codex ? "Claude Code, Codex and Grok Build" : "Claude Code and Grok Build");
        return (a || b || c) ? 1 : 0;
    }
    fprintf(stderr, "kai install: expected claude | cursor (Grok Build) | codex | grok (Grok Build in Terminal) | all\n");
    return 1;
}

/* Chrome support was removed in 0.2.0-preview.1. An earlier Kai registered a
 * native-messaging host in each Chromium browser and copied the extension to
 * <kai home>/browser-extension; an upgrade must leave no manifest pointing at
 * a program that no longer answers. */
static const char *const LEGACY_BROWSER_ROOTS[] = {
#ifdef __APPLE__
    "~/Library/Application Support/Google/Chrome", "~/Library/Application Support/Google/Chrome Beta",
    "~/Library/Application Support/BraveSoftware/Brave-Browser", "~/Library/Application Support/Microsoft Edge",
    "~/Library/Application Support/Chromium", "~/Library/Application Support/Arc/User Data",
#else
    "~/.config/google-chrome", "~/.config/google-chrome-beta", "~/.config/BraveSoftware/Brave-Browser",
    "~/.config/microsoft-edge", "~/.config/chromium",
#endif
};
#define LEGACY_HOST "io.github.sameehj.kai"

static int remove_tree(const char *path);

/* 1 if an earlier Kai's Chrome host is still registered anywhere. */
int kai_browser_legacy_present(void) {
    for (size_t i = 0; i < sizeof LEGACY_BROWSER_ROOTS / sizeof LEGACY_BROWSER_ROOTS[0]; i++) {
        char *root = kai_expand_home(LEGACY_BROWSER_ROOTS[i]);
        char p[1400];
        snprintf(p, sizeof p, "%s/NativeMessagingHosts/%s.json", root ? root : "", LEGACY_HOST);
        free(root);
        if (access(p, F_OK) == 0) return 1;
    }
    return 0;
}

/* Remove the earlier Kai's host manifests and extension copy. 0 ok. */
int kai_browser_legacy_remove(int verbose) {
    int rc = 0;
    for (size_t i = 0; i < sizeof LEGACY_BROWSER_ROOTS / sizeof LEGACY_BROWSER_ROOTS[0]; i++) {
        char *root = kai_expand_home(LEGACY_BROWSER_ROOTS[i]);
        char p[1400];
        snprintf(p, sizeof p, "%s/NativeMessagingHosts/%s.json", root ? root : "", LEGACY_HOST);
        free(root);
        if (unlink(p) == 0) { if (verbose) printf("Removed an earlier Kai's Chrome helper: %s\n", p); }
        else if (errno != ENOENT) rc = 1;
    }
    char ext[1300];
    snprintf(ext, sizeof ext, "%s/browser-extension", kai_home());
    struct stat st;
    if (lstat(ext, &st) == 0) {
        if (remove_tree(ext) == 0) { if (verbose) printf("Removed %s\n", ext); } else rc = 1;
    }
    return rc;
}

/* rm -rf for --purge (Kai's own home only). */
static int remove_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        struct dirent *e;
        while (d && (e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            char c[1400]; snprintf(c, sizeof c, "%s/%s", path, e->d_name);
            remove_tree(c);
        }
        if (d) closedir(d);
        return rmdir(path);
    }
    return unlink(path);
}

int kai_cmd_uninstall(int argc, char **argv) {
    const char *which = argc > 0 && strcmp(argv[0], "--purge") ? argv[0] : "all";
    kai_audit("kai", "uninstall", "note", "uninstall", which);   /* counted by kai stats (no paths) */
    int purge = 0;
    for (int i = 0; i < argc; i++) if (!strcmp(argv[i], "--purge")) purge = 1;
    int rc = 0;
    if (strcmp(which, "claude") == 0 || strcmp(which, "all") == 0) {
        /* 2.0: the shell prefix first: Claude Code must never point at a
         * kai-shell the uninstall is about to remove */
        rc |= kai_envmask_settings_remove() != 0;
        rc |= uninstall_file("~/.claude/settings.json");
        agent_instructions("claude", 0);
    }
    if (strcmp(which, "cursor") == 0 || strcmp(which, "all") == 0)
        rc |= uninstall_file("~/.cursor/hooks.json");
    if (strcmp(which, "grok") == 0 || strcmp(which, "all") == 0) rc |= uninstall_grok();
    if (strcmp(which, "codex") == 0 || strcmp(which, "all") == 0) {
        rc |= uninstall_codex();
        agent_instructions("codex", 0);
    }
    if (strcmp(which, "all") == 0) other_agent_instructions(0);
    if (strcmp(which, "chrome") == 0 || strcmp(which, "browser") == 0 || strcmp(which, "all") == 0)
        rc |= kai_browser_legacy_remove(1);
    /* Hooks first (no hook may call a missing binary); the user's policy and
     * logs stay unless they ask for --purge, explicitly. */
    if (purge) {
        if (rc != 0) {
            fprintf(stderr, "Some hooks weren't removed, so Kai's home was kept.\n");
            return rc;
        }
        if (remove_tree(kai_home()) == 0) printf("Removed %s (policy, logs, permissions)\n", kai_home());
        else { fprintf(stderr, "Couldn't remove %s\n", kai_home()); rc = 1; }
    }
    return rc;
}

/* STEP 2c: `kai doctor --fix` (and the app's Repair): every agent whose Kai
 * hooks are installed but don't answer (a missing or broken program, an old
 * guard) gets its hooks rewritten to the stable target. */
int kai_cmd_doctor_fix(void) {
    const char *target = hook_target();
    if (!target) return 2;
    char *codex = kai_codex_hooks_path();
    const struct { const char *agent, *name, *config; } A[] = {
        {"claude", "Claude Code", "~/.claude/settings.json"},
        {"codex", "Codex", codex},
        {"cursor", "Grok Build", "~/.cursor/hooks.json"},
        {"grok", "Grok Build in Terminal", KAI_GROK_HOOKS},
    };
    int problems = 0;
    for (size_t i = 0; i < sizeof A / sizeof A[0]; i++) {
        if (!A[i].config) continue;
        kai_health h;
        memset(&h, 0, sizeof h);
        kai_health_agent(A[i].agent, A[i].config, &h);
        if (h.ok) { printf("\xE2\x9C\x93 %s: hooks work\n", A[i].name); continue; }
        if (!h.problem[0]) continue;            /* not installed: nothing to repair */
        int rc = !strcmp(A[i].agent, "claude") ? install_claude(target)
               : !strcmp(A[i].agent, "codex") ? install_codex(target)
               : !strcmp(A[i].agent, "grok") ? install_grok(target) : install_cursor(target);
        kai_health after;
        memset(&after, 0, sizeof after);
        kai_health_agent(A[i].agent, A[i].config, &after);
        if (rc == 0 && after.ok) {
            printf("Repaired %s: its hooks now run %s (was: %s)\n", A[i].name, target, h.problem);
            char d[600];
            snprintf(d, sizeof d, "repaired %s hooks (was: %s)", A[i].agent, h.problem);
            kai_audit("kai", "doctor-fix", "note", "hook_repair", d);
        } else {
            printf("Couldn't repair %s (%s). Turn off its checks with: kai uninstall %s\n", A[i].name,
                   after.problem[0] ? after.problem : "install failed", A[i].agent);
            problems++;
        }
    }
    free(codex);
    return problems ? 1 : 0;
}
