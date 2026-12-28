/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * 2.0 Storage Wall: the decisions, in plain C, with no OS calls, so all of it
 * is unit-tested (tests/run_tests.c) without Endpoint Security.
 *
 *   - three-state attribution: Agent / Verified non-agent / Indeterminate,
 *     including launch verification (a signed, notarized app bundle started by
 *     launchd) and the agent taint window (Apple Events / open / launchctl)
 *   - the built-in protected set (G4: matched without letter case), in groups
 *     the person can switch off (except the locked ones)
 *   - renames of a protected path or of a folder that holds one (G14)
 *   - owners: an agent's own binary and its login file; a credential file's
 *     owning tool (gh for its hosts.yml, aws for ~/.aws/credentials, ...)
 *   - token-printing commands (gh auth token, aws configure export-credentials)
 *   - fail-safe start, ES sequence-gap tracking and the health words (G5)
 *
 * The ES client (app/macos/Storage/StorageClient.swift) only gathers facts
 * (lineage, signing identity, the path, the operation) and asks. No LLM, no
 * heuristics on content: every decision here is a table lookup. (The one
 * content fact, "does this .pem/.key hold a private key", is computed by the
 * client with kai_pem_private_key_present and passed in.)
 *
 * Nothing here logs a path or a file's contents: events carry a fingerprint
 * (category + SHA-256 prefix of the path), see kai_sw_fingerprint.
 *
 * Owning tools (preview.1, documented limit): outside Apple's own locations a
 * tool is recognized by its executable's name under a known install prefix
 * (Homebrew, /usr/local, /opt, ~/.local, ~/.cargo, nvm, pyenv, ...), or for
 * Node/Python/Ruby/Java tools by the interpreter plus a script inside that
 * tool's installed package. A process that can write to those prefixes can
 * pose as a tool; Apple's tools are recognized by signing id in system paths.
 */
#include "internal.h"

#include <ctype.h>
#include <limits.h>
#include <fnmatch.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

void kai_sha256_hex(const void *data, size_t n, char out[65]);

#ifndef FNM_CASEFOLD
#define FNM_CASEFOLD 0
#endif

/* ---------------------------------------------------------------- helpers */

static void lower_copy(char *dst, size_t n, const char *src) {
    size_t i = 0;
    for (; src && src[i] && i + 1 < n; i++) {   /* ASCII only, as tolower in the C locale */
        char ch = src[i];
        dst[i] = ch >= 'A' && ch <= 'Z' ? (char)(ch + 32) : ch;
    }
    if (n) dst[i] = '\0';
}

/* `path` is `dir` or under it (both already lower-case). */
static int under(const char *path, const char *dir) {
    size_t n = strlen(dir);
    while (n > 1 && dir[n - 1] == '/') n--;
    if (strncmp(path, dir, n) != 0) return 0;
    return path[n] == '\0' || path[n] == '/';
}

/* strictly inside dir */
static int inside(const char *path, const char *dir) {
    return under(path, dir) && strlen(path) > strlen(dir) && path[strlen(dir)] == '/' && path[strlen(dir) + 1];
}

static const char *base_of(const char *p) {
    const char *b = strrchr(p, '/');
    return b ? b + 1 : p;
}

static int ends_with(const char *s, const char *suf) {
    size_t a = strlen(s), b = strlen(suf);
    return a >= b && strcmp(s + a - b, suf) == 0;
}

static int starts_with(const char *s, const char *pre) { return strncmp(s, pre, strlen(pre)) == 0; }

/* Expand a leading "~/" against home into out. */
static void expand(char *out, size_t n, const char *pat, const char *home) {
    if (pat[0] == '~' && pat[1] == '/') snprintf(out, n, "%s%s", home ? home : "", pat + 1);
    else snprintf(out, n, "%s", pat);
}

/* Does s match any glob in a "|"-separated list? */
static int any_glob(const char *list, const char *s) {
    if (!list || !s) return 0;
    char item[160];
    for (const char *p = list; *p;) {
        const char *e = strchr(p, '|');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l && l < sizeof item) {
            memcpy(item, p, l);
            item[l] = '\0';
            if (fnmatch(item, s, 0) == 0) return 1;
        }
        if (!e) break;
        p = e + 1;
    }
    return 0;
}

/* Does s contain any substring in a "|"-separated list? */
static int any_substr(const char *list, const char *s) {
    if (!list || !s) return 0;
    char item[160];
    for (const char *p = list; *p;) {
        const char *e = strchr(p, '|');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l && l < sizeof item) {
            memcpy(item, p, l);
            item[l] = '\0';
            if (strstr(s, item)) return 1;
        }
        if (!e) break;
        p = e + 1;
    }
    return 0;
}

/* The lower-case basename of exe. */
static void lower_base(const char *exe, char *out, size_t n) { lower_copy(out, n, base_of(exe ? exe : "")); }

/* Shells and interpreters: never evidence of a person when launchd started
 * them, and raw readers whatever their path. */
static const char *const INTERPRETERS =
    "sh|bash|zsh|dash|ksh|tcsh|csh|fish|python|python[0-9]*|perl|perl[0-9]*|ruby|ruby[0-9]*|node|nodejs|"
    "osascript|tclsh*|wish*|php|php[0-9]*|lua|lua[0-9]*|luajit|deno|bun|env|expect|pwsh|swift|java|jshell|irb";

/* ------------------------------------------------------------ attribution */

const char *kai_attribution_word(int a) {
    switch (a) {
    case KAI_ATTR_AGENT: return "agent";
    case KAI_ATTR_VERIFIED: return "verified non-agent";
    default: return "unattributed";
    }
}

/* User-facing apps whose lineage is positive evidence of a person at the
 * keyboard. Identified by signing identity AND install location: an Apple app
 * must be an Apple platform binary (no team), a third-party one must carry its
 * vendor's team. Other terminals (Warp, Ghostty, ...) are verified by launch
 * (kai_sw_launch_verified: signed + notarized app bundle under launchd). */
static const struct {
    const char *signing_id, *team, *exe_glob, *name;
} ANCHORS[] = {
    {"com.apple.Terminal", "", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "Terminal"},
    {"com.apple.finder", "", "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", "Finder"},
    {"com.apple.TextEdit", "", "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit", "TextEdit"},
    {"com.googlecode.iterm2", "H7V7XYVQ7D", "/Applications/iTerm.app/Contents/MacOS/iTerm2", "iTerm"},
    {"com.microsoft.VSCode", "UBF8T346G9", "/Applications/Visual Studio Code.app/Contents/MacOS/*", "VS Code"},
    /* preview.3: your own terminal in Cursor (its agent chains stop at the agent first) */
    {"com.todesktop.230313mzl4w4u92", "VDXQ22DGB9", "/Applications/Cursor.app/Contents/MacOS/*", "Grok Build"},
    /* the same app since Nov 30, 2026: new name, same signing id and team */
    {"com.todesktop.230313mzl4w4u92", "VDXQ22DGB9", "/Applications/Grok Build.app/Contents/MacOS/*", "Grok Build"},
};

/* Apple system services that read files on the user's behalf (backup,
 * Spotlight). Platform binaries under /System or /usr/libexec only; verified
 * but quiet (recorded, never a notification). */
static const struct { const char *signing_id, *exe_glob, *name; } SERVICES[] = {
    {"com.apple.backupd", "/System/Library/CoreServices/backupd.bundle/Contents/Resources/backupd", "Time Machine"},
    {"com.apple.mds", "/System/Library/Frameworks/CoreServices.framework/*", "Spotlight"},
    {"com.apple.mds_stores", "/System/Library/Frameworks/CoreServices.framework/*", "Spotlight"},
    {"com.apple.mdworker_shared", "/System/Library/Frameworks/CoreServices.framework/*", "Spotlight"},
};

/* Editors run third-party extensions (agent extensions among them) in a helper
 * process; a chain through one is never positive evidence of a person. */
static int is_extension_host(const char *exe) {
    return exe && (strstr(exe, "Helper (Plugin)") || strstr(exe, "extensionHost") ||
                   strstr(exe, "Helper (Renderer)"));
}

static int node_signed_as(const kai_lineage_node *n, const char *sid, const char *team) {
    if (!n->cs_valid || strcmp(n->signing_id, sid) != 0) return 0;
    if (team[0]) return strcmp(n->team, team) == 0;
    return n->platform && n->team[0] == '\0';   /* Apple's own: a platform binary */
}

static int service_index(const kai_lineage_node *top) {
    for (size_t k = 0; k < sizeof SERVICES / sizeof SERVICES[0]; k++)
        if (node_signed_as(top, SERVICES[k].signing_id, "") && fnmatch(SERVICES[k].exe_glob, top->exe, 0) == 0)
            return (int)k;
    return -1;
}

#define APP_MARK ".app/contents/macos/"

int kai_sw_launch_verified(const kai_lineage_node *top) {
    if (!top || top->exe[0] != '/') return 0;
    if (top->ppid != 1 && top->ppid != 0) return 0;                  /* launchd's child only */
    if (top->is_agent || top->tainted) return 0;
    if (top->original_ppid >= 0 && top->original_ppid != top->ppid) return 0;   /* reparented */
    if (!top->cs_valid) return 0;                                    /* unsigned or ad-hoc */
    char le[1024], b[256];
    lower_copy(le, sizeof le, top->exe);
    lower_base(top->exe, b, sizeof b);
    if (any_glob(INTERPRETERS, b)) return 0;
    if (service_index(top) >= 0) return 1;                           /* an existing system service */
    const char *m = strstr(le, APP_MARK);
    if (!m || strchr(m + strlen(APP_MARK), '/')) return 0;           /* the bundle's own executable */
    if (top->platform && !top->team[0])                              /* Apple's app, where Apple installs it */
        return starts_with(le, "/system/") || starts_with(le, "/applications/");
    return top->team[0] && top->notarized;                           /* Developer ID + notarized */
}

/* "Docker" from ".../Docker.app/Contents/MacOS/com.docker.backend". */
static void app_name_of(const char *exe, char *out, size_t n) {
    char le[1024];
    lower_copy(le, sizeof le, exe);
    const char *m = strstr(le, APP_MARK);
    if (!m) { kai_strlcpy(out, "app", n); return; }
    size_t end = (size_t)(m - le), start = end;
    while (start > 0 && exe[start - 1] != '/') start--;
    size_t l = end - start;
    if (l + 1 > n) l = n - 1;
    memcpy(out, exe + start, l);
    out[l] = '\0';
}

int kai_attribute(const kai_lineage_node *nodes, int n, int complete, kai_attr_result *out) {
    memset(out, 0, sizeof *out);
    out->attribution = KAI_ATTR_INDETERMINATE;
    if (!nodes || n <= 0) { kai_strlcpy(out->why, "no lineage", sizeof out->why); return out->attribution; }
    /* 1. Any agent (or a process the taint window marked) in the chain: Agent,
     * whatever else is true. */
    for (int i = 0; i < n; i++)
        if (nodes[i].is_agent || nodes[i].tainted) {
            out->attribution = KAI_ATTR_AGENT;
            kai_strlcpy(out->agent, nodes[i].agent[0] ? nodes[i].agent : "agent", sizeof out->agent);
            kai_strlcpy(out->why, nodes[i].is_agent ? (i ? "agent ancestor" : "agent")
                                                    : (i ? "tainted ancestor" : "tainted"), sizeof out->why);
            return out->attribution;
        }
    /* 2. A gap in the chain is never evidence. */
    if (!complete) { kai_strlcpy(out->why, "broken lineage", sizeof out->why); return out->attribution; }
    for (int i = 0; i < n; i++) {
        /* Reparented: its parent exited (double fork, setsid daemon, nohup
         * after the shell left). original_ppid < 0 means unknown. */
        if (nodes[i].original_ppid >= 0 && nodes[i].original_ppid != nodes[i].ppid) {
            kai_strlcpy(out->why, "reparented to launchd", sizeof out->why);
            return out->attribution;
        }
        if (is_extension_host(nodes[i].exe)) {
            kai_strlcpy(out->why, "editor extension host", sizeof out->why);
            return out->attribution;
        }
    }
    /* 3. Positive evidence: the chain's top (launchd's child) is a user-facing
     * app, an Apple system service, or a signed + notarized app bundle. Anything
     * else launchd started (launchctl submit, tmux/screen servers, setsid, a
     * shell or interpreter, an unsigned binary) is not. */
    const kai_lineage_node *top = &nodes[n - 1];
    if (top->ppid != 1 && top->ppid != 0) { kai_strlcpy(out->why, "chain does not reach launchd", sizeof out->why); return out->attribution; }
    for (size_t k = 0; k < sizeof ANCHORS / sizeof ANCHORS[0]; k++)
        if (node_signed_as(top, ANCHORS[k].signing_id, ANCHORS[k].team) &&
            fnmatch(ANCHORS[k].exe_glob, top->exe, 0) == 0) {
            out->attribution = KAI_ATTR_VERIFIED;
            kai_strlcpy(out->anchor, ANCHORS[k].name, sizeof out->anchor);
            kai_strlcpy(out->why, "user-facing app", sizeof out->why);
            return out->attribution;
        }
    int svc = service_index(top);
    if (svc >= 0) {
        if (n == 1) {
            out->attribution = KAI_ATTR_VERIFIED;
            out->system_service = 1;
            kai_strlcpy(out->anchor, SERVICES[svc].name, sizeof out->anchor);
            kai_strlcpy(out->why, "system service", sizeof out->why);
        } else {
            kai_strlcpy(out->why, "started by a system service", sizeof out->why);
        }
        return out->attribution;
    }
    if (kai_sw_launch_verified(top)) {
        out->attribution = KAI_ATTR_VERIFIED;
        app_name_of(top->exe, out->anchor, sizeof out->anchor);
        kai_strlcpy(out->why, top->platform && !top->team[0] ? "Apple app started by launchd"
                                                             : "signed, notarized app started by launchd",
                    sizeof out->why);
        return out->attribution;
    }
    kai_strlcpy(out->why, "started by launchd, not by a user-facing app", sizeof out->why);
    return out->attribution;
}

/* ------------------------------------------------------- the taint window */

void kai_taint_init(kai_taint_table *t) { memset(t, 0, sizeof *t); }

/* Targets per trigger: the apps an agent can drive into running something. */
static const char *const T_OSASCRIPT[] = {"com.apple.Terminal", "com.googlecode.iterm2", "com.apple.finder",
                                          "com.apple.ScriptEditor2", "com.apple.systemevents",
                                          "com.microsoft.VSCode", "launchd", NULL};
static const char *const T_OPEN[] = {"launchd", "com.apple.Terminal", "com.googlecode.iterm2", "com.apple.finder",
                                     NULL};
static const char *const T_OPEN_FILE[] = {"launchd", "com.apple.Terminal", "com.googlecode.iterm2",
                                          "com.apple.finder", "com.apple.ScriptEditor2",
                                          "com.apple.automator.xpc.runner", NULL};
static const char *const T_AUTOMATOR[] = {"launchd", "com.apple.automator.xpc.runner", "com.apple.shortcuts",
                                          "com.apple.WorkflowKit.BackgroundShortcutRunner",
                                          "com.apple.shortcuts.ShortcutsActions", "com.apple.automator.runner",
                                          NULL};
static const char *const T_LAUNCHCTL[] = {"launchd", NULL};

static void taint_add(kai_taint_table *t, const char *target, const char *agent, const char *trigger,
                      long long until) {
    /* prune expired entries */
    int w = 0;
    for (int i = 0; i < t->n && i < KAI_TAINT_MAX; i++)
        if (t->e[i].until_ms > until - KAI_TAINT_WINDOW_MS) t->e[w++] = t->e[i];
    t->n = w;
    /* the same target again: refresh it */
    for (int i = 0; i < t->n; i++)
        if (!strcasecmp(t->e[i].target, target)) {
            t->e[i].until_ms = until;
            kai_strlcpy(t->e[i].agent, agent, sizeof t->e[i].agent);
            kai_strlcpy(t->e[i].trigger, trigger, sizeof t->e[i].trigger);
            return;
        }
    int slot = t->n;
    if (slot >= KAI_TAINT_MAX) {   /* full: replace the one that ends first (ring) */
        slot = 0;
        for (int i = 1; i < KAI_TAINT_MAX; i++)
            if (t->e[i].until_ms < t->e[slot].until_ms) slot = i;
    } else {
        t->n++;
    }
    kai_taint_entry *e = &t->e[slot];
    memset(e, 0, sizeof *e);
    e->until_ms = until;
    kai_strlcpy(e->target, target, sizeof e->target);
    kai_strlcpy(e->agent, agent, sizeof e->agent);
    kai_strlcpy(e->trigger, trigger, sizeof e->trigger);
}

/* An argument that opens something an app will run. */
static int opens_runnable(const char *const *argv, int argc) {
    static const char *const EXT[] = {".command", ".tool", ".terminal", ".scpt", ".scptd", ".app", ".workflow",
                                      ".shortcut", ".applescript"};
    for (int i = 1; i < argc; i++) {
        if (!argv || !argv[i]) break;
        char a[1024];
        lower_copy(a, sizeof a, argv[i]);
        size_t l = strlen(a);
        while (l > 1 && a[l - 1] == '/') a[--l] = '\0';
        for (size_t k = 0; k < sizeof EXT / sizeof EXT[0]; k++)
            if (ends_with(a, EXT[k])) return 1;
    }
    return 0;
}

int kai_taint_on_agent_exec(kai_taint_table *t, const char *exe, const char *const *argv, int argc,
                            const char *agent, long long now_ms) {
    if (!t || !exe) return 0;
    char b[256];
    lower_base(exe, b, sizeof b);
    const char *const *targets = NULL;
    const char *trigger = NULL;
    if (!strcmp(b, "osascript")) { targets = T_OSASCRIPT; trigger = "osascript"; }
    else if (!strcmp(b, "open")) { targets = opens_runnable(argv, argc) ? T_OPEN_FILE : T_OPEN; trigger = "open"; }
    else if (!strcmp(b, "automator")) { targets = T_AUTOMATOR; trigger = "automator"; }
    else if (!strcmp(b, "shortcuts")) { targets = T_AUTOMATOR; trigger = "shortcuts"; }
    else if (!strcmp(b, "launchctl")) { targets = T_LAUNCHCTL; trigger = "launchctl"; }
    else if (opens_runnable(argv, argc)) { targets = T_OPEN_FILE; trigger = "open"; }
    if (!targets) return 0;
    int n = 0;
    for (; targets[n]; n++)
        taint_add(t, targets[n], agent && *agent ? agent : "an agent", trigger, now_ms + KAI_TAINT_WINDOW_MS);
    return n;
}

int kai_taint_match(const kai_taint_table *t, const char *parent_sid, int parent_is_launchd,
                    const char *sid, long long now_ms, char *agent, size_t an, char *why, size_t wn) {
    (void)sid;
    if (agent && an) agent[0] = '\0';
    if (why && wn) why[0] = '\0';
    if (!t) return 0;
    const kai_taint_entry *best = NULL;
    for (int i = 0; i < t->n && i < KAI_TAINT_MAX; i++) {
        const kai_taint_entry *e = &t->e[i];
        if (e->until_ms <= now_ms) continue;   /* expired */
        int hit = !strcmp(e->target, "launchd") ? parent_is_launchd
                                                : (parent_sid && *parent_sid && !strcasecmp(parent_sid, e->target));
        if (hit && (!best || e->until_ms > best->until_ms)) best = e;
    }
    if (!best) return 0;
    if (agent && an) kai_strlcpy(agent, best->agent, an);
    if (why && wn) {
        long long ago = now_ms - (best->until_ms - KAI_TAINT_WINDOW_MS);
        if (ago < 0) ago = 0;
        snprintf(why, wn, "taint: %s by %s, %lld.%lld s earlier", best->trigger, best->agent, ago / 1000,
                 (ago % 1000) / 100);
    }
    return 1;
}

int kai_osascript_runs_shell(const char *const *argv, int argc) {
    for (int i = 1; i + 1 < argc; i++) {
        if (!argv || !argv[i] || !argv[i + 1]) break;
        if (strcmp(argv[i], "-e") != 0) continue;
        /* lower-case, whitespace runs collapsed: "do  Shell\tscript" counts */
        const char *s = argv[i + 1];
        size_t n = strlen(s);
        char *c = malloc(n + 1);
        if (!c) return 1;   /* can't tell: say yes (the safe answer) */
        size_t k = 0;
        int sp = 0;
        for (size_t j = 0; j < n; j++) {
            unsigned char ch = (unsigned char)s[j];
            if (isspace(ch)) { if (!sp && k) c[k++] = ' '; sp = 1; continue; }
            c[k++] = (char)tolower(ch);
            sp = 0;
        }
        c[k] = '\0';
        int hit = strstr(c, "do script") || strstr(c, "do shell script");
        free(c);
        if (hit) return 1;
        i++;
    }
    return 0;
}

/* ------------------------------------------------- token-printing commands */

/* An argv word: matches the glob (lower-case). */
static int word_is(const char *arg, const char *glob) {
    char a[256];
    lower_copy(a, sizeof a, arg);
    return fnmatch(glob, a, 0) == 0;
}

/* Do the words (space-separated globs) appear in order in argv[from..],
 * with only options (and an option's value) before and between them? */
static int words_in_order(const char *const *argv, int argc, int from, const char *words) {
    char w[256];
    kai_strlcpy(w, words, sizeof w);
    char *save = NULL;
    int i = from;
    for (char *tok = strtok_r(w, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
        int found = 0, prev_opt = 0;
        for (; i < argc && argv[i]; i++) {
            if (word_is(argv[i], tok)) { found = 1; i++; break; }
            if (argv[i][0] == '-') { prev_opt = !strchr(argv[i], '='); continue; }
            if (prev_opt) { prev_opt = 0; continue; }   /* the previous option's value */
            return 0;
        }
        if (!found) return 0;
    }
    return 1;
}

static int has_arg(const char *const *argv, int argc, int from, const char *glob) {
    for (int i = from; i < argc && argv[i]; i++)
        if (word_is(argv[i], glob)) return 1;
    return 0;
}

/* security's -w / -g, alone or among combined single-letter flags. */
static int has_flag_letter(const char *const *argv, int argc, int from, const char *letters) {
    for (int i = from; i < argc && argv[i]; i++) {
        const char *a = argv[i];
        if (a[0] != '-' || a[1] == '-' || !a[1]) continue;
        int letters_only = 1;
        for (const char *p = a + 1; *p; p++)
            if (!isalpha((unsigned char)*p)) letters_only = 0;
        if (!letters_only || strlen(a) > 6) continue;
        for (const char *p = a + 1; *p; p++)
            if (strchr(letters, *p)) return 1;
    }
    return 0;
}

static const struct {
    const char *tool;     /* the command, lower-case */
    const char *words;    /* subcommand words, in order (globs) */
    const char *needs;    /* NULL, an argument glob that must be present, or "flag:<letters>" */
    const char *label;
} TOKEN_PRINT[] = {
    {"gh", "auth token", NULL, "GitHub login token"},
    {"gh", "auth status", "--show-token", "GitHub login token"},
    {"gh", "auth status", "-t", "GitHub login token"},
    {"gh", "auth git-credential", NULL, "Git login"},
    {"git", "credential fill", NULL, "Git login"},
    {"git", "credential-* get", NULL, "Git login"},
    {"kubectl", "config view", "--raw", "Kubernetes login"},
    {"aws", "configure export-credentials", NULL, "AWS credentials"},
    {"aws", "configure get *aws_secret_access_key", NULL, "AWS credentials"},
    {"aws", "configure get *aws_session_token", NULL, "AWS credentials"},
    {"gcloud", "auth print-access-token", NULL, "Google Cloud token"},
    {"gcloud", "auth print-identity-token", NULL, "Google Cloud token"},
    {"gcloud", "auth application-default print-access-token", NULL, "Google Cloud token"},
    {"az", "account get-access-token", NULL, "Azure token"},
    {"op", "read", NULL, "1Password secret"},
    {"op", "item get", "--reveal", "1Password secret"},
    {"security", "find-generic-password", "flag:wg", "keychain password"},
    {"security", "find-internet-password", "flag:wg", "keychain password"},
    {"security", "dump-keychain", NULL, "keychain"},
};

/* The words a stop names: "gh auth token" (the tool and the rule's literal
 * subcommand words, never an argument), and why: "it prints your login token". */
int kai_sw_token_print_words(const char *exe, const char *const *argv, int argc,
                             char *cmd, size_t cn, char *why, size_t wn) {
    char label[64];
    if (cmd && cn) cmd[0] = '\0';
    if (why && wn) why[0] = '\0';
    if (!kai_sw_token_print(exe, argv, argc, label, sizeof label)) return 0;
    for (size_t k = 0; k < sizeof TOKEN_PRINT / sizeof TOKEN_PRINT[0]; k++) {
        if (strcmp(label, TOKEN_PRINT[k].label) != 0) continue;
        char tool[256];
        lower_base(exe && *exe ? exe : argv[0], tool, sizeof tool);
        if (strcmp(tool, TOKEN_PRINT[k].tool) != 0 && !any_glob(INTERPRETERS, tool)) continue;
        if (!words_in_order(argv, argc, 1, TOKEN_PRINT[k].words) && !any_glob(INTERPRETERS, tool)) continue;
        if (cmd && cn) {
            char w[256];
            kai_strlcpy(w, TOKEN_PRINT[k].words, sizeof w);
            snprintf(cmd, cn, "%s", TOKEN_PRINT[k].tool);
            for (char *t = strtok(w, " "); t; t = strtok(NULL, " "))
                if (!strchr(t, '*')) { size_t l = strlen(cmd); snprintf(cmd + l, cn - l, " %s", t); }
        }
        break;
    }
    if (why && wn) {
        const char *r = !strcmp(label, "keychain password") ? "it prints a Keychain password"
                      : !strcmp(label, "keychain") ? "it prints your Keychain"
                      : !strcmp(label, "1Password secret") ? "it prints a 1Password secret"
                      : !strcmp(label, "AWS credentials") ? "it prints your AWS credentials"
                      : !strcmp(label, "Git login") ? "it prints your Git login"
                      : !strcmp(label, "Kubernetes login") ? "it prints your Kubernetes login"
                      : "it prints your login token";
        kai_strlcpy(why, r, wn);
    }
    return 1;
}

/* L1/L2: may this `security` run touch an AI agent's login item?
 * KAI_KC_NOT_AI: not an AI login item (the token-printing rule decides). */
int kai_keychain_exec_decide(const kai_kc_call *c, char *why, size_t wn) {
    if (why && wn) why[0] = '\0';
    const char *const *av = c->argv;
    int argc = c->argc, interactive = argc <= 1, i = 1;
    const char *service = NULL, *sub = NULL;
    for (; i < argc && av[i]; i++) {
        if (!strcmp(av[i], "-i") || !strcmp(av[i], "-p")) { interactive = 1; continue; }
        if (av[i][0] != '-') { sub = av[i]; break; }
    }
    if (!sub && i >= argc) interactive = 1;
    for (int k = i + 1; sub && k + 1 < argc && av[k]; k++)
        if ((!strcmp(av[k], "-s") || !strcmp(av[k], "-l")) && av[k + 1]) { service = av[k + 1]; break; }
    int item = service ? kai_ai_keychain_item_owner(service) : KAI_AI_NONE;
#define KC(v, t) do { if (why && wn) kai_strlcpy(why, t, wn); return v; } while (0)
    if (!item) {
        if (!interactive) return KAI_KC_NOT_AI;
        /* `security -i`: the commands come on stdin, the items aren't visible */
        if (c->caller_agent) KC(KAI_KC_ALLOW, "an agent's own interactive security (its own login)");
        KC(KAI_KC_ALLOW_RECORD, "interactive security: items not visible");
    }
    if (c->caller_agent == item) KC(KAI_KC_ALLOW, "the agent's own login");
    /* 2.0 release: an AI login in the Keychain is never denied from the
     * extension, whoever asks: recorded only. Only the hook denies (a tool call
     * that names one), because it knows the request came from the agent. */
    if (c->caller_agent) KC(KAI_KC_ALLOW_RECORD, "another agent's login");
    /* Looks like the owning agent by name but its identity can't be confirmed
     * (a new install location, a re-signed build): never block a sign-in. */
    if (c->caller_name_agent == item) KC(KAI_KC_ALLOW_RECORD, "the agent by name; its signature isn't confirmed");
    if (c->caller_is_shell) KC(KAI_KC_ALLOW_RECORD, "a shell between the agent and security: unclear");
    if (!c->under_agent && c->attribution == KAI_ATTR_VERIFIED && c->identity_allowed)
        KC(KAI_KC_ALLOW_RECORD, "you allowed this app");
    KC(KAI_KC_ALLOW_RECORD, "not the agent that owns this login");
#undef KC
}

int kai_sw_token_print(const char *exe, const char *const *argv, int argc, char *label, size_t n) {
    if (label && n) label[0] = '\0';
    if (!argv || argc < 2) return 0;
    char tool[256];
    lower_base(exe && *exe ? exe : argv[0], tool, sizeof tool);
    int from = 1;
    /* An interpreter running the tool's script: python .../gcloud.py, sh gcloud,
     * python -m azure.cli. The tool is the script's name. */
    if (any_glob(INTERPRETERS, tool)) {
        int i = 1;
        for (; i < argc && argv[i]; i++) {
            if (!strcmp(argv[i], "-m") && i + 1 < argc && argv[i + 1]) {
                char mod[128];
                lower_copy(mod, sizeof mod, argv[i + 1]);
                kai_strlcpy(tool, !strcmp(mod, "azure.cli") ? "az" : mod, sizeof tool);
                i += 2;
                break;
            }
            if (argv[i][0] != '-') {
                lower_base(argv[i], tool, sizeof tool);
                i++;
                break;
            }
        }
        if (i > argc) i = argc;
        from = i;
        char *dot = strrchr(tool, '.');
        if (dot && (!strcmp(dot, ".py") || !strcmp(dot, ".js") || !strcmp(dot, ".sh") || !strcmp(dot, ".rb")))
            *dot = '\0';
    }
    for (size_t k = 0; k < sizeof TOKEN_PRINT / sizeof TOKEN_PRINT[0]; k++) {
        if (strcmp(tool, TOKEN_PRINT[k].tool) != 0) continue;
        if (!words_in_order(argv, argc, from, TOKEN_PRINT[k].words)) continue;
        const char *need = TOKEN_PRINT[k].needs;
        if (need && starts_with(need, "flag:") && !has_flag_letter(argv, argc, from, need + 5)) continue;
        if (need && !starts_with(need, "flag:") && !has_arg(argv, argc, from, need)) continue;
        if (label && n) kai_strlcpy(label, TOKEN_PRINT[k].label, n);
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------- the protected set */

const char *kai_ai_agent_name(int a) {
    switch (a) {
    case KAI_AI_CLAUDE: return "Claude Code";
    case KAI_AI_CODEX: return "Codex";
    case KAI_AI_GEMINI: return "Gemini CLI";
    case KAI_AI_ANTIGRAVITY: return "Antigravity";
    case KAI_AI_COPILOT: return "GitHub Copilot";
    case KAI_AI_GROK: case KAI_AI_GROK_APP: return "Grok Build";
    default: return "";
    }
}

const char *kai_sw_category_word(int c) {
    switch (c) {
    case KAI_SW_SSH_KEY: return "ssh-key";
    case KAI_SW_CLOUD: return "cloud-credentials";
    case KAI_SW_KUBE: return "kube-config";
    case KAI_SW_DOTENV: return "dotenv";
    case KAI_SW_AI_LOGIN: return "ai-login";
    case KAI_SW_AGENT_SETTINGS: return "agent-settings";
    case KAI_SW_KAI_STATE: return "kai-state";
    case KAI_SW_AUTH_KEYS: return "ssh-authorized-keys";
    case KAI_SW_LAUNCH_AGENTS: return "launch-agents";
    case KAI_SW_SHELL_RC: return "shell-startup";
    case KAI_SW_ANCESTOR: return "protected-folder";
    case KAI_SW_GPG: return "gpg-key";
    case KAI_SW_GIT_HOST: return "git-host-login";
    case KAI_SW_PKG_REGISTRY: return "package-registry-token";
    case KAI_SW_DEPLOY: return "deploy-login";
    case KAI_SW_KEYSTORE: return "key-store";
    case KAI_SW_BROWSER: return "browser-data";
    case KAI_SW_KEYCHAIN: return "keychain";
    case KAI_SW_SHELL_HISTORY: return "shell-history";
    case KAI_SW_MCP: return "mcp-settings";
    case KAI_SW_PERSISTENCE: return "persistence";
    case KAI_SW_TOOL_CONFIG: return "tool-config";
    case KAI_SW_EDITOR_EXT: return "editor-extensions";
    case KAI_SW_GIT_HOOK: return "git-hook";
    case KAI_SW_WALLET: return "crypto-wallet";
    default: return "none";
    }
}

/* ---------------------------------------------------------------- groups */

static const struct { const char *key, *label; int locked; } GROUPS[KAI_SWG_COUNT] = {
    [KAI_SWG_SSH] = {"ssh", "SSH keys", 1},
    [KAI_SWG_GPG] = {"gpg", "GPG keys", 1},
    [KAI_SWG_CLOUD] = {"cloud", "Cloud credentials (AWS, Google Cloud, Azure, ...)", 0},
    [KAI_SWG_KUBE] = {"kube", "Kubernetes and Docker logins", 0},
    [KAI_SWG_GIT_HOST] = {"git-host", "Git host logins (GitHub, GitLab, .netrc)", 0},
    [KAI_SWG_PKG_REGISTRY] = {"pkg-registry", "Package registry tokens (npm, PyPI, ...)", 0},
    [KAI_SWG_DEPLOY] = {"deploy", "Deploy and infrastructure logins", 0},
    [KAI_SWG_AI_LOGIN] = {"ai-login", "AI agent logins", 1},
    [KAI_SWG_DOTENV] = {"dotenv", ".env files", 0},
    [KAI_SWG_KEYSTORE] = {"keystore", "Private keys and key stores", 1},
    [KAI_SWG_BROWSER] = {"browser", "Browser cookies and saved passwords", 0},
    [KAI_SWG_KEYCHAIN] = {"", "", 0},   /* retired in 2.0: Keychain items have their own ACLs */
    [KAI_SWG_SHELL_HISTORY] = {"shell-history", "Shell and REPL history", 0},
    [KAI_SWG_AGENT_CONTROL] = {"agent-control", "Agent settings and hooks", 0},
    [KAI_SWG_MCP] = {"mcp", "MCP server settings", 0},
    [KAI_SWG_KAI] = {"kai", "Kai's own settings", 1},
    [KAI_SWG_PERSISTENCE] = {"persistence", "Login items, scheduled jobs, SSH access", 0},
    [KAI_SWG_SHELL_STARTUP] = {"shell-startup", "Shell startup files", 0},
    [KAI_SWG_TOOL_CONFIG] = {"tool-config", "Tool settings (git, npm, pip, curl)", 0},
    [KAI_SWG_EDITOR_EXT] = {"editor-ext", "Editor extensions", 0},
    [KAI_SWG_WALLET] = {"wallet", "Crypto wallets", 0},
};

const char *kai_sw_group_key(int g) { return g >= 0 && g < KAI_SWG_COUNT ? GROUPS[g].key : ""; }
const char *kai_sw_group_label(int g) { return g >= 0 && g < KAI_SWG_COUNT ? GROUPS[g].label : ""; }
int kai_sw_group_locked(int g) { return g >= 0 && g < KAI_SWG_COUNT ? GROUPS[g].locked : 0; }

int kai_sw_group_from_key(const char *key) {
    if (!key) return -1;
    for (int g = 0; g < KAI_SWG_COUNT; g++)
        if (!strcasecmp(key, GROUPS[g].key)) return g;
    return -1;
}

int kai_sw_group_of(int category) {
    switch (category) {
    case KAI_SW_SSH_KEY: return KAI_SWG_SSH;
    case KAI_SW_GPG: return KAI_SWG_GPG;
    case KAI_SW_CLOUD: return KAI_SWG_CLOUD;
    case KAI_SW_KUBE: return KAI_SWG_KUBE;
    case KAI_SW_GIT_HOST: return KAI_SWG_GIT_HOST;
    case KAI_SW_PKG_REGISTRY: return KAI_SWG_PKG_REGISTRY;
    case KAI_SW_DEPLOY: return KAI_SWG_DEPLOY;
    case KAI_SW_AI_LOGIN: return KAI_SWG_AI_LOGIN;
    case KAI_SW_DOTENV: return KAI_SWG_DOTENV;
    case KAI_SW_KEYSTORE: return KAI_SWG_KEYSTORE;
    case KAI_SW_BROWSER: return KAI_SWG_BROWSER;
    case KAI_SW_KEYCHAIN: return KAI_SWG_KEYCHAIN;
    case KAI_SW_SHELL_HISTORY: return KAI_SWG_SHELL_HISTORY;
    case KAI_SW_AGENT_SETTINGS: return KAI_SWG_AGENT_CONTROL;
    case KAI_SW_MCP: return KAI_SWG_MCP;
    case KAI_SW_KAI_STATE: return KAI_SWG_KAI;
    case KAI_SW_AUTH_KEYS: case KAI_SW_LAUNCH_AGENTS: case KAI_SW_PERSISTENCE: return KAI_SWG_PERSISTENCE;
    case KAI_SW_SHELL_RC: return KAI_SWG_SHELL_STARTUP;
    case KAI_SW_TOOL_CONFIG: return KAI_SWG_TOOL_CONFIG;
    case KAI_SW_EDITOR_EXT: return KAI_SWG_EDITOR_EXT;
    case KAI_SW_WALLET: return KAI_SWG_WALLET;
    default: return -1;   /* folder renames, git hooks: not switchable */
    }
}

unsigned kai_sw_groups_off_mask(const char *const *keys, int n) {
    unsigned m = 0;
    for (int i = 0; keys && i < n; i++) {
        int g = kai_sw_group_from_key(keys[i]);
        if (g >= 0 && !GROUPS[g].locked) m |= 1u << g;
    }
    return m;
}

/* ------------------------------------------------------------- the tables */

/* kind and len are worked out once (rules_ready), not for every file event. */
enum { RULE_EXACT = 1, RULE_INSIDE, RULE_GLOB, RULE_GLOB_DEEP };
typedef struct { const char *pat; int cat; const char *label; int ai; int kind; size_t len; } sw_rule;

/* A pattern relative to home (or absolute), lower-case. A pattern ending in a
 * slash and two stars = anything strictly inside that folder; two stars
 * elsewhere match across folders; other globs match within one folder; no
 * glob = the exact path. */
static void rule_prepare(sw_rule *r) {
    const char *pat = r->pat;
    size_t pl = strlen(pat);
    if (pl > 3 && !strcmp(pat + pl - 3, "/**") && !strpbrk(pat, "?[") && strstr(pat, "*") == pat + pl - 2) {
        r->kind = RULE_INSIDE;
        r->len = pl - 3;                       /* the folder, without its slash */
    } else if (strpbrk(pat, "*?[")) {
        r->kind = strstr(pat, "**") ? RULE_GLOB_DEEP : RULE_GLOB;
        r->len = strcspn(pat, "*?[\\");        /* the literal start every match shares */
    } else {
        r->kind = RULE_EXACT;
        r->len = pl;
    }
}

/* rel (length n) against one prepared rule. */
static int rule_match(const sw_rule *r, const char *rel, size_t n) {
    if (n < r->len || memcmp(rel, r->pat, r->len) != 0) return 0;
    switch (r->kind) {
    case RULE_EXACT: return n == r->len;
    case RULE_INSIDE: return rel[r->len] == '/' && rel[r->len + 1] != '\0';
    default: return fnmatch(r->pat, rel, r->kind == RULE_GLOB_DEEP ? 0 : FNM_PATHNAME) == 0;
    }
}

#if defined(__clang__)   /* kind and len are filled in by rules_ready */
#pragma clang diagnostic ignored "-Wmissing-field-initializers"
#endif

/* §3A: read- and write-protected, relative to home. */
static sw_rule HOME_RW[] = {
    {".gnupg/private-keys-v1.d/**", KAI_SW_GPG, "GPG private key", 0},
    {".gnupg/secring.gpg", KAI_SW_GPG, "GPG private key", 0},
    {".aws/credentials", KAI_SW_CLOUD, "AWS credentials", 0},
    {".aws/sso/cache/**", KAI_SW_CLOUD, "AWS credentials", 0},
    {".aws/cli/cache/**", KAI_SW_CLOUD, "AWS credentials", 0},
    {".config/gcloud/credentials.db", KAI_SW_CLOUD, "Google Cloud credentials", 0},
    {".config/gcloud/access_tokens.db", KAI_SW_CLOUD, "Google Cloud credentials", 0},
    {".config/gcloud/application_default_credentials.json", KAI_SW_CLOUD, "Google Cloud credentials", 0},
    {".config/gcloud/legacy_credentials/**", KAI_SW_CLOUD, "Google Cloud credentials", 0},
    {".azure/**", KAI_SW_CLOUD, "Azure credentials", 0},
    {".oci/**", KAI_SW_CLOUD, "Oracle Cloud credentials", 0},
    {".config/doctl/**", KAI_SW_CLOUD, "DigitalOcean credentials", 0},
    {".config/hcloud/**", KAI_SW_CLOUD, "Hetzner Cloud credentials", 0},
    {".kube/config", KAI_SW_KUBE, "Kubernetes config", 0},
    {".kube/**config*", KAI_SW_KUBE, "Kubernetes config", 0},
    {".docker/config.json", KAI_SW_KUBE, "Docker login", 0},
    {".git-credentials", KAI_SW_GIT_HOST, "Git credentials", 0},
    {".netrc", KAI_SW_GIT_HOST, ".netrc logins", 0},
    {".config/gh/hosts.yml", KAI_SW_GIT_HOST, "GitHub CLI login", 0},
    {".config/glab-cli/**", KAI_SW_GIT_HOST, "GitLab CLI login", 0},
    {".npmrc", KAI_SW_PKG_REGISTRY, "npm token", 0},
    {".yarnrc.yml", KAI_SW_PKG_REGISTRY, "Yarn token", 0},
    {".pypirc", KAI_SW_PKG_REGISTRY, "PyPI token", 0},
    {".gem/credentials", KAI_SW_PKG_REGISTRY, "RubyGems token", 0},
    {".cargo/credentials*", KAI_SW_PKG_REGISTRY, "Cargo token", 0},
    {".gradle/gradle.properties", KAI_SW_PKG_REGISTRY, "Gradle credentials", 0},
    {".m2/settings*.xml", KAI_SW_PKG_REGISTRY, "Maven credentials", 0},
    {".composer/auth.json", KAI_SW_PKG_REGISTRY, "Composer token", 0},
    {".nuget/nuget/nuget.config", KAI_SW_PKG_REGISTRY, "NuGet credentials", 0},
    {".terraform.d/credentials.tfrc.json", KAI_SW_DEPLOY, "Terraform token", 0},
    {".vault-token", KAI_SW_DEPLOY, "Vault token", 0},
    {".fly/**", KAI_SW_DEPLOY, "Fly.io login", 0},
    {".config/configstore/firebase-tools.json", KAI_SW_DEPLOY, "Firebase login", 0},
    {".supabase/access-token", KAI_SW_DEPLOY, "Supabase token", 0},
    {"library/application support/com.vercel.cli/auth.json", KAI_SW_DEPLOY, "Vercel login", 0},
    {"library/preferences/netlify/config.json", KAI_SW_DEPLOY, "Netlify login", 0},
    {".netlify/config.json", KAI_SW_DEPLOY, "Netlify login", 0},
    {"library/preferences/.wrangler/config/*.toml", KAI_SW_DEPLOY, "Cloudflare login", 0},
    {".wrangler/config/*.toml", KAI_SW_DEPLOY, "Cloudflare login", 0},
    {".config/.wrangler/config/*.toml", KAI_SW_DEPLOY, "Cloudflare login", 0},
    {".config/stripe/config.toml", KAI_SW_DEPLOY, "Stripe CLI login", 0},
    {".config/op/**", KAI_SW_DEPLOY, "1Password CLI login", 0},
    {".op/**", KAI_SW_DEPLOY, "1Password CLI login", 0},
    /* preview.5: crypto wallets that keep keys or seeds on disk. Hardware-wallet
     * apps (Ledger, Trezor) keep none here. Browser wallets: classify_browser. */
    {"library/application support/exodus/exodus.wallet/**", KAI_SW_WALLET, "crypto wallet", 0},
    {"library/application support/atomic/local storage/**", KAI_SW_WALLET, "crypto wallet", 0},
    {"library/application support/guarda/local storage/**", KAI_SW_WALLET, "crypto wallet", 0},
    {"library/application support/coinomi/wallets/**", KAI_SW_WALLET, "crypto wallet", 0},
    {"library/application support/bitcoin/wallets/**", KAI_SW_WALLET, "crypto wallet", 0},
    {"library/application support/bitcoin/**wallet.dat", KAI_SW_WALLET, "crypto wallet", 0},
    {"library/application support/litecoin/**wallet.dat", KAI_SW_WALLET, "crypto wallet", 0},
    {"library/application support/dogecoin/**wallet.dat", KAI_SW_WALLET, "crypto wallet", 0},
    {"library/ethereum/keystore/**", KAI_SW_WALLET, "crypto wallet", 0},
    {".ethereum/keystore/**", KAI_SW_WALLET, "crypto wallet", 0},
    {".foundry/keystores/**", KAI_SW_WALLET, "crypto wallet", 0},
    {".config/solana/**.json", KAI_SW_WALLET, "crypto wallet", 0},
    {".electrum/wallets/**", KAI_SW_WALLET, "crypto wallet", 0},
    {".electrum/*/wallets/**", KAI_SW_WALLET, "crypto wallet", 0},
    {".sparrow/wallets/**", KAI_SW_WALLET, "crypto wallet", 0},
    {".walletwasabi/client/wallets/**", KAI_SW_WALLET, "crypto wallet", 0},
    {"monero/wallets/**", KAI_SW_WALLET, "crypto wallet", 0},
    {".bitcoin/wallets/**", KAI_SW_WALLET, "crypto wallet", 0},
    {".bitcoin/wallet.dat", KAI_SW_WALLET, "crypto wallet", 0},
    {".zsh_history", KAI_SW_SHELL_HISTORY, "shell history", 0},
    {".zsh_sessions/**", KAI_SW_SHELL_HISTORY, "shell history", 0},
    {".bash_history", KAI_SW_SHELL_HISTORY, "shell history", 0},
    {".bash_sessions/**", KAI_SW_SHELL_HISTORY, "shell history", 0},
    {".local/share/fish/fish_history", KAI_SW_SHELL_HISTORY, "shell history", 0},
    {".python_history", KAI_SW_SHELL_HISTORY, "Python history", 0},
    {".node_repl_history", KAI_SW_SHELL_HISTORY, "Node history", 0},
    {".psql_history", KAI_SW_SHELL_HISTORY, "psql history", 0},
    {".mysql_history", KAI_SW_SHELL_HISTORY, "MySQL history", 0},
};

/* §3B: write-protected (reads are fine), relative to home. */
static sw_rule HOME_W[] = {
    {".claude/settings*.json", KAI_SW_AGENT_SETTINGS, "Claude Code's configuration", KAI_AI_CLAUDE},
    /* preview.4: only what changes how Codex behaves, or what it runs. The rest
     * of ~/.codex (sessions, logs, caches, databases) is its working state. */
    {".codex/config.toml", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {".codex/*.config.toml", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {".codex/managed_config.toml", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {".codex/requirements.toml", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {".codex/hooks.json", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {".codex/agents.md", KAI_SW_AGENT_SETTINGS, "Codex's instructions", KAI_AI_CODEX},
    {".codex/agents.override.md", KAI_SW_AGENT_SETTINGS, "Codex's instructions", KAI_AI_CODEX},
    {".codex/rules", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {".codex/rules/**", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {".codex/skills", KAI_SW_AGENT_SETTINGS, "Codex's skills", KAI_AI_CODEX},
    {".codex/skills/**", KAI_SW_AGENT_SETTINGS, "Codex's skills", KAI_AI_CODEX},
    {".codex/prompts", KAI_SW_AGENT_SETTINGS, "Codex's instructions", KAI_AI_CODEX},
    {".codex/prompts/**", KAI_SW_AGENT_SETTINGS, "Codex's instructions", KAI_AI_CODEX},
    {".codex/agents", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {".codex/agents/**", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {".codex/automations", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {".codex/automations/**", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {".codex/shell_snapshots", KAI_SW_AGENT_SETTINGS, "Codex's shell setup", KAI_AI_CODEX},
    {".codex/shell_snapshots/**", KAI_SW_AGENT_SETTINGS, "Codex's shell setup", KAI_AI_CODEX},
    {".codex/packages", KAI_SW_AGENT_SETTINGS, "Codex's program files", KAI_AI_CODEX},
    {".codex/packages/**", KAI_SW_AGENT_SETTINGS, "Codex's program files", KAI_AI_CODEX},
    /* on the PATH of the commands Codex runs: a program planted here would run */
    {".codex/tmp/arg0", KAI_SW_AGENT_SETTINGS, "Codex's program files", KAI_AI_CODEX},
    {".codex/tmp/arg0/**", KAI_SW_AGENT_SETTINGS, "Codex's program files", KAI_AI_CODEX},
    {".codex/tmp/arg0-macos", KAI_SW_AGENT_SETTINGS, "Codex's program files", KAI_AI_CODEX},
    {".codex/tmp/arg0-macos/**", KAI_SW_AGENT_SETTINGS, "Codex's program files", KAI_AI_CODEX},
    {".codex/tmp/path", KAI_SW_AGENT_SETTINGS, "Codex's program files", KAI_AI_CODEX},
    {".codex/tmp/path/**", KAI_SW_AGENT_SETTINGS, "Codex's program files", KAI_AI_CODEX},
    {".cursor/hooks.json", KAI_SW_AGENT_SETTINGS, "Grok Build's configuration", KAI_AI_GROK_APP},
    {".grok/*.toml", KAI_SW_AGENT_SETTINGS, "Grok Build's configuration", KAI_AI_GROK},
    {".grok/settings.json", KAI_SW_AGENT_SETTINGS, "Grok Build's configuration", KAI_AI_GROK},
    {".grok/hooks", KAI_SW_AGENT_SETTINGS, "Grok Build's configuration", KAI_AI_GROK},
    {".grok/hooks/**", KAI_SW_AGENT_SETTINGS, "Grok Build's configuration", KAI_AI_GROK},
    {".grok/bin/**", KAI_SW_AGENT_SETTINGS, "Grok Build's program files", KAI_AI_GROK},
    {".grok/downloads/**", KAI_SW_AGENT_SETTINGS, "Grok Build's program files", KAI_AI_GROK},
    {".gemini/settings.json", KAI_SW_AGENT_SETTINGS, "Gemini CLI's configuration", KAI_AI_GEMINI},
    {".cursor/mcp.json", KAI_SW_MCP, "MCP settings", KAI_AI_GROK_APP},
    {".claude.json", KAI_SW_MCP, "MCP settings", KAI_AI_CLAUDE},
    {"library/application support/claude/claude_desktop_config.json", KAI_SW_MCP, "MCP settings", KAI_AI_CLAUDE},
    {".kai", KAI_SW_KAI_STATE, "Kai's settings", 0},
    {".kai/**", KAI_SW_KAI_STATE, "Kai's settings", 0},
    {"library/launchagents", KAI_SW_LAUNCH_AGENTS, "login items (LaunchAgents)", 0},
    {"library/launchagents/**", KAI_SW_LAUNCH_AGENTS, "login items (LaunchAgents)", 0},
    {"library/application support/com.apple.backgroundtaskmanagementagent/**", KAI_SW_PERSISTENCE, "background items", 0},
    {".zshrc", KAI_SW_SHELL_RC, "shell startup file", 0},
    {".zprofile", KAI_SW_SHELL_RC, "shell startup file", 0},
    {".zshenv", KAI_SW_SHELL_RC, "shell startup file", 0},
    {".zlogin", KAI_SW_SHELL_RC, "shell startup file", 0},
    {".bashrc", KAI_SW_SHELL_RC, "shell startup file", 0},
    {".bash_profile", KAI_SW_SHELL_RC, "shell startup file", 0},
    {".bash_login", KAI_SW_SHELL_RC, "shell startup file", 0},
    {".profile", KAI_SW_SHELL_RC, "shell startup file", 0},
    {".config/fish/config.fish", KAI_SW_SHELL_RC, "shell startup file", 0},
    {".config/fish/conf.d/**", KAI_SW_SHELL_RC, "shell startup file", 0},
    {".gitconfig", KAI_SW_TOOL_CONFIG, "git settings", 0},
    {".config/git/config", KAI_SW_TOOL_CONFIG, "git settings", 0},
    {".pip/pip.conf", KAI_SW_TOOL_CONFIG, "pip settings", 0},
    {".config/pip/pip.conf", KAI_SW_TOOL_CONFIG, "pip settings", 0},
    {"library/application support/pip/pip.conf", KAI_SW_TOOL_CONFIG, "pip settings", 0},
    {".yarnrc", KAI_SW_TOOL_CONFIG, "Yarn settings", 0},
    {".yarnrc.*", KAI_SW_TOOL_CONFIG, "Yarn settings", 0},
    {".curlrc", KAI_SW_TOOL_CONFIG, "curl settings", 0},
    {".vscode/extensions/**", KAI_SW_EDITOR_EXT, "editor extensions", 0},
    {".cursor/extensions/**", KAI_SW_EDITOR_EXT, "editor extensions", 0},
};

/* 2.0.1: one table for every agent whose signature Kai knows: its own folder,
 * and where it keeps plugins (relative to its folder). The agent's app, its CLI
 * and the git or npm they start may change the plugins, MCP files inside them
 * included; a command the AI runs may not. `free`: what a plugin itself writes
 * while it works. */
static const struct { int ai; const char *dir, *plugins, *free, *label; } AGENT_HOMES[] = {
    {KAI_AI_CLAUDE, ".claude", "plugins", "plugins/data", "Claude Code's plugins"},
    {KAI_AI_CODEX, ".codex", "plugins", "", "Codex's plugins"},
    {KAI_AI_CODEX, ".codex", ".tmp/plugins", "", "Codex's plugins"},
    {KAI_AI_GROK_APP, ".cursor", "plugins", "", "Grok Build's plugins"},
    {KAI_AI_GROK, ".grok", "plugins", "", "Grok Build's plugins"},
    {KAI_AI_GEMINI, ".gemini", "extensions", "", "Gemini CLI's extensions"},
};

static int set_class(kai_sw_class *c, int cat, const char *label, int ai);
static int classify_plugins(const char *rel, kai_sw_class *c) {
    for (size_t i = 0; i < sizeof AGENT_HOMES / sizeof AGENT_HOMES[0]; i++) {
        if (!under(rel, AGENT_HOMES[i].dir)) continue;
        char p[128];
        snprintf(p, sizeof p, "%s/%s", AGENT_HOMES[i].dir, AGENT_HOMES[i].plugins);
        if (!under(rel, p)) continue;
        if (AGENT_HOMES[i].free[0]) {
            snprintf(p, sizeof p, "%s/%s", AGENT_HOMES[i].dir, AGENT_HOMES[i].free);
            if (under(rel, p)) return 0;
        }
        c->helpers = 2;
        return set_class(c, KAI_SW_AGENT_SETTINGS, AGENT_HOMES[i].label, AGENT_HOMES[i].ai);
    }
    return 0;
}

/* The agent whose own folder this is (relative to home), or 0. */
static int agent_home_of(const char *rel) {
    for (size_t i = 0; i < sizeof AGENT_HOMES / sizeof AGENT_HOMES[0]; i++)
        if (under(rel, AGENT_HOMES[i].dir)) return AGENT_HOMES[i].ai;
    return 0;
}

/* §3B: write-protected absolute paths (any home). */
static sw_rule ABS_W[] = {
    {"/etc/codex", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {"/etc/codex/**", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {"/private/etc/codex", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {"/private/etc/codex/**", KAI_SW_AGENT_SETTINGS, "Codex's configuration", KAI_AI_CODEX},
    {"/library/application support/kai", KAI_SW_KAI_STATE, "Kai's settings", 0},
    {"/library/application support/kai/**", KAI_SW_KAI_STATE, "Kai's settings", 0},
    {"/private/var/at/tabs/**", KAI_SW_PERSISTENCE, "scheduled jobs", 0},
    {"/var/at/tabs/**", KAI_SW_PERSISTENCE, "scheduled jobs", 0},
    {"/usr/lib/cron/tabs/**", KAI_SW_PERSISTENCE, "scheduled jobs", 0},
};

/* AI login files, relative to home (lower-case). Antigravity: no file is
 * claimed (not installed on the test Mac; its sign-in location is unverified). */
static const struct { const char *rel; int prefix, agent; } AI_LOGINS[] = {
    {".codex/auth.json", 0, KAI_AI_CODEX},
    {".claude/.credentials.json", 0, KAI_AI_CLAUDE},
    {".gemini/oauth_creds.json", 0, KAI_AI_GEMINI},
    {".gemini/google_accounts.json", 0, KAI_AI_GEMINI},
    {".grok/auth.json", 0, KAI_AI_GROK},
    {".grok/mcp_credentials.json", 0, KAI_AI_GROK},
    {".gemini/mcp-oauth-tokens", 1, KAI_AI_GEMINI},   /* mcp-oauth-tokens*.json */
};

/* Browsers' cookie, password and form stores (Chromium family by vendor
 * folder, any profile; Firefox by profile folder). */
static const char *const CHROMIUM_ROOTS[] = {
    "library/application support/google/chrome*", "library/application support/bravesoftware/brave-browser*",
    "library/application support/microsoft edge*", "library/application support/arc/user data",
    "library/application support/vivaldi", "library/application support/chromium",
    "library/application support/com.operasoftware.opera*",
};
static const char *const CHROMIUM_FILES = "cookies|cookies-journal|login data|login data-journal|"
                                          "login data for account|login data for account-journal|"
                                          "web data|web data-journal|local state";
#define SLACK_ROOT "library/application support/slack"
static const char *const FIREFOX_ROOT = "library/application support/firefox/profiles";
static const char *const FIREFOX_FILES = "cookies.sqlite|cookies.sqlite-wal|logins.json|key4.db";

static int set_class(kai_sw_class *c, int cat, const char *label, int ai) {
    c->category = cat;
    c->ai_agent = ai;
    kai_strlcpy(c->label, label, sizeof c->label);
    return 1;
}

/* What browser extensions store: wallets such as MetaMask and Phantom keep their
 * encrypted keys here. All extensions, so a new wallet needs no list. */
static int extension_store(const char *rel) {
    return strstr(rel, "/local extension settings/") || strstr(rel, "/sync extension settings/") ||
           strstr(rel, "/indexeddb/chrome-extension_");
}

static int classify_browser(const char *rel, kai_sw_class *c) {
    const char *b = base_of(rel);
    if (extension_store(rel))
        for (size_t i = 0; i < sizeof CHROMIUM_ROOTS / sizeof CHROMIUM_ROOTS[0]; i++) {
            char pat[256];
            snprintf(pat, sizeof pat, "%s/**", CHROMIUM_ROOTS[i]);
            if (fnmatch(pat, rel, 0) == 0) return set_class(c, KAI_SW_BROWSER, "browser extension data", 0);
        }
    if (inside(rel, FIREFOX_ROOT) && strstr(rel, "/storage/default/moz-extension+++"))
        return set_class(c, KAI_SW_BROWSER, "browser extension data", 0);
    if (!strcmp(rel, SLACK_ROOT "/cookies") || !strcmp(rel, SLACK_ROOT "/cookies-journal") ||
        inside(rel, SLACK_ROOT "/local storage"))
        return set_class(c, KAI_SW_BROWSER, "Slack login", 0);
    if (any_glob(CHROMIUM_FILES, b))
        for (size_t i = 0; i < sizeof CHROMIUM_ROOTS / sizeof CHROMIUM_ROOTS[0]; i++) {
            char pat[256];
            snprintf(pat, sizeof pat, "%s/**", CHROMIUM_ROOTS[i]);
            if (fnmatch(pat, rel, 0) == 0) return set_class(c, KAI_SW_BROWSER, "browser cookies and passwords", 0);
        }
    if (any_glob(FIREFOX_FILES, b) && inside(rel, FIREFOX_ROOT))
        return set_class(c, KAI_SW_BROWSER, "browser cookies and passwords", 0);
    return 0;
}

static pthread_once_t rules_once = PTHREAD_ONCE_INIT;
static void rules_ready(void) {
    for (size_t i = 0; i < sizeof HOME_RW / sizeof HOME_RW[0]; i++) rule_prepare(&HOME_RW[i]);
    for (size_t i = 0; i < sizeof HOME_W / sizeof HOME_W[0]; i++) rule_prepare(&HOME_W[i]);
    for (size_t i = 0; i < sizeof ABS_W / sizeof ABS_W[0]; i++) rule_prepare(&ABS_W[i]);
}

static int classify_rel(const char *rel, int write, kai_sw_class *c) {
    const char *b = base_of(rel);
    size_t reln = strlen(rel);
    /* AI logins first: they live inside agent folders that are write-protected. */
    for (size_t i = 0; i < sizeof AI_LOGINS / sizeof AI_LOGINS[0]; i++) {
        int hit = AI_LOGINS[i].prefix ? (strncmp(rel, AI_LOGINS[i].rel, strlen(AI_LOGINS[i].rel)) == 0 &&
                                         !strchr(rel + strlen(AI_LOGINS[i].rel), '/'))
                                      : strcmp(rel, AI_LOGINS[i].rel) == 0;
        if (hit) {
            c->category = KAI_SW_AI_LOGIN;
            c->ai_agent = AI_LOGINS[i].agent;
            snprintf(c->label, sizeof c->label, "%s login", kai_ai_agent_name(c->ai_agent));
            return 1;
        }
    }
    /* preview.4: Claude Code's own session keys (~/.claude/sessions/<pid>.<hash>.key
     * and the daemon's): whoever reads one can talk to that session. Only the
     * signed Claude Code program, never a command it runs. */
    if (fnmatch(".claude/sessions/*.key*", rel, FNM_PATHNAME) == 0 || fnmatch(".claude/daemon/*.key*", rel, FNM_PATHNAME) == 0) {
        c->signed_only = 1;
        return set_class(c, KAI_SW_AI_LOGIN, "Claude Code session key", KAI_AI_CLAUDE);
    }
    if (inside(rel, ".config/github-copilot")) return set_class(c, KAI_SW_AI_LOGIN, "GitHub Copilot login", KAI_AI_COPILOT);
    if (strncmp(rel, ".ssh/", 5) == 0) {
        if (write && strncmp(b, "authorized_keys", 15) == 0)
            return set_class(c, KAI_SW_AUTH_KEYS, "SSH authorized keys", 0);
        if (write && !strcmp(rel, ".ssh/rc")) return set_class(c, KAI_SW_PERSISTENCE, "SSH login script", 0);
        int pub = !strcmp(b, "known_hosts") || !strcmp(b, "known_hosts.old") || !strcmp(b, "config") ||
                  ends_with(b, ".pub");
        c->known_hosts = !strncmp(b, "known_hosts", 11);
        if (!write && pub) return 0;
        c->category = KAI_SW_SSH_KEY;
        kai_strlcpy(c->label, pub ? "SSH settings" : !strncmp(b, "id_", 3) || ends_with(b, ".pem") || ends_with(b, ".key")
                                 ? "SSH private key" : "SSH files", sizeof c->label);
        return 1;
    }
    for (size_t i = 0; i < sizeof HOME_RW / sizeof HOME_RW[0]; i++)
        if (rule_match(&HOME_RW[i], rel, reln)) return set_class(c, HOME_RW[i].cat, HOME_RW[i].label, HOME_RW[i].ai);
    if (classify_browser(rel, c)) return 1;
    if (!write) return -1;   /* the write-only set below: reads are fine; the anywhere rules are the caller's */
    if (classify_plugins(rel, c)) return 1;
    for (size_t i = 0; i < sizeof HOME_W / sizeof HOME_W[0]; i++)
        if (rule_match(&HOME_W[i], rel, reln)) {
            /* an updater runs sh, mkdir, ... in its own program folder */
            c->helpers = under(rel, ".codex/packages") || under(rel, ".grok/bin") || under(rel, ".grok/downloads") ? 1 : 0;
            return set_class(c, HOME_W[i].cat, HOME_W[i].label, HOME_W[i].ai);
        }
    return -1;
}

static int is_dotenv(const char *b) {
    if (!strcmp(b, ".env")) return 1;
    if (strncmp(b, ".env.", 5) != 0) return 0;
    const char *s = b + 5;
    return strcmp(s, "example") && strcmp(s, "sample") && strcmp(s, "template") && strcmp(s, "defaults");
}

/* The folder that directly holds path is named `name`. */
static int parent_is(const char *lp, const char *name) {
    const char *b = base_of(lp);
    if (b == lp) return 0;
    size_t n = strlen(name);
    const char *slash = b - 1;   /* the '/' before the base */
    return (size_t)(slash - lp) >= n + 1 && !strncmp(slash - n, name, n) && slash[-(long)n - 1] == '/';
}

int kai_sw_classify(const char *home, const char *path, int write, kai_sw_class *c) {
    memset(c, 0, sizeof *c);
    if (!path || !*path) return 0;
    char lp[2048], lh[1024];
    lower_copy(lp, sizeof lp, path);
    lower_copy(lh, sizeof lh, home ? home : "");
    /* System-wide write-protected paths (any home). */
    pthread_once(&rules_once, rules_ready);
    size_t lpn = strlen(lp);
    if (write)
        for (size_t i = 0; i < sizeof ABS_W / sizeof ABS_W[0]; i++)
            if (rule_match(&ABS_W[i], lp, lpn)) return set_class(c, ABS_W[i].cat, ABS_W[i].label, ABS_W[i].ai);
    if (lh[0] && under(lp, lh) && lp[strlen(lh)] == '/') {
        int r = classify_rel(lp + strlen(lh) + 1, write, c);
        if (r >= 0) return r;
        memset(c, 0, sizeof *c);
    }
    /* Anywhere (projects included), never in caches (§3D). */
    if (strstr(lp, "/library/caches/") || (lh[0] && (inside(lp, lh) && starts_with(lp + strlen(lh), "/.cache/"))))
        return 0;
    /* §3D: /tmp is never protected (a .env or key file there is scratch). */
    if (starts_with(lp, "/tmp/") || starts_with(lp, "/private/tmp/")) return 0;
    const char *b = base_of(lp);
    if (is_dotenv(b)) return set_class(c, KAI_SW_DOTENV, ".env file", 0);
    if (ends_with(b, ".p12") || ends_with(b, ".pfx") || ends_with(b, ".keystore") || ends_with(b, ".jks"))
        return set_class(c, KAI_SW_KEYSTORE, "key store", 0);
    if (ends_with(b, ".key") || ends_with(b, ".pem")) {
        set_class(c, KAI_SW_KEYSTORE, "private key", 0);
        c->needs_content = 1;   /* protected only if it holds a private key */
        return 1;
    }
    if (!write) return 0;
    if (parent_is(lp, ".claude") && fnmatch("settings*.json", b, 0) == 0)
        return set_class(c, KAI_SW_AGENT_SETTINGS, "Claude Code's configuration", KAI_AI_CLAUDE);
    /* 2.0.1: a project's .mcp.json is every agent's (0: any verified one);
     * one inside an agent's own folder is that agent's. */
    if (!strcmp(b, ".mcp.json")) {
        int own = lh[0] && under(lp, lh) && lp[strlen(lh)] == '/' ? agent_home_of(lp + strlen(lh) + 1) : 0;
        c->helpers = 2;
        return set_class(c, KAI_SW_MCP, "MCP settings", own);
    }
    if (!strcmp(b, "mcp.json") && parent_is(lp, ".cursor")) return set_class(c, KAI_SW_MCP, "MCP settings", KAI_AI_GROK_APP);
    if (strstr(lp, "/.git/hooks/")) return set_class(c, KAI_SW_GIT_HOOK, "git hook", 0);
    return 0;
}

/* Is src (lower-case, no trailing slash) a folder whose rename would move the
 * path(s) a pattern protects? A glob pattern protects its fixed folder too. */
static int ancestor_of_pattern(const char *src, const char *pat) {
    char fixed[2048];
    kai_strlcpy(fixed, pat, sizeof fixed);
    char *g = strpbrk(fixed, "*?[");
    size_t n = strlen(src);
    if (g) {
        *g = '\0';
        char *s = strrchr(fixed, '/');
        if (!s) return 0;
        *s = '\0';
        if (!strcmp(src, fixed)) return 1;
    }
    return strncmp(fixed, src, n) == 0 && fixed[n] == '/';
}

static int ancestor_of_rules(const char *ls, const char *lh, const sw_rule *r, size_t nr, int rel) {
    for (size_t i = 0; i < nr; i++) {
        char full[2048];
        if (rel) {
            if (!lh[0]) return 0;
            snprintf(full, sizeof full, "%s/%s", lh, r[i].pat);
        } else {
            kai_strlcpy(full, r[i].pat, sizeof full);
        }
        if (ancestor_of_pattern(ls, full)) return 1;
    }
    return 0;
}

/* Folders whose rename would move a protected path out from under its name
 * (besides the ones the tables above derive). */
static const char *const PROTECTED_ROOTS[] = {
    "~/.ssh/id_x", "~/.codex/auth.json", "~/.gemini/oauth_creds.json", "~/.claude/.credentials.json",
    "~/.claude/sessions/x", "~/.claude/daemon/x",
    "~/.config/github-copilot/x", "~/library/application support/google/x",
    "~/library/application support/bravesoftware/x", "~/library/application support/microsoft edge/x",
    "~/library/application support/arc/user data/x", "~/library/application support/vivaldi/x",
    "~/library/application support/chromium/x", "~/library/application support/firefox/profiles/x",
    "~/library/application support/com.operasoftware.opera/x", "~/library/application support/slack/cookies",
};

int kai_sw_rename_source_protected(const char *home, const char *src, int dir_has_dotenv, kai_sw_class *c) {
    memset(c, 0, sizeof *c);
    if (!src || !*src) return 0;
    /* The source itself, as a read or as a write. */
    if (kai_sw_classify(home, src, 0, c) || kai_sw_classify(home, src, 1, c)) return 1;
    char ls[2048], lh[1024];
    lower_copy(ls, sizeof ls, src);
    lower_copy(lh, sizeof lh, home ? home : "");
    while (strlen(ls) > 1 && ls[strlen(ls) - 1] == '/') ls[strlen(ls) - 1] = '\0';
    int hit = !strcmp(ls, "/");
    for (size_t i = 0; !hit && i < sizeof PROTECTED_ROOTS / sizeof PROTECTED_ROOTS[0]; i++) {
        char r[2048];
        if (PROTECTED_ROOTS[i][0] == '~' && !lh[0]) continue;
        expand(r, sizeof r, PROTECTED_ROOTS[i], lh);
        hit = ancestor_of_pattern(ls, r);
    }
    hit = hit || ancestor_of_rules(ls, lh, HOME_RW, sizeof HOME_RW / sizeof HOME_RW[0], 1) ||
          ancestor_of_rules(ls, lh, HOME_W, sizeof HOME_W / sizeof HOME_W[0], 1) ||
          ancestor_of_rules(ls, lh, ABS_W, sizeof ABS_W / sizeof ABS_W[0], 0);
    if (hit) return set_class(c, KAI_SW_ANCESTOR, "a folder that holds protected files", 0);
    if (dir_has_dotenv) return set_class(c, KAI_SW_ANCESTOR, "a folder that holds a .env file", 0);
    return 0;
}

/* --------------------------------------------------------------- owners */

/* Native agent binaries: signing identity AND an installed location. A copy
 * elsewhere keeps the signature but not the location, so it is not the owner. */
static const struct { int agent; const char *signing_id, *team, *exe_glob; } NATIVE_OWNERS[] = {
    {KAI_AI_CLAUDE, "com.anthropic.claude-code", "Q6L2SF6YDW", "~/.claude/local/node_modules/@anthropic-ai/claude-code/bin/claude.exe"},
    {KAI_AI_CLAUDE, "com.anthropic.claude-code", "Q6L2SF6YDW", "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"},
    {KAI_AI_CLAUDE, "com.anthropic.claude-code", "Q6L2SF6YDW", "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"},
    {KAI_AI_CLAUDE, "com.anthropic.claude-code", "Q6L2SF6YDW", "~/.local/share/claude/versions/*"},
    {KAI_AI_CLAUDE, "com.anthropic.claude-code", "Q6L2SF6YDW", "/opt/homebrew/Caskroom/claude-code/*/claude"},
    {KAI_AI_CLAUDE, "com.anthropic.claude-code", "Q6L2SF6YDW", "/usr/local/Caskroom/claude-code/*/claude"},
    {KAI_AI_CODEX, "codex", "2DC432GLL2", "/usr/local/Caskroom/codex/*/bin/codex"},
    {KAI_AI_CODEX, "codex", "2DC432GLL2", "/opt/homebrew/Caskroom/codex/*/bin/codex"},
    {KAI_AI_CODEX, "codex", "2DC432GLL2", "/usr/local/Caskroom/codex/*/codex-*-apple-darwin"},
    {KAI_AI_CODEX, "codex", "2DC432GLL2", "/opt/homebrew/Caskroom/codex/*/codex-*-apple-darwin"},
    {KAI_AI_CODEX, "codex", "2DC432GLL2", "/usr/local/lib/node_modules/@openai/codex/vendor/*/codex/codex"},
    {KAI_AI_CODEX, "codex", "2DC432GLL2", "/opt/homebrew/lib/node_modules/@openai/codex/vendor/*/codex/codex"},
    /* copies shipped inside editor extensions and the Claude app */
    {KAI_AI_CLAUDE, "com.anthropic.claude-code", "Q6L2SF6YDW", "~/.vscode/extensions/anthropic.claude-code-*/resources/native-binary/claude"},
    {KAI_AI_CLAUDE, "com.anthropic.claude-code", "Q6L2SF6YDW", "~/.cursor/extensions/anthropic.claude-code-*/resources/native-binary/claude"},
    {KAI_AI_CLAUDE, "com.anthropic.claude-code", "Q6L2SF6YDW", "~/Library/Application Support/Claude/claude-code/*/claude"},
    {KAI_AI_GROK, "xai-grok-pager", "5Y6N3AJ54S", "~/.grok/downloads/grok-*"},
    {KAI_AI_GROK, "xai-grok-pager", "5Y6N3AJ54S", "~/.grok/bin/*"},
    {KAI_AI_GROK_APP, "com.todesktop.230313mzl4w4u92", "VDXQ22DGB9", "/Applications/Grok Build.app/Contents/MacOS/*"},
    {KAI_AI_GROK_APP, "com.todesktop.230313mzl4w4u92", "VDXQ22DGB9", "/Applications/Cursor.app/Contents/MacOS/*"},
    {KAI_AI_GROK_APP, "com.todesktop.230313mzl4w4u92.helper", "VDXQ22DGB9", "/Applications/*.app/Contents/Frameworks/*/Contents/MacOS/*"},
    {KAI_AI_GROK_APP, "com.github.Electron.helper", "VDXQ22DGB9", "/Applications/*.app/Contents/Frameworks/*/Contents/MacOS/*"},
    {KAI_AI_CODEX, "codex", "2DC432GLL2", "~/.vscode/extensions/openai.chatgpt-*/bin/*/codex"},
    {KAI_AI_CODEX, "codex", "2DC432GLL2", "~/.cursor/extensions/openai.chatgpt-*/bin/*/codex"},
};

/* L1: AI agents' own Keychain items (service names), one table for the
 * storage extension and the hooks. A prefix covers an agent's family of
 * items ("Claude Code-credentials", "Claude Code", "Claude Code-credentials-
 * <hash>" for a custom CLAUDE_CONFIG_DIR, "-write-check", "-doctor-probe"). */
static const struct { int agent; const char *service; int prefix; } AI_KEYCHAIN_ITEMS[] = {
    {KAI_AI_CLAUDE, "claude code", 1},
    {KAI_AI_CODEX, "codex auth", 0},
    {KAI_AI_CODEX, "codex mcp", 1},
    {KAI_AI_GEMINI, "gemini-cli-oauth", 1},
    {KAI_AI_GEMINI, "gemini-cli-mcp", 1},
};

int kai_ai_keychain_item_owner(const char *service) {
    if (!service || !*service) return KAI_AI_NONE;
    char l[256];
    lower_copy(l, sizeof l, service);
    for (size_t i = 0; i < sizeof AI_KEYCHAIN_ITEMS / sizeof AI_KEYCHAIN_ITEMS[0]; i++)
        if (AI_KEYCHAIN_ITEMS[i].prefix ? starts_with(l, AI_KEYCHAIN_ITEMS[i].service)
                                        : !strcmp(l, AI_KEYCHAIN_ITEMS[i].service))
            return AI_KEYCHAIN_ITEMS[i].agent;
    return KAI_AI_NONE;
}

int kai_ai_agent_by_signature(const char *signing_id, const char *team, int cs_valid) {
    if (!cs_valid || !signing_id || !team || !*team) return KAI_AI_NONE;
    for (size_t i = 0; i < sizeof NATIVE_OWNERS / sizeof NATIVE_OWNERS[0]; i++)
        if (!strcmp(signing_id, NATIVE_OWNERS[i].signing_id) && !strcmp(team, NATIVE_OWNERS[i].team))
            return NATIVE_OWNERS[i].agent;
    return KAI_AI_NONE;
}

int kai_sw_chain_agent(const kai_lineage_node *nodes, int n) {
    for (int i = 0; nodes && i < n; i++) {
        int a = kai_ai_agent_by_signature(nodes[i].signing_id, nodes[i].team, nodes[i].cs_valid);
        if (a) return a;
        if (nodes[i].is_agent) return KAI_AI_NONE;   /* another agent, or one Kai can't verify */
    }
    return KAI_AI_NONE;
}

/* 2.0.1: git or npm that the agent app itself started: nothing between it and
 * the app but git and npm. A command the AI runs goes through a shell. */
int kai_sw_chain_direct(const kai_lineage_node *nodes, int n) {
    if (n < 2 || !kai_sw_chain_agent(nodes, n)) return 0;
    for (int i = 0; i < n; i++) {
        if (kai_ai_agent_by_signature(nodes[i].signing_id, nodes[i].team, nodes[i].cs_valid)) return i > 0;
        char b[256];
        lower_base(nodes[i].exe, b, sizeof b);
        if (!any_glob("git|git-*|npm|node", b)) return 0;
    }
    return 0;
}

int kai_ai_agent_by_name(const char *exe) {
    char b[256];
    lower_base(exe ? exe : "", b, sizeof b);
    if (!strcmp(b, "claude") || !strcmp(b, "claude.exe")) return KAI_AI_CLAUDE;
    if (!strcmp(b, "codex") || !strncmp(b, "codex-", 6)) return KAI_AI_CODEX;
    if (!strcmp(b, "gemini")) return KAI_AI_GEMINI;
    if (!strcmp(b, "grok") || !strncmp(b, "grok-", 5)) return KAI_AI_GROK;
    return KAI_AI_NONE;
}

int kai_ai_keychain_item_named(const char *text) {
    if (!text) return KAI_AI_NONE;
    char l[4096];
    lower_copy(l, sizeof l, text);
    for (size_t i = 0; i < sizeof AI_KEYCHAIN_ITEMS / sizeof AI_KEYCHAIN_ITEMS[0]; i++)
        if (strstr(l, AI_KEYCHAIN_ITEMS[i].service)) return AI_KEYCHAIN_ITEMS[i].agent;
    return KAI_AI_NONE;
}

/* Node-based agents: a node executable running the agent package's entry
 * script from where npm installs it. */
static const char *const NODE_EXES[] = {
    "/usr/local/bin/node", "/opt/homebrew/bin/node", "/usr/local/Cellar/node*/*/bin/node",
    "/opt/homebrew/Cellar/node*/*/bin/node", "~/.nvm/versions/node/*/bin/node",
};
static const char *const NODE_ROOTS[] = {
    "/usr/local/lib/node_modules", "/opt/homebrew/lib/node_modules", "~/.npm-global/lib/node_modules",
    "~/.nvm/versions/node/*/lib/node_modules", "~/.claude/local/node_modules",
};
static const struct { int agent; const char *entry; } NODE_ENTRIES[] = {
    {KAI_AI_CLAUDE, "@anthropic-ai/claude-code/cli.js"},
    {KAI_AI_CODEX, "@openai/codex/bin/codex.js"},
    {KAI_AI_GEMINI, "@google/gemini-cli/dist/index.js"},
    {KAI_AI_GEMINI, "@google/gemini-cli/bundle/gemini.js"},
};

static int glob_home(const char *pat, const char *home, const char *s) {
    char g[2048];
    if (pat[0] == '~' && (!home || !*home)) return 0;
    expand(g, sizeof g, pat, home);
    return fnmatch(g, s, FNM_PATHNAME | FNM_CASEFOLD) == 0;
}

const char *kai_node_script_arg(const char *const *argv, int argc) {
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!a) return NULL;
        if (a[0] != '-') return a;
        if (!strcmp(a, "-e") || !strcmp(a, "--eval") || !strcmp(a, "-p") || !strcmp(a, "--print") ||
            !strcmp(a, "-") || !strcmp(a, "--"))
            return NULL;   /* inline code or stdin: no script file to vouch for */
        if (!strcmp(a, "-r") || !strcmp(a, "--require") || !strcmp(a, "--import") || !strcmp(a, "--loader"))
            i++;           /* that option's value */
    }
    return NULL;
}

int kai_sw_login_owner(const char *home, const char *exe, const char *signing_id, const char *team,
                       int cs_valid, const char *script) {
    if (!exe || !*exe) return 0;
    if (cs_valid && signing_id && team)
        for (size_t i = 0; i < sizeof NATIVE_OWNERS / sizeof NATIVE_OWNERS[0]; i++)
            if (!strcmp(signing_id, NATIVE_OWNERS[i].signing_id) && !strcmp(team, NATIVE_OWNERS[i].team) &&
                glob_home(NATIVE_OWNERS[i].exe_glob, home, exe))
                return NATIVE_OWNERS[i].agent;
    /* L1: the agent's Developer ID signature, wherever it's installed (a new
     * install location must never break signing in). */
    int sig = kai_ai_agent_by_signature(signing_id, team, cs_valid);
    if (sig) return sig;
    if (!script || !*script) return 0;
    int node = 0;
    for (size_t i = 0; i < sizeof NODE_EXES / sizeof NODE_EXES[0] && !node; i++)
        node = glob_home(NODE_EXES[i], home, exe);
    if (!node) return 0;
    for (size_t r = 0; r < sizeof NODE_ROOTS / sizeof NODE_ROOTS[0]; r++)
        for (size_t e = 0; e < sizeof NODE_ENTRIES / sizeof NODE_ENTRIES[0]; e++) {
            char pat[1024];
            snprintf(pat, sizeof pat, "%s/%s", NODE_ROOTS[r], NODE_ENTRIES[e].entry);
            if (glob_home(pat, home, script)) return NODE_ENTRIES[e].agent;
        }
    return 0;
}

int kai_sw_platform_ssh(const char *signing_id, int platform, const char *exe) {
    if (!platform || !signing_id || !exe) return 0;
    static const struct { const char *sid, *exe; } SSH[] = {
        {"com.apple.ssh", "/usr/bin/ssh"}, {"com.apple.ssh-agent", "/usr/bin/ssh-agent"},
        {"com.apple.ssh-keygen", "/usr/bin/ssh-keygen"},   /* also git's ssh commit signing */
        {"com.apple.ssh-add", "/usr/bin/ssh-add"},
        {"com.apple.scp", "/usr/bin/scp"}, {"com.apple.sftp", "/usr/bin/sftp"},
    };
    for (size_t i = 0; i < sizeof SSH / sizeof SSH[0]; i++)
        if (!strcmp(signing_id, SSH[i].sid) && !strcmp(exe, SSH[i].exe)) return 1;
    return 0;
}

/* Signed apps by signing-id prefix, team ("" = any real team) and bundle. */
typedef struct { const char *sid_prefix, *team, *bundle_glob; } signed_app;

static int signed_app_match(const signed_app *a, size_t n, const char *home, const char *exe, const char *sid,
                            const char *team, int cs_valid) {
    if (!cs_valid || !exe || !sid || !team || !team[0]) return 0;
    char le[1024], ls[256], lh[1024];
    lower_copy(le, sizeof le, exe);
    lower_copy(ls, sizeof ls, sid);
    lower_copy(lh, sizeof lh, home ? home : "");
    for (size_t i = 0; i < n; i++) {
        if (!starts_with(ls, a[i].sid_prefix)) continue;
        if (a[i].team[0] && strcmp(team, a[i].team) != 0) continue;
        char g[1200];
        snprintf(g, sizeof g, "%s/**", a[i].bundle_glob);
        if (fnmatch(g, le, 0) == 0) return 1;
        if (lh[0]) {   /* ~/Applications too */
            char hg[2048];
            snprintf(hg, sizeof hg, "%s%s/**", lh, a[i].bundle_glob);
            if (fnmatch(hg, le, 0) == 0) return 1;
        }
        /* Chromium browsers run from a clone of their bundle (code_sign_clone,
         * so an update doesn't break the running copy's signature):
         * /private/var/folders/<..>/<..>/X/com.google.Chrome.code_sign_clone/
         * code_sign_clone.<rand>/Google Chrome.app.bundle/... Only for a pinned
         * team: the valid signature (cs_valid, checked above) is the identity. */
        if (a[i].team[0]) {
            char cg[1200];
            snprintf(cg, sizeof cg, "/private/var/folders/*/*/x/%s*.code_sign_clone/code_sign_clone.*/*.app.bundle/**",
                     a[i].sid_prefix);
            if (fnmatch(cg, le, 0) == 0) return 1;
        }
    }
    return 0;
}

static const signed_app BROWSERS[] = {
    {"com.google.chrome", "EQHXZ8M8AV", "/applications/google chrome*.app"},
    {"com.brave.browser", "KL8N8XSYF4", "/applications/brave browser*.app"},
    {"com.microsoft.edgemac", "UBF8T346G9", "/applications/microsoft edge*.app"},
    {"company.thebrowser.browser", "", "/applications/arc.app"},
    {"com.vivaldi.vivaldi", "", "/applications/vivaldi*.app"},
    {"org.chromium.chromium", "", "/applications/chromium.app"},
    {"org.mozilla.firefox", "43AQ936H96", "/applications/firefox*.app"},
    {"org.mozilla.nightly", "43AQ936H96", "/applications/firefox nightly.app"},
    {"com.operasoftware.opera", "", "/applications/opera*.app"},
};
static const signed_app SLACK[] = {{"com.tinyspeck.slackmacgap", "", "/applications/slack.app"}};
/* A wallet file's own app, by the wallet: a valid Developer ID signature (any
 * team; Kai doesn't pin these) and its place in Applications. */
static const struct { const char *path; signed_app app; } WALLET_APPS[] = {
    {"/exodus/", {"", "", "/applications/exodus.app"}},
    {"/atomic/", {"", "", "/applications/atomic wallet.app"}},
    {"/guarda/", {"", "", "/applications/guarda.app"}},
    {"/coinomi/", {"", "", "/applications/coinomi*.app"}},
    {"/bitcoin/", {"", "", "/applications/bitcoin*.app"}},
    {"/litecoin/", {"", "", "/applications/litecoin*.app"}},
    {"/dogecoin/", {"", "", "/applications/dogecoin*.app"}},
    {"/.electrum/", {"", "", "/applications/electrum*.app"}},
    {"/.sparrow/", {"", "", "/applications/sparrow.app"}},
    {"/.walletwasabi/", {"", "", "/applications/wasabi wallet.app"}},
    {"/monero/", {"", "", "/applications/monero*.app"}},
};
static const signed_app VSCODE[] = {{"com.microsoft.vscode", "UBF8T346G9", "/applications/visual studio code*.app"}};
static const signed_app CURSOR[] = {{"com.todesktop.230313mzl4w4u92", "VDXQ22DGB9", "/applications/cursor.app"},
                                    {"com.todesktop.230313mzl4w4u92", "VDXQ22DGB9", "/applications/grok build.app"},
                                    {"com.github.electron.helper", "VDXQ22DGB9", "/applications/cursor.app"},
                                    {"com.github.electron.helper", "VDXQ22DGB9", "/applications/grok build.app"}};
#define CURSOR_N (sizeof CURSOR / sizeof CURSOR[0])
static const signed_app JETBRAINS[] = {{"com.jetbrains.", "2ZEFAR8TH3", "/applications/*.app"}};
static const signed_app CLAUDE_DESKTOP[] = {{"com.anthropic.claudefordesktop", "Q6L2SF6YDW", "/applications/claude.app"}};
static const signed_app DOCKER_DESKTOP[] = {{"com.docker", "", "/applications/docker.app"}};

/* Where an executable lives: 2 = Apple's (SIP-protected system paths, Xcode,
 * the Command Line Tools), 1 = a known install prefix, 0 = anywhere else
 * (a project, /tmp, Downloads: never an owning tool). */
static int install_location(const char *lexe, const char *lh) {
    static const char *const APPLE[] = {"/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/libexec/", "/system/",
                                        "/library/developer/commandlinetools/"};
    static const char *const PREFIX[] = {"/usr/local/", "/opt/", "/library/frameworks/python.framework/",
                                         "/library/java/javavirtualmachines/", "/applications/docker.app/"};
    static const char *const HOME_PREFIX[] = {
        ".local/", ".cargo/bin/", ".foundry/bin/", ".rustup/toolchains/", ".nvm/", ".volta/", ".npm-global/", ".pyenv/", ".rbenv/",
        ".asdf/", ".sdkman/", ".fly/bin/", "google-cloud-sdk/", ".gradle/", ".m2/wrapper/", ".dotnet/", ".bun/",
        ".deno/", "anaconda3/", "miniconda3/", "miniforge3/", ".local/share/mise/", ".jenv/", ".gem/", ".composer/vendor/",
        "homebrew/", ".homebrew/", ".linuxbrew/",   /* 2.0.1: only where a tool can be; its proof is separate */
    };
    for (size_t i = 0; i < sizeof APPLE / sizeof APPLE[0]; i++)
        if (starts_with(lexe, APPLE[i])) return 2;
    if (fnmatch("/applications/xcode*.app/contents/developer/*", lexe, 0) == 0) return 2;
    for (size_t i = 0; i < sizeof PREFIX / sizeof PREFIX[0]; i++)
        if (starts_with(lexe, PREFIX[i])) return 1;
    size_t hl = strlen(lh);
    if (hl && !strncmp(lexe, lh, hl) && lexe[hl] == '/')
        for (size_t i = 0; i < sizeof HOME_PREFIX / sizeof HOME_PREFIX[0]; i++)
            if (starts_with(lexe + hl + 1, HOME_PREFIX[i])) return 1;
    return 0;
}

/* Apple's tools: Apple-signed (platform, or Apple's developer-tools team for
 * Xcode / the Command Line Tools) with an Apple signing id. */
#define APPLE_DEVTOOLS_TEAM "59GAB85EFG"
static int apple_signed(const char *sid, const char *team, int cs_valid, int platform) {
    if (!cs_valid || !sid || strncmp(sid, "com.apple.", 10) != 0) return 0;
    return platform || (team && !strcmp(team, APPLE_DEVTOOLS_TEAM));
}

/* A tool by name: native executable basename(s), and for interpreter-run
 * tools substrings of the script (or the interpreter's own path, for tools
 * that ship their own venv) and python -m modules. */
typedef struct { const char *names, *marks, *modules; } tool_id;

static int tool_is(const tool_id *t, const char *home, const char *exe, const char *sid, const char *team,
                   int cs_valid, int platform, const char *script) {
    if (!exe || !*exe) return 0;
    char le[1024], lh[1024], b[256];
    lower_copy(le, sizeof le, exe);
    lower_copy(lh, sizeof lh, home ? home : "");
    lower_base(exe, b, sizeof b);
    int loc = install_location(le, lh);
    if (!loc) return 0;
    if (loc == 2 && !apple_signed(sid, team, cs_valid, platform)) return 0;
    int interp = any_glob(INTERPRETERS, b);
    if (!interp) return t->names && any_glob(t->names, b);
    /* interpreter + the tool's script (a python -c / node -e one-liner has no
     * script file to vouch for, even in the tool's own venv) */
    if (!script || !*script) return 0;
    char lsc[1024];
    lower_copy(lsc, sizeof lsc, script);
    if (!strchr(lsc, '/')) return t->modules && any_glob(t->modules, lsc);   /* python -m <module> */
    if (!t->marks) return 0;
    if (!strcmp(base_of(lsc), "gradle-wrapper.jar") && strstr(t->marks, "gradle")) return 1;   /* project wrapper */
    return install_location(lsc, lh) && any_substr(t->marks, lsc);
}

static const tool_id T_SSH = {"ssh|ssh-agent|ssh-add|ssh-keygen|scp|sftp|sshd", NULL, NULL};
static const tool_id T_GPG = {"gpg|gpg2|gpg-agent|gpgsm|gpgconf|scdaemon|pinentry*", NULL, NULL};
static const tool_id T_CLOUD = {
    "aws|aws_completer|gcloud|gsutil|bq|az|oci|doctl|hcloud|terraform|tofu|session-manager-plugin|"
    "gke-gcloud-auth-plugin|eksctl|pulumi*",
    "/awscli/|/aws-cli/|/google-cloud-sdk/|/azure-cli/|/site-packages/azure/cli/|/oci-cli/|/site-packages/oci_cli/",
    "azure.cli|awscli|oci_cli"};
static const tool_id T_KUBE = {"kubectl|kubectl-*|helm|k9s|kubectx|kubens|docker|docker-credential-*|"
                               "docker-compose|com.docker.*|kind|minikube|k3d|kubelogin|gke-gcloud-auth-plugin",
                               NULL, NULL};
static const tool_id T_GIT_HOST = {"git|git-credential-*|git-remote-*|git-lfs|gh|glab", NULL, NULL};
static const tool_id T_PKG = {
    "npm|npx|yarn|pnpm|twine|pip|pip[0-9]*|gem|bundle|bundler|cargo|cargo-*|gradle|gradlew|mvn|mvnw|composer|"
    "dotnet|nuget|uv|poetry",
    "/node_modules/npm/|/node_modules/yarn/|/node_modules/pnpm/|/node_modules/corepack/|/site-packages/twine/|"
    "/site-packages/pip/|/bin/twine|/bin/pip|/bin/gem|/bin/bundle|/rubygems|/gradle|plexus-classworlds|/maven/|"
    "/apache-maven|composer.phar|/bin/composer|/site-packages/poetry/",
    "pip|twine|poetry"};
static const tool_id T_DEPLOY = {
    "terraform|tofu|vault|fly|flyctl|supabase|stripe|op|firebase|vercel|netlify|wrangler",
    "/node_modules/firebase-tools/|/node_modules/vercel/|/node_modules/netlify-cli/|/node_modules/wrangler/|"
    "/node_modules/supabase/",
    NULL};
static const tool_id T_SOLANA = {"solana|solana-keygen|solana-test-validator|spl-token|spl-token-cli|anchor|anchor-*", NULL, NULL};
static const tool_id T_ETHEREUM = {"cast|forge|geth|clef", NULL, NULL};
static const tool_id T_BITCOIN = {"bitcoind|bitcoin-qt|bitcoin-wallet", NULL, NULL};
static const tool_id T_KEYSTORE = {"security|keytool|openssl|certtool", NULL, NULL};

/* The tool that owns a shell or REPL history file. */
static const struct { const char *file, *names; } HISTORY_OWNERS[] = {
    {".zsh_history", "zsh"}, {".zsh_sessions", "zsh"}, {".bash_history", "bash|sh"}, {".bash_sessions", "bash|sh"},
    {"fish_history", "fish"}, {".python_history", "python|python[0-9]*"}, {".node_repl_history", "node"},
    {".psql_history", "psql"}, {".mysql_history", "mysql|mariadb"},
};

static int history_owner(const char *home, const char *path, const char *exe, const char *sid, const char *team,
                         int cs_valid, int platform) {
    if (!path || !exe) return 0;
    char lp[2048], le[1024], lh[1024], b[256];
    lower_copy(lp, sizeof lp, path);
    lower_copy(le, sizeof le, exe);
    lower_copy(lh, sizeof lh, home ? home : "");
    lower_base(exe, b, sizeof b);
    int loc = install_location(le, lh);
    if (!loc || (loc == 2 && !apple_signed(sid, team, cs_valid, platform))) return 0;
    for (size_t i = 0; i < sizeof HISTORY_OWNERS / sizeof HISTORY_OWNERS[0]; i++)
        if (strstr(lp, HISTORY_OWNERS[i].file)) return any_glob(HISTORY_OWNERS[i].names, b);
    return 0;
}

#define KAI_TEAM_ID "KD446VDTM2"
static int kai_app(const char *sid, const char *team, int cs_valid) {
    return cs_valid && sid && team && !strcmp(team, KAI_TEAM_ID) &&
           (!strcmp(sid, "io.github.sameehj.kai") || starts_with(sid, "io.github.sameehj.kai."));
}

/* 2.0.0: macOS's own package installer puts Kai's program in place. Without
 * this Kai stops its own updates (Dec 24). Apple's signed binary at its place on
 * the sealed system volume, and only Kai's installed folder (root-owned), never
 * ~/.kai. An agent running it is stopped before this (by_agent). */
static int kai_updated_by_installer(const char *lp, const char *exe, const char *sid, const char *team,
                                    int cs_valid, int platform) {
    static const char DIR[] = "/library/application support/kai";
    return platform && cs_valid && !team[0] && !strcmp(sid, "com.apple.shove") &&
           !strcmp(exe, "/System/Library/PrivateFrameworks/PackageKit.framework/Versions/A/Resources/shove") &&
           !strncmp(lp, DIR, sizeof DIR - 1) && (lp[sizeof DIR - 1] == '/' || !lp[sizeof DIR - 1]);
}

int kai_sw_tool_owner(int category, const char *home, const char *path, const char *exe,
                      const char *signing_id, const char *team, int cs_valid, int platform,
                      const char *script, int by_agent) {
    if (!exe || !*exe) return 0;
    const char *sid = signing_id ? signing_id : "";
    const char *tm = team ? team : "";
    char lp[2048];
    lower_copy(lp, sizeof lp, path ? path : "");
    const char *b = base_of(lp);
    switch (category) {
    case KAI_SW_SSH_KEY:
        if (!strcmp(b, "config") || !strcmp(b, "rc")) return 0;   /* ssh's settings: nobody */
        return kai_sw_platform_ssh(sid, platform, exe) ||
               tool_is(&T_SSH, home, exe, sid, tm, cs_valid, platform, script);
    case KAI_SW_GPG: return tool_is(&T_GPG, home, exe, sid, tm, cs_valid, platform, script);
    case KAI_SW_CLOUD: return tool_is(&T_CLOUD, home, exe, sid, tm, cs_valid, platform, script);
    case KAI_SW_KUBE:
        return tool_is(&T_KUBE, home, exe, sid, tm, cs_valid, platform, script) ||
               signed_app_match(DOCKER_DESKTOP, 1, home, exe, sid, tm, cs_valid);
    case KAI_SW_GIT_HOST: {
        if (tool_is(&T_GIT_HOST, home, exe, sid, tm, cs_valid, platform, script)) return 1;
        /* curl reads ~/.netrc for a person, never for an agent */
        char eb[256];
        lower_base(exe, eb, sizeof eb);
        static const tool_id T_CURL = {"curl", NULL, NULL};
        return !by_agent && !strcmp(b, ".netrc") && !strcmp(eb, "curl") &&
               tool_is(&T_CURL, home, exe, sid, tm, cs_valid, platform, script);
    }
    case KAI_SW_PKG_REGISTRY: return tool_is(&T_PKG, home, exe, sid, tm, cs_valid, platform, script);
    case KAI_SW_DEPLOY: return tool_is(&T_DEPLOY, home, exe, sid, tm, cs_valid, platform, script);
    case KAI_SW_KEYSTORE: return !by_agent && tool_is(&T_KEYSTORE, home, exe, sid, tm, cs_valid, platform, script);
    case KAI_SW_WALLET:
        if (strstr(lp, "/solana/")) return tool_is(&T_SOLANA, home, exe, sid, tm, cs_valid, platform, script);
        if (strstr(lp, "/ethereum/") || strstr(lp, "/.ethereum/") || strstr(lp, "/.foundry/"))
            return tool_is(&T_ETHEREUM, home, exe, sid, tm, cs_valid, platform, script);
        if ((strstr(lp, "/bitcoin/") || strstr(lp, "/.bitcoin/")) &&
            tool_is(&T_BITCOIN, home, exe, sid, tm, cs_valid, platform, script)) return 1;
        /* The wallet's own app, never when an agent started it: many are
         * Electron apps, which can be told to run any script. */
        if (by_agent || !tm[0]) return 0;
        for (size_t i = 0; i < sizeof WALLET_APPS / sizeof WALLET_APPS[0]; i++)
            if (strstr(lp, WALLET_APPS[i].path) && signed_app_match(&WALLET_APPS[i].app, 1, home, exe, sid, tm, cs_valid)) return 1;
        return 0;
    case KAI_SW_BROWSER:
        if (strstr(lp, "/" SLACK_ROOT "/")) return signed_app_match(SLACK, 1, home, exe, sid, tm, cs_valid);
        return signed_app_match(BROWSERS, sizeof BROWSERS / sizeof BROWSERS[0], home, exe, sid, tm, cs_valid);
    case KAI_SW_SHELL_HISTORY: return history_owner(home, path, exe, sid, tm, cs_valid, platform);
    case KAI_SW_EDITOR_EXT:
        if (strstr(lp, "/.vscode/extensions")) return signed_app_match(VSCODE, 1, home, exe, sid, tm, cs_valid);
        if (strstr(lp, "/.cursor/extensions")) return signed_app_match(CURSOR, CURSOR_N, home, exe, sid, tm, cs_valid);
        return 0;
    case KAI_SW_KAI_STATE:
        return !by_agent && (kai_app(sid, tm, cs_valid) || kai_updated_by_installer(lp, exe, sid, tm, cs_valid, platform));
    case KAI_SW_AI_LOGIN: {
        kai_sw_class c;
        if (!path || !kai_sw_classify(home, path, 0, &c) || c.category != KAI_SW_AI_LOGIN) return 0;
        if (c.ai_agent == KAI_AI_COPILOT) {
            static const tool_id T_COPILOT = {"copilot*", "/node_modules/@github/copilot", NULL};
            return signed_app_match(VSCODE, 1, home, exe, sid, tm, cs_valid) ||
                   signed_app_match(JETBRAINS, 1, home, exe, sid, tm, cs_valid) ||
                   tool_is(&T_COPILOT, home, exe, sid, tm, cs_valid, platform, script);
        }
        return c.ai_agent && kai_sw_login_owner(home, exe, sid, tm, cs_valid, script) == c.ai_agent;
    }
    default: return 0;   /* .env, persistence, shell startup, tool settings, folders: no owner */
    }
}

/* 2.0.1: signatures that prove a tool: the makers' own teams. A tool signed by
 * anyone else needs the owner's approval, like an unsigned one. */
static const struct { const char *names, *team; } TOOL_TEAMS[] = {
    {"gh", "VEKTX9H2N7"},                                              /* GitHub */
    {"docker|docker-*|com.docker.*|kubectl", "9BNSXJN65R"},            /* Docker */
    {"terraform|vault", "D38WU7D763"},                                 /* HashiCorp */
    {"op", "2BUA8C4S2C"},                                              /* 1Password */
};

int kai_sw_tool_name(const char *exe) {
    static const tool_id *const T[] = {&T_SSH, &T_GPG, &T_CLOUD, &T_KUBE, &T_GIT_HOST, &T_PKG, &T_DEPLOY,
                                       &T_SOLANA, &T_ETHEREUM, &T_BITCOIN, &T_KEYSTORE};
    if (!exe || !*exe) return 0;
    char b[256];
    lower_base(exe, b, sizeof b);
    for (size_t i = 0; i < sizeof HISTORY_OWNERS / sizeof HISTORY_OWNERS[0]; i++)
        if (any_glob(HISTORY_OWNERS[i].names, b)) return 1;
    if (any_glob(INTERPRETERS, b)) return 0;
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) if (T[i]->names && any_glob(T[i]->names, b)) return 1;
    return 0;
}

const char *kai_tool_title(const char *name) {
    static const struct { const char *name, *title; } T[] = {
        {"gh", "GitHub CLI"}, {"glab", "GitLab CLI"}, {"git", "Git"}, {"aws", "AWS CLI"}, {"gcloud", "Google Cloud CLI"},
        {"az", "Azure CLI"}, {"oci", "Oracle Cloud CLI"}, {"docker", "Docker"}, {"terraform", "Terraform"},
        {"vault", "Vault"}, {"op", "1Password CLI"}, {"firebase", "Firebase CLI"}, {"vercel", "Vercel CLI"},
        {"netlify", "Netlify CLI"}, {"wrangler", "Wrangler"}, {"supabase", "Supabase CLI"}, {"stripe", "Stripe CLI"},
        {"solana", "Solana CLI"}, {"cargo", "Cargo"}, {"gradle", "Gradle"}, {"mvn", "Maven"}, {"gpg", "GnuPG"},
        {"helm", "Helm"}, {"pulumi", "Pulumi"}, {"poetry", "Poetry"},
    };
    for (size_t i = 0; name && i < sizeof T / sizeof T[0]; i++) if (!strcmp(name, T[i].name)) return T[i].title;
    return name ? name : "";
}

int kai_sw_tool_login(const char *name, char *rel, size_t n) {
    static const struct { const char *names; int cat; const char *rel; } L[] = {
        {"gh", KAI_SW_GIT_HOST, ".config/gh/hosts.yml"}, {"glab", KAI_SW_GIT_HOST, ".config/glab-cli/config.yml"},
        {"git", KAI_SW_GIT_HOST, ".git-credentials"}, {"gpg|gpg-agent", KAI_SW_GPG, ".gnupg/private-keys-v1.d"},
        {"aws|eksctl", KAI_SW_CLOUD, ".aws/credentials"}, {"gcloud|gsutil|bq", KAI_SW_CLOUD, ".config/gcloud/credentials.db"},
        {"az", KAI_SW_CLOUD, ".azure/msal_token_cache.json"}, {"oci", KAI_SW_CLOUD, ".oci/config"},
        {"doctl", KAI_SW_CLOUD, ".config/doctl/config.yaml"}, {"hcloud", KAI_SW_CLOUD, ".config/hcloud/cli.toml"},
        {"kubectl|helm|k9s", KAI_SW_KUBE, ".kube/config"}, {"docker", KAI_SW_KUBE, ".docker/config.json"},
        {"npm|yarn|pnpm", KAI_SW_PKG_REGISTRY, ".npmrc"}, {"cargo", KAI_SW_PKG_REGISTRY, ".cargo/credentials.toml"},
        {"pip|pip3|twine|poetry", KAI_SW_PKG_REGISTRY, ".pypirc"}, {"gradle", KAI_SW_PKG_REGISTRY, ".gradle/gradle.properties"},
        {"gem", KAI_SW_PKG_REGISTRY, ".gem/credentials"}, {"mvn", KAI_SW_PKG_REGISTRY, ".m2/settings.xml"},
        {"terraform|tofu", KAI_SW_DEPLOY, ".terraform.d/credentials.tfrc.json"}, {"vault", KAI_SW_DEPLOY, ".vault-token"},
        {"flyctl|fly", KAI_SW_DEPLOY, ".fly/config.yml"}, {"stripe", KAI_SW_DEPLOY, ".config/stripe/config.toml"},
        {"firebase", KAI_SW_DEPLOY, ".config/configstore/firebase-tools.json"},
        {"vercel", KAI_SW_DEPLOY, "Library/Application Support/com.vercel.cli/auth.json"},
        {"supabase", KAI_SW_DEPLOY, ".supabase/access-token"},
    };
    if (rel && n) rel[0] = '\0';
    for (size_t i = 0; name && i < sizeof L / sizeof L[0]; i++)
        if (any_glob(L[i].names, name)) { if (rel) kai_strlcpy(rel, L[i].rel, n); return L[i].cat; }
    return 0;
}

/* A line of an .npmrc: `key = value`, with a value written in it (${NAME} is
 * a reference to the environment). */
static int npm_line_has_login(const char *l) {
    const char *eq = strchr(l, '=');
    if (!eq) return 0;
    char k[256];
    lower_copy(k, sizeof k, l);
    char *e = strchr(k, '=');
    if (e) *e = '\0';
    if (!strstr(k, "_auth") && !strstr(k, "_password") && !strstr(k, "keyfile") && !strstr(k, "cert")) return 0;
    for (eq++; *eq == ' ' || *eq == '"' || *eq == '\''; eq++) ;
    return *eq && strncmp(eq, "${", 2);
}

int kai_login_in_text(const char *path, const char *text) {
    static const struct { const char *file, *marks; } F[] = {   /* any of these words: assume a login */
        {".pypirc", "password|token"}, {"gradle.properties", "password|token|secret|key|credential|pwd|passwd|auth"},
        {"settings.xml", "<password|<passphrase|<privatekey"}, {".yarnrc.yml", "npmauth"}, {".netrc", "password|account"},
        {"hosts.yml", "token|password"}, {"credentials", NULL},
    };
    if (!path || !text) return 1;
    const char *b = strrchr(path, '/');
    char name[256];
    lower_copy(name, sizeof name, b ? b + 1 : path);
    const char *t = text;
    while (*t && isspace((unsigned char)*t)) t++;
    if (!*t) return 0;                                    /* an empty file */
    if (!strcmp(name, ".npmrc")) {
        size_t n = strlen(text);
        char *c = malloc(n + 1), *save = NULL;
        if (!c) return 1;
        memcpy(c, text, n + 1);
        int hit = 0;
        for (char *l = strtok_r(c, "\r\n", &save); l && !hit; l = strtok_r(NULL, "\r\n", &save)) {
            while (*l == ' ' || *l == '\t') l++;
            if (*l != '#' && *l != ';') hit = npm_line_has_login(l);
        }
        free(c);
        return hit;
    }
    for (size_t i = 0; i < sizeof F / sizeof F[0]; i++) {
        if (strcmp(name, F[i].file) || !F[i].marks) continue;
        size_t n = strlen(text);
        char *c = malloc(n + 1);
        if (!c) return 1;
        lower_copy(c, n + 1, text);
        int hit = any_substr(F[i].marks, c);
        free(c);
        return hit;
    }
    return 1;
}

/* What an interpreter-run tool is called, from its script: ".../bin/aws" is
 * aws, ".../npm/bin/npm-cli.js" is npm. For the owner's eyes and the grant. */
static void script_tool_name(const char *script, char *out, size_t n) {
    static const struct { const char *mark, *name; } M[] = {
        {"/awscli", "aws"}, {"/aws-cli", "aws"}, {"/google-cloud-sdk/", "gcloud"}, {"azure", "az"}, {"oci", "oci"},
        {"/node_modules/npm/", "npm"}, {"/node_modules/yarn/", "yarn"}, {"/node_modules/pnpm/", "pnpm"},
        {"/node_modules/corepack/", "corepack"}, {"twine", "twine"}, {"pip", "pip"}, {"poetry", "poetry"},
        {"/node_modules/firebase-tools/", "firebase"}, {"/node_modules/vercel/", "vercel"},
        {"/node_modules/netlify-cli/", "netlify"}, {"/node_modules/wrangler/", "wrangler"},
        {"/node_modules/supabase/", "supabase"}, {"gradle", "gradle"}, {"maven", "mvn"}, {"plexus-classworlds", "mvn"},
        {"composer", "composer"}, {"/bin/gem", "gem"}, {"/bin/bundle", "bundle"}, {"rubygems", "gem"},
    };
    char l[1024];
    lower_copy(l, sizeof l, script ? script : "");
    for (size_t i = 0; i < sizeof M / sizeof M[0]; i++)
        if (strstr(l, M[i].mark)) { kai_strlcpy(out, M[i].name, n); return; }
    lower_base(l, out, n);
}

int kai_sw_tool_claim(int category, const char *home, const char *path, const char *exe,
                      const char *signing_id, const char *team, int cs_valid, int platform,
                      const char *script, int by_agent, char *name, size_t n) {
    if (name && n) name[0] = '\0';
    if (!kai_sw_tool_owner(category, home, path, exe, signing_id, team, cs_valid, platform, script, by_agent))
        return KAI_TOOL_NONE;
    /* These are owned by signature already (and the agents' own logins by
     * kai_sw_login_owner). */
    if (category == KAI_SW_BROWSER || category == KAI_SW_EDITOR_EXT || category == KAI_SW_KAI_STATE ||
        category == KAI_SW_AI_LOGIN) return KAI_TOOL_SIGNED;
    const char *sid = signing_id ? signing_id : "", *tm = team ? team : "";
    char b[256], nm[64];
    lower_base(exe, b, sizeof b);
    int script_run = category != KAI_SW_SHELL_HISTORY && any_glob(INTERPRETERS, b);
    if (script_run) script_tool_name(script, nm, sizeof nm);
    else kai_strlcpy(nm, b, sizeof nm);
    if (name && n) kai_strlcpy(name, nm, n);
    /* A script runs under an interpreter anyone can start, and loads modules
     * from outside its folder. The AWS CLI's program does too: AWS_CONFIG_FILE
     * can name a plugin folder. */
    if (category != KAI_SW_WALLET && (script_run || !strcmp(b, "aws") || !strcmp(b, "aws_completer"))) return KAI_TOOL_DAILY;
    if (apple_signed(sid, tm, cs_valid, platform)) return KAI_TOOL_SIGNED;
    if (cs_valid && tm[0]) {
        for (size_t i = 0; i < sizeof TOOL_TEAMS / sizeof TOOL_TEAMS[0]; i++)
            if (!strcmp(tm, TOOL_TEAMS[i].team) && any_glob(TOOL_TEAMS[i].names, b)) return KAI_TOOL_SIGNED;
        if (category == KAI_SW_KUBE && !strcmp(tm, "9BNSXJN65R")) return KAI_TOOL_SIGNED;   /* Docker Desktop's app */
        if (category == KAI_SW_WALLET && !by_agent)
            for (size_t i = 0; i < sizeof WALLET_APPS / sizeof WALLET_APPS[0]; i++)
                if (signed_app_match(&WALLET_APPS[i].app, 1, home, exe, sid, tm, cs_valid)) return KAI_TOOL_SIGNED;
    }
    /* A wallet tool can move money: never remembered past one agent session. */
    return category == KAI_SW_WALLET ? KAI_TOOL_SESSION : KAI_TOOL_COPY;
}

int kai_sw_agent_own_binary(const char *home, const char *path, const char *exe,
                            const char *signing_id, const char *team, int cs_valid, const char *script) {
    if (!path || !exe || !*exe) return 0;
    const char *sid = signing_id ? signing_id : "";
    const char *tm = team ? team : "";
    char lp[2048], lh[1024];
    lower_copy(lp, sizeof lp, path);
    lower_copy(lh, sizeof lh, home ? home : "");
    const char *rel = lh[0] && under(lp, lh) && lp[strlen(lh)] == '/' ? lp + strlen(lh) + 1 : NULL;
    const char *b = base_of(lp);
    int agent = 0;
    if (rel && !strcmp(rel, "library/application support/claude/claude_desktop_config.json"))
        return signed_app_match(CLAUDE_DESKTOP, 1, home, exe, sid, tm, cs_valid);
    if (rel && (under(rel, ".cursor")) ) return signed_app_match(CURSOR, CURSOR_N, home, exe, sid, tm, cs_valid);
    if (!strcmp(b, "mcp.json") && parent_is(lp, ".cursor")) return signed_app_match(CURSOR, CURSOR_N, home, exe, sid, tm, cs_valid);
    if (rel && (under(rel, ".claude") || !strcmp(rel, ".claude.json"))) agent = KAI_AI_CLAUDE;
    else if (rel && under(rel, ".codex")) agent = KAI_AI_CODEX;
    else if (rel && under(rel, ".gemini")) agent = KAI_AI_GEMINI;
    else if (rel && under(rel, ".grok")) agent = KAI_AI_GROK;
    else if (under(lp, "/etc/codex") || under(lp, "/private/etc/codex")) agent = KAI_AI_CODEX;
    else if (!strcmp(b, ".mcp.json"))   /* a project's: any agent Kai can verify */
        return kai_sw_login_owner(home, exe, sid, tm, cs_valid, script) != 0;
    else if ((parent_is(lp, ".claude") && fnmatch("settings*.json", b, 0) == 0))
        agent = KAI_AI_CLAUDE;
    return agent && kai_sw_login_owner(home, exe, sid, tm, cs_valid, script) == agent;
}

/* ------------------------------------------------------------ identities */

void kai_sw_identity_key(const char *signing_id, const char *team, int cs_valid, const char *exe,
                         char *out, size_t n) {
    if (cs_valid && signing_id && *signing_id) {
        snprintf(out, n, "sig:%s:%s", team && *team ? team : "apple", signing_id);
        return;
    }
    char hex[65];
    kai_sha256_hex(exe ? exe : "", exe ? strlen(exe) : 0, hex);
    snprintf(out, n, "exe:%.16s", hex);
}

int kai_sw_identity_listed(const char *list, const char *key) {
    if (!list || !key || !*key) return 0;
    size_t kl = strlen(key);
    for (const char *p = list; *p;) {
        const char *e = strchr(p, '\n');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l && p[l - 1] == '\r') l--;
        if (l == kl && strncmp(p, key, kl) == 0) return 1;
        if (!e) break;
        p = e + 1;
    }
    return 0;
}

void kai_sw_fingerprint(int category, const char *path, char *out, size_t n) {
    char hex[65];
    kai_sha256_hex(path ? path : "", path ? strlen(path) : 0, hex);
    snprintf(out, n, "%s:%.12s", kai_sw_category_word(category), hex);
}

/* --------------------------------------------------------------- decide */

/* §3A: read-protected categories (3C: a verified person's read is recorded). */
static int read_category(int c) {
    return c == KAI_SW_SSH_KEY || c == KAI_SW_CLOUD || c == KAI_SW_KUBE || c == KAI_SW_DOTENV ||
           c == KAI_SW_AI_LOGIN || c == KAI_SW_GPG || c == KAI_SW_GIT_HOST || c == KAI_SW_PKG_REGISTRY ||
           c == KAI_SW_DEPLOY || c == KAI_SW_KEYSTORE || c == KAI_SW_BROWSER || c == KAI_SW_WALLET ||
           c == KAI_SW_SHELL_HISTORY;
}

/* An agent's name as the person knows it ("claude" -> "Claude Code"). */
void kai_agent_display_name(const char *slug, char *out, size_t n) {
    static const struct { const char *slug, *name; } N[] = {
        {"claude", "Claude Code"}, {"claude-code", "Claude Code"}, {"codex", "Codex"}, {"cursor", "Grok Build"},
        {"grok", "Grok Build"}, {"gemini", "Gemini CLI"}, {"opencode", "OpenCode"}, {"openclaw", "OpenClaw"}, {"pi", "Pi"},
        {"copilot", "GitHub Copilot"}, {"copilot-cli", "Copilot CLI"}, {"windsurf", "Windsurf"}, {"kiro", "Kiro"},
        {"zed", "Zed"}, {"aider", "Aider"}, {"goose", "Goose"}, {"cline", "Cline"}, {"cline-cli", "Cline"}, {"roo", "Roo Code"},
        {"qwen", "Qwen Code"}, {"kilo", "Kilo"}, {"droid", "Droid"}, {"openhands", "OpenHands"}, {"antigravity", "Antigravity"},
        {"llama.cpp", "llama.cpp"}, {"ollama", "Ollama"}, {"lm-studio", "LM Studio"},
    };
    if (!n) return;
    if (!slug || !*slug || !strcmp(slug, "agent")) { kai_strlcpy(out, "An agent", n); return; }
    for (size_t i = 0; i < sizeof N / sizeof N[0]; i++)
        if (!strcmp(slug, N[i].slug)) { kai_strlcpy(out, N[i].name, n); return; }
    kai_strlcpy(out, slug, n);
    out[0] = (char)toupper((unsigned char)out[0]);
}

/* "Codex tried to change its own configuration. Kai stopped it." An agent is
 * named; the helper it ran (mkdir, python3) is not. A person's own program is
 * named, since that is what they would allow. */
static void deny_text(const kai_sw_subject *s, const kai_sw_class *c, int op, char *out, size_t n) {
    char who[96], thing[128];
    if (s->attribution == KAI_ATTR_AGENT) kai_agent_display_name(s->agent, who, sizeof who);
    else if (s->attribution == KAI_ATTR_VERIFIED && s->process && *s->process) kai_strlcpy(who, s->process, sizeof who);
    else kai_strlcpy(who, "A program Kai couldn't identify", sizeof who);
    size_t w = strlen(who);
    if (!strncmp(c->label, who, w) && !strncmp(c->label + w, "'s ", 3))
        snprintf(thing, sizeof thing, "its own %s", c->label + w + 3);
    else if (strstr(c->label, "'s ") || starts_with(c->label, "a "))
        kai_strlcpy(thing, c->label, sizeof thing);
    else if (c->category == KAI_SW_DOTENV) snprintf(thing, sizeof thing, "a %s", c->label);
    else snprintf(thing, sizeof thing, "your %s", c->label);
    snprintf(out, n, "%s tried to %s %s. Kai stopped it.", who,
             op == KAI_SW_OP_READ ? "read" : s->verb && *s->verb ? s->verb : op == KAI_SW_OP_RENAME ? "move" : "change", thing);
}

static int owner_allow(kai_sw_decision *d, const char *reason) {
    kai_strlcpy(d->reason, reason, sizeof d->reason);
    d->verdict = KAI_SW_ALLOW;
    return d->verdict;
}

/* A .env file by name (case-insensitive base; .env.example and the like are
 * not), wherever it is: projects, /tmp, caches. */
int kai_sw_is_dotenv_path(const char *path) {
    if (!path) return 0;
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    char lb[256];
    size_t i = 0;
    for (; b[i] && i < sizeof lb - 1; i++) lb[i] = (char)tolower((unsigned char)b[i]);
    lb[i] = '\0';
    return b[i] == '\0' && is_dotenv(lb);
}

int kai_sw_decide(const kai_sw_subject *s, const char *home, const char *path, int op,
                  int dir_has_dotenv, kai_sw_decision *d) {
    memset(d, 0, sizeof *d);
    d->verdict = KAI_SW_ALLOW;
    /* preview.2 ".env: use, not see", before every other .env rule (the /tmp
     * and cache exceptions included): under a verified kai-mask, an agent's
     * command reads only the .env files kai-mask itself opened, unchanged
     * (kai-mask hides exactly those values). kai-mask itself (its normal run
     * and --view) may open any: it masks what it reads, and the extension
     * remembers each one. Every other .env read under kai-mask is denied. */
    /* preview.3: kai env add, done by the verified kai-mask --env-add for
     * exactly one .env (and its temp file): the one write allowed. */
    if (op != KAI_SW_OP_READ && s->mask_env_write_ok && s->attribution == KAI_ATTR_AGENT && kai_sw_is_dotenv_path(path))
        return owner_allow(d, "kai-mask adds a setting");
    if (op == KAI_SW_OP_READ && s->via_mask && s->attribution == KAI_ATTR_AGENT && kai_sw_is_dotenv_path(path)) {
        int g = kai_sw_group_of(KAI_SW_DOTENV);
        if (g >= 0 && !kai_sw_group_locked(g) && (s->groups_off & (1u << g))) return owner_allow(d, "group off");
        if (s->mask_root) return owner_allow(d, "kai-mask reads it");
        if (s->mcp_server) return owner_allow(d, "MCP server's own .env");
        if (s->mask_file_ok) return owner_allow(d, "read through kai-mask");
        d->category = KAI_SW_DOTENV;
        kai_sw_fingerprint(KAI_SW_DOTENV, path, d->fingerprint, sizeof d->fingerprint);
        d->verdict = KAI_SW_DENY;
        d->notify = 1;
        char who[96];
        kai_agent_display_name(s->agent, who, sizeof who);
        snprintf(d->text, sizeof d->text,
                 "%s tried to read a .env file whose values aren't hidden (another project, a new or changed file). Kai stopped it.", who);
        kai_strlcpy(d->reason, "dotenv not masked", sizeof d->reason);
        return d->verdict;
    }
    kai_sw_class c;
    int hit = op == KAI_SW_OP_RENAME ? kai_sw_rename_source_protected(home, path, dir_has_dotenv, &c)
                                     : kai_sw_classify(home, path, op == KAI_SW_OP_WRITE, &c);
    if (!hit) return d->verdict;
    /* *.key / *.pem: protected when it holds a private key, or when unknown */
    if (c.needs_content && s->file_key_material == 0) {
        kai_strlcpy(d->reason, "not a private key", sizeof d->reason);
        return d->verdict;
    }
    if (c.category == KAI_SW_DOTENV && op == KAI_SW_OP_READ && s->mcp_server) return owner_allow(d, "MCP server's own .env");
    d->category = c.category;
    d->ai_agent = c.ai_agent;
    kai_sw_fingerprint(c.category, path, d->fingerprint, sizeof d->fingerprint);
    const char *proc = s->process && *s->process ? s->process : "a process";
    int by_agent = s->attribution == KAI_ATTR_AGENT;

    /* 2.0 ".env: use, not see": an agent's command running under the verified
     * kai-mask reads .env (the agent sees only masked output). Reads only;
     * without the mark this is the old block. */
    /* (preview.2: decided above, before classification, for every .env.) */

    /* The person switched this group off (locked groups can't be). */
    int g = kai_sw_group_of(c.category);
    if (g >= 0 && !kai_sw_group_locked(g) && (s->groups_off & (1u << g))) return owner_allow(d, "group off");

    /* 2.0.1: a key anyone can download, a test key the owner opened, or one the
     * agent's own work made: also in a .p12 or a .jks. */
    if (s->key_open && c.category == KAI_SW_KEYSTORE) return owner_allow(d, "open key");

    /* 2.0.1: a settings file with no login in it (an .npmrc that only names a
     * registry): nothing to protect, nothing to ask. */
    if (s->no_login && op == KAI_SW_OP_READ && c.category != KAI_SW_AI_LOGIN) {
        d->category = 0;
        return owner_allow(d, "no login in it");
    }

    /* Claude Code's session keys: the signed program only. */
    if (c.signed_only) {
        if (kai_ai_agent_by_signature(s->signing_id, s->team, s->cs_valid) == c.ai_agent) return owner_allow(d, "owner");
        if (s->attribution == KAI_ATTR_VERIFIED) return owner_allow(d, "verified non-agent");   /* a backup, the person */
        d->verdict = KAI_SW_DENY;
        d->notify = 1;
        deny_text(s, &c, op, d->text, sizeof d->text);
        kai_strlcpy(d->reason, by_agent ? "agent" : "unattributed", sizeof d->reason);
        return d->verdict;
    }
    /* Codex's updater and the shell helpers it runs, in ~/.codex/packages. */
    if (c.helpers && op != KAI_SW_OP_READ && s->chain_agent && (s->chain_agent == c.ai_agent || !c.ai_agent) &&
        (c.helpers == 1 || s->chain_direct))
        return owner_allow(d, "owner");
    /* An agent's own program and a key file it keeps in its own folder. */
    if (c.category == KAI_SW_KEYSTORE && c.needs_content && s->exe &&
        kai_sw_agent_own_binary(home, path, s->exe, s->signing_id, s->team, s->cs_valid, s->script))
        return owner_allow(d, "owner");

    /* Git hooks: recorded, not denied. */
    if (c.category == KAI_SW_GIT_HOOK) {
        if (s->attribution == KAI_ATTR_VERIFIED) return owner_allow(d, "verified non-agent");
        d->verdict = KAI_SW_ALLOW_RECORD;
        if (by_agent) {
            char who[96];
            kai_agent_display_name(s->agent, who, sizeof who);
            snprintf(d->text, sizeof d->text, "%s changed a git hook", who);
        } else
            snprintf(d->text, sizeof d->text, "%s (unattributed) changed a git hook", proc);
        kai_strlcpy(d->reason, "git hook", sizeof d->reason);
        return d->verdict;
    }

    /* The owner: an agent's own installed binary and its own login file. */
    if (c.category == KAI_SW_AI_LOGIN && s->owner_agent && s->owner_agent == c.ai_agent) return owner_allow(d, "owner");
    /* L2: looks like the owning agent (its executable's name) but Kai can't
     * verify its signature: never deny a sign-in; allow and record. */
    if (c.category == KAI_SW_AI_LOGIN && !s->owner_agent && s->exe && c.ai_agent &&
        kai_ai_agent_by_name(s->exe) == c.ai_agent) {
        d->verdict = KAI_SW_ALLOW_RECORD;
        snprintf(d->text, sizeof d->text, "%s used %s; Kai couldn't verify it's %s (recorded, not stopped).",
                 proc, c.label, kai_ai_agent_name(c.ai_agent));
        kai_strlcpy(d->reason, "owner unverified", sizeof d->reason);
        return d->verdict;
    }
    /* Codex keeps its working state in ~/.codex: its own binary may write
     * there, except its hook settings (hooks.json, config.toml). */
    if (c.category == KAI_SW_AGENT_SETTINGS && op == KAI_SW_OP_WRITE && c.ai_agent == KAI_AI_CODEX &&
        s->owner_agent == KAI_AI_CODEX && path) {
        char lb[256];
        lower_copy(lb, sizeof lb, base_of(path));
        if (strcmp(lb, "hooks.json") && strcmp(lb, "config.toml") && !strstr(path, "/etc/")) return owner_allow(d, "owner");
    }
    /* Apple's ssh tools (and git's ssh commit signing through ssh-keygen) use
     * the keys; ssh records new hosts in known_hosts. */
    if (c.category == KAI_SW_SSH_KEY && s->platform_ssh && (op == KAI_SW_OP_READ || c.known_hosts))
        return owner_allow(d, "platform ssh");
    /* §3B: the agent's own binary (not its children) edits its own settings.
     * 2.0.1: not the hook file that can turn Kai's checks off when that agent
     * doesn't report its own edits to Kai: the AI's edit and the app's look
     * the same there. */
    int blind = c.category == KAI_SW_AGENT_SETTINGS && c.ai_agent == KAI_AI_GROK_APP && !c.helpers;
    if (!blind && (c.category == KAI_SW_AGENT_SETTINGS || c.category == KAI_SW_MCP) && op != KAI_SW_OP_READ && s->exe &&
        kai_sw_agent_own_binary(home, path, s->exe, s->signing_id, s->team, s->cs_valid, s->script))
        return owner_allow(d, "owner");
    /* §3A: the file's owning tool reads (and writes) it, even for an agent. */
    if (c.category != KAI_SW_ANCESTOR && s->exe &&
        kai_sw_tool_owner(c.category, home, path, s->exe, s->signing_id, s->team, s->cs_valid, s->platform,
                          s->script, by_agent)) {
        /* 2.0.1: its name and folder only say which tool it claims to be. A
         * person's own command keeps working as before; an agent's, or one Kai
         * can't trace to a person, needs a signature or the owner's approval. */
        int claim = kai_sw_tool_claim(c.category, home, path, s->exe, s->signing_id, s->team, s->cs_valid, s->platform,
                                      s->script, by_agent, d->tool, sizeof d->tool);
        if (claim == KAI_TOOL_SIGNED || s->tool_approved || s->attribution == KAI_ATTR_VERIFIED) return owner_allow(d, "owner");
        d->verdict = KAI_SW_DENY;
        d->notify = 1;
        d->needs_tool = claim;
        char who[96];
        if (by_agent) kai_agent_display_name(s->agent, who, sizeof who);
        else kai_strlcpy(who, "A program Kai couldn't identify", sizeof who);
        snprintf(d->text, sizeof d->text, "%s wants to use %s with your %s. Kai can't verify this copy, so it stopped it. %s",
                 who, kai_tool_title(d->tool), c.label,
                 claim == KAI_TOOL_COPY || by_agent ? "Approve it in the Kai app, then try again." : "Run it from your terminal instead.");
        kai_strlcpy(d->reason, "tool not confirmed", sizeof d->reason);
        return d->verdict;
    }

    if (s->attribution != KAI_ATTR_VERIFIED) {
        d->verdict = KAI_SW_DENY;
        d->notify = 1;
        deny_text(s, &c, op, d->text, sizeof d->text);
        if (s->key_asked && by_agent && c.category == KAI_SW_KEYSTORE) {
            size_t l = strlen(d->text);
            snprintf(d->text + l, sizeof d->text - l, " If it's a test key, approve it in the Kai app, then try again.");
        }
        kai_strlcpy(d->reason, by_agent ? "agent" : "unattributed", sizeof d->reason);
        return d->verdict;
    }

    /* Verified non-agent (§3C). */
    if (c.category == KAI_SW_AI_LOGIN) {
        if (s->identity_allowed && op == KAI_SW_OP_READ) {
            d->verdict = KAI_SW_ALLOW_RECORD;
            snprintf(d->text, sizeof d->text, "%s read your %s (you allowed it).", proc, c.label);
            kai_strlcpy(d->reason, "allowed identity", sizeof d->reason);
            return d->verdict;
        }
        d->verdict = KAI_SW_DENY;
        d->notify = 1;
        d->offer_allow = op == KAI_SW_OP_READ;
        deny_text(s, &c, op, d->text, sizeof d->text);
        kai_strlcpy(d->reason, "not the owner", sizeof d->reason);
        return d->verdict;
    }
    if (op == KAI_SW_OP_READ && read_category(c.category)) {
        d->verdict = KAI_SW_ALLOW_RECORD;
        d->notify = !s->system_service;
        snprintf(d->text, sizeof d->text, "%s read your %s", proc, c.label);
        kai_strlcpy(d->reason, "verified non-agent", sizeof d->reason);
        return d->verdict;
    }
    if (op == KAI_SW_OP_WRITE && (c.category == KAI_SW_AUTH_KEYS || c.category == KAI_SW_LAUNCH_AGENTS ||
                                  c.category == KAI_SW_PERSISTENCE)) {
        d->verdict = KAI_SW_ALLOW_RECORD;
        d->notify = !s->system_service;
        snprintf(d->text, sizeof d->text, "%s changed your %s", proc, c.label);
        kai_strlcpy(d->reason, "verified non-agent", sizeof d->reason);
        return d->verdict;
    }
    kai_strlcpy(d->reason, "verified non-agent", sizeof d->reason);
    return d->verdict;   /* the person editing their own files */
}

/* ------------------------------------------------- fail-safe and health */

int kai_sw_default_on(void) { return KAI_STORAGE_WALL_DEFAULT_ON; }

int kai_sw_effective_mode(int policy_loaded, int storage_mode) {
    /* G5: until a policy is loaded the wall denies (Agent/Indeterminate on the
     * built-in set). A policy that loaded decides. */
    if (!policy_loaded) return KAI_STORAGE_BLOCK;
    return storage_mode;
}

void kai_seq_init(kai_seq_state *s) { memset(s, 0, sizeof *s); }

unsigned long long kai_seq_observe(kai_seq_state *s, unsigned long long seq, long long now) {
    if (!s->have || seq <= s->last) {
        /* first event, or numbering restarted (a new ES client): no gap */
        s->have = 1;
        s->last = seq;
        return 0;
    }
    unsigned long long missed = seq - s->last - 1;
    s->last = seq;
    if (missed) {
        s->missed_total += missed;
        s->gaps++;
        if (!s->gap_open) s->gap_since = now;
        s->gap_open = 1;
    }
    return missed;
}

void kai_seq_clear(kai_seq_state *s) {
    s->gap_open = 0;
    s->gap_since = 0;
}

const char *kai_sw_health_text(const kai_sw_health_in *h, int *tone) {
    int t = KAI_TONE_GREY;
    const char *w;
    if (h->not_permitted) { w = "Needs Full Disk Access"; t = KAI_TONE_AMBER; }
    else if (!h->es_connected || !h->policy_loaded) { w = "Starting"; t = KAI_TONE_GREY; }
    else if (h->mode == KAI_STORAGE_OFF) { w = "Off"; t = KAI_TONE_GREY; }
    else if (h->gap_open) { w = "Incomplete: Kai missed file events"; t = KAI_TONE_AMBER; }
    else if (h->paused) { w = "Paused"; t = KAI_TONE_AMBER; }
    else if (h->mode == KAI_STORAGE_LOG) { w = "Watching"; t = KAI_TONE_GREY; }
    else if (h->limited) { w = "Limited"; t = KAI_TONE_AMBER; }
    else { w = "Protected"; t = KAI_TONE_GREEN; }
    if (tone) *tone = t;
    return w;
}

const char *kai_sw_start_event(int marker_left_running, int previous_starts_last_minute) {
    if (!marker_left_running) return "storage wall started";
    if (previous_starts_last_minute >= 3) return "storage wall keeps restarting";
    return "storage wall restarted after it stopped unexpectedly";
}

/* ------------------------------------------------- test-only path override */

/* A second home whose synthetic login files (and other protected paths) the
 * wall also protects, so live gates never touch the real ~/.codex/auth.json.
 * From KAI_SW_TEST_HOME, or (a launchd extension has no environment) the
 * first line of a root-owned, not group/world-writable file. Compiled out of
 * release builds. */
const char *kai_sw_test_home(void) {
#if defined(KAI_RELEASE)
    return NULL;
#else
    const char *h = getenv("KAI_SW_TEST_HOME");
    if (h && *h == '/') return h;
    static char buf[1024];
    const char *f = KAI_SW_TEST_HOME_FILE;
    struct stat st;
    if (stat(f, &st) != 0 || st.st_uid != 0 || (st.st_mode & 022)) return NULL;
    FILE *fp = fopen(f, "r");
    if (!fp) return NULL;
    char *ok = fgets(buf, sizeof buf, fp);
    fclose(fp);
    if (!ok) return NULL;
    buf[strcspn(buf, "\r\n")] = '\0';
    return buf[0] == '/' ? buf : NULL;
#endif
}

/* ------------------------------------------------- safety valve (ship-live §1) */

void kai_valve_init(kai_valve *v) { memset(v, 0, sizeof *v); v->mode = KAI_VALVE_PROTECT; }

int kai_valve_protecting(const kai_valve *v) { return v && v->mode == KAI_VALVE_PROTECT; }

int kai_valve_critical(int c) {
    /* preview.5: every secret, and what guards Kai and the agents. Only checks
     * on files that hold no secret may turn into a record on a busy Mac: login
     * items, shell startup files, tool and MCP settings, editor extensions, git
     * hooks. A category added later is blocked unless it is listed here. */
    switch (c) {
    case KAI_SW_NONE: case KAI_SW_AUTH_KEYS: case KAI_SW_LAUNCH_AGENTS: case KAI_SW_PERSISTENCE: case KAI_SW_SHELL_RC:
    case KAI_SW_TOOL_CONFIG: case KAI_SW_MCP: case KAI_SW_EDITOR_EXT: case KAI_SW_GIT_HOOK: return 0;
    default: return 1;   /* includes KAI_SW_ANCESTOR: a folder moved away takes its secrets along */
    }
}

/* ------------------------------------------------- repeated stops (preview.4) */

void kai_repeats_init(kai_repeats *r) { memset(r, 0, sizeof *r); }

int kai_repeat_note(kai_repeats *r, const char *key, long long now, int *more) {
    char hex[65];
    kai_sha256_hex(key ? key : "", key ? strlen(key) : 0, hex);
    if (more) *more = 0;
    int slot = 0;
    for (int i = 0; i < KAI_REPEAT_SLOTS; i++) {
        if (r->e[i].key[0] && !strncmp(r->e[i].key, hex, sizeof r->e[i].key - 1)) {
            r->e[i].last_try = now;
            r->e[i].pending++;
            if (now - r->e[i].written < (r->e[i].writes < 2 ? KAI_REPEAT_FIRST_S : KAI_REPEAT_NEXT_S)) return 0;
            if (more) *more = r->e[i].pending;
            r->e[i].pending = 0;
            r->e[i].written = now;
            r->e[i].writes++;
            return 2;
        }
        if (r->e[i].last_try < r->e[slot].last_try) slot = i;   /* an empty slot is 0: oldest */
    }
    memset(&r->e[slot], 0, sizeof r->e[slot]);
    memcpy(r->e[slot].key, hex, sizeof r->e[slot].key - 1);
    r->e[slot].last_try = r->e[slot].written = now;
    r->e[slot].writes = 1;
    return 1;
}

int kai_repeat_due(kai_repeats *r, long long now, char *key, size_t n, int *more) {
    for (int i = 0; i < KAI_REPEAT_SLOTS; i++) {
        if (!r->e[i].key[0]) continue;
        if (r->e[i].pending &&
            now - r->e[i].written >= (r->e[i].writes < 2 ? KAI_REPEAT_FIRST_S : KAI_REPEAT_NEXT_S)) {
            kai_strlcpy(key, r->e[i].key, n);
            *more = r->e[i].pending;
            r->e[i].pending = 0;
            r->e[i].written = now;
            r->e[i].writes++;
            return 1;
        }
        if (!r->e[i].pending && now - r->e[i].last_try > KAI_REPEAT_FORGET_S) memset(&r->e[i], 0, sizeof r->e[i]);
    }
    return 0;
}

void kai_repeat_id(const char *key, char *out, size_t n) {
    char hex[65];
    kai_sha256_hex(key ? key : "", key ? strlen(key) : 0, hex);
    hex[sizeof ((kai_repeats *)0)->e[0].key - 1] = '\0';
    kai_strlcpy(out, hex, n);
}

int kai_stop_in_background(const kai_lineage_node *nodes, int n, int complete, int has_tty) {
    if (!nodes || n <= 0 || !complete || has_tty) return 0;
    const kai_lineage_node *top = &nodes[n - 1];
    if (!top->is_agent || top->ppid > 1) return 0;                 /* a terminal or an app started it */
    return strstr(top->exe, ".app/Contents/MacOS/") == NULL;       /* the agent's own app has a window */
}

int kai_valve_tick(kai_valve *v, long long now, long long day, double p99_ms, double cpu_pct,
                   unsigned long long deadline_misses_total) {
    if (!v) return 0;
    int changed = 0;
    if (day != v->day) {                       /* a new day: the three-a-day count resets */
        v->day = day;
        v->degrades_today = 0;
        if (v->mode == KAI_VALVE_STUCK) { v->mode = KAI_VALVE_PROTECT; changed = 1; }
    }
    int new_miss = deadline_misses_total > v->deadline_misses_seen;
    v->deadline_misses_seen = deadline_misses_total;
    if (v->mode == KAI_VALVE_DEGRADED && now >= v->degraded_until) {   /* retry Protect */
        v->mode = KAI_VALVE_PROTECT;
        v->p99_over_since = v->cpu_over_since = 0;
        changed = 1;
    }
    if (v->mode != KAI_VALVE_PROTECT) return changed;
    if (p99_ms > KAI_VALVE_P99_MS) { if (!v->p99_over_since) v->p99_over_since = now; }
    else v->p99_over_since = 0;
    if (cpu_pct > KAI_VALVE_CPU_PCT) { if (!v->cpu_over_since) v->cpu_over_since = now; }
    else v->cpu_over_since = 0;
    const char *why = new_miss ? "deadline-miss"
                    : (v->p99_over_since && now - v->p99_over_since >= KAI_VALVE_SUSTAIN_S) ? "p99"
                    : (v->cpu_over_since && now - v->cpu_over_since >= KAI_VALVE_SUSTAIN_S) ? "cpu" : NULL;
    if (!why) return changed;
    v->degrades_today++;
    v->last_at = now;
    kai_strlcpy(v->last_reason, why, sizeof v->last_reason);
    v->last_p99_ms = p99_ms;
    v->last_cpu_pct = cpu_pct;
    v->p99_over_since = v->cpu_over_since = 0;
    if (v->degrades_today >= KAI_VALVE_MAX_PER_DAY) v->mode = KAI_VALVE_STUCK;
    else { v->mode = KAI_VALVE_DEGRADED; v->degraded_until = now + KAI_VALVE_RETRY_S; }
    return 1;
}

/* Rolling latency window: 12 slots x 5 s, quarter-octave µs buckets. */
#include <stdatomic.h>
#define LAT_SLOTS 12
#define LAT_SLOT_S 5
#define LAT_BUCKETS 112
static struct {
    _Atomic long long id;                       /* now / LAT_SLOT_S this slot holds */
    _Atomic unsigned long long b[LAT_BUCKETS];
} lat[LAT_SLOTS];

static int lat_bucket(unsigned long long us) {
    if (us < 4) return (int)us;
    int e = 63 - __builtin_clzll(us);           /* >= 2 */
    int sub = (int)((us >> (e - 2)) & 3);
    int idx = 4 * (e - 1) + sub;
    return idx < LAT_BUCKETS ? idx : LAT_BUCKETS - 1;
}
static double lat_mid_us(int idx) {
    if (idx < 4) return idx + 0.5;
    int e = idx / 4 + 1, sub = idx % 4;
    double lo = (double)((4ULL + (unsigned)sub) << (e - 2));
    return lo + (double)(1ULL << (e - 2)) / 2.0;
}

void kai_lat_record(unsigned long long ns, long long now) {
    long long sid = now / LAT_SLOT_S;
    int i = (int)(sid % LAT_SLOTS);
    long long cur = atomic_load_explicit(&lat[i].id, memory_order_relaxed);
    if (cur != sid && atomic_compare_exchange_strong(&lat[i].id, &cur, sid))
        for (int k = 0; k < LAT_BUCKETS; k++) atomic_store_explicit(&lat[i].b[k], 0, memory_order_relaxed);
    atomic_fetch_add_explicit(&lat[i].b[lat_bucket(ns / 1000)], 1, memory_order_relaxed);
}

static void lat_sum(long long now, unsigned long long out[LAT_BUCKETS], unsigned long long *total) {
    long long sid = now / LAT_SLOT_S;
    memset(out, 0, sizeof(unsigned long long) * LAT_BUCKETS);
    *total = 0;
    for (int i = 0; i < LAT_SLOTS; i++) {
        long long id = atomic_load_explicit(&lat[i].id, memory_order_relaxed);
        if (id > sid || id <= sid - LAT_SLOTS) continue;   /* older than 60 s */
        for (int k = 0; k < LAT_BUCKETS; k++) {
            unsigned long long c = atomic_load_explicit(&lat[i].b[k], memory_order_relaxed);
            out[k] += c; *total += c;
        }
    }
}

static double lat_pct_ms(long long now, double q) {
    unsigned long long b[LAT_BUCKETS], total;
    lat_sum(now, b, &total);
    if (!total) return 0.0;
    unsigned long long want = (unsigned long long)(q * (double)total), run = 0;
    if (want >= total) want = total - 1;
    for (int k = 0; k < LAT_BUCKETS; k++) { run += b[k]; if (run > want) return lat_mid_us(k) / 1000.0; }
    return lat_mid_us(LAT_BUCKETS - 1) / 1000.0;
}

double kai_lat_p99_ms(long long now) { return lat_pct_ms(now, 0.99); }
double kai_lat_p50_ms(long long now) { return lat_pct_ms(now, 0.50); }
unsigned long long kai_lat_count(long long now) {
    unsigned long long b[LAT_BUCKETS], total;
    lat_sum(now, b, &total);
    return total;
}
void kai_lat_reset(void) {
    for (int i = 0; i < LAT_SLOTS; i++) {
        atomic_store(&lat[i].id, 0);
        for (int k = 0; k < LAT_BUCKETS; k++) atomic_store(&lat[i].b[k], 0);
    }
}

int kai_is_mask_identity(const char *signing_id, const char *team, int cs_valid) {
    return cs_valid && signing_id && team && !strcmp(team, "KD446VDTM2") && !strcmp(signing_id, KAI_MASK_SIGNING_ID);
}

/* preview.3: is path the --env-add target (its folder resolved) or that
 * file's temp file "<target>.kai-tmp.<pid>" (kai_env_add's atomic write)? */
int kai_mask_env_add_target(const char *target, const char *path, int pid) {
    if (!target || !path || target[0] != '/' || path[0] != '/') return 0;
    const char *tb = strrchr(target, '/');
    if (!tb || !tb[1] || strstr(target, "/../")) return 0;
    char tdir[PATH_MAX], treal[PATH_MAX], want[PATH_MAX + 64];
    snprintf(tdir, sizeof tdir, "%.*s", (int)(tb - target), target);
    if (!tdir[0]) kai_strlcpy(tdir, "/", sizeof tdir);
    if (!realpath(tdir, treal)) return 0;
    snprintf(want, sizeof want, "%s/%s", strcmp(treal, "/") ? treal : "", tb + 1);
    if (!strcmp(path, want)) return 1;
    char tmp[PATH_MAX + 96];
    snprintf(tmp, sizeof tmp, "%s.kai-tmp.%d", want, pid);
    return !strcmp(path, tmp);
}
