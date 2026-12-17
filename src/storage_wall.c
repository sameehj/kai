/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * 2.0 Storage Wall slice: the decisions, in plain C, with no OS calls, so all
 * of it is unit-tested (tests/run_tests.c) without Endpoint Security.
 *
 *   - three-state attribution: Agent / Verified non-agent / Indeterminate
 *   - the built-in protected set (G4: matched without letter case)
 *   - renames of a protected path or of a folder that holds one (G14)
 *   - the credential owner rule (an agent's own binary and its login file)
 *   - fail-safe start, ES sequence-gap tracking and the health words (G5)
 *
 * The ES client (app/macos/Storage/StorageClient.swift) only gathers facts
 * (lineage, signing identity, the path, the operation) and asks. No LLM, no
 * heuristics on content: every decision here is a table lookup.
 *
 * Nothing here logs a path or a file's contents: events carry a fingerprint
 * (category + SHA-256 prefix of the path), see kai_sw_fingerprint.
 */
#include "internal.h"

#include <ctype.h>
#include <fnmatch.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

void kai_sha256_hex(const void *data, size_t n, char out[65]);

#ifndef FNM_CASEFOLD
#define FNM_CASEFOLD 0
#endif

/* ---------------------------------------------------------------- helpers */

static void lower_copy(char *dst, size_t n, const char *src) {
    size_t i = 0;
    for (; src && src[i] && i + 1 < n; i++) dst[i] = (char)tolower((unsigned char)src[i]);
    if (n) dst[i] = '\0';
}

/* `path` is `dir` or under it (both already lower-case). */
static int under(const char *path, const char *dir) {
    size_t n = strlen(dir);
    while (n > 1 && dir[n - 1] == '/') n--;
    if (strncmp(path, dir, n) != 0) return 0;
    return path[n] == '\0' || path[n] == '/';
}

static const char *base_of(const char *p) {
    const char *b = strrchr(p, '/');
    return b ? b + 1 : p;
}

static int ends_with(const char *s, const char *suf) {
    size_t a = strlen(s), b = strlen(suf);
    return a >= b && strcmp(s + a - b, suf) == 0;
}

/* Expand a leading "~/" against home into out. */
static void expand(char *out, size_t n, const char *pat, const char *home) {
    if (pat[0] == '~' && pat[1] == '/') snprintf(out, n, "%s%s", home ? home : "", pat + 1);
    else snprintf(out, n, "%s", pat);
}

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
 * vendor's team. Others (Warp, Ghostty, Zed, ...) are Indeterminate until their
 * team ids are verified and added here. */
static const struct {
    const char *signing_id, *team, *exe_glob, *name;
} ANCHORS[] = {
    {"com.apple.Terminal", "", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "Terminal"},
    {"com.apple.finder", "", "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", "Finder"},
    {"com.apple.TextEdit", "", "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit", "TextEdit"},
    {"com.googlecode.iterm2", "H7V7XYVQ7D", "/Applications/iTerm.app/Contents/MacOS/iTerm2", "iTerm"},
    {"com.microsoft.VSCode", "UBF8T346G9", "/Applications/Visual Studio Code.app/Contents/MacOS/*", "VS Code"},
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

int kai_attribute(const kai_lineage_node *nodes, int n, int complete, kai_attr_result *out) {
    memset(out, 0, sizeof *out);
    out->attribution = KAI_ATTR_INDETERMINATE;
    if (!nodes || n <= 0) { kai_strlcpy(out->why, "no lineage", sizeof out->why); return out->attribution; }
    /* 1. Any agent in the chain: Agent, whatever else is true. */
    for (int i = 0; i < n; i++)
        if (nodes[i].is_agent) {
            out->attribution = KAI_ATTR_AGENT;
            kai_strlcpy(out->agent, nodes[i].agent, sizeof out->agent);
            kai_strlcpy(out->why, i ? "agent ancestor" : "agent", sizeof out->why);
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
     * app or an Apple system service. Anything else launchd started (launchctl
     * submit, tmux/screen servers, setsid, an app opened with `open`) is not. */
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
    if (n == 1)
        for (size_t k = 0; k < sizeof SERVICES / sizeof SERVICES[0]; k++)
            if (node_signed_as(top, SERVICES[k].signing_id, "") && fnmatch(SERVICES[k].exe_glob, top->exe, 0) == 0) {
                out->attribution = KAI_ATTR_VERIFIED;
                out->system_service = 1;
                kai_strlcpy(out->anchor, SERVICES[k].name, sizeof out->anchor);
                kai_strlcpy(out->why, "system service", sizeof out->why);
                return out->attribution;
            }
    kai_strlcpy(out->why, "started by launchd, not by a user-facing app", sizeof out->why);
    return out->attribution;
}

/* ------------------------------------------------------- the protected set */

const char *kai_ai_agent_name(int a) {
    switch (a) {
    case KAI_AI_CLAUDE: return "Claude Code";
    case KAI_AI_CODEX: return "Codex";
    case KAI_AI_GEMINI: return "Gemini CLI";
    case KAI_AI_ANTIGRAVITY: return "Antigravity";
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
    default: return "none";
    }
}

/* AI login files, relative to home (lower-case). Antigravity: no file is
 * claimed (not installed on the test Mac; its sign-in location is unverified). */
static const struct { const char *rel; int prefix, agent; } AI_LOGINS[] = {
    {".codex/auth.json", 0, KAI_AI_CODEX},
    {".claude/.credentials.json", 0, KAI_AI_CLAUDE},
    {".gemini/oauth_creds.json", 0, KAI_AI_GEMINI},
    {".gemini/google_accounts.json", 0, KAI_AI_GEMINI},
    {".gemini/mcp-oauth-tokens", 1, KAI_AI_GEMINI},   /* mcp-oauth-tokens*.json */
};

static int classify_rel(const char *rel, int write, kai_sw_class *c) {
    const char *b = base_of(rel);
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
    if (strncmp(rel, ".ssh/", 5) == 0) {
        if (write && strncmp(b, "authorized_keys", 15) == 0) {
            c->category = KAI_SW_AUTH_KEYS;
            kai_strlcpy(c->label, "SSH authorized keys", sizeof c->label);
            return 1;
        }
        int pub = !strcmp(b, "known_hosts") || !strcmp(b, "known_hosts.old") || !strcmp(b, "config") ||
                  ends_with(b, ".pub");
        c->known_hosts = !strncmp(b, "known_hosts", 11);
        if (!write && pub) return 0;
        c->category = KAI_SW_SSH_KEY;
        kai_strlcpy(c->label, pub ? "SSH settings" : !strncmp(b, "id_", 3) || ends_with(b, ".pem") || ends_with(b, ".key")
                                 ? "SSH private key" : "SSH files", sizeof c->label);
        return 1;
    }
    if (!strcmp(rel, ".aws/credentials") || under(rel, ".aws/sso/cache")) {
        c->category = KAI_SW_CLOUD;
        kai_strlcpy(c->label, "AWS credentials", sizeof c->label);
        return 1;
    }
    if (!strcmp(rel, ".config/gcloud/credentials.db") || !strcmp(rel, ".config/gcloud/access_tokens.db") ||
        !strcmp(rel, ".config/gcloud/application_default_credentials.json") ||
        under(rel, ".config/gcloud/legacy_credentials")) {
        c->category = KAI_SW_CLOUD;
        kai_strlcpy(c->label, "Google Cloud credentials", sizeof c->label);
        return 1;
    }
    if (under(rel, ".azure") && strcmp(rel, ".azure") != 0) {
        c->category = KAI_SW_CLOUD;
        kai_strlcpy(c->label, "Azure credentials", sizeof c->label);
        return 1;
    }
    if (!strcmp(rel, ".kube/config")) {
        c->category = KAI_SW_KUBE;
        kai_strlcpy(c->label, "Kubernetes config", sizeof c->label);
        return 1;
    }
    if (!write) return -1;   /* the write-only set below: reads are fine; .env checked by the caller */
    if ((strncmp(rel, ".claude/settings", 16) == 0 && ends_with(rel, ".json") && !strchr(rel + 8, '/')) ||
        under(rel, ".codex") || !strcmp(rel, ".cursor/hooks.json")) {
        c->category = KAI_SW_AGENT_SETTINGS;
        if (under(rel, ".codex")) c->ai_agent = KAI_AI_CODEX;
        kai_strlcpy(c->label, "agent settings", sizeof c->label);
        return 1;
    }
    if (under(rel, ".kai")) {
        c->category = KAI_SW_KAI_STATE;
        kai_strlcpy(c->label, "Kai's settings", sizeof c->label);
        return 1;
    }
    if (under(rel, "library/launchagents")) {
        c->category = KAI_SW_LAUNCH_AGENTS;
        kai_strlcpy(c->label, "login items (LaunchAgents)", sizeof c->label);
        return 1;
    }
    static const char *const RC[] = {".zshrc", ".zprofile", ".bashrc", ".bash_profile", ".profile"};
    for (size_t i = 0; i < sizeof RC / sizeof RC[0]; i++)
        if (!strcmp(rel, RC[i])) {
            c->category = KAI_SW_SHELL_RC;
            kai_strlcpy(c->label, "shell startup file", sizeof c->label);
            return 1;
        }
    return -1;
}

static int is_dotenv(const char *b) {
    if (!strcmp(b, ".env")) return 1;
    if (strncmp(b, ".env.", 5) != 0) return 0;
    const char *s = b + 5;
    return strcmp(s, "example") && strcmp(s, "sample") && strcmp(s, "template");
}

int kai_sw_classify(const char *home, const char *path, int write, kai_sw_class *c) {
    memset(c, 0, sizeof *c);
    if (!path || !*path) return 0;
    char lp[2048], lh[1024];
    lower_copy(lp, sizeof lp, path);
    lower_copy(lh, sizeof lh, home ? home : "");
    /* System-wide write-protected files (any home). */
    if (write && (!strcmp(lp, "/etc/codex/hooks.json") || !strcmp(lp, "/private/etc/codex/hooks.json"))) {
        c->category = KAI_SW_AGENT_SETTINGS;
        c->ai_agent = KAI_AI_CODEX;
        kai_strlcpy(c->label, "agent settings", sizeof c->label);
        return 1;
    }
    if (write && under(lp, "/library/application support/kai")) {
        c->category = KAI_SW_KAI_STATE;
        kai_strlcpy(c->label, "Kai's settings", sizeof c->label);
        return 1;
    }
    if (lh[0] && under(lp, lh) && lp[strlen(lh)] == '/') {
        int r = classify_rel(lp + strlen(lh) + 1, write, c);
        if (r >= 0) return r;
    }
    if (is_dotenv(base_of(lp))) {
        c->category = KAI_SW_DOTENV;
        kai_strlcpy(c->label, ".env file", sizeof c->label);
        return 1;
    }
    return 0;
}

/* Folders whose rename would move a protected path out from under its name. */
static const char *const PROTECTED_ROOTS[] = {
    "~/.ssh/id_x", "~/.aws/credentials", "~/.aws/sso/cache", "~/.config/gcloud/credentials.db",
    "~/.azure/x", "~/.kube/config", "~/.codex/auth.json", "~/.gemini/oauth_creds.json",
    "~/.claude/.credentials.json", "~/.claude/settings.json", "~/.cursor/hooks.json", "~/.kai/x",
    "~/library/launchagents/x", "~/.zshrc", "/etc/codex/hooks.json", "/private/etc/codex/hooks.json",
    "/library/application support/kai/x",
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
    for (size_t i = 0; i < sizeof PROTECTED_ROOTS / sizeof PROTECTED_ROOTS[0]; i++) {
        char r[2048];
        expand(r, sizeof r, PROTECTED_ROOTS[i], lh);
        if (PROTECTED_ROOTS[i][0] == '~' && !lh[0]) continue;
        /* src is a strict ancestor of the protected path ("/" included) */
        size_t n = strlen(ls);
        if ((n == 1 && ls[0] == '/') || (strncmp(r, ls, n) == 0 && r[n] == '/')) {
            c->category = KAI_SW_ANCESTOR;
            kai_strlcpy(c->label, "a folder that holds protected files", sizeof c->label);
            return 1;
        }
    }
    if (dir_has_dotenv) {
        c->category = KAI_SW_ANCESTOR;
        kai_strlcpy(c->label, "a folder that holds a .env file", sizeof c->label);
        return 1;
    }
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
};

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
    };
    for (size_t i = 0; i < sizeof SSH / sizeof SSH[0]; i++)
        if (!strcmp(signing_id, SSH[i].sid) && !strcmp(exe, SSH[i].exe)) return 1;
    return 0;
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

static int read_category(int c) {
    return c == KAI_SW_SSH_KEY || c == KAI_SW_CLOUD || c == KAI_SW_KUBE || c == KAI_SW_DOTENV ||
           c == KAI_SW_AI_LOGIN;
}

int kai_sw_decide(const kai_sw_subject *s, const char *home, const char *path, int op,
                  int dir_has_dotenv, kai_sw_decision *d) {
    memset(d, 0, sizeof *d);
    d->verdict = KAI_SW_ALLOW;
    kai_sw_class c;
    int hit = op == KAI_SW_OP_RENAME ? kai_sw_rename_source_protected(home, path, dir_has_dotenv, &c)
                                     : kai_sw_classify(home, path, op == KAI_SW_OP_WRITE, &c);
    if (!hit) return d->verdict;
    d->category = c.category;
    d->ai_agent = c.ai_agent;
    kai_sw_fingerprint(c.category, path, d->fingerprint, sizeof d->fingerprint);
    const char *proc = s->process && *s->process ? s->process : "a process";
    const char *verb = op == KAI_SW_OP_READ ? "reading" : op == KAI_SW_OP_RENAME ? "moving" : "changing";

    /* The owner: an agent's own installed binary and its own login file. */
    if (c.category == KAI_SW_AI_LOGIN && s->owner_agent && s->owner_agent == c.ai_agent) {
        kai_strlcpy(d->reason, "owner", sizeof d->reason);
        return d->verdict;
    }
    /* Codex keeps its working state in ~/.codex: its own binary may write
     * there, except its hook settings (hooks.json, config.toml). */
    if (c.category == KAI_SW_AGENT_SETTINGS && op == KAI_SW_OP_WRITE && c.ai_agent == KAI_AI_CODEX &&
        s->owner_agent == KAI_AI_CODEX && path) {
        char lb[256];
        lower_copy(lb, sizeof lb, base_of(path));
        if (strcmp(lb, "hooks.json") && strcmp(lb, "config.toml") && !strstr(path, "/etc/")) {
            kai_strlcpy(d->reason, "owner", sizeof d->reason);
            return d->verdict;
        }
    }
    /* Apple's ssh tools (and git's ssh commit signing through ssh-keygen) use
     * the keys; ssh records new hosts in known_hosts. */
    if (c.category == KAI_SW_SSH_KEY && s->platform_ssh && (op == KAI_SW_OP_READ || c.known_hosts)) {
        kai_strlcpy(d->reason, "platform ssh", sizeof d->reason);
        return d->verdict;
    }

    if (s->attribution != KAI_ATTR_VERIFIED) {
        d->verdict = KAI_SW_DENY;
        d->notify = 1;
        if (c.category == KAI_SW_AI_LOGIN && op == KAI_SW_OP_READ)
            snprintf(d->text, sizeof d->text, "Kai stopped %s reading your %s.", proc, c.label);
        else if (s->attribution == KAI_ATTR_AGENT)
            snprintf(d->text, sizeof d->text, "Kai stopped %s (%s) %s your %s.", proc,
                     s->agent && *s->agent ? s->agent : "agent", verb, c.label);
        else
            snprintf(d->text, sizeof d->text, "Kai stopped %s (unattributed) %s your %s.", proc, verb, c.label);
        kai_strlcpy(d->reason, s->attribution == KAI_ATTR_AGENT ? "agent" : "unattributed", sizeof d->reason);
        return d->verdict;
    }

    /* Verified non-agent. */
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
        snprintf(d->text, sizeof d->text, "Kai stopped %s %s your %s.", proc, verb, c.label);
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
    if (op == KAI_SW_OP_WRITE && (c.category == KAI_SW_AUTH_KEYS || c.category == KAI_SW_LAUNCH_AGENTS)) {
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
