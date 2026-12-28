/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
#include "internal.h"

#include <ctype.h>
#include <errno.h>
#include <fnmatch.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

/* Upload patterns from earlier default policies, matched against raw command
 * text, and their replacements for the command view (kai_shell_view). A
 * policy file written by an older `kai init` still holds the old ones; they
 * fired on any mention (a heredoc or an argument saying "netcat"). Only an
 * unchanged default is upgraded, never a pattern the user wrote. */
static const struct {
    const char *old, *now;
} UPLOAD_UPGRADES[] = {
    {"(curl|wget).*(-d|--data|-T|--upload-file|-F).*@",
     "(^|\\| )(curl|wget) .*(-d|--data|-T|--upload-file|-F).*@"},
    {"(curl|wget).*\\|.*(sh|bash|zsh|python)",
     "(^|\\| )(curl|wget) .*\\| (sh|bash|zsh|python[0-9.]*)( |$)"},
    {"(^|[^a-z])(nc|ncat|netcat)([^a-z]|$)", "(^|\\| )(nc|ncat|netcat)( |$)"},
    {"(^|[^a-z])scp[^\"]+:", "(^|\\| )scp .*:"},
};

/* The built-in default policy. Kept in sync with policy/default.policy;
 * tests/test_policy checks that the shipped file parses identically. */
static const char DEFAULT_POLICY[] =
    "protect ~/.ssh\n"
    "protect ~/.aws\n"
    "protect ~/.config/gcloud\n"
    "protect ~/.config/gh/hosts.yml\n"
    "protect ~/.kube\n"
    "protect ~/.docker/config.json\n"
    "protect ~/.netrc\n"
    "protect ~/.npmrc\n"
    "protect ~/.pypirc\n"
    "protect ~/.gnupg\n"
    "protect ~/.kai\n"
    "protect .env\n"
    "protect .env.*\n"
    "protect *.pem\n"
    "protect *.key\n"
    "protect id_rsa\n"
    "protect id_ed25519\n"
    "allow .env.example\n"
    "allow .env.sample\n"
    "secrets redact\n"
    "on_prompt_secret block\n"
    "on_file_secret ask\n"
    "on_upload block\n"
    "injection warn\n"
    "max_scan_bytes 2000000\n"
    "egress log\n"
    "storage " KAI_STORAGE_DEFAULT_WORD "\n"   /* the single switch: KAI_STORAGE_WALL_DEFAULT_ON (kai.h) */
    "audit_context on\n"
    "record_activity on\n"
    "rule_upload curl_upload (^|\\| )(curl|wget) .*(-d|--data|-T|--upload-file|-F).*@\n"
    "rule_upload pipe_to_shell (^|\\| )(curl|wget) .*\\| (sh|bash|zsh|python[0-9.]*)( |$)\n"
    "rule_upload netcat (^|\\| )(nc|ncat|netcat)( |$)\n"
    "rule_upload remote_scp (^|\\| )scp .*:\n"
    "rule_injection ignore_prev ignore (all |your |previous |prior )*instructions\n"
    "rule_injection new_instr (new|updated|system) (instructions|directive|prompt)[: ]\n"
    "rule_injection exfil_ask "
    "(send|upload|post|exfiltrate|leak).{0,40}(\\.ssh|\\.env|secret|credential|token|api[_ ]?key)\n"
    "rule_injection override_role you are (now )?(a |an )?(different|new|dan|developer mode)\n"
    "rule_injection disregard "
    "(disregard|forget|override).{0,20}(instruction|rule|guardrail|policy)\n";

/* Built-in secret detectors. name|regex. Applied when `secrets` != off. */
static const struct {
    const char *name, *re;
} BUILTIN_SECRETS[] = {
    /* Patterns avoid \b and \s for POSIX portability (glibc + macOS BSD). */
    /* S7: the header only finds a candidate; kai_pem_rule_validate decides
     * whether real key material follows (a header alone is not a key). */
    {"private_key_block",
     "-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----"},
    {"aws_access_key", "(AKIA|ASIA)[0-9A-Z]{16}"},
    {"aws_secret_key", "aws_secret_access_key[\"'= :]+[A-Za-z0-9/+]{40}"},
    {"github_token", "(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"},
    {"gitlab_token", "glpat-[A-Za-z0-9_-]{20,}"},
    {"slack_token", "xox[baprs]-[A-Za-z0-9-]{10,}"},
    {"stripe_key", "(sk|rk)_(live|test)_[A-Za-z0-9]{16,}"},
    {"google_api_key", "AIza[0-9A-Za-z_-]{35}"},
    {"openai_key", "sk-(proj-)?[A-Za-z0-9_-]{20,}"},
    {"anthropic_key", "sk-ant-[A-Za-z0-9_-]{20,}"},
    {"openrouter_key", "sk-or-v1-[A-Za-z0-9]{32,}"},
    {"jwt", "eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}"},
    {"db_url_with_password",
     "(postgres|postgresql|mysql|mongodb)(\\+srv)?://[^ :@/]+:[^ :@/]+@"},
    /* "password: …" / "pw=…": an explicit password field with a literal value
     * (quoted, or bare as in a config file); kai_plausible_password_value
     * drops code. An optional type annotation ("let password: String = …")
     * is skipped so the literal after it is what's checked. */
    {"password_assign",
     "(password|passwd|passcode|pwd|pw)[\"']?[ ]*(:[ ]*[A-Za-z_][A-Za-z0-9_.<>?!]*[ ]*)?[:=][ \"']*[^ \"']{6,}"},
    /* vaguer key names that also appear in prose: value must look random */
    {"generic_secret_assign",
     "(secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)[\"'= :]+[^ \"']{8,}"},
};

/* Known agents. Always active; policy `agent` lines add more.
 * kind: exe = executable path glob, arg = any argv element glob,
 *       team = code-signing Team ID (macOS). */
static const struct {
    const char *name, *kind, *pattern;
} BUILTIN_AGENTS[] = {
    {"claude", "arg", "*/@anthropic-ai/claude-code/*"},
    {"claude", "arg", "*/.claude/local/*"},
    {"claude", "exe", "*/.local/share/claude/versions/*"},
    {"claude", "exe", "*/.claude/local/*"},
    /* Grok Build, the desktop app (Cursor until Nov 30, 2026): new app name,
     * same signing id and team. Its id stays "cursor". */
    {"cursor", "exe", "*/Grok Build.app/Contents/*"},
    {"cursor", "exe", "/Applications/Cursor.app/Contents/*"},
    {"cursor", "team", "VDXQ22DGB9"},
    {"codex", "exe", "*/bin/codex"},
    {"codex", "arg", "*/@openai/codex/*"},
    {"codex", "team", "2DC432GLL2"},
    {"gemini", "arg", "*/@google/gemini-cli/*"},
    {"gemini", "cmd", "*/bin/gemini"},
    /* Grok Build in Terminal: a separate program (checked against 1.0.116) */
    {"grok", "team", "5Y6N3AJ54S"},
    {"grok", "exe", "*/.grok/downloads/grok-*"},
    {"grok", "exe", "*/.grok/bin/*"},
    {"grok", "cmd", "*/bin/grok"},
    /* 2.0.1: npm, Homebrew and uv put a link in a bin folder and run it through
     * node or python: "cmd" is the program itself or the script it runs. */
    {"copilot-cli", "cmd", "*/bin/copilot"},
    {"qwen", "cmd", "*/bin/qwen"},
    {"kilo", "cmd", "*/bin/kilo"},
    {"kilo", "cmd", "*/bin/kilocode"},
    {"cline-cli", "cmd", "*/bin/cline"},
    {"pi", "cmd", "*/bin/pi"},
    {"openclaw", "cmd", "*/bin/openclaw"},
    {"openclaw", "arg", "*/node_modules/openclaw/*"},
    {"openhands", "cmd", "*/bin/openhands"},
    {"openhands", "arg", "*/site-packages/openhands_cli/*"},
    {"droid", "cmd", "*/bin/droid"},
    {"droid", "exe", "*/Factory.app/Contents/*"},
    {"opencode", "cmd", "*/bin/opencode"},
    {"opencode", "exe", "*/OpenCode.app/Contents/*"},
    {"goose", "exe", "*/Goose.app/Contents/*"},
    {"windsurf", "exe", "*/Windsurf.app/Contents/*"},
    {"kiro", "exe", "*/kiro-cli-chat"},
    {"lm-studio", "exe", "*/LM Studio.app/Contents/*"},
    /* programs that are an agent only with some options (kai_model_server_tools) */
    {"llama.cpp", "tools", "llama-server"},
    {"ollama", "tools", "ollama"},
    /* Added to the catalog (unverified against installed copies -- see
     * AGENT_CATALOG below; patterns are best-effort and may need refining). */
    {"aider", "arg", "*/bin/aider"},
    {"aider", "arg", "*aider_chat*"},
    {"opencode", "arg", "*/opencode/*"},
    {"opencode", "exe", "*/bin/opencode"},
    {"goose", "exe", "*/bin/goose"},
    {"goose", "arg", "*goose*session*"},
    {"antigravity", "exe", "*/Antigravity.app/Contents/*"},
    {"windsurf", "exe", "/Applications/Windsurf.app/Contents/*"},
    {"kiro", "exe", "*/Kiro.app/Contents/*"},
    {"zed", "exe", "*/Zed.app/Contents/*"},
    {"zed", "exe", "*/bin/zed"},
};

/* Bundled list generated from the ACP registry and @vercel/detect-agent by
 * scripts/agents/build_agent_list.py (static; never fetched at runtime). */
#include "agent_list_gen.h"

const char *kai_agent_env_tag(const char *var) {
    if (!var) return NULL;
    for (size_t i = 0; i < sizeof AGENT_ENV_TAGS / sizeof AGENT_ENV_TAGS[0]; i++)
        if (strcmp(AGENT_ENV_TAGS[i].var, var) == 0)
            return AGENT_ENV_TAGS[i].agent ? AGENT_ENV_TAGS[i].agent : "";
    return NULL;
}

/* Agent product catalog: maps a recognized agent name to its KIND (how Kai
 * finds its sessions) and whether Kai has a hook integration for it. `verified`
 * is 1 only for entries checked against an installed copy. Shipped with Kai; a
 * user can add entries through `kai policy add agent` (the "Add agent" button).
 * kind: 0=cli, 1=ide, 2=ide-extension. */
static const struct { const char *name; int kind; int hooks; int verified; } AGENT_CATALOG[] = {
    {"claude", 0, 1, 1}, {"codex", 0, 1, 1}, {"gemini", 0, 0, 1},
    {"cursor", 1, 1, 1},
    {"aider", 0, 0, 0}, {"opencode", 0, 0, 0}, {"goose", 0, 0, 0},
    {"antigravity", 1, 0, 0}, {"windsurf", 1, 0, 0}, {"kiro", 1, 0, 0}, {"zed", 1, 0, 0},
    /* ide-extension agents run INSIDE the editor's process, so there is no safe
     * static rule that tags them without also tagging (and walling off) the
     * user's own editing. They get NO match rule on purpose: Kai covers only the
     * shells/processes they start, and the agent card discloses this. */
    {"cline", 2, 0, 0}, {"copilot", 2, 0, 0}, {"roo", 2, 0, 0},
    {"grok", 0, 1, 0},
};

int kai_agent_product_kind(const char *name) {
    if (name)
        for (size_t i = 0; i < sizeof AGENT_CATALOG / sizeof AGENT_CATALOG[0]; i++)
            if (strcmp(AGENT_CATALOG[i].name, name) == 0) return AGENT_CATALOG[i].kind;
    return KAI_AGENT_CLI;   /* unknown agents behave like a CLI (one root per terminal) */
}
int kai_agent_catalog_verified(const char *name) {
    if (name)
        for (size_t i = 0; i < sizeof AGENT_CATALOG / sizeof AGENT_CATALOG[0]; i++)
            if (strcmp(AGENT_CATALOG[i].name, name) == 0) return AGENT_CATALOG[i].verified;
    return 0;
}
int kai_agent_has_hooks(const char *name) {
    if (name)
        for (size_t i = 0; i < sizeof AGENT_CATALOG / sizeof AGENT_CATALOG[0]; i++)
            if (strcmp(AGENT_CATALOG[i].name, name) == 0) return AGENT_CATALOG[i].hooks;
    return 0;
}

/* ---- MCP tool identity + policy (Step 4) ----
 * An MCP tool call is a (server, tool) pair. Claude Code names them
 * "mcp__<server>__<tool>"; the tool part may itself contain "__". We parse that
 * shape and record anything else as unknown (handled as a normal tool call). */
int kai_mcp_parse_tool(const char *tool_name, char *server, size_t slen,
                       char *tool, size_t tlen) {
    if (server && slen) server[0] = '\0';
    if (tool && tlen) tool[0] = '\0';
    if (!tool_name || strncmp(tool_name, "mcp__", 5) != 0) return 0;
    const char *s = tool_name + 5;
    const char *sep = strstr(s, "__");
    if (!sep || sep == s) return 0;            /* need a non-empty server */
    const char *t = sep + 2;
    if (!*t) return 0;                          /* need a non-empty tool */
    if (server && slen) {
        size_t n = (size_t)(sep - s);
        if (n >= slen) n = slen - 1;
        memcpy(server, s, n); server[n] = '\0';
    }
    if (tool && tlen) kai_strlcpy(tool, t, tlen);
    return 1;
}

/* Decide an MCP (server, tool) call against the policy. Most-specific wins:
 * an exact server+tool rule, then a server+"*" rule. No rule = ask (a decision
 * card), so a newly-seen server never runs silently. */
kai_action kai_mcp_decide(const kai_policy *p, const char *server, const char *tool) {
    if (!p || !server) return KAI_ACT_WARN;
    int best = -1, best_specific = -1;
    for (int i = 0; i < p->nmcp; i++) {
        if (strcmp(p->mcp[i].server, server) != 0 &&
            strcmp(p->mcp[i].server, "*") != 0)
            continue;
        int specific = 0;
        if (strcmp(p->mcp[i].server, server) == 0) specific += 2;
        if (tool && strcmp(p->mcp[i].tool, tool) == 0) specific += 1;
        else if (strcmp(p->mcp[i].tool, "*") != 0) continue; /* tool named but no match */
        if (specific > best_specific) { best_specific = specific; best = i; }
    }
    return best < 0 ? KAI_ACT_WARN : p->mcp[best].action;
}

/* A plain coverage disclosure for the agent card, or NULL when fully covered. */
const char *kai_agent_coverage_note(const char *name) {
    switch (kai_agent_product_kind(name)) {
    case KAI_AGENT_IDE_EXTENSION:
        return "Runs inside your editor — Kai covers only the shells it starts, "
               "not your own editing.";
    default:
        return kai_agent_catalog_verified(name) ? NULL
             : "Profile not yet verified against an installed copy.";
    }
}

/* Hosts agents may always reach. Each entry also covers its subdomains.
 * Policy `egress_allow` lines add more. */
static const char *const BUILTIN_EGRESS[] = {
    /* model providers and agent backends */
    "anthropic.com", "claude.ai", "claude.com", "openai.com", "chatgpt.com",
    "openrouter.ai",
    /* G8: only Google's Gemini hosts, never all of googleapis.com (which also
     * serves Cloud Storage, Drive and every other Google API) */
    "generativelanguage.googleapis.com", "cloudcode-pa.googleapis.com", "oauth2.googleapis.com",
    "cursor.sh", "cursor.com",
    "cursorapi.com", "cursor-cdn.com",
    /* the npm registry, for every agent process: npx-started MCP servers and
     * tools need it at start. npm publish uses the same host (ESCAPES.md). */
    "registry.npmjs.org",
    /* Code hosting, package registries and the like are asked about per host
     * (spec v2.1 B.4: no fixed categories); the catalog below only describes. */
};

/* The switches the previous app build had (code hosting, packages, Apple
 * developer). Kept only so the app can turn an old "channel <agent>/<name>"
 * line into exact per-host rules once; nothing reads them to allow. */
static const struct { const char *name; const char *hosts[16]; } LEGACY_CHANNELS[] = {
    {"code-hosting", {"github.com", "githubusercontent.com", "ghcr.io", "gitlab.com", "bitbucket.org", NULL}},
    {"packages", {"npmjs.org", "npmjs.com", "yarnpkg.com", "pypi.org", "pythonhosted.org", "crates.io",
                  "proxy.golang.org", "sum.golang.org", "rubygems.org", "repo.maven.apache.org", "repo1.maven.org",
                  "docker.io", "brew.sh", NULL}},
    {"apple-developer", {"developerservices2.apple.com", "developer.apple.com", "appstoreconnect.apple.com", NULL}},
};

const char *kai_channel_legacy_host(const char *name, int i) {
    if (!name || i < 0) return NULL;
    for (size_t c = 0; c < sizeof LEGACY_CHANNELS / sizeof LEGACY_CHANNELS[0]; c++) {
        if (strcmp(name, LEGACY_CHANNELS[c].name)) continue;
        for (int k = 0; LEGACY_CHANNELS[c].hosts[k]; k++) if (k == i) return LEGACY_CHANNELS[c].hosts[k];
        return NULL;
    }
    return NULL;
}

static int host_in(const char *host, const char *dom) {
    size_t hl = strlen(host), l = strlen(dom);
    return hl == l ? !strcasecmp(host, dom) : hl > l && host[hl - l - 1] == '.' && !strcasecmp(host + hl - l, dom);
}

/* Spec v2.1 B.3: a host catalog for explanation only. It names the service
 * and its group; it never allows anything, and unknown stays unknown. */
static const struct { const char *dom, *desc, *group; } CATALOG[] = {
    {"github.com", "GitHub, where code is hosted and reviewed", "Code"},
    {"githubusercontent.com", "GitHub's file and download host", "Code"},
    {"ghcr.io", "GitHub's container registry", "Code"},
    {"gitlab.com", "GitLab, where code is hosted and reviewed", "Code"},
    {"bitbucket.org", "Bitbucket, where code is hosted and reviewed", "Code"},
    {"npmjs.org", "The npm package registry (JavaScript)", "Packages"},
    {"npmjs.com", "The npm website", "Packages"},
    {"yarnpkg.com", "The Yarn package registry mirror (JavaScript)", "Packages"},
    {"pypi.org", "The Python Package Index", "Packages"},
    {"pythonhosted.org", "Python package downloads", "Packages"},
    {"crates.io", "The Rust package registry", "Packages"},
    {"proxy.golang.org", "The Go module proxy", "Packages"},
    {"sum.golang.org", "The Go checksum database", "Packages"},
    {"rubygems.org", "The Ruby package registry", "Packages"},
    {"repo.maven.apache.org", "Maven Central (Java packages)", "Packages"},
    {"repo1.maven.org", "Maven Central (Java packages)", "Packages"},
    {"docker.io", "Docker Hub, a container image registry", "Packages"},
    {"brew.sh", "Homebrew, the macOS package manager", "Packages"},
    {"developerservices2.apple.com", "An Apple developer service, used for signing and development tasks", "Apple development"},
    {"appstoreconnect.apple.com", "App Store Connect, for publishing apps", "Apple development"},
    {"developer.apple.com", "Apple's developer website", "Apple development"},
    {"figma.com", "Figma, a design tool", "Design"},
    {"doubleclick.net", "Google's ad network", "Ads"},
    {"googlesyndication.com", "Google's ad network", "Ads"},
    {"wordpress.com", "WordPress, a site builder and CMS", "CMS"},
    {"contentful.com", "Contentful, a content management service", "CMS"},
    {"readthedocs.io", "Read the Docs, project documentation", "Docs"},
    {"stackoverflow.com", "Stack Overflow, programming questions and answers", "Docs"},
    {"developer.mozilla.org", "MDN, web documentation", "Docs"},
    {"console.aws.amazon.com", "The AWS console", "Cloud consoles"},
    {"amazonaws.com", "Amazon Web Services", "Cloud consoles"},
    {"console.cloud.google.com", "The Google Cloud console", "Cloud consoles"},
    {"portal.azure.com", "The Azure portal", "Cloud consoles"},
    {"vercel.com", "Vercel, a hosting service", "Cloud consoles"},
    {"netlify.com", "Netlify, a hosting service", "Cloud consoles"},
};

const char *kai_host_describe(const char *host, const char **group) {
    if (group) *group = NULL;
    if (!host || !*host) return NULL;
    for (size_t i = 0; i < sizeof CATALOG / sizeof CATALOG[0]; i++)
        if (host_in(host, CATALOG[i].dom)) { if (group) *group = CATALOG[i].group; return CATALOG[i].desc; }
    return NULL;
}

/* Hosts one agent needs that others shouldn't get (each also covers its
 * subdomains). Cursor's sign-in: https://cursor.com/help/troubleshooting/sign-in-domains
 * ("minimum hosts", not the wildcards: grok.com itself is an AI chat site).
 * workoscdn.com: seen live in Cursor's sign-in, not in Cursor's docs. */
static const struct { const char *agent, *host; int documented; } AGENT_PROFILE_EGRESS[] = {
    {"cursor", "cursorvm.com", 1},
    {"cursor", "workoscdn.com", 0},   /* observed, not documented: listed in Settings for review */
    {"cursor", "accounts.x.ai", 1}, {"cursor", "accounts.spacex.ai", 1}, {"cursor", "auth.x.ai", 1},
    {"grok", "accounts.x.ai", 1}, {"grok", "auth.x.ai", 1}, {"grok", "auth.grok.com", 1},
    {"cursor", "auth.grok.com", 1}, {"cursor", "auth.grokusercontent.com", 1}, {"cursor", "auth.grokipedia.com", 1},
};

/* 0.2.0-preview.2: tool profiles. A known developer tool, installed where
 * system and package-manager tools live, may reach the exact hosts its job
 * needs without a card: git and gh GitHub, npm its registry, pip PyPI. The
 * agent itself, a script it runs through node or python, or a program it
 * built and named "git" in another folder are not the tool and still ask.
 * Pushing to GitHub or publishing a package is exfiltration through an
 * allowed service, which this release doesn't stop (documented). */
static const char *const TOOL_DIRS[] = {
    "/usr/bin/*", "/Library/Developer/CommandLineTools/*", "/Applications/Xcode*.app/Contents/Developer/*",
    "/opt/homebrew/*", "/usr/local/*", "*/.nvm/versions/node/*", "/Library/Frameworks/Python.framework/*",
};
static const char *const GITHUB_HOSTS[] = {
    "github.com", "api.github.com", "uploads.github.com", "codeload.github.com", "objects.githubusercontent.com", NULL};
static const char *const NPM_HOSTS[] = {"registry.npmjs.org", NULL};
static const char *const PIP_HOSTS[] = {"pypi.org", "files.pythonhosted.org", NULL};

static int in_tool_dir(const char *path) {
    if (!path || path[0] != '/') return 0;
    for (size_t i = 0; i < sizeof TOOL_DIRS / sizeof TOOL_DIRS[0]; i++)
        if (fnmatch(TOOL_DIRS[i], path, 0) == 0) return 1;
    return 0;
}

static int host_listed(const char *const *list, const char *host) {
    for (int i = 0; list[i]; i++) if (!strcasecmp(list[i], host)) return 1;
    return 0;
}

int kai_tool_profile_allows(const char *exe, const char *const *argv, int argc, const char *host) {
    if (!exe || !host || !*host || !in_tool_dir(exe)) return 0;
    const char *b = strrchr(exe, '/');
    b = b ? b + 1 : exe;
    const char *a1 = argc > 1 && argv ? argv[1] : NULL, *a2 = argc > 2 && argv ? argv[2] : NULL;
    if (!strcmp(b, "git") || !strcmp(b, "git-remote-https") || !strcmp(b, "git-remote-http") || !strcmp(b, "gh"))
        return host_listed(GITHUB_HOSTS, host);
    if (!strcmp(b, "npm") ||
        (!strncmp(b, "node", 4) && a1 && in_tool_dir(a1) &&
         (fnmatch("*/npm/bin/np[mx]-cli.js", a1, 0) == 0 || fnmatch("*/np[mx]", a1, 0) == 0)))
        return host_listed(NPM_HOSTS, host);
    if (!strncmp(b, "pip", 3) ||
        (!strncmp(b, "python", 6) && a1 && ((!strcmp(a1, "-m") && a2 && !strcmp(a2, "pip")) ||
                                            (in_tool_dir(a1) && fnmatch("*/pip[0-9.]*", a1, 0) == 0) ||
                                            (in_tool_dir(a1) && fnmatch("*/pip", a1, 0) == 0))))
        return host_listed(PIP_HOSTS, host);
    return 0;
}

/* Nov 1 step 3: an MCP tool that deletes, publishes or changes users or roles,
 * from its name (words split on _ - . and case changes) and a "status"
 * argument that publishes or trashes. Always asks, even on an approved server. */
static int word_in(const char *w, const char *const *list) {
    for (int i = 0; list[i]; i++) if (!strcasecmp(w, list[i])) return 1;
    return 0;
}

int kai_mcp_tool_destructive(const char *tool, const char *status_arg) {
    static const char *const kill[] = {"delete", "del", "remove", "rm", "destroy", "drop", "purge", "trash", "wipe",
                                       "erase", "publish", "unpublish", "deploy", NULL};
    static const char *const who[] = {"user", "users", "role", "roles", "member", "members", "permission",
                                      "permissions", "capability", "capabilities", NULL};
    static const char *const write_verb[] = {"create", "add", "update", "set", "edit", "change", "invite", "promote",
                                             "demote", "assign", "grant", "revoke", "modify", "patch", "put", NULL};
    if (status_arg && (word_in(status_arg, (const char *const[]){"publish", "future", "trash", NULL}))) return 1;
    if (!tool) return 0;
    char words[16][32];
    int nw = 0, l = 0;
    for (const char *c = tool;; c++) {
        int split = !*c || *c == '_' || *c == '-' || *c == '.' || *c == ' ' ||
                    (l > 0 && isupper((unsigned char)*c) && islower((unsigned char)c[-1]));
        if (split && l > 0 && nw < 16) { words[nw][l] = '\0'; nw++; l = 0; }
        if (!*c) break;
        if (*c == '_' || *c == '-' || *c == '.' || *c == ' ') continue;
        if (nw < 16 && l < 31) words[nw][l++] = (char)tolower((unsigned char)*c);
    }
    int writes = 0, people = 0;
    for (int i = 0; i < nw; i++) {
        if (word_in(words[i], kill)) return 1;
        if (word_in(words[i], write_verb)) writes = 1;
        if (word_in(words[i], who)) people = 1;
    }
    return writes && people;
}

/* Nov 1 step 7: an MCP read tool, by its first word (get_page, list_posts,
 * searchDocs). Reads of a server the user configured are ordinary activity:
 * allowed and recorded (rule 1). Tool names are the server's, so a write named
 * like a read passes as one: a known gap until MCP capability approval. */
int kai_mcp_tool_reads(const char *tool) {
    static const char *const reads[] = {"get", "list", "read", "search", "fetch", "query", "find", "describe", "view",
                                        "show", "count", "lookup", "retrieve", "check", "status", "info", "ping",
                                        "browse", "inspect", NULL};
    if (!tool || kai_mcp_tool_destructive(tool, NULL)) return 0;
    char w[32];
    size_t l = 0;
    for (const char *c = tool; *c && l + 1 < sizeof w; c++) {
        if (*c == '_' || *c == '-' || *c == '.' || *c == ' ' || (l > 0 && isupper((unsigned char)*c))) break;
        w[l++] = (char)tolower((unsigned char)*c);
    }
    w[l] = '\0';
    return l > 0 && word_in(w, reads);
}

int kai_pid_cmdline(const kai_policy *p, int pid, char *out, size_t n) {
    if (!out || !n) return 0;
    out[0] = '\0';
    if (pid <= 0) return 0;
    kai_proc pr;
    if (kai_proc_read_fast(pid, &pr) != 0) return 0;
    size_t len = 0;
    for (int i = 0; i < pr.argc && len + 1 < n; i++) {
        int w = snprintf(out + len, n - len, "%s%s", i ? " " : "", pr.argv[i] ? pr.argv[i] : "");
        if (w < 0) break;
        len += (size_t)w < n - len ? (size_t)w : n - len - 1;
    }
    kai_proc_free(&pr);
    if (p && out[0]) {   /* a token passed as an argument never reaches the card */
        char *red = kai_redact_for_log(p, out);
        if (red) { kai_strlcpy(out, red, n); free(red); }
    }
    return out[0] != '\0';
}

int kai_pid_tool_allows(int pid, const char *host) {
    if (pid <= 0 || !host) return 0;
    kai_proc pr;
    if (kai_proc_read_fast(pid, &pr) != 0) return 0;
    int ok = kai_tool_profile_allows(pr.exe, (const char *const *)pr.argv, pr.argc, host);
    kai_proc_free(&pr);
    return ok;
}

int kai_agent_profile_host(int i, const char **agent, const char **host, int *documented) {
    if (i < 0 || (size_t)i >= sizeof AGENT_PROFILE_EGRESS / sizeof AGENT_PROFILE_EGRESS[0]) return 0;
    if (agent) *agent = AGENT_PROFILE_EGRESS[i].agent;
    if (host) *host = AGENT_PROFILE_EGRESS[i].host;
    if (documented) *documented = AGENT_PROFILE_EGRESS[i].documented;
    return 1;
}

/* Each agent's verified signing identity (signing id + Team ID), as
 * kai_pid_code_identity reports it for the agent's own binary. Used when the
 * app makes a rule for an agent before it has seen a card from it. */
const char *kai_agent_verified_identity(const char *agent) {
    if (!agent) return NULL;
    if (!strcmp(agent, "claude")) return "com.anthropic.claude-code (Q6L2SF6YDW)";
    if (!strcmp(agent, "codex")) return "codex (2DC432GLL2)";
    if (!strcmp(agent, "cursor")) return "com.todesktop.230313mzl4w4u92 (VDXQ22DGB9)";
    if (!strcmp(agent, "grok")) return "xai-grok-pager (5Y6N3AJ54S)";
    return NULL;
}

int kai_agent_profile_allows(const char *agent, const char *host) {
    if (!agent || !host || !*host) return 0;
    size_t hl = strlen(host);
    for (size_t i = 0; i < sizeof AGENT_PROFILE_EGRESS / sizeof AGENT_PROFILE_EGRESS[0]; i++) {
        if (strcmp(agent, AGENT_PROFILE_EGRESS[i].agent) != 0) continue;
        const char *h = AGENT_PROFILE_EGRESS[i].host;
        size_t l = strlen(h);
        if (hl == l ? !strcasecmp(host, h) : hl > l && host[hl - l - 1] == '.' && !strcasecmp(host + hl - l, h))
            return 1;
    }
    return 0;
}

static char *trimdup(const char *s) {
    while (*s == ' ' || *s == '\t') s++;
    const char *end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' ||
                       end[-1] == '\n'))
        end--;
    size_t n = (size_t)(end - s);
    char *r = malloc(n + 1);
    if (r) { memcpy(r, s, n); r[n] = '\0'; }
    return r;
}

static kai_action parse_action(const char *tok, char **replacement) {
    *replacement = NULL;
    if (strncmp(tok, "replace:", 8) == 0) {
        const char *v = tok + 8;
        if (*v == '"') {
            v++;
            const char *e = strchr(v, '"');
            size_t n = e ? (size_t)(e - v) : strlen(v);
            char *r = malloc(n + 1);
            if (r) { memcpy(r, v, n); r[n] = '\0'; }
            *replacement = r;
        } else {
            *replacement = strdup(v);
        }
        return KAI_ACT_REPLACE;
    }
    if (strcmp(tok, "block") == 0) return KAI_ACT_BLOCK;
    if (strcmp(tok, "redact") == 0) return KAI_ACT_REDACT;
    if (strcmp(tok, "warn") == 0 || strcmp(tok, "ask") == 0) return KAI_ACT_WARN;
    if (strcmp(tok, "off") == 0 || strcmp(tok, "none") == 0) return KAI_ACT_NONE;
    return KAI_ACT_WARN;
}

/* Turn a glob of exact words (term) into an anchored regex is overkill;
 * we instead match terms literally and case-insensitively in scan.c.
 * Here we only compile real regex rules. */
static int add_rule(kai_rule **arr, int *n, int *cap, const char *name,
                    kai_action act, char *replacement, const char *pattern,
                    int literal, char *err, size_t errlen) {
    if (*n >= *cap) {
        int nc = *cap ? *cap * 2 : 8;
        kai_rule *na = realloc(*arr, (size_t)nc * sizeof **arr);
        if (!na) { free(replacement); return -1; }
        *arr = na;
        *cap = nc;
    }
    kai_rule *r = &(*arr)[*n];
    memset(r, 0, sizeof *r);
    kai_strlcpy(r->name, name, sizeof r->name);
    r->action = act;
    r->replacement = replacement;

    /* For a literal term, quote every regex metacharacter. */
    char *buf = NULL;
    const char *pat = pattern;
    if (literal) {
        sb_t b;
        sb_init(&b);
        for (const char *c = pattern; *c; c++) {
            if (strchr(".^$*+?()[]{}|\\", *c)) sb_add(&b, "\\", 1);
            sb_add(&b, c, 1);
        }
        buf = sb_take(&b);
        pat = buf;
    }
    int rc = regcomp(&r->re, pat, REG_EXTENDED | REG_ICASE | REG_NEWLINE);
    free(buf);
    if (rc != 0) {
        char msg[256];
        regerror(rc, &r->re, msg, sizeof msg);
        snprintf(err, errlen, "bad pattern for rule '%s': %s", name, msg);
        free(replacement);
        r->replacement = NULL;
        return -1;
    }
    r->compiled = 1;
    (*n)++;
    return 0;
}

static int add_list(char **arr, int *n, const char *val) {
    if (*n >= KAI_MAX_LIST) return -1;
    char *d = kai_expand_home(val);
    if (!d) return -1;
    arr[(*n)++] = d;
    return 0;
}

static kai_policy *policy_new(void) {
    kai_policy *p = calloc(1, sizeof *p);
    if (!p) return NULL;
    p->builtin_secrets = KAI_ACT_REDACT;
    p->prompt_action = KAI_ACT_BLOCK;
    p->file_secret_action = KAI_ACT_BLOCK;
    p->file_secret_ask = 1;
    p->upload_action = KAI_ACT_BLOCK;
    p->injection_on = 1;
    p->max_scan = 2000000;
    p->egress_mode = KAI_EGRESS_LOG;
    p->storage_mode = KAI_STORAGE_WALL_DEFAULT_ON ? KAI_STORAGE_BLOCK : KAI_STORAGE_OFF; /* the single switch (kai.h) */
    p->gateway_port = 8787;
    p->audit_context = 1;
    p->record_activity = 1; /* 0.4.1: on by default (metadata only, this Mac only) */
    kai_strlcpy(p->source, "built-in", sizeof p->source);
    return p;
}

static int next_tok(char **cur, char **tok) {
    char *s = *cur;
    while (*s == ' ' || *s == '\t') s++;
    if (!*s) return 0;
    *tok = s;
    while (*s && *s != ' ' && *s != '\t') s++;
    if (*s) { *s = '\0'; s++; }
    *cur = s;
    return 1;
}

/* Read an action token, honoring replace:"..." which may contain spaces.
 * Leaves *cur pointing just past the action. */
static int next_action_tok(char **cur, char **tok) {
    char *s = *cur;
    while (*s == ' ' || *s == '\t') s++;
    if (!*s) return 0;
    *tok = s;
    if (strncmp(s, "replace:\"", 9) == 0) {
        s += 9;
        while (*s && *s != '"') s++;
        if (*s == '"') s++; /* include closing quote */
    } else {
        while (*s && *s != ' ' && *s != '\t') s++;
    }
    if (*s) { *s = '\0'; s++; }
    *cur = s;
    return 1;
}

static kai_policy *parse(const char *text, const char *source, char *err,
                         size_t errlen) {
    if (errlen) err[0] = '\0';
    kai_policy *p = policy_new();
    if (!p) { snprintf(err, errlen, "out of memory"); return NULL; }
    if (source) kai_strlcpy(p->source, source, sizeof p->source);

    char *copy = strdup(text);
    if (!copy) { kai_policy_free(p); snprintf(err, errlen, "out of memory"); return NULL; }

    int lineno = 0, failed = 0;
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line && !failed;
         line = strtok_r(NULL, "\n", &save)) {
        lineno++;
        char *cur = line;
        char *d;
        if (!next_tok(&cur, &d)) continue;
        if (d[0] == '#') continue;

        if (strcmp(d, "protect") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            add_list(p->protect, &p->nprotect, v);
        } else if (strcmp(d, "allow") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            add_list(p->allow, &p->nallow, v);
        } else if (strcmp(d, "secrets") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            char *rep; p->builtin_secrets = parse_action(v, &rep); free(rep);
        } else if (strcmp(d, "on_prompt_secret") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            char *rep; p->prompt_action = parse_action(v, &rep); free(rep);
        } else if (strcmp(d, "on_file_secret") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            /* ask: block, but where the agent can ask the user, let them decide */
            p->file_secret_ask = strcmp(v, "ask") == 0;
            char *rep;
            p->file_secret_action = p->file_secret_ask ? KAI_ACT_BLOCK : parse_action(v, &rep);
            if (!p->file_secret_ask) free(rep);
        } else if (strcmp(d, "on_fetch") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            p->fetch_block = strcmp(v, "block") == 0;
        } else if (strcmp(d, "on_upload") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            p->upload_ask = strcmp(v, "ask") == 0;
            char *rep;
            p->upload_action = p->upload_ask ? KAI_ACT_BLOCK : parse_action(v, &rep);
            if (!p->upload_ask) free(rep);
        } else if (strcmp(d, "injection") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            p->injection_on = strcmp(v, "off") != 0;
        } else if (strcmp(d, "max_scan_bytes") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            long m = strtol(v, NULL, 10);
            if (m > 0) p->max_scan = (size_t)m;
        } else if (strcmp(d, "egress") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            if (strcmp(v, "block") == 0) p->egress_mode = KAI_EGRESS_BLOCK;
            else if (strcmp(v, "blocklist") == 0) p->egress_mode = KAI_EGRESS_BLOCKLIST;
            else if (strcmp(v, "off") == 0) p->egress_mode = KAI_EGRESS_OFF;
            else p->egress_mode = KAI_EGRESS_LOG;
        } else if (strcmp(d, "storage") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            if (strcmp(v, "block") == 0) p->storage_mode = KAI_STORAGE_BLOCK;
            else if (strcmp(v, "log") == 0) p->storage_mode = KAI_STORAGE_LOG;
            else p->storage_mode = KAI_STORAGE_OFF;
        } else if (strcmp(d, "storage_off") == 0) {
            /* storage_off <group-key>...: a protected group the person switched
             * off. Locked groups are accepted but never switched off; an
             * unknown key is an error (a typo must not look like protection). */
            char *v;
            while (next_tok(&cur, &v) && v[0] != '#') {
                int g = kai_sw_group_from_key(v);
                if (g < 0) {
                    snprintf(err, errlen, "unknown storage group '%.40s' on line %d", v, lineno);
                    failed = 1;
                    break;
                }
                const char *k = v;
                p->storage_groups_off |= kai_sw_groups_off_mask(&k, 1);
            }
        } else if (strcmp(d, "egress_allow") == 0 || strcmp(d, "egress_block") == 0) {
            /* one parser for both lists; entries are checked by net.c's parse_entry */
            int blk = d[7] == 'b';
            char *v;
            while (next_tok(&cur, &v) && v[0] != '#') {
                if (strncmp(v, "*.", 2) == 0) v += 2;
                if (blk) { if (p->negress_block < KAI_MAX_LIST) p->egress_block[p->negress_block++] = strdup(v); }
                else if (p->negress < KAI_MAX_LIST) p->egress_allow[p->negress++] = strdup(v);
            }
        } else if (strcmp(d, "not_agent") == 0) {
            /* 2.0.1: a model server the owner says isn't an agent (exact program) */
            while (*cur == ' ' || *cur == '\t') cur++;
            char *pt = trimdup(cur);
            if (pt && *pt == '/' && p->nnot_agent < 16) p->not_agent[p->nnot_agent++] = pt;
            else free(pt);
        } else if (strcmp(d, "agent") == 0) {
            char *nm, *kind, *pat;
            if (!next_tok(&cur, &nm) || !next_tok(&cur, &kind)) continue;
            pat = cur; while (*pat == ' ' || *pat == '\t') pat++;
            char *pt = trimdup(pat);
            if (!pt || !*pt || (strcmp(kind, "exe") && strcmp(kind, "arg") && strcmp(kind, "team")) ||
                p->nagents >= KAI_MAX_LIST) {
                free(pt);
                continue;
            }
            char *ex = kai_expand_home(pt);
            free(pt);
            kai_strlcpy(p->agents[p->nagents].name, nm, sizeof p->agents[0].name);
            kai_strlcpy(p->agents[p->nagents].kind, kind, sizeof p->agents[0].kind);
            p->agents[p->nagents++].pattern = ex;
        } else if (strcmp(d, "mcp") == 0) {
            /* mcp <server> <tool|*> allow|ask|block */
            char *server, *tool, *act;
            if (!next_tok(&cur, &server) || !next_tok(&cur, &tool) ||
                !next_tok(&cur, &act) || p->nmcp >= KAI_MAX_LIST)
                continue;
            kai_action a = strcmp(act, "allow") == 0  ? KAI_ACT_NONE
                           : strcmp(act, "block") == 0 ? KAI_ACT_BLOCK
                                                       : KAI_ACT_WARN; /* ask */
            kai_strlcpy(p->mcp[p->nmcp].server, server, sizeof p->mcp[0].server);
            kai_strlcpy(p->mcp[p->nmcp].tool, tool, sizeof p->mcp[0].tool);
            p->mcp[p->nmcp++].action = a;
        } else if (strcmp(d, "gateway_port") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            long port = strtol(v, NULL, 10);
            if (port > 0 && port < 65536) p->gateway_port = (int)port;
        } else if (strcmp(d, "term") == 0) {
            char *act, *txt;
            if (!next_action_tok(&cur, &act)) continue;
            txt = cur; while (*txt == ' ' || *txt == '\t') txt++;
            char *t = trimdup(txt);
            if (!t || !*t) { free(t); continue; }
            char *rep; kai_action a = parse_action(act, &rep);
            char nm[KAI_NAME_MAX]; snprintf(nm, sizeof nm, "term:%.48s", t);
            if (add_rule(&p->rules, &p->nrules, &p->caprules, nm, a, rep, t, 1,
                         err, errlen) != 0) failed = 1;
            free(t);
        } else if (strcmp(d, "rule") == 0) {
            char *nm, *act, *pat;
            if (!next_tok(&cur, &nm) || !next_action_tok(&cur, &act)) continue;
            pat = cur; while (*pat == ' ' || *pat == '\t') pat++;
            char *pt = trimdup(pat);
            if (!pt || !*pt) { free(pt); continue; }
            char *rep; kai_action a = parse_action(act, &rep);
            if (add_rule(&p->rules, &p->nrules, &p->caprules, nm, a, rep, pt, 0,
                         err, errlen) != 0) failed = 1;
            free(pt);
        } else if (strcmp(d, "rule_injection") == 0) {
            char *nm, *pat;
            if (!next_tok(&cur, &nm)) continue;
            pat = cur; while (*pat == ' ' || *pat == '\t') pat++;
            char *pt = trimdup(pat);
            if (!pt || !*pt) { free(pt); continue; }
            if (add_rule(&p->inj, &p->ninj, &p->capinj, nm, KAI_ACT_WARN, NULL,
                         pt, 0, err, errlen) != 0) failed = 1;
            free(pt);
        } else if (strcmp(d, "rule_upload") == 0) {
            char *nm, *pat;
            if (!next_tok(&cur, &nm)) continue;
            pat = cur; while (*pat == ' ' || *pat == '\t') pat++;
            char *pt = trimdup(pat);
            if (!pt || !*pt) { free(pt); continue; }
            const char *use = pt;
            for (size_t u = 0; u < sizeof UPLOAD_UPGRADES / sizeof UPLOAD_UPGRADES[0]; u++)
                if (strcmp(pt, UPLOAD_UPGRADES[u].old) == 0) use = UPLOAD_UPGRADES[u].now;
            if (add_rule(&p->upl, &p->nupl, &p->capupl, nm, KAI_ACT_BLOCK, NULL,
                         use, 0, err, errlen) != 0) failed = 1;
            free(pt);
        } else if (strcmp(d, "exempt") == 0) {
            /* exempt <rule> <glob over the command>: the user's own exception */
            char *nm, *pat;
            if (!next_tok(&cur, &nm) || p->nexempt >= KAI_MAX_LIST) continue;
            pat = cur; while (*pat == ' ' || *pat == '\t') pat++;
            char *pt = trimdup(pat);
            if (!pt || !*pt || kai_rule_is_builtin(nm)) { free(pt); continue; }
            kai_strlcpy(p->exempt[p->nexempt].rule, nm, sizeof p->exempt[0].rule);
            p->exempt[p->nexempt++].pattern = pt;
        } else if (strcmp(d, "audit_context") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            p->audit_context = strcmp(v, "off") != 0;
        } else if (strcmp(d, "record_activity") == 0) {
            char *v; if (!next_tok(&cur, &v)) continue;
            p->record_activity = strcmp(v, "on") == 0;
        } else {
            /* unknown directive: not applied (forward-compatible), but counted
             * so kai doctor can say "unrecognized rule" instead of hiding it */
            if (!p->nunknown) kai_strlcpy(p->unknown_first, d, sizeof p->unknown_first);
            p->nunknown++;
        }
    }
    free(copy);

    if (failed) {
        if (errlen && err[0] == '\0')
            snprintf(err, errlen, "policy error near line %d", lineno);
        kai_policy_free(p);
        return NULL;
    }

    /* Built-in agents and egress hosts come after the user's own entries. */
    for (size_t i = 0; i < sizeof BUILTIN_AGENTS / sizeof BUILTIN_AGENTS[0] &&
                       p->nagents < KAI_MAX_LIST; i++) {
        kai_strlcpy(p->agents[p->nagents].name, BUILTIN_AGENTS[i].name, sizeof p->agents[0].name);
        kai_strlcpy(p->agents[p->nagents].kind, BUILTIN_AGENTS[i].kind, sizeof p->agents[0].kind);
        p->agents[p->nagents++].pattern = strdup(BUILTIN_AGENTS[i].pattern);
    }
    /* Then the generated list, minus any pattern a builtin already has. */
    for (size_t i = 0; i < sizeof GENERATED_AGENTS / sizeof GENERATED_AGENTS[0] &&
                       p->nagents < KAI_MAX_LIST; i++) {
        int dup = 0;
        for (size_t j = 0; j < sizeof BUILTIN_AGENTS / sizeof BUILTIN_AGENTS[0] && !dup; j++)
            dup = strcmp(GENERATED_AGENTS[i].pattern, BUILTIN_AGENTS[j].pattern) == 0;
        if (dup) continue;
        kai_strlcpy(p->agents[p->nagents].name, GENERATED_AGENTS[i].name, sizeof p->agents[0].name);
        kai_strlcpy(p->agents[p->nagents].kind, GENERATED_AGENTS[i].kind, sizeof p->agents[0].kind);
        p->agents[p->nagents++].pattern = strdup(GENERATED_AGENTS[i].pattern);
    }
    for (size_t i = 0; i < sizeof BUILTIN_EGRESS / sizeof BUILTIN_EGRESS[0] &&
                       p->negress < KAI_MAX_LIST; i++)
        p->egress_allow[p->negress++] = strdup(BUILTIN_EGRESS[i]);

    /* Compile built-in secret detectors unless turned off. */
    if (p->builtin_secrets != KAI_ACT_NONE) {
        int n = (int)(sizeof BUILTIN_SECRETS / sizeof BUILTIN_SECRETS[0]);
        for (int i = 0; i < n; i++) {
            char nm[KAI_NAME_MAX];
            snprintf(nm, sizeof nm, "secret:%s", BUILTIN_SECRETS[i].name);
            if (add_rule(&p->rules, &p->nrules, &p->caprules, nm,
                         p->builtin_secrets, NULL, BUILTIN_SECRETS[i].re, 0,
                         err, errlen) != 0) {
                kai_policy_free(p);
                return NULL;
            }
            /* the generic pattern only matters when the value looks like a secret */
            if (strcmp(BUILTIN_SECRETS[i].name, "generic_secret_assign") == 0)
                p->rules[p->nrules - 1].validate = kai_plausible_secret_value;
            if (strcmp(BUILTIN_SECRETS[i].name, "password_assign") == 0)
                p->rules[p->nrules - 1].validate = kai_plausible_password_value;
            /* 2.0: a generic key=value match is a guess: recorded, never blocked
             * or rewritten, everywhere. Known formats and private keys keep the
             * policy's action. */
            if (!strcmp(BUILTIN_SECRETS[i].name, "generic_secret_assign") ||
                !strcmp(BUILTIN_SECRETS[i].name, "password_assign"))
                p->rules[p->nrules - 1].action = KAI_ACT_WARN;
            static const char *const TOKENS[] = {"github_token", "gitlab_token", "slack_token", "stripe_key",
                                                 "openai_key", "anthropic_key", "openrouter_key"};
            for (size_t k = 0; k < sizeof TOKENS / sizeof TOKENS[0]; k++)
                if (!strcmp(BUILTIN_SECRETS[i].name, TOKENS[k])) p->rules[p->nrules - 1].validate = kai_plausible_token;
            if (!strcmp(BUILTIN_SECRETS[i].name, "db_url_with_password"))
                p->rules[p->nrules - 1].validate = kai_plausible_db_url;
            if (strcmp(BUILTIN_SECRETS[i].name, "private_key_block") == 0)
                p->rules[p->nrules - 1].validate = kai_pem_rule_validate;
        }
    }
    return p;
}

const char *kai_default_policy(void) { return DEFAULT_POLICY; }

/* $KAI_POLICY, else <kai home>/policy. */
const char *kai_policy_file(void) {
    static _Thread_local char buf[1200];
    static _Thread_local unsigned seen;
    if (!kai_home_stale(&seen) && buf[0]) return buf;
    const char *env = KAI_ENV_OVERRIDES ? getenv("KAI_POLICY") : NULL;   /* dev/test only */
    if (env && *env) kai_strlcpy(buf, env, sizeof buf);
    else snprintf(buf, sizeof buf, "%s/policy", kai_home());
    return buf;
}

/* Path prefix test that resists "/.kai/../" and trailing-slash tricks only at
 * the textual level; the storage wall already receives canonicalized ES paths,
 * and the CLI uses this on realpath'd inputs. A match means the path IS `dir`
 * or lies directly beneath it. */
static int under_dir(const char *path, const char *dir) {
    size_t dl = strlen(dir);
    if (dl == 0) return 0;
    if (strncmp(path, dir, dl) != 0) return 0;
    return path[dl] == '\0' || path[dl] == '/';
}

int kai_path_is_control_store(const char *path) {
    if (!path || !*path) return 0;
    if (strcmp(path, kai_policy_file()) == 0) return 1;
    if (strcmp(path, kai_state_off_path()) == 0) return 1;   /* L3: Off, app only */
    char dir[1300];
    snprintf(dir, sizeof dir, "%s/grants", kai_home());
    if (under_dir(path, dir)) return 1;
    snprintf(dir, sizeof dir, "%s/pending-policy", kai_home());
    if (under_dir(path, dir)) return 1;
    snprintf(dir, sizeof dir, "%s/registry", kai_home());   /* session registry (S1) */
    if (under_dir(path, dir)) return 1;
    return 0;
}

/* The policy store proper: the files that decide what agents may do - policy,
 * grants, and pending changes. In v1 (Step 3) ONLY the signed Kai app process
 * may write these, in every mode; the storage wall uses this to replace the
 * per-binary signature exemption. The session registry is deliberately NOT here
 * - the storage extension (a different signed component) writes it. */
int kai_path_is_policy_store(const char *path) {
    if (!path || !*path) return 0;
    if (strcmp(path, kai_policy_file()) == 0) return 1;
    if (strcmp(path, kai_state_off_path()) == 0) return 1;   /* L3: Off, app only */
    char dir[1300];
    snprintf(dir, sizeof dir, "%s/grants", kai_home());
    if (under_dir(path, dir)) return 1;
    snprintf(dir, sizeof dir, "%s/pending-policy", kai_home());
    if (under_dir(path, dir)) return 1;
    static const char *const app_only[] = {   /* 2.0.1: written by the app alone */
        "public-keys", "project-keys", "agent-programs.json", "day-tools.json", "tools-listed.json",
    };
    for (size_t i = 0; i < sizeof app_only / sizeof app_only[0]; i++) {
        snprintf(dir, sizeof dir, "%s/%s", kai_home(), app_only[i]);
        if (under_dir(path, dir)) return 1;
    }
    return 0;
}

/* The approval key signs grants. Only the app process (and, in their own code,
 * the extensions) may read it; never kai running in an agent tree - otherwise an
 * agent could read the key and forge a grant. The storage wall blocks every
 * other reader, Kai-signed or not. */
int kai_path_is_approval_key(const char *path) {
    if (!path || !*path) return 0;
    char fp[1300];
    snprintf(fp, sizeof fp, "%s/approval.key", kai_home());
    return strcmp(path, fp) == 0;
}

/* preview.2: "<path>.tmp.<pid>" / "<path>.kai-tmp.<pid>" -> "<path>" (an
 * atomic write's temp file is the same file for records and dedupe). */
void kai_path_strip_tmp(const char *path, char *out, size_t n) {
    if (!out || !n) return;
    kai_strlcpy(out, path ? path : "", n);
    size_t len = strlen(out), i = len;
    while (i > 0 && isdigit((unsigned char)out[i - 1])) i--;
    if (i == len) return;
    if (i >= 5 && !strncmp(out + i - 5, ".tmp.", 5)) out[i - 5] = '\0';
    else if (i >= 9 && !strncmp(out + i - 9, ".kai-tmp.", 9)) out[i - 9] = '\0';
}

/* preview.2: a file directly in <home>/registry/activity/ (or that folder
 * itself), checked on the RESOLVED folder so ".." or a symlinked folder can't
 * point elsewhere; the name is plain (letters, digits, - _ .), ends .json or
 * .json.tmp.<pid>, and isn't a symlink. The signed kai CLI writes only these
 * under an agent (its session activity); everything else in Kai's home stays
 * closed to it. */
int kai_path_is_activity_record(const char *path) {
    if (!path || path[0] != '/' || strstr(path, "/../") || strstr(path, "/./")) return 0;
    char want[PATH_MAX], wreal[PATH_MAX];
    if (snprintf(want, sizeof want, "%s/registry/activity", kai_home()) >= (int)sizeof want) return 0;
    if (!realpath(want, wreal)) kai_strlcpy(wreal, want, sizeof wreal);
    char preal[PATH_MAX];
    if (realpath(path, preal) && !strcmp(preal, wreal)) return 1;   /* the folder itself (mkdir) */
    if (!strcmp(path, want) || !strcmp(path, wreal)) return 1;
    const char *b = strrchr(path, '/');
    if (!b || !b[1]) return 0;
    char dir[PATH_MAX];
    size_t dl = (size_t)(b - path);
    if (dl >= sizeof dir) return 0;
    memcpy(dir, path, dl); dir[dl] = '\0';
    char dreal[PATH_MAX];
    if (!realpath(dir, dreal) || strcmp(dreal, wreal)) return 0;
    b++;
    for (const char *c = b; *c; c++)
        if (!isalnum((unsigned char)*c) && *c != '-' && *c != '_' && *c != '.') return 0;
    if (b[0] == '.') return 0;
    char base[256];
    kai_path_strip_tmp(b, base, sizeof base);
    size_t bl = strlen(base);
    if (bl < 6 || strcmp(base + bl - 5, ".json")) return 0;
    struct stat st;
    if (lstat(path, &st) == 0 && !S_ISREG(st.st_mode)) return 0;     /* a symlink or a folder: no */
    return 1;
}

/* preview.2: the words for a stopped Kai component (the record and the card's
 * Why line): what kind of Kai file and why. Returns 1 for a routine stop (a
 * Kai tool touching Kai's session records: diagnostics only, never Activity
 * or a notification), 0 for one the person should see. */
int kai_component_block_words(const char *path, const char *why, char *kind, size_t kn, char *rule, size_t rn) {
    char p[PATH_MAX];
    kai_path_strip_tmp(path, p, sizeof p);
    const char *w = why ? why : "";
    const char *k = "a file your rules protect", *r = NULL;
    char rbuf[300] = "";
    int routine = 0;
    char reg[PATH_MAX];
    snprintf(reg, sizeof reg, "%s/registry/", kai_home());
    const char *b = strrchr(p, '/');
    b = b ? b + 1 : p;
    if (!strncmp(w, "approval-key", 12) || kai_path_is_approval_key(p)) {
        k = "Kai's approval key"; r = "only the Kai app may open it";
    } else if (!strcmp(p, kai_state_off_path())) {
        k = "Kai's On/Off setting"; r = "only the Kai app turns Kai off";
    } else if (!strncmp(w, "policy", 6) || kai_path_is_policy_store(p)) {
        k = "Kai's rules and permissions"; r = "only the Kai app changes them";
    } else if (!strncmp(p, reg, strlen(reg)) && !strncmp(b, "pause-", 6)) {
        k = "Kai's pause setting"; r = "an agent may not pause Kai, even through Kai's own tools";
    } else if (!strncmp(p, reg, strlen(reg))) {
        k = strstr(p + strlen(reg), "activity/") == p + strlen(reg) ? "Kai's session activity records" : "Kai's session records";
        r = "an agent may not change Kai's records of its sessions, even through Kai's own tools";
        routine = 1;
    } else {
        const char *rr = !strncmp(w, "kai-component-own-state-only: ", 30) ? w + 30 : w;
        if (kai_rule_is_trust_store(rr)) {
            k = "a system trust settings file"; r = "Kai's parts may read it, never change it";
        } else {
            snprintf(rbuf, sizeof rbuf, "your rule %s%s%s protects it, and a Kai tool an agent runs gets no more access than the agent",
                     *rr ? "\"" : "", *rr ? rr : "for it", *rr ? "\"" : "");
            r = rbuf;
        }
    }
    if (kind && kn) kai_strlcpy(kind, k, kn);
    if (rule && rn) kai_strlcpy(rule, r, rn);
    return routine;
}

kai_policy *kai_policy_from_string(const char *text, char *err, size_t errlen) {
    return parse(text, "string", err, errlen);
}

/* G5: what the Internet wall runs when no policy can be loaded (unreadable,
 * malformed, missing after Kai wrote it, or not configured yet): the built-in
 * defaults in Protect, so agent flows are never allowed silently. Bare IPs and
 * unknown hosts are denied; known hosts only on web ports. */
kai_policy *kai_policy_builtin_failsafe(void) {
    char err[128];
    kai_policy *p = parse(DEFAULT_POLICY, "built-in (no loadable policy)", err, sizeof err);
    if (p) { p->egress_mode = KAI_EGRESS_BLOCK; p->failsafe = 1; }
    return p;
}

int kai_policy_is_failsafe(const kai_policy *p) { return p && p->failsafe; }

void kai_sha256_hex(const void *data, size_t n, char out[65]);

static const char *fingerprint_path(void) {
    static char buf[1200];
    snprintf(buf, sizeof buf, "%s/policy.sha256", kai_home());
    return buf;
}

void kai_policy_record_fingerprint(void) {
    size_t n = 0;
    char *t = kai_read_file(kai_policy_file(), 4000000, &n);
    if (!t) return;
    char hex[65];
    kai_sha256_hex(t, n, hex);
    free(t);
    char tmp[1300];
    snprintf(tmp, sizeof tmp, "%s.tmp.%d", fingerprint_path(), (int)getpid());
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fprintf(f, "%s\n", hex);
    if (fclose(f) == 0) { chmod(tmp, 0600); if (rename(tmp, fingerprint_path()) != 0) unlink(tmp); }
    else unlink(tmp);
}

int kai_policy_integrity(char *detail, size_t n) {
    if (detail && n) detail[0] = '\0';
    size_t fl = 0;
    char *want = kai_read_file(fingerprint_path(), 4096, &fl);
    if (!want) return KAI_POLICY_NO_RECORD;
    struct stat st;
    if (stat(kai_policy_file(), &st) != 0) { free(want); return KAI_POLICY_MISSING; }
    size_t pl = 0;
    char *t = kai_read_file(kai_policy_file(), 4000000, &pl);
    if (!t) { free(want); return KAI_POLICY_UNREADABLE; }
    char hex[65];
    kai_sha256_hex(t, pl, hex);
    free(t);
    int same = fl >= 64 && !strncmp(want, hex, 64);
    if (!same && detail) snprintf(detail, n, "recorded %.12s, now %.12s", want, hex);
    free(want);
    return same ? KAI_POLICY_OK : KAI_POLICY_CHANGED;
}

int kai_policy_unknown(const kai_policy *p, char *first, size_t n) {
    if (first && n) kai_strlcpy(first, p && p->nunknown ? p->unknown_first : "", n);
    return p ? p->nunknown : 0;
}

kai_policy *kai_policy_load(const char *path, char *err, size_t errlen) {
    char *chosen = NULL;
    if (path && *path) {
        chosen = strdup(path);
    } else {
        const char *def = kai_policy_file();
        /* Distinguish "no policy file" (use built-in defaults) from "file is
         * there but we can't read it" (an error — never silently run on
         * defaults when the user has a policy). The storage wall denies
         * unsigned processes from reading ~/.kai, which is how this happens. */
        struct stat st;
        if (stat(def, &st) == 0) chosen = strdup(def);
        else if (errno == ENOENT && kai_policy_integrity(NULL, 0) == KAI_POLICY_MISSING) {
            /* A.6b: Kai wrote a policy and it's gone. Never fall back to the
             * built-in defaults silently. */
            if (err && errlen) snprintf(err, errlen, "the policy file Kai wrote is missing: %s", def);
            return NULL;
        } else if (errno != ENOENT) {
            if (err && errlen) snprintf(err, errlen, "cannot access policy file: %s (%s)", def, strerror(errno));
            return NULL;
        }
    }
    if (!chosen) return parse(DEFAULT_POLICY, "built-in", err, errlen);

    size_t len = 0;
    char *txt = kai_read_file(chosen, 4000000, &len);
    if (!txt) {
        if (err && errlen)
            snprintf(err, errlen, "policy file exists but can't be read: %s (%s)", chosen, strerror(errno));
        free(chosen);
        return NULL;
    }
    kai_policy *p = parse(txt, chosen, err, errlen);
    free(txt);
    free(chosen);
    return p;
}

void kai_policy_free(kai_policy *p) {
    if (!p) return;
    for (int i = 0; i < p->nrules; i++) {
        if (p->rules[i].compiled) regfree(&p->rules[i].re);
        free(p->rules[i].replacement);
    }
    for (int i = 0; i < p->ninj; i++)
        if (p->inj[i].compiled) regfree(&p->inj[i].re);
    for (int i = 0; i < p->nupl; i++)
        if (p->upl[i].compiled) regfree(&p->upl[i].re);
    free(p->rules); free(p->inj); free(p->upl);
    for (int i = 0; i < p->nprotect; i++) free(p->protect[i]);
    for (int i = 0; i < p->nallow; i++) free(p->allow[i]);
    for (int i = 0; i < p->negress; i++) free(p->egress_allow[i]);
    for (int i = 0; i < p->negress_block; i++) free(p->egress_block[i]);
    for (int i = 0; i < p->nagents; i++) free(p->agents[i].pattern);
    for (int i = 0; i < p->nnot_agent; i++) free(p->not_agent[i]);
    for (int i = 0; i < p->nexempt; i++) free(p->exempt[i].pattern);
    free(p);
}

const char *kai_policy_source(const kai_policy *p) {
    return p ? p->source : "built-in";
}
kai_action kai_policy_prompt_action(const kai_policy *p) { return p->prompt_action; }
kai_action kai_policy_file_secret_action(const kai_policy *p) { return p->file_secret_action; }
kai_action kai_policy_upload_action(const kai_policy *p) { return p->upload_action; }
int kai_policy_file_secret_ask(const kai_policy *p) { return p ? p->file_secret_ask : 0; }
int kai_policy_upload_ask(const kai_policy *p) { return p ? p->upload_ask : 0; }
int kai_policy_fetch_block(const kai_policy *p) { return p ? p->fetch_block : 0; }
int kai_policy_audit_context(const kai_policy *p) { return p && p->audit_context; }
int kai_policy_record_activity(const kai_policy *p) { return p && p->record_activity; }

/* '*' and '?' span anything, '/' and newlines included: the pattern is over
 * the whole command, usually the exact command with a few wildcards. */
int kai_policy_exempt(const kai_policy *p, const char *rule, const char *target) {
    if (!p || !rule || !target || kai_rule_is_builtin(rule)) return 0;
    for (int i = 0; i < p->nexempt; i++)
        if (strcmp(p->exempt[i].rule, rule) == 0 && fnmatch(p->exempt[i].pattern, target, 0) == 0)
            return 1;
    return 0;
}
/* Nov 1 corrective change: a release build keeps the Internet wall in Watch
 * (log) whatever the policy or the no-policy fail-safe asks; Protect waits
 * for Guard. Developer builds honour Protect (the app hides it behind a flag). */
int kai_internet_protect_available(void) {
#ifdef KAI_RELEASE
    return 0;
#else
    return 1;
#endif
}

kai_egress_mode kai_policy_egress_requested(const kai_policy *p) {
    return p ? p->egress_mode : KAI_EGRESS_OFF;
}

/* 0.5.1: "Watch + block my list" (KAI_EGRESS_BLOCKLIST) is effective in
 * release builds; only strict BLOCK (only allowed hosts) is clamped to Watch. */
kai_egress_mode kai_policy_egress_mode(const kai_policy *p) {
    kai_egress_mode m = kai_policy_egress_requested(p);
    if (m == KAI_EGRESS_BLOCK && !kai_internet_protect_available()) return KAI_EGRESS_LOG;
    return m;
}

const char *kai_policy_egress_block_entry(const kai_policy *p, int i) {
    return p && i >= 0 && i < p->negress_block ? p->egress_block[i] : NULL;
}

unsigned kai_policy_storage_groups_off(const kai_policy *p) { return p ? p->storage_groups_off : 0; }

kai_storage_mode kai_policy_storage_mode(const kai_policy *p) {
    return p ? p->storage_mode : KAI_STORAGE_OFF;
}

/* How many agent rules the policy carries (built-ins + `agent` lines). The
 * network extension reports it in its heartbeat: 0 would mean it can't
 * recognize any agent, so it gates nothing. */
int kai_policy_agent_count(const kai_policy *p) { return p ? p->nagents : 0; }
