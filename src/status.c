/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * `kai status` and `kai doctor` (Release Plan v2.1, A2): measured state only.
 *
 * Every "active", "protecting" or "healthy" here comes from a check run now:
 * the agent's own hook command answering a synthetic request, the last time
 * the agent really called Kai (audit log), the walls' verified heartbeats, the
 * audit chain. A hook that is installed but never called (Codex until you trust
 * its hooks) is never reported as Active.
 */
#include "internal.h"
#include "platform.h"
#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int kai_agent_hooks_installed(const char *rel, const char *needle, int *detected);  /* manage.c */
char *kai_codex_hooks_path(void);                                                     /* install.c */

/* When did `agent` last really run Kai's hook? Every real call stamps
 * <kai home>/hookseen/<agent>; health probes don't. 0 = never. */
static long long last_hook_call(const char *agent) { return kai_hook_last_seen(agent); }

static void clock_str(long long t, char *out, size_t n) {
    time_t tt = (time_t)t;
    struct tm lt; localtime_r(&tt, &lt);
    time_t now = time(NULL); struct tm ln; localtime_r(&now, &ln);
    if (lt.tm_yday == ln.tm_yday && lt.tm_year == ln.tm_year) strftime(out, n, "%H:%M", &lt);
    else strftime(out, n, "%b %d", &lt);
}

typedef struct {
    const char *name, *key, *config;
    int installed, detected, ok;
    long long last_use;
    char problem[256];
} agent_state;

static void agent_measure(agent_state *a) {
    char needle[32];
    snprintf(needle, sizeof needle, "hook %s", a->key);
    a->installed = kai_agent_hooks_installed(a->config, needle, &a->detected);
    a->ok = 0;
    a->problem[0] = '\0';
    a->last_use = 0;
    if (!a->installed) return;
    kai_health h;
    kai_health_agent(a->key, a->config, &h);
    a->ok = h.ok;
    kai_strlcpy(a->problem, h.problem, sizeof a->problem);
    a->last_use = last_hook_call(a->key);
}

static const char *wall_word(int lvl, int app) {
    if (!app) return "not included";
    switch (lvl) {
    case 2: return "blocking";
    case 1: return "watching";
    case 0: return "off";
    default: return "not running";
    }
}

static int app_installed(void) { return kai_app_present(); }

/* Does Kai.app carry the Files extension? (This release doesn't.) */
static int files_included(void) {
    if (!app_installed()) return 0;
    struct stat st;
    return stat("/Applications/Kai.app/Contents/Library/SystemExtensions/io.github.sameehj.kai.storage.systemextension",
                &st) == 0;
}

/* The user turned Internet on in Settings (the app writes this marker). */
static int internet_opted_in(void) {
    char p[1200];
    snprintf(p, sizeof p, "%s/internet.on", kai_home());
    return access(p, F_OK) == 0;
}

/* Spec v2.1 A.1: the security contract, word for word wherever it's shown. */
static const char *CONTRACT =
    "Kai checks supported actions inside Claude Code, Codex and Cursor before they run. It is an extra "
    "safety layer, not isolation or OS-level enforcement: hooks run with your permissions, cover only the actions "
    "each agent reports to them, and a program the agent runs can get around them. Codex runs hooks only after "
    "you trust them.";

/* What each agent's hooks receive, from docs/COVERAGE.md. */
static const char *agent_checks(const char *key) {
    if (!strcmp(key, "claude")) return "file tool reads and writes, shell commands, your submitted prompts, MCP tools, web fetches";
    if (!strcmp(key, "codex")) return "shell commands, your submitted prompts, MCP tools";
    return "file reads, shell commands, your submitted prompts, MCP tool arguments (secrets only)";
}

/* Claude Code: hooks switched off in its own settings? */
static int hooks_disabled(const agent_state *a) {
    if (strcmp(a->key, "claude")) return 0;
    char *p = kai_expand_home(a->config);
    size_t n = 0;
    char *t = p ? kai_read_file(p, 4 << 20, &n) : NULL;
    free(p);
    cJSON *o = t ? cJSON_Parse(t) : NULL;
    free(t);
    int off = cJSON_IsTrue(cJSON_GetObjectItem(o, "disableAllHooks"));
    cJSON_Delete(o);
    return off;
}

/* The entries are the ones this Kai installs (e.g. Claude Code's tool matcher
 * includes WebFetch). */
static int configured_current(const agent_state *a) {
    if (strcmp(a->key, "claude")) return 1;
    char *p = kai_expand_home(a->config);
    size_t n = 0;
    char *t = p ? kai_read_file(p, 4 << 20, &n) : NULL;
    free(p);
    int ok = t && strstr(t, "WebFetch") != NULL;
    free(t);
    return ok;
}

static void ago_str(long long t, char *out, size_t n) {
    long long s = (long long)time(NULL) - t;
    if (s < 120) snprintf(out, n, "just now");
    else if (s < 7200) snprintf(out, n, "%lld min ago", s / 60);
    else if (s < 172800) snprintf(out, n, "%lld h ago", s / 3600);
    else snprintf(out, n, "%lld days ago", s / 86400);
}

/* A.3: per agent, each item measured on its own. Returns 2 checking,
 * 1 partly, 0 not checking, -1 not installed. */
static int agent_report(agent_state *a, sb_t *o) {
    agent_measure(a);
    if (!a->installed) {
        sb_addf(o, "  %-12s %s\n", a->name, a->detected ? "Not checking: Kai isn't installed for it (kai install)" : "Not detected");
        return -1;
    }
    int disabled = hooks_disabled(a), current = configured_current(a);
    int trusted;                     /* 1 yes, 0 unknown, 2 not needed */
    if (!strcmp(a->key, "codex")) trusted = a->last_use ? 1 : 0;
    else trusted = 2;
    long long st = kai_selftest_last(a->key);
    int word = (!a->ok || disabled || trusted == 0) ? 0 : !current ? 1 : 2;
    const char *w = word == 2 ? "Checking" : word == 1 ? "Partly checking" : "Not checking";
    sb_addf(o, "  %-12s %s\n", a->name, w);
    char sts[48] = "now";
    if (st) ago_str(st, sts, sizeof sts);
    sb_addf(o, "    Installed: yes · Configured: %s · Trusted: %s · Self-test: %s\n",
           disabled ? "hooks are switched off in its settings (disableAllHooks)"
                    : current ? "yes" : "from an older Kai (kai install " "again)",
           trusted == 2 ? "not needed" : trusted == 1 ? "yes (Codex has run Kai's hook)"
                        : "unknown: Codex runs hooks only after you trust them (in Codex: /hooks)",
           a->ok ? (st ? sts : "passed now") : (a->problem[0] ? a->problem : "failed"));
    if (a->ok && st) sb_addf(o, "      (self-test passed %s; checked again now: passed)\n", sts);
    long long when = 0;
    char ver[200], cfg[65];
    if (kai_live_info(a->key, &when, ver, sizeof ver, cfg, sizeof cfg)) {
        char nowver[200], nowcfg[65], ag[48];
        kai_agent_version(a->key, nowver, sizeof nowver);
        kai_agent_config_sha(a->config, nowcfg);
        ago_str(when, ag, sizeof ag);
        const char *since = strcmp(nowver, ver) ? "; the agent was updated since"
                          : strcmp(nowcfg, cfg) ? "; its hook settings changed since" : "; nothing changed since";
        sb_addf(o, "    Live verification: verified %s (%s)%s\n", ag, ver[0] ? ver : "version unknown", since);
    } else {
        sb_addf(o, "    Live verification: never. Run kai demo --live (uses the agent and its model quota)\n");
    }
    sb_addf(o, "    Checks: %s\n", agent_checks(a->key));
    return word;
}

/* L3: the shared state first, then each part as measured (never assumed). */
static cJSON *fresh_json(const char *path, long max_age) {
    struct stat st;
    if (!path || stat(path, &st) != 0 || (long)(time(NULL) - st.st_mtime) > max_age) return NULL;
    size_t len = 0;
    char *t = kai_read_file(path, 1 << 16, &len);
    if (!t) return NULL;
    cJSON *o = cJSON_Parse(t);
    free(t);
    return o;
}

static void print_state_line(void) {
    long long now = (long long)time(NULL);
    int st = kai_state_current(now);
    long long age = kai_app_heartbeat_age(now);
    const char *appw = !app_installed() ? "not installed"
                     : age < 0 ? "not running" : age > KAI_APP_MISSING_AFTER_S ? "not responding" : "running";
    char storage[160] = "not reporting";
    int files = kai_wall_truth("storage"), inet = kai_wall_truth("network");
    cJSON *sh = fresh_json("/tmp/kai-storage-health.json", 30);
    if (sh) {
        cJSON *mode = cJSON_GetObjectItemCaseSensitive(sh, "mode");
        const char *m = cJSON_IsString(mode) ? mode->valuestring : "?";
        if (files == KAI_WALL_TRUE_NO_ACCESS) snprintf(storage, sizeof storage, "needs Full Disk Access");
        else if (files == KAI_WALL_TRUE_OLD)
            snprintf(storage, sizeof storage, "an old build is running (build %d is installed): open Kai to finish updating",
                     kai_bundled_extension_build("/Applications/Kai.app", KAI_FILES_EXTENSION_ID));
        else if (strcmp(m, "block") != 0) snprintf(storage, sizeof storage, "Record only");
        else snprintf(storage, sizeof storage, "Protect");
        cJSON *sst = cJSON_GetObjectItemCaseSensitive(sh, "state");
        if (cJSON_IsString(sst) && !strcmp(sst->valuestring, "Off")) snprintf(storage, sizeof storage, "allowing everything (Off)");
        cJSON_Delete(sh);
    }
    cJSON *nh = fresh_json(kai_network_heartbeat_path(), 30);
    const char *net = nh && inet == KAI_WALL_TRUE_OLD ? "an old build is running: open Kai to finish updating"
                    : nh ? "reporting" : "not reporting";
    if (nh) cJSON_Delete(nh);
    printf("Kai is %s · app: %s · storage: %s · network: %s\n", kai_state_word_shown(st), appw, storage, net);
}

int kai_cmd_status_text(void) {
    print_state_line();
    int app = app_installed();
    char *codex = kai_codex_hooks_path();
    agent_state agents[] = {
        {"Claude Code", "claude", "~/.claude/settings.json", 0, 0, 0, 0, ""},
        {"Codex", "codex", codex, 0, 0, 0, 0, ""},
        {"Cursor", "cursor", "~/.cursor/hooks.json", 0, 0, 0, 0, ""},
    };
    int words[3], installed = 0, checking = 0, any_on = 0;
    /* measure first, headline after */
    sb_t rep;
    sb_init(&rep);
    for (int i = 0; i < 3; i++) {
        words[i] = agent_report(&agents[i], &rep);
        if (words[i] >= 0) installed++;
        if (words[i] == 2) checking++;
        if (words[i] >= 1) any_on++;
    }
    char *buf = sb_take(&rep);
    free(codex);
    const char *head = installed && checking == installed ? "Checking"
                     : any_on ? "Partly checking" : "Not checking";
    printf("Kai %s · %s\n", KAI_VERSION, head);
    if (kai_plat_is_windows())
        printf("%s\nKai checks inside your agents. On Windows nothing blocks files or connections at the system "
               "level; Kai Watch, if installed, records the connections it observes.\n", CONTRACT);
    else if (!app) printf("%s\nKai checks inside your agents. The Kai app adds Files protection by macOS, and "
                     "records the connections it observes.\n", CONTRACT);
    printf("Agents\n%s", buf ? buf : "");
    free(buf);


    int files = kai_wall_observed_level("storage"), internet = kai_wall_observed_level("network");
    char fw[80] = "not included in this release";
    if (files_included())
        kai_strlcpy(fw, kai_wall_truth("storage") == KAI_WALL_TRUE_OLD ? "an old version is running (open Kai)"
                      : files == 2 ? "blocking" : files == 1 ? "recording only, not blocking" : files == 0 ? "off" : "not running", sizeof fw);
    char pstate[16] = "";
    kai_heartbeat_field("network", "policy_state", pstate, sizeof pstate);
    /* Nov 1 corrective change: release builds never run strict "only allowed
     * hosts". 0.5.1: Watch + block my list refuses agents' direct connections
     * to the listed sites, and only those. */
    char watch_buf[160];
    const char *watch_only = kai_internet_protect_available() ? ""
        : " (records the connections it observes; blocks nothing)";
    char asked[96] = "";
    {
        char perr[256];
        kai_policy *sp = kai_policy_load(NULL, perr, sizeof perr);
        if (!kai_internet_protect_available() && kai_policy_egress_requested(sp) == KAI_EGRESS_BLOCK)
            snprintf(asked, sizeof asked, " (your policy asks for only allowed hosts; this release watches)");
        if (sp && kai_policy_egress_mode(sp) == KAI_EGRESS_BLOCKLIST) {
            int n = kai_blocked_sites_count(sp);
            snprintf(watch_buf, sizeof watch_buf, " (Watch + block my list: refuses agents' direct connections to "
                     "%d listed site%s; records the rest)", n, n == 1 ? "" : "s");
            watch_only = watch_buf;
        }
        kai_policy_free(sp);
    }
    if (kai_plat_is_windows())   /* no OS-level walls on Windows */
        printf("%-16s none on Windows: hooks only (Kai Watch records, it never blocks)\n", "OS enforcement");
    else if (!app)
        printf("%-16s Internet: not installed (comes with the Kai app)%s%s · Files: %s\n",
               "OS enforcement", watch_only, asked, fw);
    else
        printf("%-16s Internet: %s%s%s%s%s · Files: %s\n", "OS enforcement",
               internet < 0 ? "unknown (Kai can't confirm the wall's mode)" : wall_word(internet, 1), internet >= 1 ? watch_only : "", asked,
               !strcmp(pstate, "builtin") ? " (running without a policy: built-in defaults)" : "",
               kai_wall_paused("network", (long long)time(NULL)) ? " (Kai is paused)" : "", fw);

    printf("%-16s %s\n", "Not checked", "what a program the agent runs does on its own, tool results, other "
                                          "model traffic, and actions an agent doesn't report to its hooks "
                                          "(docs/COVERAGE.md)");

    int nl = 0; char verr[256] = "";
    struct stat st;
    int exists = stat(kai_audit_path(), &st) == 0;
    int intact = exists ? kai_audit_verify(NULL, &nl, verr, sizeof verr) == 0 : 1;
    if (intact && exists && kai_audit_verify_rotation(verr, sizeof verr) < 0) intact = 0;
    if (!exists) printf("%-16s %s\n", "Audit log", "Empty (nothing recorded yet)");
    else if (intact) printf("%-16s Healthy (%d records, chain intact)\n", "Audit log", nl);
    else printf("%-16s BROKEN: %s\n", "Audit log", verr);

    int ks = 0, kb = 0;
    kai_daily_counts(NULL, &ks, &kb);
    printf("%-16s %d action%s stopped (kai log show)\n", "Today", ks + kb, ks + kb == 1 ? "" : "s");
    if (!app) printf("%-16s %s\n", "Your rules", "kai rules · kai allow-file / allow-fetch / allow-mcp / allow-upload");

    {
        char d2[160];
        int ig = kai_policy_integrity(d2, sizeof d2);
        if (ig == KAI_POLICY_CHANGED) printf("%-16s %s\n", "Policy", "Kai's rules were changed outside Kai. Check them: kai policy show");
        else if (ig == KAI_POLICY_MISSING) printf("%-16s %s\n", "Policy", "Missing: tool checks stop every action. Run kai init");
    }
    printf("Run `kai doctor` for details.\n");
    return 0;
}

/* Release batch 16: which agent host apps hold Screen Recording, Microphone,
 * Camera or Accessibility. macOS keeps these in its TCC databases (the user's
 * for Microphone and Camera, the system's for Screen Recording and
 * Accessibility), readable only with Full Disk Access. Unreadable = not
 * measured, never "none". */
static const struct { const char *bundle, *name; } HOST_APPS[] = {
    {"com.apple.Terminal", "Terminal"}, {"com.googlecode.iterm2", "iTerm"},
    {"com.todesktop.230313mzl4w4u92", "Cursor"}, {"com.openai.codex", "Codex"},
    {"com.microsoft.VSCode", "VS Code"}, {"dev.warp.Warp-Stable", "Warp"},
    {"com.mitchellh.ghostty", "Ghostty"}, {"com.anthropic.claudefordesktop", "Claude"},
};
#define NHOST_APPS (sizeof HOST_APPS / sizeof HOST_APPS[0])

/* held[i] gets the services app i holds, as words. 1 measured, 0 not. */
static int tcc_read(const char *db, char held[][96]) {
    struct stat st;
    if (strchr(db, '\'') || stat(db, &st) != 0) return 0;
    char cmd[1600];
    snprintf(cmd, sizeof cmd, "/usr/bin/sqlite3 -readonly '%s' \"SELECT service || '|' || client FROM access "
             "WHERE auth_value = 2 AND service IN ('kTCCServiceScreenCapture','kTCCServiceMicrophone',"
             "'kTCCServiceCamera','kTCCServiceAccessibility')\" 2>/dev/null", db);
    FILE *f = popen(cmd, "r");
    if (!f) return 0;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = '\0';
        char *bar = strchr(line, '|');
        if (!bar) continue;
        *bar = '\0';
        const char *svc = !strcmp(line, "kTCCServiceScreenCapture") ? "Screen Recording"
                        : !strcmp(line, "kTCCServiceMicrophone") ? "Microphone"
                        : !strcmp(line, "kTCCServiceCamera") ? "Camera" : "Accessibility";
        for (size_t i = 0; i < NHOST_APPS; i++) {
            if (strcmp(bar + 1, HOST_APPS[i].bundle) || strstr(held[i], svc)) continue;
            size_t l = strlen(held[i]);
            snprintf(held[i] + l, 96 - l, "%s%s", l ? ", " : "", svc);
        }
    }
    return pclose(f) == 0;
}

static void privacy_report(void) {
    printf("Privacy permissions of agent host apps (Screen Recording, Microphone, Camera, Accessibility)\n");
    printf("  · macOS grants these per app, so every agent run in that app inherits them.\n");
    char held[NHOST_APPS][96];
    memset(held, 0, sizeof held);
    char user_db[1200];
    const char *h = getenv("HOME");
    snprintf(user_db, sizeof user_db, "%s/Library/Application Support/com.apple.TCC/TCC.db", h ? h : "");
    int mine = tcc_read(user_db, held);
    int sys = tcc_read("/Library/Application Support/com.apple.TCC/TCC.db", held);
    int any = 0;
    for (size_t i = 0; i < NHOST_APPS; i++)
        if (held[i][0]) { printf("  ! %s: %s\n", HOST_APPS[i].name, held[i]); any = 1; }
    if (!mine && !sys) {
        printf("  · not measured: macOS shows this list only to apps with Full Disk Access. Check System Settings > "
               "Privacy & Security (Screen Recording, Microphone, Camera, Accessibility).\n");
        return;
    }
    if (!any) printf("  ✓ none of Terminal, iTerm, Cursor, Codex, VS Code, Warp, Ghostty, Claude holds them%s\n",
                     mine && sys ? "" : " (partly measured)");
    if (!mine) printf("  · Microphone and Camera: not measured (your privacy database isn't readable here)\n");
    if (!sys) printf("  · Screen Recording and Accessibility: not measured (the system privacy database needs Full "
                     "Disk Access)\n");
}

/* `kai doctor`: every check behind `kai status`, with what was looked at. */
int kai_cmd_doctor(void) {
    int problems = 0;
    printf("kai %s at %s\n", KAI_VERSION, kai_exe_path());
    if (access(kai_launcher_path(), F_OK) == 0) {   /* installed from the package */
        char bad[600];
        if (kai_install_trusted(bad, sizeof bad))
            printf("✓ Kai's program and hook launcher are in folders only an admin can change\n");
        else {
            printf("! degraded: Kai can be switched off by any program you run (%s). Reinstall the Kai package; "
                   "it puts Kai's program in a folder only an admin can change.\n", bad);
            problems++;
        }
    }

    char err[256];
    kai_policy *p = kai_policy_load(NULL, err, sizeof err);
    /* A.6b: four separate states, each in its own words. */
    char idet[160];
    int integ = kai_policy_integrity(idet, sizeof idet);
    if (!p) {
        if (integ == KAI_POLICY_MISSING)
            printf("✗ policy: missing. Kai wrote %s and it's gone, so tool checks stop every action. Run kai init.\n",
                   kai_policy_file());
        else
            printf("✗ policy: malformed or unreadable (%s). Tool checks stop every action until it's fixed; "
                   "prompts are let through with a warning.\n", err);
        problems++;
    } else {
        char first[64];
        int unk = kai_policy_unknown(p, first, sizeof first);
        printf("✓ policy loads (%s)\n", kai_policy_source(p));
        if (unk) { printf("! policy: %d unrecognized rule%s (first: %s), not applied by this version of Kai\n",
                          unk, unk == 1 ? "" : "s", first); problems++; }
        kai_policy_free(p);
    }
    if (integ == KAI_POLICY_CHANGED) {
        printf("! policy changed outside Kai (%s). If you didn't edit it yourself, check it: kai policy show. "
               "If every rule is yours: kai policy accept\n", idet);
        problems++;
    } else if (integ == KAI_POLICY_OK) {
        printf("✓ policy matches what Kai last wrote\n");
    }
    {
        char mp[1200];
        snprintf(mp, sizeof mp, "%s/migrations/channels.txt", kai_home());
        size_t mn = 0;
        char *mt = (internet_opted_in() || kai_wall_observed_level("network") >= 0)   /* network notes: only while Internet is on */
                       ? kai_read_file(mp, 1 << 16, &mn) : NULL;
        if (mt) { printf("· %s", mt); free(mt); }
    }
    printf("· Limit: Kai can't detect a change made together with its fingerprint (%s/policy.sha256) by a program "
           "with your permissions, or prevent either.\n", kai_home());

    char *codex = kai_codex_hooks_path();
    agent_state agents[] = {
        {"Claude Code", "claude", "~/.claude/settings.json", 0, 0, 0, 0, ""},
        {"Codex", "codex", codex, 0, 0, 0, 0, ""},
        {"Cursor", "cursor", "~/.cursor/hooks.json", 0, 0, 0, 0, ""},
    };
    for (size_t i = 0; i < sizeof agents / sizeof agents[0]; i++) {
        agent_state *a = &agents[i];
        agent_measure(a);
        char *cfg = kai_expand_home(a->config);
        if (!a->installed) {
            /* not set up isn't a problem: Kai just doesn't check that agent */
            if (a->detected)
                printf("· %s: not set up, so Kai doesn't check it (it's on this Mac; to check it: kai install %s)\n",
                       a->name, a->key);
            else
                printf("· %s: not set up\n", a->name);
        } else if (!a->ok) {
            printf("✗ %s: %s (config %s)\n", a->name, a->problem, cfg); problems++;
        } else {
            char used[16] = "never";
            if (a->last_use) clock_str(a->last_use, used, sizeof used);
            printf("✓ %s: hooks in %s answer a synthetic request (denied as expected); last real call: %s\n",
                   a->name, cfg, used);
            if (!a->last_use && !strcmp(a->key, "codex"))
                printf("  ! Codex hasn't run Kai's hooks yet: open Codex, run /hooks and trust them\n");
        }
        free(cfg);
    }
    free(codex);

    if (kai_browser_legacy_present()) {
        printf("! an earlier Kai's Chrome helper is still registered (Chrome support was removed): kai uninstall chrome\n");
        problems++;
    }

    int nl = 0; char verr[256] = "";
    struct stat st;
    if (stat(kai_audit_path(), &st) == 0) {
        if (kai_audit_verify(NULL, &nl, verr, sizeof verr) == 0 && kai_audit_verify_rotation(verr, sizeof verr) >= 0)
            printf("✓ audit log %s: %d records, hash chain intact, mode %o\n", kai_audit_path(), nl,
                   (unsigned)(st.st_mode & 0777));
        else { printf("✗ audit log: %s\n", verr); problems++; }
        if ((st.st_mode & 077) != 0) { printf("✗ audit log is readable by other users (mode %o; want 600)\n",
                                              (unsigned)(st.st_mode & 0777)); problems++; }
    } else {
        printf("· audit log: empty (nothing recorded yet)\n");
    }

    /* 0.3 (Nov 15): what this release ships. Files isn't in it; Internet is
     * opt-in (the app writes <kai home>/internet.on when the user turns it
     * on). Neither is a problem unless the user turned Internet on and it
     * isn't running. */
    int files_in = files_included();
    int inet_lvl = kai_wall_observed_level("network");
    int inet_on = internet_opted_in() || inet_lvl >= 0;
    if (kai_plat_is_windows()) printf("· Files and Internet walls: not on Windows (dev preview: hooks only)\n");
    else if (!files_in) printf("· Files: not included in this release\n");
    if (kai_plat_is_windows()) inet_on = 1;   /* nothing to opt into */
    else if (!inet_on) printf("· Internet: off (opt-in in Settings)\n");
    else if (inet_lvl < 0) {
        printf("✗ Internet: turned on in Settings but not running (no verified heartbeat). Open Kai and check "
               "Settings > Internet, or turn it off there.\n");
        problems++;
    }
    if (app_installed() && (files_in || (inet_on && inet_lvl >= 0))) {
        /* B4: two measures, reported apart. Health: is each extension running,
         * is its heartbeat fresh, does it run the current policy. Coverage:
         * which agent work it actually attributes and checks. */
        char cur[16], fp[32], ts[32];
        kai_policy_fingerprint(cur, sizeof cur);
        printf("Extension health\n");
        const char *walls[2][2] = {{"storage", "Files"}, {"network", "Internet"}};
        for (int i = 0; i < 2; i++) {
            if (i == 0 && !files_in) continue;
            if (i == 1 && !(inet_on && inet_lvl >= 0)) continue;
            int lvl = kai_wall_observed_level(walls[i][0]);
            if (lvl < 0) {
                printf("  ! %s: no verified heartbeat (not running, or not verified)\n", walls[i][1]);
                continue;
            }
            long long age = kai_heartbeat_field(walls[i][0], "ts", ts, sizeof ts)
                          ? (long long)time(NULL) - atoll(ts) : -1;
            int have = kai_heartbeat_field(walls[i][0], "policy", fp, sizeof fp);
            int stale = have && strcmp(fp, cur) != 0, truth = kai_wall_truth(walls[i][0]);
            printf("  %s %s: running, %s, heartbeat %llds old, policy %s\n", stale || truth != KAI_WALL_TRUE_OK ? "!" : "✓", walls[i][1],
                   truth == KAI_WALL_TRUE_OLD ? "an OLD BUILD (open Kai to finish updating)"
                   : truth == KAI_WALL_TRUE_NO_ACCESS ? "without Full Disk Access"
                   : truth == KAI_WALL_TRUE_LIMITED ? "limited (secrets still blocked, some other checks only record)" : wall_word(lvl, 1), age, !have ? "version not reported (older extension)"
                   : stale ? "not the current file yet (reloads within seconds)" : "current");
        }
        printf("Enforcement coverage\n");
        if (files_in) {
            kai_policy *pol = kai_policy_load(NULL, err, sizeof err);
            kai_session *scan = NULL, *reg = NULL;
            int ns = 0, nr = 0, attributed = 0, total = 0;
            if (pol && kai_sessions_scan(pol, &scan, &ns) == 0) {
                if (kai_sessions_load(&reg, &nr) != 0) nr = 0;
                for (int i = 0; i < ns; i++) {
                    if (scan[i].kind != KAI_KIND_SESSION) continue;
                    total++;
                    for (int j = 0; j < nr; j++)
                        if (reg[j].source == KAI_SESS_ES && reg[j].root_pid == scan[i].root_pid && kai_session_live(&reg[j])) {
                            attributed++; break;
                        }
                }
            }
            free(scan); free(reg);
            if (pol) kai_policy_free(pol);
            int f = kai_wall_observed_level("storage");
            if (f < 0) printf("  · Files: not running, so no agent session is attributed or checked by it\n");
            else printf("  %s Files: %d of %d running agent session%s attributed%s\n", attributed == total ? "✓" : "!",
                        attributed, total, total == 1 ? "" : "s",
                        attributed == total ? "" : " (the others get no session permissions until Files sees them)");
        }
        char flows[32] = "", blocked[32] = "";
        if (inet_on && kai_heartbeat_field("network", "agent_flows", flows, sizeof flows)) {
            kai_heartbeat_field("network", "blocked", blocked, sizeof blocked);
            printf("  · Internet: %s agent connection%s seen, %s blocked since the extension started%s\n", flows,
                   strcmp(flows, "1") ? "s" : "", blocked[0] ? blocked : "0",
                   strcmp(flows, "0") ? "" : " (none seen: nothing measured yet)");
        }
        printf("  · Known gaps: while an extension restarts or after it crashes, its checks stop until it is "
               "back (fail-open). See docs/RUNTIME.md.\n");
    }
    if (!kai_plat_is_windows()) {   /* macOS privacy permissions (TCC) */
        privacy_report();
        printf("  · With Accessibility, an agent's host app could also click Kai's buttons.\n");
    }

    printf("%s\n", problems ? "Problems found." : "No problems found.");
    return problems ? 1 : 0;
}
