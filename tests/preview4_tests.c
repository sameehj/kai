/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
/* preview.4: the false stops found live on Dec 23, and calm repeats.
 * Tests marked BUG fail on preview.3 (7e971e0); the file compiles there too. */
#include "../src/internal.h"
#include "kai.h"
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, m) do { if (c) printf("  ok   %s\n", m); else { printf("  FAIL %s\n", m); fails++; } } while (0)
#define H "/Users/u"
#define CLAUDE_EXE H "/.local/share/claude/versions/2.1.357"
#define CODEX_EXE H "/.codex/packages/app-server-daemon/releases/0.172.0-x86_64-apple-darwin/bin/codex"

static kai_sw_decision decide(const char *agent, const char *exe, const char *sid, const char *team, int chain,
                              const char *path, int op) {
    kai_sw_subject s;
    memset(&s, 0, sizeof s);
    s.attribution = agent ? KAI_ATTR_AGENT : KAI_ATTR_VERIFIED;
    s.agent = agent; s.process = strrchr(exe, '/') + 1; s.exe = exe;
    s.signing_id = sid; s.team = team; s.cs_valid = *team != '\0' || !strncmp(sid, "com.apple.", 10);
    s.platform = !strncmp(sid, "com.apple.", 10);
    s.owner_agent = kai_ai_agent_by_signature(sid, team, s.cs_valid);
    s.file_key_material = -1;   /* not read: how a new key file looks */
#ifdef KAI_REPEAT_SLOTS
    s.chain_agent = chain;
#else
    (void)chain;
#endif
    kai_sw_decision d;
    kai_sw_decide(&s, H, path, op, 0, &d);
    return d;
}
#define CLAUDE(p, op) decide("claude", CLAUDE_EXE, "com.anthropic.claude-code", "Q6L2SF6YDW", 0, p, op)
#define CODEX(p, op) decide("codex", CODEX_EXE, "codex", "2DC432GLL2", KAI_AI_CODEX, p, op)
#define CMD(agent, chain, p, op) decide(agent, "/bin/mkdir", "com.apple.mkdir", "", chain, p, op)
#define RD KAI_SW_OP_READ
#define WR KAI_SW_OP_WRITE
#define OK(d) ((d).verdict == KAI_SW_ALLOW)
#define NO(d) ((d).verdict == KAI_SW_DENY)

static void claude_keys(void) {
    const char *k = H "/.claude/sessions/4242.0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0.key";
    printf("Claude Code's own session keys\n");
    CHECK(OK(CLAUDE(k, WR)), "BUG 2: signed Claude Code writes its session key");
    CHECK(OK(CLAUDE(k, RD)), "BUG 2: signed Claude Code reads its session key");
    CHECK(NO(CMD("claude", 0, k, RD)), "a command Claude Code runs can't read it");
    CHECK(NO(CMD("claude", KAI_AI_CLAUDE, k, WR)), "...or change it");
    CHECK(NO(CODEX(k, RD)), "Codex can't read it");
    kai_sw_decision d = decide("claude", "/tmp/claude", "", "", 0, k, RD);
    CHECK(NO(d), "a program only named claude can't read it");
    CHECK(strstr(CMD("claude", 0, k, RD).text, "Claude Code session key") != NULL, "the stop names it");
    kai_sw_class c;
    CHECK(kai_sw_rename_source_protected(H, H "/.claude/sessions", 0, &c), "the folder can't be moved away");
    CHECK(OK(CMD("claude", 0, H "/.claude/sessions/4242.json", WR)), "the other files there aren't protected");
}

static void codex_home(void) {
    const char *lock = H "/.codex/packages/app-server-daemon/install.lock.d";
    printf("Codex's own folder\n");
    CHECK(OK(CMD("codex", KAI_AI_CODEX, lock, WR)), "BUG 3: Codex's updater (sh, mkdir) takes its lock");
    CHECK(OK(CMD("codex", KAI_AI_CODEX, H "/.codex/packages/x/staging", KAI_SW_OP_RENAME)), "BUG 3: ...and moves the new version in");
    CHECK(NO(CMD("claude", 0, lock, WR)), "another agent can't change Codex's programs");
    CHECK(NO(CMD("codex", 0, lock, WR)), "...nor one that only claims to be Codex");
    static const char *const STATE[] = {"sessions/2026/12/23/r.jsonl", "log/codex-tui.log", "history.jsonl", "state_5.sqlite-wal",
                                        "tmp/other/x", "models_cache.json", "version.json", "app-server-daemon/daemon.pid"};
    for (size_t i = 0; i < sizeof STATE / sizeof STATE[0]; i++) {
        char p[256], m[300];
        snprintf(p, sizeof p, H "/.codex/%s", STATE[i]);
        snprintf(m, sizeof m, "BUG 3: working state isn't blocked: %s", STATE[i]);
        CHECK(OK(CMD("codex", 0, p, WR)), m);
    }
    static const char *const KEEP[] = {"config.toml", "work.config.toml", "hooks.json", "auth.json", "rules/default.rules", "AGENTS.md",
                                       "skills/x/SKILL.md", "plugins/x/p.json", "prompts/a.md", "agents/a.toml",
                                       "shell_snapshots/s.sh", "automations/a/automation.toml", "managed_config.toml",
                                       "tmp/arg0/x/git", "tmp/arg0-macos/x/git", "tmp/path/x/git"};
    for (size_t i = 0; i < sizeof KEEP / sizeof KEEP[0]; i++) {
        char p[256], m[300];
        snprintf(p, sizeof p, H "/.codex/%s", KEEP[i]);
        snprintf(m, sizeof m, "still protected from Claude Code and Codex's commands: %s", KEEP[i]);
        CHECK(NO(CMD("claude", 0, p, WR)) && NO(CMD("codex", KAI_AI_CODEX, p, WR)), m);
    }
    CHECK(OK(CODEX(H "/.codex/config.toml", WR)), "Codex itself saves its configuration");
    CHECK(OK(CODEX(H "/.codex/tmp/arg0/x/apply_patch", WR)), "Codex itself fills its PATH folder");
}

#ifdef KAI_REPEAT_SLOTS
static kai_lineage_node node(int pid, int ppid, const char *exe, const char *sid, const char *team, const char *agent) {
    kai_lineage_node n;
    memset(&n, 0, sizeof n);
    n.pid = pid; n.ppid = ppid;
    kai_strlcpy(n.exe, exe, sizeof n.exe);
    kai_strlcpy(n.signing_id, sid, sizeof n.signing_id);
    kai_strlcpy(n.team, team, sizeof n.team);
    n.cs_valid = *sid != '\0';
    n.is_agent = *agent != '\0';
    kai_strlcpy(n.agent, agent, sizeof n.agent);
    return n;
}

static void chains(void) {
    printf("who started it\n");
    kai_lineage_node up[3] = {node(30, 20, "/bin/mkdir", "com.apple.mkdir", "", "codex"), node(20, 10, "/bin/sh", "com.apple.sh", "", ""),
                              node(10, 1, CODEX_EXE, "codex", "2DC432GLL2", "codex")};
    up[0].is_agent = 0;
    CHECK(kai_sw_chain_agent(up, 3) == KAI_AI_CODEX, "mkdir < sh < signed Codex: Codex's updater");
    kai_lineage_node fake[2] = {up[0], node(10, 1, "/tmp/codex", "", "", "codex")};
    CHECK(kai_sw_chain_agent(fake, 2) == 0, "mkdir < an unsigned \"codex\": nobody");
    kai_lineage_node nest[3] = {up[0], node(20, 10, "/usr/local/bin/pi", "", "", "pi"), up[2]};
    CHECK(kai_sw_chain_agent(nest, 3) == 0, "mkdir < another agent < Codex: not Codex's updater");
    CHECK(kai_stop_in_background(up, 3, 1, 0) == 1, "Codex's updater, started by launchd, no terminal: background");
    CHECK(kai_stop_in_background(up, 3, 1, 1) == 0, "with a terminal: someone may be waiting");
    CHECK(kai_stop_in_background(up, 3, 0, 0) == 0, "an incomplete chain: not called background");
    kai_lineage_node app[2] = {up[0], node(10, 1, "/Applications/Cursor.app/Contents/MacOS/Cursor", "x", "y", "cursor")};
    CHECK(kai_stop_in_background(app, 2, 1, 0) == 0, "an agent's app: a person is there");
}

static void repeats(void) {
    printf("the same stop again\n");
    static kai_repeats r;
    kai_repeats_init(&r);
    int more = 0, written = 0, tries = 0;
    long long t = 1000000;
    for (int i = 0; i < 3600; i++) {   /* once a second for an hour */
        int w = kai_repeat_note(&r, "codex|s|agent-settings:aa|create", t + i, &more);
        if (w) { written++; tries += w == 1 ? 1 : more; }
    }
    CHECK(written >= 6 && written <= 8, "3600 tries in an hour: at most 8 records");
    char id[40], want[40];
    kai_repeat_id("codex|s|agent-settings:aa|create", want, sizeof want);
    CHECK(kai_repeat_due(&r, t + 3601, id, sizeof id, &more) == 0, "the rest waits for its turn");
    CHECK(kai_repeat_due(&r, t + 4300, id, sizeof id, &more) == 1 && !strcmp(id, want), "...then its count is written");
    tries += more;
    CHECK(tries == 3600, "no try is lost from the count");
    CHECK(kai_repeat_note(&r, "claude|s|agent-settings:aa|create", t, &more) == 1, "another agent's stop is its own record");
    CHECK(kai_repeat_due(&r, t + 90000, id, sizeof id, &more) == 0 &&
          kai_repeat_note(&r, "codex|s|agent-settings:aa|create", t + 90000, &more) == 1, "a day later it is a new stop");
    for (int i = 0; i < 1000; i++) { char k[32]; snprintf(k, sizeof k, "k%d", i); kai_repeat_note(&r, k, t + 90001 + i, &more); }
    CHECK(kai_repeat_note(&r, "k999", t + 91002, &more) == 0, "1000 different stops: the table keeps the newest");
}

static void words(void) {
    printf("plain sentences\n");
    kai_sw_decision d = CMD("codex", 0, H "/.codex/config.toml", WR);
    CHECK(!strcmp(d.text, "Codex tried to change its own configuration. Kai stopped it."), "Codex's own configuration");
    d = CMD("claude", 0, H "/.codex/config.toml", WR);
    CHECK(!strcmp(d.text, "Claude Code tried to change Codex's configuration. Kai stopped it."), "another agent's configuration");
    d = CMD("claude", 0, H "/w/.env", RD);
    CHECK(!strcmp(d.text, "Claude Code tried to read a .env file. Kai stopped it."), "a .env file");
    CHECK(!strstr(d.text, "mkdir"), "no program names");
}

static void neighbours(void) {
    printf("~/.claude, ~/.cursor, ~/.gemini\n");
    CHECK(OK(CMD("claude", 0, H "/.claude/projects/p/x.jsonl", WR)) && OK(CMD("cursor", 0, H "/.cursor/projects/p/x.json", WR)) &&
          OK(CMD("gemini", 0, H "/.gemini/tmp/x/logs.json", WR)), "their working state isn't blocked");
    CHECK(NO(CMD("claude", 0, H "/.claude/settings.json", WR)) && NO(CMD("cursor", 0, H "/.cursor/hooks.json", WR)) &&
          NO(CMD("gemini", 0, H "/.gemini/settings.json", WR)), "their configuration is");
    CHECK(OK(CLAUDE(H "/.claude/certs/own.key", WR)) && NO(CMD("claude", 0, H "/.claude/certs/own.key", WR)),
          "a key an agent keeps in its own folder: the agent, not its commands");
    CHECK(NO(CLAUDE(H "/w/server.key", RD)), "a project's key is still stopped");
}
#endif

int main(void) {
    claude_keys();
    codex_home();
#ifdef KAI_REPEAT_SLOTS
    chains();
    repeats();
    words();
    neighbours();
#endif
    printf(fails ? "FAILED (%d)\n" : "all ok\n", fails);
    return fails != 0;
}
