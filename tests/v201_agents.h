/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * 2.0.1: every agent is recognized by its real path, by itself; model servers
 * only with their tools on; an agent's own plugins and settings, one table.
 * Included by v201_tests.c. */
#include <limits.h>
#include <signal.h>
#include <sys/wait.h>
static int is_agent(const kai_policy *p, const char *want, const char *exe, const char *a1, const char *a2, const char *a3) {
    const char *argv[4] = {exe, a1, a2, a3};
    int n = a3 ? 4 : a2 ? 3 : a1 ? 2 : 1;
    char name[64] = "";
    int hit = kai_agent_match(p, exe, argv, n, "", name, sizeof name);
    return want ? hit && !strcmp(name, want) : !hit;
}

static void agents_by_path(void) {
    char err[256] = "";
    kai_policy *p = kai_policy_load(NULL, err, sizeof err);
    printf("agents by their real paths\n");
    CHECK(p != NULL, "the default policy loads");
    if (!p) return;
    static const struct { const char *want, *exe, *script; } A[] = {
        {"claude", "/Users/u/.local/share/claude/versions/2.1.325", NULL},
        {"codex", "/opt/homebrew/bin/codex", NULL},
        {"cursor", "/Applications/Cursor.app/Contents/MacOS/Cursor", NULL},
        {"cursor", "/Applications/Grok Build.app/Contents/MacOS/Cursor", NULL},
        {"cursor", "/Users/u/Applications/Grok Build.app/Contents/Frameworks/Cursor Helper (Plugin).app/Contents/MacOS/Cursor Helper (Plugin)", NULL},
        {"grok", "/Users/u/.grok/downloads/grok-macos-x86_64", NULL},
        {"grok", "/Users/u/.grok/bin/grok", NULL},
        {"gemini", "/opt/homebrew/Cellar/node/25.1.0/bin/node", "/opt/homebrew/bin/gemini"},
        {"copilot-cli", "/usr/local/bin/node", "/usr/local/bin/copilot"},
        {"copilot-cli", "/opt/homebrew/bin/copilot", NULL},
        {"antigravity", "/Applications/Antigravity.app/Contents/MacOS/Electron", NULL},
        {"opencode", "/Users/u/.opencode/bin/opencode", NULL},
        {"windsurf", "/Applications/Windsurf.app/Contents/MacOS/Electron", NULL},
        {"kiro", "/Applications/Kiro.app/Contents/MacOS/Electron", NULL},
        {"zed", "/Applications/Zed.app/Contents/MacOS/zed", NULL},
        {"aider", "/Users/u/.local/share/uv/tools/aider-chat/bin/python", "/Users/u/.local/bin/aider"},
        {"goose", "/opt/homebrew/bin/goose", NULL},
        {"goose", "/Applications/Goose.app/Contents/MacOS/Goose", NULL},
        {"cline-cli", "/usr/local/bin/node", "/usr/local/bin/cline"},
        {"pi", "/usr/local/bin/node", "/usr/local/bin/pi"},
        {"qwen", "/usr/local/bin/node", "/usr/local/bin/qwen"},
        {"kilo", "/usr/local/bin/node", "/usr/local/bin/kilo"},
        {"droid", "/Users/u/.local/bin/droid", NULL},
        {"openhands", "/Users/u/.local/share/uv/tools/openhands/bin/python3.12", "/Users/u/.local/bin/openhands"},
        {"openclaw", "/usr/local/bin/node", "/usr/local/bin/openclaw"},
        {"lm-studio", "/Applications/LM Studio.app/Contents/MacOS/LM Studio", NULL},
    };
    for (size_t i = 0; i < sizeof A / sizeof A[0]; i++) {
        char what[200];
        snprintf(what, sizeof what, "%s: %.120s", A[i].want, A[i].script ? A[i].script : A[i].exe);
        CHECK(is_agent(p, A[i].want, A[i].exe, A[i].script, NULL, NULL), what);
    }
    char name[64];
    const char *g[] = {"/opt/x/grok"};
    CHECK(kai_agent_match(p, g[0], g, 1, "5Y6N3AJ54S", name, sizeof name) && !strcmp(name, "grok"), "Grok Build in Terminal, any folder: by its team");
    CHECK(is_agent(p, NULL, "/bin/ls", "-l", "/usr/local/bin/gemini", NULL) && is_agent(p, NULL, "/usr/bin/vim", "/usr/local/bin/pi", NULL, NULL) &&
          is_agent(p, NULL, "/usr/local/bin/node", "server.js", "/usr/local/bin/qwen", NULL) &&
          is_agent(p, NULL, "/Applications/Safari.app/Contents/MacOS/Safari", NULL, NULL, NULL) &&
          is_agent(p, NULL, "/bin/zsh", "-l", NULL, NULL), "your own programs, terminal and browser aren't agents");

    printf("model servers\n");
    static const char *const LS = "/opt/homebrew/Cellar/llama.cpp/1.2.0/bin/llama-server";
    CHECK(is_agent(p, NULL, LS, "-m", "a.gguf", NULL) && is_agent(p, NULL, LS, "--port", "8080", NULL) &&
          is_agent(p, NULL, LS, "--jinja", NULL, NULL), "llama-server without tools: not an agent");
    CHECK(is_agent(p, "llama.cpp", LS, "--tools", "all", NULL) && is_agent(p, "llama.cpp", LS, "--agent", NULL, NULL) &&
          is_agent(p, "llama.cpp", LS, "-ag", NULL, NULL) && is_agent(p, "llama.cpp", LS, "--mcp-servers-config", "m.json", NULL) &&
          is_agent(p, "llama.cpp", LS, "--mcp-servers-json", "{}", NULL), "llama-server with each option");
    CHECK(is_agent(p, NULL, LS, "--agent", "--no-agent", NULL) && is_agent(p, NULL, "/usr/local/bin/python3", "--tools", "all", NULL),
          "turned off again, or another program");
    CHECK(is_agent(p, "llama.cpp", "/usr/local/bin/llama", "serve", "--tools", "all"), "the all-in-one llama program");
    CHECK(!strcmp(kai_llama_env_option("LLAMA_ARG_TOOLS=all"), "--tools") && !strcmp(kai_llama_env_option("LLAMA_ARG_AGENT=1"), "--agent") &&
          !strcmp(kai_llama_env_option("LLAMA_ARG_MCP_SERVERS_CONFIG=/m.json"), "--mcp-servers-config") &&
          !strcmp(kai_llama_env_option("LLAMA_ARG_MCP_SERVERS_JSON={}"), "--mcp-servers-json"), "llama-server's settings");
    CHECK(!kai_llama_env_option("LLAMA_ARG_AGENT=0") && !kai_llama_env_option("LLAMA_ARG_TOOLS=") && !kai_llama_env_option("LLAMA_ARG_PORT=1"),
          "settings that don't turn tools on");
    CHECK(is_agent(p, "ollama", "/usr/local/bin/ollama", "run", "m", "--experimental") && is_agent(p, NULL, "/usr/local/bin/ollama", "serve", NULL, NULL),
          "Ollama only when it runs tools");
#ifdef __APPLE__
    /* the real thing: a program named llama-server, its option in a setting */
    char cmd[2600], exe[1200];
    snprintf(exe, sizeof exe, "%s/ls-bin/llama-server", base);
    snprintf(cmd, sizeof cmd, "cd '%s' && mkdir -p ls-bin && printf '#include <unistd.h>\\nint main(void){sleep(20);return 0;}' > ls.c && cc -o ls-bin/llama-server ls.c", base);
    CHECK(system(cmd) == 0, "build a stand-in server");
    for (int on = 0; on < 2; on++) {
        pid_t pid = fork();
        if (!pid) {
            char *av[] = {exe, "--port", "9999", NULL}, *ev[] = {"A=b", on ? "LLAMA_ARG_TOOLS=all" : "LLAMA_ARG_CTX_SIZE=1", NULL};
            execve(exe, av, ev);
            _exit(1);
        }
        usleep(300000);
        kai_proc pr;
        char nm[64] = "";
        int hit = kai_proc_read(pid, &pr) == 0 && kai_agent_match(p, pr.exe, (const char *const *)pr.argv, pr.argc, pr.team, nm, sizeof nm);
        CHECK(hit == on && (!on || !strcmp(nm, "llama.cpp")), on ? "a running one, tools on by a setting" : "a running one, no tools");
        kai_proc_free(&pr);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
#endif
    kai_policy_free(p);
}

typedef struct { const char *exe, *sid, *team; int agent_node; } link_t;

/* who writes: links[0] is the process, the rest its parents */
static int writes(const char *path, const char *agent, const link_t *l, int n) {
    kai_lineage_node nd[6];
    memset(nd, 0, sizeof nd);
    for (int i = 0; i < n; i++) {
        kai_strlcpy(nd[i].exe, l[i].exe, sizeof nd[i].exe);
        kai_strlcpy(nd[i].signing_id, l[i].sid, sizeof nd[i].signing_id);
        kai_strlcpy(nd[i].team, l[i].team, sizeof nd[i].team);
        nd[i].cs_valid = l[i].team[0] != 0;
        nd[i].is_agent = l[i].agent_node;
    }
    kai_sw_subject s;
    kai_sw_decision d;
    memset(&s, 0, sizeof s); memset(&d, 0, sizeof d);
    s.attribution = KAI_ATTR_AGENT; s.process = "x"; s.agent = agent; s.exe = l[0].exe; s.signing_id = l[0].sid; s.team = l[0].team;
    s.cs_valid = nd[0].cs_valid; s.file_key_material = -1;
    s.owner_agent = kai_sw_login_owner("/Users/u", s.exe, s.signing_id, s.team, s.cs_valid, NULL);
    s.chain_agent = kai_sw_chain_agent(nd, n);
    s.chain_direct = kai_sw_chain_direct(nd, n);
    return kai_sw_decide(&s, "/Users/u", path, KAI_SW_OP_WRITE, 0, &d) == KAI_SW_ALLOW;
}

static void own_folders(void) {
    static const struct { const char *agent; link_t app; const char *plugin, *hooks; } T[] = {
        {"claude", {"/Users/u/.local/share/claude/versions/2.1.325", "com.anthropic.claude-code", "Q6L2SF6YDW", 1},
         "/Users/u/.claude/plugins/cache/m/p", "/Users/u/.claude/settings.json"},
        {"codex", {"/opt/homebrew/bin/codex", "codex", "2DC432GLL2", 1}, "/Users/u/.codex/plugins/cache/p", "/Users/u/.codex/hooks.json"},
        {"codex", {"/opt/homebrew/bin/codex", "codex", "2DC432GLL2", 1}, "/Users/u/.codex/.tmp/plugins/p", "/Users/u/.codex/config.toml"},
        {"grok", {"/Users/u/.grok/downloads/grok-macos-aarch64", "xai-grok-pager", "5Y6N3AJ54S", 1}, "/Users/u/.grok/plugins/p", "/Users/u/.grok/hooks/kai.json"},
        {"cursor", {"/Applications/Grok Build.app/Contents/MacOS/Cursor", "com.todesktop.230313mzl4w4u92", "VDXQ22DGB9", 1},
         "/Users/u/.cursor/plugins/p", "/Users/u/.cursor/hooks.json"},
    };
    const link_t git = {"/opt/homebrew/bin/git", "", "", 0}, sh = {"/bin/zsh", "", "", 0};
    printf("an agent's own folders\n");
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        char mcp[200], js[200], what[160];
        snprintf(mcp, sizeof mcp, "%s/.mcp.json", T[i].plugin);
        snprintf(js, sizeof js, "%s/plugin.json", T[i].plugin);
        link_t own[] = {T[i].app}, inst[] = {git, git, T[i].app}, ai[] = {git, sh, T[i].app}, ai2[] = {{"/usr/bin/python3", "", "", 0}, sh, T[i].app};
        snprintf(what, sizeof what, "%s and the git it starts update its plugins, MCP files too", T[i].agent);
        CHECK(writes(mcp, T[i].agent, own, 1) && writes(js, T[i].agent, own, 1) && writes(mcp, T[i].agent, inst, 3) && writes(js, T[i].agent, inst, 3), what);
        snprintf(what, sizeof what, "%s: a command the AI runs can't change plugins, hooks or settings", T[i].agent);
        CHECK(!writes(mcp, T[i].agent, ai, 3) && !writes(js, T[i].agent, ai2, 3) && !writes(T[i].hooks, T[i].agent, ai, 3) &&
              !writes(T[i].hooks, T[i].agent, ai2, 3) && !writes(T[i].hooks, T[i].agent, inst, 3), what);
        CHECK(writes("/Users/u/work/app/.mcp.json", T[i].agent, own, 1), "the agent itself writes a project's .mcp.json");
        CHECK(!writes("/Users/u/work/app/.mcp.json", T[i].agent, ai2, 3), "a script the AI runs doesn't");
        /* another agent's folders */
        size_t o = (i + 3) % (sizeof T / sizeof T[0]);
        CHECK(!writes(T[o].hooks, T[i].agent, own, 1), "never another agent's settings");
    }
    kai_sw_class c;
    CHECK(!kai_sw_classify("/Users/u", "/Users/u/.claude/plugins/data/p/state.json", 1, &c), "what a plugin writes while it works: open");
    link_t app[] = {T[4].app};
    CHECK(!writes("/Users/u/.cursor/hooks.json", "cursor", app, 1), "the hook file of an app that doesn't report its edits stays protected");
    CHECK(kai_sw_classify("/Users/u", "/Users/u/.grok/auth.json", 0, &c) && c.category == KAI_SW_AI_LOGIN && c.ai_agent == KAI_AI_GROK, "Grok Build's login");
    CHECK(kai_sw_login_owner("/Users/u", T[3].app.exe, T[3].app.sid, T[3].app.team, 1, NULL) == KAI_AI_GROK, "Grok Build uses its own login");
    char n[64], m[64];
    kai_agent_display_name("cursor", n, sizeof n); kai_agent_display_name("grok", m, sizeof m);
    CHECK(!strcmp(n, "Grok Build") && !strcmp(m, "Grok Build"), "both are called Grok Build");
}

static void codex_trust(void) {
    static const char *const H = "{\"hooks\":{\"PreToolUse\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"/x/mine\"}]},"
                                 "{\"hooks\":[{\"type\":\"command\",\"command\":\"/x/kai-hook hook codex\"}]}]}}";
    static const char *const P = "/Users/u/.codex/hooks.json";
    printf("Codex's trust\n");
    CHECK(kai_codex_trust_in("{}", P, "") == KAI_CODEX_NO_HOOKS && kai_codex_trust_in(NULL, P, NULL) == KAI_CODEX_NO_HOOKS, "Kai's hooks aren't there");
    CHECK(kai_codex_trust_in(H, P, "model = \"x\"\n") == KAI_CODEX_REVIEW, "not trusted yet");
    CHECK(kai_codex_trust_in(H, P, "[hooks.state.\"/Users/u/.codex/hooks.json:pre_tool_use:0:0\"]\ntrusted_hash = \"sha256:a\"\n") == KAI_CODEX_REVIEW,
          "another hook's trust isn't Kai's");
    CHECK(kai_codex_trust_in(H, P, "[hooks.state.\"/Users/u/.codex/hooks.json:pre_tool_use:1:0\"]\ntrusted_hash = \"sha256:a\"\n[x]\n") == KAI_CODEX_WAITING,
          "trusted, not used yet");
    CHECK(kai_codex_trust_in(H, P, "[hooks.state.\"/Users/u/.codex/hooks.json:pre_tool_use:1:0\"]\nenabled = false\n[y]\ntrusted_hash = \"b\"\n") == KAI_CODEX_REVIEW,
          "only its own entry counts");
}

/* A running llama-server (this test's own program under that name). */
static int server_listed(const kai_policy *p, const char *exe, const char *opt, const char *val) {
    char rows[8][1024];
    int hit = 0;
    pid_t c = fork();
    if (c == 0) { execl(exe, exe, opt, val, (char *)NULL); _exit(127); }
    for (int t = 0; t < 20 && !hit; t++) {
        usleep(50000);
        int n = kai_model_servers_running(p, rows[0], 8);
        for (int i = 0; i < n; i++) hit |= !strcmp(rows[i], exe);
    }
    kill(c, SIGKILL);
    waitpid(c, NULL, 0);
    return hit;
}
static void model_server(const char *self) {
    printf("a running model server\n");
    char exe[PATH_MAX], cmd[3 * PATH_MAX], err[256] = "", pol[PATH_MAX];
    kai_strlcpy(exe, at("llama-server"), sizeof exe);
    snprintf(cmd, sizeof cmd, "cp '%s' '%s'", self, exe);
    if (system(cmd) != 0) { CHECK(0, "a copy to run"); return; }
    kai_policy *p = kai_policy_load(NULL, err, sizeof err);
    MACOS_ONLY(server_listed(p, exe, "--tools", "all"), "with tools: the app hears of it", "the list of running programs");
    CHECK(!server_listed(p, exe, "--port", "8099"), "without: it doesn't");
    kai_policy_free(p);
    kai_strlcpy(pol, at("policy-na"), sizeof pol);
    FILE *f = fopen(pol, "w");
    if (f) { fprintf(f, "not_agent %s\n", exe); fclose(f); }
    p = kai_policy_load(pol, err, sizeof err);
    CHECK(p && kai_policy_not_agent(p, exe) && !server_listed(p, exe, "--tools", "all"), "\"Not an agent\": no longer");
    kai_policy_free(p);
}
