/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * 2.0.1: MCP settings shown with their keys hidden, and an MCP server reading
 * the .env in its own folder. Fake keys, made here. Included by v201_tests.c. */
#include <limits.h>
static void fake_key(char *o, size_t n) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i + 1 < n; i++) o[i] = hex[arc4random_uniform(16)];
    o[n - 1] = '\0';
}
static void mput(const char *rel, const char *text) {
    FILE *f = fopen(at(rel), "w");
    if (f) { fputs(text, f); fclose(f); }
}

static void mcp_keys(void) {
    printf("MCP settings: servers shown, keys hidden\n");
    char k[6][33], t[4096];
    for (int i = 0; i < 6; i++) fake_key(k[i], sizeof k[i]);
    snprintf(t, sizeof t, "{\"mcpServers\": {\"notes\": {\"command\": \"npx\", \"args\": [\"-y\", \"srv\", \"--api-key\", \"%s\"],"
             " \"env\": {\"FOO_API_KEY\": \"%s\", \"LOG_LEVEL\": \"debug-everything\"}}, \"web\": {\"url\": "
             "\"https://m.example.org/mcp?api_key=%s\", \"headers\": {\"Authorization\": \"Bearer %s\"}}}}", k[0], k[1], k[2], k[3]);
    mkdir(at("mk"), 0700);
    mput("mk/.mcp.json", t);
    char *v = kai_mask_view_mcp(at("mk/.mcp.json"));
    int leak = 0;
    for (int i = 0; v && i < 4; i++) leak |= strstr(v, k[i]) != NULL;
    CHECK(v && !leak, "every key hidden: argument, env, address, header");
    CHECK(v && strstr(v, "\"notes\"") && strstr(v, "\"web\"") && strstr(v, "debug-everything") && strstr(v, "FOO_API_KEY"),
          "server names and plain settings shown");
    free(v);
    snprintf(t, sizeof t, "[mcp_servers.x]\ncommand = \"npx\"\nenv = { FOO_API_KEY = \"%s\" }\n# OLD_API_KEY = \"%s\"\n", k[4], k[5]);
    mkdir(at("mk/toml"), 0700);
    mput("mk/toml/config.toml", t);
    v = kai_mask_view_mcp(at("mk/toml/config.toml"));
    CHECK(v && !strstr(v, k[4]) && strstr(v, "[mcp_servers.x]"), "TOML settings (Codex, Grok Build)");
    CHECK(v && !strstr(v, k[5]), "...a commented-out key too");
    free(v);

    kai_mask *m = kai_mask_new();
    kai_mask_discover(m, at("mk"));
    snprintf(t, sizeof t, "{\"answer\": \"your key is %s\"}", k[1]);
    size_t n = 0;
    char *o = kai_mask_apply(m, t, strlen(t), &n);
    CHECK(o && !strstr(o, k[1]) && strstr(o, "FOO_API_KEY"), "an MCP answer with the key in it: hidden, its name shown");
    free(o);
    kai_mask_free(m);
    char here[PATH_MAX];
    kai_strlcpy(here, at("mk"), sizeof here);
    CHECK(kai_mask_covers_mcp(".mcp.json", here), "a command in the project shows its settings, keys hidden");
    mkdir(at("other"), 0700);
    mput("other/.mcp.json", "{}");
    CHECK(!kai_mask_covers_mcp(at("other/.mcp.json"), here), "another project's settings aren't covered: still stopped");
}

static int owns(const char *settings, const char *text, const char *env, const char *cwd, const char *const *argv) {
    int n = 0;
    while (argv[n]) n++;
    return kai_mcp_server_owns_env(settings, text, base, argv, n, cwd, env);
}

static void mcp_server_env(void) {
    printf("an MCP server and the .env in its own folder\n");
    char js[PATH_MAX], env[PATH_MAX], far[PATH_MAX], t[4096], tm[4096], cwd[PATH_MAX];
    mkdir(at("srv"), 0700); mkdir(at("srv/src"), 0700); mkdir(at("work"), 0700);
    mput("srv/package.json", "{}");
    mput("srv/src/server.js", "");
    kai_strlcpy(js, at("srv/src/server.js"), sizeof js);
    kai_strlcpy(env, at("srv/.env"), sizeof env);
    kai_strlcpy(far, at("work/.env"), sizeof far);
    kai_strlcpy(cwd, at("work"), sizeof cwd);
    snprintf(t, sizeof t, "{\"projects\": {\"/p\": {\"mcpServers\": {\"x\": {\"command\": \"node\", \"args\": [\"%s\", \"--flag\"]}}}}}", js);
    snprintf(tm, sizeof tm, "model = \"m\"\n[mcp_servers.x]\ncommand = \"node\"\nargs = [\n  \"%s\", # it\n  \"--flag\",\n]\n[other]\na = 1\n", js);
    const char *srv[] = {"/usr/local/bin/node", js, "--flag", NULL};
    const char *evil[] = {"/usr/local/bin/node", "-e", "x", js, "--flag", NULL};
    const char *less[] = {"/usr/local/bin/node", js, NULL};
    const char *cat[] = {"/bin/cat", env, NULL};
    CHECK(owns("/h/.claude.json", t, env, cwd, srv), "the configured server reads its own .env (JSON)");
    CHECK(owns("/h/.codex/config.toml", tm, env, cwd, srv), "...and from TOML settings, a list over several lines");
    CHECK(!owns("/h/.claude.json", t, far, cwd, srv), "not the .env of the project it works for");
    CHECK(!owns("/h/.claude.json", t, env, cwd, evil), "other code in front of the same words: no");
    CHECK(!owns("/h/.claude.json", t, env, cwd, less), "another command line: no");
    CHECK(!owns("/h/.claude.json", t, env, cwd, cat), "cat: no");
    CHECK(!owns("/h/.claude.json", "{}", env, cwd, srv), "not in the settings: no");
    char up[PATH_MAX + 32];
    snprintf(up, sizeof up, "%s/../work/.env", at("srv"));
    CHECK(!owns("/h/.claude.json", t, up, cwd, srv), "a way out of the folder: no");

    char line[PATH_MAX + 64];
    snprintf(line, sizeof line, "node %s --flag", js);
    CHECK(kai_mcp_same_command(line, srv, 3), "Claude Code starts it through Kai: the same command");
    snprintf(line, sizeof line, "'node' '%s' '--flag'", js);
    CHECK(kai_mcp_same_command(line, srv, 3), "...quoted");
    snprintf(line, sizeof line, "source x && eval 'node %s --flag' < /dev/null", js);
    CHECK(!kai_mcp_same_command(line, srv, 3), "a command the AI runs: not a server");

    kai_sw_subject s;
    memset(&s, 0, sizeof s);
    s.attribution = KAI_ATTR_AGENT; s.process = "node"; s.agent = "codex"; s.exe = "/usr/local/bin/node";
    kai_sw_decision d;
    kai_sw_decide(&s, "/Users/u", "/Users/u/srv/.env", KAI_SW_OP_READ, 0, &d);
    CHECK(d.verdict == KAI_SW_DENY, "a .env: stopped for anything else an agent runs");
    s.mcp_server = 1;
    kai_sw_decide(&s, "/Users/u", "/Users/u/srv/.env", KAI_SW_OP_READ, 0, &d);
    CHECK(d.verdict == KAI_SW_ALLOW, "...allowed for its server");
    kai_sw_decide(&s, "/Users/u", "/Users/u/srv/.env", KAI_SW_OP_WRITE, 0, &d);
    CHECK(d.verdict == KAI_SW_DENY, "...to read, not to change");
}
