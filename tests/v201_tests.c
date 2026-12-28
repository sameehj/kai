/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 * 2.0.1: login tools by proof, keys anyone can download, one approval per
 * project, which settings files hold agents' MCP keys.
 * No key material here: keys are made at run time. */
#include "../src/internal.h"
#include "../include/kai.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int checks, failures, skipped;
#define CHECK(c, name) do { checks++; if (!(c)) { failures++; printf("  FAIL %s\n", name); } else printf("  ok   %s\n", name); } while (0)
/* Something that exists only on macOS (its libraries, its process list). On
 * Linux it's reported as SKIP with the reason, never silently passed. */
#define SKIP(name, why) do { skipped++; printf("  SKIP %s (macOS only: %s)\n", name, why); } while (0)
#ifdef __APPLE__
#define MACOS_ONLY(c, name, why) CHECK(c, name)
#else
#define MACOS_ONLY(c, name, why) do { (void)(c); SKIP(name, why); } while (0)
#endif

static char base[PATH_MAX];   /* realpath() needs all of it: glibc stops the program otherwise */
static const unsigned char KEY[32] = {1, 2, 3, 4, 5, 6, 7, 8};
static const unsigned char OTHER[32] = {9};

static void put(const char *path, const char *text) {
    FILE *f = fopen(path, "w");
    if (f) { fputs(text, f); fclose(f); }
}
static const char *at(const char *rel) {
    static char b[8][900];
    static int i;
    i = (i + 1) % 8;
    snprintf(b[i], sizeof b[i], "%s/%s", base, rel);
    return b[i];
}

/* one decision: a tool an agent runs */
static int decide(int attr, const char *path, const char *exe, const char *sid, const char *team, int valid,
                  const char *script, int approved, kai_sw_decision *d) {
    kai_sw_subject s;
    memset(&s, 0, sizeof s);
    memset(d, 0, sizeof *d);
    s.attribution = attr; s.process = "p"; s.agent = attr == KAI_ATTR_AGENT ? "claude" : "";
    s.exe = exe; s.signing_id = sid; s.team = team; s.cs_valid = valid; s.script = script;
    s.file_key_material = -1; s.tool_approved = approved;
    return kai_sw_decide(&s, "/Users/u", path, KAI_SW_OP_READ, 0, d);
}

/* the owner is being asked about this project's keys: the stop says where */
static void key_question(void) {
    kai_sw_subject s;
    kai_sw_decision d;
    memset(&s, 0, sizeof s);
    s.attribution = KAI_ATTR_AGENT; s.process = "p"; s.agent = "codex"; s.exe = "/bin/cat"; s.file_key_material = 1;
    printf("a stop for a key says what to do\n");
    CHECK(kai_sw_decide(&s, "/Users/u", "/Users/u/w/certs/server.key", KAI_SW_OP_READ, 0, &d) == KAI_SW_DENY &&
          !strstr(d.text, "approve it"), "no question waiting: only what was stopped");
    s.key_asked = 1;
    CHECK(kai_sw_decide(&s, "/Users/u", "/Users/u/w/certs/server.key", KAI_SW_OP_READ, 0, &d) == KAI_SW_DENY &&
          strstr(d.text, "approve it in the Kai app, then try again."), "a question waiting: approve it in the Kai app");
    CHECK(kai_sw_decide(&s, "/Users/u", "/Users/u/.ssh/id_ed25519", KAI_SW_OP_READ, 0, &d) == KAI_SW_DENY &&
          !strstr(d.text, "approve it"), "...never for an SSH key");
}

/* what the owner decided can't be written by an agent: not through its own
 * tools, not in a command, not with the kai program */
static void only_the_owner(void) {
    char err[256] = "";
    kai_policy *p = kai_policy_from_string(kai_default_policy(), err, sizeof err);
    static const char *const F[] = {"rules/x.json", "grants/x.json", "pending-tools/x.json", "public-keys/x.keys", "project-keys/x.keys",
                                    "tools-listed.json", "day-tools.json", "agent-programs.json", "approval.key"};
    char why[200], what[160];
    printf("only the owner approves\n");
    for (size_t i = 0; p && i < sizeof F / sizeof F[0]; i++) {
        char f[900];
        snprintf(f, sizeof f, "%s/kai/%s", base, F[i]);
        snprintf(what, sizeof what, "an agent can't write %s", F[i]);
        CHECK(kai_path_protected(p, f, NULL, why, sizeof why) && kai_rule_is_builtin(why) && !kai_control_read_allowed(why), what);
    }
    unsigned char bad[32] = {9};
    char fp[65];
    memset(fp, 'a', 64); fp[64] = '\0';
    char id[90];
    snprintf(id, sizeof id, KAI_TOOL_IDENTITY "%s", fp);
    mkdir(at("forged"), 0700); mkdir(at("forged/grants"), 0700); mkdir(at("forged/rules"), 0700);
    char *j = kai_rule_build_json("r", KAI_RULE_ALLOW, id, "gh", "/opt/homebrew/bin/gh", KAI_OP_TOOL, 1, 1, bad, 32);
    if (j) put(at("forged/rules/r.json"), j);
    free(j);
    unsigned char key[32] = {1};
    kai_approval_store *s = kai_approval_store_open(NULL, at("forged/grants"), key, 32, 0);
    CHECK(s && !kai_approval_store_tool_copy(s, "gh", fp), "an approval somebody else wrote doesn't count");
    if (s) kai_approval_store_close(s);
    kai_policy_free(p);
}

static void tools(void) {
    kai_sw_decision d;
    const char *gh = "/opt/homebrew/Cellar/gh/2.76.1/bin/gh", *hosts = "/Users/u/.config/gh/hosts.yml";
    const char *aws = "/Users/u/.aws/credentials", *py = "/opt/homebrew/opt/python@3.13/bin/python3.13";
    const char *awss = "/opt/homebrew/Cellar/awscli/2.17.0/libexec/bin/aws";
    printf("tools by proof\n");
    CHECK(decide(KAI_ATTR_AGENT, hosts, gh, "", "", 0, NULL, 0, &d) == KAI_SW_DENY && d.needs_tool == KAI_TOOL_COPY &&
          !strcmp(d.tool, "gh"), "an unsigned gh an agent runs: stopped, can be approved");
    CHECK(decide(KAI_ATTR_AGENT, hosts, "/Users/u/.local/bin/gh", "", "", 0, NULL, 0, &d) == KAI_SW_DENY,
          "a fake gh in ~/.local/bin: stopped");
    CHECK(decide(KAI_ATTR_AGENT, hosts, "/opt/homebrew/bin/gh", "gh", "ABCDE12345", 1, NULL, 0, &d) == KAI_SW_DENY,
          "a gh signed by somebody else: stopped");
    CHECK(decide(KAI_ATTR_AGENT, hosts, gh, "", "", 0, NULL, 1, &d) == KAI_SW_ALLOW, "the approved copy: open");
    CHECK(decide(KAI_ATTR_VERIFIED, hosts, gh, "", "", 0, NULL, 0, &d) == KAI_SW_ALLOW, "your own gh: open, no question");
    CHECK(decide(KAI_ATTR_INDETERMINATE, hosts, gh, "", "", 0, NULL, 0, &d) == KAI_SW_DENY, "a gh Kai can't trace: stopped");
    CHECK(decide(KAI_ATTR_AGENT, "/Users/u/.ssh/id_ed25519", gh, "", "", 0, NULL, 1, &d) == KAI_SW_DENY,
          "an approved gh doesn't get other secrets");
    CHECK(decide(KAI_ATTR_AGENT, aws, py, "", "", 0, awss, 0, &d) == KAI_SW_DENY && d.needs_tool == KAI_TOOL_DAILY &&
          !strcmp(d.tool, "aws"), "aws: asked once a day");
    CHECK(decide(KAI_ATTR_AGENT, aws, py, "", "", 0, awss, 1, &d) == KAI_SW_ALLOW, "aws allowed today: open");
    CHECK(decide(KAI_ATTR_AGENT, "/Users/u/.config/solana/id.json", "/Users/u/.cargo/bin/solana", "", "", 0, NULL, 0, &d) == KAI_SW_DENY &&
          d.needs_tool == KAI_TOOL_SESSION, "a wallet tool: asked per session");
    CHECK(strstr(d.text, "Kai can't verify this copy") != NULL, "the stop says what to do");
    static const char *const DIRS[] = {"/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin", "/Users/u/.local/bin", "/Users/u/homebrew/bin",
                                       "/Users/u/.cargo/bin", "/Users/u/.asdf/shims", "/Users/u/.nvm/bin", "/Users/u/google-cloud-sdk/bin"};
    int silent = 0;
    for (size_t i = 0; i < sizeof DIRS / sizeof DIRS[0]; i++) {
        char p[200];
        snprintf(p, sizeof p, "%s/gh", DIRS[i]);      silent |= decide(KAI_ATTR_AGENT, hosts, p, "", "", 0, NULL, 0, &d) != KAI_SW_DENY;
        snprintf(p, sizeof p, "%s/aws", DIRS[i]);     silent |= decide(KAI_ATTR_AGENT, aws, p, "", "", 0, NULL, 0, &d) != KAI_SW_DENY;
        snprintf(p, sizeof p, "%s/kubectl", DIRS[i]); silent |= decide(KAI_ATTR_AGENT, "/Users/u/.kube/config", p, "", "", 0, NULL, 0, &d) != KAI_SW_DENY;
    }
    CHECK(!silent, "a copy in any install folder, not approved: never silent");
    CHECK(!kai_login_in_text("/Users/u/.npmrc", "registry=https://r.example.com/\n") &&
          !kai_login_in_text("/Users/u/.npmrc", "//r.example.com/:_authToken=${NPM_TOKEN}\n") &&
          kai_login_in_text("/Users/u/.npmrc", "a=b\n//r.example.com/:_authToken=abc\n"), "an .npmrc with and without a login");
    CHECK(kai_login_in_text("/Users/u/.aws/credentials", "x") && !kai_login_in_text("/Users/u/.config/gh/hosts.yml", "github.com:\n    user: x\n"),
          "a format Kai doesn't know counts as a login");
    char lab[64];
    const char *cf[] = {"git", "credential", "fill"}, *kv[] = {"kubectl", "config", "view", "--raw"}, *kv2[] = {"kubectl", "config", "view"};
    const char *gc[] = {"gh", "auth", "git-credential", "get"};
    CHECK(kai_sw_token_print("/usr/bin/git", cf, 3, lab, sizeof lab) && !strcmp(lab, "Git login") &&
          kai_sw_token_print("/opt/homebrew/bin/gh", gc, 4, lab, sizeof lab) && !strcmp(lab, "Git login"), "commands that print Git's login");
    CHECK(kai_sw_token_print("/opt/homebrew/bin/kubectl", kv, 4, lab, sizeof lab) && !kai_sw_token_print("/opt/homebrew/bin/kubectl", kv2, 3, lab, sizeof lab),
          "kubectl config view --raw");
    CHECK(kai_sw_tool_name(gh) && !kai_sw_tool_name("/bin/ls"), "which programs Kai notes at start");
}

static int staging(const char *mid, int direct_expected) {
    kai_lineage_node n[3];
    memset(n, 0, sizeof n);
    kai_strlcpy(n[0].exe, "/opt/homebrew/bin/git", sizeof n[0].exe);
    kai_strlcpy(n[1].exe, mid, sizeof n[1].exe);
    kai_strlcpy(n[2].exe, "/Applications/Codex.app/codex", sizeof n[2].exe);
    kai_strlcpy(n[2].signing_id, "codex", sizeof n[2].signing_id);
    kai_strlcpy(n[2].team, "2DC432GLL2", sizeof n[2].team);
    n[2].cs_valid = 1; n[2].is_agent = 1;
    int direct = kai_sw_chain_direct(n, 3);
    kai_sw_subject s;
    kai_sw_decision d;
    memset(&s, 0, sizeof s); memset(&d, 0, sizeof d);
    s.attribution = KAI_ATTR_AGENT; s.process = "git"; s.agent = "codex"; s.exe = n[0].exe;
    s.chain_agent = kai_sw_chain_agent(n, 3); s.chain_direct = direct; s.file_key_material = -1;
    int v = kai_sw_decide(&s, "/Users/u", "/Users/u/.codex/plugins/.marketplace-plugin-source-staging/a/b", KAI_SW_OP_WRITE, 0, &d);
    return direct == direct_expected && (v == KAI_SW_ALLOW) == direct_expected;
}

static void upkeep(void) {
    printf("Codex's own upkeep\n");
    CHECK(staging("/opt/homebrew/bin/git", 1), "git Codex starts writes a plugin to its staging folder");
    CHECK(staging("/bin/zsh", 0), "git in a command the AI runs doesn't");
}

static void copies(void) {
    char a[65], b[65], c[65];
    printf("exact copies\n");
#ifdef __APPLE__
    int files = 0;
    char cmd[3 * PATH_MAX];
    snprintf(cmd, sizeof cmd, "cd '%s' && mkdir -p bin lib && printf 'int f(void){return 1;}' > f.c && printf 'int f(void);int main(void){return f();}' > m.c"
             " && cc -dynamiclib -install_name @rpath/libf.dylib -o lib/libf.dylib f.c && cc -o bin/tool m.c -Llib -lf -Wl,-rpath,@executable_path/../lib", base);
    CHECK(system(cmd) == 0, "build a tool with its own library");
    const char *exe = at("bin/tool");
    CHECK(kai_tool_fingerprint(exe, 0, 0, 0, a, &files) && files == 2 && strlen(a) == 64, "the program and its library count");
    CHECK(kai_tool_fingerprint(exe, 0, 0, 0, b, NULL) && !strcmp(a, b), "the same copy: the same fingerprint");
    struct timespec ts;
    usleep(20000);
    clock_gettime(CLOCK_REALTIME, &ts);
    long long started = ts.tv_sec * 1000000000LL + ts.tv_nsec;
    CHECK(kai_tool_fingerprint(exe, started, 0, 0, b, NULL) && !strcmp(a, b), "unchanged since it started: counts");
    usleep(20000);
    snprintf(cmd, sizeof cmd, "cd '%s' && mv lib/libf.dylib x && mv x lib/libf.dylib", base);
    CHECK(system(cmd) == 0 && !kai_tool_fingerprint(exe, started, 0, 0, b, NULL), "a library swapped away and back: doesn't count");
    snprintf(cmd, sizeof cmd, "cd '%s' && printf 'int f(void){return 2;}' > f.c && cc -dynamiclib -install_name @rpath/libf.dylib -o lib/libf.dylib f.c", base);
    CHECK(system(cmd) == 0 && kai_tool_fingerprint(exe, 0, 0, 0, c, NULL) && strcmp(a, c), "another library: another fingerprint");
    snprintf(cmd, sizeof cmd, "rm '%s/lib/libf.dylib'", base);
    CHECK(system(cmd) == 0 && !kai_tool_fingerprint(exe, 0, 0, 0, c, NULL), "a missing library: no fingerprint");
#else
    SKIP("a program and its library: 7 checks", "they build a Mac program");
#endif
    put(at("script"), "#!/bin/sh\necho hi\n");
    CHECK(!kai_tool_fingerprint(at("script"), 0, 0, 0, c, NULL), "a script: no fingerprint");
    CHECK(kai_env_injects("DYLD_INSERT_LIBRARIES") && !kai_env_injects("PATH"), "a variable that puts code into a program");
    CHECK(kai_env_injects_value("PYTHONPATH", "/tmp/x") && kai_env_injects_value("NODE_OPTIONS", "--require /tmp/x.js") &&
          !kai_env_injects_value("NODE_OPTIONS", "--max-old-space-size=4096") && !kai_env_injects_value("PYTHONPATH", ""),
          "...also into a script, only when it names code");
    CHECK(kai_tool_day_id("npm", "/bin/sh", at("script"), a) && kai_tool_day_id("npm", "/bin/sh", at("script"), b) && !strcmp(a, b), "a script-run tool, the same day");
    put(at("script"), "#!/bin/sh\necho changed\n");
    CHECK(kai_tool_day_id("npm", "/bin/sh", at("script"), b) && strcmp(a, b), "...changed: asked again");
}

static void save(const char *dir, const char *name, char *json) {
    char p[900];
    mkdir(at(dir), 0700);
    snprintf(p, sizeof p, "%s/%s/%s", base, dir, name);
    if (json) put(p, json);
    free(json);
}

static void approvals(void) {
    char fp[65], fp2[65], id[100], err[256] = "";
    memset(fp, 'a', 64); fp[64] = 0;
    memset(fp2, 'b', 64); fp2[64] = 0;
    long long now = time(NULL);
    printf("approvals\n");
    mkdir(at("grants"), 0700);
    snprintf(id, sizeof id, "%s%s", KAI_TOOL_IDENTITY, fp);
    save("rules", "a.json", kai_rule_build_json_until("a", KAI_RULE_ALLOW, id, "gh", "/opt/homebrew/bin/gh", KAI_OP_TOOL, now, 0, 1, KEY, 32));
    snprintf(id, sizeof id, "%s%s", KAI_TOOL_IDENTITY, fp2);
    save("rules", "b.json", kai_rule_build_json_until("b", KAI_RULE_ALLOW, id, "gh", "/opt/homebrew/bin/gh", KAI_OP_TOOL, now, 0, 1, OTHER, 32));
    char proj[700];
    snprintf(proj, sizeof proj, "%s/proj", base);
    char blob[41], blob2[41], ids[128];
    kai_git_blob_id("hello\n", 6, blob);
    CHECK(!strcmp(blob, "ce013625030ba8dba906f756967f9e9ca394464a"), "Git's own id for a file");
    kai_git_blob_id("other\n", 6, blob2);
    snprintf(ids, sizeof ids, "%s\n", blob2);
    save("project-keys", "a.keys", kai_project_keys_build(proj, ids, KEY, 32));
    snprintf(ids, sizeof ids, "%s/proj3", base);
    { char i2[64]; snprintf(i2, sizeof i2, "%s\n", blob2); save("project-keys", "b.keys", kai_project_keys_build(ids, i2, OTHER, 32)); }
    snprintf(ids, sizeof ids, "%s\n", blob);
    save("public-keys", "p.keys", kai_public_keys_build(ids, KEY, 32));
    snprintf(ids, sizeof ids, "%s\n", blob2);
    save("public-keys", "forged.keys", kai_public_keys_build(ids, OTHER, 32));
    save("grants", "g1.json", kai_grant_build_json3("g1", now, now + 3600, 0, 0, "claude", 1, KAI_TOOL_RESOURCE "aws", KAI_OP_TOOL, 0,
                                                    "console-user", "S2", "", 0, 1, 1, KEY, 32));
    save("grants", "g2.json", kai_grant_build_json3("g2", now, now + 3600, 0, 0, "claude", 1, KAI_TOOL_RESOURCE "npm", KAI_OP_TOOL, 0,
                                                    "console-user", "S2", "", 0, 1, 1, OTHER, 32));
    snprintf(id, sizeof id, "%s%s", KAI_TOOL_IDENTITY, fp);
    save("rules", "sp.json", kai_rule_build_json_until("sp", KAI_RULE_ALLOW, id, "vault", "/Users/u/My Tools/vault", KAI_OP_TOOL, now, 0, 1, KEY, 32));
    snprintf(id, sizeof id, "%s%s", KAI_TOOL_DAY_IDENTITY, fp);
    save("rules", "d1.json", kai_rule_build_json_until("d1", KAI_RULE_ALLOW, id, "aws", "/usr/local/bin/aws", KAI_OP_TOOL, now, now + 2, 1, KEY, 32));
    kai_approval_store *s = kai_approval_store_open_ro(NULL, at("grants"), KEY, 32, 0);
    CHECK(s != NULL, "open the store");
    if (!s) { printf("  %s\n", err); return; }
    CHECK(kai_approval_store_tool_copy(s, "gh", fp), "the approved copy");
    CHECK(!kai_approval_store_tool_copy(s, "aws", fp), "...isn't another tool");
    CHECK(!kai_approval_store_tool_copy(s, "gh", fp2), "an approval signed with another key: refused");
    CHECK(!kai_approval_store_tool_session(s, "aws", "S1"), "no approval for this session");
    CHECK(kai_approval_store_tool_session(s, "aws", "S2"), "aws allowed for one session");
    CHECK(!kai_approval_store_tool_session(s, "gcloud", "S2") && !kai_approval_store_tool_session(s, "npm", "S2"),
          "...no other tool, and not with another key's signature");
    CHECK(kai_approval_store_tool_copy(s, "vault", fp), "a folder with a space in its name");
    CHECK(kai_approval_store_key_open(s, at("elsewhere/x"), blob) == 1, "a key anyone can download: open");
    CHECK(!kai_approval_store_key_open(s, at("elsewhere/x"), blob2), "a list signed with another key: refused");
    CHECK(kai_approval_store_key_open(s, at("proj/certs/x"), blob2) == 2, "a test key the owner opened: open");
    char blob3[41];
    kai_git_blob_id("changed\n", 8, blob3);
    CHECK(!kai_approval_store_key_open(s, at("proj/certs/x"), blob3), "...a changed key isn't");
    CHECK(!kai_approval_store_key_open(s, at("proj3/x"), blob2), "...nor a list signed with another key");
    CHECK(!kai_approval_store_key_open(s, at("proj2/x"), blob2), "...the folder next to it isn't");
    CHECK(kai_approval_store_tool_day(s, "aws", fp) && !kai_approval_store_tool_day(s, "gcloud", fp) && !kai_approval_store_tool_day(s, "aws", fp2),
          "allowed for a day: this tool, as it is");
    sleep(2);
    CHECK(!kai_approval_store_tool_day(s, "aws", fp), "...and it ends");
    kai_approval_store_close(s);
}

static void projects(void) {
    char out[900], h[700];
    printf("projects and settings\n");
    mkdir(at("home"), 0755); mkdir(at("home/w"), 0755); mkdir(at("home/w/.git"), 0755); mkdir(at("home/w/certs"), 0755);
    mkdir(at("home/.git"), 0755);
    snprintf(h, sizeof h, "%s/home", base);
    CHECK(kai_project_root(h, at("home/w/certs/x"), out, sizeof out) && !strcmp(out, at("home/w")), "the project of a file");
    CHECK(!kai_project_root(h, at("home/x/y"), out, sizeof out), "the home folder is never a project");
    mkdir(at("home/Downloads"), 0755); mkdir(at("home/Downloads/lib-1.0"), 0755); mkdir(at("home/Downloads/lib-1.0/test"), 0755);
    put(at("home/Downloads/lib-1.0/configure"), "x"); put(at("home/Downloads/lib-1.0/test/Makefile"), "x"); put(at("home/Downloads/Makefile"), "x");
    rmdir(at("home/.git"));
    CHECK(kai_project_root(h, at("home/Downloads/lib-1.0/test/x"), out, sizeof out) && !strcmp(out, at("home/Downloads/lib-1.0")),
          "a downloaded archive without Git is one project");
    CHECK(!kai_project_root(h, at("home/Downloads/x"), out, sizeof out), "...Downloads itself isn't");
    mkdir(at("home/.conf"), 0755); put(at("home/.conf/Makefile"), "x");
    CHECK(!kai_project_root(h, at("home/.conf/x"), out, sizeof out), "...nor a hidden folder in the home folder");
    CHECK(kai_mcp_agent_settings("/Users/u", "/Users/u/.claude.json") == 1 &&
          kai_mcp_agent_settings("/Users/u", "/Users/u/p/.mcp.json") == 2, "an agent's MCP settings");
    CHECK(!kai_mcp_agent_settings("/Users/u", "/Users/u/.config/my-server/mcp.json"), "an MCP server's own settings: its own");
}

#include "v201_text.h"
#include <signal.h>
#include "v201_agents.h"
#include "v201_mcp.h"

int main(int argc, char **argv) {
    const char *me = strrchr(argv[0], '/');
    if (argc > 1 && !strcmp(me ? me + 1 : argv[0], "llama-server")) { sleep(20); return 0; }   /* model_server() */
    char d[] = "/tmp/kai-v201-XXXXXX";
    if (!mkdtemp(d) || !realpath(d, base)) return 1;
    setenv("HOME", base, 1);
    setenv("KAI_HOME", at("kai"), 1);
    mkdir(at("kai"), 0700);
    mcp_keys(); mcp_server_env(); model_server(argv[0]);
    tools(); key_question(); only_the_owner(); upkeep(); copies(); approvals(); projects(); text_or_open();
    agents_by_path();
    own_folders();
    codex_trust(); temp_keys();
    char rm[700];
    snprintf(rm, sizeof rm, "rm -rf '%s'", base);
    if (system(rm) != 0) printf("  note: couldn't remove %s\n", base);
    printf("%d checks, %d failures, %d skipped\n", checks, failures, skipped);
    return failures ? 1 : 0;
}
