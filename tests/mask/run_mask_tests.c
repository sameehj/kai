/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
/* 2.0 ".env: use, not see": the masking engine, the masked view, kai env
 * add and the storage rule. Fake values only. Never prints a value. */
#include "kai.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fails = 0, checks = 0;
#define CHECK(c, msg) do { checks++; if (c) printf("  ok   %s\n", msg); else { fails++; printf("  FAIL %s\n", msg); } } while (0)

static void put(const char *path, const char *text) {
    FILE *f = fopen(path, "wb");
    if (f) { fputs(text, f); fclose(f); }
}
static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    static char b[1 << 16];
    size_t n = fread(b, 1, sizeof b - 1, f);
    fclose(f);
    b[n] = '\0';
    return b;
}
static int has(const char *hay, const char *needle) { return hay && strstr(hay, needle) != NULL; }
static char *masked(kai_mask *m, const char *in) {
    size_t on = 0;
    return kai_mask_apply(m, in, strlen(in), &on);
}

/* fake values, assembled so no file holds them as one literal */
#define FAKE1 "fake" "_stripe" "_value_9f8e7d6c5b4a"
#define FAKEPW "Fake" "Passw0rd" "Xyz123"

int main(void) {
    unsetenv("KAI_TEST_ENV_NAME");   /* the name checks use the real name; set below for the files */
    char dir[] = "/tmp/kai-maskXXXXXX";
    if (!mkdtemp(dir)) return 1;
    char sub[200], env[300], ex[300], deep[300], nm[300];
    snprintf(sub, sizeof sub, "%s/app", dir);
    mkdir(sub, 0700);
    snprintf(env, sizeof env, "%s/kai-test.env", dir);
    snprintf(ex, sizeof ex, "%s/kai-test.env.example", dir);
    snprintf(deep, sizeof deep, "%s/kai-test.env.local", sub);
    put(env, "# comment\n"
             "export DATABASE_URL=postgres://app:" FAKEPW "@db.internal:5432/app\n"
             "STRIPE_SECRET=" FAKE1 "\n"
             "DEBUG=true\nPORT=3000\nAPP_ENV=development\nAPI_HOST=http://localhost:8080\n"
             "SHORT=abc\n"
             "SAME_AS_EXAMPLE=public-sample-value-123\n"
             "QUOTED=\"fake quoted value with spaces 12345\" # trailing comment\n"
             "MULTI=\"line-one-of-a-fake-key-abcdefghij\\nline-two-of-a-fake-key-klmnopqrst\"\n");
    put(ex, "SAME_AS_EXAMPLE=public-sample-value-123\nSTRIPE_SECRET=\n");
    put(deep, "LOCAL_TOKEN=fake-local-token-abcdef123\n");
    snprintf(nm, sizeof nm, "%s/node_modules", dir);
    mkdir(nm, 0700);
    char nmenv[400];
    snprintf(nmenv, sizeof nmenv, "%s/kai-test.env", nm);
    put(nmenv, "IN_NODE_MODULES=should-not-be-loaded-123\n");

    printf("names and safe values\n");
    CHECK(kai_mask_is_env_file(".env") && kai_mask_is_env_file("/x/.env.local") && !kai_mask_is_env_file(".env.example") &&
          !kai_mask_is_env_file(".env.sample") && !kai_mask_is_env_file(".env.template") && !kai_mask_is_env_file(".envrc"),
          ".env and .env.* (not example, sample, template)");
    CHECK(kai_env_is_secret_name("OPENAI_API_KEY") && kai_env_is_secret_name("gh_token") && kai_env_is_secret_name("DB_PASSWORD") &&
          !kai_env_is_secret_name("PATH") && !kai_env_is_secret_name("HOME"), "secret-named environment variables");
    CHECK(kai_mask_safe_value("true") && kai_mask_safe_value("3000") && kai_mask_safe_value("development") &&
          kai_mask_safe_value("http://localhost:8080") && kai_mask_safe_value("127.0.0.1") && !kai_mask_safe_value(FAKE1) &&
          !kai_mask_safe_value("postgres://u:" FAKEPW "@localhost/x"), "plainly safe values");

    /* the files are named kai-test.env: the installed Kai blocks this agent
     * session from files named .env (test-only override, dev builds only) */
    setenv("KAI_TEST_ENV_NAME", "kai-test.env", 1);
    printf("discovery\n");
    kai_mask *m = kai_mask_new();
    int nf = kai_mask_discover(m, dir);
    CHECK(nf == 2, "cwd .env and app/.env.local loaded; node_modules and .env.example skipped");

    /* preview.4 (live, Dec 23): a big folder used up discovery's limit before
     * the project's own .env was read, so its values were shown. */
    {
        char big[600], p[800];
        snprintf(big, sizeof big, "%s/bigproj", dir);
        mkdir(big, 0700);
        snprintf(p, sizeof p, "%s/.git", big); mkdir(p, 0700);
        snprintf(p, sizeof p, "%s/kai-test.env", big);
        FILE *bf = fopen(p, "w");
        if (bf) { fputs("BIG_SECRET=fake-big-project-value-1\n", bf); fclose(bf); }
        snprintf(p, sizeof p, "%s/src", big); mkdir(p, 0700);
        for (int i = 0; i < 4200; i++) { snprintf(p, sizeof p, "%s/src/d%d", big, i); mkdir(p, 0700); }
        snprintf(p, sizeof p, "%s/src", big);
        kai_mask *bm = kai_mask_new();
        kai_mask_discover(bm, p);
        char *bo = masked(bm, "v fake-big-project-value-1");
        CHECK(!has(bo, "fake-big-project-value-1"), "the project's own .env is always found, however big the folder (LEAK, fails on preview.3)");
        free(bo);
        kai_mask_free(bm);
        for (int i = 0; i < 4200; i++) { snprintf(p, sizeof p, "%s/src/d%d", big, i); rmdir(p); }
        snprintf(p, sizeof p, "%s/src", big); rmdir(p);
        snprintf(p, sizeof p, "%s/kai-test.env", big); unlink(p);
        snprintf(p, sizeof p, "%s/.git", big); rmdir(p);
        rmdir(big);
    }

    printf("output filtering\n");
    char *o = masked(m, "value: " FAKE1 " end");
    CHECK(has(o, "<kai-hidden:STRIPE_SECRET>") && !has(o, FAKE1), "an exact value is hidden by name");
    free(o);
    o = masked(m, "{\"q\":\"fake quoted value with spaces 12345\"}");
    CHECK(has(o, "<kai-hidden:QUOTED>") && has(o, "{\"q\":\"") && has(o, "\"}"), "JSON stays valid around the placeholder");
    free(o);
    o = masked(m, "{\"m\":\"line-one-of-a-fake-key-abcdefghij\\nline-two-of-a-fake-key-klmnopqrst\"}");
    CHECK(!has(o, "line-one-of-a-fake-key") && !has(o, "line-two-of-a-fake-key"), "a multi-line value, JSON-escaped");
    free(o);
    o = masked(m, "line-two-of-a-fake-key-klmnopqrst\n");
    CHECK(has(o, "<kai-hidden:MULTI>"), "each long line of a multi-line value on its own");
    free(o);
    o = masked(m, "pw=" FAKEPW " url-encoded: fake%20quoted%20value%20with%20spaces%2012345");
    CHECK(has(o, "pw=<kai-hidden:DATABASE_URL>") && !has(o, FAKEPW) && !has(o, "fake%20quoted"), "a URL's password; a URL-encoded value");
    free(o);
    o = masked(m, "PORT=3000 DEBUG=true SHORT=abc public-sample-value-123 http://localhost:8080");
    CHECK(!has(o, "kai-hidden"), "safe values, short values and example values pass");
    free(o);
    o = masked(m, "tok " "gh" "p_" "abcdefghijklmnopqrstuvwxyz0123456789" " and " "sk-" "ant-" "api03-abcdefghijklmnopqrstuvwx");
    CHECK(has(o, "<kai-hidden:github_token>") && has(o, "<kai-hidden:anthropic_key>"), "high-confidence token formats");
    free(o);
    o = masked(m, "password = hunter2hunter2 api_key: notreallyasecret12");
    CHECK(!has(o, "kai-hidden"), "no generic guesses");
    free(o);
    o = masked(m, "fake-local-token-abcdef123");
    CHECK(has(o, "<kai-hidden:LOCAL_TOKEN>"), "a nested .env.local's value");
    free(o);
    o = masked(m, "should-not-be-loaded-123");
    CHECK(!has(o, "kai-hidden"), "node_modules/.env isn't a source");
    free(o);

    printf("streaming holdback\n");
    const char *part = "start fake_stri";
    CHECK(kai_mask_flushable(m, part, strlen(part)) == strlen("start "), "a tail that could start a value is held back");
    CHECK(kai_mask_flushable(m, "plain text", 10) == 10, "other text goes out");

    printf("environment variables\n");
    char *envp[] = {"MY_API_KEY=env-only-fake-key-12345", "PATH=/usr/bin:/bin", "SHORT_TOKEN=abc", NULL};
    kai_mask_add_environ(m, envp);
    o = masked(m, "env-only-fake-key-12345 /usr/bin:/bin");
    CHECK(has(o, "<kai-hidden:MY_API_KEY>") && has(o, "/usr/bin:/bin"), "secret-named env vars are hidden, others not");
    free(o);
    kai_mask_free(m);

    printf("the masked view\n");
    char *v = kai_mask_view_env(env);
    CHECK(v && has(v, "STRIPE_SECRET=<kai-hidden:STRIPE_SECRET>") && !has(v, FAKE1), "names shown, values hidden");
    CHECK(has(v, "DATABASE_URL=postgres://app:<kai-hidden:DATABASE_URL>@db.internal:5432/app") && !has(v, FAKEPW),
          "in a URL only the password");
    CHECK(has(v, "DEBUG=true") && has(v, "PORT=3000") && has(v, "API_HOST=http://localhost:8080") &&
          has(v, "SAME_AS_EXAMPLE=public-sample-value-123"), "safe and example values shown");
    CHECK(has(v, "SHORT=<kai-hidden:SHORT>"), "a short value that isn't plainly safe is hidden in the view");
    CHECK(has(v, "QUOTED=\"<kai-hidden:QUOTED>\" # trailing comment"), "quotes and comments kept");
    CHECK(has(v, "MULTI=\"<kai-hidden:MULTI>\"") && !has(v, "line-one-of"), "a multi-line value");
    CHECK(has(v, "# Values hidden by Kai. Programs you run get the real ones.\n"), "ends with Kai's note");
    free(v);

    printf("kai env add\n");
    char msg[200], before[4096];
    snprintf(before, sizeof before, "%s", slurp(env));
    CHECK(kai_env_add(env, "NEW_SETTING", "hello", msg, sizeof msg) == 0, "adds a new name");
    char *after = slurp(env);
    CHECK(after && !strncmp(after, before, strlen(before)) && has(after, "\nNEW_SETTING=hello\n"),
          "the rest of the file is kept byte for byte");
    CHECK(kai_env_add(env, "STRIPE_SECRET", "replaced", msg, sizeof msg) == 1 && has(slurp(env), FAKE1),
          "refuses to replace a hidden value");
    CHECK(kai_env_add(env, "PORT", "4000", msg, sizeof msg) == 0 && has(slurp(env), "PORT=4000\n") &&
          has(slurp(env), FAKE1), "changes a value that isn't hidden");
    CHECK(kai_env_add(env, "X", "<kai-hidden:STRIPE_SECRET>", msg, sizeof msg) == 1, "refuses a placeholder as a value");
    CHECK(!has(msg, FAKE1), "messages never hold a value");

    printf("storage rule: .env through kai-mask\n");
    CHECK(kai_is_mask_identity(KAI_MASK_SIGNING_ID, "KD446VDTM2", 1) && !kai_is_mask_identity(KAI_MASK_SIGNING_ID, "", 0) &&
          !kai_is_mask_identity(KAI_MASK_SIGNING_ID, "ABCDE12345", 1) && !kai_is_mask_identity("kai", "KD446VDTM2", 1),
          "kai-mask by signature only");
    kai_sw_subject s;
    kai_sw_decision d;
    const char *home = "/Users/kaitest";
    memset(&s, 0, sizeof s);
    s.attribution = KAI_ATTR_AGENT; s.process = "cat"; s.agent = "Claude Code"; s.exe = "/bin/cat"; s.file_key_material = -1;
    s.via_mask = 1;
    /* preview.2: only the files kai-mask itself opened, unchanged */
    kai_sw_decide(&s, home, "/Users/kaitest/proj/.env", KAI_SW_OP_READ, 0, &d);
    CHECK(d.verdict == KAI_SW_DENY && d.category == KAI_SW_DOTENV,
          "under kai-mask, a .env kai-mask didn't open (another project, new, changed) is blocked");
    CHECK(!has(d.text, "/Users/kaitest"), "...and the message names no path");
    s.mask_file_ok = 1;
    kai_sw_decide(&s, home, "/Users/kaitest/proj/.env", KAI_SW_OP_READ, 0, &d);
    CHECK(d.verdict == KAI_SW_ALLOW, "an agent's command under kai-mask reads a .env kai-mask opened, unchanged");
    s.mask_file_ok = 0;
    const char *tmpenv[] = {"/tmp/x/.env", "/private/tmp/x/.env.local", "/Users/kaitest/Library/Caches/p/.env",
                            "/Users/kaitest/proj/a/b/c/d/e/f/.ENV"};
    for (int i = 0; i < 4; i++) {
        kai_sw_decide(&s, home, tmpenv[i], KAI_SW_OP_READ, 0, &d);
        CHECK(d.verdict == KAI_SW_DENY, "under kai-mask: /tmp, cache and 6-deep .env files kai-mask didn't open are blocked");
    }
    kai_sw_decide(&s, home, "/tmp/x/.env.example", KAI_SW_OP_READ, 0, &d);
    CHECK(d.verdict == KAI_SW_ALLOW, "...a .env.example isn't a .env");
    s.mask_root = 1;
    kai_sw_decide(&s, home, "/tmp/x/.env", KAI_SW_OP_READ, 0, &d);
    CHECK(d.verdict == KAI_SW_ALLOW && !strcmp(d.reason, "kai-mask reads it"),
          "the verified kai-mask itself (run and --view) opens a .env, /tmp included");
    kai_sw_decide(&s, home, "/Users/kaitest/.ssh/id_ed25519", KAI_SW_OP_READ, 0, &d);
    CHECK(d.verdict == KAI_SW_DENY, "...and nothing else (SSH key)");
    s.mask_root = 0;
    s.via_mask = 0;
    kai_sw_decide(&s, home, "/tmp/x/.env", KAI_SW_OP_READ, 0, &d);
    CHECK(d.verdict == KAI_SW_ALLOW, "without kai-mask, /tmp keeps its old rule (not protected)");
    s.via_mask = 1; s.mask_file_ok = 1;
    /* preview.3: kai env add's one write (verified kai-mask --env-add, its file) */
    s.mask_root = 1; s.mask_env_write_ok = 1;
    kai_sw_decide(&s, home, "/Users/kaitest/proj/.env", KAI_SW_OP_WRITE, 0, &d);
    CHECK(d.verdict == KAI_SW_ALLOW && !strcmp(d.reason, "kai-mask adds a setting"), "kai-mask --env-add writes its one .env");
    kai_sw_decide(&s, home, "/Users/kaitest/proj/.env.kai-tmp.42", KAI_SW_OP_RENAME, 0, &d);
    CHECK(d.verdict == KAI_SW_ALLOW, "...and renames its temp file over it");
    s.mask_env_write_ok = 0;
    kai_sw_decide(&s, home, "/Users/kaitest/proj/.env", KAI_SW_OP_WRITE, 0, &d);
    CHECK(d.verdict == KAI_SW_DENY, "kai-mask without --env-add for that file can't write a .env");
    s.mask_root = 0;
#ifndef _WIN32   /* the Mac's Files extension asks this, with its own '/' paths */
    {
        char d1[] = "/tmp/kai-envadd-XXXXXX";
        if (mkdtemp(d1)) {
            char t[600], p2[700], real[PATH_MAX];
            snprintf(t, sizeof t, "%s/.env", d1);
            CHECK(realpath(d1, real) != NULL, "realpath of the test folder");
            snprintf(p2, sizeof p2, "%s/.env", real);
            CHECK(kai_mask_env_add_target(t, p2, 42), "the --env-add target, its folder resolved (/tmp -> /private/tmp)");
            snprintf(p2, sizeof p2, "%s/.env.kai-tmp.42", real);
            CHECK(kai_mask_env_add_target(t, p2, 42), "...and its own temp file");
            snprintf(p2, sizeof p2, "%s/.env.kai-tmp.43", real);
            CHECK(!kai_mask_env_add_target(t, p2, 42), "...not another process's temp file");
            snprintf(p2, sizeof p2, "%s/.env.local", real);
            CHECK(!kai_mask_env_add_target(t, p2, 42), "...not another .env in the folder");
            CHECK(!kai_mask_env_add_target("relative/.env", p2, 42), "...a relative target is refused");
            rmdir(d1);
        }
    }
#endif
    kai_sw_decide(&s, home, "/Users/kaitest/proj/.env", KAI_SW_OP_WRITE, 0, &d);
    CHECK(d.verdict == KAI_SW_DENY, "...but never writes it");
    kai_sw_decide(&s, home, "/Users/kaitest/.ssh/id_ed25519", KAI_SW_OP_READ, 0, &d);
    CHECK(d.verdict == KAI_SW_DENY, "...and the mark opens nothing else (SSH key)");
    s.via_mask = 0;
    kai_sw_decide(&s, home, "/Users/kaitest/proj/.env", KAI_SW_OP_READ, 0, &d);
    CHECK(d.verdict == KAI_SW_DENY, "without the wrapper (Codex, Cursor, an old session): blocked");
    s.attribution = KAI_ATTR_INDETERMINATE; s.agent = NULL; s.via_mask = 1;
    kai_sw_decide(&s, home, "/Users/kaitest/proj/.env", KAI_SW_OP_READ, 0, &d);
    CHECK(d.verdict == KAI_SW_DENY, "unattributed: blocked even with a mark");

    char cmd[300];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    (void)system(cmd);
    printf("%d checks, %d failures\n", checks, fails);
    return fails ? 1 : 0;
}
