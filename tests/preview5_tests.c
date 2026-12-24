/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
/* preview.5: what a running extension may be called, which bundled build is
 * whose, and the faster check for opens (same answers as the full one). */
#include "kai.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fails;
#define CHECK(c, n) do { int ok_ = !!(c); printf(ok_ ? "  ok   %s\n" : "  FAIL %s\n", n); fails += !ok_; } while (0)

static void put(const char *p, const char *text) {
    char d[1400]; snprintf(d, sizeof d, "%s", p);
    for (char *c = d + 1; *c; c++)   /* mkdir -p, without a shell */
        if (*c == '/') { *c = '\0'; mkdir(d, 0700); *c = '/'; }
    FILE *f = fopen(p, "wb"); if (!f) { fails++; return; }
    fputs(text, f); fclose(f);
}

static void truth(void) {
    printf("what a running extension may be called\n");
    CHECK(kai_wall_truth_of(2, "52", 52, "connected", "protect", 0) == KAI_WALL_TRUE_OK, "the current build, protecting: On");
    CHECK(kai_wall_truth_of(2, "53", 52, "connected", "protect", 0) == KAI_WALL_TRUE_OK, "a newer build than Kai carries: On");
    CHECK(kai_wall_truth_of(2, "50", 52, "connected", "protect", 0) == KAI_WALL_TRUE_OLD, "an older build: never On");
    CHECK(kai_wall_truth_of(2, "", 52, "connected", "protect", 0) == KAI_WALL_TRUE_OLD &&
          kai_wall_truth_of(2, NULL, 34, NULL, NULL, 0) == KAI_WALL_TRUE_OLD, "a build too old to say its number: never On");
    CHECK(kai_wall_truth_of(2, "52", 52, "connected", "degraded", 0) == KAI_WALL_TRUE_OK &&
          kai_wall_truth_of(2, "52", 52, "connected", "stuck", 0) == KAI_WALL_TRUE_OK, "slow checks: still On, nothing is relaxed");
    CHECK(kai_wall_truth_of(2, "52", 52, "connected", "protect", 1) == KAI_WALL_TRUE_OK, "Kai's app closed: still On");
    CHECK(kai_wall_truth_of(2, "52", 52, "not_permitted", "protect", 0) == KAI_WALL_TRUE_NO_ACCESS, "no Full Disk Access");
    CHECK(kai_wall_truth_of(-1, "52", 52, "connected", "protect", 0) == KAI_WALL_TRUE_NONE, "no verified heartbeat");
    CHECK(kai_wall_truth_of(1, "34", 34, NULL, NULL, 0) == KAI_WALL_TRUE_OK, "Internet, current build (no valve)");
}

#ifdef __APPLE__
static void info(const char *app, const char *folder, const char *id, const char *build) {
    char p[1024], t[1024];
    snprintf(p, sizeof p, "%s/Contents/Library/SystemExtensions/%s.systemextension/Contents/Info.plist", app, folder);
    snprintf(t, sizeof t, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>%s</string>"
             "<key>CFBundleVersion</key><string>%s</string></dict></plist>", id, build);
    put(p, t);
}
static void bundled(const char *w) {
    printf("the bundled build, by the extension's identifier\n");
    char app[600]; snprintf(app, sizeof app, "%s/Kai.app", w);
    info(app, KAI_FILES_EXTENSION_ID, KAI_FILES_EXTENSION_ID, "52");
    CHECK(kai_bundled_extension_build(app, KAI_INTERNET_EXTENSION_ID) == 0, "only Files inside: Internet has no build, not the Files one");
    info(app, KAI_INTERNET_EXTENSION_ID, KAI_INTERNET_EXTENSION_ID, "34");
    CHECK(kai_bundled_extension_build(app, KAI_INTERNET_EXTENSION_ID) == 34, "both inside: Internet's own");
    CHECK(kai_bundled_extension_build(app, KAI_FILES_EXTENSION_ID) == 52, "both inside: Files' own");
    info(app, KAI_INTERNET_EXTENSION_ID, KAI_FILES_EXTENSION_ID, "52");
    CHECK(kai_bundled_extension_build(app, KAI_INTERNET_EXTENSION_ID) == 0, "a folder whose extension has another identifier doesn't count");
    CHECK(kai_bundled_extension_build("/nonexistent/Kai.app", KAI_FILES_EXTENSION_ID) == 0, "no app: unknown");
}
#endif

static void opens(const char *w) {
    printf("the faster check for opens gives the full check's answers\n");
    char pol[600], gr[600], f[8][700], a[256], b[256];
    snprintf(pol, sizeof pol, "%s/policy", w); snprintf(gr, sizeof gr, "%s/grants", w); mkdir(gr, 0700);
    snprintf(f[0], sizeof f[0], "%s/secretplace/one.txt", w); snprintf(f[1], sizeof f[1], "%s/later/two.txt", w);
    snprintf(f[2], sizeof f[2], "%s/plain/three.txt", w);     snprintf(f[3], sizeof f[3], "%s/secretplace", w);
    for (int i = 0; i < 3; i++) put(f[i], "x");
    char y[1500];
    snprintf(y, sizeof y, "protect %s/secretplace\n", w); put(pol, y);
    kai_approval_store *s = kai_approval_store_open(pol, gr, NULL, 0, 0);
    CHECK(s != NULL, "store opens"); if (!s) return;
    int same = 1, hits = 0;
    for (int round = 0; round < 3; round++)
        for (int i = 0; i < 4; i++) {
            int full = kai_approval_store_protected(s, f[i], NULL, a, sizeof a), fast = kai_approval_store_protected_open(s, f[i], b, sizeof b);
            same &= full == fast && !strcmp(a, b); hits += fast;
        }
    CHECK(same, "same answer and rule, first time and when remembered");
    CHECK(hits == 6, "the protected folder and its file are stopped every time");
    CHECK(!kai_approval_store_protected_open(s, f[1], b, sizeof b), "not protected yet, and remembered");
    snprintf(y, sizeof y, "protect %s/secretplace\nprotect %s/later\n", w, w); put(pol, y);
    kai_approval_store_reload(s, 1);
    CHECK(kai_approval_store_protected_open(s, f[1], b, sizeof b) == 1, "a new rule counts at once for a remembered path");
    CHECK(!kai_approval_store_protected_open(s, f[2], b, sizeof b), "the rest stays open");
    kai_approval_store_close(s);
}

int main(void) {
    char t[] = "/tmp/kai-preview5.XXXXXX", w[1024], real[PATH_MAX];
    if (!mkdtemp(t) || !realpath(t, real) || strlen(real) >= sizeof w) return 1;
    strcpy(w, real);
    char kh[1100]; snprintf(kh, sizeof kh, "%s/.kai", w);
    setenv("HOME", w, 1); setenv("KAI_HOME", kh, 1);   /* the policy and grants below are the test's own */
    truth();
#ifdef __APPLE__
    bundled(w);
#endif
    opens(w);
    char rm[1100]; snprintf(rm, sizeof rm, "rm -rf '%s'", w);
    if (system(rm) != 0) fails++;
    printf(fails ? "FAILED (%d)\n" : "all ok\n", fails);
    return fails != 0;
}
