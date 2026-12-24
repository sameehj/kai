/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
/* kai-mask, started with fork/exec (macOS, Linux). See maskrun.h. */
#include "kai.h"
#include "internal.h"
#include "maskrun.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define KAI_MASK_PATH "/usr/local/libexec/kai-mask"

const char *kai_maskrun_bin(void) {
    const char *t = KAI_ENV_OVERRIDES ? getenv("KAI_MASK_BIN") : NULL;
    return t && *t == '/' ? t : KAI_MASK_PATH;
}

int kai_maskrun_ready(void) { return access(kai_maskrun_bin(), X_OK) == 0; }
const char *kai_maskrun_tmp(void) { return "/tmp"; }

void kai_maskrun_exec(char *const argv[]) {
    fflush(NULL);
    execv(kai_maskrun_bin(), argv);
}

/* Run kai-mask --view <path> into a new 0700 folder under /tmp; the copy's
 * path in out. 0 ok. The hook never reads the .env itself. */
int kai_maskrun_copy(const char *path, char *out, size_t n) {
    char dir[] = "/tmp/kai-masked-XXXXXX";
    if (!mkdtemp(dir)) return -1;
    chmod(dir, 0700);
    snprintf(out, n, "%s/env-values-hidden-by-kai.txt", dir);
    int fd = -1;
    pid_t c = fork();
    if (c < 0) { rmdir(dir); return -1; }
    if (c == 0) {
        fd = open(out, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd < 0) _exit(1);
        dup2(fd, 1);
        close(fd);
        execl(kai_maskrun_bin(), "kai-mask", "--view", path, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    while (waitpid(c, &st, 0) < 0 && errno == EINTR) {}
    struct stat sb;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || stat(out, &sb) != 0 || sb.st_size == 0) {
        unlink(out);
        rmdir(dir);
        return -1;
    }
    return 0;
}

/* preview.3: the masked view of a .env (from the verified kai-mask), into out.
 * 0 ok. The hook never reads the .env itself. */
int kai_maskrun_view(const char *path, char *out, size_t n) {
    int pfd[2];
    if (n == 0 || pipe(pfd) != 0) return -1;
    out[0] = '\0';
    pid_t c = fork();
    if (c < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (c == 0) {
        dup2(pfd[1], 1); close(pfd[0]); close(pfd[1]);
        int dn = open("/dev/null", O_WRONLY); if (dn >= 0) { dup2(dn, 2); close(dn); }
        execl(kai_maskrun_bin(), "kai-mask", "--view", path, (char *)NULL);
        _exit(127);
    }
    close(pfd[1]);
    size_t got = 0;
    ssize_t r;
    char junk[512];
    while ((r = read(pfd[0], got + 1 < n ? out + got : junk, got + 1 < n ? n - 1 - got : sizeof junk)) > 0)
        if (got + 1 < n) got += (size_t)r;
    out[got] = '\0';
    close(pfd[0]);
    int st = 0;
    while (waitpid(c, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) && WEXITSTATUS(st) == 0 && got > 0 ? 0 : -1;
}

/* kai-mask --filter in cwd: in -> *out (caller wipes). 0 ok. */
int kai_maskrun_filter(const char *cwd, const char *in, size_t n, char **out, size_t *outn) {
    int pi[2], po[2];
    if (pipe(pi) != 0) return -1;
    if (pipe(po) != 0) { close(pi[0]); close(pi[1]); return -1; }
    char envname[300] = "";
    const char *t = KAI_ENV_OVERRIDES ? getenv("KAI_TEST_ENV_NAME") : NULL;
    if (t && *t && strlen(t) < 200) snprintf(envname, sizeof envname, "KAI_TEST_ENV_NAME=%s", t);
    char *envp[] = {envname[0] ? envname : NULL, NULL};
    fflush(NULL);
    pid_t c = fork();
    if (c < 0) { close(pi[0]); close(pi[1]); close(po[0]); close(po[1]); return -1; }
    if (c == 0) {
        dup2(pi[0], 0);
        dup2(po[1], 1);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 2); close(dn); }
        close(pi[0]); close(pi[1]); close(po[0]); close(po[1]);
        if (!cwd || chdir(cwd) != 0) _exit(126);
        execle(kai_maskrun_bin(), "kai-mask", "--filter", (char *)NULL, envp);
        _exit(127);
    }
    close(pi[0]);
    close(po[1]);
    void (*old)(int) = signal(SIGPIPE, SIG_IGN);
    /* kai-mask reads all of its input before it writes: no deadlock */
    size_t w = 0;
    while (w < n) {
        ssize_t k = write(pi[1], in + w, n - w);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        w += (size_t)k;
    }
    close(pi[1]);
    mbuf r = {NULL, 0, 0, 1, 0};
    char tmp[16384];
    for (;;) {
        ssize_t k = read(po[0], tmp, sizeof tmp);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        mb_put(&r, tmp, (size_t)k);
    }
    memset(tmp, 0, sizeof tmp);
    close(po[0]);
    int st = 0;
    while (waitpid(c, &st, 0) < 0 && errno == EINTR) {}
    signal(SIGPIPE, old);
    if (w != n || !r.ok || !WIFEXITED(st) || WEXITSTATUS(st) != 0) { wipe(r.b, r.cap); return -1; }
    if (!r.b) { r.b = strdup(""); r.cap = 1; if (!r.b) return -1; }
    *out = r.b;
    *outn = r.n;
    return 0;
}
