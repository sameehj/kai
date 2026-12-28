/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
/*
 * kai-mask: runs one shell command for Claude Code (CLAUDE_CODE_SHELL_PREFIX,
 * through kai-shell) and hides the project's .env values in what comes back.
 *
 *   kai-mask "<command>"   =  /bin/bash -c "<command>", output filtered
 *
 * Never changes stdin, the working directory, the environment, signals or
 * the exit code. Complete lines go out at once, a partial line after about
 * 100 ms, holding back only a tail that could start a known value. Returns
 * when the shell returns; if something the command started in the background
 * still holds the output open, a small copy of this process keeps filtering
 * until it closes. While Kai is paused or off, everything passes through.
 * Any failure to set up masking runs the command unfiltered: a broken Kai
 * must never break the user's shell. Values live only in this process.
 */
#include "kai.h"
#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static pid_t child = -1;

static void run_bash(const char *cmd) {
    if (cmd) execl("/bin/bash", "bash", "-c", cmd, (char *)NULL);
    else execl("/bin/bash", "bash", (char *)NULL);
    _exit(127);
}

static void forward(int sig) {
    if (child > 0) kill(child, sig);
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

typedef struct {
    int in, out;        /* pipe read end, our real fd (1 or 2) */
    char *b;
    size_t n, cap;
    double partial_since;
    int open;
} stream;

static int write_all(int fd, const char *p, size_t n) {
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static void emit(kai_mask *m, stream *s, size_t upto) {
    if (!upto) return;
    size_t on = 0;
    char *o = kai_mask_apply(m, s->b, upto, &on);
    if (o) { write_all(s->out, o, on); free(o); }
    else write_all(s->out, s->b, upto);   /* out of memory: never lose output */
    memset(s->b, 0, upto);
    memmove(s->b, s->b + upto, s->n - upto);
    s->n -= upto;
}

/* Send what's safe: complete lines now; a partial line after ~100 ms (minus
 * a tail that could still become a value); everything at EOF. */
static void flush(kai_mask *m, stream *s, int eof) {
    if (!s->n) return;
    if (eof) { emit(m, s, s->n); s->partial_since = 0; return; }
    char *nl = NULL;
    for (size_t i = s->n; i > 0; i--) if (s->b[i - 1] == '\n') { nl = s->b + i; break; }
    if (nl) emit(m, s, (size_t)(nl - s->b));
    if (!s->n) { s->partial_since = 0; return; }
    if (!s->partial_since) s->partial_since = now_ms();
    if (now_ms() - s->partial_since >= 100.0 || s->n > (1u << 20)) {
        size_t k = kai_mask_flushable(m, s->b, s->n);
        if (s->n > (1u << 20) && k == 0) k = s->n;   /* never hold more than 1 MB */
        emit(m, s, k);
        s->partial_since = s->n ? now_ms() : 0;
    }
}

static int pump(kai_mask *m, stream *st, int nst, int timeout_ms) {
    struct pollfd pf[2];
    int map[2], np = 0;
    for (int i = 0; i < nst; i++)
        if (st[i].open) { pf[np].fd = st[i].in; pf[np].events = POLLIN; map[np++] = i; }
    if (!np) return 0;
    int r = poll(pf, (nfds_t)np, timeout_ms);
    if (r < 0 && errno != EINTR) return -1;
    for (int k = 0; r > 0 && k < np; k++) {
        if (!(pf[k].revents & (POLLIN | POLLHUP | POLLERR))) continue;
        stream *s = &st[map[k]];
        if (s->n + 65536 + 1 > s->cap) {
            size_t nc = s->cap ? s->cap * 2 : 131072;
            while (s->n + 65536 + 1 > nc) nc *= 2;
            char *nb = realloc(s->b, nc);
            if (!nb) { s->open = 0; continue; }
            s->b = nb;
            s->cap = nc;
        }
        ssize_t got = read(s->in, s->b + s->n, 65536);
        if (got > 0) s->n += (size_t)got;
        else if (got == 0 || (errno != EINTR && errno != EAGAIN)) { s->open = 0; flush(m, s, 1); close(s->in); }
    }
    for (int i = 0; i < nst; i++) if (st[i].open) flush(m, &st[i], 0);
    int any = 0;
    for (int i = 0; i < nst; i++) any |= st[i].open;
    return any;
}

/* Paused or Off: the command runs as is. kai-mask runs in the agent's tree,
 * so it reads Kai's state only from the storage extension's verified
 * heartbeat, never Kai's home (pause markers, Off marker, approval key). No
 * verified heartbeat: mask (the safe side). */
static int passthrough(void) {
    int st = kai_state_observed();
    return st == KAI_STATE_PAUSED || st == KAI_STATE_OFF;
}

/* kai-mask --view <file>: the masked view of a .env (the hooks show it to the
 * agent instead of the file). Only kai-mask reads .env for an agent's tree:
 * the storage extension lets a verified kai-mask (and what it runs) read it. */
static int view_mode(const char *path) {
    int env = path && kai_mask_is_env_file(path);
    if (!env && !(path && kai_mcp_settings_file(path))) return 2;
    char *v = env ? kai_mask_view_env(path) : kai_mask_view_mcp(path);
    if (!v) return 1;
    int rc = write_all(1, v, strlen(v)) == 0 ? 0 : 1;
    free(v);
    return rc;
}

/* kai-mask --filter: stdin -> stdout with this folder's values hidden (the
 * hooks' PostToolUse for MCP results). */
static int filter_mode(void) {
    kai_mask *m = kai_mask_new();
    if (!m) return 1;
    char cwd[1024];
    if (getcwd(cwd, sizeof cwd)) kai_mask_discover(m, cwd);
    kai_mask_add_environ(m, environ);
    size_t cap = 1 << 16, n = 0;
    char *b = malloc(cap);
    ssize_t r;
    while (b && (r = read(0, b + n, cap - n)) > 0) {
        n += (size_t)r;
        if (n == cap) { char *nb = realloc(b, cap * 2); if (!nb) break; b = nb; cap *= 2; }
    }
    if (!b) { kai_mask_free(m); return 1; }
    size_t on = 0;
    char *o = kai_mask_apply(m, b, n, &on);
    int rc = o && write_all(1, o, on) == 0 ? 0 : 1;
    if (o) { memset(o, 0, on); free(o); }
    memset(b, 0, cap);
    free(b);
    kai_mask_free(m);
    return rc;
}

/* preview.3: kai env add's file work, here because only the verified kai-mask
 * may open a .env under an agent. The storage extension lets this one run
 * write exactly <path> (and its own temp file). Adds a name or changes a value
 * that isn't hidden; never replaces a hidden value; never prints a value. */
static int env_add_mode(const char *path, const char *assign) {
    const char *eq = assign ? strchr(assign, '=') : NULL;
    if (!path || path[0] != '/' || !kai_mask_is_env_file(path) || !eq || eq == assign) {
        fprintf(stderr, "kai env add: usage: kai env add NAME=value\n");
        return 2;
    }
    char name[128];
    snprintf(name, sizeof name, "%.*s", (int)(eq - assign), assign);
    char msg[256];
    int rc = kai_env_add(path, name, eq + 1, msg, sizeof msg);
    if (rc == 0) printf("Kai %s in %s.\n", msg, path);
    else fprintf(stderr, "kai env add: %s\n", msg);
    return rc == 0 ? 0 : rc == 1 ? 3 : 1;
}

/* preview.3 (show what Kai did): after a command that hid something, one
 * record: the project folder's name, the variable names and the count, never
 * a value, length, hash or the command. Written by the signed kai CLI (the
 * same way the hooks record), started detached so the command never waits,
 * and a failure changes nothing for the command. */
static char g_names[512];
static int g_hidden;
static void note_hits(const kai_mask *m) {
    if (!m) return;
    g_hidden += kai_mask_hits(m);
    kai_mask_hit_names(m, g_names, sizeof g_names);
    kai_mask_hit_formats(m, g_names, sizeof g_names);
}
static const char *kai_bin(void) {
    const char *t = KAI_ENV_OVERRIDES ? getenv("KAI_BIN") : NULL;
    return t && *t == '/' ? t : "/Library/Application Support/Kai/bin/kai";
}
static void record_hidden(void) {
    if (g_hidden <= 0 || !g_names[0]) return;
    char cwd[1024] = "";
    if (!getcwd(cwd, sizeof cwd)) return;
    const char *proj = strrchr(cwd, '/');
    proj = proj && proj[1] ? proj + 1 : cwd;
    char count[16];
    snprintf(count, sizeof count, "%d", g_hidden);
    fflush(NULL);
    pid_t c = fork();
    if (c == 0) {
        setsid();
        if (fork() == 0) {
            int dn = open("/dev/null", O_RDWR);
            if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
            execl(kai_bin(), "kai", "mask-record", proj, count, g_names, (char *)NULL);
        }
        _exit(0);
    }
    if (c > 0) { int st; while (waitpid(c, &st, 0) < 0 && errno == EINTR) {} }
}

/* preview.4: `kai run` tells the agent, once per distinct stop, what Kai
 * stopped in this command: one line on stderr from the signed kai CLI. Asked
 * only when the command failed or Kai's log changed while it ran. */
static void say_stops(time_t started, int failed) {
    struct stat st;
    if (!failed && !(stat(kai_audit_path(), &st) == 0 && st.st_mtime >= started)) return;
    fflush(NULL);
    pid_t c = fork();
    if (c == 0) {
        int dn = open("/dev/null", O_RDONLY);
        if (dn >= 0) { dup2(dn, 0); if (dn > 2) close(dn); }
        dup2(2, 1);
        char since[32];
        snprintf(since, sizeof since, "%lld", (long long)started);
        execl(kai_bin(), "kai", "stop-note", since, (char *)NULL);
        _exit(0);
    }
    if (c > 0) { int s; while (waitpid(c, &s, 0) < 0 && errno == EINTR) {} }
}

int main(int argc, char **argv) {
    if (argc > 2 && !strcmp(argv[1], "--view")) return view_mode(argv[2]);
    if (argc > 3 && !strcmp(argv[1], "--env-add")) return env_add_mode(argv[2], argv[3]);
    if (argc > 1 && !strcmp(argv[1], "--filter")) return filter_mode();
    int run_mode = argc > 2 && !strcmp(argv[1], "--run");
    const char *cmd = run_mode ? argv[2] : argc > 1 ? argv[1] : NULL;
    time_t started = time(NULL);
    if (!cmd || passthrough()) run_bash(cmd);
    if (getenv("KAI_MASK_SELFTEST_FAIL")) run_bash(cmd);   /* tests: the unfiltered path */

    kai_mask *m = kai_mask_new();
    if (!m) run_bash(cmd);
    char cwd[1024];
    if (getcwd(cwd, sizeof cwd)) kai_mask_discover(m, cwd);
    kai_mask_add_environ(m, environ);

    int po[2], pe[2];
    if (pipe(po) != 0) run_bash(cmd);
    if (pipe(pe) != 0) { close(po[0]); close(po[1]); run_bash(cmd); }
    fflush(NULL);
    child = fork();
    if (child < 0) run_bash(cmd);
    if (child == 0) {
        dup2(po[1], 1);
        dup2(pe[1], 2);
        close(po[0]); close(po[1]); close(pe[0]); close(pe[1]);
        kai_mask_free(m);   /* the shell never holds the values Kai loaded */
        run_bash(cmd);
    }
    close(po[1]);
    close(pe[1]);
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = forward;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGQUIT, &sa, NULL);

    stream st[2] = {{po[0], 1, NULL, 0, 0, 0, 1}, {pe[0], 2, NULL, 0, 0, 0, 1}};
    int status = 0, exited = 0;
    double last_check = now_ms();
    while (!exited) {
        pump(m, st, 2, 50);
        pid_t w = waitpid(child, &status, WNOHANG);
        if (w == child) exited = 1;
        if (now_ms() - last_check > 1000.0) {   /* a .env changed during the command: reload */
            last_check = now_ms();
            if (kai_mask_changed(m)) {
                kai_mask *n2 = kai_mask_new();
                if (n2) {
                    if (getcwd(cwd, sizeof cwd)) kai_mask_discover(n2, cwd);
                    kai_mask_add_environ(n2, environ);
                    note_hits(m);
                    kai_mask_free(m);
                    m = n2;
                }
            }
        }
    }
    /* the shell is done: drain briefly */
    double until = now_ms() + 40.0;
    while ((st[0].open || st[1].open) && now_ms() < until) pump(m, st, 2, 10);
    if (st[0].open || st[1].open) {
        /* Something it started in the background still writes: a small copy
         * keeps filtering until the pipes close; we return now. */
        fflush(NULL);
        pid_t c = fork();
        if (c == 0) {
            setsid();
            while (pump(m, st, 2, 200) > 0) {}
            note_hits(m);
            record_hidden();
            kai_mask_free(m);
            _exit(0);
        }
        if (c > 0) {
            if (st[0].open) close(st[0].in);
            if (st[1].open) close(st[1].in);
        } else {
            while (pump(m, st, 2, 200) > 0) {}   /* couldn't fork: copy here */
        }
    }
    for (int i = 0; i < 2; i++) if (st[i].b) { memset(st[i].b, 0, st[i].cap); free(st[i].b); }
    /* the background copy (if any) records what it hides later; this one now */
    if (!st[0].open && !st[1].open) { note_hits(m); record_hidden(); }
    kai_mask_free(m);
    if (run_mode) say_stops(started, !WIFEXITED(status) || WEXITSTATUS(status) != 0);
    if (WIFSIGNALED(status)) {
        signal(WTERMSIG(status), SIG_DFL);
        kill(getpid(), WTERMSIG(status));
        return 128 + WTERMSIG(status);
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
