/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
/*
 * kai-mask.exe: the Windows counterpart of kai_mask_main.c. It runs one
 * command and hides the project's .env values in what comes back.
 *
 *   --runv <program> [args]   the program itself, no shell in between
 *   --run "<command>"         shell syntax: Git Bash when started from it,
 *                             else Windows PowerShell
 *   --view <file>             the masked view of a .env
 *   --env-add <file> N=v      add a setting to a .env
 *   --filter                  stdin -> stdout, values hidden
 *
 * stdin, the working directory, the environment and the exit code are the
 * command's own. Complete lines go out at once, a partial line after about
 * 100 ms, holding back only a tail that could start a known value.
 *
 * Unlike macOS, a failure to set up masking does NOT run the command
 * unfiltered: here kai-mask only runs when somebody asked for it (`kai run`),
 * and no Files protection stands behind it.
 */
#include "kai.h"
#include "internal.h"
#include "platform.h"

#include <windows.h>

static wchar_t *wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    wchar_t *w = n > 0 ? malloc((size_t)n * sizeof *w) : NULL;
    if (w) MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}
static char *narrow(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    char *s = n > 0 ? malloc((size_t)n) : NULL;
    if (s) WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
    return s;
}

static int write_all(HANDLE h, const char *p, size_t n) {
    while (n) {
        DWORD w = 0;
        if (!WriteFile(h, p, n > 65536 ? 65536 : (DWORD)n, &w, NULL) || !w) return -1;
        p += w;
        n -= w;
    }
    return 0;
}

/* The project's values: .env files around the working folder, and secrets in
 * this process's environment. */
static kai_mask *load_mask(void) {
    kai_mask *m = kai_mask_new();
    if (!m) return NULL;
    char cwd[1024];
    if (getcwd(cwd, sizeof cwd)) { kai_plat_slashes(cwd); kai_mask_discover(m, cwd); }
    /* UTF-8, not the CRT's environ (the ANSI code page before main) */
    wchar_t *e = GetEnvironmentStringsW();
    for (wchar_t *w = e; w && *w; w += wcslen(w) + 1) {
        char *s = narrow(w);
        char *one[] = {s, NULL};
        if (s) { kai_mask_add_environ(m, one); SecureZeroMemory(s, strlen(s)); free(s); }
    }
    if (e) FreeEnvironmentStringsW(e);
    return m;
}

/* ------------------------------------------------------------ streaming */

typedef struct {
    HANDLE in, out;
    char *b;
    size_t n, cap;
    long long partial_since;
    int open;
} stream;

static void emit(kai_mask *m, stream *s, size_t upto) {
    if (!upto) return;
    size_t on = 0;
    char *o = kai_mask_apply(m, s->b, upto, &on);
    if (o) { write_all(s->out, o, on); SecureZeroMemory(o, on); free(o); }
    else { static const char E[] = "kai run: out of memory; some output is left out\n"; write_all(s->out, E, sizeof E - 1); }
    SecureZeroMemory(s->b, upto);
    memmove(s->b, s->b + upto, s->n - upto);
    s->n -= upto;
}

static void flush(kai_mask *m, stream *s, int eof) {
    if (!s->n) return;
    if (eof) { emit(m, s, s->n); s->partial_since = 0; return; }
    size_t nl = s->n;
    while (nl && s->b[nl - 1] != '\n') nl--;
    /* a line's end is no boundary for a value that spans lines, nor for UTF-16
     * ("\n\0"): hold back what could still become one */
    if (nl) emit(m, s, kai_mask_flushable(m, s->b, nl));
    if (!s->n) { s->partial_since = 0; return; }
    long long now = kai_plat_now_ms();
    if (!s->partial_since) s->partial_since = now;
    if (now - s->partial_since >= 100 || s->n > (1u << 20)) {
        size_t k = kai_mask_flushable(m, s->b, s->n);
        if (s->n > (4u << 20) && k == 0) k = s->n;
        emit(m, s, k);
        s->partial_since = s->n ? now : 0;
    }
}

/* Read what is there. Returns 1 when anything came. */
static int pump(kai_mask *m, stream *st, int nst) {
    int got = 0;
    for (int i = 0; i < nst; i++) {
        stream *s = &st[i];
        if (!s->open) continue;
        DWORD avail = 0, k = 0;
        if (!PeekNamedPipe(s->in, NULL, 0, NULL, &avail, NULL)) {   /* every writer closed it */
            s->open = 0;
            flush(m, s, 1);
            CloseHandle(s->in);
            continue;
        }
        if (avail) {
            if (avail > 65536) avail = 65536;
            if (s->n + avail > s->cap) {
                size_t nc = s->cap ? s->cap : 131072;
                while (s->n + avail > nc) nc *= 2;
                char *nb = malloc(nc);
                if (!nb) { flush(m, s, 1); continue; }
                if (s->b) { memcpy(nb, s->b, s->n); SecureZeroMemory(s->b, s->cap); free(s->b); }
                s->b = nb;
                s->cap = nc;
            }
            if (ReadFile(s->in, s->b + s->n, avail, &k, NULL) && k) { s->n += k; got = 1; }
        }
        flush(m, s, 0);
    }
    return got;
}

/* ------------------------------------------------------- what to start */

static int is_ext(const wchar_t *p, const wchar_t *ext) {
    size_t a = wcslen(p), b = wcslen(ext);
    return a > b && _wcsicmp(p + a - b, ext) == 0;
}

/* The program's file: as given when it names a folder, else from PATH. Never
 * the working folder by itself (a planted git.exe), unlike cmd.exe. */
static int find_program(const wchar_t *name, wchar_t *out, DWORD n) {
    static const wchar_t *const EXT[] = {L".exe", L".com", L".cmd", L".bat", L".ps1"};
    int dir = wcspbrk(name, L"\\/:") != NULL;
    wchar_t *path = NULL;
    if (!dir) {
        DWORD l = GetEnvironmentVariableW(L"PATH", NULL, 0);
        path = l ? malloc((size_t)l * sizeof *path) : NULL;
        if (!path || !GetEnvironmentVariableW(L"PATH", path, l)) { free(path); return 0; }
    }
    int has = 0;
    for (size_t i = 0; i < sizeof EXT / sizeof EXT[0]; i++) has |= is_ext(name, EXT[i]);
    int found = 0;
    for (size_t i = 0; i < (has ? 1 : sizeof EXT / sizeof EXT[0]) && !found; i++) {
        wchar_t t[PATH_MAX];
        if (swprintf_s(t, PATH_MAX, L"%s%s", name, has ? L"" : EXT[i]) < 0) break;
        if (dir) {
            DWORD a = GetFileAttributesW(t);
            found = a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY) && GetFullPathNameW(t, n, out, NULL);
        } else found = SearchPathW(path, t, NULL, n, out, NULL) > 0;
    }
    free(path);
    return found;
}

static void system_program(const wchar_t *rel, wchar_t *out, DWORD n) {
    wchar_t sys[MAX_PATH];
    if (!GetSystemDirectoryW(sys, MAX_PATH)) wcscpy_s(sys, MAX_PATH, L"C:\\Windows\\System32");
    swprintf_s(out, n, L"%s\\%s", sys, rel);
}

/* Git Bash's bash.exe, when this was started from it. Never the ones in the
 * Windows folder or WindowsApps: they start WSL, another system. */
static int git_bash(wchar_t *out, DWORD n) {
    if (!getenv("MSYSTEM")) return 0;
    if (!find_program(L"bash.exe", out, n)) return 0;
    wchar_t win[MAX_PATH];
    UINT l = GetWindowsDirectoryW(win, MAX_PATH);
    return !(l && _wcsnicmp(out, win, l) == 0) && !wcsstr(out, L"WindowsApps");
}

/* The program file (app) and its command line for the request. NULL: said why. */
static wchar_t *command_line(int argv_mode, char **argv, wchar_t *app, DWORD an) {
    char *cl = NULL;
    if (!argv_mode) {
        char *a8 = NULL;
        if (git_bash(app, an) && (a8 = narrow(app))) {
            char *av[] = {a8, "-c", argv[0], NULL};
            cl = kai_plat_quote_argv(av);
        } else {
            system_program(L"WindowsPowerShell\\v1.0\\powershell.exe", app, an);
            char *ps = NULL;
            /* the command's own exit code; a failed cmdlet is 1 */
            if (asprintf(&ps, "$global:LASTEXITCODE = 0\n& {\n%s\n$global:kaiOk = $?\n}\nif ($LASTEXITCODE) { exit $LASTEXITCODE }\n"
                              "if (-not $kaiOk) { exit 1 }", argv[0]) < 0) return NULL;
            char *av[] = {"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps, NULL};
            cl = kai_plat_quote_argv(av);
            free(ps);
        }
        free(a8);
    } else {
        wchar_t *w = wide(argv[0]);
        int ok = w && find_program(w, app, an);
        free(w);
        if (!ok) {
            fprintf(stderr, "kai run: %s: no such program. For a shell command, quote it as one: kai run '<command>'\n", argv[0]);
            return NULL;
        }
        char *a8 = narrow(app);
        if (!a8) return NULL;
        if (is_ext(app, L".cmd") || is_ext(app, L".bat")) {
            /* cmd.exe runs these (npm, yarn, tsc). It reads the line by its own
             * rules: everything quoted, and what quotes don't protect refused. */
            sb_t b;
            sb_init(&b);
            sb_adds(&b, "cmd.exe /d /s /v:off /c \"\"");
            sb_adds(&b, a8);
            sb_adds(&b, "\"");
            for (int i = 1; argv[i]; i++) {
                if (strpbrk(argv[i], "\"%\r\n")) {
                    fprintf(stderr, "kai run: %s is a batch file, and Windows can't pass it an argument with \", %% or a "
                                    "line break safely.\n", argv[0]);
                    free(sb_take(&b));
                    free(a8);
                    return NULL;
                }
                size_t l = strlen(argv[i]);
                sb_adds(&b, " \"");
                sb_adds(&b, argv[i]);
                while (l && argv[i][l - 1] == '\\') { sb_adds(&b, "\\"); l--; }   /* a\ before the closing quote */
                sb_adds(&b, "\"");
            }
            sb_adds(&b, "\"");
            cl = sb_take(&b);
            system_program(L"cmd.exe", app, an);
        } else if (is_ext(app, L".ps1")) {
            int n = 0;
            while (argv[n]) n++;
            char **av = calloc((size_t)n + 6, sizeof *av);
            if (!av) { free(a8); return NULL; }
            int k = 0;
            av[k++] = "powershell.exe"; av[k++] = "-NoProfile"; av[k++] = "-NonInteractive"; av[k++] = "-File"; av[k++] = a8;
            for (int i = 1; i < n; i++) av[k++] = argv[i];
            cl = kai_plat_quote_argv(av);
            free(av);
            system_program(L"WindowsPowerShell\\v1.0\\powershell.exe", app, an);
        } else cl = kai_plat_quote_argv(argv);
        free(a8);
    }
    wchar_t *w = cl ? wide(cl) : NULL;
    free(cl);
    return w;
}

/* ------------------------------------------------------- what Kai did */

/* kai.exe next to this program, waited for (it finds the agent by looking at
 * this process's parents). A failure changes nothing for the command. */
static void run_kai(char *const args[], HANDLE out) {
    char exe[PATH_MAX];
    if (kai_plat_exe_path(exe, sizeof exe) != 0) return;
    char *sl = strrchr(exe, '/');
    if (!sl || (size_t)(sl - exe) + 9 >= sizeof exe) return;
    strcpy_s(sl + 1, sizeof exe - (size_t)(sl + 1 - exe), "kai.exe");
    char *cl = kai_plat_quote_argv(args);
    wchar_t *wa = wide(exe), *wc = cl ? wide(cl) : NULL;
    free(cl);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = out;
    if (out) SetHandleInformation(out, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    if (wa && wc && CreateProcessW(wa, wc, NULL, NULL, out != NULL, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    free(wa);
    free(wc);
}

static char g_names[512];
static int g_hidden;
static void note_hits(const kai_mask *m) {
    g_hidden += kai_mask_hits(m);
    kai_mask_hit_names(m, g_names, sizeof g_names);
    kai_mask_hit_formats(m, g_names, sizeof g_names);
}

/* One record: the folder's name, the variables' names, how many. No value. */
static void record_hidden(void) {
    char cwd[1024], count[16];
    if (g_hidden <= 0 || !g_names[0] || !getcwd(cwd, sizeof cwd)) return;
    kai_plat_slashes(cwd);
    char *proj = strrchr(cwd, '/');
    proj = proj && proj[1] ? proj + 1 : "folder";
    snprintf(count, sizeof count, "%d", g_hidden);
    char *av[] = {"kai", "mask-record", proj, count, g_names, NULL};
    run_kai(av, NULL);
}

static void say_stops(time_t started, int failed) {
    struct stat st;
    if (!failed && !(stat(kai_audit_path(), &st) == 0 && st.st_mtime >= started)) return;
    char since[32];
    snprintf(since, sizeof since, "%lld", (long long)started);
    char *av[] = {"kai", "stop-note", since, NULL};
    run_kai(av, GetStdHandle(STD_ERROR_HANDLE));
}

/* --------------------------------------------------------------- modes */

static BOOL WINAPI ignore_ctrl(DWORD t) { return t == CTRL_C_EVENT || t == CTRL_BREAK_EVENT; }

static int run_mode(int argv_mode, char **argv) {
    time_t started = time(NULL);
    kai_mask *m = load_mask();
    if (!m) { fprintf(stderr, "kai run: can't set up hiding, so the command wasn't started\n"); return 126; }
    wchar_t app[PATH_MAX];
    wchar_t *cl = command_line(argv_mode, argv, app, PATH_MAX);
    if (!cl) { kai_mask_free(m); return 127; }
    HANDLE r[2], w[2];
    if (!CreatePipe(&r[0], &w[0], NULL, 1 << 20) || !CreatePipe(&r[1], &w[1], NULL, 1 << 20)) {
        fprintf(stderr, "kai run: can't set up hiding, so the command wasn't started\n");
        return 126;
    }
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    for (int i = 0; i < 2; i++) SetHandleInformation(w[i], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    if (in && in != INVALID_HANDLE_VALUE) SetHandleInformation(in, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    /* the command must not get this program's own output: it would skip the filter */
    SetHandleInformation(GetStdHandle(STD_OUTPUT_HANDLE), HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(GetStdHandle(STD_ERROR_HANDLE), HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in;
    si.hStdOutput = w[0];
    si.hStdError = w[1];
    SetConsoleCtrlHandler(ignore_ctrl, TRUE);
    /* ended by the agent (a time limit): the command and what it started end too */
    HANDLE job = CreateJobObjectW(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
    memset(&li, 0, sizeof li);
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (job) SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li);
    BOOL ok = CreateProcessW(app, cl, NULL, NULL, TRUE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    DWORD err = GetLastError();
    free(cl);
    CloseHandle(w[0]);
    CloseHandle(w[1]);
    if (!ok) {
        fprintf(stderr, "kai run: can't start the command (Windows error %lu)\n", err);
        kai_mask_free(m);
        return 126;
    }
    if (job) AssignProcessToJobObject(job, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    stream st[2] = {{r[0], GetStdHandle(STD_OUTPUT_HANDLE), NULL, 0, 0, 0, 1},
                    {r[1], GetStdHandle(STD_ERROR_HANDLE), NULL, 0, 0, 0, 1}};
    long long checked = kai_plat_now_ms(), done_at = 0;
    while (st[0].open || st[1].open) {
        int got = pump(m, st, 2);
        long long now = kai_plat_now_ms();
        if (!done_at && WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) done_at = now;
        /* The command ended but something it left running holds the output open:
         * its last words for 2 seconds, then return. */
        if (done_at && !got && now - done_at > 2000) break;
        if (now - checked > 1000) {   /* a .env changed during the command */
            checked = now;
            kai_mask *n2 = kai_mask_changed(m) ? load_mask() : NULL;
            if (n2) { note_hits(m); kai_mask_free(m); m = n2; }
        }
        if (!got) Sleep(5);
    }
    for (int i = 0; i < 2; i++) {
        if (st[i].open) { flush(m, &st[i], 1); CloseHandle(st[i].in); }
        if (st[i].b) { SecureZeroMemory(st[i].b, st[i].cap); free(st[i].b); }
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    if (job) {   /* finished normally: a server it started may stay */
        li.BasicLimitInformation.LimitFlags = 0;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li);
        CloseHandle(job);
    }
    note_hits(m);
    kai_mask_free(m);
    record_hidden();
    say_stops(started, code != 0);
    return (int)code;
}

static int view_mode(const char *path) {
    if (!kai_mask_is_env_file(path)) return 2;
    char *v = kai_mask_view_env(path);
    if (!v) { fprintf(stderr, "kai show: can't read %s\n", path); return 1; }
    int rc = write_all(GetStdHandle(STD_OUTPUT_HANDLE), v, strlen(v)) == 0 ? 0 : 1;
    free(v);
    return rc;
}

static int filter_mode(void) {
    kai_mask *m = load_mask();
    if (!m) return 1;
    size_t cap = 1 << 16, n = 0;
    char *b = malloc(cap);
    int ok = b != NULL;
    DWORD k = 0;
    while (ok && ReadFile(GetStdHandle(STD_INPUT_HANDLE), b + n, (DWORD)(cap - n > 65536 ? 65536 : cap - n), &k, NULL) && k) {
        n += k;
        if (n == cap) {
            char *nb = realloc(b, cap * 2);
            if (!nb) { ok = 0; break; }
            b = nb;
            cap *= 2;
        }
    }
    size_t on = 0;
    char *o = ok ? kai_mask_apply(m, b, n, &on) : NULL;
    int rc = o && write_all(GetStdHandle(STD_OUTPUT_HANDLE), o, on) == 0 ? 0 : 1;
    if (o) { SecureZeroMemory(o, on); free(o); }
    if (b) { SecureZeroMemory(b, cap); free(b); }
    kai_mask_free(m);
    return rc;
}

static int env_add_mode(const char *path, const char *assign) {
    const char *eq = strchr(assign, '=');
    if (!kai_plat_path_is_abs(path) || !kai_mask_is_env_file(path) || !eq || eq == assign) {
        fprintf(stderr, "kai env add: usage: kai env add NAME=value\n");
        return 2;
    }
    char name[128], msg[256];
    snprintf(name, sizeof name, "%.*s", (int)(eq - assign), assign);
    int rc = kai_env_add(path, name, eq + 1, msg, sizeof msg);
    if (rc == 0) printf("Kai %s in %s.\n", msg, path);
    else fprintf(stderr, "kai env add: %s\n", msg);
    return rc == 0 ? 0 : rc == 1 ? 3 : 1;
}

/* wmain: the arguments as UTF-8 whatever the console's code page */
int wmain(int argc, wchar_t **wargv) {
    kai_plat_init();
    char **argv = calloc((size_t)argc + 1, sizeof *argv);
    if (!argv) return 1;
    for (int i = 0; i < argc; i++) if (!(argv[i] = narrow(wargv[i]))) return 1;
    if (argc == 3 && !strcmp(argv[1], "--view")) return view_mode(argv[2]);
    if (argc == 4 && !strcmp(argv[1], "--env-add")) return env_add_mode(argv[2], argv[3]);
    if (argc == 2 && !strcmp(argv[1], "--filter")) return filter_mode();
    if (argc == 3 && !strcmp(argv[1], "--run")) return run_mode(0, argv + 2);
    if (argc >= 3 && !strcmp(argv[1], "--runv")) return run_mode(1, argv + 2);
    fprintf(stderr, "kai-mask is started by Kai. Use: kai run -- <command>, kai show <file>, kai env add NAME=value\n");
    return 2;
}
