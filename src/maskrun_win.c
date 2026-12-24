/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
/* kai-mask.exe, started with CreateProcessW. See maskrun.h. It sits next to
 * kai.exe, in the folder agents may run but not change (rule kai_program). */
#include "kai.h"
#include "internal.h"
#include "maskrun.h"
#include "platform.h"

#include <windows.h>

const char *kai_maskrun_bin(void) {
    static char buf[PATH_MAX];
    const char *t = KAI_ENV_OVERRIDES ? getenv("KAI_MASK_BIN") : NULL;
    if (t && *t) {
        char *a = kai_plat_absolute(t, NULL);
        kai_strlcpy(buf, a ? a : t, sizeof buf);
        free(a);
        return buf;
    }
    if (buf[0]) return buf;
    char exe[PATH_MAX];
    if (kai_plat_exe_path(exe, sizeof exe) != 0) return "kai-mask.exe";
    char *sl = strrchr(exe, '/');
    if (sl) *sl = '\0';
    snprintf(buf, sizeof buf, "%s/kai-mask.exe", exe);
    return buf;
}

int kai_maskrun_ready(void) {
    struct stat st;
    return stat(kai_maskrun_bin(), &st) == 0 && S_ISREG(st.st_mode);
}

const char *kai_maskrun_tmp(void) {
    static char buf[PATH_MAX];
    if (buf[0]) return buf;
    wchar_t w[MAX_PATH + 2], l[PATH_MAX];
    DWORD n = GetTempPathW(MAX_PATH + 1, w);
    if (!n || n > MAX_PATH) return "C:/Windows/Temp";
    /* the long form: an agent hands the path back as the disk spells it */
    DWORD ln = GetLongPathNameW(w, l, PATH_MAX);
    if (!ln || ln >= PATH_MAX) wcscpy_s(l, PATH_MAX, w);
    if (!WideCharToMultiByte(CP_UTF8, 0, l, -1, buf, sizeof buf, NULL, NULL)) return "C:/Windows/Temp";
    kai_plat_slashes(buf);
    size_t k = strlen(buf);
    while (k > 3 && buf[k - 1] == '/') buf[--k] = '\0';
    return buf;
}

static wchar_t *wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    wchar_t *w = n > 0 ? malloc((size_t)n * sizeof *w) : NULL;
    if (w) MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

/* Start kai-mask. h: its stdin, stdout, stderr. Only these are inherited, so
 * no other handle of this process stays open in it. 0 ok. */
static int start(char *const argv[], const char *cwd, wchar_t *env, HANDLE h[3], DWORD flags, PROCESS_INFORMATION *pi) {
    char *cl = kai_plat_quote_argv(argv);
    wchar_t *wc = cl ? wide(cl) : NULL, *wb = wide(kai_maskrun_bin()), *wd = cwd ? wide(cwd) : NULL;
    if (cl) { memset(cl, 0, strlen(cl)); free(cl); }   /* kai env add: it holds the new value */
    HANDLE list[3];
    DWORD nl = 0;
    for (int i = 0; i < 3; i++) {
        int dup = !h[i] || h[i] == INVALID_HANDLE_VALUE;
        for (DWORD k = 0; k < nl && !dup; k++) dup = list[k] == h[i];
        if (dup) continue;
        SetHandleInformation(h[i], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        list[nl++] = h[i];
    }
    STARTUPINFOEXW si;
    memset(&si, 0, sizeof si);
    si.StartupInfo.cb = sizeof si;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = h[0];
    si.StartupInfo.hStdOutput = h[1];
    si.StartupInfo.hStdError = h[2];
    SIZE_T sz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
    si.lpAttributeList = malloc(sz);
    BOOL ok = FALSE;
    if (wc && wb && si.lpAttributeList && InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &sz)) {
        ok = !nl || UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, list,
                                              nl * sizeof(HANDLE), NULL, NULL);
        ok = ok && CreateProcessW(wb, wc, NULL, NULL, nl > 0, flags | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                                  env, wd, &si.StartupInfo, pi);
        DeleteProcThreadAttributeList(si.lpAttributeList);
    }
    free(si.lpAttributeList);
    if (wc) SecureZeroMemory(wc, wcslen(wc) * sizeof *wc);
    free(wc); free(wb); free(wd);
    return ok ? 0 : -1;
}

/* Run kai-mask with `in` on stdin, all of stdout in r. 0 when it exited 0. */
typedef struct { HANDLE h; const char *p; size_t n; int ok; } feed;
static DWORD WINAPI feeder(LPVOID a) {
    feed *f = a;
    size_t w = 0;
    while (w < f->n) {
        DWORD k = 0, want = f->n - w > 65536 ? 65536 : (DWORD)(f->n - w);
        if (!WriteFile(f->h, f->p + w, want, &k, NULL) || !k) break;
        w += k;
    }
    f->ok = w == f->n;
    CloseHandle(f->h);
    return 0;
}

static int capture(char *const argv[], const char *cwd, wchar_t *env, const char *in, size_t n, mbuf *r) {
    HANDLE ir, iw, or, ow, nul, h[3];
    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, TRUE};
    if (!CreatePipe(&ir, &iw, NULL, 1 << 16)) return -1;
    if (!CreatePipe(&or, &ow, NULL, 1 << 16)) { CloseHandle(ir); CloseHandle(iw); return -1; }
    nul = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    h[0] = ir; h[1] = ow; h[2] = nul;
    PROCESS_INFORMATION pi;
    int bad = start(argv, cwd, env, h, CREATE_NO_WINDOW, &pi);
    CloseHandle(ir);
    CloseHandle(ow);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (bad) { CloseHandle(iw); CloseHandle(or); return -1; }
    feed f = {iw, in, n, 0};
    HANDLE t = CreateThread(NULL, 0, feeder, &f, 0, NULL);
    if (!t) feeder(&f);
    char tmp[16384];
    DWORD k = 0;
    while (ReadFile(or, tmp, sizeof tmp, &k, NULL) && k) mb_put(r, tmp, k);
    SecureZeroMemory(tmp, sizeof tmp);
    CloseHandle(or);
    if (t) { WaitForSingleObject(t, INFINITE); CloseHandle(t); }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return f.ok && r->ok && code == 0 ? 0 : -1;
}

int kai_maskrun_view(const char *path, char *out, size_t n) {
    if (!n) return -1;
    out[0] = '\0';
    char *av[] = {"kai-mask", "--view", (char *)path, NULL};
    mbuf r = {NULL, 0, 0, 1, 0};
    int rc = capture(av, NULL, NULL, "", 0, &r);
    if (rc == 0 && r.b) kai_strlcpy(out, r.b, n);
    wipe(r.b, r.cap);
    return rc == 0 && out[0] ? 0 : -1;
}

/* The masked copy holds no value. Its folder is in the user's own temp folder
 * (only the user, SYSTEM and Administrators can open it). */
int kai_maskrun_copy(const char *path, char *out, size_t n) {
    char *av[] = {"kai-mask", "--view", (char *)path, NULL};
    mbuf r = {NULL, 0, 0, 1, 0};
    if (capture(av, NULL, NULL, "", 0, &r) != 0 || !r.n) { wipe(r.b, r.cap); return -1; }
    char dir[PATH_MAX];
    snprintf(dir, sizeof dir, "%s/kai-masked-XXXXXX", kai_maskrun_tmp());
    int ok = 0;
    if (mkdtemp(dir)) {
        ok = snprintf(out, n, "%s/env-values-hidden-by-kai.txt", dir) < (int)n;
        int fd = ok ? open(out, O_WRONLY | O_CREAT | O_EXCL, 0600) : -1;
        ok = fd >= 0 && write(fd, r.b, (unsigned)r.n) == (int)r.n;
        if (fd >= 0) close(fd);
        if (!ok) { unlink(out); rmdir(dir); }
    }
    wipe(r.b, r.cap);
    return ok ? 0 : -1;
}

/* kai-mask gets no environment but what Windows programs need to start (and
 * the test-only file name): this process's secrets don't become patterns. */
static wchar_t *small_env(void) {
    static const wchar_t *const KEEP[] = {L"KAI_TEST_ENV_NAME", L"SystemRoot", L"TEMP", L"TMP", L"USERPROFILE"};
    wchar_t *b = calloc(8192, sizeof *b);
    size_t k = 0;
    for (size_t i = 0; b && i < sizeof KEEP / sizeof KEEP[0]; i++) {
        if (!i && !KAI_ENV_OVERRIDES) continue;
        wchar_t v[1500];
        DWORD l = GetEnvironmentVariableW(KEEP[i], v, 1500);
        if (!l || l >= 1500) continue;
        k += (size_t)swprintf_s(b + k, 8192 - k, L"%s=%s", KEEP[i], v) + 1;
    }
    return b;
}

int kai_maskrun_filter(const char *cwd, const char *in, size_t n, char **out, size_t *outn) {
    char *av[] = {"kai-mask", "--filter", NULL};
    mbuf r = {NULL, 0, 0, 1, 0};
    wchar_t *env = small_env();
    if (!cwd || !env) { free(env); return -1; }
    int rc = capture(av, cwd, env, in, n, &r);
    free(env);
    if (rc != 0) { wipe(r.b, r.cap); return -1; }
    if (!r.b) { r.b = calloc(1, 1); if (!r.b) return -1; }
    *out = r.b;
    *outn = r.n;
    return 0;
}

/* Ctrl+C goes to every program on the console: the command decides, and this
 * process waits to pass its exit code on. */
static BOOL WINAPI ignore_ctrl(DWORD t) { return t == CTRL_C_EVENT || t == CTRL_BREAK_EVENT; }

void kai_maskrun_exec(char *const argv[]) {
    if (!kai_maskrun_ready()) return;
    fflush(NULL);
    HANDLE h[3] = {GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE), GetStdHandle(STD_ERROR_HANDLE)};
    SetConsoleCtrlHandler(ignore_ctrl, TRUE);
    /* when an agent ends this process, the command must not run on unseen */
    HANDLE job = CreateJobObjectW(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
    memset(&li, 0, sizeof li);
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
    if (job) SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li);
    PROCESS_INFORMATION pi;
    if (start(argv, NULL, NULL, h, CREATE_SUSPENDED, &pi) != 0) return;
    if (job) AssignProcessToJobObject(job, pi.hProcess);
    ResumeThread(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    ExitProcess(code);
}
