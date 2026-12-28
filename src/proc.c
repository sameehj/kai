/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * Who is this process? Reads a process's executable, arguments, parent and
 * (on macOS) code-signing Team ID, and decides whether it is an agent or runs
 * under one. The network extension uses this to apply the egress wall only to
 * agent process trees; everything else on the machine is left alone.
 */
#include "internal.h"

#include <fnmatch.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <mach/message.h>   /* audit_token_t */
#include <libproc.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <time.h>
#else
#include <stdio.h>
#include <unistd.h>
#endif

void kai_proc_free(kai_proc *pr) {
    for (int i = 0; i < pr->argc; i++) free(pr->argv[i]);
    free(pr->argv);
    pr->argv = NULL;
    pr->argc = 0;
}

static void push_arg(kai_proc *pr, const char *s, size_t n) {
    char **nv = realloc(pr->argv, (size_t)(pr->argc + 1) * sizeof *nv);
    if (!nv) return;
    pr->argv = nv;
    char *a = malloc(n + 1);
    if (!a) return;
    memcpy(a, s, n);
    a[n] = '\0';
    pr->argv[pr->argc++] = a;
}

#ifdef __APPLE__

static void read_team(int pid, char *team, size_t teamlen) {
    team[0] = '\0';
    CFNumberRef cfpid = CFNumberCreate(NULL, kCFNumberIntType, &pid);
    const void *keys[] = {kSecGuestAttributePid};
    const void *vals[] = {cfpid};
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 1,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
    SecCodeRef code = NULL;
    if (SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code) == errSecSuccess) {
        CFDictionaryRef info = NULL;
        if (SecCodeCopySigningInformation((SecStaticCodeRef)code, kSecCSSigningInformation,
                                          &info) == errSecSuccess && info) {
            CFStringRef t = CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
            if (t) CFStringGetCString(t, team, (CFIndex)teamlen, kCFStringEncodingUTF8);
            CFRelease(info);
        }
        CFRelease(code);
    }
    CFRelease(attrs);
    CFRelease(cfpid);
}

static const char *exe_base(const char *exe);

/* opt and a placeholder value, before argv[at] */
static void insert_option(kai_proc *pr, int at, const char *opt) {
    int had = pr->argc;
    int flag = !strcmp(opt, "--agent");
    push_arg(pr, opt, strlen(opt));
    if (!flag) push_arg(pr, "set", 3);
    int add = pr->argc - had;
    if (at > had) at = had;
    for (int k = 0; k < add; k++) {
        char *v = pr->argv[had + k];
        for (int i = had + k; i > at + k; i--) pr->argv[i] = pr->argv[i - 1];
        pr->argv[at + k] = v;
    }
}

static int proc_read_impl(int pid, kai_proc *out, int want_team) {
    memset(out, 0, sizeof *out);
    out->pid = pid;
    struct proc_bsdinfo bi;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof bi) != (int)sizeof bi) return -1;
    out->ppid = (int)bi.pbi_ppid;
    if (proc_pidpath(pid, out->exe, sizeof out->exe) <= 0) out->exe[0] = '\0';

    /* KERN_PROCARGS2: int argc, exec path, NUL padding, then argv strings */
    int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
    size_t sz = 0;
    if (sysctl(mib, 3, NULL, &sz, NULL, 0) == 0 && sz > sizeof(int)) {
        char *buf = malloc(sz);
        if (buf && sysctl(mib, 3, buf, &sz, NULL, 0) == 0 && sz > sizeof(int)) {
            int argc;
            memcpy(&argc, buf, sizeof argc);
            char *p = buf + sizeof argc, *end = buf + sz;
            while (p < end && *p) p++;  /* exec path */
            while (p < end && !*p) p++; /* padding */
            for (int i = 0; i < argc && p < end; i++) {
                size_t n = strnlen(p, (size_t)(end - p));
                push_arg(out, p, n);
                p += n + 1;
            }
            /* 2.0.1: llama-server also takes its options from LLAMA_ARG_*:
             * first here, so an option on the command line still wins. Names
             * of other variables are skipped, their values never kept. */
            if (!strncmp(exe_base(out->exe), "llama", 5) && out->argc > 0) {
                int at = !strcmp(exe_base(out->exe), "llama") ? 2 : 1;
                while (p < end) {
                    size_t n = strnlen(p, (size_t)(end - p));
                    char kv[80];
                    snprintf(kv, sizeof kv, "%.*s", (int)(n < sizeof kv - 1 ? n : sizeof kv - 1), p);
                    const char *opt = n ? kai_llama_env_option(kv) : NULL;
                    if (opt) insert_option(out, at, opt);
                    p += n + 1;
                }
            }
        }
        free(buf);
    }
    /* The code-signing lookup is the expensive part (SecCode verification). Skip
     * it when the caller does not need the Team ID -- the session scan matches
     * agents by exe/arg and would otherwise pay it for every process. */
    if (want_team) read_team(pid, out->team, sizeof out->team);
    return 0;
}

int kai_proc_read(int pid, kai_proc *out) { return proc_read_impl(pid, out, 1); }
int kai_proc_read_fast(int pid, kai_proc *out) { return proc_read_impl(pid, out, 0); }

/* Identify an XPC caller from its audit token (Step 3). The token, not a pid,
 * is the trustworthy identity: it can't be recycled under us. We validate the
 * caller's dynamic signature (anchored to Apple) and read its Team ID, signing
 * id, and pid. Returns 1 if the signature is valid, 0 otherwise. All SecCode
 * use stays here in C; Swift just hands over the token bytes. */
int kai_audit_token_identity(const void *tokbytes, size_t toklen, char *team, size_t tlen,
                             char *signid, size_t slen, int *pid) {
    if (team && tlen) team[0] = '\0';
    if (signid && slen) signid[0] = '\0';
    if (pid) *pid = -1;
    if (!tokbytes || toklen != sizeof(audit_token_t)) return 0;
    audit_token_t tok;
    memcpy(&tok, tokbytes, sizeof tok);
    /* audit_token_to_pid() lives in libbsm; read the pid field directly (val[5],
     * exactly what that macro expands to) so libkai needs no extra link. */
    if (pid) *pid = (int)tok.val[5];

    CFDataRef data = CFDataCreate(NULL, (const UInt8 *)&tok, sizeof tok);
    const void *keys[] = {kSecGuestAttributeAudit};
    const void *vals[] = {data};
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 1,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
    SecCodeRef code = NULL;
    int ok = 0;
    if (SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code) == errSecSuccess) {
        SecRequirementRef req = NULL;
        SecRequirementCreateWithString(CFSTR("anchor apple generic"), kSecCSDefaultFlags, &req);
        OSStatus v = SecCodeCheckValidity(code, kSecCSDefaultFlags, req);
        if (req) CFRelease(req);
        if (v == errSecSuccess) {
            CFDictionaryRef info = NULL;
            if (SecCodeCopySigningInformation((SecStaticCodeRef)code, kSecCSSigningInformation,
                                              &info) == errSecSuccess && info) {
                CFStringRef t = CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
                if (t && team) CFStringGetCString(t, team, (CFIndex)tlen, kCFStringEncodingUTF8);
                CFStringRef s = CFDictionaryGetValue(info, kSecCodeInfoIdentifier);
                if (s && signid) CFStringGetCString(s, signid, (CFIndex)slen, kCFStringEncodingUTF8);
                CFRelease(info);
                ok = 1;
            }
        }
        CFRelease(code);
    }
    CFRelease(attrs);
    CFRelease(data);
    return ok;
}

int kai_pid_code_identity(int pid, char *out, size_t n) {
    if (n) out[0] = '\0';
    if (pid <= 0) return 0;
    CFNumberRef num = CFNumberCreate(NULL, kCFNumberIntType, &pid);
    const void *keys[] = {kSecGuestAttributePid};
    const void *vals[] = {num};
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 1, &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
    SecCodeRef code = NULL;
    int ok = 0;
    if (SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code) == errSecSuccess) {
        SecRequirementRef req = NULL;
        SecRequirementCreateWithString(CFSTR("anchor apple generic"), kSecCSDefaultFlags, &req);
        if (SecCodeCheckValidity(code, kSecCSDefaultFlags, req) == errSecSuccess) {
            CFDictionaryRef info = NULL;
            if (SecCodeCopySigningInformation((SecStaticCodeRef)code, kSecCSSigningInformation,
                                              &info) == errSecSuccess && info) {
                char sid[128] = "", team[32] = "";
                CFStringRef s = CFDictionaryGetValue(info, kSecCodeInfoIdentifier);
                CFStringRef t = CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
                if (s) CFStringGetCString(s, sid, sizeof sid, kCFStringEncodingUTF8);
                if (t) CFStringGetCString(t, team, sizeof team, kCFStringEncodingUTF8);
                if (sid[0]) { snprintf(out, n, "%s (%s)", sid, team[0] ? team : "Apple"); ok = 1; }
                CFRelease(info);
            }
        }
        if (req) CFRelease(req);
        CFRelease(code);
    }
    CFRelease(attrs);
    CFRelease(num);
    return ok;
}

/* The executable path of a pid, "" if unavailable. Cheap (one syscall). */
void kai_pid_exe(int pid, char *out, size_t n) {
    if (n) out[0] = '\0';
    if (proc_pidpath(pid, out, (uint32_t)n) <= 0 && n) out[0] = '\0';
}

#else /* Linux */

int kai_proc_read(int pid, kai_proc *out) {
    memset(out, 0, sizeof *out);
    out->pid = pid;
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    size_t n;
    char *stat = kai_read_file(path, 65536, &n);
    if (!stat) return -1;
    /* comm may contain spaces and ')': ppid follows the last ") X " */
    char *rp = strrchr(stat, ')');
    int ppid = 0;
    if (!rp || sscanf(rp + 1, " %*c %d", &ppid) != 1) { free(stat); return -1; }
    free(stat);
    out->ppid = ppid;
    snprintf(path, sizeof path, "/proc/%d/exe", pid);
    ssize_t l = readlink(path, out->exe, sizeof out->exe - 1);
    out->exe[l > 0 ? l : 0] = '\0';
    snprintf(path, sizeof path, "/proc/%d/cmdline", pid);
    char *cl = kai_read_file(path, 1 << 20, &n);
    if (cl) {
        for (size_t i = 0; i < n;) {
            size_t len = strnlen(cl + i, n - i);
            push_arg(out, cl + i, len);
            i += len + 1;
        }
        free(cl);
    }
    return 0;
}
int kai_proc_read_fast(int pid, kai_proc *out) { return kai_proc_read(pid, out); }
int kai_pid_code_identity(int pid, char *out, size_t n) { (void)pid; if (n) out[0] = '\0'; return 0; }
void kai_pid_exe(int pid, char *out, size_t n) {
    if (n) out[0] = '\0';
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/exe", pid);
    ssize_t l = readlink(path, out, n - 1);
    out[l > 0 ? l : 0] = '\0';
}
/* No XPC/SecCode off macOS; the control service is macOS-only. */
int kai_audit_token_identity(const void *tokbytes, size_t toklen, char *team, size_t tlen,
                             char *signid, size_t slen, int *pid) {
    (void)tokbytes; (void)toklen;
    if (team && tlen) team[0] = '\0';
    if (signid && slen) signid[0] = '\0';
    if (pid) *pid = -1;
    return 0;
}

#endif

static const char *exe_base(const char *exe) {
    const char *b = exe ? strrchr(exe, '/') : NULL;
    return b ? b + 1 : exe ? exe : "";
}

/* 2.0.1: a model server that may run commands on this Mac. llama.cpp's
 * llama-server does with --tools, --agent, or MCP servers (options or
 * LLAMA_ARG_* settings, which proc_read turns into options); `ollama run` does
 * with its experimental agent. Without them they only answer questions. */
int kai_model_server_tools(const char *exe, const char *const *argv, int argc) {
    const char *b = exe_base(exe);
    if (!strcmp(b, "ollama")) {
        for (int i = 1; argv && i < argc; i++)
            if (argv[i] && (!strncmp(argv[i], "--experimental", 14) || !strcmp(argv[i], "agent"))) return 1;
        return 0;
    }
    int first = 1;
    if (!strcmp(b, "llama")) {   /* the all-in-one program: llama serve ... */
        if (argc < 2 || !argv || !argv[1] || (strcmp(argv[1], "serve") && strcmp(argv[1], "server"))) return 0;
        first = 2;
    } else if (strncmp(b, "llama-server", 12)) return 0;
    int tools = 0, agent = 0, mcp = 0;
    for (int i = first; argv && i < argc; i++) {
        const char *a = argv[i];
        if (!a) continue;
        const char *v = i + 1 < argc && argv[i + 1] ? argv[i + 1] : "";
        if (!strcmp(a, "--tools")) { tools = *v && strcmp(v, "none"); i++; }
        else if (!strcmp(a, "--agent") || !strcmp(a, "-ag")) agent = 1;
        else if (!strcmp(a, "--no-agent") || !strcmp(a, "-no-ag")) agent = 0;
        else if (!strcmp(a, "--mcp-servers-config") || !strcmp(a, "--mcp-servers-json")) { if (*v) mcp = 1; i++; }
    }
    return tools || agent || mcp;
}

/* The option a LLAMA_ARG_* setting stands for, NULL for others. env: "NAME=value". */
const char *kai_llama_env_option(const char *env) {
    static const struct { const char *var, *opt; int flag; } E[] = {
        {"LLAMA_ARG_TOOLS=", "--tools", 0}, {"LLAMA_ARG_AGENT=", "--agent", 1},
        {"LLAMA_ARG_MCP_SERVERS_CONFIG=", "--mcp-servers-config", 0},
        {"LLAMA_ARG_MCP_SERVERS_JSON=", "--mcp-servers-json", 0},
    };
    for (size_t i = 0; env && i < sizeof E / sizeof E[0]; i++) {
        size_t l = strlen(E[i].var);
        if (strncmp(env, E[i].var, l) || !env[l]) continue;
        const char *v = env + l;
        if (E[i].flag && (!strcmp(v, "0") || !strcasecmp(v, "false") || !strcasecmp(v, "off") || !strcasecmp(v, "disabled")))
            return NULL;
        return E[i].opt;
    }
    return NULL;
}

/* "cmd": the program itself, the name it was started as, or the script an
 * interpreter runs. Never a later argument (`ls /usr/local/bin/pi`). */
static int cmd_match(const char *pat, const char *exe, const char *const *argv, int argc) {
    if (exe && *exe && fnmatch(pat, exe, 0) == 0) return 1;
    if (!argv || argc < 1) return 0;
    const char *b = exe_base(exe);
    if (strncmp(b, "node", 4) && strncmp(b, "bun", 3) && strncmp(b, "deno", 4) && strncasecmp(b, "python", 6)) return 0;
    const char *s = kai_node_script_arg(argv, argc);
    return s && fnmatch(pat, s, 0) == 0;
}

int kai_agent_match(const kai_policy *p, const char *exe, const char *const *argv,
                    int argc, const char *team, char *name, size_t namelen) {
    if (name && namelen) name[0] = '\0';
    if (!p) return 0;
    for (int i = 0; i < p->nagents; i++) {
        const char *kind = p->agents[i].kind, *pat = p->agents[i].pattern;
        int hit = 0;
        if (strcmp(kind, "exe") == 0) {
            hit = exe && *exe && fnmatch(pat, exe, 0) == 0;
        } else if (strcmp(kind, "team") == 0) {
            hit = team && *team && strcmp(pat, team) == 0;
        } else if (strcmp(kind, "arg") == 0) {
            for (int a = 0; a < argc && !hit; a++)
                hit = argv[a] && fnmatch(pat, argv[a], 0) == 0;
        } else if (strcmp(kind, "cmd") == 0) {
            hit = cmd_match(pat, exe, argv, argc);
        } else if (strcmp(kind, "tools") == 0) {
            const char *b = exe_base(exe);
            hit = (!strncmp(b, pat, strlen(pat)) || (!strcmp(pat, "llama-server") && !strcmp(b, "llama"))) &&
                  kai_model_server_tools(exe, argv, argc);
            if (hit && kai_policy_not_agent(p, exe)) hit = 0;
        }
        if (hit) {
            if (name) kai_strlcpy(name, p->agents[i].name, namelen);
            return 1;
        }
    }
    return 0;
}

static int base_is(const char *exe, const char *const *names) {
    const char *b = exe ? strrchr(exe, '/') : NULL;
    b = b ? b + 1 : (exe ? exe : "");
    if (*b == '-') b++;                      /* a login shell's argv[0]: -zsh */
    for (int i = 0; names[i]; i++) if (!strcmp(b, names[i])) return 1;
    return 0;
}
static const char *const SHELLS[] = {"zsh", "bash", "sh", "fish", "dash", "tcsh", "csh", "ksh", "nu", "xonsh", NULL};

int kai_is_interactive_shell(const char *exe, const char *const *argv, int argc) {
    if (!base_is(exe, SHELLS) && !(argc > 0 && argv && argv[0] && argv[0][0] == '-' && base_is(argv[0], SHELLS)))
        return 0;
    for (int i = 1; argv && i < argc; i++) {
        const char *a = argv[i];
        if (!a) continue;
        if (a[0] != '-') return 0;           /* a script file: not a terminal's shell */
        if (strchr(a + 1, 'c') && a[1] != '-') return 0;   /* -c, -lc, -ic: runs a command */
        if (!strcmp(a, "--command")) return 0;
    }
    return 1;
}

int kai_never_agent_parent(const char *exe) {
    static const char *const OTHERS[] = {"launchd", "login", "sshd", "sshd-session", "sudo", "su", "tmux", "screen",
                                         "Terminal", "iTerm2", "Warp", "stable", "ghostty", "alacritty", "kitty", "wezterm-gui",
                                         "Electron", "Code", "Cursor", "Windsurf", "Zed", "zed", "Xcode", "Nova", "BBEdit",
                                         "sublime_text", "vim", "nvim", "emacs", "Emacs", "idea", "pycharm", "webstorm",
                                         "goland", "Finder", NULL};
    if (!exe || !*exe) return 1;
    if (base_is(exe, SHELLS) || base_is(exe, OTHERS)) return 1;
    /* any app bundle's helper of an editor or terminal */
    static const char *const BUNDLES[] = {"/Terminal.app/", "/iTerm.app/", "/Warp.app/", "/Ghostty.app/", "/kitty.app/",
                                          "/Alacritty.app/", "/WezTerm.app/", "/Visual Studio Code.app/", "/Cursor.app/", "/Grok Build.app/",
                                          "/Windsurf.app/", "/Zed.app/", "/Xcode.app/", "/Nova.app/", "/BBEdit.app/",
                                          "/Sublime Text.app/", "/IntelliJ IDEA", "/PyCharm", "/WebStorm", "/GoLand",
                                          "/Finder.app/", NULL};
    for (int i = 0; BUNDLES[i]; i++) if (strstr(exe, BUNDLES[i])) return 1;
    return 0;
}

int kai_agent_tag_of(const char *const *names, int n, const char *ai_agent, char *agent, size_t an) {
    if (agent && an) agent[0] = '\0';
    static const struct { const char *var, *agent; } EXTRA[] = {
        /* the release prompt's list (most are in detect-agent's table too).
         * Not AGENT: too generic (a person may set it in their shell profile,
         * and their whole terminal would become an agent). */
        {"AI_AGENT", ""}, {"CLAUDECODE", "claude"}, {"CURSOR_AGENT", "cursor"},
        {"GEMINI_CLI", "gemini"}, {"OPENCODE", "opencode"},
        /* 2.0.1: extensions inside an editor: set in the terminals they open */
        {"CLINE_ACTIVE", "cline"}, {"ROO_ACTIVE", "roo"}, {"QWEN_CODE", "qwen"},
    };
    int tagged = 0;
    const char *who = NULL;
    for (int i = 0; names && i < n; i++) {
        const char *v = names[i];
        if (!v || !strcmp(v, "CURSOR_TRACE_ID")) continue;   /* also in your own Cursor terminal */
        const char *a = kai_agent_env_tag(v);
        for (size_t k = 0; !a && k < sizeof EXTRA / sizeof EXTRA[0]; k++)
            if (!strcmp(EXTRA[k].var, v)) a = EXTRA[k].agent;
        if (!a) continue;
        tagged = 1;
        if (*a && !who) who = a;
    }
    if (!tagged) return 0;
    char buf[64] = "";
    if (who) kai_strlcpy(buf, who, sizeof buf);
    else if (ai_agent && *ai_agent) {            /* AI_AGENT=<name>: a plain lowercase word only */
        size_t j = 0;
        for (const char *c = ai_agent; *c && j < 32; c++) {
            char ch = (char)tolower((unsigned char)*c);
            if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') buf[j++] = ch;
            else break;
        }
        buf[j] = '\0';
    }
    if (agent && an) kai_strlcpy(agent, buf, an);
    return 1;
}

/* preview.3: an IDE agent (Cursor, Windsurf, ...) whose child is an
 * interactive shell: that's the person's own terminal tab in the editor, not
 * the agent (the agent's commands carry an agent tag, read at exec). */
static int ide_terminal(const kai_policy *p, const char *agent, int child_ishell) {
    (void)p;
    return child_ishell && agent && kai_agent_product_kind(agent) == KAI_AGENT_IDE;
}

int kai_process_agent(const kai_policy *p, int pid, char *name, size_t namelen,
                      int *agent_pid) {
    if (name && namelen) name[0] = '\0';
    if (agent_pid) *agent_pid = 0;
    int prev_ishell = 0;
    /* pid 1 is launchd/init: reaching it means no agent above us. */
    for (int depth = 0; pid > 1 && depth < 64; depth++) {
        kai_proc pr;
        if (kai_proc_read(pid, &pr) != 0) return 0;
        int hit = kai_agent_match(p, pr.exe, (const char *const *)pr.argv, pr.argc,
                                  pr.team, name, namelen);
        int ishell = kai_is_interactive_shell(pr.exe, (const char *const *)pr.argv, pr.argc);
        int parent = pr.ppid;
        kai_proc_free(&pr);
        if (hit && ide_terminal(p, name, prev_ishell)) {   /* the person's terminal in the editor */
            if (name && namelen) name[0] = '\0';
            return 0;
        }
        prev_ishell = ishell;
        if (hit) {
            if (agent_pid) *agent_pid = pid;
            return 1;
        }
        if (parent == pid) break;
        pid = parent;
    }
    return 0;
}

/* Phase A item 5: the ROOT of `agent`'s session that `pid` belongs to - the
 * topmost process in its ancestry (itself included) classified as that same
 * agent, which is the pid the session scan reports. The storage wall mints a
 * session keyed to it, so an agent started before the wall gets the same root
 * as the scan (and can be paused) rather than a session per child shell.
 * 0 if no such process. */
int kai_agent_root_pid(const kai_policy *p, int pid, const char *agent) {
    if (!p || !agent || !*agent) return 0;
    int root = 0;
    for (int depth = 0; pid > 1 && depth < 64; depth++) {
        kai_proc pr;
        if (kai_proc_read(pid, &pr) != 0) break;
        char name[64];
        if (kai_agent_match(p, pr.exe, (const char *const *)pr.argv, pr.argc, pr.team,
                            name, sizeof name) && strcmp(name, agent) == 0)
            root = pid;
        int parent = pr.ppid;
        kai_proc_free(&pr);
        if (parent == pid) break;
        pid = parent;
    }
    return root;
}

/* 2.0 Storage Wall slice: the lineage of pid, subject first, up to (not
 * including) launchd, for kai_attribute(). complete = every link was read, no
 * pid was reused (a parent started after its child), and the walk reached a
 * process whose parent is launchd. Signing identity (validated) only for the
 * top node: that is the one kai_attribute checks against its user-facing apps.
 * launchd-detached shapes (launchctl submit, setsid, double fork, tmux -d)
 * end at a non-anchor top, so they come out Indeterminate, never Verified. */
/* preview.3: an IDE agent directly above an interactive shell is the
 * person's own terminal tab in the editor: neither the editor nor anything
 * above it is an agent for this chain (kai_attribute then checks anchors). */
void kai_lineage_ide_fix(kai_lineage_node *nodes, int n) {
    for (int i = 1; nodes && i < n; i++)
        if (nodes[i].is_agent && ide_terminal(NULL, nodes[i].agent, nodes[i - 1].ishell)) {
            for (int k = i; k < n; k++) { nodes[k].is_agent = 0; nodes[k].agent[0] = '\0'; }
            return;
        }
}

static int lineage_collect_raw(const kai_policy *p, int pid, kai_lineage_node *out, int max, int *complete);
int kai_lineage_collect(const kai_policy *p, int pid, kai_lineage_node *out, int max, int *complete) {
    int n = lineage_collect_raw(p, pid, out, max, complete);
    kai_lineage_ide_fix(out, n);
    return n;
}

static int lineage_collect_raw(const kai_policy *p, int pid, kai_lineage_node *out, int max, int *complete) {
    if (complete) *complete = 0;
    int n = 0;
#ifdef __APPLE__
    long long child_start = 0;
    for (int depth = 0; pid > 1 && n < max && depth < 64; depth++) {
        kai_proc pr;
        if (kai_proc_read(pid, &pr) != 0) return n;           /* vanished: broken */
        struct proc_bsdinfo bi;
        long long start = 0;
        if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof bi) == (int)sizeof bi)
            start = (long long)bi.pbi_start_tvsec;
        if (child_start && start > child_start) { kai_proc_free(&pr); return n; }   /* pid reused */
        kai_lineage_node *nd = &out[n++];
        memset(nd, 0, sizeof *nd);
        nd->pid = pid;
        nd->ppid = pr.ppid;
        nd->original_ppid = -1;
        kai_strlcpy(nd->exe, pr.exe, sizeof nd->exe);
        kai_strlcpy(nd->team, pr.team, sizeof nd->team);
        nd->is_agent = kai_agent_match(p, pr.exe, (const char *const *)pr.argv, pr.argc, pr.team,
                                       nd->agent, sizeof nd->agent);
        nd->ishell = kai_is_interactive_shell(pr.exe, (const char *const *)pr.argv, pr.argc);
        kai_proc_free(&pr);
        if (nd->ppid <= 1) {
            /* top: validated identity ("<id> (<team>|Apple)") */
            char ident[200];
            if (kai_pid_code_identity(pid, ident, sizeof ident)) {
                char *sp = strstr(ident, " (");
                if (sp) {
                    *sp = '\0';
                    kai_strlcpy(nd->signing_id, ident, sizeof nd->signing_id);
                    char *t = sp + 2, *e = strchr(t, ')');
                    if (e) *e = '\0';
                    if (!strcmp(t, "Apple")) { nd->team[0] = '\0'; nd->platform = 1; }
                    else kai_strlcpy(nd->team, t, sizeof nd->team);
                    nd->cs_valid = 1;
                }
            }
            if (complete) *complete = 1;
            return n;
        }
        child_start = start;
        pid = nd->ppid;
    }
#else
    (void)p; (void)pid; (void)out; (void)max;
#endif
    return n;
}

static int chain_agent_pid(const kai_policy *p, int pid, int direct) {
    kai_lineage_node nodes[32];
    int complete = 0;
    int n = kai_lineage_collect(p, pid, nodes, 32, &complete);
    for (int i = 0; i < n; i++) {
        if (!nodes[i].is_agent) continue;
        char ident[200];
        if (!nodes[i].cs_valid && kai_pid_code_identity(nodes[i].pid, ident, sizeof ident)) {
            char *sp = strstr(ident, " ("), *e = sp ? strchr(sp, ')') : NULL;
            if (sp && e) {
                *sp = '\0'; *e = '\0';
                kai_strlcpy(nodes[i].signing_id, ident, sizeof nodes[i].signing_id);
                kai_strlcpy(nodes[i].team, sp + 2, sizeof nodes[i].team);
                nodes[i].cs_valid = 1;
            }
        }
        return direct ? kai_sw_chain_direct(nodes, i + 1) : kai_sw_chain_agent(nodes, i + 1);
    }
    return direct ? 0 : KAI_AI_NONE;
}
int kai_sw_chain_agent_pid(const kai_policy *p, int pid) { return chain_agent_pid(p, pid, 0); }
int kai_sw_chain_direct_pid(const kai_policy *p, int pid) { return chain_agent_pid(p, pid, 1); }

int kai_policy_not_agent(const kai_policy *p, const char *exe) {
    for (int k = 0; p && exe && k < p->nnot_agent; k++) if (!strcmp(p->not_agent[k], exe)) return 1;
    return 0;
}

int kai_model_servers_running(const kai_policy *p, char *out, int max) {
    kai_session *l = NULL;
    int n = 0, got = 0;
    kai_sessions_scan(p, &l, &n);
    for (int i = 0; i < n && got < max; i++) {
        if (strcmp(l[i].agent, "llama.cpp") && strcmp(l[i].agent, "ollama")) continue;
        char exe[1024] = "";
        kai_pid_exe(l[i].root_pid, exe, sizeof exe);
        int seen = !exe[0];
        for (int k = 0; k < got && !seen; k++) seen = !strcmp(out + k * 1024, exe);
        if (!seen) kai_strlcpy(out + 1024 * got++, exe, 1024);
    }
    free(l);
    return got;
}

/* 2.0.1: an MCP server and the .env in its own folder. The program right under
 * the agent (Codex, Grok Build), or under the kai-mask Claude Code starts it
 * through, must be a server from that agent's settings, word for word. What an
 * AI runs in a shell has the shell, or more than that one command, in between. */
int kai_mcp_server_pid_owns_env(const kai_policy *p, const char *home, int pid, const char *env) {
#ifdef __APPLE__
    kai_lineage_node nodes[32];
    int complete = 0, n = kai_lineage_collect(p, pid, nodes, 32, &complete), agent = 0;
    for (int i = 0; i < n && !agent; i++) {
        kai_lineage_node *a = &nodes[i];
        char ident[200];
        if (!a->is_agent && i + 1 < n && !kai_ai_agent_by_signature(a->signing_id, a->team, a->cs_valid)) continue;
        if (!a->cs_valid && kai_pid_code_identity(a->pid, ident, sizeof ident)) {
            char *sp = strstr(ident, " ("), *e = sp ? strchr(sp, ')') : NULL;
            if (sp && e) {
                *sp = *e = '\0';
                kai_strlcpy(a->signing_id, ident, sizeof a->signing_id);
                kai_strlcpy(a->team, sp + 2, sizeof a->team);
                a->cs_valid = 1;
            }
        }
        if (kai_ai_agent_by_signature(a->signing_id, a->team, a->cs_valid)) agent = i;
    }
    if (agent < 1) return 0;
    int top = agent - 1, mask = 0;
    if (kai_is_mask_identity(nodes[top].signing_id, nodes[top].team, nodes[top].cs_valid)) mask = top--;
    for (int i = top; i >= 0 && i >= top - (mask ? 1 : 0); i--) {
        kai_proc s, m;
        if (kai_proc_read_fast(nodes[i].pid, &s) != 0) continue;
        const char *const *av = (const char *const *)s.argv;
        int own = 1;
        if (mask) {
            own = kai_proc_read_fast(nodes[mask].pid, &m) == 0;
            if (own) { own = m.argc == 2 && kai_mcp_same_command(m.argv[1], av, s.argc); kai_proc_free(&m); }
        }
        struct proc_vnodepathinfo v;
        const char *cwd = proc_pidinfo(nodes[i].pid, PROC_PIDVNODEPATHINFO, 0, &v, sizeof v) > 0 ? v.pvi_cdir.vip_path : "";
        if (own) {
            own = 0;
            char (*l)[1024] = calloc(KAI_MCP_FILES, sizeof *l);
            int nl = l ? kai_mcp_settings_list(home, cwd, l, KAI_MCP_FILES) : 0;
            for (int k = 0; k < nl && !own; k++) {
                size_t len = 0;
                char *t = kai_read_file(l[k], 32u << 20, &len);
                if (t) own = kai_mcp_server_owns_env(l[k], t, home, av, s.argc, cwd, env);
                free(t);
            }
            free(l);
        }
        kai_proc_free(&s);
        if (own) return 1;
    }
#else
    (void)p; (void)home; (void)pid; (void)env;
#endif
    return 0;
}

int kai_pid_in_background(const kai_policy *p, int pid) {
    kai_lineage_node nodes[32];
    int complete = 0, tty = 0;
    int n = kai_lineage_collect(p, pid, nodes, 32, &complete);
#ifdef __APPLE__
    struct proc_bsdinfo bi;
    if (n > 0 && proc_pidinfo(nodes[n - 1].pid, PROC_PIDTBSDINFO, 0, &bi, sizeof bi) == (int)sizeof bi)
        tty = bi.e_tdev != (uint32_t)-1 && bi.e_tdev != 0;
#endif
    return kai_stop_in_background(nodes, n, complete, tty);
}

/* The AI agent whose login file pid owns (kai_sw_login_owner), reading its
 * argv only when exe is a node and resolving the script argument, so a symlink
 * like /usr/local/bin/gemini counts as the package's entry script. */
int kai_sw_login_owner_pid(const char *home, int pid, const char *exe, const char *signing_id,
                           const char *team, int cs_valid) {
    int o = kai_sw_login_owner(home, exe, signing_id, team, cs_valid, NULL);
    if (o || !exe) return o;
    const char *b = strrchr(exe, '/');
    if (strcmp(b ? b + 1 : exe, "node") != 0) return 0;
    kai_proc pr;
    if (kai_proc_read_fast(pid, &pr) != 0) return 0;
    const char *arg = kai_node_script_arg((const char *const *)pr.argv, pr.argc);
    char real[4096] = "";
    if (arg && realpath(arg, real) == NULL) real[0] = '\0';   /* relative to the node's cwd: not vouched for */
    kai_proc_free(&pr);
    return real[0] ? kai_sw_login_owner(home, exe, signing_id, team, cs_valid, real) : 0;
}

/* 2.0 tool owners: the resolved script a node or python process runs (its
 * first non-option argument), for kai_sw_tool_owner. 1 = found. Relative
 * paths aren't vouched for (they depend on the process's cwd): 0. */
int kai_proc_script_path(int pid, const char *exe, char *out, size_t n) {
    if (n) out[0] = '\0';
    if (!exe) return 0;
    const char *b = strrchr(exe, '/');
    b = b ? b + 1 : exe;
    int py = strncmp(b, "python", 6) == 0, java = strcmp(b, "java") == 0;
    if (!py && !java && strcmp(b, "node") && strcmp(b, "ruby") && strcmp(b, "perl")) return 0;
    kai_proc pr;
    if (kai_proc_read_fast(pid, &pr) != 0) return 0;
    const char *const *av = (const char *const *)pr.argv;
    int found = 0;
    if (py) {   /* python -m <module>: the module name (no slash) */
        for (int i = 1; i + 1 < pr.argc && av[i]; i++)
            if (!strcmp(av[i], "-m") && av[i + 1]) { snprintf(out, n, "%s", av[i + 1]); found = 1; break; }
            else if (!strcmp(av[i], "-c")) break;
    }
    if (!found) {
        const char *arg = kai_node_script_arg(av, pr.argc);
        char real[4096] = "";
        if (arg && arg[0] == '/' && realpath(arg, real)) { snprintf(out, n, "%s", real); found = 1; }
        else if (arg && java) { snprintf(out, n, "%s", arg); found = 1; }   /* classpath / jar (gradle wrapper) */
    }
    kai_proc_free(&pr);
    return found;
}

/* ---- storage-wall-free session discovery (S-redesign item 1) ---- */
#ifdef __APPLE__
/* Session scan (perf-tuned + classified). ONE fast pass over all processes (no
 * per-process code-signing lookup), building an in-memory table; agent roots,
 * nesting, host app and child counts come from in-memory ancestry walks. Each
 * agent process is classified (session / nested / background / orphan) so the
 * daemon/supervisor and nested agents are not counted as interactive sessions. */
static const struct { const char *mark, *name; } HOST_APPS[] = {
    {"/Terminal.app/", "Terminal"}, {"/iTerm.app/", "iTerm"},
    {"/Cursor.app/", "Grok Build"}, {"/Grok Build.app/", "Grok Build"}, {"/Visual Studio Code.app/", "VS Code"},
    {"/WezTerm.app/", "WezTerm"}, {"/Alacritty.app/", "Alacritty"},
    {"/kitty.app/", "kitty"}, {"/Warp.app/", "Warp"}, {"/Ghostty.app/", "Ghostty"},
};

typedef struct {
    int pid, parent, is_agent;
    char name[64], exe[1024], cmd[256], tty[24];
    long long started;
} scan_ent;

/* The process's controlling terminal name (e.g. "ttys001"), or "" if none. */
static void proc_tty(int pid, char *out, size_t n) {
    if (n) out[0] = '\0';
    struct kinfo_proc kp;
    size_t sz = sizeof kp;
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    if (sysctl(mib, 4, &kp, &sz, NULL, 0) == 0 && sz > 0) {
        dev_t t = kp.kp_eproc.e_tdev;
        if (t != NODEV && t != (dev_t)-1) {
            char *name = devname(t, S_IFCHR);
            if (name) snprintf(out, n, "%s", name);
        }
    }
}

int kai_sessions_scan(const kai_policy *p, kai_session **out, int *n) {
    *out = NULL; *n = 0;
    if (!p) return 0;
    int bytes = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (bytes <= 0) return 0;
    int maxp = bytes / (int)sizeof(pid_t) + 32;
    pid_t *pids = calloc((size_t)maxp, sizeof(pid_t));
    if (!pids) return 0;
    int got = proc_listpids(PROC_ALL_PIDS, 0, pids, maxp * (int)sizeof(pid_t));
    int np = got / (int)sizeof(pid_t);
    if (np > maxp) np = maxp;

    scan_ent *tab = calloc((size_t)(np > 0 ? np : 1), sizeof *tab);
    if (!tab) { free(pids); return 0; }
    int nt = 0;
    for (int i = 0; i < np; i++) {
        int pid = pids[i];
        if (pid <= 1) continue;
        kai_proc pr;
        if (kai_proc_read_fast(pid, &pr) != 0) continue;
        tab[nt].pid = pid;
        tab[nt].parent = pr.ppid;
        kai_strlcpy(tab[nt].exe, pr.exe, sizeof tab[nt].exe);
        /* join argv into a (truncated) command line for classification markers */
        size_t off = 0;
        for (int a = 0; a < pr.argc && off < sizeof tab[nt].cmd - 1; a++) {
            int w = snprintf(tab[nt].cmd + off, sizeof tab[nt].cmd - off, "%s%s",
                             a ? " " : "", pr.argv[a] ? pr.argv[a] : "");
            if (w < 0) break;
            off += (size_t)w;
        }
        tab[nt].is_agent = kai_agent_match(p, pr.exe, (const char *const *)pr.argv,
                                           pr.argc, "", tab[nt].name, sizeof tab[nt].name);
        kai_proc_free(&pr);
        nt++;
    }
    free(pids);

    /* Resolve each entry's parent to a table index (no syscalls after this). */
    for (int i = 0; i < nt; i++) {
        int ppid = tab[i].parent, idx = -1;
        for (int j = 0; j < nt; j++) if (tab[j].pid == ppid) { idx = j; break; }
        tab[i].parent = idx;
    }

    long long now = (long long)time(NULL);
    kai_session *arr = NULL; int count = 0, cap = 0;
    for (int i = 0; i < nt; i++) {
        if (!tab[i].is_agent) continue;
        /* Nested: ANY ancestor is the same agent -> folded into that session. */
        int nested = 0, parent_is_launchd = (tab[i].parent < 0);
        for (int a = tab[i].parent, depth = 0; a >= 0 && depth < 64; a = tab[a].parent, depth++) {
            if (tab[a].is_agent && strcmp(tab[a].name, tab[i].name) == 0) { nested = 1; break; }
        }
        if (nested) continue;   /* shown inside its parent session, not counted */

        char tty[24] = "";
        proc_tty(tab[i].pid, tty, sizeof tty);
        long long started = 0;
        struct proc_bsdinfo bi;
        if (proc_pidinfo(tab[i].pid, PROC_PIDTBSDINFO, 0, &bi, sizeof bi) == (int)sizeof bi)
            started = (long long)bi.pbi_start_tvsec;
        long long age = started > 0 ? now - started : 0;

        /* Item 2: an IDE agent (Cursor, Zed, …) is a HOST, not a background
         * service. Its sessions are its open workspaces — the distinct working
         * directories of its child processes — so one long-lived app process
         * becomes one session per window/workspace. */
        if (kai_agent_product_kind(tab[i].name) == KAI_AGENT_IDE) {
            /* Skip the IDE's helper processes (renderer/GPU/plugin host); the
             * main app process carries the workspaces. */
            if (strstr(tab[i].exe, "Helper") || strstr(tab[i].exe, "(GPU)") ||
                strstr(tab[i].exe, "(Renderer)") || strstr(tab[i].exe, "(Plugin)"))
                continue;
            const char *home = getenv("HOME");
            char ws[16][1024]; int nws = 0;
            for (int j = 0; j < nt && nws < 16; j++) {
                int isdesc = (j == i);
                for (int a = tab[j].parent, d = 0; !isdesc && a >= 0 && d < 64; a = tab[a].parent, d++)
                    if (a == i) isdesc = 1;
                if (!isdesc) continue;
                struct proc_vnodepathinfo v;
                if (proc_pidinfo(tab[j].pid, PROC_PIDVNODEPATHINFO, 0, &v, sizeof v) <= 0) continue;
                const char *cwd = v.pvi_cdir.vip_path;
                if (!cwd[0] || !strcmp(cwd, "/") || (home && !strcmp(cwd, home))) continue;
                int dup = 0;
                for (int k = 0; k < nws; k++) if (!strcmp(ws[k], cwd)) { dup = 1; break; }
                if (!dup) kai_strlcpy(ws[nws], cwd, sizeof ws[0]), nws++;
            }
            char hostname[64];
            kai_agent_display_name(tab[i].name, hostname, sizeof hostname);
            int emit_n = nws > 0 ? nws : 1;
            for (int w = 0; w < emit_n; w++) {
                kai_session s;
                memset(&s, 0, sizeof s);
                snprintf(s.id, sizeof s.id, "scan-%d-%d", tab[i].pid, w);
                kai_strlcpy(s.agent, tab[i].name, sizeof s.agent);
                s.root_pid = tab[i].pid;
                s.source = KAI_SESS_SCAN;
                s.kind = KAI_KIND_SESSION;      /* a host workspace is a session */
                s.started_utc = started;
                kai_strlcpy(s.host_app, hostname, sizeof s.host_app);
                kai_strlcpy(s.project, nws > 0 ? ws[w] : "(IDE host)", sizeof s.project);
                if (count == cap) {
                    int nc = cap ? cap * 2 : 8;
                    kai_session *na = realloc(arr, (size_t)nc * sizeof *na);
                    if (!na) break;
                    arr = na; cap = nc;
                }
                arr[count++] = s;
            }
            continue;
        }

        int kind = kai_classify_session(tab[i].cmd, tty[0] != '\0', parent_is_launchd, age, 0);

        kai_session s;
        memset(&s, 0, sizeof s);
        snprintf(s.id, sizeof s.id, "scan-%d", tab[i].pid);
        kai_strlcpy(s.agent, tab[i].name, sizeof s.agent);
        s.root_pid = tab[i].pid;
        s.source = KAI_SESS_SCAN;
        s.kind = kind;
        s.started_utc = started;
        kai_strlcpy(s.tty, tty, sizeof s.tty);
        struct proc_vnodepathinfo vp;
        if (proc_pidinfo(tab[i].pid, PROC_PIDVNODEPATHINFO, 0, &vp, sizeof vp) > 0)
            kai_strlcpy(s.project, vp.pvi_cdir.vip_path, sizeof s.project);
        for (int a = tab[i].parent, depth = 0; a >= 0 && depth < 40; a = tab[a].parent, depth++) {
            int found = 0;
            for (size_t k = 0; k < sizeof HOST_APPS / sizeof HOST_APPS[0]; k++)
                if (strstr(tab[a].exe, HOST_APPS[k].mark)) {
                    kai_strlcpy(s.host_app, HOST_APPS[k].name, sizeof s.host_app); found = 1; break;
                }
            if (found) break;
        }
        for (int j = 0; j < nt; j++) {
            if (j == i) continue;
            for (int a = tab[j].parent, depth = 0; a >= 0 && depth < 64; a = tab[a].parent, depth++)
                if (a == i) { s.child_count++; break; }
        }
        if (count == cap) {
            int nc = cap ? cap * 2 : 8;
            kai_session *na = realloc(arr, (size_t)nc * sizeof *na);
            if (!na) break;
            arr = na; cap = nc;
        }
        arr[count++] = s;
    }
    free(tab);
    *out = arr; *n = count;
    return count;
}

#else
int kai_sessions_scan(const kai_policy *p, kai_session **out, int *n) {
    (void)p; *out = NULL; *n = 0; return 0;
}
#endif

