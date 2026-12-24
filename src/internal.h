/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
#ifndef KAI_INTERNAL_H
#define KAI_INTERNAL_H

#include "kai.h"
#include <regex.h>
#include <stdarg.h>
#include <stdio.h>

/* ---- growable string buffer ---- */
typedef struct {
    char *p;
    size_t len, cap;
    int oom;
} sb_t;

void sb_init(sb_t *b);
void sb_add(sb_t *b, const char *s, size_t n);
void sb_adds(sb_t *b, const char *s);
void sb_addf(sb_t *b, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;
char *sb_take(sb_t *b); /* returns owned string ("" if empty), resets b */
void sb_free(sb_t *b);

/* ---- small helpers ---- */
char *kai_read_stream(FILE *f, size_t max, size_t *outlen);
char *kai_read_file(const char *path, size_t max, size_t *outlen);
char *kai_expand_home(const char *path); /* ~ and $HOME; caller frees */
char *kai_normalize_path(const char *path, const char *cwd); /* absolute, no . / .. */
void kai_strlcpy(char *dst, const char *src, size_t n);
const char *kai_exe_path(void);
const char *kai_policy_file(void); /* $KAI_POLICY or <kai home>/policy */

/* Release builds (make kai-release, the Preview package, the app's Release
 * configuration) ignore KAI_HOME and KAI_POLICY from the environment; dev and
 * test builds honour them. */
#ifdef KAI_RELEASE
#define KAI_ENV_OVERRIDES 0
#else
#define KAI_ENV_OVERRIDES 1
#endif
int kai_cmd_demo(int argc, char **argv);
int kai_cmd_allow(int argc, char **argv);
int kai_cmd_allow_file(int argc, char **argv);
int kai_cmd_allow_fetch(int argc, char **argv);
int kai_cmd_allow_mcp(int argc, char **argv);
int kai_cmd_allow_upload(int argc, char **argv);
int kai_cmd_allow_capture(int argc, char **argv);
int kai_cmd_block(int argc, char **argv);
int kai_cmd_rules(int argc, char **argv);
int kai_cmd_undo(int argc, char **argv);
/* An earlier Kai's Chrome helper (Chrome support was removed in 0.2.0-preview.1). */
int kai_browser_legacy_present(void);
int kai_browser_legacy_remove(int verbose);

char *kai_codex_home(void);       /* $CODEX_HOME or ~/.codex; caller frees */
char *kai_codex_hooks_path(void); /* <codex home>/hooks.json; caller frees */

/* ---- policy internals ---- */
typedef enum { RULE_CONTENT = 0, RULE_INJECTION, RULE_UPLOAD } rule_kind;

typedef struct {
    char name[KAI_NAME_MAX];
    kai_action action;
    char *replacement; /* for KAI_ACT_REPLACE */
    regex_t re;
    int compiled;
    /* optional second check on a match; returns 0 to ignore it */
    int (*validate)(const char *match, size_t len);
} kai_rule;

/* Shell command reader (shell.c): calls on_cmd for every simple command
 * (quotes resolved, $(), ``, sh -c and eval included) and on_text for
 * heredoc bodies that don't feed a shell. Nothing is executed. */
typedef void (*kai_shell_cmd_fn)(char **argv, int argc, void *ud);
typedef void (*kai_shell_text_fn)(const char *text, void *ud);
void kai_shell_walk(const char *cmd, kai_shell_cmd_fn on_cmd, kai_shell_text_fn on_text, void *ud);
/* Index of the command actually run, past VAR=value and sudo/env/nohup/...
 * wrappers; argc if there is none. */
int kai_shell_command_start(char **argv, int argc);
/* One line per pipeline: "name args | name args" (see shell.c). Caller frees. */
char *kai_shell_view(const char *cmd);

/* Windows command lines (winshell.c): a PowerShell or cmd.exe command as the
 * bash lines the checks above read (paths '/'-separated, %VAR% and $env:VAR
 * expanded, nested powershell -c / -EncodedCommand / cmd /c read too). NULL
 * if nothing was read. Caller frees. */
char *kai_winshell_translate(const char *cmd);
/* A destructive Windows command (Remove-Item -Recurse -Force, del /s /q,
 * rd /s, format, diskpart, shadow-copy deletion, cipher /w): 1 and what. */
int kai_winshell_destructive(const char *cmd, char *what, size_t n);

/* A check can skip a rule the user made an exception for: return 1 to skip. */
typedef int (*kai_skip_fn)(const char *rule, void *ud);
/* kai_command_touches_protected / kai_command_looks_like_upload, skipping
 * rules skip() says are exempt, and (upload) copying the matched text. */
int kai_command_touches_protected_skip(const kai_policy *p, const char *cmd, const char *cwd,
                                       char *why, size_t whylen, kai_skip_fn skip, void *ud);
/* ... as seen by `agent` (NULL = any): its own state is exempt from name rules. */
int kai_command_touches_protected_as(const kai_policy *p, const char *agent, const char *cmd,
                                     const char *cwd, char *why, size_t whylen,
                                     kai_skip_fn skip, void *ud);
int kai_upload_match(const kai_policy *p, const char *cmd, char *why, size_t whylen,
                     char *match, size_t matchlen, kai_skip_fn skip, void *ud);
/* For the activity log: every rule match hidden, whatever its action (scan
 * leaves block/warn matches in place). NULL when secret detection is off,
 * because then nothing can be safely redacted. Caller frees. */
void kai_audit_suppress(int on);
int kai_policy_file_secret_ask(const kai_policy *p);
int kai_policy_upload_ask(const kai_policy *p);
int kai_policy_destructive_on(const kai_policy *p);
/* install.c: the Codex/Cursor hook command on Windows (exposed for tests) */
void kai_win_hook_command(char *cmd, size_t n, const char *exe, const char *shortp, const char *agent);

/* Live health of an integration (src/health.c). ok=1: protection works now.
 * ok=0 with problem "": not installed. ok=0 with problem: installed, broken. */
typedef struct {
    int ok;
    char problem[300];
} kai_health;
void kai_health_agent(const char *agent, const char *config, kai_health *h);
/* A hook entry's command as one line: "command" plus any exec-form "args"
 * (Claude Code on Windows), so " hook <agent>" finds both forms. */
struct cJSON;
void kai_hook_entry_text(const struct cJSON *e, char *out, size_t n);
char *kai_redact_for_log(const kai_policy *p, const char *text);
/* Kai's own protection (its settings, the agents' hook files): never exempt. */
int kai_rule_is_builtin(const char *rule);
/* Has the user made an exception ("exempt <rule> <glob>") covering target? */
int kai_policy_exempt(const kai_policy *p, const char *rule, const char *target);
int kai_policy_audit_context(const kai_policy *p); /* store redacted excerpts? */

/* validator for "password = …"-style matches (scan.c) */
int kai_plausible_secret_value(const char *match, size_t len);
/* validator for explicit "password: …" fields: any non-placeholder value */
int kai_plausible_password_value(const char *match, size_t len);
/* validator for the private_key_block rule: real key material after the header? */
int kai_pem_rule_validate(const char *match, size_t len);
int kai_plausible_token(const char *match, size_t len);    /* 0: a cut-off, repeated or worded stand-in */
int kai_plausible_db_url(const char *match, size_t len);   /* 0: a variable, a stock password or localhost */

#define KAI_MAX_LIST 256

struct kai_policy {
    char source[512];
    int nunknown;             /* directives this version doesn't know (A.6b) */
    char unknown_first[64];
    kai_rule *rules;
    int nrules, caprules; /* content rules, in order */
    kai_rule *inj;
    int ninj, capinj; /* prompt-injection patterns */
    kai_rule *upl;
    int nupl, capupl; /* upload / remote-code patterns */
    char *protect[KAI_MAX_LIST];
    int nprotect; /* expanded patterns */
    char *allow[KAI_MAX_LIST];
    int nallow;
    kai_action builtin_secrets;
    kai_action prompt_action;
    kai_action file_secret_action;
    kai_action upload_action;
    int file_secret_ask; /* "ask": the agent asks the user (Claude Code), else block */
    int upload_ask;
    int fetch_block;     /* on_fetch block: the fetch tool needs a kai allow-fetch */
    int destructive_on;  /* on_destructive_command ask|block: Windows shells only; off by default */
    int injection_on;
    size_t max_scan;
    /* network wall */
    kai_egress_mode egress_mode;
    int failsafe;        /* G5: built-in defaults because no policy could be loaded */
    char *egress_allow[KAI_MAX_LIST];
    int negress;
    char *egress_block[KAI_MAX_LIST];   /* 0.5.1 block list entries (egress_block lines) */
    int negress_block;
    /* storage wall */
    kai_storage_mode storage_mode;
    unsigned storage_groups_off;   /* 2.0: storage_off <group-key> lines (kai_sw_groups_off_mask) */
    /* agent identities: "exe", "arg" or "team" patterns */
    struct {
        char name[32];
        char kind[8];
        char *pattern;
    } agents[KAI_MAX_LIST];
    int nagents;
    /* MCP tool policy: server + tool ("*" = any tool on that server) -> action.
     * Matched most-specific first; no match = ask (a decision card). */
    struct {
        char server[64];
        char tool[64];
        kai_action action;
    } mcp[KAI_MAX_LIST];
    int nmcp;
    int gateway_port;
    /* the user's exceptions: rule name + glob over the command */
    struct {
        char rule[KAI_NAME_MAX];
        char *pattern;
    } exempt[KAI_MAX_LIST];
    int nexempt;
    int audit_context;
    int watch_files;       /* Windows Watch: record agent opens of protected files ("Seen"); off by default */
    int record_activity;   /* 0.4: activity recorder (record_activity on|off), on by default since 0.4.1 */
};

/* ---- process inspection (proc.c) ---- */
typedef struct {
    int pid, ppid;
    char exe[1024];
    char team[32];  /* code-signing Team ID, "" if unsigned / unknown */
    char **argv;    /* owned */
    int argc;
} kai_proc;
int kai_proc_read(int pid, kai_proc *out); /* 0 on success */
int kai_proc_read_fast(int pid, kai_proc *out); /* like kai_proc_read but skips the Team ID (no code-signing lookup) */
void kai_proc_free(kai_proc *pr);
/* Platform layer (Linux: /proc; Windows: Toolhelp32 and the PEB command line). */
int kai_plat_proc_read(int pid, kai_proc *out);
void kai_plat_pid_exe(int pid, char *out, size_t n);

/* Agent Control: live interactive sessions working now (a command or hook in
 * the last 15 minutes). The one count for the popover and `kai status`. */
int kai_sessions_working_count(void);


/* C4: re-run the shell-command checks for `kai why` (hooks.c). */
/* 2.0 ".env: use, not see" hooks (src/hooks_envmask.c), Claude Code only. */
struct cJSON;
int kai_envmask_tools(const char *source);   /* file tools and results masked (see hooks_envmask.c) */
int kai_envmask_active(const char *source);   /* Claude Code runs commands through kai-shell */
int kai_envmask_skips_rule(const char *source, const char *rule);
int kai_envmask_pretool(const struct cJSON *root, const char *source, const char *cwd, const char *session);
void kai_envmask_posttool(const struct cJSON *root);
void kai_envmask_cleanup(const char *path);
/* §3: the project's .env values and high-confidence token formats hidden in
 * every string of v (in place, through kai-mask --filter run in cwd). The
 * number of strings changed; 0 leaves v as it was. Never logs a value. */
int kai_envmask_mask_json(struct cJSON *v, const char *cwd);
/* Claude Code PostToolUse: a masked copy of tool_response for Grep, Glob,
 * Read (not .env), WebFetch, WebSearch and mcp__* when it held a value, else
 * NULL. Caller owns it (hookSpecificOutput.updatedToolOutput). */
struct cJSON *kai_envmask_posttool_mask(const struct cJSON *root, const char *source, const char *cwd);
int kai_cmd_env(int argc, char **argv);       /* kai env add NAME=value */
int kai_cmd_run(int argc, char **argv);       /* preview.3: kai run -- <command> */
int kai_cmd_show(int argc, char **argv);      /* preview.3: kai show <file> */
int kai_stop_note(const char *agent, long long since, char *out, size_t n);   /* since 0: the last 2 minutes */
int kai_cmd_stop_note(int argc, char **argv);   /* kai-mask, after a `kai run` that Kai stopped something in */
int kai_cmd_mask_record(int argc, char **argv);   /* preview.3: kai-mask's record of what it hid */
int kai_envmask_kai_command(const char *cmd);  /* kai run / show / env add: Kai's own way to .env */
int kai_envmask_is_env_rule(const char *rule);
int kai_envmask_env_token(const char *cmd, char *out, size_t n);
void kai_envmask_agent_deny(const char *path, const char *cwd, char *out, size_t n);
int kai_hook_recheck_command(const kai_policy *p, const char *agent, const char *cmd, const char *cwd,
                             char *rule, size_t n);
/* Phase 5: kai not-right / kai stats (stats.c). */
int kai_cmd_not_right(int argc, char **argv);
int kai_cmd_why_decision(int argc, char **argv);
/* 0.4 activity recorder (activity.c): one metadata line per hook call when
 * `record_activity on`. Never arguments, contents or full commands. */
int kai_policy_record_activity(const kai_policy *p);
int kai_policy_watch_files(const kai_policy *p);
int kai_audit_suppressed(void);   /* audit.c: a health probe is running */
/* ksession: Kai's own session key for the calling agent (its ES session id or
 * "pid-<root>"), the key `kai snapshot` lists as activity_keys; NULL if none. */
void kai_activity_record(const kai_policy *p, const char *agent, const char *session, const char *ksession,
                         const char *cwd, const char *tool, const char *op, const char *path, const char *cmd,
                         const char *mcp_server, const char *decision);
void kai_activity_cmd0(const char *cmd, char *out, size_t n);
int kai_cmd_activity(int argc, char **argv);
int kai_cmd_stats(int argc, char **argv);

/* S7: blank Kai's canonical fake test tokens in a file's text (scan.c). */
void kai_blank_test_fakes(char *t);

/* 0.5.1: is host (or a parent domain) blocked for agent by a live reach rule
 * (kai block, agent "*" or this agent)? Cached on the rules file's identity,
 * for the network extension's per-flow checks. Fills why with the rule's host. */
int kai_agent_reach_blocked(const char *agent, const char *host, char *why, size_t whylen);

#endif
