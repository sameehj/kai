/*
 * Kai — open-source security layer for AI agents.
 * Copyright (C) 2026 The Kai Authors.
 * SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * This is the public, embeddable C API of libkai. Everything else in the
 * project (hooks, CLI, installer) is built on these functions.
 */
#ifndef KAI_H
#define KAI_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KAI_VERSION "2.0.1"

/* Where the package installs Kai (Nov 15). The program lives in a root-owned
 * folder: /usr/local/bin is often owned by the user (Homebrew), so any program
 * the user runs could delete or replace a kai there. /usr/local/bin/kai is
 * only a symlink to it, for the Terminal. The launcher agents' hooks call runs
 * KAI_PROGRAM_PATH directly. */
#define KAI_PROGRAM_DIR "/Library/Application Support/Kai/bin"
#define KAI_PROGRAM_PATH KAI_PROGRAM_DIR "/kai"
#define KAI_CLI_LINK "/usr/local/bin/kai"
#define KAI_HOOK_LAUNCHER "/usr/local/libexec/kai-hook"
#define KAI_PACKAGE_ID "io.github.sameehj.kai.preview"
#define KAI_MISSING_MSG "Kai is missing: its checks are off. Reinstall Kai or run kai uninstall."
/* MAJOR.MINOR.PATCH[-preview.N]; a pre-release is older than its release. */
int kai_version_cmp(const char *a, const char *b);

/* What to do when a rule matches. Ordered by severity. */
typedef enum {
    KAI_ACT_NONE = 0,
    KAI_ACT_WARN = 1,    /* log only, text unchanged                 */
    KAI_ACT_REPLACE = 2, /* swap the match for policy-defined text   */
    KAI_ACT_REDACT = 3,  /* swap the match for a [REDACTED…] marker  */
    KAI_ACT_BLOCK = 4    /* refuse the whole action / request        */
} kai_action;

#define KAI_MAX_HITS 64
#define KAI_NAME_MAX 64

typedef struct {
    char rule[KAI_NAME_MAX];
    kai_action action;
    int count;
} kai_hit;

/* Summary of one scan. Never contains the matched secret itself. */
typedef struct {
    kai_hit hits[KAI_MAX_HITS];
    int nhits;
    kai_action worst;
    int skipped; /* text too large to scan */
} kai_report;

typedef struct kai_policy kai_policy;

/* Load the policy. path == NULL means $KAI_POLICY, then ~/.kai/policy,
 * then the built-in defaults. Returns NULL and fills err on a parse error. */
kai_policy *kai_policy_load(const char *path, char *err, size_t errlen);
/* Spec v2.1 A.6b, honest scope: Kai records the policy's fingerprint when it
 * writes it and compares on demand. A process with the user's permissions can
 * change both, so this detects some outside changes, never all. */
enum { KAI_POLICY_OK = 0, KAI_POLICY_CHANGED = 1, KAI_POLICY_MISSING = 2,
       KAI_POLICY_UNREADABLE = 3, KAI_POLICY_NO_RECORD = 4 };
void kai_policy_record_fingerprint(void);
int kai_policy_integrity(char *detail, size_t n);
/* Directives this version doesn't know: count, and the first one's name. */
int kai_policy_unknown(const kai_policy *p, char *first, size_t n);
kai_policy *kai_policy_from_string(const char *text, char *err, size_t errlen);
/* NEVER-RERUN fix 4: an agent's TCP connection that needs a decision is held
 * (paused), not dropped, while the card waits. 1 resume (allow), 0 drop,
 * -1 keep waiting. Keep blocked wins; a dismissed card or the timeout drops;
 * never resumed within 250 ms of pausing (Apple's pause/resume race). */
#define KAI_PAUSE_TIMEOUT 120.0
int kai_pause_verdict(int grant_allows, int kept_blocked, int pending_exists, double waited, double timeout);
/* preview.3 (recognise every agent, behaviour): a known AI service's host,
 * or a local model port on this Mac (Ollama 11434, LM Studio 1234). */
int kai_ai_service_endpoint(const char *host, const char *ip, int port);
/* A program never asked about: browsers, Apple software (identity
 * "<id> (Apple)" or a system path), Kai itself. */
int kai_ai_question_skip(const char *exe, const char *identity);
/* G5: built-in defaults in Protect, for a wall with no loadable policy. */
kai_policy *kai_policy_builtin_failsafe(void);
int kai_policy_is_failsafe(const kai_policy *p);
void kai_policy_free(kai_policy *p);
const char *kai_policy_source(const kai_policy *p); /* file path or "built-in" */

/* The built-in default policy text (what `kai init` writes). */
const char *kai_default_policy(void);

/* Scan text against content rules. Returns a newly allocated copy with
 * redact/replace/block rules applied (caller frees). rep may be NULL. */
char *kai_scan_text(const kai_policy *p, const char *text, kai_report *rep);

/* Is this path protected (secrets, keys, Kai itself)? cwd resolves relative
 * paths; why receives the matching pattern. Returns 1 if protected. */
int kai_path_protected_resolved(const kai_policy *p, const char *path, char *why, size_t whylen);   /* path from the kernel, not a symlink */
int kai_path_protected(const kai_policy *p, const char *path, const char *cwd,
                       char *why, size_t whylen);

/* Does a shell command touch a protected path? Returns 1 and fills why. */
int kai_command_touches_protected(const kai_policy *p, const char *cmd,
                                  const char *cwd, char *why, size_t whylen);

/* Does a shell command look like it uploads data or pipes remote code into
 * a shell? Returns 1 and fills why with the pattern name. */
int kai_command_looks_like_upload(const kai_policy *p, const char *cmd,
                                  char *why, size_t whylen);

/* Does text contain instructions aimed at an AI agent (prompt injection)?
 * Returns the number of patterns matched; which receives the first name. */
int kai_injection_check(const kai_policy *p, const char *text, char *which,
                        size_t whichlen);

/* Weighs evidence that text addresses an AI agent with instructions, instead
 * of firing on any keyword. Matches inside code blocks, inline code, quoted
 * examples and policy/config lines don't count; phrasing as a command,
 * addressing the agent, and hiding (HTML comments, invisible characters)
 * add weight. snippet holds a short excerpt around the strongest match with
 * secrets already redacted, safe to log. */
#define KAI_INJECTION_WARN 4 /* score at which Kai warns (tuned on tests/corpus) */
typedef struct {
    int score;                 /* 0 = nothing; >= KAI_INJECTION_WARN = warn  */
    int rules;                 /* distinct patterns that matched in prose     */
    int hidden;                /* found in an HTML comment / invisible text   */
    char rule[KAI_NAME_MAX];   /* strongest pattern                           */
    char snippet[240];
} kai_injection_finding;
int kai_injection_assess(const kai_policy *p, const char *text, kai_injection_finding *f);

/* Policy switches used by integrations. */
kai_action kai_policy_prompt_action(const kai_policy *p);      /* block | warn */
kai_action kai_policy_file_secret_action(const kai_policy *p); /* block | warn */
kai_action kai_policy_upload_action(const kai_policy *p);      /* block | ask(=warn) */

/* ---- Network wall: egress allowlist ----
 * Applies to traffic from agent processes (see kai_process_agent). */
typedef enum {
    KAI_EGRESS_OFF = 0,  /* no egress control                              */
    KAI_EGRESS_LOG = 1,  /* allow everything, log non-allowlisted hosts    */
    KAI_EGRESS_BLOCK = 2, /* drop agent traffic to non-allowlisted hosts   */
    /* 0.5.1 "Watch + block my list": log like Watch, and refuse new agent
     * connections to a site on the block list (kai block hosts and
     * `egress_block` entries). Effective in release builds; only strict
     * BLOCK waits for Guard (kai_internet_protect_available). */
    KAI_EGRESS_BLOCKLIST = 3
} kai_egress_mode;

kai_egress_mode kai_policy_egress_mode(const kai_policy *p);   /* effective: release builds never block */
kai_egress_mode kai_policy_egress_requested(const kai_policy *p); /* what the policy file asks for */
int kai_internet_protect_available(void);                         /* 0 in release builds (Watch only) */
/* Is host on the allowlist? An entry matches itself and its subdomains.
 * why receives the matching entry. Hosts are compared case-insensitively. */
int kai_egress_allowed(const kai_policy *p, const char *host, char *why, size_t whylen);

/* Is this connection allowed? host is the name the client asked for (TLS SNI,
 * HTTP Host, or the flow's own name), or NULL when none is known; ip is the
 * remote address (IPv6 may be in brackets); port is the remote port.
 * Loopback (127.0.0.0/8, ::1) is always allowed. Entries may be a host
 * (with its subdomains), an IP address or CIDR range, either with ":port":
 *   example.com  db.example.com:5432  10.0.0.0/8  203.0.113.5:22  [2001:db8::1]:22
 * why receives the matching entry. */
int kai_egress_endpoint_allowed(const kai_policy *p, const char *host, const char *ip, int port,
                                char *why, size_t whylen);
/* Is entry a valid egress_allow value (one of the forms above)? */
int kai_egress_entry_valid(const char *entry);

/* 0.5.1 block list ("Blocked sites"). One list: the hosts the user blocked
 * with `kai block` / Settings -> Internet (reach rules in agent-rules.json,
 * for every agent or one), plus the policy's `egress_block` entries (same
 * forms as egress_allow: host with subdomains, IP, CIDR, optional :port).
 * 1 if the destination is on it, with the matching entry in why. Loopback is
 * never on it. egress_allow never overrides it. */
int kai_egress_blocked(const kai_policy *p, const char *agent, const char *host, const char *ip, int port,
                       char *why, size_t whylen);
/* The network extension's verdict for one new connection: 1 = refuse it
 * (drop immediately, no card) because the mode is KAI_EGRESS_BLOCKLIST, the
 * flow comes from an agent (agent non-NULL) and the destination is on the
 * block list; else 0 (Watch behaviour). Non-agent flows are never refused. */
int kai_egress_blocklist_drop(const kai_policy *p, const char *agent, const char *host, const char *ip, int port,
                              char *why, size_t whylen);
/* How many sites the block list holds (live kai block hosts + egress_block). */
int kai_blocked_sites_count(const kai_policy *p);
/* The policy's own egress_block entries (i from 0); NULL past the end. */
const char *kai_policy_egress_block_entry(const kai_policy *p, int i);

/* Is this protected-path rule one of Kai's built-in self-protection rules
 * (its own ~/.kai, the agents' hook settings) rather than a user secret rule?
 * `rule` is the value kai_path_protected / the storage wall fill into `why`. */
int kai_rule_is_builtin(const char *rule);
/* True if the matched builtin rule is Kai's own home (~/.kai): reads stay
 * blocked for agents (it holds the policy, audit log and approval key). */
int kai_rule_is_kai_home(const char *rule);
/* True if the matched builtin rule is an agent hook-config control path whose
 * READS are safe to allow (so the agent can start and Kai's hooks can load);
 * WRITES to it must still be blocked by the caller (anti-tamper). */
int kai_control_read_allowed(const char *rule);
/* Kai's installed files (program, launcher, Kai.app, shared files, the
 * package receipt): reads and runs are fine; changing them is self-protect. */
int kai_path_is_kai_program(const char *abs_path);
int kai_rule_is_kai_program(const char *rule);
/* Does a shell command delete, move, overwrite or chmod Kai's installed
 * files (or a folder holding them), or forget its package receipt? */
int kai_command_tampers_kai(const char *cmd, const char *cwd);
/* Can any program the user runs switch Kai off? Checks that every folder on
 * the launcher's and the program's path, and both files, are root-owned and
 * not group- or world-writable. 1 = safe; 0 = not, with the first offender
 * described in bad. */
int kai_install_trusted(char *bad, size_t n);
int kai_path_root_only(const char *path, char *bad, size_t n);
/* the installed hook launcher (KAI_HOOK_LAUNCHER; tests may override it in dev builds) */
const char *kai_launcher_path(void);
/* True if `rule` (the value kai_path_protected fills into `why`) is the
 * trust-store class: CA trust bundles (Homebrew ca-certificates, OpenSSL
 * cert bundles, certifi cacert), /etc/ssl, and keychain trust-settings files.
 * Agent READS are allowed (TLS verification needs them); WRITES are blocked but
 * carry the OVERRIDE tier (grant-overridable), since they change which websites
 * the Mac trusts. */
int kai_rule_is_trust_store(const char *rule);
/* Login persistence (~/Library/LaunchAgents, /Library/LaunchAgents,
 * /Library/LaunchDaemons): reads allowed, a write is Ask-level. */
int kai_rule_is_persistence(const char *rule);
/* A public, non-secret file inside a .ssh dir (known_hosts[.old], config, *.pub):
 * agents may READ these; private keys stay protected. 1 if it is one. */
int kai_ssh_public_file(const char *path);
/* A protect rule that matches by name only (*.key, *.pem, id_rsa, .env, …), not
 * a folder/path rule (~/.ssh, ~/.aws). 1 if name-only. */
int kai_rule_is_name_pattern(const char *rule);
/* Is `path` inside `agent`'s own working state (its dot-dir under home,
 * ~/.claude.json, $CODEX_HOME, Cursor's Application Support, ...)? 1 if so. */
int kai_agent_own_state(const char *agent, const char *path, const char *cwd);
/* Phase A item 1: 1 when `rule` (the protect match for `path`) is a blanket
 * name rule and `path` is in the requesting agent's own state, so the agent
 * may use it. Folder rules, builtin control paths and Kai's home: never. */
int kai_own_state_exempt(const kai_policy *p, const char *agent, const char *path,
                         const char *cwd, const char *rule);
/* kai_path_protected, minus the requesting agent's own state (agent may be NULL). */
int kai_path_protected_as(const kai_policy *p, const char *agent, const char *path,
                          const char *cwd, char *why, size_t whylen);
/* Creating a brand-new file whose NAME matches a secret pattern, outside any
 * protected folder, is not a secret access: 1 = allow (and log) this open. Only
 * when o_creat is set and the file does not already exist. */
int kai_new_secret_file(const kai_policy *p, const char *path, int o_creat);
/* 2.0.1: 1 when only the *.pem / *.key name rules (`rule`) protect this file and
 * it was read and holds no private key (kai_key_file_verdict 0). A file that
 * can't be read, or that any other rule protects: 0. */
int kai_key_name_cleared(const kai_policy *p, const char *path, const char *cwd, const char *rule);
/* 2.0.1: 1 when writing `path` would create a new *.pem / *.key file, or a new
 * cacert.pem outside the Mac's own trust folders, that no other rule protects:
 * there is no secret in it yet. Ask only for a write. */
int kai_new_key_file(const kai_policy *p, const char *path, const char *cwd);
/* 2.0.1: is path protected by nothing but *.pem / *.key? */
int kai_key_names_only(const kai_policy *p, const char *path, const char *cwd);
int kai_is_keystore_name(const char *path);
/* 2.0.1: the hook doesn't stop this *.pem / *.key: the running Files check
 * (build 56 or later) sees the file itself and decides, or, when that isn't
 * running, the owner's approvals say the key is open. */
int kai_key_left_open(const kai_policy *p, const char *path, const char *cwd);
/* Is `name` an agent product the storage and network walls recognize? (The
 * policy carries the built-in agent rules both walls classify by.) */
int kai_agent_wall_recognized(const kai_policy *p, const char *name);
/* Number of agent rules (built-ins + policy `agent` lines). */
int kai_policy_agent_count(const kai_policy *p);

/* Agent product kind, from the shipped catalog: how Kai finds its sessions. */
typedef enum {
    KAI_AGENT_CLI = 0,          /* one root process per terminal (Aider, Codex, …) */
    KAI_AGENT_IDE = 1,          /* an app hosting many windows (Cursor, Zed, …) */
    KAI_AGENT_IDE_EXTENSION = 2,/* an agent inside an editor extension (Cline, Copilot) */
} kai_agent_kind;
int kai_agent_product_kind(const char *name);  /* kai_agent_kind; CLI if unknown */
int kai_agent_catalog_verified(const char *name); /* 1 only if checked vs an install */
int kai_agent_has_hooks(const char *name);     /* Kai has a hook integration for it */
const char *kai_agent_coverage_note(const char *name); /* card disclosure, or NULL */

/* ---- MCP tool identity + policy (Step 4) ----
 * An MCP tool call is a (server, tool) pair. Parse Claude Code's
 * "mcp__<server>__<tool>" naming; returns 1 and fills server/tool, 0 if the
 * name is not an MCP tool (then treat it as a normal tool call). */
int kai_mcp_parse_tool(const char *tool_name, char *server, size_t slen,
                       char *tool, size_t tlen);
/* Decide (server, tool) against the policy's `mcp` rules. Most-specific wins;
 * no rule = KAI_ACT_WARN (ask: a decision card). Server descriptions and
 * annotations (readOnlyHint, …) never reach here and never change this. */
kai_action kai_mcp_decide(const kai_policy *p, const char *server, const char *tool);
/* The host a server declares in .mcp.json (a proposal, never authority): lets
 * the approval card offer "also allow <host> for this session". 1 if found. */
int kai_mcp_declared_host(const char *server, const char *cwd, char *out, size_t n);
/* Read the approval key bytes; returns the length read (0 if unavailable). Only
 * the app and the walls may read the key - never kai running in an agent tree. */
size_t kai_approval_key_read(unsigned char *out, size_t cap);
/* The session a process belongs to, from the Kai pid->session map (walks the
 * ancestry). The control service uses this to stamp a request from the caller's
 * audit token, never a payload-supplied id. 1 if found. */
int kai_session_for_pid(int pid, unsigned long long live_pidv, char *out, size_t n);
/* Service side of an MCP call: derive the session from caller_pid, allow (rc 0)
 * if a session grant covers it, else stage a pending card (rc 10). Runs in the
 * app (the only reader of the approval key). */
int kai_mcp_request(int caller_pid, const char *server, const char *tool,
                    const char *host, int verify_signature, char *msg, size_t msglen);

/* How far the user may override Kai's protection of a matched resource. S4 acts
 * on these; the storage/network walls already make non-builtin protections
 * grant-overridable (= OVERRIDE/CONFIRM) and builtin ones not (= NEVER). */
typedef enum {
    KAI_TIER_CONFIRM = 1,    /* a protected path/host: one confirm in the card  */
    KAI_TIER_OVERRIDE = 2,   /* policy block, e.g. the trust store: confirm sheet */
    KAI_TIER_BREAKGLASS = 3, /* private keys / cloud credentials: authentication  */
    KAI_TIER_NEVER = 4       /* Kai's own control store: never overridable        */
} kai_override_tier_t;
/* The override tier for a matched protect rule (the `why` string). */
kai_override_tier_t kai_override_tier(const char *rule);
/* A short human explanation of a protected class for a decision card (e.g. the
 * trust store), or NULL when the rule needs no special wording. */
const char *kai_rule_explanation(const char *rule);
/* True if `path` is Kai's own control store: the policy file, a file under the
 * grants dir, or a file under the pending-policy dir. These must never be
 * writable by an agent-tree process, Kai-signed or not (the storage wall uses
 * this to withhold the Kai-signature exemption from a tagged `kai` process). */
int kai_path_is_control_store(const char *path);
/* The policy store (policy, grants, pending) - writable ONLY by the signed app
 * process in v1. Narrower than the control store: excludes the registry, which
 * the storage extension writes. */
int kai_path_is_policy_store(const char *path);
/* The approval key: only the app may read it (never agent-tree kai). */
int kai_path_is_approval_key(const char *path);
/* preview.2 (Kai blocks itself): an atomic write's temp file names its file. */
void kai_path_strip_tmp(const char *path, char *out, size_t n);
/* A session activity record (resolved, directly in <home>/registry/activity/):
 * the only Kai-home files the signed kai CLI writes under an agent. */
int kai_path_is_activity_record(const char *path);
/* Words for a stopped Kai component; 1 = routine (diagnostics only). */
int kai_component_block_words(const char *path, const char *why, char *kind, size_t kn, char *rule, size_t rn);

/* ---- policy and permission changes (v1) ----
 * The Kai app is the only writer, in-process (kai_policy_dispatch). The CLI
 * shows policy and permissions; for a change it prints "Change this in Kai"
 * and opens the matching Settings page (kai://settings/<page>). */
int kai_policy_dispatch(int argc, char **argv, int caller_is_agent);
const char *kai_settings_page_for(int argc, char **argv);
int kai_cli_change_in_kai(int argc, char **argv);
/* ---- Kai -> agent hints (Item 7): fixed catalog text, never generated ---- */
/* Hint text for a catalog key (git/ssh/scp/gh/aws/gcloud/npm/gpg/docker), or a
 * fallback. Always non-NULL. Phrased as "ask the user to run it", never the agent. */
const char *kai_hint_text(const char *key);
/* The hint key a shell command maps to by the program it runs, or NULL. */
const char *kai_hint_key_for_command(const char *cmd);

/* Identify an XPC caller from its audit token bytes (sizeof(audit_token_t)):
 * validates the signature (anchored to Apple) and fills Team ID, signing id and
 * pid. Returns 1 if valid. Lets the Swift service verify a caller without any
 * SecCode code of its own. */
int kai_audit_token_identity(const void *token, size_t toklen, char *team, size_t tlen,
                             char *signid, size_t slen, int *pid);
int  kai_policy_dispatch(int argc, char **argv, int caller_is_agent);
int  kai_grant_dispatch(int argc, char **argv, int caller_is_agent);
/* True if an Endpoint Security open event's `fflag` denotes a write-capable
 * open. `fflag` is in the kernel FREAD/FWRITE convention, not the O_RDONLY/
 * O_WRONLY/O_RDWR convention; see the definition. The storage wall uses this
 * to tell a read open from a write open. */
int kai_open_is_write(int fflag);
/* Dev-sandbox guard: abort the process if KAI_HOME is unset or resolves to the
 * user's real ~/.kai. Call at the top of every test main() so a test can never
 * run against (and corrupt) the real Kai home. */
void kai_require_sandbox_home(void);
/* 1 if the active Kai home is, or would default to, the user's real ~/.kai
 * (KAI_HOME unset/empty, or set to the real home). Used by the guard above. */
int kai_home_is_real(void);

/* Extract the server name (SNI) from the start of a TLS ClientHello.
 * Returns 1 and fills host if found, 0 if this is not TLS or carries no SNI,
 * -1 if more bytes are needed. Never reads past len. */
int kai_tls_sni(const unsigned char *buf, size_t len, char *host, size_t hostlen);

/* ---- Storage wall: which files agents may open ----
 * The OS layer (macOS Endpoint Security, when Apple grants the entitlement)
 * asks this for every open() by an agent process. The decision itself is
 * plain and testable here, with no OS involved. */
typedef enum {
    KAI_STORAGE_OFF = 0,   /* no file control (default)                      */
    KAI_STORAGE_LOG = 1,   /* allow everything, log agent opens of protected */
    KAI_STORAGE_BLOCK = 2  /* deny agent opens of protected paths            */
} kai_storage_mode;

kai_storage_mode kai_policy_storage_mode(const kai_policy *p);

/* May a process open this path? is_agent says the process is an AI agent or a
 * descendant of one (see kai_process_agent); write says it is opening for
 * write. Returns 1 (allow) or 0 (deny), and fills why with the matching rule
 * when it denies. A non-agent is always allowed. With the wall off or in log
 * mode the answer is always allow (the caller still logs a filled why). Kai's
 * own files (~/.kai) and agent hook settings are always denied to agents in
 * block mode, whatever the policy's allow list says. */
int kai_storage_open_allowed(const kai_policy *p, int is_agent, int write,
                             const char *path, char *why, size_t whylen);

/* ---- Session registry (S1) ----
 * One record per agent session: created at the agent's ROOT exec (keyed on its
 * audit token / pidversion), inherited by descendants (tracked by the ES wall),
 * ended at root exit. Written only by Kai components, under the control store,
 * so an agent tree cannot create or alter one. Backed by one JSON file per
 * session under <home>/registry (file-based and encapsulated behind this API,
 * so the backend can change without touching callers). Authorization never
 * trusts an agent-reported id; a session is established only from what the ES
 * wall observes. */
#define KAI_SESSION_ID_MAX 40
#define KAI_SESSION_PROJ_MAX 1024
typedef struct {
    char id[KAI_SESSION_ID_MAX];
    char agent[32];
    char agent_version[32];
    int root_pid;
    unsigned long long root_pidversion;  /* audit-token pidversion: defeats pid reuse */
    long long started_utc;
    long long ended_utc;                 /* 0 while active                            */
    char project[KAI_SESSION_PROJ_MAX];  /* canonical working dir at root exec        */
    char host_app[64];                   /* Terminal, iTerm, Cursor, ...              */
    char tty[24];                        /* controlling terminal (window/tab), "" none */
    int child_count;                     /* processes under the root (scan sessions)   */
    int source;                          /* kai_session_source: how it was discovered  */
    int kind;                            /* kai_session_kind: session/background/orphan */
} kai_session;

/* How a session was discovered. ES is authoritative (storage wall active); SCAN
 * is the storage-wall-free process scan; both can be present and are merged. */
typedef enum { KAI_SESS_ES = 0, KAI_SESS_SCAN = 1 } kai_session_source;

/* What a discovered agent process actually is. Only SESSION is counted and
 * shown as a session; NESTED is folded into its parent session; BACKGROUND is
 * the agent's supervisor/daemon; ORPHAN is a stale no-tty process. */
typedef enum {
    KAI_KIND_SESSION = 0, KAI_KIND_NESTED = 1, KAI_KIND_BACKGROUND = 2, KAI_KIND_ORPHAN = 3
} kai_session_kind;

/* Pure classifier (testable with fixtures): decide what an agent process is from
 * its command line, whether it has a controlling tty, whether it reparented to
 * launchd, its age, and whether an ancestor is the SAME agent (nested). */
int kai_classify_session(const char *cmdline, int has_tty, int parent_is_launchd,
                         long long age_sec, int nested_in_same_agent);
const char *kai_session_kind_name(int kind);

/* Storage-wall-free session discovery (S-redesign item 1): scan running
 * processes for agent ROOT processes (by the policy's agent rules — code
 * signing / exe / arg), recording start time, working dir, host app and child
 * count. Works with no storage wall. Caller frees *out. */
int kai_sessions_scan(const kai_policy *p, kai_session **out, int *n);
/* 2.0.1: 1 when the owner said this model server isn't an agent. */
int kai_policy_not_agent(const kai_policy *p, const char *exe);
/* 2.0.1: the model servers running now that may run commands on this Mac
 * (kai_model_server_tools), one path each: max rows of 1024 bytes. The number put in out. */
int kai_model_servers_running(const kai_policy *p, char *out, int max);

/* The enforcement label for a session given which walls are observed active.
 * Never claims "protected" for a session no active wall can attribute. */
const char *kai_session_coverage_label(int agent_checks, int internet_level); /* never "Enforced" */
int kai_agent_checks_on(const char *agent);   /* hooks installed and healthy: 1, 0 off, -1 not supported */
/* A registry session is live: not ended, root process running and not a newer
 * process reusing its pid. */
int kai_session_live(const kai_session *s);
/* Session label from measured wall levels (>= 1 covers: Watch or Protect). */
/* Session activity: "working" = a hook event in the last 30 minutes (0.5.3:
 * idle after 30 minutes without one). */
#define KAI_WORKING_WINDOW 1800
int kai_session_working(long long last_active, long long now);
/* A tool call in progress (allowed PreToolUse seen, PostToolUse not yet).
 * since 0 clears. kai_session_busy: in progress for under KAI_WORKING_WINDOW
 * (a call with no end reported doesn't keep a session Working for hours). */
int kai_session_inflight_set(const char *sid, long long since);
int kai_session_busy(const char *sid, long long now);
const char *kai_session_activity_dir(void);
/* Record activity for a session (and the working folder it ran in). */
int kai_session_activity_touch(const char *sid, const char *workspace, long long now);
/* 0.5.3: the agent's own session id (hook "session_id"/"conversation_id")
 * last seen on a Kai session key, and when it was first seen there. One
 * agent process can hold many conversations (/clear, /resume); the card
 * starts with the conversation, not the process. Returns first-seen (0 none). */
int kai_session_agent_sid_set(const char *key, const char *asid, long long now);
long long kai_session_agent_sid_get(const char *key, char *out, size_t n);
/* Last activity of a session, overall (workspace NULL) or in a folder (and below). 0 = never. */
long long kai_session_last_active(const char *sid, const char *workspace);
/* Remove registry records of "(delegated)" processes. Returns the count. */
int kai_sessions_prune_delegated(void);
/* The one status sentence ("Protected · 3 agents working", "Watching only",
 * "Files protection is off", ...). files/internet: 0 off, 1 watch, 2 protect;
 * internet -1 = not verified (left out of the headline); agents < 0 = unknown.
 * Writes into out and returns it. */
/* files = KAI_FILES_NOT_INCLUDED: this build ships no Files wall (Step 6). */
#define KAI_FILES_NOT_INCLUDED (-2)
const char *kai_status_sentence(int files, int internet, int agents, int paused,
                                char *out, size_t n);
/* The Kai app group (Team-ID-prefixed; matches the entitlements). */
#define KAI_APP_GROUP "KD446VDTM2.io.github.sameehj.kai"
/* A wall's VERIFIED level from its root-owned heartbeat: 2 block, 1 log, 0 off,
 * -1 not verified. Never inferred from the policy. */
int kai_wall_observed_level(const char *wall);
/* preview.5: what a running extension is really doing, for every place that
 * shows a status. Only KAI_WALL_TRUE_OK may be called "On" or "Protected". */
enum {
    KAI_WALL_TRUE_NONE = 0,       /* no verified heartbeat */
    KAI_WALL_TRUE_NO_ACCESS,      /* running, without Full Disk Access */
    KAI_WALL_TRUE_OLD,            /* an older build than the one Kai.app carries */
    KAI_WALL_TRUE_LIMITED,        /* not used since preview.5: Kai never relaxes a check by itself */
    KAI_WALL_TRUE_OK
};
/* running: the heartbeat's build ("" = too old to say). bundled: 0 = unknown. */
int kai_wall_truth_of(int level, const char *running, int bundled, const char *es, const char *valve, int app_missing);
int kai_wall_truth(const char *wall);             /* "storage" | "network", on this Mac */
int kai_wall_running_build(const char *wall);     /* -1 no heartbeat, 0 running but too old to say */
/* The build of the extension `id` inside the app, by its identifier; 0 if it isn't there. */
int kai_bundled_extension_build(const char *app, const char *id);
#define KAI_FILES_EXTENSION_ID "io.github.sameehj.kai.storage"
#define KAI_INTERNET_EXTENSION_ID "io.github.sameehj.kai.network"
/* B3: wall state words for Settings: not installed · off · starting ·
 * watching · protecting · unhealthy. */
enum { KAI_WALL_OS_NOT_INSTALLED = 0, KAI_WALL_OS_OFF = 1, KAI_WALL_OS_STARTING = 2,
       KAI_WALL_OS_ON = 3, KAI_WALL_OS_FAILED = 4 };
const char *kai_wall_state_word(int os, int level);
/* B4: the loaded policy's fingerprint (12 hex of SHA-256, or "built-in"); the
 * walls put it in their heartbeat so status can say whether they run the
 * current policy. */
void kai_policy_fingerprint(char *out, size_t n);
/* A field from a wall's verified heartbeat, as text. 1 found, else 0. */
int kai_heartbeat_field(const char *wall, const char *key, char *out, size_t n);
/* Verify one heartbeat file: owned by `owner`, not group/world-writable, fresh
 * (30 s), naming `wall`. Level as above, -1 if any check fails. */
int kai_heartbeat_level(const char *path, const char *wall, uid_t owner);
/* Pause as a visible state: NONE, PENDING (marker written, the wall hasn't
 * confirmed it - "Pausing…"), ACTIVE (marker + the wall's verified heartbeat
 * lists it). sid NULL = the global pause. */
enum { KAI_PAUSE_NONE = 0, KAI_PAUSE_PENDING = 1, KAI_PAUSE_ACTIVE = 2 };
int kai_pause_state(const char *sid, long long now);
/* 2.0.1: which parts that are on haven't confirmed the pause yet: 0 = all did. */
enum { KAI_PAUSE_WAIT_FILES = 1, KAI_PAUSE_WAIT_INTERNET = 2 };
int kai_pause_waiting(int files_on, int internet_on);
int kai_pause_waiting_at(const char *files_hb, const char *net_hb, uid_t owner, int files_on, int internet_on);
/* A key file in a temp folder, protected by its name alone: an agent may
 * delete it. path must be absolute (macOS's own temp folders only). */
int kai_temp_key_file(const kai_policy *p, const char *path, const char *cwd);
/* One Kai: the release instance is /Applications/Kai.app signed by this team;
 * only it hosts the control service. */
#define KAI_RELEASE_TEAM "KD446VDTM2"
int kai_app_is_release(const char *bundle_path, const char *team);
/* May this Kai-signed process open the approval key? (exact signing id + Team
 * ID + location; the app r/w, the network extension read-only, nothing else) */
int kai_approval_key_access(const char *signing_id, const char *team, const char *exe, int write);
/* Exclusive single-instance lock; fd to keep open, or -1 (held / can't open). */
int kai_app_lock_acquire(const char *path);
/* Anything paused (Kai or any session)? For the menu-bar icon. */
int kai_any_pause_active(long long now);
int kai_pause_state_at(const char *heartbeat, uid_t owner, const char *sid, long long now);
/* Where the (sandboxed) network extension writes its heartbeat: the console
 * user's app-group container. */
const char *kai_network_heartbeat_path(void);

/* ---- One Kai, one state (L3) ----------------------------------------------
 * On, Paused or Off, shared by the app, both extensions and the hooks.
 *  - Off: only the signed, installed Kai app sets it, after owner
 *    authentication. The marker <home>/state-off is in the policy store (the
 *    storage wall lets only the installed app write it) and is signed with the
 *    approval key, so a hand-written file is not Off. A missing app is never Off.
 *  - Paused: the existing time-boxed wall pause (kai_wall_paused).
 *  - On: everything else. The app clears Off when it opens. */
enum { KAI_STATE_ON = 0, KAI_STATE_PAUSED = 1, KAI_STATE_OFF = 2 };
const char *kai_state_off_path(void);
/* "off <epoch> <hmac64>" for `at`; pure (tests). */
void kai_state_off_format(long long at, const unsigned char *key, size_t keylen, char *out, size_t n);
/* 1 when text is a valid Off marker for key; pure (tests). */
int kai_state_off_verify(const char *text, const unsigned char *key, size_t keylen);
/* App only: off=1 writes the signed marker, off=0 removes it. 0 on success,
 * -1 when the approval key is missing or the write failed. */
int kai_state_off_write(int off);
int kai_state_off(void);                          /* 1: a valid signed Off marker exists */
int kai_state_current(long long now);             /* OFF > PAUSED > ON */
/* preview.2: Kai's state as the storage extension publishes it in its
 * verified (root-owned, fresh) heartbeat, for processes an agent runs (kai-mask,
 * kai hook): they never open Kai's home for it (the pause markers, the signed
 * Off marker, the approval key). -1 = no verified heartbeat. */
int kai_state_observed(void);
const char *kai_state_word_shown(int state);      /* the same, but "not fully on" for an old build or the safety valve */
const char *kai_state_word(int state);            /* "On", "Paused", "Off" */

/* The app's heartbeat (<home>/registry/app-alive: an epoch, every 5 s). The
 * registry is agent-unwritable. Age in seconds, or -1 when absent. */
#define KAI_APP_MISSING_AFTER_S 30
const char *kai_app_heartbeat_path(void);
int kai_app_heartbeat_write(long long now);
long long kai_app_heartbeat_age(long long now);
int kai_app_missing(long long now);               /* no heartbeat, or older than 30 s */

/* ---- Storage safety valve (ship-live §1) -----------------------------------
 * The storage extension measures itself and drops from Protect to Record only
 * for 10 minutes (then retries Protect) on: a deadline miss; rolling p99 AUTH
 * response time over 5 ms for 60 s; its own CPU over 25% of one core for 60 s.
 * After three degrades in one day it stays in Record only for the rest of that
 * day and asks for Repair. While degraded, the critical categories
 * (kai_valve_critical) stay denied for Agent and Indeterminate processes. */
#define KAI_VALVE_P99_MS      5.0
#define KAI_VALVE_CPU_PCT    25.0
#define KAI_VALVE_SUSTAIN_S    60
#define KAI_VALVE_RETRY_S     600
#define KAI_VALVE_MAX_PER_DAY   3
enum { KAI_VALVE_PROTECT = 0, KAI_VALVE_DEGRADED = 1, KAI_VALVE_STUCK = 2 };
typedef struct {
    int mode;                       /* KAI_VALVE_* */
    long long degraded_until;       /* epoch; DEGRADED only */
    int degrades_today;
    long long day;                  /* the day degrades_today counts (caller's day index) */
    long long p99_over_since;       /* 0: not over */
    long long cpu_over_since;
    unsigned long long deadline_misses_seen;
    long long last_at;              /* the last degrade, for the record and diagnostics */
    char last_reason[32];           /* "deadline-miss", "p99", "cpu" */
    double last_p99_ms, last_cpu_pct;
} kai_valve;
void kai_valve_init(kai_valve *v);
/* One tick (every few seconds). day: a day index (local midnight) so the
 * three-a-day count resets. Returns 1 when the mode changed (record it). */
int kai_valve_tick(kai_valve *v, long long now, long long day, double p99_ms, double cpu_pct,
                   unsigned long long deadline_misses_total);
int kai_valve_protecting(const kai_valve *v);     /* 1 in PROTECT */
/* Categories that stay denied (Agent, Indeterminate) while degraded or while
 * the app is missing: private keys and AI logins, plus Kai's own state and
 * agent settings (the never-tier a pause keeps too). */
int kai_valve_critical(int sw_category);
int kai_valve_may_soften_rule(const char *rule);
/* Rolling AUTH response-time window: 12 slots of 5 s, log2-µs histogram.
 * Recording is lock-free (relaxed atomics); percentiles cover the last 60 s. */
void kai_lat_record(unsigned long long ns, long long now);
double kai_lat_p99_ms(long long now);
double kai_lat_p50_ms(long long now);
unsigned long long kai_lat_count(long long now);
void kai_lat_reset(void);

/* ---- Discovery (item 5) ---- */
typedef struct { char exe[1024]; char host[256]; long long last_utc; } kai_discovery;
int kai_host_is_model_api(const char *host);     /* anthropic/openai/google/openrouter/… */
/* 1 when an unrecognized process that contacted a model API also spawns shells
 * -> suggest protecting it. Kai NEVER auto-adds; this only drives a suggestion. */
int kai_looks_like_agent(int contacted_model_api, int spawns_shells, int already_recognized);
/* The network wall records a non-agent's model-API contact (keyed by exe). */
int kai_discovery_record(const char *exe, const char *host);
int kai_discovery_load(kai_discovery **out, int *n);   /* caller frees *out */
void kai_pid_exe(int pid, char *out, size_t n);        /* a pid's executable path */


/* Create or update a session record (idempotent on id). Returns 0 on success.
 * Called by Kai components only; the control store keeps agents out. */
int kai_session_begin(const kai_session *s);
/* Convenience for the ES wall: create a session record from plain C strings
 * (no Swift fixed-array copying). Returns 0 on success. */
int kai_session_record(const char *id, const char *agent, const char *agent_version,
                       int root_pid, unsigned long long root_pidversion,
                       const char *project, const char *host_app, long long started_utc);
/* Mark a session ended (root exit). Returns 0 if updated, -1 if unknown. */
int kai_session_end(const char *id, long long ended_utc);
/* Load all session records, newest-started first. Caller frees *out. */
int kai_sessions_load(kai_session **out, int *n);
/* Fill `out` for one session id. Returns 1 if found, 0 otherwise. */
int kai_session_get(const char *id, kai_session *out);
/* The registry directory: <home>/registry. */
const char *kai_session_dir(void);

/* Descriptive, agent-reported session data (S3), kept APART from the registry
 * so it never drives authorization. Record the session topic (e.g. the first
 * user prompt): it is redacted through `p` and truncated before storage. A
 * report binds only to an ES session id Kai observed; an agent session id
 * already bound to a different ES session is rejected and logged. Returns 0 on
 * success, -1 on reject. */
int kai_session_report_topic(const kai_policy *p, const char *es_session,
                             const char *agent_session, const char *raw_topic);
/* Read the stored (already redacted) topic for an ES session. 1 if present. */
int kai_session_report_get(const char *es_session, char *topic, size_t topiclen);
/* The reports directory: <home>/reports (written by the signed kai hook). */
const char *kai_session_reports_dir(void);

/* Per-session pause (S6): skip Kai for one session for a time-boxed window,
 * auto-resuming when it elapses. `minutes<=0` resumes. The caller consults
 * kai_session_paused only for SOFT-protected resources; never-tier (the control
 * store) still applies while paused. */
int kai_session_paused(const char *session, long long now);
/* The epoch a session's pause expires at, or 0 if not paused (for "Paused until"). */
long long kai_session_pause_until(const char *session);
int kai_session_pause_write(const char *session, long long minutes);

/* ---- Scoped Approvals (M0 engine) ----
 * A grant narrows an existing denial for one verified identity, one resource,
 * one operation, for a bounded time. It can turn a SOFT-protected path into
 * allow, but NEVER an un-exemptable (builtin/control) path such as ~/.kai or an
 * agent's hook config. A grant is honored only if its HMAC verifies under the
 * approval key — which lives in a control-path-protected file the agent cannot
 * read — so an agent that writes a grant file cannot forge consent. See
 * docs/SCOPED_APPROVALS.md. Nothing here changes a wall's live state. */
typedef enum { KAI_OP_READ = 0, KAI_OP_WRITE = 1, KAI_OP_CONNECT = 2,
               KAI_OP_TOOL = 3,   /* 2.0.1: a login tool (kai_tool_*) */
               KAI_OP_KEYS = 4    /* 2.0.1: private keys of one project (records only) */ } kai_grant_op;
typedef enum { KAI_GRANT_PROCESS = 0, KAI_GRANT_ONESHOT = 1 } kai_grant_scope;
typedef enum { KAI_ID_WEAK = 0, KAI_ID_MEDIUM = 1, KAI_ID_STRONG = 2 } kai_identity_strength;

#define KAI_GRANT_RES_MAX 1024
typedef struct {
    char id[40];
    long long created_utc;      /* epoch seconds                               */
    long long expires_utc;      /* epoch seconds; checked at enforcement time  */
    int pid;                    /* subject process                             */
    unsigned long long pidversion; /* audit-token pidversion (defeats pid reuse) */
    char agent[64];             /* classified agent name                       */
    int strength;               /* kai_identity_strength at issue time         */
    char resource[KAI_GRANT_RES_MAX]; /* canonical abs path (realpath) or endpoint */
    int op;                     /* kai_grant_op                                */
    int scope;                  /* kai_grant_scope                             */
    char approved_by[32];       /* "console-user" | "cli" (informational)      */
    int grant_version;          /* 1 (v1) or 2 (adds session/project/dest_kind) */
    char session_id[40];        /* v2: bind to one verified agent session; "" = any */
    char project[KAI_GRANT_RES_MAX]; /* v2: realpath at root exec; "" = any      */
    int dest_kind;              /* v2: kai_grant_dest (path | endpoint)          */
    int confirmed;              /* v3: user passed the override confirm sheet    */
    int authenticated;          /* v3: LocalAuthentication passed (break-glass)   */
    char hmac[65];              /* hex HMAC-SHA256 over the canonical form      */
} kai_grant;

typedef enum { KAI_DEST_PATH = 0, KAI_DEST_ENDPOINT = 1 } kai_grant_dest;

/* The requesting process, at enforcement time. */
typedef struct {
    int pid;
    unsigned long long pidversion;
    const char *agent;          /* classified name, or NULL                    */
    int strength;               /* kai_identity_strength                       */
    const char *session_id;     /* v2: current verified session, or NULL        */
    const char *project;        /* v2: current project (realpath), or NULL      */
} kai_grant_subject;

/* Sign / verify a grant's canonical form with the approval key (raw bytes). */
void kai_grant_sign(kai_grant *g, const unsigned char *key, size_t keylen);
int  kai_grant_hmac_ok(const kai_grant *g, const unsigned char *key, size_t keylen);

/* JSON (one grant per file). to_json returns a malloc'd string (caller frees). */
char *kai_grant_to_json(const kai_grant *g);
int   kai_grant_from_json(const char *json, kai_grant *out); /* 1 ok, 0 parse err */
/* Build + sign a grant from scalar fields and return its JSON (caller frees).
 * Used by the app's approve action so Swift need not fill C fixed arrays. */
char *kai_grant_build_json(const char *id, long long created, long long expires,
                           int pid, unsigned long long pidversion, const char *agent,
                           int strength, const char *resource, int op, int scope,
                           const char *approved_by, const unsigned char *key, size_t keylen);
/* v2 variant: also binds session_id, project and dest_kind (sets grant_version
 * 2). session_id/project may be NULL/"" for "any". */
char *kai_grant_build_json2(const char *id, long long created, long long expires,
                            int pid, unsigned long long pidversion, const char *agent,
                            int strength, const char *resource, int op, int scope,
                            const char *approved_by, const char *session_id,
                            const char *project, int dest_kind,
                            const unsigned char *key, size_t keylen);

/* v3: also signs the honor flags (S4). `confirmed` = the user passed the
 * override confirm sheet; `authenticated` = LocalAuthentication passed, for a
 * break-glass resource. The flags are in the signed canonical form, so an agent
 * cannot flip them on a signed grant to escalate its tier. */
char *kai_grant_build_json3(const char *id, long long created, long long expires,
                            int pid, unsigned long long pidversion, const char *agent,
                            int strength, const char *resource, int op, int scope,
                            const char *approved_by, const char *session_id,
                            const char *project, int dest_kind,
                            int confirmed, int authenticated,
                            const unsigned char *key, size_t keylen);
/* S4 tier enforcement: does this signed grant meet the resource's override
 * tier, and is its session still active? Both walls apply these before honoring
 * a matched grant. */
int kai_grant_satisfies_tier(const kai_grant *g, kai_override_tier_t tier);
int kai_grant_session_ended(const kai_grant *g);

/* ---- B2: persistent decisions ----
 * Keep blocked (no card again; still audited) and Allow rules (every future
 * session), bound to the VERIFIED agent identity ("<signing id> (<team>)" from
 * kai_pid_code_identity) and an exact destination. Signed with the approval
 * key; an Allow rule must carry owner authentication and a real hostname. */
enum { KAI_RULE_ALLOW = 1, KAI_RULE_KEEP_BLOCKED = 2 };
typedef struct {
    char id[40];
    int kind;
    char identity[160];
    char agent[64];
    char dest[KAI_GRANT_RES_MAX];
    int op;
    long long created_utc;
    long long expires_utc;      /* 0 = until removed; else a temporary allow */
    int migrated;               /* from an old category switch: ends unless confirmed */
    int authenticated;
    char session[64];           /* "" = every session; else a Keep blocked for that session only */
    char hmac[65];
} kai_decision_rule;
const char *kai_rules_dir(void);          /* <kai home>/rules */
/* Every rule in dir whose signature verifies and that still counts. key NULL
 * (the hook, which can't read the approval key): by location instead, as
 * kai_mcp_grant_allows does. Caller frees *out. Returns the count. */
int kai_rules_load(const char *dir, const unsigned char *key, size_t keylen, kai_decision_rule **out);

/* ---- 2.0.1: login tools (tool_identity.c) ----
 * A tool is itself by a verified signature or as an exact copy the owner
 * approved, never by its name or folder.
 *
 * kai_tool_fingerprint: one SHA-256 over the program and every library it loads
 * that isn't part of macOS. before (ns, 0 = none): when the process started; a
 * file, or a folder or symlink on the way to it, changed after that doesn't
 * count. dev/ino (ino 0 = none): the file that is actually running. */
int kai_tool_fingerprint(const char *exe, long long before, unsigned long long dev, unsigned long long ino,
                         char out[65], int *files);
int kai_sha256_fd_hex(int fd, char out[65]);
/* The command the owner runs (/opt/homebrew/bin/gh) for a program in a Cellar. */
void kai_tool_command_path(const char *exe, char *out, size_t n);
/* An environment variable that puts other code into a program (DYLD_*). */
int kai_env_injects(const char *name);
/* The same with its value, also for scripts (NODE_OPTIONS=--require x). */
int kai_env_injects_value(const char *name, const char *value);
/* A script-run tool as it is now: its name, its place and its own file. */
int kai_tool_day_id(const char *name, const char *exe, const char *script, char out[65]);
#define KAI_TOOL_IDENTITY "tool-copy:"      /* + the fingerprint: a rule's identity */
#define KAI_TOOL_DAY_IDENTITY "tool-day:"   /* + kai_tool_day_id: a rule that ends after a day */
#define KAI_TOOL_RESOURCE "tool:"           /* + the tool's name: a session grant's resource */
/* Git's id for a file with this content. */
void kai_git_blob_id(const void *data, size_t n, char out[41]);
/* The project folder of path: the nearest one with a .git, else (a downloaded
 * archive) the highest one with a build file. Never the home folder, a hidden
 * folder in it, a folder for everything (Downloads) or above. */
int kai_project_root(const char *home, const char *path, char *out, size_t n);
int kai_path_in_project(const char *root, const char *path);
/* Keys anyone can download: Git blob ids, one signed file per project under
 * <kai home>/public-keys. build: ids is one id per line; caller frees. */
char *kai_public_keys_build(const char *ids, const unsigned char *key, size_t keylen);
typedef struct { char (*id)[41]; int n; } kai_public_keys;
int kai_public_keys_load(const char *dir, const unsigned char *key, size_t keylen, kai_public_keys *out);
int kai_public_keys_has(const kai_public_keys *k, const char *id);
void kai_public_keys_free(kai_public_keys *k);
/* Keys the owner called test keys: exactly these Git blob ids, inside this
 * project folder. One signed file per project under <kai home>/project-keys. */
char *kai_project_keys_build(const char *root, const char *ids, const unsigned char *key, size_t keylen);
typedef struct { char root[1024]; kai_public_keys keys; } kai_project_keys;
int kai_project_keys_load(const char *dir, const unsigned char *key, size_t keylen, kai_project_keys **out);
int kai_project_keys_has(const kai_project_keys *k, int n, const char *path, const char *id);
void kai_project_keys_free(kai_project_keys *k, int n);
int kai_rule_dest_ok(int kind, const char *dest); /* no Allow rule for an IP */
char *kai_rule_build_json(const char *id, int kind, const char *identity, const char *agent,
                          const char *dest, int op, long long created, int authenticated,
                          const unsigned char *key, size_t keylen);
int kai_rule_from_json(const char *json, kai_decision_rule *out);
/* Fix 2: the same with an expiry. A temporary Allow (at most a day) needs no
 * owner authentication; it is for "Allow <agent> to reach <host> for 1 hour"
 * when there is no session to bind to. */
char *kai_rule_build_json_until(const char *id, int kind, const char *identity, const char *agent,
                                const char *dest, int op, long long created, long long expires,
                                int authenticated, const unsigned char *key, size_t keylen);
/* Dogfood: a Keep blocked for one agent session (the default choice). Keep
 * blocked only; the session is signed into the rule. */
char *kai_rule_build_json_session(const char *id, int kind, const char *identity, const char *agent,
                                  const char *dest, int op, long long created, long long expires,
                                  const char *session, const unsigned char *key, size_t keylen);
/* KAI_RULE_ALLOW, KAI_RULE_KEEP_BLOCKED (wins over an Allow) or 0. Only
 * verified rules count. dir NULL = kai_rules_dir(). A session-bound rule
 * matches only when the caller passes that session (never via kai_rule_lookup). */
int kai_rule_lookup(const char *dir, const char *identity, const char *dest, int op,
                    const unsigned char *key, size_t keylen, char *id_out, size_t idn);
int kai_rule_lookup_session(const char *dir, const char *identity, const char *dest, int op, const char *session,
                            const unsigned char *key, size_t keylen, char *id_out, size_t idn);
/* Known telemetry/crash-report hosts (B2): denied silently, audited, one
 * passive hint per agent instead of a card. */
int kai_host_is_telemetry(const char *host);
/* Hosts in one agent's own profile (e.g. Cursor's sign-in), allowed for that
 * agent only. Each covers its subdomains. */
int kai_agent_profile_allows(const char *agent, const char *host);
/* Tool profiles: git/gh -> GitHub's hosts, npm -> registry.npmjs.org, pip ->
 * PyPI, for those tools installed in system or package-manager folders. 1 =
 * allowed without a card. kai_pid_tool_allows reads the process. */
int kai_tool_profile_allows(const char *exe, const char *const *argv, int argc, const char *host);
int kai_pid_tool_allows(int pid, const char *host);
/* A process's command line, redacted with the policy's secret detectors (for
 * the card, so the hook can name an MCP server that failed to start). */
int kai_pid_cmdline(const kai_policy *p, int pid, char *out, size_t n);
/* An MCP tool that deletes, publishes or changes users/roles (by name, or a
 * status argument of publish/future/trash). 1 = destructive: always asks. */
int kai_mcp_tool_destructive(const char *tool, const char *status_arg);
/* An MCP read tool by its first word (get, list, read, search, ...): allowed
 * and recorded. Names are the server's: a write named like a read passes. */
int kai_mcp_tool_reads(const char *tool);
/* A terminal grant for exactly this MCP tool (not a server-wide one). */
int kai_cli_mcp_exact_grant(const char *agent, const char *server, const char *tool, long long now);
/* Spec v2.1 B.3: what a host is, in plain words, and its group, or NULL.
 * Explanation only: it never allows anything. */
const char *kai_host_describe(const char *host, const char **group);
/* The hosts of a switch the previous build had, for a one-time migration of
 * "channel <agent>/<name>" lines into exact per-host rules. NULL past the end. */
const char *kai_channel_legacy_host(const char *name, int i);
/* An agent's verified signing identity from its profile, or NULL. */
const char *kai_agent_verified_identity(const char *agent);
/* Migration evidence: did `agent` itself reach exactly `host` (a network
 * record for it, or a permission it requested or used), in audit.log or
 * audit.log.1? Rule approvals don't count. 1 yes, 0 no. */
int kai_migration_evidence(const char *agent, const char *host);
/* A rule carried over from an old switch: an Allow that ends within 7 days
 * unless the user confirms it with a fresh owner authentication (the app then
 * writes a normal authenticated rule). Never permanent, never authenticated. */
char *kai_rule_build_json_migrated(const char *id, const char *identity, const char *agent, const char *dest,
                                   int op, long long created, long long expires,
                                   const unsigned char *key, size_t keylen);
/* The i-th profile host (0-based), for Settings: 1 while i is in range.
 * documented 0 = added from observed traffic, not the vendor's docs. */
int kai_agent_profile_host(int i, const char **agent, const char **host, int *documented);
/* Set env.<key>=<value> in Claude Code's settings (backup, atomic; refuses
 * invalid JSON with 3). The app calls it after owner authentication. */
int kai_claude_set_env(const char *key, const char *value);

/* ---- Preview 1 terminal rules (spec §5.3): kai allow / block / rules / undo ----
 * Read by the in-agent checks only (<kai home>/agent-rules.json). agent "*" =
 * every agent. An allow is exact and may expire (until 0 = no end); a block
 * covers subdomains and wins. */
enum { KAI_AGENT_RULE_ALLOW = 1, KAI_AGENT_RULE_BLOCK = 2 };
int kai_agent_rule_add(int kind, const char *agent, const char *host, long long until);
int kai_agent_rule_for(const char *agent, const char *host, long long now);
int kai_agent_rule_undo(void);                 /* 0 ok, -1 nothing to undo */
/* 0.5.1: remove a block (kai block / Blocked sites) for agent ("*" = every
 * agent) and host. 0 removed, -1 none matched. */
int kai_agent_block_remove(const char *agent, const char *host);
/* The live block rules, i from 0: 1 and fills agent and host, 0 past the end.
 * Pointers stay valid until the next call. */
int kai_agent_block_at(int i, const char **agent, const char **host);
/* The hosts a shell command reaches (URLs, scp/rsync/ssh user@host:, nc host),
 * lowercased, without ports. Returns how many (at most max). */
int kai_command_hosts(const char *cmd, char hosts[][256], int max);
/* Spec v2.1 A.6 terminal grants: allow (1) or block (0), op read|write|fetch|
 * mcp|upload|reach, exact target (files canonical, with device+inode for read
 * and upload), to = upload host or MCP tool ("" any), until = expiry. */
int kai_cli_grant_add(int allow, const char *op, const char *agent, const char *target, const char *to,
                      long long until, const char *base, char *err, size_t errlen);
int kai_cli_grant_allows(const char *op, const char *agent, const char *target, const char *to,
                         const char *cwd, long long now);
/* One simple curl/scp upload Kai can read in full: its file, host and form. */
int kai_upload_parse(const char *cmd, char *file, size_t fn, char *host, size_t hn, char *form, size_t fmn);
/* Release batch 16, screen and app control: a shell command or an agent tool
 * that captures the screen, microphone or camera, or drives another app.
 * 1 and fills what with the plain words ("control Safari", "take a screenshot
 * of your screen") and app with the app a grant names (the app told, the
 * capturing program, or the tool's MCP server); else 0. */
int kai_capture_match(const char *cmd, char *what, size_t n, char *app, size_t an);
int kai_capture_tool(const char *tool, char *what, size_t n, char *app, size_t an);
/* Terminals and System Events: they run anything outside Kai's checks, so
 * their allows need owner authentication and last at most 15 minutes. */
#define KAI_TERMINAL_ALLOW_MAX 900
int kai_capture_app_is_terminal(const char *app);
/* The end of agent's live allow for op + target: latest until, -1 = never ends, 0 = none. */
long long kai_cli_grant_until(const char *op, const char *agent, const char *target, long long now);
/* An exact-command allow (op "exact", target = glob over the command, to = the
 * rule it lifts) ending within max_secs (0 = any). */
int kai_cli_command_granted(const char *agent, const char *rule, const char *cmd, long long max_secs, long long now);
/* The app a script tells (tell application "X", Application('X')). */
int kai_told_app(const char *text, char *out, size_t n);
/* Remove the allow for agent + op + target (the app's Revoke). 0 removed, -1 none. */
int kai_cli_grant_remove(const char *op, const char *agent, const char *target);
int kai_policy_fetch_block(const kai_policy *p);
int kai_app_present(void);
/* Run the agent's installed hook command with input (A.4 self-test). */
int kai_health_run_hook(const char *agent, const char *config, const char *input, char *out, size_t outlen);
/* A.3/A.4: the last live verification of an agent (kai demo --live), its
 * agent version and hook-settings fingerprint then. 1 if there is one. */
int kai_live_info(const char *agent, long long *when, char *version, size_t vn, char *cfg, size_t cn);
long long kai_selftest_last(const char *agent);
void kai_agent_version(const char *agent, char *out, size_t n);
void kai_agent_config_sha(const char *config, char out[65]);   /* the Kai app (with its OS walls) is installed */
int kai_claude_env_is(const char *key, const char *value);
int kai_claude_get_env(const char *key, char *out, size_t n);   /* 1 when set */
int kai_claude_unset_env(const char *key);
/* 2.0 ".env: use, not see": Claude Code's CLAUDE_CODE_SHELL_PREFIX = Kai's
 * kai-shell (+ CLAUDE_CODE_DISABLE_FILE_MENTIONS=1). install: 0 set, 2 the
 * user has another prefix (kept; .env stays blocked), -2 kai-shell missing,
 * -3 missing and Kai's own left-over setting removed.
 * remove (uninstall, before the files): only Kai's own prefix. */
int kai_envmask_settings_install(void);
int kai_envmask_settings_remove(void);
/* Codex: analytics.enabled = false in its config.toml (documented switch).
 * set 0 = only report. 1 off, 0 not off, -1 write failed, -2 left alone. */
int kai_codex_analytics_off(int set);
int kai_codex_analytics_off_at(const char *path, int set);
/* Session topic from the first prompt: the first real sentence, without
 * pasted-content placeholders or markup; "" if none. */
void kai_topic_clean(const char *raw, char *out, size_t n);
/* The verified code-signing identity of a running process: "<signing id>
 * (<team>)", or "<signing id> (Apple)" for Apple's own. 1 when the signature
 * is valid (anchored to Apple), else 0 and out = "". */
int kai_pid_code_identity(int pid, char *out, size_t n);

/* Load every *.json grant under dir (e.g. <home>/grants). Caller free()s *out.
 * A grant with a durable "<dir>/<id>.used" marker (a spent one-shot) is skipped. */
int kai_grants_load(const char *dir, kai_grant **out, int *n);
/* Has this grant id been durably consumed (a "<dir>/<id>.used" marker exists)? */
int kai_grant_is_consumed(const char *dir, const char *id);

/* Safe pause (M1.7): a wall paused for a bounded window with auto-resume. Read
 * off the reload path, never in the hot handler. wall is "storage"|"network". */
int kai_wall_paused(const char *wall, long long now);
int kai_wall_pause_write(const char *wall, long long minutes); /* <=0 clears */

/* Write a structured grant lifecycle audit record (source "grant"). Logs only
 * identifiers (id, resource path, agent, action, outcome, reason) -- never keys,
 * file contents, or credentials. A side effect; never gates a decision. action
 * is e.g. requested|approved|denied|used|expired|revoked|rejected. */
void kai_grant_audit(const char *action, const char *id, const char *agent,
                     const char *resource, int op, const char *outcome, const char *reason);

/* Index of a grant that authorizes (subject, resolved_path, op) at time `now`
 * with a valid HMAC, not expired, and identity bound (pid+pidversion+agent);
 * weak identities are eligible only for one-shot scope. Else -1. Resource match
 * is EXACT on the canonical path, so a symlink to another file cannot widen it. */
int kai_grant_match(const kai_grant *grants, int n, const kai_grant_subject *s,
                    const char *resolved_path, int op, long long now,
                    const unsigned char *key, size_t keylen);
/* Honor a session-bound MCP grant (resource "mcp:<server>/<tool>", or a
 * server-wide "mcp:<server>" + "/" + "*"): 1 if valid for this session (Step 4). */
int kai_mcp_grant_allows(const kai_grant *grants, int n, const char *session_id,
                         const char *server, const char *tool, long long now,
                         const unsigned char *key, size_t keylen);

/* The storage enforcement gate WITH grants. Returns 1 = allow, 0 = deny.
 * not-protected -> allow; un-exemptable (builtin/control) -> deny (no grant can
 * override); soft-protected with a matching valid grant -> allow; else deny.
 * Fills why with the matched rule (or "scoped grant" when a grant allowed it). */
int kai_storage_decide(const kai_policy *p, const char *resolved_path,
                       const char *cwd, int op, const kai_grant_subject *s,
                       const kai_grant *grants, int ngrants, long long now,
                       const unsigned char *key, size_t keylen,
                       char *why, size_t whylen);

/* realpath() wrapper (resolves symlinks) to canonicalize before store/match;
 * falls back to lexical normalize if realpath fails. 1 ok, 0 on error. */
int kai_grant_resolve(const char *path, char *buf, size_t buflen);

/* ---- Approval store (Scoped Approvals M2) ----
 * Thread-safe holder of the current policy + grant set, with bounded reload,
 * explicit generations, immediate revocation, and ATOMIC one-shot consumption.
 * The decision path takes a read lock; reload/revoke take a write lock. One-shot
 * grants are consumed by an atomic filesystem unlink, so under concurrency
 * exactly one caller can spend a given one-shot grant. Fail-closed: a grant dir
 * that can't be read yields zero grants (more denials); a policy that fails to
 * reload keeps the last good one (availability), never silently widening. */
typedef struct kai_approval_store kai_approval_store;

/* policy_path NULL = default location. key is the approval key (may be NULL/0
 * in tests with only unsigned grants, which then never match). debounce_sec
 * bounds how often reload actually re-stats the files. */
/* An extension's store: reads grants, never writes the grants folder. */
kai_approval_store *kai_approval_store_open_ro(const char *policy_path, const char *grants_dir,
                                               const unsigned char *key, size_t keylen,
                                               long long debounce_sec);
/* B1: may a Kai component (exact signing id; under_agent = runs in an agent's
 * tree) touch a path protected by `rule`? Kai's own state and agent hook
 * configs: yes. A path protected by the user's rules: only the kai CLI the
 * user runs (not under an agent). */
int kai_component_may_touch(const char *signing_id, int under_agent, const char *rule);
/* Dec 22 (B): Kai's own components by signing identity only: Team ID
 * KD446VDTM2 plus the exact signing id, with a valid signature. Never a name,
 * path or pid. KAI_COMP_NONE for anything else (a fake "kai" included). */
enum { KAI_COMP_NONE = 0, KAI_COMP_APP = 1, KAI_COMP_CLI = 2, KAI_COMP_NETWORK = 3, KAI_COMP_STORAGE = 4 };
int kai_component_of(const char *signing_id, const char *team, int cs_valid);
const char *kai_component_name(int comp);
/* Each component's access to a path the user's rules protect (rule from
 * kai_path_protected): what kai_component_may_touch allows, plus reading the
 * system trust settings (every TLS connection reads them; writing still
 * needs the person). */
int kai_component_access(int comp, int under_agent, const char *rule, int write);
int kai_component_write_allowed(int comp, int under_agent, const char *path);   /* preview.2 */
kai_approval_store *kai_approval_store_open(const char *policy_path, const char *grants_dir,
                                            const unsigned char *key, size_t keylen,
                                            long long debounce_sec);
void kai_approval_store_close(kai_approval_store *s);

/* Re-stat policy+grants (subject to debounce unless force) and atomically swap
 * the snapshot if changed. Returns 1 if a swap happened, else 0. */
int kai_approval_store_reload(kai_approval_store *s, int force);
/* Install the approval key after the store was opened policy-only. Call off the
 * authorization path; verifies and reloads grants under the store write lock.
 * Returns 1 when installed, 0 for an invalid/already installed key. */
int kai_approval_store_install_key(kai_approval_store *s,
                                   const unsigned char *key, size_t keylen);
unsigned long kai_approval_store_generation(const kai_approval_store *s);
int kai_approval_store_count(kai_approval_store *s); /* current grant count */

/* The decision, under a read lock. 1 = allow, 0 = deny. A matching one-shot
 * grant is consumed atomically here; if the consume loses a race, this denies. */
int kai_approval_store_decide(kai_approval_store *s, const char *resolved_path,
                              const char *cwd, int op, const kai_grant_subject *subj,
                              long long now, char *why, size_t whylen);

/* Revoke immediately against the running store (removes the file AND the
 * in-memory snapshot entry, bumping the generation). Returns number removed. */
int kai_approval_store_revoke(kai_approval_store *s, const char *id_prefix);

/* 2.0.1: has the owner approved this exact copy of `name`? */
int kai_approval_store_tool_copy(kai_approval_store *s, const char *name, const char *fingerprint);
/* 2.0.1: has the owner allowed this tool today? */
int kai_approval_store_tool_day(kai_approval_store *s, const char *name, const char *day_id);
/* 2.0.1: has the owner allowed `name` for this agent session? */
int kai_approval_store_tool_session(kai_approval_store *s, const char *name, const char *session);
/* 2.0.1: why a private key in a project is open: 1 anyone can download it (blob
 * id), 2 the owner allowed this project's keys, 0 it isn't. */
int kai_approval_store_key_open(kai_approval_store *s, const char *path, const char *blob_id);

/* kai_path_protected over the store's CURRENT policy snapshot, under the read
 * lock. Lets a caller make the "is this protected / which rule" check against
 * the same coherent, reloaded snapshot the grant decision uses, instead of a
 * separately-loaded policy. Returns 1 protected (fills why), else 0. */
/* A network destination is allowed only by a matching, signed CONNECT grant. */
int kai_approval_store_decide_endpoint(kai_approval_store *s, const char *dest,
                                       const kai_grant_subject *subj, long long now,
                                       char *why, size_t whylen);
int kai_approval_store_own_state_exempt(kai_approval_store *s, const char *agent,
                                        const char *path, const char *cwd, const char *rule);
/* 2.0.1: the *.pem / *.key name rule doesn't apply: the file holds no private
 * key, or this write creates it. */
int kai_approval_store_key_names_only(kai_approval_store *s, const char *path);
int kai_approval_store_key_cleared(kai_approval_store *s, const char *path, const char *rule, int write);
/* The same for an open() of an existing file or folder (never a symlink), by
 * the path Endpoint Security gives: already resolved, so no realpath, and a
 * path this policy doesn't protect is remembered until the policy reloads. */
int kai_approval_store_protected_open(kai_approval_store *s, const char *path, char *why, size_t whylen);
int kai_approval_store_protected(kai_approval_store *s, const char *path,
                                 const char *cwd, char *why, size_t whylen);
/* B2: the user's Keep blocked / Allow rule for (verified identity, dest, op),
 * read from the "rules" folder beside the grants folder and verified with the
 * store's key. KAI_RULE_ALLOW, KAI_RULE_KEEP_BLOCKED or 0. */
int kai_approval_store_rule_session(kai_approval_store *s, const char *identity, const char *dest, int op,
                                    const char *session, char *id_out, size_t idn);
int kai_approval_store_rule(kai_approval_store *s, const char *identity, const char *dest, int op,
                            char *id_out, size_t idn);

/* ---- Storage ES-handler profiler (dev/benchmark only; default OFF) ----
 * Lock-free, fixed-size, zero-allocation aggregation so it can be called from
 * the Endpoint Security authorization hot path without adding a lock, an
 * allocation, or blocking I/O. Stages name the work inside one auth callback;
 * KAI_PROF_DEADLINE records the ES deadline margin (headroom in ns) at the
 * moment Kai responds. Durations are nanoseconds. Not a user-facing feature. */
enum kai_prof_stage {
    KAI_PROF_TOTAL = 0,   /* whole authorization callback                 */
    KAI_PROF_CLASSIFY,    /* process classification (agent or not)        */
    KAI_PROF_PATH,        /* extracting path(s) from the ES event         */
    KAI_PROF_POLICY,      /* kai_path_protected evaluation                */
    KAI_PROF_RESPOND,     /* the es_respond_* call                        */
    KAI_PROF_DEADLINE,    /* ES auth deadline margin (headroom) at respond */
    KAI_PROF_NSTAGES
};
void   kai_prof_set_enabled(int on);          /* default 0; one relaxed flag  */
int    kai_prof_enabled(void);
void   kai_prof_record(int stage, uint64_t ns); /* no-op (one branch) if off  */
void   kai_prof_reset(void);
/* Serialize the aggregate (per stage: count, avg/p95/p99/max in microseconds)
 * as JSON into buf. Emits only timing numbers — never a path, a process name,
 * or any user datum — so it is safe to export without touching protected data.
 * Returns the full length the JSON needs (excluding the NUL); if that is >=
 * buflen the output was truncated, so retry with a larger buffer. */
size_t kai_prof_export_json(char *buf, size_t buflen);

/* Agent env-var tag (from the bundled detect-agent list): the agent name for
 * VAR ("claude" for CLAUDECODE), "" for a tag that only says "some agent"
 * (AI_AGENT), NULL if VAR is not a known tag. */
const char *kai_agent_env_tag(const char *var);

/* ---- Agent identity ----
 * An agent is matched by executable path, any argv element, or code-signing
 * Team ID, using the policy's `agent` lines. */
/* 2.0.1: where Codex's one-time trust stands, for "Done" in the app. */
enum { KAI_CODEX_NO_HOOKS = 0, KAI_CODEX_REVIEW = 1, KAI_CODEX_WAITING = 2, KAI_CODEX_TRUSTED = 3 };
int kai_codex_trust(void);
/* The pure part: is the pre_tool_use hook of Kai's in hooks (a hooks.json's
 * text, at hooks_path) marked trusted in config (config.toml's text)? */
int kai_codex_trust_in(const char *hooks, const char *hooks_path, const char *config);
/* 2.0.1: Kai's own hook file for Grok Build in Terminal. */
#define KAI_GROK_HOOKS "~/.grok/hooks/kai.json"
int kai_model_server_tools(const char *exe, const char *const *argv, int argc);
const char *kai_llama_env_option(const char *env);
int kai_agent_match(const kai_policy *p, const char *exe, const char *const *argv,
                    int argc, const char *team, char *name, size_t namelen);
/* Is pid an agent or a descendant of one? Walks the parent chain. Returns 1
 * and fills name (agent name) and agent_pid, else 0. */
int kai_process_agent(const kai_policy *p, int pid, char *name, size_t namelen,
                      int *agent_pid);
/* The root of `agent`'s session that pid belongs to: the topmost process in
 * its ancestry (itself included) classified as that agent, as the session scan
 * reports it. 0 if none. */
int kai_agent_root_pid(const kai_policy *p, int pid, const char *agent);

/* ---- AI gateway ----
 * Local HTTP server that cleans AI API requests and forwards them upstream.
 * Blocks until stopped. Point agents at it with ANTHROPIC_BASE_URL etc. */
int kai_gateway_run(const char *listen_addr, int port);

const char *kai_action_name(kai_action a);
void kai_report_summary(const kai_report *rep, char *out, size_t outlen);
/* The same in plain words, for messages ("a password-like secret"). */
void kai_report_plain(const kai_report *rep, char *out, size_t outlen);
/* 1 if the scan found a known token format, a private key or a user rule,
 * not only a generic key=value guess (password_assign, generic_secret_assign). */
int kai_report_high_confidence(const kai_report *rep);
/* 1 if it found a value in a field named as a password. Still a guess, but a
 * prompt with one shows the user a warning; the vaguer names don't. */
int kai_report_password_guess(const kai_report *rep);
/* S7: 1 only if text holds real private-key material: a BEGIN/END pair with a
 * private-key label and a base64 body (>= 120 chars) that decodes to a key
 * (DER SEQUENCE, openssh-key-v1, or a PGP block). A header, footer, regex or
 * placeholder is not a key. One level of escaping (\\n, CRLF, JSON, YAML
 * indentation) is undone first. Every private-key check goes through this. */
int kai_pem_private_key_present(const char *text, size_t len);
/* 2.0.1: is this an agent's MCP settings file (by name), and does its text hold
 * a literal API key or token for a server? References (${VAR}, op://...) and
 * placeholders don't count. */
int kai_mcp_settings_file(const char *path);
int kai_mcp_settings_hold_key(const char *path, const char *text);
/* Every key it finds, with its name (commented-out ones too). fn may not keep them. */
typedef void (*kai_mcp_value_fn)(void *ctx, const char *name, const char *value);
int kai_mcp_settings_values(const char *path, const char *text, kai_mcp_value_fn fn, void *ctx);
/* The settings files kai-mask hides keys of for a command in cwd: the home's,
 * and the project's from cwd up to its top. The number put in out. */
#define KAI_MCP_FILES 48
int kai_mcp_settings_list(const char *home, const char *cwd, char (*out)[1024], int max);
/* 1 when argv is a server these settings start and env is a file in that
 * server's own folder. */
int kai_mcp_server_owns_env(const char *settings, const char *text, const char *home, const char *const *argv, int argc,
                            const char *cwd, const char *env);
/* 1 when line (what kai-mask was asked to run) is argv and nothing more. */
int kai_mcp_same_command(const char *line, const char *const *argv, int argc);
/* The same for a running process: it, or a program above it, is a server its
 * agent started straight from its settings. */
int kai_mcp_server_pid_owns_env(const kai_policy *p, const char *home, int pid, const char *env);
/* 2.0.1: a settings file of an AI app, or of a project for one (the Files check
 * stops scripts reading its keys). Not every mcp.json: an MCP server's own
 * settings stay readable to it. 2 = a project's file (git may read it). */
int kai_mcp_agent_settings(const char *home, const char *path);
/* 2.0.1: what a *.pem / *.key file holds: 1 a private key, 0 certainly not one
 * (empty, or only public PEM blocks), -1 can't tell (treat as a key). */
int kai_key_file_verdict(const char *text, size_t len);
/* One rule id in plain words, or NULL for a rule the user defined. */
const char *kai_rule_plain(const char *rule);

/* Audit log: append one hash-chained record. Never pass secret values. */
int kai_audit(const char *source, const char *event, const char *decision,
              const char *rule, const char *detail);

/* A record with the context the activity view shows. Optional fields may be
 * NULL or "" and are then left out. target and match must already be
 * redacted (hooks pass them through the scanner first). */
#define KAI_AUDIT_TARGET_MAX 400
typedef struct {
    const char *source;   /* claude, cursor, codex, network, ...            */
    const char *event;    /* PreToolUse, beforeShellExecution, AfterBlock    */
    const char *decision; /* block | warn | log | redact | exempt | note     */
    const char *rule;
    const char *detail;   /* the reason, in words                           */
    const char *tool;     /* Bash, Read, Shell, ...                         */
    const char *target;   /* command, path or prompt excerpt (redacted)     */
    const char *match;    /* the part that matched (redacted)               */
    const char *session;  /* the agent's session / conversation id          */
    const char *cwd;
    const char *identity; /* the agent's verified signing identity, if known */
    const char *decision_id; /* Nov 1: "k-1a2b3c4d" on a denial or ask, also sent to the agent */
    int repeats;         /* preview.4: > 0: the same stop again, this many more times */
    int background;      /* preview.4: an agent's background process; nobody was waiting */
} kai_audit_entry;
/* A new decision ID ("k-" + 8 hex). */
void kai_decision_id_new(char *out, size_t n);
int kai_audit_write(const kai_audit_entry *e);
/* Today's (date NULL) or a given day's ("YYYY-MM-DD", local) counts of
 * meaningful records: secrets kept private and other blocks. Written with each
 * record, so it survives rotation and isn't limited to the app's buffer.
 * Returns 1 if the day has a counter file, else 0 (both counts 0). */
int kai_audit_is_self_block(const kai_audit_entry *e);   /* preview.2: Kai stopping Kai (never counted) */
int kai_daily_counts(const char *date, int *secrets, int *other);
/* One kind on a day: 's' secret kept (agents), 'c' kept out of an AI chat,
 * 'b' other block, 'p' you paused Kai. Secrets in kai_daily_counts = s + c. */
int kai_daily_count(const char *date, char kind);
/* Today's most repeated stopped item (exact, from the log). 1 and fills top
 * and count, or 0 when nothing meaningful was stopped today. */
int kai_daily_top(char *top, size_t tn, int *count);
int kai_daily_top_in(const char *log, char *top, size_t tn, int *count);
/* preview.3: today's (local date) kai-mask records in the audit log (rule
 * "env_values", detail "<N> values hidden: NAME1, ..."): *values = the sum of
 * N, *commands = the number of records. Returns 1 if the log was read.
 * Cached on the log's size and time. */
int kai_masked_today(int *values, int *commands);
int kai_masked_today_in(const char *log, int *values, int *commands);

/* ---- Denial records (M0: make failure visible) ----
 * A denial's `rule` field carries a REASON CODE from this controlled
 * vocabulary, never the destination/host (that goes in `target`). A matched
 * rule pattern goes in `match` ONLY when a rule actually matched. So a
 * not-on-allowlist drop no longer reads "rule: <host>" as if a rule matched. */
#define KAI_REASON_NOT_ALLOWLISTED "not_on_allowlist"   /* egress: absent from the allowlist */
#define KAI_REASON_BLOCKED_SITE    "blocked_site"       /* egress: on the user's block list (0.5.1) */
#define KAI_REASON_RULE_DENIED     "rule_denied"        /* a configured rule matched (see match) */
#define KAI_REASON_PROTECTED       "protected_resource" /* storage: a protected path (see match) */
#define KAI_REASON_UNATTRIBUTED    "unattributed_process" /* identity could not be established */

/* Write a structured denial record. source "network"|"storage"; event = agent;
 * decision "block"|"would-block"|"log"; resource = host:port or path (-> target);
 * op -> tool; reason_code = one of KAI_REASON_*; matched_rule -> match (may be
 * NULL/"" when no rule matched); detail = the human sentence. Logs no secrets. */
/* A denial that also names the Kai session and the agent's verified signing
 * identity, so Activity can offer "Allow for this session" or "Create a rule"
 * on the row later. Either may be NULL. */
void kai_denial_audit_ex(const char *source, const char *agent, const char *decision,
                         const char *resource, const char *op, const char *reason_code,
                         const char *matched_rule, const char *detail,
                         const char *session, const char *identity);
/* preview.4: the same with a repeat count and the background mark. */
void kai_denial_audit_repeat(const char *source, const char *agent, const char *decision,
                             const char *resource, const char *op, const char *reason_code,
                             const char *matched_rule, const char *detail,
                             const char *session, const char *identity, int repeats, int background);
void kai_denial_audit(const char *source, const char *agent, const char *decision,
                      const char *resource, const char *op, const char *reason_code,
                      const char *matched_rule, const char *detail);
/* Verify the chain. Returns 0 if intact; fills nlines and err. */
int kai_audit_verify(const char *path, int *nlines, char *err, size_t errlen);
/* After a rotation: is audit.log.1 intact and does it end where the current
 * log says? 1 continues, 0 no rotation, -1 broken or missing (err says). */
int kai_audit_verify_rotation(char *err, size_t errlen);
/* A real hook call stamps <kai home>/hookseen/<agent>; when was it? 0 = never. */
void kai_hook_seen(const char *agent);
void kai_hook_unseen(const char *agent);   /* its hooks were written anew: wait for a real call again */
long long kai_hook_last_seen(const char *agent);
const char *kai_home(void);       /* $KAI_HOME or ~/.kai */
void kai_home_changed(void);      /* HOME was set to another user's: forget remembered paths */
int kai_home_stale(unsigned *seen);   /* 1 once per change (and at first use) */
const char *kai_audit_path(void); /* <home>/audit.log    */

/* ==== 2.0 Storage Wall slice (src/storage_wall.c) ===========================
 * Pure decisions (no OS calls), unit-tested in tests/run_tests.c. The ES client
 * gathers the facts and asks. Nothing here logs a path or file contents. */

/* THE single switch for the shipped default. 0 = Files protection is off in the
 * built-in policy. Flip to 1 only after the live gates pass
 * (scripts/test/storage-gates.sh and scripts/test/owner-steps.sh). */
#ifndef KAI_STORAGE_WALL_DEFAULT_ON
#define KAI_STORAGE_WALL_DEFAULT_ON 0
#endif
#if KAI_STORAGE_WALL_DEFAULT_ON
#define KAI_STORAGE_DEFAULT_WORD "block"
#else
#define KAI_STORAGE_DEFAULT_WORD "off"
#endif
int kai_sw_default_on(void);   /* KAI_STORAGE_WALL_DEFAULT_ON, for Swift */

typedef enum {
    KAI_ATTR_AGENT = 0,          /* an agent is in the process's lineage */
    KAI_ATTR_VERIFIED = 1,       /* positive evidence of a person: a user-facing app, no agent */
    KAI_ATTR_INDETERMINATE = 2   /* anything else: launchd-detached, setsid, broken lineage */
} kai_attribution;
const char *kai_attribution_word(int a);   /* "agent" | "verified non-agent" | "unattributed" */

/* One process in a lineage chain: nodes[0] is the subject, then each parent up
 * to (not including) launchd. */
typedef struct {
    int pid, ppid;
    int original_ppid;      /* ES original_ppid; -1 unknown */
    char exe[1024];
    char signing_id[128];
    char team[32];
    int cs_valid;           /* valid, non-ad-hoc code signature */
    int platform;           /* Apple platform binary */
    int is_agent;           /* matched an agent rule */
    char agent[64];
    int notarized;          /* 2.0: Developer ID + notarized (client-checked, cached by cdhash) */
    int tainted;            /* 2.0: marked Agent by the taint window (kai_taint_match) */
    int ishell;             /* preview.3: an interactive shell (a terminal's, not `sh -c`) */
} kai_lineage_node;
/* preview.3 (recognise every agent) */
/* An interactive shell: zsh/bash/sh/fish/... with no -c and no script file
 * (a terminal tab's shell, `-zsh`, `zsh -l`, `bash -i`). */
int kai_is_interactive_shell(const char *exe, const char *const *argv, int argc);
void kai_lineage_ide_fix(kai_lineage_node *nodes, int n);   /* the person's terminal in an IDE agent */
/* A program that is never marked an agent because its child carries an
 * agent tag: a shell, a terminal, an editor, launchd, login, sshd, sudo. */
int kai_never_agent_parent(const char *exe);
/* Exec-time name tags. names: the environment's variable NAMES (never
 * values); ai_agent: AI_AGENT's value when set (it names the agent), else
 * NULL. 1 when tagged; agent = the tag's agent (lowercase, "" = some agent).
 * CURSOR_TRACE_ID is not a tag: Cursor sets it in your own terminals too. */
int kai_agent_tag_of(const char *const *names, int n, const char *ai_agent, char *agent, size_t an);

typedef struct {
    int attribution;        /* kai_attribution */
    int system_service;     /* verified as an Apple system service (quiet) */
    char agent[64];         /* the agent, when attribution == AGENT */
    char anchor[64];        /* the user-facing app, when VERIFIED */
    char why[128];
} kai_attr_result;

/* complete = every link was read and the chain reached launchd. */
int kai_attribute(const kai_lineage_node *nodes, int n, int complete, kai_attr_result *out);
/* Collect the lineage of pid from the process table (macOS; 0 nodes elsewhere).
 * Signing identity is read (and validated) for the top node only. Returns n. */
int kai_lineage_collect(const kai_policy *p, int pid, kai_lineage_node *out, int max, int *complete);

enum { KAI_AI_NONE = 0, KAI_AI_CLAUDE = 1, KAI_AI_CODEX = 2, KAI_AI_GEMINI = 3, KAI_AI_ANTIGRAVITY = 4,
       KAI_AI_COPILOT = 5 /* 2.0: GitHub Copilot's login (owned by the editors that run it) */,
       KAI_AI_GROK = 6,       /* 2.0.1: Grok Build in Terminal (`grok`) */
       KAI_AI_GROK_APP = 7    /* 2.0.1: Grok Build, the desktop app (was Cursor; agent id "cursor") */ };
const char *kai_ai_agent_name(int a);

enum {
    KAI_SW_NONE = 0,
    KAI_SW_SSH_KEY, KAI_SW_CLOUD, KAI_SW_KUBE, KAI_SW_DOTENV, KAI_SW_AI_LOGIN,   /* read-protected */
    KAI_SW_AGENT_SETTINGS, KAI_SW_KAI_STATE, KAI_SW_AUTH_KEYS, KAI_SW_LAUNCH_AGENTS,
    KAI_SW_SHELL_RC,                                                          /* write-protected */
    KAI_SW_ANCESTOR,        /* rename source: a folder that holds a protected path */
    /* 2.0.0-preview.1 (appended; the values above stay stable) */
    KAI_SW_GPG, KAI_SW_GIT_HOST, KAI_SW_PKG_REGISTRY, KAI_SW_DEPLOY, KAI_SW_KEYSTORE,
    KAI_SW_BROWSER, KAI_SW_KEYCHAIN, KAI_SW_SHELL_HISTORY,                  /* read-protected */
    KAI_SW_MCP, KAI_SW_PERSISTENCE, KAI_SW_TOOL_CONFIG, KAI_SW_EDITOR_EXT,  /* write-protected */
    KAI_SW_GIT_HOOK,        /* writes inside .git/hooks: recorded, never denied */
    KAI_SW_WALLET           /* crypto wallet files (read-protected) */
};
const char *kai_sw_category_word(int c);

typedef struct {
    int category, ai_agent, known_hosts;
    char label[64];         /* "AWS credentials", "Codex login", ... */
    int needs_content;      /* 2.0: *.key / *.pem: protected only if the file holds a private
                             * key. The client reads it, runs kai_pem_private_key_present and
                             * passes the answer in kai_sw_subject.file_key_material. */
    int signed_only;        /* preview.4: only ai_agent's signed program (Claude Code's session keys) */
    int helpers;            /* 1 (preview.4): also what ai_agent's own updater runs (kai_sw_subject.chain_agent);
                             * 2 (2.0.1): also git and npm the agent app starts itself (chain_direct) */
} kai_sw_class;

/* Is path in the built-in protected set for this op? Matched without letter
 * case (G4). home is the console user's home. 1 protected, 0 not. */
int kai_sw_classify(const char *home, const char *path, int write, kai_sw_class *c);
/* G14: a rename whose source is protected, or an ancestor of a protected path
 * (dir_has_dotenv: the caller saw a .env directly inside src). */
int kai_sw_rename_source_protected(const char *home, const char *src, int dir_has_dotenv, kai_sw_class *c);

/* The agent whose login file this process owns (KAI_AI_*), or 0. Native: code
 * signature + installed location. Node: a node executable + the entry script
 * (resolved) inside the agent's installed package. */
int kai_sw_login_owner(const char *home, const char *exe, const char *signing_id, const char *team,
                       int cs_valid, const char *script);
/* kai_sw_login_owner for a live pid (reads a node's script argument). */
int kai_sw_login_owner_pid(const char *home, int pid, const char *exe, const char *signing_id,
                           const char *team, int cs_valid);
/* node's script argument (first non-option), NULL for -e/-p/stdin. */
const char *kai_node_script_arg(const char *const *argv, int argc);
/* The resolved script a node / python process runs (absolute paths only). 1 = found. */
int kai_proc_script_path(int pid, const char *exe, char *out, size_t n);
/* Apple's /usr/bin/ssh, ssh-agent, ssh-keygen (git ssh signing), ssh-add. */
int kai_sw_platform_ssh(const char *signing_id, int platform, const char *exe);

/* "sig:<team|apple>:<signing id>" for a validly signed process, else
 * "exe:<sha256 prefix of the executable path>". Allows are keyed by this. */
void kai_sw_identity_key(const char *signing_id, const char *team, int cs_valid, const char *exe,
                         char *out, size_t n);
int kai_sw_identity_listed(const char *list, const char *key);   /* one key per line */
/* 2.0.1: how the process that kai_sw_tool_owner calls the file's own tool can
 * prove it. NONE: it isn't the tool. SIGNED: its signature proves it. COPY:
 * an owner-approved exact copy (kai_tool_fingerprint). DAILY: a script or a
 * tool that loads code from outside its own files (aws, gcloud, npm, ...), so
 * no copy can be pinned: the owner allows it for a day (kai_tool_day_id).
 * SESSION: a wallet tool, which can move money: one agent session. */
enum { KAI_TOOL_NONE = 0, KAI_TOOL_SIGNED = 1, KAI_TOOL_COPY = 2, KAI_TOOL_SESSION = 3, KAI_TOOL_DAILY = 4 };
/* What people call it: "GitHub CLI" for gh. */
const char *kai_tool_title(const char *name);
/* The login a tool of this name uses (a path under the home folder), and its
 * category; 0 = none. For the app's one list of the tools on this Mac. */
int kai_sw_tool_login(const char *name, char *rel, size_t n);
/* Does this settings file's text hold a login? 0 only when Kai knows the format
 * and there is none in it (an .npmrc with just a registry). */
int kai_login_in_text(const char *path, const char *text);
int kai_sw_tool_claim(int category, const char *home, const char *path, const char *exe,
                      const char *signing_id, const char *team, int cs_valid, int platform,
                      const char *script, int by_agent, char *name, size_t n);
/* Could this executable be a login tool that needs an approved copy? By file
 * name only; asked at every exec. */
int kai_sw_tool_name(const char *exe);
/* "<category>:<12 hex of SHA-256(path)>": what events record instead of a path. */
void kai_sw_fingerprint(int category, const char *path, char *out, size_t n);

enum { KAI_SW_OP_READ = 0, KAI_SW_OP_WRITE = 1, KAI_SW_OP_RENAME = 2 };
enum { KAI_SW_ALLOW = 0, KAI_SW_DENY = 1, KAI_SW_ALLOW_RECORD = 2 };

typedef struct {
    int attribution;          /* kai_attribution */
    const char *process;      /* display name, e.g. "python3" */
    const char *agent;        /* agent name when AGENT */
    int owner_agent;          /* kai_sw_login_owner() */
    int platform_ssh;         /* kai_sw_platform_ssh() */
    int identity_allowed;     /* the person allowed this identity to read AI logins */
    int system_service;
    /* 2.0.0-preview.1: facts for owning tools (kai_sw_tool_owner) and groups */
    const char *exe, *signing_id, *team, *script;   /* NULL = unknown */
    int cs_valid, platform;
    unsigned groups_off;      /* kai_sw_groups_off_mask(); locked groups never off */
    /* For a kai_sw_class.needs_content path (*.key, *.pem): 1 = the file holds a
     * private key (kai_pem_private_key_present), 0 = read and it does not,
     * -1 = unknown (not read). 1 and -1 are protected; 0 is not. */
    int file_key_material;
    /* 2.0 ".env: use, not see": 1 when a verified kai-mask (Team KD446VDTM2,
     * signing id KAI_MASK_SIGNING_ID) sits between the agent and this process
     * (the mark is inherited through fork and exec). Such a process may READ a
     * .env: its output reaches the agent only through kai-mask. 0 = not. */
    int via_mask;
    /* preview.2: 1 when this process IS the verified kai-mask (not a child). */
    int mask_root;
    /* preview.2: 1 when this exact file (path, modification time, size) is one
     * this process's kai-mask opened and the file hasn't changed since. */
    int mask_file_ok;
    int mcp_server;           /* 2.0.1: an MCP server reading the .env in its own folder */
    /* preview.3: 1 when this is the verified kai-mask's `--env-add <file>`
     * run and the path is that file or its own temp file
     * (kai_mask_env_add_target): kai env add's one write. */
    int mask_env_write_ok;
    /* preview.4: kai_sw_chain_agent() for a kai_sw_class.helpers path, else 0. */
    int chain_agent;
    /* 2.0.1: 1 when the owner approved this tool: this exact copy, or for this
     * session (kai_sw_tool_claim says which it needs). */
    int tool_approved;
    int key_asked;            /* 2.0.1: the app asks the owner about this project's keys: the text says so */
    int key_open;             /* 1: a private key that is no secret from this process (kai_approval_store_key_open,
                               * or its own work made it) */
    int no_login;             /* 1: the file was read and holds no login (kai_login_in_text) */
    /* 2.0.1: git or npm the agent app started itself (kai_sw_chain_direct). */
    int chain_direct;
    const char *verb;         /* 2.0.1: "delete", "copy": the right word in the stop; NULL = from op */
} kai_sw_subject;
/* preview.4: the nearest agent above (or at) nodes[0], by verified signature
 * (KAI_AI_*); 0 when a nearer agent is another one or can't be verified. */
int kai_sw_chain_agent(const kai_lineage_node *nodes, int n);
/* The same for a live pid: checks the nearest agent's signature. */
int kai_sw_chain_direct(const kai_lineage_node *nodes, int n);
int kai_sw_chain_direct_pid(const kai_policy *p, int pid);
int kai_sw_chain_agent_pid(const kai_policy *p, int pid);
/* "claude" -> "Claude Code"; unknown: the word, capitalised. */
void kai_agent_display_name(const char *slug, char *out, size_t n);
/* preview.4: 1 when the stopped process belongs to an agent's background
 * process (launchd is its parent, no terminal, not an app): nobody waits. */
int kai_stop_in_background(const kai_lineage_node *nodes, int n, int complete, int has_tty);
int kai_pid_in_background(const kai_policy *p, int pid);

/* preview.4: the same stop again and again is one record, then a count after
 * 1 minute, then one every 10 minutes. */
#define KAI_REPEAT_SLOTS 256
#define KAI_REPEAT_FIRST_S 60
#define KAI_REPEAT_NEXT_S 600
#define KAI_REPEAT_FORGET_S 3600
typedef struct {
    struct { char key[33]; long long written, last_try; int pending, writes; } e[KAI_REPEAT_SLOTS];
} kai_repeats;
void kai_repeats_init(kai_repeats *r);
/* 1 = first time (write it), 2 = write it with *more tries since the last
 * record, 0 = only counted. */
int kai_repeat_note(kai_repeats *r, const char *key, long long now, int *more);
/* The next counted stop whose turn to be written has come: its id
 * (kai_repeat_id of the key) and *more tries. 1 = one, 0 = none left. */
int kai_repeat_due(kai_repeats *r, long long now, char *id, size_t n, int *more);
void kai_repeat_id(const char *key, char *out, size_t n);
/* preview.3: path is target (resolved) or target.kai-tmp.<pid>. */
int kai_mask_env_add_target(const char *target, const char *path, int pid);
/* A .env by name (case-insensitive base), anywhere. */
int kai_sw_is_dotenv_path(const char *path);
#define KAI_MASK_SIGNING_ID "io.github.sameehj.kai.mask"
/* 1 when (signing id, team, valid signature) is Kai's kai-mask. */
int kai_is_mask_identity(const char *signing_id, const char *team, int cs_valid);

typedef struct {
    int verdict;              /* KAI_SW_ALLOW / DENY / ALLOW_RECORD */
    int category, ai_agent;
    int notify;               /* show the person `text` */
    int offer_allow;          /* the notification may offer "Allow <process>" (by identity) */
    char text[256];           /* "Kai stopped python3 reading your Codex login." */
    char reason[64];
    char fingerprint[64];
    int needs_tool;           /* 2.0.1: KAI_TOOL_COPY / SESSION: approving the tool would allow this */
    char tool[64];            /* its name */
} kai_sw_decision;

int kai_sw_decide(const kai_sw_subject *s, const char *home, const char *path, int op,
                  int dir_has_dotenv, kai_sw_decision *d);

/* G5: the mode the wall enforces. Not loaded yet: BLOCK (fail-safe). */
int kai_sw_effective_mode(int policy_loaded, int storage_mode);

/* ES sequence-number gap tracking (global_seq_num). */
typedef struct {
    unsigned long long last, missed_total, gaps;
    int have, gap_open;
    long long gap_since;
} kai_seq_state;
void kai_seq_init(kai_seq_state *s);
unsigned long long kai_seq_observe(kai_seq_state *s, unsigned long long seq, long long now);
void kai_seq_clear(kai_seq_state *s);

enum { KAI_TONE_GREY = 0, KAI_TONE_GREEN = 1, KAI_TONE_AMBER = 2 };
typedef struct {
    int es_connected, not_permitted, policy_loaded, mode, gap_open, paused, limited;   /* limited: the safety valve */
} kai_sw_health_in;
/* "Starting" | "Needs Full Disk Access" | "Off" | "Incomplete: ..." | "Paused"
 * | "Watching" | "Limited" | "Protected". Never "Protected" before a policy is loaded. */
const char *kai_sw_health_text(const kai_sw_health_in *h, int *tone);
const char *kai_sw_start_event(int marker_left_running, int previous_starts_last_minute);
/* Test-only second home for synthetic login files (KAI_SW_TEST_HOME, or the
 * root-owned file below); always NULL in release builds. */
#define KAI_SW_TEST_HOME_FILE "/Library/Application Support/Kai/storage-test-home"
const char *kai_sw_test_home(void);

/* ---- 2.0.0-preview.1 additions (API contract; see docs/COVERAGE.md) ---- */

/* §2 Verified non-agent by launch: a process whose parent is launchd and that
 * is a signed + notarized app bundle (or an Apple platform app bundle / system
 * service), with no agent and no taint in its lineage. Shells, interpreters
 * and unsigned binaries started by launchd stay Indeterminate. The client
 * fills kai_lineage_node.notarized / .tainted; kai_attribute applies it. */
int kai_sw_launch_verified(const kai_lineage_node *top);

/* §2 agent taint window (closes the Apple Events bypass). */
#define KAI_TAINT_WINDOW_MS 5000
#define KAI_TAINT_MAX 32
typedef struct {
    long long until_ms;
    char target[128];       /* signing id of the target app, or "launchd" (any launchd child) */
    char agent[64];
    char trigger[32];       /* "osascript", "open", "automator", "shortcuts", "launchctl" */
} kai_taint_entry;
typedef struct { kai_taint_entry e[KAI_TAINT_MAX]; int n; } kai_taint_table;
void kai_taint_init(kai_taint_table *t);
/* An Agent-lineage process exec'd exe/argv: open a 5 s window on the target
 * apps when it is a trigger. Returns the number of targets added (0: not a trigger). */
int kai_taint_on_agent_exec(kai_taint_table *t, const char *exe, const char *const *argv, int argc,
                            const char *agent, long long now_ms);
/* A new process (fork or exec): its parent's signing id (NULL/"" unknown),
 * whether the parent is launchd (pid 1), and its own signing id. 1 = tainted:
 * treat as Agent (agent and why filled; record the decision). */
int kai_taint_match(const kai_taint_table *t, const char *parent_sid, int parent_is_launchd,
                    const char *sid, long long now_ms, char *agent, size_t an, char *why, size_t wn);
/* osascript argv that runs a shell (`do script`, `do shell script`), from -e
 * arguments. 1 = yes. (A script file argument can't be read here: 0.) */
int kai_osascript_runs_shell(const char *const *argv, int argc);

/* §3 token-printing commands (AUTH_EXEC by argv). 1 = deny for Agent and
 * Indeterminate; label filled ("GitHub login token"). Reason: "printing a login token". */
int kai_sw_token_print(const char *exe, const char *const *argv, int argc, char *label, size_t n);
/* What a token-print stop says: cmd "gh auth token" (tool + the rule's literal
 * words, no arguments), why "it prints your login token". 1 on a match. */
int kai_sw_token_print_words(const char *exe, const char *const *argv, int argc,
                             char *cmd, size_t cn, char *why, size_t wn);

/* L1 (sign-in always works): AI agents' own Keychain items, one table.
 * kai_ai_keychain_item_owner: the agent owning a service name, else
 * KAI_AI_NONE. kai_ai_keychain_item_named: an item named anywhere in a
 * command's text (the hooks). */
int kai_ai_keychain_item_owner(const char *service);
int kai_ai_keychain_item_named(const char *text);
typedef struct {
    const char *const *argv;   /* the security command's argv (argv[0] = security) */
    int argc;
    int caller_agent;          /* KAI_AI_* when the exec-ing image is an agent's own binary (kai_sw_login_owner) */
    int caller_is_shell;       /* the exec-ing image is sh/zsh/bash/dash/fish */
    int under_agent;           /* an agent is in the lineage */
    int attribution;           /* KAI_ATTR_* of the caller */
    int identity_allowed;      /* the person allowed this app's identity */
    int caller_name_agent;     /* KAI_AI_* guessed from the exe name only (kai_ai_agent_by_name) */
} kai_kc_call;
/* The agent a Developer ID signature belongs to, wherever it's installed. */
int kai_ai_agent_by_signature(const char *signing_id, const char *team, int cs_valid);
int kai_ai_agent_by_name(const char *exe);
enum { KAI_KC_NOT_AI = 0, KAI_KC_ALLOW = 1, KAI_KC_ALLOW_RECORD = 2, KAI_KC_DENY = 3 };
int kai_keychain_exec_decide(const kai_kc_call *c, char *why, size_t wn);

/* §3 protected groups (Settings → Storage protection). Bit per group. */
enum {
    KAI_SWG_SSH = 0, KAI_SWG_GPG, KAI_SWG_CLOUD, KAI_SWG_KUBE, KAI_SWG_GIT_HOST, KAI_SWG_PKG_REGISTRY,
    KAI_SWG_DEPLOY, KAI_SWG_AI_LOGIN, KAI_SWG_DOTENV, KAI_SWG_KEYSTORE, KAI_SWG_BROWSER,
    KAI_SWG_KEYCHAIN, KAI_SWG_SHELL_HISTORY, KAI_SWG_AGENT_CONTROL, KAI_SWG_MCP, KAI_SWG_KAI,
    KAI_SWG_PERSISTENCE, KAI_SWG_SHELL_STARTUP, KAI_SWG_TOOL_CONFIG, KAI_SWG_EDITOR_EXT,
    KAI_SWG_WALLET,
    KAI_SWG_COUNT
};
const char *kai_sw_group_key(int g);    /* "ssh", "ai-login", ... (policy word) */
int kai_sw_group_from_key(const char *key);   /* KAI_SWG_* for a policy word (any case), -1 unknown */
const char *kai_sw_group_label(int g);  /* "SSH and signing keys", ... */
int kai_sw_group_locked(int g);         /* 1: can't be switched off (AI logins, private keys, Kai) */
int kai_sw_group_of(int category);      /* KAI_SWG_* for a KAI_SW_* category, -1 none */
/* Parse "storage_off <key>" policy lines into a mask; locked groups ignored. */
unsigned kai_sw_groups_off_mask(const char *const *keys, int n);
/* The policy's `storage_off <group-key>` lines as a mask (locked groups ignored;
 * an unknown key is a policy error). */
unsigned kai_policy_storage_groups_off(const kai_policy *p);
/* `kai storage group list [--json]` and `kai storage group <key> on|off`, the
 * way kai_policy_dispatch edits the policy (the app calls it in-process; "off"
 * loosens, so it is held for confirmation like other loosening changes). */
int kai_storage_dispatch(int argc, char **argv, int caller_is_agent);

/* §3A owning tools: may this process read (or, for its own files, write) a
 * file of this category as its owner? Code signature, or interpreter + a
 * script inside the tool's installed package. by_agent: the subject is in
 * Agent lineage (curl's ~/.netrc exception and openssl/keytool/security for
 * key stores apply only to non-agents). 1 = owner. */
int kai_sw_tool_owner(int category, const char *home, const char *path, const char *exe,
                      const char *signing_id, const char *team, int cs_valid, int platform,
                      const char *script, int by_agent);
/* §3B the agent's own binary for agent control / MCP files (not its children). */
int kai_sw_agent_own_binary(const char *home, const char *path, const char *exe,
                            const char *signing_id, const char *team, int cs_valid, const char *script);

#ifdef __cplusplus
}
#endif
/* ---- 2.0 .env: use, not see (src/envmask.c; kai-mask, the hooks) ----
 * Values of the project's .env files and of secret-named environment
 * variables, replaced by <kai-hidden:NAME> in what the agent sees. Values
 * stay in the masking process's memory; nothing here logs or prints one. */
typedef struct kai_mask kai_mask;
kai_mask *kai_mask_new(void);
void kai_mask_free(kai_mask *m);                       /* wipes the values */
const char *kai_mask_env_name(void);                   /* ".env" (test builds: KAI_TEST_ENV_NAME) */
int kai_mask_is_env_file(const char *path);            /* .env, .env.* but not .env.example & co */
int kai_mask_is_example(const char *base);
int kai_env_is_secret_name(const char *name);          /* KEY, TOKEN, SECRET, PASSWORD, PASSWD, CREDENTIAL */
int kai_mask_safe_value(const char *v);                /* booleans, numbers, localhost, env names */
int kai_mask_add(kai_mask *m, const char *name, const char *value);   /* raw, JSON- and URL-encoded forms */
int kai_mask_load_env_file(kai_mask *m, const char *path);
int kai_mask_load_mcp_file(kai_mask *m, const char *path);   /* 2.0.1: the API keys in MCP settings */
int kai_mask_covers_mcp(const char *path, const char *cwd);  /* 1: a command in cwd shows it with its keys hidden */
char *kai_mask_view_mcp(const char *path);                   /* the file with its keys hidden (caller frees) */
int kai_mask_add_environ(kai_mask *m, char **envp);
int kai_mask_discover(kai_mask *m, const char *cwd);   /* cwd and git root, 4 deep, < 50 ms */
int kai_mask_changed(const kai_mask *m);               /* a loaded file changed since */
size_t kai_mask_count(const kai_mask *m);
size_t kai_mask_longest(const kai_mask *m);
int kai_mask_hits(const kai_mask *m);
/* preview.3: names (variables, then formats) it replaced, appended to out
 * comma-separated, each once; never a value. out must start NUL-terminated. */
void kai_mask_hit_names(const kai_mask *m, char *out, size_t n);
void kai_mask_hit_formats(const kai_mask *m, char *out, size_t n);
/* in -> a new buffer (caller frees) with known values and high-confidence
 * token formats replaced. */
char *kai_mask_apply(kai_mask *m, const char *in, size_t n, size_t *outn);
/* bytes of buf that may go out now (holds back a tail that could start a value) */
size_t kai_mask_flushable(const kai_mask *m, const char *buf, size_t n);
/* the masked view of a .env file, ending with Kai's note (caller frees) */
char *kai_mask_view_env(const char *path);
/* kai env add: 0 added/changed, 1 refused (would replace a hidden value),
 * -1 error. The rest of the file is kept byte for byte. */
int kai_env_add(const char *path, const char *name, const char *value, char *msg, size_t mn);

#endif /* KAI_H */
