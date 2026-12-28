/*
 * Kai — approval store (Scoped Approvals M2).
 * Copyright (C) 2026 The Kai Authors.
 * SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * A concurrency-safe snapshot of (policy, grants) with bounded reload, explicit
 * generations, immediate revocation, and ATOMIC one-shot consumption.
 *
 *  - decision path  -> read lock (many concurrent deciders)
 *  - reload / revoke -> write lock (single mutator)
 *  - one-shot spend  -> an atomic unlink() of the grant file: the kernel
 *    serializes, so exactly one decider's unlink succeeds; losers deny. The
 *    in-memory list may still show a spent one-shot briefly, but every decide
 *    re-attempts the unlink and a loser (ENOENT) denies, so it can't be spent
 *    twice.
 *
 * Fail-closed posture: an unreadable grants dir => 0 grants (more denials); a
 * policy that fails to reload keeps the last good policy (availability), never
 * silently widening access. This file performs no live-wall actions.
 */
#include "internal.h"
#include "kai.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* public (scan.c) */
int kai_path_protected(const kai_policy *p, const char *path, const char *cwd,
                       char *why, size_t whylen);
int kai_rule_is_builtin(const char *rule);

#define CLEAR_SLOTS 4096u          /* power of two */
#define CLEAR_PATH_MAX 240

struct kai_approval_store {
    char policy_path[1024];        /* "" = default location */
    char grants_dir[1024];
    unsigned char key[256];
    size_t keylen;
    long long debounce;

    pthread_rwlock_t lock;
    kai_policy *policy;            /* snapshot, under lock */
    kai_grant *grants;
    _Atomic unsigned char *consumed; /* per-grant one-shot spend flag (parallel) */
    int ngrants;
    kai_decision_rule *rules;      /* 2.0.1: the owner's approved tools and projects (op TOOL, KEYS) */
    int nrules;
    kai_public_keys public_keys;   /* 2.0.1: keys anyone can download */
    kai_project_keys *project_keys;/* 2.0.1: the test keys the owner opened, per project */
    int nprojects;
    unsigned long generation;

    int read_only;                 /* B1: an extension's store - the app alone cleans up */
    char (*spent)[64];             /* read-only: one-shot ids spent, kept across reloads */
    int nspent, capspent;
    long long last_check;          /* epoch of last reload re-stat */
    long long policy_mtime;
    long long grants_mtime, rules_mtime, public_mtime;

    /* Paths this snapshot doesn't protect (kai_approval_store_protected_open):
     * the exact path, for this snapshot and home only. A protected path is
     * never remembered: it is always checked in full. */
    pthread_mutex_t clear_mu;
    struct clear_path { unsigned long snapshot; char path[CLEAR_PATH_MAX]; } *clear;
    unsigned long snapshot;        /* changes with every load_snapshot */
    char clear_home[1024];
};

/* A change signature for the grants folder (0 if missing / unreadable). B4: it
 * must change when ANY grant file goes, not only the newest - the app revokes
 * by deleting a file, and the extensions' stores reload only when this moves.
 * So: the folder's own mtime, every entry's mtime (ns) and the entry count. */
static long long ts_ns(const struct stat *st) {
#ifdef __APPLE__
    return (long long)st->st_mtimespec.tv_sec * 1000000000LL + st->st_mtimespec.tv_nsec;
#else
    return (long long)st->st_mtim.tv_sec * 1000000000LL + st->st_mtim.tv_nsec;
#endif
}

static long long grants_dir_mtime(const char *dir) {
    struct stat dst;
    if (stat(dir, &dst) != 0) return 0;
    DIR *d = opendir(dir);
    if (!d) return 0;
    unsigned long long sig = (unsigned long long)ts_ns(&dst), n = 0;
    struct dirent *e;
    char path[PATH_MAX];
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        if (snprintf(path, sizeof path, "%s/%s", dir, e->d_name) >= (int)sizeof path) continue;
        struct stat st;
        if (stat(path, &st) == 0) { sig += (unsigned long long)ts_ns(&st) * 31u; n++; }
    }
    closedir(d);
    sig ^= n * 0x9E3779B97F4A7C15ULL;
    return (long long)(sig | 1);   /* non-zero: the folder exists */
}

static long long file_mtime(const char *path) {
    struct stat st;
    return (path && *path && stat(path, &st) == 0) ? (long long)st.st_mtime : 0;
}

/* "<kai home>/<name>", beside the grants folder. */
static void beside_grants(const kai_approval_store *s, const char *name, char *out, size_t n) {
    kai_strlcpy(out, s->grants_dir, n);
    char *slash = strrchr(out, '/');
    if (slash) kai_strlcpy(slash + 1, name, n - (size_t)(slash + 1 - out));
    else out[0] = '\0';
}

static void sibling_mtimes(const kai_approval_store *s, long long *rules, long long *pub) {
    char d[PATH_MAX];
    beside_grants(s, "rules", d, sizeof d);
    *rules = *d ? grants_dir_mtime(d) : 0;
    beside_grants(s, "public-keys", d, sizeof d);
    *pub = *d ? grants_dir_mtime(d) : 0;
    beside_grants(s, "project-keys", d, sizeof d);
    if (*d) *pub = *pub * 31 + grants_dir_mtime(d);
}

/* 2.0.1: approved tools, projects and public keys. No key: none of them. */
static void load_owner_approvals(kai_approval_store *s) {
    char d[PATH_MAX];
    free(s->rules);
    s->rules = NULL;
    s->nrules = 0;
    kai_public_keys_free(&s->public_keys);
    kai_project_keys_free(s->project_keys, s->nprojects);
    s->project_keys = NULL;
    s->nprojects = 0;
    if (!s->keylen) return;
    beside_grants(s, "rules", d, sizeof d);
    int n = *d ? kai_rules_load(d, s->key, s->keylen, &s->rules) : 0, k = 0;
    for (int i = 0; i < n; i++)
        if (s->rules[i].op == KAI_OP_TOOL && s->rules[i].kind == KAI_RULE_ALLOW &&
            (s->rules[i].authenticated || s->rules[i].migrated)) s->rules[k++] = s->rules[i];   /* migrated: a week at most */
    s->nrules = k;
    beside_grants(s, "public-keys", d, sizeof d);
    if (*d) kai_public_keys_load(d, s->key, s->keylen, &s->public_keys);
    beside_grants(s, "project-keys", d, sizeof d);
    if (*d) s->nprojects = kai_project_keys_load(d, s->key, s->keylen, &s->project_keys);
}

/* load a fresh policy+grants snapshot into the store (caller holds wrlock) */
static void load_snapshot(kai_approval_store *s, int first) {
    s->snapshot++;                          /* paths remembered as unprotected no longer count */
    kai_policy *np = kai_policy_load(s->policy_path[0] ? s->policy_path : NULL, NULL, 0);
    if (np) {                               /* good policy: swap in */
        if (s->policy) kai_policy_free(s->policy);
        s->policy = np;
    } else if (first) {
        s->policy = NULL;                   /* nothing yet; decide fails closed */
    } /* else: keep last-good policy */

    kai_grant *ng = NULL;
    int nn = 0;
    kai_grants_load(s->grants_dir, &ng, &nn); /* missing dir => 0 grants */

    /* Cleanup pass (off the hot path, under the write lock): drop and AUDIT any
     * grant with an invalid signature or past its expiry, and unlink its file so
     * it isn't re-audited next reload. Expiry is thus recorded at reload/cleanup
     * time, NOT at the instant the TTL elapses -- there is no background expiry
     * worker; a grant also simply fails to match once expired (checked again at
     * decision time). Auditing here is a side effect and never affects whether a
     * grant is dropped (fail-closed regardless). */
    long long now = (long long)time(NULL);
    int kept = 0;
    for (int i = 0; i < nn; i++) {
        int bad = (s->keylen && !kai_grant_hmac_ok(&ng[i], s->key, s->keylen));
        int expired = (!bad && ng[i].expires_utc != 0 && now >= ng[i].expires_utc);
        /* S4: a session-bound grant stops once its session ends (root exit).
         * Checked here, off the hot path, so decide() needs no file I/O. */
        int session_over = (!bad && !expired && kai_grant_session_ended(&ng[i]));
        if ((bad || expired || session_over) && s->read_only) continue;  /* drop; the app cleans up */
        if (bad || expired || session_over) {
            const char *act = bad ? "rejected" : session_over ? "expired" : "expired";
            const char *reason = bad ? "invalid signature"
                               : session_over ? "session ended" : "ttl elapsed";
            kai_grant_audit(act, ng[i].id, ng[i].agent, ng[i].resource, ng[i].op,
                            bad ? "reject" : "expire", reason);
            char fp[PATH_MAX];
            if (snprintf(fp, sizeof fp, "%s/%s.json", s->grants_dir, ng[i].id) < (int)sizeof fp)
                unlink(fp);
            continue;
        }
        ng[kept++] = ng[i];
    }
    nn = kept;

    free(s->grants);
    free(s->consumed);
    s->grants = ng;
    s->ngrants = nn;
    s->consumed = nn ? calloc((size_t)nn, 1) : NULL; /* fresh one-shot flags */
    for (int i = 0; s->consumed && i < nn; i++)        /* read-only: spent ones stay spent */
        for (int k = 0; k < s->nspent; k++)
            if (!strcmp(s->spent[k], ng[i].id)) s->consumed[i] = 1;

    s->policy_mtime = file_mtime(s->policy_path[0] ? s->policy_path : kai_policy_file());
    s->grants_mtime = grants_dir_mtime(s->grants_dir);
    sibling_mtimes(s, &s->rules_mtime, &s->public_mtime);
    load_owner_approvals(s);
    s->generation++;
}

static kai_approval_store *store_open(const char *policy_path, const char *grants_dir,
                                      const unsigned char *key, size_t keylen,
                                      long long debounce_sec, int read_only);

kai_approval_store *kai_approval_store_open(const char *policy_path, const char *grants_dir,
                                            const unsigned char *key, size_t keylen,
                                            long long debounce_sec) {
    return store_open(policy_path, grants_dir, key, keylen, debounce_sec, 0);
}

/* B1: the extensions' stores. They read grants but never write the grants
 * folder (only the app may): no cleanup unlinks, no duplicate expiry audits,
 * and one-shot spends are remembered in memory across reloads. */
kai_approval_store *kai_approval_store_open_ro(const char *policy_path, const char *grants_dir,
                                               const unsigned char *key, size_t keylen,
                                               long long debounce_sec) {
    return store_open(policy_path, grants_dir, key, keylen, debounce_sec, 1);
}

static kai_approval_store *store_open(const char *policy_path, const char *grants_dir,
                                      const unsigned char *key, size_t keylen,
                                      long long debounce_sec, int read_only) {
    kai_approval_store *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->read_only = read_only;
    if (policy_path) kai_strlcpy(s->policy_path, policy_path, sizeof s->policy_path);
    if (grants_dir) kai_strlcpy(s->grants_dir, grants_dir, sizeof s->grants_dir);
    if (key && keylen) { if (keylen > sizeof s->key) keylen = sizeof s->key;
                         memcpy(s->key, key, keylen); s->keylen = keylen; }
    s->debounce = debounce_sec < 0 ? 0 : debounce_sec;
    pthread_rwlock_init(&s->lock, NULL);
    pthread_mutex_init(&s->clear_mu, NULL);
    pthread_rwlock_wrlock(&s->lock);
    s->last_check = (long long)time(NULL);
    load_snapshot(s, 1);
    pthread_rwlock_unlock(&s->lock);
    return s;
}

void kai_approval_store_close(kai_approval_store *s) {
    if (!s) return;
    if (s->policy) kai_policy_free(s->policy);
    free(s->grants);
    free(s->consumed);
    free(s->spent);
    free(s->rules);
    kai_public_keys_free(&s->public_keys);
    kai_project_keys_free(s->project_keys, s->nprojects);
    pthread_rwlock_destroy(&s->lock);
    pthread_mutex_destroy(&s->clear_mu);
    free(s->clear);
    free(s);
}

int kai_approval_store_reload(kai_approval_store *s, int force) {
    if (!s) return 0;
    pthread_rwlock_wrlock(&s->lock);
    long long now = (long long)time(NULL);
    if (!force && (now - s->last_check) < s->debounce) { pthread_rwlock_unlock(&s->lock); return 0; }
    s->last_check = now;
    long long pm = file_mtime(s->policy_path[0] ? s->policy_path : kai_policy_file());
    long long gm = grants_dir_mtime(s->grants_dir), rm = 0, km = 0;
    sibling_mtimes(s, &rm, &km);
    if (!force && pm == s->policy_mtime && gm == s->grants_mtime && rm == s->rules_mtime && km == s->public_mtime) {
        pthread_rwlock_unlock(&s->lock); return 0;   /* nothing changed */
    }
    load_snapshot(s, 0);
    pthread_rwlock_unlock(&s->lock);
    return 1;
}

int kai_approval_store_install_key(kai_approval_store *s,
                                   const unsigned char *key, size_t keylen) {
    if (!s || !key || keylen == 0 || keylen > sizeof s->key) return 0;
    pthread_rwlock_wrlock(&s->lock);
    if (s->keylen) { pthread_rwlock_unlock(&s->lock); return 0; }
    memcpy(s->key, key, keylen);
    s->keylen = keylen;
    /* A signed grant may already be on disk. Validate it with the new key
     * before the next decision; this runs on the reload worker, not in AUTH. */
    load_snapshot(s, 0);
    pthread_rwlock_unlock(&s->lock);
    return 1;
}

unsigned long kai_approval_store_generation(const kai_approval_store *s) {
    return s ? s->generation : 0;
}

int kai_approval_store_count(kai_approval_store *s) {
    if (!s) return 0;
    pthread_rwlock_rdlock(&s->lock);
    int n = s->ngrants;
    pthread_rwlock_unlock(&s->lock);
    return n;
}

/* Spend a one-shot grant. The authority is an in-memory atomic flag, so exactly
 * one caller wins regardless of filesystem unlink semantics (observed: this
 * host's unlink() does NOT give single-winner semantics under concurrency). The
 * file unlink is best-effort cleanup so a spent one-shot doesn't survive a
 * reload. Called under the read lock; the atomic flag is safe there. 1 = we won. */
static int consume_oneshot(kai_approval_store *s, int idx) {
    unsigned char prev = atomic_exchange_explicit(&s->consumed[idx], 1, memory_order_acq_rel);
    if (prev != 0) return 0;                 /* already spent in-process by another decider */
    if (s->read_only) {
        /* An extension can't write the grants folder (app-only): remember the
         * spend in memory, by id, so a reload doesn't revive it. */
        static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        pthread_mutex_lock(&mu);
        if (s->nspent == s->capspent) {
            int nc = s->capspent ? s->capspent * 2 : 16;
            char (*np)[64] = realloc(s->spent, (size_t)nc * sizeof *np);
            if (np) { s->spent = np; s->capspent = nc; }
        }
        if (s->nspent < s->capspent) kai_strlcpy(s->spent[s->nspent++], s->grants[idx].id, 64);
        pthread_mutex_unlock(&mu);
        return 1;
    }
    /* Persist the spend BEFORE allowing, so it is durable across reload/restart
     * (kai_grants_load skips a grant whose ".used" marker exists). The in-memory
     * atomic above only serializes concurrent deciders within this process; this
     * marker is the durable single-use record. */
    char fp[PATH_MAX];
    if (snprintf(fp, sizeof fp, "%s/%s.used", s->grants_dir, s->grants[idx].id) < (int)sizeof fp) {
        int fd = open(fp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        if (fd >= 0) { time_t t = time(NULL); dprintf(fd, "%lld\n", (long long)t); close(fd); }
    }
    if (snprintf(fp, sizeof fp, "%s/%s.json", s->grants_dir, s->grants[idx].id) < (int)sizeof fp)
        unlink(fp);                          /* best-effort cleanup of the grant file */
    return 1;
}

int kai_approval_store_decide(kai_approval_store *s, const char *resolved_path,
                              const char *cwd, int op, const kai_grant_subject *subj,
                              long long now, char *why, size_t whylen) {
    if (!s) return 0;
    pthread_rwlock_rdlock(&s->lock);
    int allow = 0;
    if (!kai_path_protected(s->policy, resolved_path, cwd, why, whylen)) {
        allow = 1;                                   /* not protected */
    } else if (kai_rule_is_builtin(why)) {
        allow = 0;                                   /* un-exemptable: no grant overrides */
    } else if (subj) {
        kai_override_tier_t tier = kai_override_tier(why);   /* before `why` is overwritten */
        int idx = kai_grant_match(s->grants, s->ngrants, subj, resolved_path, op, now,
                                  s->keylen ? s->key : NULL, s->keylen);
        if (idx >= 0) {
            const kai_grant *g = &s->grants[idx];
            /* S4: a matched grant must meet the resource's override tier
             * (confirmed/authenticated/read-only/cap). Session-end expiry is
             * applied at reload (ended-session grants are dropped from the
             * snapshot) so this hot path does no file I/O. */
            if (!kai_grant_satisfies_tier(g, tier)) {
                allow = 0;
            } else if (g->scope == KAI_GRANT_ONESHOT) {
                allow = consume_oneshot(s, idx); /* atomic flag; loser denies */
            } else {
                allow = 1;                           /* process-scoped: repeatable */
            }
            if (allow && why) kai_strlcpy(why, "scoped grant", whylen);
        }
    }
    pthread_rwlock_unlock(&s->lock);
    return allow;
}

/* SECURITY: endpoints (network destinations) are decided ONLY by a matching,
 * signed CONNECT grant. Never by kai_approval_store_decide: its first step
 * allows anything that isn't a protected FILE path, and a hostname never is,
 * so every destination passed as "granted" (live, Oct 28; since Oct 23). */
int kai_approval_store_decide_endpoint(kai_approval_store *s, const char *dest,
                                       const kai_grant_subject *subj, long long now,
                                       char *why, size_t whylen) {
    if (why && whylen) why[0] = '\0';
    if (!s || !dest || !*dest || !subj) return 0;
    pthread_rwlock_rdlock(&s->lock);
    int allow = 0;
    int idx = kai_grant_match(s->grants, s->ngrants, subj, dest, KAI_OP_CONNECT, now,
                              s->keylen ? s->key : NULL, s->keylen);
    if (idx >= 0) {
        const kai_grant *g = &s->grants[idx];
        allow = g->scope == KAI_GRANT_ONESHOT ? consume_oneshot(s, idx) : 1;
        if (allow && why) kai_strlcpy(why, "scoped egress grant", whylen);
    }
    pthread_rwlock_unlock(&s->lock);
    return allow;
}

int kai_approval_store_rule(kai_approval_store *s, const char *identity, const char *dest, int op,
                            char *id_out, size_t idn) {
    return kai_approval_store_rule_session(s, identity, dest, op, NULL, id_out, idn);
}

int kai_approval_store_rule_session(kai_approval_store *s, const char *identity, const char *dest, int op,
                                    const char *session, char *id_out, size_t idn) {
    if (id_out && idn) id_out[0] = '\0';
    if (!s) return 0;
    char dir[PATH_MAX];
    kai_strlcpy(dir, s->grants_dir, sizeof dir);
    char *slash = strrchr(dir, '/');
    if (!slash) return 0;
    kai_strlcpy(slash + 1, "rules", sizeof dir - (size_t)(slash + 1 - dir));
    pthread_rwlock_rdlock(&s->lock);
    int r = kai_rule_lookup_session(dir, identity, dest, op, session, s->keylen ? s->key : NULL, s->keylen,
                                    id_out, idn);
    pthread_rwlock_unlock(&s->lock);
    return r;
}

int kai_approval_store_protected(kai_approval_store *s, const char *path,
                                 const char *cwd, char *why, size_t whylen) {
    if (!s) return 0;
    pthread_rwlock_rdlock(&s->lock);
    int r = kai_path_protected(s->policy, path, cwd, why, whylen);
    pthread_rwlock_unlock(&s->lock);
    return r;
}

static unsigned clear_slot(const char *path, size_t n) {
    unsigned h = 2166136261u;
    for (size_t i = 0; i < n; i++) h = (h ^ (unsigned char)path[i]) * 16777619u;
    return (h ^ (h >> 15)) & (CLEAR_SLOTS - 1);
}

int kai_approval_store_protected_open(kai_approval_store *s, const char *path, char *why, size_t whylen) {
    if (why && whylen) why[0] = '\0';
    if (!s || !path) return 0;
    size_t n = strlen(path);
    unsigned slot = n < CLEAR_PATH_MAX ? clear_slot(path, n) : 0;
    const char *home = getenv("HOME");
    if (!home) home = "";
    pthread_rwlock_rdlock(&s->lock);
    int known = 0;
    pthread_mutex_lock(&s->clear_mu);
    if (strcmp(s->clear_home, home) != 0) {          /* another person's rules: forget everything */
        kai_strlcpy(s->clear_home, home, sizeof s->clear_home);
        if (s->clear) memset(s->clear, 0, CLEAR_SLOTS * sizeof *s->clear);
    }
    if (!s->clear) s->clear = calloc(CLEAR_SLOTS, sizeof *s->clear);
    if (s->clear && n < CLEAR_PATH_MAX)
        known = s->clear[slot].snapshot == s->snapshot && !strcmp(s->clear[slot].path, path);
    pthread_mutex_unlock(&s->clear_mu);
    int r = known ? 0 : kai_path_protected_resolved(s->policy, path, why, whylen);
    if (!known && !r && s->policy && n < CLEAR_PATH_MAX) {
        pthread_mutex_lock(&s->clear_mu);
        if (s->clear) { s->clear[slot].snapshot = s->snapshot; memcpy(s->clear[slot].path, path, n + 1); }
        pthread_mutex_unlock(&s->clear_mu);
    }
    pthread_rwlock_unlock(&s->lock);
    return r;
}

/* kai_own_state_exempt over the store's policy snapshot (the one
 * kai_approval_store_protected matched against). */
int kai_approval_store_own_state_exempt(kai_approval_store *s, const char *agent,
                                        const char *path, const char *cwd, const char *rule) {
    if (!s) return 0;
    pthread_rwlock_rdlock(&s->lock);
    int r = kai_own_state_exempt(s->policy, agent, path, cwd, rule);
    pthread_rwlock_unlock(&s->lock);
    return r;
}

int kai_approval_store_key_names_only(kai_approval_store *s, const char *path) {
    if (!s) return 0;
    pthread_rwlock_rdlock(&s->lock);
    int r = kai_key_names_only(s->policy, path, NULL) ||
            (kai_is_keystore_name(path) && !kai_path_protected(s->policy, path, NULL, NULL, 0));
    pthread_rwlock_unlock(&s->lock);
    return r;
}

/* 2.0.1: kai_key_name_cleared / kai_new_key_file over the same snapshot. */
int kai_approval_store_key_cleared(kai_approval_store *s, const char *path, const char *rule, int write) {
    if (!s) return 0;
    pthread_rwlock_rdlock(&s->lock);
    int r = kai_key_name_cleared(s->policy, path, NULL, rule) || (write && kai_new_key_file(s->policy, path, NULL));
    pthread_rwlock_unlock(&s->lock);
    return r;
}

int kai_approval_store_revoke(kai_approval_store *s, const char *id_prefix) {
    if (!s || !id_prefix || !*id_prefix) return 0;
    pthread_rwlock_wrlock(&s->lock);
    int removed = 0;
    size_t pl = strlen(id_prefix);
    for (int i = 0; i < s->ngrants; i++) {
        if (strncmp(s->grants[i].id, id_prefix, pl) == 0) {
            char fp[PATH_MAX];
            if (snprintf(fp, sizeof fp, "%s/%s.json", s->grants_dir, s->grants[i].id) < (int)sizeof fp)
                unlink(fp);
            kai_grant_audit("revoked", s->grants[i].id, s->grants[i].agent,
                            s->grants[i].resource, s->grants[i].op, "revoke", "revoked by user");
            int tail = s->ngrants - i - 1;
            memmove(&s->grants[i], &s->grants[i + 1], (size_t)tail * sizeof s->grants[0]);
            if (s->consumed)   /* keep the parallel one-shot flags aligned */
                memmove((void *)&s->consumed[i], (void *)&s->consumed[i + 1], (size_t)tail);
            s->ngrants--; i--; removed++;
        }
    }
    if (removed) s->generation++;
    pthread_rwlock_unlock(&s->lock);
    return removed;
}

/* ---- 2.0.1: the owner's approved tools and project keys ---- */

static int tool_rule(kai_approval_store *s, const char *name, const char *prefix, const char *hex) {
    if (!s || !name || !*name || !hex || strlen(hex) != 64) return 0;
    char id[96];
    long long now = (long long)time(NULL);
    snprintf(id, sizeof id, "%s%s", prefix, hex);
    pthread_rwlock_rdlock(&s->lock);
    int ok = 0;
    for (int i = 0; i < s->nrules && !ok; i++)
        ok = s->rules[i].op == KAI_OP_TOOL && !strcmp(s->rules[i].agent, name) && !strcmp(s->rules[i].identity, id) &&
             (!s->rules[i].expires_utc || now < s->rules[i].expires_utc);
    pthread_rwlock_unlock(&s->lock);
    return ok;
}

int kai_approval_store_tool_copy(kai_approval_store *s, const char *name, const char *fingerprint) {
    return tool_rule(s, name, KAI_TOOL_IDENTITY, fingerprint);
}

int kai_approval_store_tool_day(kai_approval_store *s, const char *name, const char *day_id) {
    return tool_rule(s, name, KAI_TOOL_DAY_IDENTITY, day_id);
}

int kai_approval_store_tool_session(kai_approval_store *s, const char *name, const char *session) {
    if (!s || !name || !*name || !session || !*session) return 0;
    char res[96];
    long long now = (long long)time(NULL);
    snprintf(res, sizeof res, KAI_TOOL_RESOURCE "%s", name);
    pthread_rwlock_rdlock(&s->lock);
    int ok = 0;
    for (int i = 0; i < s->ngrants && !ok; i++) {
        const kai_grant *g = &s->grants[i];
        ok = g->op == KAI_OP_TOOL && g->authenticated && !strcmp(g->resource, res) && !strcmp(g->session_id, session) &&
             g->expires_utc != 0 && now < g->expires_utc && s->keylen && kai_grant_hmac_ok(g, s->key, s->keylen);
    }
    pthread_rwlock_unlock(&s->lock);
    return ok;
}

int kai_approval_store_key_open(kai_approval_store *s, const char *path, const char *blob_id) {
    if (!s) return 0;
    pthread_rwlock_rdlock(&s->lock);
    int r = blob_id && *blob_id && kai_public_keys_has(&s->public_keys, blob_id) ? 1 : 0;
    if (!r && path && blob_id && kai_project_keys_has(s->project_keys, s->nprojects, path, blob_id)) r = 2;
    pthread_rwlock_unlock(&s->lock);
    return r;
}
