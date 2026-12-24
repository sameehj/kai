/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial */
/* How Kai's hooks and CLI start kai-mask, the one program that opens a .env:
 * maskrun_posix.c (fork/exec) and maskrun_win.c (CreateProcessW). */
#ifndef KAI_MASKRUN_H
#define KAI_MASKRUN_H
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

const char *kai_maskrun_bin(void);
int kai_maskrun_ready(void);              /* is kai-mask installed */
const char *kai_maskrun_tmp(void);        /* where masked copies go: /tmp, or the user's temp folder */
/* The masked view of a .env: into a new private folder (its path in out), or
 * into out itself. 0 ok. */
int kai_maskrun_copy(const char *path, char *out, size_t n);
int kai_maskrun_view(const char *path, char *out, size_t n);
/* kai-mask --filter in cwd: in -> *out (caller wipes). 0 ok. */
int kai_maskrun_filter(const char *cwd, const char *in, size_t n, char **out, size_t *outn);
/* Become kai-mask (Windows: run it, then exit with its exit code). Returns
 * only when it can't start. */
void kai_maskrun_exec(char *const argv[]);

#define MASK_MAX (16u << 20)

typedef struct { char *b; size_t n, cap; int ok, count; } mbuf;

static void mb_put(mbuf *s, const char *p, size_t n) {
    if (!s->ok) return;
    if (s->n + n + 1 > s->cap) {
        size_t c = s->cap ? s->cap : 4096;
        while (c < s->n + n + 1) c *= 2;
        if (c > MASK_MAX) { s->ok = 0; return; }
        char *nb = realloc(s->b, c);
        if (!nb) { s->ok = 0; return; }
        s->b = nb;
        s->cap = c;
    }
    memcpy(s->b + s->n, p, n);
    s->n += n;
    s->b[s->n] = '\0';
}

static void wipe(char *p, size_t n) {
    if (p) { memset(p, 0, n); free(p); }
}

#endif
