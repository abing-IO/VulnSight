#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// CWE-416 Demonstration: Use After Free

typedef struct {
    char *session_token;
    int is_admin;
} SessionContext;

void cleanup_session_vulnerable(SessionContext *ctx) {
    if (ctx && ctx->session_token) {
        free(ctx->session_token);
        // VULNERABLE: Pointer is freed but not nullified; dangling pointer dereference
        if (ctx->session_token[0] == 'A') {
            printf("Admin session freed\n");
        }
    }
}

void cleanup_session_patched(SessionContext *ctx) {
    if (ctx && ctx->session_token) {
        // PATCHED: Cache property before free and immediately nullify dangling pointer
        int was_admin_token = (ctx->session_token[0] == 'A');
        free(ctx->session_token);
        ctx->session_token = NULL;

        if (was_admin_token) {
            printf("Admin session freed safely\n");
        }
    }
}
