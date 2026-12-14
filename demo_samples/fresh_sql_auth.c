#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

// CWE-89 Demonstration: Vulnerable vs Parameterized Authentication

int authenticate_user_vulnerable(sqlite3 *db, const char *username, const char *password) {
    char query[512];
    // VULNERABLE: Direct string formatting concatenates untrusted input into SQL
    snprintf(query, sizeof(query),
             "SELECT id FROM users WHERE username = '%s' AND password = '%s';",
             username, password);

    char *errmsg = NULL;
    int rc = sqlite3_exec(db, query, NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) {
        sqlite3_free(errmsg);
        return 0;
    }
    return 1;
}

int authenticate_user_patched(sqlite3 *db, const char *username, const char *password) {
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT id FROM users WHERE username = ? AND password = ?;";

    // PATCHED: Parameterized query using prepared statement and binding
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }

    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, password, -1, SQLITE_STATIC);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    return (rc == SQLITE_ROW) ? 1 : 0;
}
