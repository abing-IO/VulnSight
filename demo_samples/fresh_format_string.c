#include <stdio.h>
#include <syslog.h>

// CWE-134 Demonstration: Format String Vulnerability

void log_user_message_vulnerable(const char *user_msg) {
    // VULNERABLE: Direct variable passed as format string allows %n/%x exploits
    printf(user_msg);
    syslog(LOG_INFO, user_msg);
}

void log_user_message_patched(const char *user_msg) {
    // PATCHED: Hardcoded constant format specifier "%s" prevents format string exploits
    printf("%s", user_msg);
    syslog(LOG_INFO, "%s", user_msg);
}
