#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * Diagnostic network reachability check utility.
 * Accepts a user-supplied target address and executes a ping probe.
 *
 * Flaw: Untrusted host string formatted directly into shell command buffer.
 */
int check_network_host(const char *target_host) {
    char cmd[256];
    int status = 0;

    if (target_host == NULL || strlen(target_host) == 0) {
        fprintf(stderr, "Error: Target host cannot be empty\n");
        return -1;
    }

    /* Unsafe command concatenation: Attacker can supply "8.8.8.8; id" */
    snprintf(cmd, sizeof(cmd), "ping -c 3 %s", target_host);

    /* Command executed directly via system shell */
    status = system(cmd);

    return status;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <hostname_or_ip>\n", argv[0]);
        return 1;
    }
    return check_network_host(argv[1]);
}
