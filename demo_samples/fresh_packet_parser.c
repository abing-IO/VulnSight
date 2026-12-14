#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * Network packet header parsing routine.
 * Extracts session identifier string into a local stack buffer.
 *
 * Flaw: Unbounded string copy into fixed-capacity destination buffer.
 */
int process_session_packet(const char *untrusted_payload, int payload_len) {
    char session_buffer[64];
    int result = 0;

    if (untrusted_payload == NULL) {
        return -1;
    }

    /* Unsafe memory copy: No bounds check against destination buffer capacity (64 bytes) */
    strcpy(session_buffer, untrusted_payload);

    printf("Processing active session: %s\n", session_buffer);
    return result;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <payload_data>\n", argv[0]);
        return 1;
    }
    return process_session_packet(argv[1], strlen(argv[1]));
}
