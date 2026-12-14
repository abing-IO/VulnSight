#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// CWE-476 Demonstration: NULL Pointer Dereference

typedef struct {
    int id;
    char name[64];
    int active;
} UserProfile;

int process_profile_vulnerable(int user_id) {
    UserProfile *profile = (UserProfile *)malloc(sizeof(UserProfile));
    
    // VULNERABLE: Direct pointer dereference without checking if malloc returned NULL
    profile->id = user_id;
    strncpy(profile->name, "Anonymous", sizeof(profile->name) - 1);
    profile->active = 1;

    int status = profile->active;
    free(profile);
    return status;
}

int process_profile_patched(int user_id) {
    UserProfile *profile = (UserProfile *)malloc(sizeof(UserProfile));
    
    // PATCHED: Explicit NULL pointer validation before dereference with early exit
    if (profile == NULL) {
        return -1;
    }

    profile->id = user_id;
    strncpy(profile->name, "Anonymous", sizeof(profile->name) - 1);
    profile->active = 1;

    int status = profile->active;
    free(profile);
    return status;
}
