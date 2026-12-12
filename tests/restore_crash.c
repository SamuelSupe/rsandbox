// Kill only the test CLI, on the chosen side of the restore transaction's commit point.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>

int rename(const char *from, const char *to) {
    int (*real_rename)(const char *, const char *) = dlsym(RTLD_NEXT, "rename");
    const char *phase = getenv("RESTORE_CRASH");
    const char *name = strrchr(to, '/');
    if (!phase || !name || strcmp(name, "/.rsbx_txn_commit_done") != 0)
        return real_rename(from, to);

    if (strcmp(phase, "before") == 0)
        raise(SIGKILL);
    int rc = real_rename(from, to);
    if (rc == 0 && strcmp(phase, "after") == 0)
        raise(SIGKILL);
    return rc;
}
