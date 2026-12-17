// G004 test fixture only. The administrator verifies the installation and
// supplies a clean environment BEFORE the dynamic loader starts this process.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define PREFIX "/opt/gjc-running-dwait-v1"
#define COMMAND "gjc-remote-service"
#define LAUNCHER PREFIX "/bin/" COMMAND
#define SEARCH_PATH PREFIX "/controller/runtime/bin:" PREFIX "/controller/node_modules/.bin"

static bool valid_request(int argc, char **argv) {
    return argc == 2 && (!strcmp(argv[0], COMMAND) || !strcmp(argv[0], LAUNCHER)) &&
           !strcmp(argv[1], "status");
}

static bool protected_launcher(void) {
    char path[sizeof(LAUNCHER)];
    ssize_t size = readlink("/proc/self/exe", path, sizeof(path));
    if (size != (ssize_t)sizeof(LAUNCHER) - 1 || memcmp(path, LAUNCHER, sizeof(LAUNCHER) - 1))
        return false;

    const char *dirs[] = {"/", "/opt", PREFIX, PREFIX "/bin"};
    struct stat st, running;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        if (lstat(dirs[i], &st) || !S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 0022))
            return false;
    }
    return !lstat(LAUNCHER, &st) && S_ISREG(st.st_mode) && !st.st_uid &&
           !(st.st_mode & (S_ISUID | S_ISGID | 0022)) && !stat("/proc/self/exe", &running) &&
           st.st_dev == running.st_dev && st.st_ino == running.st_ino;
}

static bool valid_credentials(FILE *status) {
    // Linux reports real, effective, saved and filesystem IDs in this order.
    const char *required[] = {
        "Uid:\t1000\t1000\t1000\t1000\n", "Gid:\t1000\t1000\t1000\t1000\n",
        "CapInh:\t0000000000000000\n", "CapPrm:\t0000000000000000\n",
        "CapEff:\t0000000000000000\n", "CapAmb:\t0000000000000000\n",
    };
    unsigned found = 0;
    char *line = NULL;
    size_t capacity = 0;
    while (getline(&line, &capacity, status) >= 0) {
        for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i) {
            if (!strcmp(line, required[i])) found |= 1U << i;
        }
    }
    free(line);
    return feof(status) && !ferror(status) && found == (1U << (sizeof(required) / sizeof(required[0]))) - 1;
}

static bool valid_identity(void) {
    gid_t group;
    int count = getgroups(1, &group);
    if (count < 0 || (count && group != 1000)) return false;
    FILE *status = fopen("/proc/self/status", "re");
    if (!status) return false;
    bool valid = valid_credentials(status);
    return fclose(status) == 0 && valid;
}

static bool null_device(const struct stat *st) {
    return S_ISCHR(st->st_mode) && st->st_rdev == makedev(1, 3);
}

static bool prepare_io(void) {
    if (close_range(3, ~0U, 0) || chdir("/")) return false;
    for (int fd = 0; fd <= 2; ++fd) {
        struct stat st;
        int flags = fcntl(fd, F_GETFL);
        if (flags < 0 || (flags & O_PATH) || fstat(fd, &st)) return false;
        int mode = flags & O_ACCMODE;
        if (mode != O_RDWR && mode != (fd ? O_WRONLY : O_RDONLY)) return false;
        if (!S_ISFIFO(st.st_mode) && !S_ISSOCK(st.st_mode) && !(fd == 2 && null_device(&st)))
            return false;
    }
    return true;
}

static bool confine(void) {
    // Establish that the adapter's post-exec denial probe is writable here.
    int probe = open("/proc/self/comm", O_WRONLY | O_CLOEXEC);
    if (probe < 0 || close(probe)) return false;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) ||
        syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION) < 3)
        return false;

    const struct landlock_ruleset_attr policy = {
        .handled_access_fs = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |
            LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
            LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO |
            LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_REFER |
            LANDLOCK_ACCESS_FS_TRUNCATE,
    };
    int rules = syscall(SYS_landlock_create_ruleset, &policy, sizeof(policy), 0);
    if (rules < 0) return false;
    int device = open("/dev/null", O_PATH | O_NOFOLLOW | O_CLOEXEC);
    const struct landlock_path_beneath_attr exception = {
        .parent_fd = device, .allowed_access = LANDLOCK_ACCESS_FS_WRITE_FILE,
    };
    struct stat st;
    bool ok = device >= 0 && !fstat(device, &st) && null_device(&st) &&
              !syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH, &exception, 0) &&
              !syscall(SYS_landlock_restrict_self, rules, 0);
    if (device >= 0 && close(device)) ok = false;
    if (close(rules) || !ok) return false;
    probe = open("/proc/self/comm", O_WRONLY | O_CLOEXEC);
    if (probe < 0) return errno == EACCES;
    close(probe);
    return false;
}

static bool clean_environment(void) {
    return !clearenv() && !setenv("PATH", SEARCH_PATH, 1) && !setenv("HOME", "/nonexistent", 1) &&
           !setenv("LANG", "C", 1) && !setenv("LC_ALL", "C", 1) && !setenv("TZ", "UTC", 1);
}

int main(int argc, char **argv) {
    if (!valid_request(argc, argv)) return 64;
    if (!clean_environment() || !prepare_io() || !valid_identity() || !protected_launcher() || !confine())
        return 1;
    char *const command[] = {COMMAND, "status", NULL};
    execvp(COMMAND, command);
    return 1;
}
