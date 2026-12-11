#include <aribb61/arib_std_b61.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <libproc.h>
#include <sys/sysctl.h>
#endif
#endif

static const char usage[] = "Usage: b61dec [--cas-proxy HOST:PORT] [--emm] [--strip] [--verbose]\n";

#ifndef _WIN32
static int mail_host_name(const char *value)
{
    const char *base = strrchr(value, '/');
    base = base ? base + 1 : value;
    return strcmp(value, "Mirakurun: Server") == 0 || strcmp(base, "mirakc") == 0 ||
           strncmp(base, "mirakc-", 7) == 0;
}

#if defined(__APPLE__)
static int mail_host_process(pid_t pid)
{
    int mib[] = { CTL_KERN, KERN_PROCARGS2, pid };
    size_t size = 0;
    if (sysctl(mib, 3, NULL, &size, NULL, 0) != 0 || size <= sizeof(int)) return 0;
    char *buffer = malloc(size);
    if (!buffer) return 0;
    int matched = 0;
    if (sysctl(mib, 3, buffer, &size, NULL, 0) == 0) {
        char *end = buffer + size;
        char *argv = memchr(buffer + sizeof(int), 0, size - sizeof(int));
        if (argv) {
            while (argv < end && !*argv) ++argv;
            matched = memchr(argv, 0, (size_t)(end - argv)) != NULL && mail_host_name(argv);
        }
    }
    free(buffer);
    return matched;
}
#endif

static int mail_host_ancestor(void)
{
    pid_t pid = getppid();
    while (pid > 1) {
#if defined(__linux__)
        char path[64], value[1024];
        snprintf(path, sizeof(path), "/proc/%ld/cmdline", (long)pid);
        FILE *file = fopen(path, "r");
        if (!file) return 0;
        size_t len = fread(value, 1, sizeof(value) - 1, file);
        fclose(file);
        value[len] = 0;
        if (mail_host_name(value)) return 1;
        snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
        file = fopen(path, "r");
        if (!file) return 0;
        char *line = fgets(value, sizeof(value), file);
        fclose(file);
        char *end = line ? strrchr(value, ')') : NULL;
        long parent;
        if (!end || sscanf(end + 1, " %*c %ld", &parent) != 1) return 0;
        pid = (pid_t)parent;
#elif defined(__APPLE__)
        struct proc_bsdinfo info;
        if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info)) return 0;
        if (mail_host_process(pid)) return 1;
        pid = (pid_t)info.pbi_ppid;
#else
        return 0;
#endif
    }
    return 0;
}

static void mail_event(void *opaque, const ARIB_STD_B61_MAIL_MESSAGE *m)
{
    FILE *out = opaque;
    fprintf(out, "{\"system\":\"B61\",\"stream\":%u,\"caSystemId\":%u,\"cardId\":\"",
            m->stream_id, m->ca_system_id);
    for (int i = 0; i < 6; ++i) fprintf(out, "%02x", m->card_id[i]);
    fprintf(out, "\",\"error\":%d,\"common\":%s,\"broadcasterId\":%u,\"messageId\":%u,"
            "\"fixedMessageId\":%u,\"version\":%u,\"formatVersion\":%u,\"data\":\"",
            m->error, m->common ? "true" : "false", m->broadcaster_id, m->message_id,
            m->fixed_message_id, m->version, m->format_version);
    for (uint32_t i = 0; i < m->size; ++i) fprintf(out, "%02x", m->data[i]);
    fputs("\"}\n", out);
    fflush(out);
}
#endif

int main(int argc, char **argv)
{
    unsigned char bytes[64 * 1024];
    ARIB_STD_B61 *ctx = create_arib_std_b61();
    if (!ctx) return 1;
#ifndef _WIN32
    if (mail_host_ancestor() && fcntl(4, F_GETFD) != -1) {
        FILE *mail = fdopen(4, "w");
        if (!mail || arib_std_b61_set_mail_callback(ctx, mail_event, mail) < 0) return 1;
        fputs("{\"ready\":true}\n", mail);
        fflush(mail);
    }
#endif
    for (int i = 1; i < argc; i++) {
        int rc;
        if (!strcmp(argv[i], "--cas-proxy") && i + 1 < argc && argv[i+1][0] && argv[i+1][0] != 45)
            rc = arib_std_b61_set_cas_proxy(ctx, argv[++i]);
        else if (!strcmp(argv[i], "--emm")) rc = arib_std_b61_set_emm_proc(ctx, 1);
        else if (!strcmp(argv[i], "--strip")) rc = arib_std_b61_set_strip(ctx, 1);
        else if (!strcmp(argv[i], "--verbose")) rc = arib_std_b61_set_verbose(ctx, 1);
        else if (!strcmp(argv[i], "--help")) {
            fputs(usage, stdout);
            arib_std_b61_release(ctx);
            return 0;
        } else rc = -1;
        if (rc < 0) {
            fputs(usage, stderr);
            arib_std_b61_release(ctx);
            return 2;
        }
    }
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    int status = 1;
    int previous_warning = 0;
    for (;;) {
        size_t n = fread(bytes, 1, sizeof(bytes), stdin);
        if (ferror(stdin)) break;
        ARIB_STD_B61_BUFFER in = { bytes, (uint32_t)n }, out = {0};
        int rc = n ? arib_std_b61_put(ctx, &in) : arib_std_b61_flush(ctx);
        if (rc < 0) {
            fprintf(stderr, "b61dec: stream processing failed (%d)\n", rc);
            break;
        }
        if (rc & ~previous_warning & ARIB_STD_B61_WARN_UNVERIFIED)
            fputs("b61dec: dropped packet requiring unsupported authentication\n", stderr);
        if (rc & ~previous_warning & ARIB_STD_B61_WARN_UNDECRYPTED)
            fputs("b61dec: input contains packets that could not be descrambled\n", stderr);
        previous_warning = rc;
        if (arib_std_b61_get(ctx, &out) < 0) break;
        if (out.size && fwrite(out.data, 1, out.size, stdout) != out.size) break;
        if (!n) {
            status = fflush(stdout) != 0;
            break;
        }
    }
    arib_std_b61_release(ctx);
    return status;
}
