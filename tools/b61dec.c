#include <aribb61/arib_std_b61.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

static const char usage[] = "Usage: b61dec [--cas-proxy HOST:PORT] [--emm] [--strip] [--verbose]\n";

int main(int argc, char **argv)
{
    unsigned char bytes[64 * 1024];
    ARIB_STD_B61 *ctx = create_arib_std_b61();
    if (!ctx) return 1;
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
