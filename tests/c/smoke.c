/* C ABI smoke test: own, run, lend (with the runtime borrow rules), move. */
#include "pbas.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(x) do { int _r = (x); if (_r < 0) { \
    fprintf(stderr, "%s:%d %s = %d: %s\n", __FILE__, __LINE__, #x, _r, pbas_last_error()); return 1; } } while (0)
#define EXPECT(c) do { if (!(c)) { fprintf(stderr, "%s:%d expected %s\n", __FILE__, __LINE__, #c); return 1; } } while (0)

int main(void) {
    pbas_policy strict = { .name = "strict", .offline = true, .readonly_host = true };
    pbas_sandbox *sb = NULL;
    CHECK(pbas_new("csmoke", &strict, &sb));

    const char *echo[] = { "sh", "-c", "echo hi from $(hostname)", NULL };
    pbas_output o;
    CHECK(pbas_run(sb, echo, &o));
    EXPECT(o.status == 0 && o.out_len == 13 && memcmp(o.out, "hi from pbas\n", 13) == 0);
    pbas_output_free(&o);

    /* An exclusive loan blocks the owner and the drop, like &mut. */
    pbas_loan *loan = NULL;
    CHECK(pbas_lend(sb, true, &loan));
    EXPECT(pbas_run(sb, echo, &o) == -EBUSY);
    EXPECT(pbas_drop(sb) == -EBUSY);
    int sv[2];
    EXPECT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    CHECK(pbas_loan_send(loan, sv[0]));
    pbas_borrow *b = NULL;
    CHECK(pbas_borrow_recv(sv[1], &b));
    EXPECT(pbas_borrow_exclusive(b));
    const char *t[] = { "true", NULL };
    CHECK(pbas_borrow_run(b, t, &o));
    pbas_output_free(&o);
    pbas_loan_revoke(loan);
    EXPECT(!pbas_borrow_alive(b));
    pbas_borrow_free(b);
    CHECK(pbas_run(sb, t, &o));
    pbas_output_free(&o);

    /* A worker: an isolated event loop that upper-cases each request. */
    const char *guest[] = { "python3", "-c",
        "import struct,sys\ni,o=sys.stdin.buffer,sys.stdout.buffer\n"
        "while True:\n h=i.read(4)\n if len(h)<4: break\n"
        " r=i.read(struct.unpack('<I',h)[0]).upper()\n"
        " o.write(struct.pack('<I',len(r))+r); o.flush()\n", NULL };
    pbas_worker *w = NULL;
    CHECK(pbas_worker_new(sb, guest, &w));
    EXPECT(pbas_drop(sb) == -EBUSY);
    pbas_bytes r;
    for (int k = 0; k < 100; k++) {
        CHECK(pbas_worker_call(w, (const uint8_t *)"event", 5, 2000, &r));
        EXPECT(r.len == 5 && memcmp(r.data, "EVENT", 5) == 0);
        pbas_bytes_free(&r);
    }
    pbas_worker_free(w);

    /* Move it to ourselves over a socket: the old handle is gone. */
    char id[64];
    snprintf(id, sizeof id, "%s", pbas_id(sb));
    CHECK(pbas_send(sb, sv[0]));
    pbas_sandbox *moved = NULL;
    CHECK(pbas_recv(sv[1], &moved));
    EXPECT(strcmp(pbas_id(moved), id) == 0);
    EXPECT(strncmp(pbas_fingerprint(moved), "strict:nonet:workdir", 20) == 0);
    pbas_usage st;
    CHECK(pbas_stats(moved, &st));
    EXPECT(st.pids >= 1);
    CHECK(pbas_drop(moved));
    close(sv[0]);
    close(sv[1]);
    puts("c smoke ok");
    return 0;
}
