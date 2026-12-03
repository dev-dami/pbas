/* pbas: process-based allocated sandboxes. C ABI.
 *
 * Link: libpbas.a (or libpbas.so) plus -lgcc_s -lpthread -ldl -lm.
 *
 * The Rust API's ownership rules hold here, checked at run time:
 *   - pbas_send frees the handle on success; don't use it again.
 *   - pbas_run returns -EBUSY while an exclusive loan is out.
 *   - pbas_drop and pbas_send return -EBUSY while any loan is out.
 *   - Dropping the handle, exiting, or being SIGKILLed kills the sandbox.
 *
 * Every int-returning call returns 0 (or a count/fd) on success and a
 * negative errno on failure; pbas_last_error() has the message.
 */
#ifndef PBAS_H
#define PBAS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct pbas_sandbox pbas_sandbox;
typedef struct pbas_loan pbas_loan;
typedef struct pbas_borrow pbas_borrow;

/* Zero fields take defaults: 512 MiB, 256 pids, 1 CPU, a fresh uid. */
typedef struct {
    const char *name;     /* policy name, part of the fingerprint */
    bool offline;         /* own, empty network namespace */
    bool readonly_host;   /* Landlock: writes only in the workdir */
    uint64_t memory_max;
    uint32_t pids_max;
    double cpu_max;
    uint32_t uid;         /* 0: a uid of its own */
} pbas_policy;

typedef struct {
    uint64_t memory_bytes;
    uint64_t pids;
    uint64_t cpu_usec;
} pbas_usage;

typedef struct {
    int status;           /* exit code, or 128 + signal */
    uint8_t *out;
    size_t out_len;
    uint8_t *err;
    size_t err_len;
} pbas_output;

const char *pbas_last_error(void);

/* Owner */
int pbas_new(const char *name, const pbas_policy *policy, pbas_sandbox **out);
int pbas_drop(pbas_sandbox *sb);
const char *pbas_id(const pbas_sandbox *sb);
const char *pbas_fingerprint(const pbas_sandbox *sb);
uint32_t pbas_uid(const pbas_sandbox *sb);
int pbas_workdir(const pbas_sandbox *sb, char *buf, size_t len);
int pbas_run(pbas_sandbox *sb, const char *const *argv, pbas_output *out);
void pbas_output_free(pbas_output *out);
int pbas_stats(const pbas_sandbox *sb, pbas_usage *out);

/* Move */
int pbas_send(pbas_sandbox *sb, int sock);
int pbas_recv(int sock, pbas_sandbox **out);

/* Lend */
int pbas_lend(pbas_sandbox *sb, bool exclusive, pbas_loan **out);
int pbas_loan_send(pbas_loan *loan, int sock);
int pbas_loan_take_fd(pbas_loan *loan);
void pbas_loan_revoke(pbas_loan *loan);

/* Borrow */
int pbas_borrow_recv(int sock, pbas_borrow **out);
bool pbas_borrow_exclusive(const pbas_borrow *b);
const char *pbas_borrow_id(const pbas_borrow *b);
bool pbas_borrow_alive(const pbas_borrow *b);
int pbas_borrow_stats(const pbas_borrow *b, pbas_usage *out);
int pbas_borrow_run(pbas_borrow *b, const char *const *argv, pbas_output *out);
void pbas_borrow_free(pbas_borrow *b);

int pbas_gc(void);

#ifdef __cplusplus
}
#endif
#endif
