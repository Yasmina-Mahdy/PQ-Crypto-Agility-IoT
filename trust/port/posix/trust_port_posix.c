/*
 * trust_port_posix.c — secrets and certs as files under <dir>, where <dir> is
 * $PQ_PKI_DIR or "pki":
 *
 *   <node>_identity_<mode>.key   raw pk||sk, mode 0600   (ca_tool keygen writes these for
 *                                                         the server / gateway; a self-
 *                                                         provisioning host client writes
 *                                                         its own with `keygen`)
 *   <node>_cert_<mode>.der       the issued certificate (self-provisioning nodes only)
 *
 * Used by the server, the gateway and the host build of the client.
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE   /* fileno() under -std=c11 */
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

#include "trust/include/trust_anchor.h"
#include "trust/include/trust_port.h"

static const char *mode_tag(sig_mode_t mode) { return mode == SIG_PQ ? "pq" : "classical"; }

static const char *key_dir(void)
{
    const char *dir = getenv(TRUST_KEY_DIR_ENV);
    return (dir && *dir) ? dir : TRUST_DEFAULT_KEY_DIR;
}

static int identity_path(char *out, size_t cap, const char *node, sig_mode_t mode)
{
    if (snprintf(out, cap, "%s/%s_identity_%s.key", key_dir(), node, mode_tag(mode)) >= (int)cap) {
        fprintf(stderr, "  [trust] key path too long\n");
        return -1;
    }
    return 0;
}

static int cert_path(char *out, size_t cap, const char *node, sig_mode_t mode)
{
    if (snprintf(out, cap, "%s/%s_cert_%s.der", key_dir(), node, mode_tag(mode)) >= (int)cap) {
        fprintf(stderr, "  [trust] cert path too long\n");
        return -1;
    }
    return 0;
}

/* Writes a whole file with the given permissions, replacing it. */
static int write_whole(const char *path, const uint8_t *buf, size_t len, mode_t perm)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, perm);
    if (fd < 0) { perror(path); return -1; }
    (void)fchmod(fd, perm);
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, buf + done, len - done);
        if (w < 0) { if (errno == EINTR) continue; perror(path); close(fd); return -1; }
        done += (size_t)w;
    }
    return close(fd) == 0 ? 0 : -1;
}

int trust_port_load_identity(sig_mode_t mode, const char *node_name,
                             uint8_t *pk_out, uint8_t *sk_out)
{
    size_t pk_len = trust_sig_pk_len(mode), sk_len = trust_sig_sk_len(mode);

    char path[512];
    if (identity_path(path, sizeof(path), node_name, mode) < 0) return -1;

    FILE *f = fopen(path, "rb");
    if (!f) {
        if (errno == ENOENT) {
#ifndef TRUST_NODE_CERT_STORE   /* a self-provisioning node expects to start without a key */
            fprintf(stderr, "  [trust] cannot open %s — enroll this node first "
                            "(ca_tool keygen --node %s)\n", path, node_name);
#endif
            return TRUST_PORT_NO_KEY;
        }
        perror(path);
        return -1;
    }
    struct stat st;
    if (fstat(fileno(f), &st) == 0 && (st.st_mode & 077))
        fprintf(stderr, "  [trust] warning: %s is accessible by group/others — chmod 600 it\n", path);

    size_t n = fread(pk_out, 1, pk_len, f);
    n += fread(sk_out, 1, sk_len, f);
    int extra = fgetc(f);
    fclose(f);
    if (n != pk_len + sk_len || extra != EOF) {
        fprintf(stderr, "  [trust] %s has the wrong size (want %zu bytes)\n", path, pk_len + sk_len);
        return -1;
    }
    return 0;
}

int trust_port_store_identity(sig_mode_t mode, const char *node_name,
                              const uint8_t *pk, const uint8_t *sk)
{
    size_t pk_len = trust_sig_pk_len(mode), sk_len = trust_sig_sk_len(mode);
    char path[512], cpath[512];
    uint8_t buf[2048 + 4096];
    if (identity_path(path, sizeof(path), node_name, mode) < 0 ||
        cert_path(cpath, sizeof(cpath), node_name, mode) < 0 || pk_len + sk_len > sizeof(buf)) return -1;

    if (mkdir(key_dir(), 0700) != 0 && errno != EEXIST) { perror(key_dir()); return -1; }
    memcpy(buf, pk, pk_len);
    memcpy(buf + pk_len, sk, sk_len);
    int rc = write_whole(path, buf, pk_len + sk_len, 0600);
    memset(buf, 0, sizeof(buf));
    if (rc == 0) (void)unlink(cpath);   /* an old cert binds the old key */
    return rc;
}

int trust_port_load_cert(sig_mode_t mode, const char *node_name,
                         uint8_t *buf, size_t cap, size_t *len_out)
{
    char path[512];
    if (cert_path(path, sizeof(path), node_name, mode) < 0) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return errno == ENOENT ? TRUST_PORT_NO_KEY : -1;
    size_t n = fread(buf, 1, cap, f);
    int more = (fgetc(f) != EOF);
    fclose(f);
    if (more || n == 0) return -1;
    *len_out = n;
    return 0;
}

int trust_port_store_cert(sig_mode_t mode, const char *node_name, const uint8_t *der, size_t len)
{
    char path[512];
    if (cert_path(path, sizeof(path), node_name, mode) < 0) return -1;
    if (mkdir(key_dir(), 0700) != 0 && errno != EEXIST) { perror(key_dir()); return -1; }
    return write_whole(path, der, len, 0644);
}

int trust_port_erase_all(const char *node_name)
{
    char path[512];
    for (int m = SIG_CLASSICAL; m <= SIG_PQ; m++) {
        if (identity_path(path, sizeof(path), node_name, (sig_mode_t)m) == 0) (void)unlink(path);
        if (cert_path(path, sizeof(path), node_name, (sig_mode_t)m) == 0)     (void)unlink(path);
    }
    return 0;
}

int trust_port_random(uint8_t *buf, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, len, f);
    fclose(f);
    return n == len ? 0 : -1;
}

int trust_port_keys_encrypted(void) { return 0; }   /* plain 0600 files: protected by file permissions only */
