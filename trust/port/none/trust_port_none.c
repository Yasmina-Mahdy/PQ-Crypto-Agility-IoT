/*
 * trust_port_none.c — port for verify-only devices: there is no secret key to
 * load because the node never signs anything (it only checks certificates
 * against the baked-in CA public key), and nowhere to store one.
 */

#include "trust/include/trust_port.h"

int trust_port_load_identity(sig_mode_t mode, const char *node_name,
                             uint8_t *pk_out, uint8_t *sk_out)
{
    (void)mode; (void)node_name; (void)pk_out; (void)sk_out;
    return TRUST_PORT_NO_KEYSTORE;
}

int trust_port_store_identity(sig_mode_t mode, const char *node_name, const uint8_t *pk, const uint8_t *sk)
{
    (void)mode; (void)node_name; (void)pk; (void)sk;
    return TRUST_PORT_NO_KEYSTORE;
}

int trust_port_load_cert(sig_mode_t mode, const char *node_name, uint8_t *buf, size_t cap, size_t *len_out)
{
    (void)mode; (void)node_name; (void)buf; (void)cap; (void)len_out;
    return TRUST_PORT_NO_KEYSTORE;
}

int trust_port_store_cert(sig_mode_t mode, const char *node_name, const uint8_t *der, size_t len)
{
    (void)mode; (void)node_name; (void)der; (void)len;
    return TRUST_PORT_NO_KEYSTORE;
}

int trust_port_erase_all(const char *node_name) { (void)node_name; return TRUST_PORT_NO_KEYSTORE; }

int trust_port_random(uint8_t *buf, size_t len) { (void)buf; (void)len; return -1; }

int trust_port_keys_encrypted(void) { return -1; }
