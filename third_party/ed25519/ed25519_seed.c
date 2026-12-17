#include "ed25519_seed.h"
#include "sha512.h"

#include <string.h>

static void ed_secure_zero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n--) {
        *vp++ = 0u;
    }
}

int ed25519_seed_public_key(uint8_t out_pub[32], const uint8_t seed[32]) {
    uint8_t expanded[64];
    if (!out_pub || !seed) {
        return 0;
    }
    ed25519_create_keypair(out_pub, expanded, seed);
    ed_secure_zero(expanded, sizeof(expanded));
    return 1;
}

int ed25519_seed_sign(uint8_t out_sig[64],
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t pub_opt[32],
                      const uint8_t seed[32]) {
    uint8_t expanded[64];
    uint8_t derived_pub[32];
    const uint8_t *pub = pub_opt;

    if (!out_sig || (!msg && msg_len > 0u) || !seed) {
        return 0;
    }
    if (!pub) {
        ed25519_create_keypair(derived_pub, expanded, seed);
        pub = derived_pub;
    } else {
        if (sha512(seed, 32u, expanded) != 0) {
            ed_secure_zero(expanded, sizeof(expanded));
            return 0;
        }
        expanded[0] &= 248u;
        expanded[31] &= 63u;
        expanded[31] |= 64u;
    }

    ed25519_sign(out_sig, msg ? msg : (const uint8_t *)"", msg_len, pub, expanded);
    ed_secure_zero(expanded, sizeof(expanded));
    ed_secure_zero(derived_pub, sizeof(derived_pub));
    return 1;
}

int ed25519_seed_verify(const uint8_t sig[64],
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t pub[32]) {
    if (!sig || (!msg && msg_len > 0u) || !pub) {
        return 0;
    }
    return ed25519_verify(sig, msg ? msg : (const uint8_t *)"", msg_len, pub) ? 1 : 0;
}
