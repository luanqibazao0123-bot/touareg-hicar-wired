/**
 * @file ed25519_seed.h
 * @brief RFC 8032 32-byte seed convenience wrapper around vendored orlp/ed25519.
 *
 * IMPORTANT:
 *   orlp/ed25519's ed25519_sign() expects a 64-byte EXPANDED private key
 *   (SHA-512(seed) with bytes [0..31] clamped and [32..63] nonce prefix),
 *   NOT a raw 32-byte seed. Passing a 32-byte seed directly to ed25519_sign()
 *   silently produces unverifiable signatures.
 *
 *   These helpers take a standard RFC 8032 32-byte seed (as stored in HiChain
 *   trust/identity records), expand it via SHA-512 internally, and securely
 *   zeroize the expanded stack buffer before returning.
 */
#ifndef HICAR_ED25519_SEED_H
#define HICAR_ED25519_SEED_H

#include <stddef.h>
#include <stdint.h>

#include "ed25519.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Derive 32-byte Ed25519 public key from a 32-byte RFC 8032 seed.
 * Returns 1 on success, 0 on invalid arguments.
 */
int ed25519_seed_public_key(uint8_t out_pub[32], const uint8_t seed[32]);

/**
 * Sign message using 32-byte RFC 8032 seed and matching 32-byte public key.
 * If pub_opt is NULL, the public key is derived from seed automatically.
 * Returns 1 on success, 0 on error.
 */
int ed25519_seed_sign(uint8_t out_sig[64],
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t pub_opt[32],
                      const uint8_t seed[32]);

/**
 * Verify 64-byte Ed25519 signature against 32-byte public key.
 * Returns 1 if valid, 0 if invalid.
 */
int ed25519_seed_verify(const uint8_t sig[64],
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t pub[32]);

#ifdef __cplusplus
}
#endif

#endif /* HICAR_ED25519_SEED_H */
