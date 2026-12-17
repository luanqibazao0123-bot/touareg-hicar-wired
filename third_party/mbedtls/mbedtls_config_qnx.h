/**
 * @file mbedtls_config_qnx.h
 * @brief Minimal mbedTLS 3.6.2 LTS configuration for touareg-hicar (QNX 6.6 ARMv7 & Windows host tests)
 *
 * Enabled primitives required by Huawei HiCar (Nearby + HiChain SPEKE/STS + DMSDP + HiSight):
 *   - bignum       : 3072-bit MODP DH (RFC 3526 Group 15) SPEKE modular exponentiation
 *   - ecdh + curve25519 : X25519 ephemeral ECDH for STS passwordless reconnect
 *   - aes + ctr + gcm   : AES-128-GCM (HiChain) and AES-128-CTR (DMSDP / HiSight / Audio)
 *   - sha256 + md + hkdf: SHA-256, HMAC-SHA256, HKDF-SHA256 key derivation
 *   - entropy + ctr_drbg: backed by mbedtls_hardware_poll() in src/hicar_aeabi.c
 *
 * Compile all 20 minimal mbedTLS library/<name>.c sources with:
 *   -DMBEDTLS_CONFIG_FILE='"mbedtls_config_qnx.h"'
 *   -Ithird_party/mbedtls -Ithird_party/mbedtls/include -Ithird_party/mbedtls/library
 */
#ifndef HICAR_MBEDTLS_CONFIG_QNX_H
#define HICAR_MBEDTLS_CONFIG_QNX_H

/* Platform & Entropy:
 * QNX 6.6 lacks <sys/random.h> / getrandom(), so disable platform entropy and use
 * mbedtls_hardware_poll() implemented in src/hicar_aeabi.c:
 *   - QNX 6.6 / POSIX : reads /dev/urandom
 *   - Windows host    : calls UCRT rand_s() (Windows CSPRNG, zero extra link libs)
 */
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_ENTROPY_C
#define MBEDTLS_CTR_DRBG_C
#define MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_ENTROPY_HARDWARE_ALT

/* Core multiprecision math (3072-bit MODP DH SPEKE) & Elliptic Curves (X25519 + P-256) */
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_CURVE25519_ENABLED
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C

/* SHA-256, HMAC-SHA256 (via MD), HKDF-SHA256, AES-128-CTR, AES-128-GCM */
#define MBEDTLS_MD_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_HKDF_C
#define MBEDTLS_AES_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_CIPHER_MODE_CTR
#define MBEDTLS_GCM_C

#endif /* HICAR_MBEDTLS_CONFIG_QNX_H */
