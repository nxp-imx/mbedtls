/**
 * \file psa_util_internal.h
 *
 * \brief Internal utility functions for use of PSA Crypto.
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  Copyright 2026 NXP
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef MBEDTLS_PSA_UTIL_INTERNAL_H
#define MBEDTLS_PSA_UTIL_INTERNAL_H

/* Include the public header so that users only need one include. */
#include "mbedtls/psa_util.h"

#include "psa/crypto.h"

#include <dlfcn.h>
#include <string.h>

#if defined(MBEDTLS_PSA_CRYPTO_CLIENT)

/*************************************************************************
 * FFDH
 ************************************************************************/

#define MBEDTLS_PSA_MAX_FFDH_PUBKEY_LENGTH \
    PSA_KEY_EXPORT_FFDH_PUBLIC_KEY_MAX_SIZE(PSA_VENDOR_FFDH_MAX_KEY_BITS)

/*************************************************************************
 * ECC
 ************************************************************************/

#define MBEDTLS_PSA_MAX_EC_PUBKEY_LENGTH \
    PSA_KEY_EXPORT_ECC_PUBLIC_KEY_MAX_SIZE(PSA_VENDOR_ECC_MAX_CURVE_BITS)

#define MBEDTLS_PSA_MAX_EC_KEY_PAIR_LENGTH \
    PSA_KEY_EXPORT_ECC_KEY_PAIR_MAX_SIZE(PSA_VENDOR_ECC_MAX_CURVE_BITS)

/*************************************************************************
 * Error translation
 ************************************************************************/

typedef struct {
    /* Error codes used by PSA crypto are in -255..-128, fitting in 16 bits. */
    int16_t psa_status;
    /* Error codes used by Mbed TLS are in one of the ranges
     * -127..-1 (low-level) or -32767..-4096 (high-level with a low-level
     * code optionally added), fitting in 16 bits. */
    int16_t mbedtls_error;
} mbedtls_error_pair_t;

#if defined(MBEDTLS_MD_LIGHT)
extern const mbedtls_error_pair_t psa_to_md_errors[4];
#endif

#if defined(MBEDTLS_BLOCK_CIPHER_SOME_PSA)
extern const mbedtls_error_pair_t psa_to_cipher_errors[4];
#endif

#if defined(MBEDTLS_LMS_C)
extern const mbedtls_error_pair_t psa_to_lms_errors[3];
#endif

#if defined(MBEDTLS_USE_PSA_CRYPTO) || defined(MBEDTLS_SSL_PROTO_TLS1_3)
extern const mbedtls_error_pair_t psa_to_ssl_errors[7];
#endif

#if defined(PSA_WANT_KEY_TYPE_RSA_PUBLIC_KEY) ||    \
    defined(PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_BASIC)
extern const mbedtls_error_pair_t psa_to_pk_rsa_errors[8];
#endif

#if defined(MBEDTLS_USE_PSA_CRYPTO) && \
    defined(PSA_WANT_KEY_TYPE_ECC_PUBLIC_KEY)
extern const mbedtls_error_pair_t psa_to_pk_ecdsa_errors[7];
#endif

/* Generic fallback function for error translation,
 * when the received state was not module-specific. */
int psa_generic_status_to_mbedtls(psa_status_t status);

/* This function iterates over provided local error translations,
 * and if no match was found - calls the fallback error translation function. */
int psa_status_to_mbedtls(psa_status_t status,
                          const mbedtls_error_pair_t *local_translations,
                          size_t local_errors_num,
                          int (*fallback_f)(psa_status_t));

/* The second out of three-stage error handling functions of the pk module,
 * acts as a fallback after RSA / ECDSA error translation, and if no match
 * is found, it itself calls psa_generic_status_to_mbedtls. */
int psa_pk_status_to_mbedtls(psa_status_t status);

/* Utility macro to shorten the defines of error translator in modules. */
#define PSA_TO_MBEDTLS_ERR_LIST(status, error_list, fallback_f)       \
    psa_status_to_mbedtls(status, error_list,                         \
                          sizeof(error_list)/sizeof(error_list[0]),   \
                          fallback_f)

#endif /* MBEDTLS_PSA_CRYPTO_CLIENT */

/*
 * Use a generic method to override the reference PSA implementation with
 * a custom one (e.g. SMW). The "PSA_OVERRIDE" macro is inserted at the
 * beginning of all PSA functions, and what it does is:
 * - checks if the PSA_OVERRIDE environment variable is set (it should be the
 *   name or path to a shared library which is exporting PSA functions)
 * - loads the library with dlopen() if not already loaded
 * - gets a pointer to the exported function and calls it with the right parameters
 */
static inline int psa_crypto_override_enabled(void)
{
    return (getenv("PSA_OVERRIDE") != NULL);
}

static inline void* psa_crypto_override_get_func(const char* name)
{
    if (!psa_crypto_override_enabled())
        return NULL;

    void* override_dl = dlopen(getenv("PSA_OVERRIDE"), RTLD_NOW|RTLD_GLOBAL);
    return override_dl? dlsym(override_dl, name) : NULL;
}

#define PSA_OVERRIDE(func, ...) \
    do \
    { \
        __typeof__(func) *override_func = (__typeof__(func)*) psa_crypto_override_get_func(#func); \
        if (override_func) \
            return override_func(__VA_ARGS__); \
    } while (0);

/*
 * For SMW, some other special handling is needed, since SMW's PSA implementation
 * generally cannot handle plaintext keys. The MbedTLS behavior is to output to
 * plaintext buffers and let PSA Crypto drivers interpret the data.
 *
 * These are a few helper functions to check if the PSA override implementation is
 * SMW, and to store/retrieve generic data from plaintext buffers. These will be
 * used to store the TLS context and key identifiers needed for TLS.
 */
static inline int psa_crypto_override_is_smw(void)
{
    return psa_crypto_override_enabled() &&
        strstr(getenv("PSA_OVERRIDE"), "libsmw.so");
}

static inline void encode_key(unsigned char* buf, psa_key_id_t key)
{
    size_t offset = 0;

    memcpy(buf + offset, "KEY#", 4);
    offset += 4;

    memcpy(buf + offset, &key, sizeof(psa_key_id_t));
    offset += sizeof(psa_key_id_t);
}

static inline void encode_ptr_key(unsigned char* buf, void* ptr, psa_key_id_t key)
{
    size_t offset = 0;

    memcpy(buf + offset, "PTR#", 4);
    offset += 4;

    memcpy(buf + offset, &ptr, sizeof(void*));
    offset += sizeof(void*);

    encode_key(buf + offset, key);
}

static inline int encoded_ptr(const unsigned char* buf) {
    return buf && !memcmp(buf, "PTR#", 4);
}

static inline int encoded_key(const unsigned char* buf) {
    return buf && !memcmp(buf, "KEY#", 4);
}

static inline void* decode_ptr(const unsigned char* buf)
{
    if (!encoded_ptr(buf))
        return NULL;

    void** ptr = (void**)(buf + 4);
    return *ptr;
}

static inline psa_key_id_t decode_key(const unsigned char* buf)
{
    size_t offset = 0;

    if (encoded_ptr(buf) && encoded_key(buf + 4 + sizeof(void*)))
        offset = 4 + sizeof(void*) + 4;
    else if (encoded_key(buf))
        offset = 4;
    else
        return PSA_KEY_ID_NULL;

    psa_key_id_t key = *(psa_key_id_t*)(buf + offset);
    return key;
}

#endif /* MBEDTLS_PSA_UTIL_INTERNAL_H */
