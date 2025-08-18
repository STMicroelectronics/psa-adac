/*
 * Copyright (c) 2022-2025, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "psa_adac_config.h"
#include "psa_adac.h"
#include "psa_adac_crypto_api.h"
#include "psa_adac_cryptosystems.h"
#include "psa_adac_debug.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#if defined(MBEDTLS_CONFIG_FILE)
#include MBEDTLS_CONFIG_FILE
#else
#include "mbedtls/config.h"
#endif

#if defined(MBEDTLS_FS_IO)
#define mbedtls_free free
#include "mbedtls/version.h"
#if MBEDTLS_VERSION_MAJOR >= 3
#include "mbedtls/build_info.h"
#endif
#include "mbedtls/pk.h"
#include "mbedtls/base64.h"
#include "mbedtls/psa_util.h"
#if defined(MBEDTLS_PEM_PARSE_C)
#include "mbedtls/pem.h"
#endif

#if MBEDTLS_VERSION_MAJOR >= 3
int mbedtls_pk_load_file(const char *path, unsigned char **buf, size_t *n);
#endif

#define MAX_BUFFER_SIZE 4096 /* for RSA 4096 bit key */

psa_status_t psa_adac_pki_sign(psa_algorithm_t sig_algo, psa_algorithm_t hash_algo,
                                      const uint8_t *inputs[], size_t input_sizes[], size_t input_count,
                                      psa_key_handle_t handle, uint8_t sig[], size_t sig_size,
                                      size_t *sig_length)
{
    uint8_t hash[PSA_HASH_MAX_SIZE];
    size_t hash_size;
    psa_status_t status = psa_adac_hash_multiple(hash_algo, inputs, input_sizes, input_count,
                                                 hash, sizeof(hash), &hash_size);
    if (PSA_SUCCESS != status) {
        PSA_ADAC_LOG_ERR("token", "Error hashing (%d)\n", status);
    } else if (PSA_SUCCESS != (status = psa_sign_hash(handle, sig_algo, hash, hash_size, sig,
                                                      sig_size, sig_length))) {
        PSA_ADAC_LOG_ERR("token", "Error signing (%d)\n", status);
    }

    return status;
}

psa_status_t psa_adac_mac_sign(psa_algorithm_t algo, const uint8_t *inputs[], size_t input_sizes[],
                                      size_t input_count, const uint8_t key[], size_t key_size,
                                      uint8_t mac[], size_t mac_length, size_t *mac_size)
{
    psa_status_t status;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_handle_t handle;
    psa_key_type_t kt;
    size_t length, bits;

    if (algo == PSA_ALG_CMAC) {
        if (key_size != 16) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        kt = PSA_KEY_TYPE_AES;
        bits = 128;
    } else if (algo == PSA_ALG_HMAC(PSA_ALG_SHA_256)) {
        if (key_size != 32) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        kt = PSA_KEY_TYPE_HMAC;
        bits = 256;
    } else {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    psa_set_key_usage_flags(&attributes, 0);
    psa_set_key_algorithm(&attributes, algo);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_type(&attributes, kt);
    psa_set_key_bits(&attributes, bits);

    psa_mac_operation_t operation = psa_mac_operation_init();

    if (PSA_SUCCESS == (status = psa_import_key(&attributes, key, key_size, &handle))) {
        if (PSA_SUCCESS == (status = psa_mac_sign_setup(&operation, handle, algo))) {
            for (int i = 0; (i < input_count) && (status == PSA_SUCCESS); i++) {
                status = psa_mac_update(&operation, inputs[i], input_sizes[i]);
            }

            if (PSA_SUCCESS == status) {
                status = psa_mac_sign_finish(&operation, mac, mac_length, mac_size);
            }
        }

        psa_destroy_key(handle);
    }

    return status;
}

psa_status_t psa_adac_destroy_key(psa_key_handle_t handle) {
    return psa_destroy_key(handle);
}

int load_secret_key(const char *key_file, uint8_t type, uint8_t **key, size_t *key_size) {
    unsigned char *base64;
    size_t base64_size, bits;
    psa_key_type_t key_type = 0;

    int rc = mbedtls_pk_load_file(key_file, &base64, &base64_size);
    if (rc != 0) {
        PSA_ADAC_LOG_ERR("sdm", "Error calling mbedtls_pk_load_file(%s)\n", key_file);
        return rc;
    }

    *key = malloc(base64_size);
    if (*key != NULL) {
        *key_size = 0;
        rc = mbedtls_base64_decode(*key, base64_size, key_size, base64, base64_size);
        if (rc != 0) {
            PSA_ADAC_LOG_ERR("sdm", "Error calling mbedtls_base64_decode, error code %d\n", rc);
            free(*key);
        }
    } else {
        rc = -1;
    }

    mbedtls_free(base64);
    return rc;
}

int import_private_key(const char *key_file, uint8_t *type, psa_key_handle_t *handle)
{
    mbedtls_pk_context pk;
    psa_status_t crypto_ret;
    int rc;
    uint8_t buffer[MAX_BUFFER_SIZE];
    int key_type, bit_len, key_len;
    int p_size, offset = 0;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

    mbedtls_pk_init(&pk);

#if MBEDTLS_VERSION_MAJOR >= 3
    rc = mbedtls_pk_parse_keyfile(&pk, key_file, NULL, mbedtls_psa_get_random,
                                  MBEDTLS_PSA_RANDOM_STATE);
#else
    rc = mbedtls_pk_parse_keyfile(&pk, key_file, NULL);
#endif
    if (rc < 0) {
        PSA_ADAC_LOG_ERR("sdm", "Error loading key file '%s'\n", key_file);
        return rc;
    }

    key_type = mbedtls_pk_get_type(&pk);
    bit_len = mbedtls_pk_get_bitlen(&pk);
    key_len = mbedtls_pk_write_key_der(&pk, buffer, sizeof(buffer));
    if (key_len < 0) {
        PSA_ADAC_LOG_ERR("sdm", "Error serializing key\n");
        return rc;
    }

    if (key_type == MBEDTLS_PK_RSA) {
        psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
        psa_set_key_type(&attributes, PSA_KEY_TYPE_RSA_KEY_PAIR);
        psa_set_key_algorithm(&attributes, PSA_ALG_RSA_PSS(PSA_ALG_ANY_HASH));
        psa_set_key_bits(&attributes, bit_len);

        if (bit_len == 3072) {
            PSA_ADAC_LOG_DEBUG("sdm", "Importing RSA 3072-bit key\n");
            *type = RSA_3072_SHA256;
        } else if (bit_len == 4096) {
            PSA_ADAC_LOG_DEBUG("sdm", "Importing RSA 4096-bit key\n");
            *type = RSA_4096_SHA256;
        } else {
            PSA_ADAC_LOG_ERR("sdm", "Invalid key size (%d)\n", bit_len);
            return -1;
        }

        /* mbedtls_pk_write_key_der function write from the end of the data buffer,
         * hence key is end-aligned to the buffer
         */
        crypto_ret = psa_import_key(&attributes, buffer + sizeof(buffer) - key_len, key_len, handle);
    } else if ((key_type == MBEDTLS_PK_ECKEY) || (key_type == MBEDTLS_PK_ECDSA)) {
        psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
        psa_set_key_bits(&attributes, bit_len);

        if (bit_len == 256) {
            PSA_ADAC_LOG_DEBUG("sdm", "Importing EC P-256 key\n");
            psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
            psa_set_key_algorithm(&attributes, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256));
            p_size = 32;
            offset = 7;
            *type = ECDSA_P256_SHA256;
        } else if (bit_len == 384) {
            PSA_ADAC_LOG_DEBUG("sdm", "Importing EC P-384 key\n");
            psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
            psa_set_key_algorithm(&attributes, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_384));
            p_size = 48;
            offset = 8;
            *type = ECDSA_P384_SHA384;
        } else if (bit_len == 521) {
            PSA_ADAC_LOG_DEBUG("sdm", "Importing EC P-521 key\n");
            psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
            psa_set_key_algorithm(&attributes, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_512));
            psa_set_key_bits(&attributes, 521);
            p_size = 66;
            offset = 8;
            *type = ECDSA_P521_SHA512;
        } else {
            PSA_ADAC_LOG_ERR("sdm", "Invalid curve size (%d)\n", bit_len);
            return -1;
        }

        /* Use below while debug -
         * PSA_ADAC_LOG_DUMP("sdm", "key", buffer + sizeof(buffer) - key_len + offset, p_size);
         */
        /* mbedtls_pk_write_key_der function write from the end of the data buffer,
         * hence key is end-aligned to the buffer
         */
        crypto_ret = psa_import_key(&attributes, buffer + sizeof(buffer) - key_len + offset,
                                    p_size, handle);
    } else {
        PSA_ADAC_LOG_ERR("sdm", "Unsupported algorithm\n");
        return -1;
    }

    return crypto_ret;
}

int load_trust_chain(const char *chain_file, uint8_t **chain, size_t *chain_size) {
    unsigned char *input;
    size_t input_size;
    int rc;
#if defined(MBEDTLS_PEM_PARSE_C)
    size_t pem_len;
    mbedtls_pem_context pem;
#endif

    rc = mbedtls_pk_load_file(chain_file, &input, &input_size);
    if (rc != 0) {
        PSA_ADAC_LOG_ERR("sdm", "Error calling mbedtls_pk_load_file(%s)\n", chain_file);
        return rc;
    }

#if defined(MBEDTLS_PEM_PARSE_C)
    mbedtls_pem_init(&pem);
    rc = mbedtls_pem_read_buffer(&pem,
                                 "-----BEGIN ADAC CERTIFICATE CHAIN-----",
                                 "-----END ADAC CERTIFICATE CHAIN-----",
                                 input, NULL, 0, &pem_len);
    if (rc == 0) {
#if MBEDTLS_VERSION_MAJOR >= 3
        unsigned char *buf = pem.private_buf;
        size_t buflen = pem.private_buflen;
#else
        unsigned char *buf = pem.buf;
        size_t buflen = pem.buflen;
#endif

        *chain = malloc(buflen);
        if (*chain != NULL) {
            memcpy(*chain, buf, buflen);
            *chain_size = buflen;
            mbedtls_pem_free(&pem);
            mbedtls_free(input);
            return PSA_SUCCESS;
        }
        mbedtls_pem_free(&pem);
    }
#endif

    *chain = malloc(input_size);
    if (*chain != NULL) {
        *chain_size = 0;
        rc = mbedtls_base64_decode(*chain, input_size, chain_size, input, input_size);
        if (rc != 0) {
            PSA_ADAC_LOG_ERR("sdm", "Error calling mbedtls_base64_decode, error code %d\n", rc);
            free(*chain);
        }
    } else {
        rc = -1;
    }

    mbedtls_free(input);
    return rc;
}
#endif /* #if defined(MBEDTLS_FS_IO) */
