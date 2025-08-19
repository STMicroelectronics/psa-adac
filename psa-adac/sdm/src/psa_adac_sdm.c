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
#include "psa_adac_sdm.h"
#include "psa_adac_sdm_crypto_api.h"
#include "psa_adac_debug.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t word_padded(size_t input)
{
    return (input + 3) & ~((size_t)3);
}

int split_tlv_static(uint32_t *input, size_t input_size, psa_tlv_t **tlvs,
                     size_t max_tlvs, size_t *tlv_count)
{
    psa_tlv_t *current;
    size_t ext_size;
    size_t left = input_size;
    uint8_t *cur_input = (uint8_t *) input;
    size_t count = 0;

    while (left > 0 && count < max_tlvs) {
        current = (psa_tlv_t *) cur_input;
        if (sizeof(psa_tlv_t) > left) {
            return -1;
        }
        ext_size = word_padded(sizeof(psa_tlv_t) + current->length_in_bytes);
        if (ext_size > left) {
            PSA_ADAC_LOG_ERR("sdm", "Extension size inconsistency (ext_size = %ld, left = %ld)\n",
                              ext_size, left);
            return -1;
        }
        left -= ext_size;
        cur_input += ext_size;
        count += 1;
    }

    if (left != 0) {
        PSA_ADAC_LOG_ERR("sdm", "Extension size inconsistency (left = %ld)\n", left);
        return -1;
    }

    cur_input = (uint8_t *) input;
    for (size_t i = 0; i < count; i++) {
        current = (psa_tlv_t *) cur_input;
        tlvs[i] = current;
        cur_input += word_padded(sizeof(psa_tlv_t) + current->length_in_bytes);
    }
    *tlv_count = count;
    return 0;
}

int split_extensions(uint32_t *input, size_t input_size, psa_tlv_t **extensions[],
                     size_t *extension_count)
{
    psa_tlv_t *current;
    int count = 0;
    size_t left = input_size;
    uint8_t *cur_input = (uint8_t *) input;

    while (left > 0) {
        current = (psa_tlv_t *) cur_input;
        if (sizeof(psa_tlv_t) > left) {
            return -1;
        }
        size_t ext_size = word_padded(sizeof(psa_tlv_t) + current->length_in_bytes);

        if (ext_size > left) {
            PSA_ADAC_LOG_ERR("sdm", "Extension size inconsistency (ext_size = %ld, left = %ld)\n",
                             ext_size, left);
            return -1;
        }
        left -= ext_size;
        cur_input += ext_size;
        count += 1;
    }

    if (left != 0) {
        PSA_ADAC_LOG_ERR("sdm", "Extension size inconsistency (left = %ld)\n", left);
        return -1;
    }

    *extensions = (psa_tlv_t **) malloc(sizeof(psa_tlv_t *) * count);
    cur_input = (uint8_t *) input;
    for (int i = 0; i < count; i++) {
        psa_tlv_t *current = (psa_tlv_t *) cur_input;
        (*extensions)[i] = current;
        cur_input += word_padded(sizeof(psa_tlv_t) + current->length_in_bytes);
    }
    *extension_count = count;
    return 0;
}

int load_trust_rotpk(const char *chain_file, psa_algorithm_t alg,
                     uint8_t *rotpk, size_t buffer_size, size_t *rotpk_size, uint8_t *rotpk_type) {
    size_t chain_size, root_size = 0, pubkey_size = 0, exts_count = 0;
    uint8_t *root = NULL, *pubkey = NULL, key_type;
    uint32_t *chain;
    psa_tlv_t **exts;
    psa_status_t status;

    int rc = load_trust_chain(chain_file, (uint8_t **) &chain, &chain_size);
    if (rc != 0) {
        PSA_ADAC_LOG_ERR("sdm", "Error loading trust chain (%s)\n", chain_file);
        exit(-1);
    }

    if (split_extensions(chain, chain_size, &exts, &exts_count) < 0) {
        return -1;
    }

    for (size_t i = 0; i < exts_count; i++) {
        if (exts[i]->type_id == 0x0201) {
            root = exts[i]->value;
            root_size = exts[i]->length_in_bytes;
            break;
        } else {
            PSA_ADAC_LOG_ERR("sdm", "Ignoring unknown certificate format (0x%04x)\n",
                             exts[i]->type_id);
        }
    }

    status = psa_adac_extract_public_key(root, root_size, &key_type, &pubkey, &pubkey_size);

    if (status == PSA_SUCCESS) {
        status = psa_adac_hash(alg, pubkey, pubkey_size, rotpk, buffer_size, rotpk_size);
        if (rotpk_type != NULL) {
            *rotpk_type = key_type;
        }
    } else if ((key_type == CMAC_AES) || (key_type == HMAC_SHA256)) {
        /* FIXME: Work-around for symmetric keys on server */
        *rotpk_size = (key_type == HMAC_SHA256) ? 32 : 16;
        memset(rotpk, 0, *rotpk_size);
        *rotpk_type = key_type;
        status = PSA_SUCCESS;
    }

    free(exts);
    return status;
}

psa_status_t psa_adac_sign_token(uint8_t challenge[], size_t challenge_size, uint8_t signature_type,
                                 uint8_t exts[], size_t exts_size, uint8_t *fragment[],
                                 size_t *fragment_size, uint8_t req_perms[],
                                 psa_key_handle_t handle, uint8_t *key, size_t key_size)
{
    uint8_t hash[PSA_HASH_MAX_SIZE], *sig, *ext_hash, *_fragment;
    size_t token_size, hash_size, sig_size, body_size, tbs_size, ext_hash_size;
    psa_algorithm_t hash_algo, sig_algo;
    psa_status_t status;
    size_t ign = 0;

    if (signature_type == ECDSA_P256_SHA256) {
#ifdef PSA_ADAC_EC_P256
        token_size = sizeof(token_p256_t) + exts_size;
        _fragment = (uint8_t *) calloc(1, token_size + sizeof(psa_tlv_t));
        token_p256_t *token = (token_p256_t *) (_fragment + sizeof(psa_tlv_t));
        tbs_size = token->signature - (uint8_t *) token;
        body_size = sizeof(*token);
        sig = token->signature;
        sig_size = sizeof(token->signature);
        hash_algo = ECDSA_P256_HASH_ALGORITHM;
        sig_algo = ECDSA_P256_SIGN_ALGORITHM;
        ext_hash = token->extensions_hash;
        ext_hash_size = sizeof(token->extensions_hash);
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif /* PSA_ADAC_EC_P256 */
    } else if (signature_type == ECDSA_P384_SHA384) {
#ifdef PSA_ADAC_EC_P384
        token_size = sizeof(token_p384_t) + exts_size;
        _fragment = (uint8_t *) calloc(1, token_size + sizeof(psa_tlv_t));
        token_p384_t *token = (token_p384_t *) (_fragment + sizeof(psa_tlv_t));
        tbs_size = token->signature - (uint8_t *) token;
        body_size = sizeof(*token);
        sig = token->signature;
        sig_size = sizeof(token->signature);
        hash_algo = ECDSA_P384_HASH_ALGORITHM;
        sig_algo = ECDSA_P384_SIGN_ALGORITHM;
        ext_hash = token->extensions_hash;
        ext_hash_size = sizeof(token->extensions_hash);
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif /* PSA_ADAC_EC_P384 */
    } else if (signature_type == ECDSA_P521_SHA512) {
#ifdef PSA_ADAC_EC_P521
        token_size = sizeof(token_p521_t) + exts_size;
        _fragment = (uint8_t *) calloc(1, token_size + sizeof(psa_tlv_t));
        token_p521_t *token = (token_p521_t *) (_fragment + sizeof(psa_tlv_t));
        tbs_size = token->signature - (uint8_t *) token;
        body_size = sizeof(*token);
        sig = token->signature;
        sig_size = sizeof(token->signature);
        hash_algo = ECDSA_P521_HASH_ALGORITHM;
        sig_algo = ECDSA_P521_SIGN_ALGORITHM;
        ext_hash = token->extensions_hash;
        ext_hash_size = sizeof(token->extensions_hash);
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif /* PSA_ADAC_EC_P521 */
    } else if (signature_type == RSA_3072_SHA256) {
#ifdef PSA_ADAC_RSA3072
        body_size = sizeof(token_rsa3072_t);
        token_size = sizeof(token_rsa3072_t) + exts_size;
        _fragment = (uint8_t *) calloc(1, token_size + sizeof(psa_tlv_t));
        token_rsa3072_t *token = (token_rsa3072_t *) (_fragment + sizeof(psa_tlv_t));
        tbs_size = token->signature - (uint8_t *) token;
        sig = token->signature;
        sig_size = sizeof(token->signature);
        hash_algo = RSA_3072_HASH_ALGORITHM;
        sig_algo = RSA_3072_SIGN_ALGORITHM;
        ext_hash = token->extensions_hash;
        ext_hash_size = sizeof(token->extensions_hash);
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif /* PSA_ADAC_RSA3072 */
    } else if (signature_type == RSA_4096_SHA256) {
#ifdef PSA_ADAC_RSA4096
        token_size = sizeof(token_rsa4096_t) + exts_size;
        _fragment = (uint8_t *) calloc(1, token_size + sizeof(psa_tlv_t));
        token_rsa4096_t *token = (token_rsa4096_t *) (_fragment + sizeof(psa_tlv_t));
        tbs_size = token->signature - (uint8_t *) token;
        body_size = sizeof(*token);
        sig = token->signature;
        sig_size = sizeof(token->signature);
        hash_algo = RSA_4096_HASH_ALGORITHM;
        sig_algo = RSA_4096_SIGN_ALGORITHM;
        ext_hash = token->extensions_hash;
        ext_hash_size = sizeof(token->extensions_hash);
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif /* PSA_ADAC_RSA4096 */
    } else if (signature_type == ED_25519_SHA512) {
#ifdef PSA_ADAC_ED25519
        token_size = sizeof(token_ed255_t) + exts_size;
        _fragment = (uint8_t *) calloc(1, token_size + sizeof(psa_tlv_t));
        token_ed255_t *token = (token_ed255_t *) (_fragment + sizeof(psa_tlv_t));
        tbs_size = token->signature - (uint8_t *) token;
        body_size = sizeof(*token);
        sig = token->signature;
        sig_size = sizeof(token->signature);
        hash_algo = EDDSA_ED25519_HASH_ALGORITHM;
        sig_algo = EDDSA_ED25519_SIGN_ALGORITHM;
        ext_hash = token->extensions_hash;
        ext_hash_size = sizeof(token->extensions_hash);
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif /* PSA_ADAC_ED25519 */
    } else if (signature_type == ED_448_SHAKE256) {
#ifdef PSA_ADAC_ED448
        token_size = sizeof(token_ed448_t) + exts_size;
        _fragment = (uint8_t *) calloc(1, token_size + sizeof(psa_tlv_t));
        token_ed448_t *token = (token_ed448_t *) (_fragment + sizeof(psa_tlv_t));
        tbs_size = token->signature - (uint8_t *) token;
        body_size = sizeof(*token);
        sig = token->signature;
        sig_size = sizeof(token->signature);
        hash_algo = EDDSA_ED448_HASH_ALGORITHM;
        sig_algo = EDDSA_ED448_SIGN_ALGORITHM;
        ext_hash = token->extensions_hash;
        ext_hash_size = sizeof(token->extensions_hash);
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif /* PSA_ADAC_ED448 */
    } else if (signature_type == SM_SM2_SM3) {
#ifdef PSA_ADAC_SM2
        token_size = sizeof(token_sm2sm3_t) + exts_size;
        _fragment = (uint8_t *) calloc(1, token_size + sizeof(psa_tlv_t));
        token_sm2sm3_t *token = (token_sm2sm3_t *) (_fragment + sizeof(psa_tlv_t));
        tbs_size = token->signature - (uint8_t *) token;
        body_size = sizeof(*token);
        sig = token->signature;
        sig_size = sizeof(token->signature);
        hash_algo = SM2_SM3_HASH_ALGORITHM;
        sig_algo = SM2_SM3_SIGN_ALGORITHM;
        ext_hash = token->extensions_hash;
        ext_hash_size = sizeof(token->extensions_hash);
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif /* PSA_ADAC_SM2 */
    } else if (signature_type == CMAC_AES) {
#ifdef PSA_ADAC_CMAC
        token_size = sizeof(token_cmac_t) + exts_size;
        _fragment = (uint8_t *) calloc(1, token_size + sizeof(psa_tlv_t));
        token_cmac_t *token = (token_cmac_t *) (_fragment + sizeof(psa_tlv_t));
        tbs_size = token->signature - (uint8_t *) token;
        body_size = sizeof(*token);
        sig = token->signature;
        sig_size = sizeof(token->signature);
        hash_algo = CMAC_HASH_ALGORITHM;
        sig_algo = CMAC_SIGN_ALGORITHM;
        ext_hash = token->extensions_hash;
        ext_hash_size = sizeof(token->extensions_hash);
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif /* PSA_ADAC_CMAC */
    } else if (signature_type == HMAC_SHA256) {
#ifdef PSA_ADAC_HMAC
        token_size = sizeof(token_hmac_t) + exts_size;
        _fragment = (uint8_t *) calloc(1, token_size + sizeof(psa_tlv_t));
        token_hmac_t *token = (token_hmac_t *) (_fragment + sizeof(psa_tlv_t));
        tbs_size = token->signature - (uint8_t *) token;
        body_size = sizeof(*token);
        sig = token->signature;
        sig_size = sizeof(token->signature);
        hash_algo = HMAC_HASH_ALGORITHM;
        sig_algo = HMAC_SIGN_ALGORITHM;
        ext_hash = token->extensions_hash;
        ext_hash_size = sizeof(token->extensions_hash);
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif /* PSA_ADAC_HMAC */
    } else {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    ((psa_tlv_t *) _fragment)->_reserved = 0x0;
    ((psa_tlv_t *) _fragment)->type_id = PSA_BINARY_TOKEN;
    ((psa_tlv_t *) _fragment)->length_in_bytes = token_size;

    token_header_t *token = (token_header_t *) (_fragment + sizeof(psa_tlv_t));
    token->format_version.major = ADAC_TOKEN_MAJOR;
    token->format_version.minor = ADAC_TOKEN_MINOR;
    token->signature_type = signature_type;
    token->extensions_bytes = exts_size;

    if (req_perms != NULL) {
        memcpy((void*) (token->requested_permissions), req_perms, PERMISSION_BITS / 8);
    } else {
        memset((void*) (token->requested_permissions), 0xFF, PERMISSION_BITS / 8);
    }

    if (exts_size > 0) {
        /* FIXME: Support PSA_ALG_CMAC */
        psa_adac_hash(hash_algo, exts, exts_size, ext_hash, ext_hash_size, &hash_size);
        memcpy((void *) (token + body_size), exts, exts_size);
    } else {
        memset((void *) ext_hash, 0, ext_hash_size);
    }

    const uint8_t *inputs[2] = {_fragment + sizeof(psa_tlv_t), challenge};
    size_t input_sizes[2] = {tbs_size, challenge_size};

#if defined (PSA_ADAC_CMAC) || defined(PSA_ADAC_HMAC)
    if ((sig_algo == CMAC_SIGN_ALGORITHM) || (sig_algo == HMAC_SIGN_ALGORITHM)) {
        status = psa_adac_mac_sign(sig_algo, inputs, input_sizes, 2, key, key_size,
                                   sig, sig_size, &ign);
    } else {
#endif
        status = psa_adac_pki_sign(sig_algo, hash_algo, inputs, input_sizes, 2, handle,
                                   sig, sig_size, &ign);
#if defined (PSA_ADAC_CMAC) || defined(PSA_ADAC_HMAC)
    }
#endif

    if (PSA_SUCCESS != status) {
        PSA_ADAC_LOG_ERR("token", "Error signing token (%d)\n", status);
    } else {
        *fragment = _fragment;
        *fragment_size = token_size + sizeof(psa_tlv_t);
    }

    return status;
}
