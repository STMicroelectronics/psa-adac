/*
 * Copyright (c) 2022-2023, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __PSA_ADAC_SDM_CRYPTO_API_H__
#define __PSA_ADAC_SDM_CRYPTO_API_H__

#include "psa_adac.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Loads the key from the input key file
 *
 * \param[in]  key_file Pointer to input key file path.
 * \param[out] type     Pointer to the output key type.
 * \param[out] handle   Pointer to output key id.
 *
 * \return 0 on success, non-zero otherwise
 *
 */
int import_private_key(const char *key_file, uint8_t *type, psa_key_handle_t *handle);

/**
 * \brief Loads the secret key from input file (for symmetric key authentication)
 *
 * \param[in]  key_file Pointer to input key file path.
 * \param[in]  type     Input key type.
 * \param[out] key      Double pointer to output secret key.
 * \param[out] key_size Pointer to size of output key in bytes.
 *
 * \return 0 on success, non-zero otherwise
 *
 */
int load_secret_key(const char *key_file, uint8_t type, uint8_t **key, size_t *key_size);

/**
 * \brief Loads the chain of trust.
 *        An example trust chain may be composed of leaf certificate, zero or more intermediary
 *        certificates, and ends in a root certificate.
 *
 * \param[in]  chain_file Pointer to chain file path.
 * \param[out] chain      Double pointer to the decoded base64 formatted input chain data buffer.
 * \param[out] chain_size Pointer to the size of the chain.
 *
 * \return 0 on success, non-zero otherwise
 *
 */
int load_trust_chain(const char *chain_file, uint8_t **chain, size_t *chain_size);


/**
 * \brief Signs the debug token for authentication (asymmetric-key)
 *
 * \param sig_alg           The signature algorithm to use.
 * \param hash_alg          The hash algorithm to use.
 * \param[in] inputs        Array of buffers containing the message to sign.
 * \param[in] input_sizes   Array of size of the \p inputs buffers in bytes.
 * \param input_count       Number of entries in \p inputs and \p input_sizes.
 * \param[in]  handle       Key handle (for asymmetric key signature).
 * \param[out] hash         Buffer where the signature is to be written.
 * \param hash_size         Size of the \p signature buffer in bytes.
 * \param[out] hash_length  On success, the length of the signature in bytes.
 *
 * \return A status indicating the success/failure of the operation as specified
 *         in \ref psa_status_t
 *
 */
psa_status_t psa_adac_pki_sign(psa_algorithm_t sig_algo, psa_algorithm_t hash_algo,
                               const uint8_t *inputs[], size_t input_sizes[], size_t input_count,
                               psa_key_handle_t handle, uint8_t sig[], size_t sig_size,
                               size_t *sig_length);

/**
 * \brief Signs the debug token for authentication (symmetric-key)
 *
 * \param alg               The cryptographic algorithm to use.
 * \param[in] inputs        Array of buffers containing the message to sign.
 * \param[in] input_sizes   Array of size of the \p inputs buffers in bytes.
 * \param input_count       Number of entries in \p inputs and \p input_sizes.
 * \param[in]  key          Pointer to key to be used for signature.
 * \param[in]  key_size     Size of input key data buffer.
 * \param[out] mac          Buffer where the MAC is to be written.
 * \param mac_size          Size of the \p MAC buffer in bytes.
 * \param[out] mac_length   On success, the length of the MAC in bytes.
 *
 * \return A status indicating the success/failure of the operation as specified
 *         in \ref psa_status_t
 *
 */
psa_status_t psa_adac_mac_sign(psa_algorithm_t algo, const uint8_t *inputs[], size_t input_sizes[],
                               size_t input_count, const uint8_t key[], size_t key_size,
                               uint8_t mac[], size_t mac_length, size_t *mac_size);

psa_status_t psa_adac_destroy_key(psa_key_handle_t handle);


/* TODO: DELETE */
psa_status_t psa_adac_sign_hash2(psa_algorithm_t sig_algo,
                                 const uint8_t *inputs[], size_t input_sizes[], size_t input_count,
                                 psa_key_handle_t handle, uint8_t sig[], size_t sig_size, size_t *sig_length);



#ifdef __cplusplus
}
#endif

#endif /* __PSA_ADAC_SDM_CRYPTO_API_H__ */