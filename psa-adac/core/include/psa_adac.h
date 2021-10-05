/*
 * Copyright (c) 2020 Arm Limited. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * \file
 * \brief ADAC Core
 */

#ifndef PSA_ADAC_H
#define PSA_ADAC_H

#include <stdint.h>
#include <psa/crypto.h>

/** \addtogroup adac-core
 * @{
 */

#define ROUND_TO_WORD(x) (((size_t)x + 3) & ~0x03UL)

/** \brief Key options
 *
 */
typedef enum {
    ECDSA_P256_SHA256 = 0x01, /**< EC key using P-256 curve, ECDSA signature with SHA-256 */
    ECDSA_P521_SHA512 = 0x02, /**< EC key using P-521 curve, ECDSA signature with SHA-512 */
    RSA_3072_SHA256 = 0x03,   /**< 3072-bit RSA key, RSA signature with SHA-256 */
    RSA_4096_SHA256 = 0x04,   /**< 4096-bit RSA key, RSA signature with SHA-256 */
    ED_25519_SHA512 = 0x05,   /**< EC key using Curve25519, EdDSA signature with SHA-512 */
    ED_448_SHAKE256 = 0x06,   /**< EC key using Curve448, EdDSA signature with SHAKE-256 */
    SM_SM2_SM3 = 0x07,        /**< EC key using SM2, ECDSA/SM signature with SM3 */
    CMAC_AES = 0x08,          /**< AES-128 key, CMAC MAC */
    HMAC_SHA256 = 0x09        /**< 256-bit key, HMAC-SHA-256 MAC */
} key_options_t;

/**
 *
 */
typedef enum {
    PSA_BINARY_TOKEN = 0x0200,
    PSA_BINARY_CRT = 0x0201,
    PSA_X509_CRT = 0x0202
} type_id_t;

/** \brief Version type
 *
 */
typedef struct {
    uint8_t major;
    uint8_t minor;
} psa_version_t;

/** \brief TLV type for extensions
 *
 */
typedef struct {
    uint16_t _reserved; //!< Must be set to zero.
    uint16_t type_id;
    uint32_t length_in_bytes;
    uint8_t value[];
} psa_tlv_t;

/** \brief Command protocol request packet
 *
 */
typedef struct {
    uint16_t _reserved; //!< Must be set to zero.
    uint16_t command;
    uint32_t data_count;
    uint32_t data[];
} request_packet_t;

/** \brief Command protocol response packet
 *
 */
typedef struct {
    uint16_t _reserved; //!< Must be set to zero.
    uint16_t status;
    uint32_t data_count;
    uint32_t data[];
} response_packet_t;

/** \brief Commands
 *
 */
typedef enum {
    SDP_DISCOVERY_CMD = 0x01,      /**< `Discovery` command */
    SDP_AUTH_START_CMD = 0x02,     /**< `Start Authentication` command */
    SDP_AUTH_RESPONSE_CMD = 0x03,  /**< `Authentication Response` command */
    SDP_RESUME_BOOT_CMD = 0x05,    /**< `Resume Boot` command */
    SDP_LOCK_DEBUG_CMD = 0x06      /**< `Lock Debug` command */
} sdp_commands_t;

/** \brief Status codes
 *
 */
typedef enum {
    SDP_SUCCESS = 0x0000,
    SDP_FAILURE = 0x0001,
    SDP_NEED_MORE_DATA = 0x0002,
    SDP_UNSUPPORTED = 0x0003,
    SDP_INVALID_COMMAND = 0x7FFF
} sdp_status_t;

/** \brief Certification roles
 *
 */
typedef enum {
    SDP_CRT_ROLE_ROOT = 0x01, /**< Root Certification Authority Certificate */
    SDP_CRT_ROLE_INT = 0x02,  /**< Intermediate Certification Authority Certificate */
    SDP_CRT_ROLE_LEAF = 0x03  /**< Leaf Certificate */
} certificate_role_t;

/** \brief Certificate header
 *
 */
typedef struct {
    psa_version_t format_version;
    uint8_t signature_type;
    uint8_t key_type;
    uint8_t role;
    uint8_t usage;
    uint16_t _reserved; //!< Must be set to zero.
    uint16_t lifecycle;
    uint16_t custom_constraint;
    uint32_t extensions_bytes;
    uint32_t soc_class;
    uint8_t soc_id[16];
    uint8_t permissions_mask[16];
} certificate_header_t;

/** \brief Token header
 *
 */
typedef struct {
    psa_version_t format_version;
    uint8_t signature_type;
    uint8_t _reserved; //!< Must be set to zero.
    uint32_t extensions_bytes;
    uint8_t requested_permissions[16];
} token_header_t;

#define CHALLENGE_SIZE 32
#define MAX_EXTENSIONS 16

/** \brief Authentication challenge
 *
 */
typedef struct {
    psa_version_t format_version;
    uint16_t _reserved;
    uint8_t challenge_vector[32];
} psa_auth_challenge_t;

typedef struct {
    uint8_t *content;
    size_t size;
    size_t max;
    uint8_t key_type;
} validation_context_t;

/** \brief Library initialization
 *
 */
psa_status_t psa_adac_init();

/**
 *
 */
psa_status_t psa_adac_context_load_key(validation_context_t *context, uint8_t key_type, uint8_t *key, size_t key_size);

// Do sanity checks to insure memory safety
psa_status_t psa_adac_certificate_sanity_check(uint8_t *crt, size_t crt_size);

/**
 *
 */
psa_status_t psa_adac_extract_public_key(uint8_t *crt, size_t crt_size, uint8_t *key_type,
                                         uint8_t **pubkey, size_t *pubkey_size);

/**
 *
 */
psa_status_t psa_adac_update_context(uint8_t *crt, size_t crt_size, validation_context_t *context);

/**
 *
 */
psa_status_t psa_adac_certificate_verify_sig(uint8_t *crt, size_t crt_size,
                                             uint8_t key_type, uint8_t *key, size_t key_size);

/**
 *
 */
psa_status_t psa_adac_token_verify_info(uint8_t token[], size_t token_size, uint8_t **sig, size_t *sig_size,
                                        size_t *tbs_size, size_t *_body_size,
                                        psa_algorithm_t *hash_algo, psa_algorithm_t *sig_algo);
/**
 *
 */
psa_status_t psa_adac_verify_token_signature(uint8_t *token, size_t token_size, uint8_t *challenge,
                                             size_t challenge_size, uint8_t key_type, uint8_t *key, size_t key_size);
/**
 *
 */
psa_status_t psa_adac_verify_certificate_rotpk(uint8_t *crt, size_t crt_size, psa_algorithm_t alg,
                                               uint8_t **rotpk, size_t *rotpk_size, size_t rotpk_count);

/**@}*/

#endif // PSA_ADAC_H
