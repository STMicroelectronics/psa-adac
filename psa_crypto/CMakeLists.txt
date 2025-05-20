#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

add_library(psa_adac_psa_crypto STATIC)

target_include_directories(psa_adac_psa_crypto
    PRIVATE
        ${PSA_ADAC_MBEDTLS_INCLUDE}
)

target_sources(psa_adac_psa_crypto
    PRIVATE
        adac_crypto_psa.c
        adac_crypto_psa_hash.c
        adac_crypto_psa_mac.c
        adac_crypto_psa_pk.c
)

target_link_libraries(psa_adac_psa_crypto
    PRIVATE
        psa_adac_config
        $<$<BOOL:${PSA_ADAC_AS_TFM_RUNTIME_SERVICE}>:tfm_sprt>
        psa_interface
)

target_link_libraries(trusted-firmware-m-psa-adac
    PRIVATE
        psa_adac_psa_crypto
)

target_compile_definitions(psa_adac_psa_crypto
    PRIVATE
        $<$<BOOL:${PSA_ADAC_USE_STATIC_PUB_KEYS}>:ADAC_STATIC_PUB_KEYS>
)
