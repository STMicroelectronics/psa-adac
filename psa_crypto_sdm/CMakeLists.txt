#-------------------------------------------------------------------------------
# Copyright (c) 2025, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

add_library(psa_adac_psa_crypto_sdm STATIC)

target_sources(psa_adac_psa_crypto_sdm
    PRIVATE
        adac_crypto_psa_sdm.c
)

target_link_libraries(psa_adac_psa_crypto_sdm
    PUBLIC
        psa_adac_core
    PRIVATE
        psa_adac_config
)
