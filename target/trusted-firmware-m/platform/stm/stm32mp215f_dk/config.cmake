#
# Copyright (c) 2025, STMicroelectronics - All Rights Reserved
# SPDX-License-Identifier: BSD-3-Clause
#

set(ARM_SYSTEM_PROCESSOR cortex-m33)
set(ARM_SYSTEM_ARCHITECTURE armv8-m.main)
set(ARM_SYSTEM_DSP OFF)

set(PSA_ADAC_EC_P256 ON CACHE BOOL "Enable support for ECDSA P-256")
set(PSA_ADAC_HW_CRYPTO OFF CACHE BOOL "Support for hardware cryptography")
set(PSA_ADAC_AS_TFM_RUNTIME_SERVICE ON CACHE BOOL "Integrate ADAC as TF-M runtime service")
set(PSA_ADAC_USE_STATIC_PUB_KEYS ON CACHE BOOL "Use statically allocated buffer for public keys")
# Keep only PSA_ADAC_EC_P256
set(PSA_ADAC_MINIMUM_SIZE_CONFIG ON CACHE BOOL "Size-optimized build (reduced features)")
