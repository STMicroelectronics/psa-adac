/*
 * Copyright (c) 2020 Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef PSA_ADAC_PLATFORM_H
#define PSA_ADAC_PLATFORM_H

#include <stdint.h>
#include <stddef.h>

#ifdef PSA_ADAC_PLATFORM_CONFIG_FILE
#include PSA_ADAC_PLATFORM_CONFIG_FILE
#else
#include <psa_adac_platform.h>
#endif

#ifndef PSA_ADAC_PLATFORM_BANNER
#define PSA_ADAC_PLATFORM_BANNER "PSA ADAC "
#endif

void platform_init();

void psa_adac_platform_lock();
void psa_adac_platform_init();
int psa_adac_detect_debug_request();
void psa_adac_acknowledge_debug_request();

size_t psa_adac_platform_discovery(uint8_t *reply, size_t reply_size);

int psa_adac_platform_check_token(uint8_t *token, size_t token_size);
int psa_adac_platform_check_certificate(uint8_t *crt, size_t crt_size);
int psa_adac_apply_permissions(uint8_t permissions_mask[16]);

#endif //PSA_ADAC_PLATFORM_H
