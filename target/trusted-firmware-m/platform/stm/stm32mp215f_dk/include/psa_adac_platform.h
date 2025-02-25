/*
 * Copyright (c) 2020-2023 Arm Limited. All rights reserved.
 * Copyright (c) 2025, STMicroelectronics - All Rights Reserved
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __PSA_ADAC_PLATFORM_H__
#define __PSA_ADAC_PLATFORM_H__

#include "psa_adac_config.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PSA_ADAC_PLATFORM_BANNER "PSA ADAC: STM32MP21 TF-M"
#define PSA_ADAC_AUTHENTICATOR_IMPLICIT_TRANSPORT
/*
 * psa_adac_start_secure_debug() - Wait for host debugger to initiate the
 *				   secure debug connection and perform the
 *				   secure debug authentication process.
 *				   From TF-M to psa-adac.
 *
 * @secure_debug_rotpkh: Root Of Trust Public Key Hash for ADAC, to verify
 *                       certicates and token signatures during authentication
 *                       process.
 *                       The key must use ECDSA algorithm with NIST-P256 curve.
 *                       Hash (256 bits) of this ROTPK is used there.
 * @len: Length in bytes of the Root Of Trust Public Key Hash. It must be 32
 *       since the hash is 256 bits.
 */
int psa_adac_start_secure_debug(uint8_t *secure_debug_rotpkh, uint32_t len);

/*
 * psa_adac_apply_secure_debug_permissions() - Apply secure debug permissions.
 *					       From psa-adac to TF-M.
 *
 * @permissions_mask: Debug access permissions requested by the debug host
 */
int psa_adac_apply_secure_debug_permissions(uint8_t permissions_mask[16]);


#ifdef __cplusplus
}
#endif

#endif /* __PSA_ADAC_PLATFORM_H__ */
