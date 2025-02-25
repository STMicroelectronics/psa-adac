/*
 * Copyright (c) 2020-2023 Arm Limited. All rights reserved.
 * Copyright (c) 2025 STMicroelectronics - All Rights Reserved
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <string.h>
#include "psa_adac_config.h"
#include "psa_adac_debug.h"
#include "psa_adac_sda.h"
#include "platform/platform.h"
#include "platform/msg_interface.h"
/* Required for crypto_hw_apply_debug_permissions */
#include "crypto_hw.h"

/* TODO Discovery template */
uint8_t discovery_template[] = {
	// @+00 (12 bytes) psa_auth_version: 1.0
	0x00, 0x00, 0x01, 0x00, /* _reserved + type_id = 0x0001 */
	0x02, 0x00, 0x00, 0x00, /* length = 0x00000002 */
	0x01, 0x00, 0x00, 0x00, /* value = 0x0001 + padding */
	// @+12 (12 bytes) vendor_id: {0x00, 0x20} => STMicroelectronics
	0x00, 0x00, 0x02, 0x00, /* _reserved + type_id = 0x0002 */
	0x02, 0x00, 0x00, 0x00, /* length = 0x00000002 */
	0x00, 0x20, 0x00, 0x00, /* value = 0x0020 + padding */
	// @+24 (12 bytes) soc_class: [0x03, 0x05, 0x00, 0x00] => STM32MP21xx
	0x00, 0x00, 0x03, 0x00, /* _reserved + type_id = 0x0003 */
	0x04, 0x00, 0x00, 0x00, /* length = 0x00000004 */
	0x03, 0x05, 0x00, 0x00, /* value = 0x00000503 + padding */
	// @+36 (24 bytes) soc_id: [0x00] * 16
	0x00, 0x00, 0x04, 0x00, /* _reserved + type_id = 0x0004 */
	0x10, 0x00, 0x00, 0x00, /* length = 0x00000010 */
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* va... */
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* ...lue */
	// @+60 (12 bytes) psa_lifecycle: PSA_LIFECYCLE_SECURED 0x3000
	0x00, 0x00, 0x08, 0x00, /* _reserved + type_id = 0x0008 */
	0x02, 0x00, 0x00, 0x00, /* length = 0x00000002 */
	0x00, 0x30, 0x00, 0x00, /* value = 0x3000 */
	// @+72 (12 bytes) token_formats: [{0x00, 0x02} (token_psa_debug)]
	0x00, 0x00, 0x00, 0x01, /* _reserved + type_id = 0x0010 */
	0x02, 0x00, 0x00, 0x00, /* length = 0x00000002 */
	0x00, 0x02, 0x00, 0x00, /* value = 0x0200 + padding */
	// @+84 (12 bytes) cert_formats: [{0x01, 0x02} (cert_psa_debug)]
	0x00, 0x00, 0x01, 0x01, /* _reserved + type_id = 0x0011 */
	0x02, 0x00, 0x00, 0x00, /* length = 0x00000002 */
	0x01, 0x02, 0x00, 0x00, /* value = 0x0201 + padding */
	// @+96 (12 bytes) cryptosystems: [ ECDSA_P256_SHA256 ]
	0x00, 0x00, 0x02, 0x01, /* _reserved + type_id = 0x0012 */
	0x01, 0x00, 0x00, 0x00, /* length = 0x00000001 */
	0x01, 0x00, 0x00, 0x00, /* value = 0x01 + padding */
};

size_t discovery_template_len = sizeof(discovery_template) -
				(sizeof(discovery_template) % 4);
/* -- End Discovery template -- */

/* Needed for initialization of authentication context */
#define ROTPK_ANCHOR_ALG PSA_ALG_SHA_256
static uint8_t buffer[512];
static uint8_t messages[512];
static uint8_t *rotpk_anchors[1];
static size_t rotpk_anchors_size[1];
static uint8_t rotpk_anchors_type[] = { ECDSA_P256_SHA256, };
static size_t rotpk_anchors_length = sizeof(rotpk_anchors) / sizeof(uint8_t *);
/* -- End Authentication context -- */

void psa_adac_platform_init(void)
{
}

size_t psa_adac_platform_discovery(uint8_t *reply, size_t reply_size)
{
	if (reply_size < discovery_template_len)
		return 0;

	memcpy(reply, discovery_template, discovery_template_len);

	return discovery_template_len;
}

adac_status_t psa_adac_change_life_cycle_state(uint8_t *input, size_t input_size)
{
	return ADAC_UNSUPPORTED;
}

void psa_adac_close_session(void)
{
	/* PSA ADAC V1.0.2
	 * Depending on targets, closing the session can cause system boot to continue.
	 * Any means of resuming execution is acceptable, including performing a system reset.
	 * Note that if a system reset is used to resume execution, it should be performed after
	 * sending the response.
	 */
}

void psa_adac_resume(void)
{
	/* PSA ADAC V1.0.2 */
}

void psa_adac_platform_lock(void)
{
	/*
	 * Not all targets have the capability to lock debug access after it is
	 * unlocked without going through a Reset cycle (usually a Cold reset)
	 */
}

int psa_adac_platform_check_token(uint8_t *token, size_t token_size)
{
	/* TODO: platform can reject the token */
	return PSA_SUCCESS;
}

int psa_adac_platform_check_certificate(uint8_t *crt, size_t crt_size)
{
	/* TODO: platform can reject the certificate */
	return PSA_SUCCESS;
}

int psa_adac_apply_permissions(uint8_t permissions_mask[16])
{
	uint32_t perm_mask = 0;
	//int ret;

	/* Permission mask on this platform is defined on 32 bits */
	//TODO: To remove, for debug purpose
	memcpy(&perm_mask, permissions_mask, sizeof(uint32_t));
	PSA_ADAC_LOG_DEBUG("platform", "perm_mask=0x%x\r\n", perm_mask);

	/* FIXME: Keep the code below commented out pending proper implementation */
	// ret = crypto_hw_apply_debug_permissions(permissions_mask, 16);
	// if (ret) {
	// 	PSA_ADAC_LOG_ERR("platform",
	// 			 "psa_adac_apply_permissions() failed: %d\r\n",
	// 			 ret);
	// 	return PSA_ERROR_SERVICE_FAILURE;
	// }

	return PSA_SUCCESS;
}

int psa_adac_start_secure_debug(uint8_t *secure_debug_rotpk, uint32_t len)
{
	authentication_context_t auth_ctx = { };
	int ret;

	if (!psa_adac_detect_debug_request()) {
		PSA_ADAC_LOG_INFO("platform", "No secure debug connection\r\n");
		return PSA_ERROR_COMMUNICATION_FAILURE;
	}

	PSA_ADAC_LOG_INFO("platform", "Secure debug connection established\r\n");

	/* This may fail depending on buffer status */
	if (msg_interface_init(NULL, messages, sizeof(messages)))
		return PSA_ERROR_BAD_STATE;

	/* This may fail depending on crypto init */
	if (psa_adac_init()) {
		PSA_ADAC_LOG_ERR("platform",
				 "Failed to initialize ADAC library, abort secure debug\r\n");
		msg_interface_free(NULL);
		return PSA_ERROR_NOT_SUPPORTED;
	}

	psa_adac_acknowledge_debug_request();

	rotpk_anchors[0] = secure_debug_rotpk;
	rotpk_anchors_size[0] = len;
	authentication_context_init(&auth_ctx, buffer, sizeof(buffer),
				    ROTPK_ANCHOR_ALG,
				    rotpk_anchors, rotpk_anchors_size,
				    rotpk_anchors_type,
				    rotpk_anchors_length);

	PSA_ADAC_LOG_INFO("platform", "Starting secure debug authentication\r\n");

	/*
	 * This returns 1 when authentication is done (successfully or not)
	 * so need to check context state instead.
	 */
	authentication_handle(&auth_ctx);
	ret = auth_ctx.state == AUTH_SUCCESS ? PSA_SUCCESS : PSA_ERROR_INVALID_SIGNATURE;

	if (!ret)
		PSA_ADAC_LOG_DEBUG("platform", "Secure debug authentication success\r\n");
	else
		PSA_ADAC_LOG_ERR("platform", "Secure debug authentication failure\r\n");

	msg_interface_free(NULL);

	return ret;
}

void platform_init(void)
{
}
