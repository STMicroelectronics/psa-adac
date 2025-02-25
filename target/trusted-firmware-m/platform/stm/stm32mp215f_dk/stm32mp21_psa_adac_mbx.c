/*
 * Copyright (c) 2020-2023 Arm Limited. All rights reserved.
 * Copyright (c) 2025 STMicroelectronics - All Rights Reserved
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <debug.h>
#include <errno.h>
#include <stm32_dbgmcu_mbx.h>
#include "psa_adac_debug.h"
#include "platform/msg_interface.h"
#include "platform/platform.h"
#include "static_buffer_msg.h"

/* "STDA" is 0x53544441 'S' 'T' 'D' 'A' ASCII values */
#define STM32_DEBUG_REQUEST 0x53544441

static int stm32_dbgmcu_mbx_receive(uint32_t *request_packet,
				    size_t max_length, size_t *length)
{
	uint32_t max_words = max_length / sizeof(uint32_t);
	uint32_t data_count = max_words;
	uint32_t data = 0;
	uint32_t i = 0;
	int ret;

	/*
	 * data_count is initialized with max_words but updated with payload length, which
	 * is retrieved on the second read (i == 1). To prevent premature loop termination,
	 * i must be less than data_count + 2 (accounting for command and payload length words).
	 */
	for (i = 0; i < max_words && i < data_count + 2; i++)
	{
		ret = stm32_dbgmcu_mbx_read_auth_host(&data, MAILBOX_TIMEOUT_1S_IN_MS);
		if (ret)
		{
			PSA_ADAC_LOG_ERR("platform", "Failed to read from mailbox: %d\r\n", ret);
			return ret;
		}
		request_packet[i] = data;

		switch (i) {
		case 0: /* request_packet->command */
			PSA_ADAC_LOG_DEBUG("platform", "Receive request %u\r\n", data >> 16);
			break;
		case 1: /* request_packet->data_count in bytes */
			if (!data)
			{
				PSA_ADAC_LOG_DEBUG("platform", "Request without payload\r\n");
				goto recv_end;
			}

			data_count = data / sizeof(uint32_t);
			PSA_ADAC_LOG_DEBUG("platform",
					   "Expecting %u words of payload\r\n", data_count);
			break;
		default:
			PSA_ADAC_LOG_TRACE("platform", "Read 0x%x\r\n", data);
			break;
		}
	}
recv_end:
	if (i == max_words)
	{
		PSA_ADAC_LOG_ERR("platform", "No more space\r\n");
		return -ENOSPC;
	}

	*length = i * sizeof(uint32_t);

	PSA_ADAC_LOG_DEBUG("platform", "%u words/%u bytes received\r\n", i, *length);

	return 0;
}

static int stm32_dbgmcu_mbx_send(uint32_t *response_packet, size_t length)
{
	uint32_t data_count = length / sizeof(uint32_t);
	uint32_t data = 0;
	uint32_t i = 0;
	int ret;

	for (i = 0; i < data_count; i++)
	{
		data = response_packet[i];
		ret = stm32_dbgmcu_mbx_write_auth_dev(data, MAILBOX_TIMEOUT_1S_IN_MS);
		if (ret)
		{
			PSA_ADAC_LOG_ERR("platform", "Failed to write into mailbox: %d\r\n", ret);
			return ret;
		}

		PSA_ADAC_LOG_TRACE("platform", "Write 0x%x\r\n", data);
	}

	PSA_ADAC_LOG_DEBUG("platform", "%u words/%u bytes sent\r\n", i, i * sizeof(uint32_t));

	return 0;
}

int psa_adac_detect_debug_request(void)
{
	uint32_t value = 0;
	int ret;

	PSA_ADAC_LOG_DEBUG("platform", "Check debug request\r\n");

	ret = stm32_dbgmcu_mbx_read_auth_host(&value, 0);
	if (!ret && value == STM32_DEBUG_REQUEST) {
		PSA_ADAC_LOG_DEBUG("platform", "Debug request received\r\n");
		return 1;
	}

	return 0;
}

void psa_adac_acknowledge_debug_request(void)
{
	int ret;

	/* Needed to re-open up the access to the DBGMCU through AP0 */
	ret = stm32_dbgmcu_mbx_write_auth_dev(STM32_DEBUG_REQUEST, 1000);
	if (!ret)
		PSA_ADAC_LOG_DEBUG("platform", "Debug request acknowledged\r\n");
	else
		PSA_ADAC_LOG_ERR("platform", "Debug request NOT acknowledged\r\n");
}

int msg_interface_init(void *ctx, uint8_t buffer[], size_t buffer_size)
{
	return psa_adac_static_buffer_msg_init(buffer, buffer_size);
}

int msg_interface_free(void *ctx)
{
	return psa_adac_static_buffer_msg_release();
}

request_packet_t *request_packet_receive(void *ctx)
{
	size_t max_length = 0;
	size_t length = 0;
	request_packet_t *p = request_packet_lock(&max_length);
	int ret;

	if (!p) {
		PSA_ADAC_LOG_ERR("platform", "Failed to lock request packet for reception\r\n");
		return NULL;
	}

	PSA_ADAC_LOG_DEBUG("platform", "Waiting for request\r\n");

	ret = stm32_dbgmcu_mbx_receive((uint32_t *)p, max_length, &length);
	if (ret) {
		PSA_ADAC_LOG_ERR("platform", "Receive failure: %d\r\n", ret);
		request_packet_release(p);
		return NULL;
	}

	PSA_ADAC_LOG_DEBUG("platform", "Request received (%u bytes)\r\n", length);

	return p;
}

int response_packet_send(response_packet_t *p)
{
	size_t length = 0;
	int ret;

	if (!p)
		p = psa_adac_static_buffer_msg_get_response();

	/* p can't be NULL with static_buffer_msg API */
	assert(p);
	length = sizeof(p->_reserved) + sizeof(p->status) +
		 sizeof(p->data_count) +
		 p->data_count * sizeof(uint32_t);

	PSA_ADAC_LOG_DEBUG("platform", "Sending response\r\n");

	ret = stm32_dbgmcu_mbx_send((uint32_t *)p, length);
	if (ret)
		PSA_ADAC_LOG_ERR("platform", "Send failure: %d\r\n", ret);

	return ret;
}
