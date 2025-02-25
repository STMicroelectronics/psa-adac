#
# Copyright (c) 2025, STMicroelectronics - All Rights Reserved
# SPDX-License-Identifier: BSD-3-Clause
#

target_sources(${PROJECT_NAME}
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/stm32mp21_psa_adac.c
        ${CMAKE_CURRENT_SOURCE_DIR}/stm32mp21_psa_adac_mbx.c
        ${PSA_ADAC_ROOT}/transport_layer/transports/static_buffer_msg.c
)

target_include_directories(${PROJECT_NAME}
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${PSA_ADAC_MBEDTLS_INCLUDE}
        ${PSA_ADAC_ROOT}/transport_layer/transports
)

target_link_libraries(${PROJECT_NAME}
    PUBLIC
        tfm_config
        tfm_sprt
)

install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/include/psa_adac_platform.h
        DESTINATION ${PSA_ADAC_INSTALL_PATH}/include
)
