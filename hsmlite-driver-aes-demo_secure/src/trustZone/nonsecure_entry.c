/**
* Copyright (C) 2026 Microchip Technology Inc. and its subsidiaries.
*
* Subject to your compliance with these terms, you may use Microchip
* software and any derivatives exclusively with Microchip products.
* It is your responsibility to comply with third party license terms
* applicable to your use of third party software (including open
* source software) that may accompany Microchip software.
*
* THIS SOFTWARE IS SUPPLIED BY MICROCHIP "AS IS". NO WARRANTIES,
* WHETHER EXPRESS, IMPLIED OR STATUTORY, APPLY TO THIS SOFTWARE,
* INCLUDING ANY IMPLIED WARRANTIES OF NON-INFRINGEMENT,
* MERCHANTABILITY, AND FITNESS FOR A PARTICULAR PURPOSE.
*
* IN NO EVENT WILL MICROCHIP BE LIABLE FOR ANY INDIRECT, SPECIAL,
* PUNITIVE, INCIDENTAL OR CONSEQUENTIAL LOSS, DAMAGE, COST OR EXPENSE
* OF ANY KIND WHATSOEVER RELATED TO THE SOFTWARE, HOWEVER CAUSED,
* EVEN IF MICROCHIP HAS BEEN ADVISED OF THE POSSIBILITY OR THE
* DAMAGES ARE FORESEEABLE. TO THE FULLEST EXTENT ALLOWED BY LAW,
* MICROCHIP'S TOTAL LIABILITY ON ALL CLAIMS IN ANY WAY RELATED TO
* THIS SOFTWARE WILL NOT EXCEED THE AMOUNT OF FEES, IF ANY, THAT YOU
* HAVE PAID DIRECTLY TO MICROCHIP FOR THIS SOFTWARE.
*
* @file        nonsecure_entry.c
* @ingroup     aes_demo
* @brief       Implements Non-Secure Callable (NSC) veneer entry points.
* @details     Compiled with -mcmse as part of the Secure project only.
*              nonsecure_entry.h is NOT included here by design — these are
*              separate compilation units in separate MPLAB X projects.
*              Including nonsecure_entry.h would cause typedef redefinition
*              conflicts with crypto_aead_cipher.h.
*
* MISRA C:2025 Deviations:
*
*   Rule 8.4 - Required
*     Description: A compatible declaration shall be visible when an object or
*                  function with external linkage is defined.
*     Justification: Inherent characteristic of the Microchip MPLAB X TrustZone
*                    dual-project architecture. The secure_Crypto_Aead_*
*                    functions have the cmse_nonsecure_entry attribute, which
*                    makes them Non-secure Callable (NSC) entry points exposed
*                    to the Non-secure project at link time. The Secure project
*                    headers cannot be included directly in the Non-secure
*                    project without causing redefinition errors with
*                    crypto_aead_cipher.h.
*     Scope: All six secure_Crypto_Aead_* entry point function definitions.
*
*   Rule 11.8 - Required
*     Description: A conversion shall not remove any const, volatile or _Atomic
*                  qualification from the type pointed to by a pointer.
*     Justification: cmse_check_address_range() and cmse_check_pointed_object()
*                    accept (void *) parameters. The const qualifier on the
*                    input pointers must be cast away to call these CMSE
*                    intrinsics. The functions perform read-only address range
*                    checks; no writes occur through the cast pointers.
*     Scope: All (void *) casts in isNonSecureMemory / isObjInNonSecureMemory.
*/

#include <arm_cmse.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "../crypto/common_crypto/crypto_aead_cipher.h"

// *****************************************************************************
// Section: AEAD GCM Multistep Operation Struct
// *****************************************************************************

typedef struct
{
    st_Crypto_Aead_AesGcm_ctx *p_ctx;
    crypto_HandlerType_E       handlerType;
    crypto_CipherOper_E        cipherOper;
    uint8_t                   *p_key;
    uint32_t                   keyLen;
    uint8_t                   *p_initVect;
    uint32_t                   initVectLen;
    uint8_t                   *p_aad;
    uint32_t                   aadLen;
    uint8_t                   *p_inputData;
    uint32_t                   dataLen;
    uint8_t                   *p_outData;
    uint8_t                   *p_authTag;
    uint8_t                    authTagLen;
    uint32_t                   sessionID;
} secure_Crypto_Aead_Multistep_args_t;

// *****************************************************************************
// Section: AEAD GCM Direct/Single-Step Operation Struct
// *****************************************************************************

typedef struct
{
    crypto_HandlerType_E       handlerType;
    uint8_t                   *p_inputData;
    uint32_t                   dataLen;
    uint8_t                   *p_outData;
    uint8_t                   *p_key;
    uint32_t                   keyLen;
    uint8_t                   *p_initVect;
    uint32_t                   initVectLen;
    uint8_t                   *p_aad;
    uint32_t                   aadLen;
    uint8_t                   *p_authTag;
    uint8_t                    authTagLen;
    uint32_t                   sessionID;
} secure_Crypto_Aead_Direct_args_t;

// *****************************************************************************
// Section: Private Helper Functions
// *****************************************************************************

/**
* @brief Verify that a pointer range is in non-secure memory with read/write access.
* @param ptr  Pointer to the start of the region
* @param size Size of the memory region in bytes
* @return true if the entire range is valid non-secure read/write memory
*/
static bool isNonSecureMemory(const void *ptr, size_t size)
{
    bool valid = false;

    if (ptr != NULL)
    {
        /* MISRA Rule 11.8: see file header. */
        valid = (cmse_check_address_range((void *)ptr, size,
                 CMSE_NONSECURE | CMSE_MPU_READWRITE) != NULL);
    }

    return valid;
}

/**
* @brief Verify that a single object pointer is fully in non-secure memory.
* @param ptr Pointer to the object to check
* @return true if the object resides entirely in non-secure read/write memory
*/
static bool isObjInNonSecureMemory(const void *ptr)
{
    bool valid = false;

    if (ptr != NULL)
    {
        /* MISRA Rule 11.8: see file header. */
        valid = (cmse_check_pointed_object((void *)ptr,
                 CMSE_NONSECURE | CMSE_MPU_READWRITE) != NULL);
    }

    return valid;
}

// *****************************************************************************
// Section: Non-Secure Entry Points — Multi-Step AES-GCM
// *****************************************************************************

/**
* @brief Secure entry point for AES-GCM multi-step Init.
* @param params Pointer to parameter struct (non-secure)
* @return crypto_Aead_Status_E status code
*/
/* MISRA Rule 8.4: see file header. */
crypto_Aead_Status_E __attribute__((cmse_nonsecure_entry))
secure_Crypto_Aead_AesGcm_Init(const secure_Crypto_Aead_Multistep_args_t *params)
{
    crypto_Aead_Status_E status = CRYPTO_AEAD_ERROR_ARG;

    if (isObjInNonSecureMemory(params) &&
        isObjInNonSecureMemory(params->p_ctx))
    {
        status = Crypto_Aead_AesGcm_Init(params->p_ctx, params->handlerType,
                                         params->cipherOper, params->p_key,
                                         params->keyLen, params->p_initVect,
                                         params->initVectLen, params->sessionID);
    }

    return status;
}

/**
* @brief Secure entry point for AES-GCM multi-step AddAadData.
* @param params Pointer to parameter struct (non-secure)
* @return crypto_Aead_Status_E status code
*/
/* MISRA Rule 8.4: see file header. */
crypto_Aead_Status_E __attribute__((cmse_nonsecure_entry))
secure_Crypto_Aead_AesGcm_AddAadData(const secure_Crypto_Aead_Multistep_args_t *params)
{
    crypto_Aead_Status_E status = CRYPTO_AEAD_ERROR_ARG;

    if (isObjInNonSecureMemory(params) &&
        isObjInNonSecureMemory(params->p_ctx) &&
        isNonSecureMemory(params->p_aad, (size_t)params->aadLen))
    {
        status = Crypto_Aead_AesGcm_AddAadData(params->p_ctx, params->p_aad,
                                               params->aadLen);
    }

    return status;
}

/**
* @brief Secure entry point for AES-GCM multi-step Cipher.
* @param params Pointer to parameter struct (non-secure)
* @return crypto_Aead_Status_E status code
*/
/* MISRA Rule 8.4: see file header. */
crypto_Aead_Status_E __attribute__((cmse_nonsecure_entry))
secure_Crypto_Aead_AesGcm_Cipher(const secure_Crypto_Aead_Multistep_args_t *params)
{
    crypto_Aead_Status_E status = CRYPTO_AEAD_ERROR_ARG;

    if (isObjInNonSecureMemory(params) &&
        isObjInNonSecureMemory(params->p_ctx) &&
        isNonSecureMemory(params->p_inputData, (size_t)params->dataLen) &&
        isNonSecureMemory(params->p_outData,   (size_t)params->dataLen))
    {
        status = Crypto_Aead_AesGcm_Cipher(params->p_ctx, params->p_inputData,
                                           params->dataLen, params->p_outData);
    }

    return status;
}

/**
* @brief Secure entry point for AES-GCM multi-step Final.
* @param params Pointer to parameter struct (non-secure)
* @return crypto_Aead_Status_E status code
*/
/* MISRA Rule 8.4: see file header. */
crypto_Aead_Status_E __attribute__((cmse_nonsecure_entry))
secure_Crypto_Aead_AesGcm_Final(const secure_Crypto_Aead_Multistep_args_t *params)
{
    crypto_Aead_Status_E status = CRYPTO_AEAD_ERROR_ARG;

    if (isObjInNonSecureMemory(params) &&
        isObjInNonSecureMemory(params->p_ctx) &&
        isNonSecureMemory(params->p_authTag, (size_t)params->authTagLen))
    {
        status = Crypto_Aead_AesGcm_Final(params->p_ctx, params->p_authTag,
                                          params->authTagLen);
    }

    return status;
}

// *****************************************************************************
// Section: Non-Secure Entry Points — Direct/Single-Step AES-GCM
// *****************************************************************************

/**
* @brief Secure entry point for AES-GCM direct (single-step) Encrypt.
* @param params Pointer to parameter struct (non-secure)
* @return crypto_Aead_Status_E status code
*/
/* MISRA Rule 8.4: see file header. */
crypto_Aead_Status_E __attribute__((cmse_nonsecure_entry))
secure_Crypto_Aead_AesGcm_EncryptAuthDirect(const secure_Crypto_Aead_Direct_args_t *params)
{
    crypto_Aead_Status_E status = CRYPTO_AEAD_ERROR_ARG;

    if (isObjInNonSecureMemory(params) &&
        isNonSecureMemory(params->p_inputData, (size_t)params->dataLen)     &&
        isNonSecureMemory(params->p_outData,   (size_t)params->dataLen)     &&
        isNonSecureMemory(params->p_key,       (size_t)params->keyLen)      &&
        isNonSecureMemory(params->p_initVect,  (size_t)params->initVectLen) &&
        isNonSecureMemory(params->p_aad,       (size_t)params->aadLen)      &&
        isNonSecureMemory(params->p_authTag,   (size_t)params->authTagLen))
    {
        status = Crypto_Aead_AesGcm_EncryptAuthDirect(
                     params->handlerType,
                     params->p_inputData, params->dataLen,
                     params->p_outData,
                     params->p_key,       params->keyLen,
                     params->p_initVect,  params->initVectLen,
                     params->p_aad,       params->aadLen,
                     params->p_authTag,   params->authTagLen,
                     params->sessionID);
    }

    return status;
}

/**
* @brief Secure entry point for AES-GCM direct (single-step) Decrypt.
* @param params Pointer to parameter struct (non-secure)
* @return crypto_Aead_Status_E status code
*/
/* MISRA Rule 8.4: see file header. */
crypto_Aead_Status_E __attribute__((cmse_nonsecure_entry))
secure_Crypto_Aead_AesGcm_DecryptAuthDirect(const secure_Crypto_Aead_Direct_args_t *params)
{
    crypto_Aead_Status_E status = CRYPTO_AEAD_ERROR_ARG;

    if (isObjInNonSecureMemory(params) &&
        isNonSecureMemory(params->p_inputData, (size_t)params->dataLen)     &&
        isNonSecureMemory(params->p_outData,   (size_t)params->dataLen)     &&
        isNonSecureMemory(params->p_key,       (size_t)params->keyLen)      &&
        isNonSecureMemory(params->p_initVect,  (size_t)params->initVectLen) &&
        isNonSecureMemory(params->p_aad,       (size_t)params->aadLen)      &&
        isNonSecureMemory(params->p_authTag,   (size_t)params->authTagLen))
    {
        status = Crypto_Aead_AesGcm_DecryptAuthDirect(
                     params->handlerType,
                     params->p_inputData, params->dataLen,
                     params->p_outData,
                     params->p_key,       params->keyLen,
                     params->p_initVect,  params->initVectLen,
                     params->p_aad,       params->aadLen,
                     params->p_authTag,   params->authTagLen,
                     params->sessionID);
    }

    return status;
}

/* End of File */