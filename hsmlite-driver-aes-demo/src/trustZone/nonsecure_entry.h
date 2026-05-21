/*******************************************************************************
 Non-secure entry header File for non-secure project

  Company:
    Microchip Technology Inc.

  File Name:
    nonsecure_entry.h

  Summary:
    Function prototype declarations for Non-secure callable functions

  Description:
    This file is used to declare non-secure callable functions in non-secure project.

 *******************************************************************************/

// DOM-IGNORE-BEGIN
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
**/
// DOM-IGNORE-END

// *****************************************************************************
// *****************************************************************************
// Section: Included Files
// *****************************************************************************
// *****************************************************************************

#ifndef NONSECURE_ENTRY_H_
#define NONSECURE_ENTRY_H_

typedef enum {
	CRYPTO_HANDLER_INVALID = 0,
	CRYPTO_HANDLER_HW_INTERNAL = 1,     //Enum used when HW crypto engine is used
	CRYPTO_HANDLER_MAX
}crypto_HandlerType_E;

typedef enum
{
    CRYPTO_CIOP_INVALID = 0,    //INVALID to define Min. range for Enum
    CRYPTO_CIOP_ENCRYPT = 1,    //Enum used for Encryption cipher operation
    CRYPTO_CIOP_DECRYPT = 2,    //Enum used for Decryption cipher operation
    CRYPTO_CIOP_MAX,            //Max. to check Enum value range
}crypto_CipherOper_E;

typedef struct
{
    uint32_t cryptoSessionID;
    crypto_HandlerType_E aeadHandlerType_en;
    crypto_CipherOper_E aeadCipherOper_en;
    uint8_t *ptr_key;
    uint32_t aeadKeySize;
    uint8_t *ptr_initVect;
    uint32_t initVectLen;
    uint8_t arr_aeadDataCtx[512]__attribute__((aligned (4)));
}st_Crypto_Aead_AesGcm_ctx;

typedef enum
{
    CRYPTO_AEAD_ERROR_CIPNOTSUPPTD = -127,
    CRYPTO_AEAD_ERROR_CTX = -126,
    CRYPTO_AEAD_ERROR_KEY = -125,
    CRYPTO_AEAD_ERROR_HDLR = -124,
    CRYPTO_AEAD_ERROR_INPUTDATA = -123,
    CRYPTO_AEAD_ERROR_OUTPUTDATA = -122,
    CRYPTO_AEAD_ERROR_NONCE = -121,
    CRYPTO_AEAD_ERROR_AUTHTAG = -120,
    CRYPTO_AEAD_ERROR_AAD = -119,
    CRYPTO_AEAD_ERROR_CIPOPER = -118,
    CRYPTO_AEAD_ERROR_SID = -117,
    CRYPTO_AEAD_ERROR_ARG = -116,
    CRYPTO_AEAD_ERROR_CIPFAIL = -115,
    CRYPTO_AEAD_ERROR_AUTHFAIL = -114,
    CRYPTO_AEAD_CIPHER_SUCCESS = 0,
}crypto_Aead_Status_E;

typedef struct
{
    st_Crypto_Aead_AesGcm_ctx *p_ctx;
    crypto_HandlerType_E handlerType;
    crypto_CipherOper_E cipherOper;
    uint8_t *p_key;
    uint32_t keyLen;
    uint8_t *p_initVect;
    uint32_t initVectLen;
    uint8_t *p_aad;
    uint32_t aadLen;
    uint8_t *p_inputData;
    uint32_t dataLen;
    uint8_t *p_outData;
    uint8_t *p_authTag;  // For Final, Encrypt/Decrypt, etc.
    uint8_t authTagLen;
    uint32_t sessionID;
} secure_Crypto_Aead_Multistep_args_t;

typedef struct
{
    crypto_HandlerType_E handlerType;
    uint8_t *p_inputData;
    uint32_t dataLen;
    uint8_t *p_outData;
    uint8_t *p_key;
    uint32_t keyLen;
    uint8_t *p_initVect;
    uint32_t initVectLen;
    uint8_t *p_aad;
    uint32_t aadLen;
    uint8_t *p_authTag;
    uint8_t authTagLen;
    uint32_t sessionID;
} secure_Crypto_Aead_Direct_args_t;

/* Non-secure callable functions */

extern crypto_Aead_Status_E secure_Crypto_Aead_AesGcm_Init(const secure_Crypto_Aead_Multistep_args_t *params);
extern crypto_Aead_Status_E secure_Crypto_Aead_AesGcm_AddAadData(const secure_Crypto_Aead_Multistep_args_t *params);
extern crypto_Aead_Status_E secure_Crypto_Aead_AesGcm_Cipher(const secure_Crypto_Aead_Multistep_args_t *params);
extern crypto_Aead_Status_E secure_Crypto_Aead_AesGcm_Final(const secure_Crypto_Aead_Multistep_args_t *params);

extern crypto_Aead_Status_E secure_Crypto_Aead_AesGcm_EncryptAuthDirect(const secure_Crypto_Aead_Direct_args_t *params);
extern crypto_Aead_Status_E secure_Crypto_Aead_AesGcm_DecryptAuthDirect(const secure_Crypto_Aead_Direct_args_t *params);

#endif /* NONSECURE_ENTRY_H_ */
