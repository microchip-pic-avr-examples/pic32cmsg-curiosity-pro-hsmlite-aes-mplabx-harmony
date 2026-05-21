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
* @file        app_aes.c
* @ingroup     aes_demo
* @brief       Implementation of AES-GCM demonstration application.
* @details     This file contains the implementation of AES-GCM single-step
*              and multi-step demonstration functions.
*
* MISRA C:2025 Deviations:
*
*   Rule 21.6 - Required
*     Description: The standard library input/output functions shall not be used.
*     Justification: printf() is required for UART-based demo output.
*     Scope: All printf() calls throughout this file.
*
*   Rule 11.8 - Required
*     Description: A conversion shall not remove any const, volatile or _Atomic
*                  qualification from the type pointed to by a pointer.
*     Justification: The crypto API structs (secure_Crypto_Aead_Direct_args_t,
*                    secure_Crypto_Aead_Multistep_args_t) define pointer fields
*                    as non-const uint8_t *. Source data (AES_GCM_Key, AES_GCM_IV,
*                    AES_GCM_AAD, AES_GCM_Plaintext) are const-qualified. The cast
*                    is required to populate these fields. The API never writes
*                    through these pointers; no undefined behavior is introduced.
*     Scope: All (uint8_t *) casts on const data in this file.
*/

#include "definitions.h"
#include <string.h>
#include "../../trustZone/nonsecure_entry.h"
#include "../app_aes.h"

extern void SYSTICK_DelayMs(uint32_t delay_ms);

// *****************************************************************************
// Section: AES-GCM Test Vectors
// *****************************************************************************
#define PLAINTEXT_SIZE  32U
#define CIPHER_SIZE     32U
#define DECIPHER_SIZE   32U
#define KEY_SIZE        16U
#define IV_SIZE         12U
#define AAD_SIZE        16U
#define TAG_SIZE        16U
#define SESSION_ID      1U

#define PRINT_WRAP_COL  32U

static const uint8_t AES_GCM_Plaintext[PLAINTEXT_SIZE] =
{
    (uint8_t)0x74U, (uint8_t)0x68U, (uint8_t)0x65U, (uint8_t)0x20U,
    (uint8_t)0x66U, (uint8_t)0x61U, (uint8_t)0x76U, (uint8_t)0x6FU,
    (uint8_t)0x72U, (uint8_t)0x69U, (uint8_t)0x74U, (uint8_t)0x65U,
    (uint8_t)0x20U, (uint8_t)0x6DU, (uint8_t)0x69U, (uint8_t)0x63U,
    (uint8_t)0x72U, (uint8_t)0x6FU, (uint8_t)0x63U, (uint8_t)0x68U,
    (uint8_t)0x69U, (uint8_t)0x70U, (uint8_t)0x20U, (uint8_t)0x74U,
    (uint8_t)0x65U, (uint8_t)0x73U, (uint8_t)0x74U, (uint8_t)0x20U,
    (uint8_t)0x61U, (uint8_t)0x70U, (uint8_t)0x70U, (uint8_t)0x21U
};

static const uint8_t AES_GCM_Key[KEY_SIZE] =
{
    (uint8_t)0x77U, (uint8_t)0xBEU, (uint8_t)0x63U, (uint8_t)0x70U,
    (uint8_t)0x89U, (uint8_t)0x71U, (uint8_t)0xC4U, (uint8_t)0xE2U,
    (uint8_t)0x40U, (uint8_t)0xD1U, (uint8_t)0xCBU, (uint8_t)0x79U,
    (uint8_t)0xE8U, (uint8_t)0xD7U, (uint8_t)0x7FU, (uint8_t)0xEBU
};

static const uint8_t AES_GCM_IV[IV_SIZE] =
{
    (uint8_t)0xE0U, (uint8_t)0xE0U, (uint8_t)0x0FU, (uint8_t)0x19U,
    (uint8_t)0xFEU, (uint8_t)0xD7U, (uint8_t)0xBAU, (uint8_t)0x01U,
    (uint8_t)0x36U, (uint8_t)0xA7U, (uint8_t)0x97U, (uint8_t)0xF3U
};

static const uint8_t AES_GCM_AAD[AAD_SIZE] =
{
    (uint8_t)0x7AU, (uint8_t)0x43U, (uint8_t)0xECU, (uint8_t)0x1DU,
    (uint8_t)0x9CU, (uint8_t)0x0AU, (uint8_t)0x5AU, (uint8_t)0x78U,
    (uint8_t)0xA0U, (uint8_t)0xB1U, (uint8_t)0x65U, (uint8_t)0x33U,
    (uint8_t)0xA6U, (uint8_t)0x21U, (uint8_t)0x3CU, (uint8_t)0xABU
};

static const uint8_t AES_GCM_Tag[TAG_SIZE] =
{
    (uint8_t)0x44U, (uint8_t)0x5BU, (uint8_t)0x8BU, (uint8_t)0xE5U,
    (uint8_t)0x72U, (uint8_t)0xA4U, (uint8_t)0xEBU, (uint8_t)0xA3U,
    (uint8_t)0x10U, (uint8_t)0x91U, (uint8_t)0xF9U, (uint8_t)0x41U,
    (uint8_t)0x2EU, (uint8_t)0x86U, (uint8_t)0xBBU, (uint8_t)0xF2U
};

// *****************************************************************************
// Section: Utility Functions
// *****************************************************************************

/**
* @brief Print a byte array in hexadecimal format.
* @param label    Label to print before the hex data
* @param data     Pointer to the buffer
* @param len      Length to print
*/
static void printHexData(const char *label, const uint8_t *data, uint32_t len)
{
    (void)printf("%s", label);

    for (uint32_t i = 0U; i < len; i++)
    {
        (void)printf("%02x", data[i]);

        if ((((i + 1U) % PRINT_WRAP_COL) == 0U) && ((i + 1U) < len))
        {
            (void)printf("\n%*s", (int32_t)strlen(label), "");
        }
    }
    (void)printf("\n");
}

/**
* @brief Compare two byte arrays.
* @param arr1 First array
* @param arr2 Second array
* @param size Length
* @return true if arrays match, false otherwise
*/
static bool compareHexArray(const uint8_t *arr1, const uint8_t *arr2, size_t size)
{
    bool result = true;

    for (size_t i = 0U; i < size; i++)
    {
        if (arr1[i] != arr2[i])
        {
            result = false;
        }
    }

    return result;
}

// *****************************************************************************
// Section: Demo 1 - Single-Step AES-GCM Encryption/Decryption
// *****************************************************************************

/**
* @brief Demo 1: AES-GCM Single-Step Encryption/Decryption using secure API.
* @return true if demo passes, false otherwise
*/
bool APP_AES_Demo1_SingleStep(void)
{
    bool                             result = false;
    crypto_Aead_Status_E             status;
    uint8_t                          cipher[CIPHER_SIZE]     = { 0U };
    uint8_t                          decipher[DECIPHER_SIZE] = { 0U };
    uint8_t                          tag[TAG_SIZE]           = { 0U };

    (void)printf("\r\n-------------------------------------------------------------------------\r\n");
    (void)printf(BLUE"Demo 1: AES-GCM Single-Step Encryption/Decryption"RESET_COLOR);
    (void)printf("\r\n-------------------------------------------------------------------------\r\n");

    printHexData("Plaintext (hex): ", AES_GCM_Plaintext, PLAINTEXT_SIZE);

    /* MISRA Rule 11.8: crypto API fields require non-const uint8_t *.
     * See file header for full justification. */
    secure_Crypto_Aead_Direct_args_t encryptArgs = {
        .handlerType = CRYPTO_HANDLER_HW_INTERNAL,
        .p_inputData = (uint8_t *)AES_GCM_Plaintext,  /* MISRA Rule 11.8 */
        .dataLen     = PLAINTEXT_SIZE,
        .p_outData   = cipher,
        .p_key       = (uint8_t *)AES_GCM_Key,         /* MISRA Rule 11.8 */
        .keyLen      = KEY_SIZE,
        .p_initVect  = (uint8_t *)AES_GCM_IV,          /* MISRA Rule 11.8 */
        .initVectLen = IV_SIZE,
        .p_aad       = (uint8_t *)AES_GCM_AAD,         /* MISRA Rule 11.8 */
        .aadLen      = AAD_SIZE,
        .p_authTag   = tag,
        .authTagLen  = TAG_SIZE,
        .sessionID   = SESSION_ID
    };

    (void)printf("\nStep 1: Encrypting using single-step...\r\n");
    status = secure_Crypto_Aead_AesGcm_EncryptAuthDirect(&encryptArgs);

    if (status == CRYPTO_AEAD_CIPHER_SUCCESS)
    {
        printHexData("Ciphertext: ", cipher, PLAINTEXT_SIZE);
        printHexData("Tag       : ", tag, TAG_SIZE);

        secure_Crypto_Aead_Direct_args_t decryptArgs = {
            .handlerType = CRYPTO_HANDLER_HW_INTERNAL,
            .p_inputData = cipher,
            .dataLen     = PLAINTEXT_SIZE,
            .p_outData   = decipher,
            .p_key       = (uint8_t *)AES_GCM_Key,     /* MISRA Rule 11.8 */
            .keyLen      = KEY_SIZE,
            .p_initVect  = (uint8_t *)AES_GCM_IV,      /* MISRA Rule 11.8 */
            .initVectLen = IV_SIZE,
            .p_aad       = (uint8_t *)AES_GCM_AAD,     /* MISRA Rule 11.8 */
            .aadLen      = AAD_SIZE,
            .p_authTag   = tag,
            .authTagLen  = TAG_SIZE,
            .sessionID   = SESSION_ID
        };

        (void)printf("\nStep 2: Decrypting using single-step...\r\n");
        status = secure_Crypto_Aead_AesGcm_DecryptAuthDirect(&decryptArgs);

        if (status == CRYPTO_AEAD_CIPHER_SUCCESS)
        {
            printHexData("Decrypted : ", decipher, PLAINTEXT_SIZE);

            (void)printf("\n--- Verification ---\r\n");

            if (compareHexArray(AES_GCM_Plaintext, decipher, PLAINTEXT_SIZE))
            {
                (void)printf(GREEN" SUCCESS: Single-step encrypt/decrypt produced original plaintext!\n"RESET_COLOR);
                result = true;
            }
            else
            {
                (void)printf(RED" FAILURE: Decrypted text does not match original plaintext!\n"RESET_COLOR);
            }
        }
        else
        {
            (void)printf(RED"ERROR: AES-GCM single-step decryption failed with status: %d\n"RESET_COLOR, status);
        }
    }
    else
    {
        (void)printf(RED"ERROR: AES-GCM single-step encryption failed with status: %d\n"RESET_COLOR, status);
    }

    return result;
}

// *****************************************************************************
// Section: Demo 2 - Multi-Step AES-GCM Encryption/Decryption
// *****************************************************************************

/**
* @brief Demo 2: AES-GCM Multi-Step Encryption/Decryption using secure API.
* @return true if demo passes, false otherwise
*/
bool APP_AES_Demo2_MultiStep(void)
{
    bool                              result = false;
    crypto_Aead_Status_E              status;
    uint8_t                           cipher[CIPHER_SIZE]     = { 0U };
    uint8_t                           decipher[DECIPHER_SIZE] = { 0U };
    uint8_t                           tag[TAG_SIZE]           = { 0U };
    st_Crypto_Aead_AesGcm_ctx         encCtx, decCtx;

    (void)printf("\r\n-------------------------------------------------------------------------\r\n");
    (void)printf(BLUE"Demo 2: AES-GCM Multi-Step Encryption/Decryption"RESET_COLOR);
    (void)printf("\r\n-------------------------------------------------------------------------\r\n");

    printHexData("Plaintext (hex): ", AES_GCM_Plaintext, PLAINTEXT_SIZE);

    // --- Multi-step Encryption ---
    (void)printf("\nStep 1: Multi-Step Encryption\r\n");

    /* MISRA Rule 11.8: see file header. */
    secure_Crypto_Aead_Multistep_args_t encInit = {
        .p_ctx       = &encCtx,
        .handlerType = CRYPTO_HANDLER_HW_INTERNAL,
        .cipherOper  = CRYPTO_CIOP_ENCRYPT,
        .p_key       = (uint8_t *)AES_GCM_Key,  /* MISRA Rule 11.8 */
        .keyLen      = KEY_SIZE,
        .p_initVect  = (uint8_t *)AES_GCM_IV,   /* MISRA Rule 11.8 */
        .initVectLen = IV_SIZE,
        .sessionID   = SESSION_ID
    };
    status = secure_Crypto_Aead_AesGcm_Init(&encInit);

    if (status == CRYPTO_AEAD_CIPHER_SUCCESS)
    {
        secure_Crypto_Aead_Multistep_args_t encAad = {
            .p_ctx  = &encCtx,
            .p_aad  = (uint8_t *)AES_GCM_AAD,   /* MISRA Rule 11.8 */
            .aadLen = AAD_SIZE
        };
        status = secure_Crypto_Aead_AesGcm_AddAadData(&encAad);

        if (status == CRYPTO_AEAD_CIPHER_SUCCESS)
        {
            secure_Crypto_Aead_Multistep_args_t encCipher = {
                .p_ctx       = &encCtx,
                .p_inputData = (uint8_t *)AES_GCM_Plaintext, /* MISRA Rule 11.8 */
                .dataLen     = PLAINTEXT_SIZE,
                .p_outData   = cipher
            };
            status = secure_Crypto_Aead_AesGcm_Cipher(&encCipher);

            if (status == CRYPTO_AEAD_CIPHER_SUCCESS)
            {
                secure_Crypto_Aead_Multistep_args_t encFinal = {
                    .p_ctx      = &encCtx,
                    .p_authTag  = tag,
                    .authTagLen = TAG_SIZE
                };
                status = secure_Crypto_Aead_AesGcm_Final(&encFinal);

                if (status == CRYPTO_AEAD_CIPHER_SUCCESS)
                {
                    printHexData("Ciphertext: ", cipher, PLAINTEXT_SIZE);
                    printHexData("Tag       : ", tag, TAG_SIZE);

                    // --- Multi-step Decryption ---
                    (void)printf("\nStep 2: Multi-Step Decryption\r\n");

                    secure_Crypto_Aead_Multistep_args_t decInit = {
                        .p_ctx       = &decCtx,
                        .handlerType = CRYPTO_HANDLER_HW_INTERNAL,
                        .cipherOper  = CRYPTO_CIOP_DECRYPT,
                        .p_key       = (uint8_t *)AES_GCM_Key, /* MISRA Rule 11.8 */
                        .keyLen      = KEY_SIZE,
                        .p_initVect  = (uint8_t *)AES_GCM_IV,  /* MISRA Rule 11.8 */
                        .initVectLen = IV_SIZE,
                        .sessionID   = SESSION_ID
                    };
                    status = secure_Crypto_Aead_AesGcm_Init(&decInit);

                    if (status == CRYPTO_AEAD_CIPHER_SUCCESS)
                    {
                        secure_Crypto_Aead_Multistep_args_t decAad = {
                            .p_ctx  = &decCtx,
                            .p_aad  = (uint8_t *)AES_GCM_AAD, /* MISRA Rule 11.8 */
                            .aadLen = AAD_SIZE
                        };
                        status = secure_Crypto_Aead_AesGcm_AddAadData(&decAad);

                        if (status == CRYPTO_AEAD_CIPHER_SUCCESS)
                        {
                            secure_Crypto_Aead_Multistep_args_t decCipher = {
                                .p_ctx       = &decCtx,
                                .p_inputData = cipher,
                                .dataLen     = PLAINTEXT_SIZE,
                                .p_outData   = decipher
                            };
                            status = secure_Crypto_Aead_AesGcm_Cipher(&decCipher);

                            if (status == CRYPTO_AEAD_CIPHER_SUCCESS)
                            {
                                secure_Crypto_Aead_Multistep_args_t decFinal = {
                                    .p_ctx      = &decCtx,
                                    .p_authTag  = tag,
                                    .authTagLen = TAG_SIZE
                                };
                                status = secure_Crypto_Aead_AesGcm_Final(&decFinal);

                                if (status == CRYPTO_AEAD_CIPHER_SUCCESS)
                                {
                                    printHexData("Decrypted : ", decipher, PLAINTEXT_SIZE);

                                    (void)printf("\n--- Verification ---\r\n");

                                    if (compareHexArray(AES_GCM_Plaintext, decipher, PLAINTEXT_SIZE))
                                    {
                                        (void)printf(GREEN" SUCCESS: Multi-step encrypt/decrypt produced original plaintext!\n"RESET_COLOR);
                                        result = true;
                                    }
                                    else
                                    {
                                        (void)printf(RED" FAILURE: Decrypted text does not match original plaintext!\n"RESET_COLOR);
                                    }
                                }
                                else
                                {
                                    (void)printf(RED"ERROR: AES-GCM Final (decrypt) failed with status: %d\n"RESET_COLOR, status);
                                }
                            }
                            else
                            {
                                (void)printf(RED"ERROR: AES-GCM Cipher (decrypt) failed with status: %d\n"RESET_COLOR, status);
                            }
                        }
                        else
                        {
                            (void)printf(RED"ERROR: AES-GCM AddAadData (decrypt) failed with status: %d\n"RESET_COLOR, status);
                        }
                    }
                    else
                    {
                        (void)printf(RED"ERROR: AES-GCM Init (decrypt) failed with status: %d\n"RESET_COLOR, status);
                    }
                }
                else
                {
                    (void)printf(RED"ERROR: AES-GCM Final failed with status: %d\n"RESET_COLOR, status);
                }
            }
            else
            {
                (void)printf(RED"ERROR: AES-GCM Cipher failed with status: %d\n"RESET_COLOR, status);
            }
        }
        else
        {
            (void)printf(RED"ERROR: AES-GCM AddAadData failed with status: %d\n"RESET_COLOR, status);
        }
    }
    else
    {
        (void)printf(RED"ERROR: AES-GCM Init failed with status: %d\n"RESET_COLOR, status);
    }

    return result;
}

// *****************************************************************************
// Section: Demo Runner
// *****************************************************************************

/**
* @brief Execute all AES-GCM demos
* @return void
*/
void APP_AES_RunDemos(void)
{
    bool demo1Result;
    bool demo2Result;

    demo1Result = APP_AES_Demo1_SingleStep();
    SYSTICK_DelayMs(1000U);

    demo2Result = APP_AES_Demo2_MultiStep();
    SYSTICK_DelayMs(1000U);

    if (demo1Result && demo2Result)
    {
        (void)printf(MAG"\r\n **** AES-GCM Demos Complete ****\r\n"RESET_COLOR);
    }
    else
    {
        (void)printf(RED"\r\n **** Some AES-GCM demos FAILED! Please check the logs above. ****\r\n"RESET_COLOR);
    }
}

/* End of File */