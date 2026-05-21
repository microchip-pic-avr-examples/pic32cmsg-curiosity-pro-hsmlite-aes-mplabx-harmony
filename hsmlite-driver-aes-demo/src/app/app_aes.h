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
* @file        app_aes.h
* @ingroup     aes_demo
* @brief       Header file for AES-GCM demonstration application.
* @details
* This header file provides function prototypes and data definitions for the
* AES-GCM demonstration application.
*/

#ifndef APP_AES_H
#define APP_AES_H

#include <stdint.h>
#include <stdbool.h>

#define RESET_COLOR "\033""[0m"
#define RED         "\033""[1;31m"
#define GREEN       "\033""[1;32m"
#define BLUE        "\033""[1;34m"
#define MAG         "\033""[1;35m"

/**
* @brief Execute all AES-GCM demos
*/
void APP_AES_RunDemos(void);

/**
* @brief Demo 1: AES-GCM single-step encryption/decryption
* @return true if demo passes, false otherwise
*/
bool APP_AES_Demo1_SingleStep(void);

/**
* @brief Demo 2: AES-GCM multi-step encryption/decryption
* @return true if demo passes, false otherwise
*/
bool APP_AES_Demo2_MultiStep(void);

#endif /* APP_AES_H */