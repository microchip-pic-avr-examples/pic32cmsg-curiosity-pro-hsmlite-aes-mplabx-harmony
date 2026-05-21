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
 * @file        main.c
 * @defgroup    aes_demo
 * @brief       This file contains the "main" function for a project.
 *
 * MISRA C:2025 Deviations:
 *
 *   Rule 21.6 - Required
 *     Description: The standard library input/output functions shall not be used.
 *     Justification: printf() is required for UART-based demo output.
 *     Scope: All printf() calls throughout this file.
 */

#include <stdlib.h>
#include "definitions.h"
#include "app/app_aes.h"

int main ( void )
{
    /* Initialize all modules */
    SYS_Initialize(NULL);
    SYSTICK_TimerStart();

    (void)printf("\r\n");
    (void)printf(MAG"\r\n ***************************** AES TrustZone Demo Application ********************************\r\n"RESET_COLOR);
    (void)printf(MAG"\r\n ********************* Non-Secure World <-> Secure World Communication ***********************\r\n"RESET_COLOR);
    (void)printf("\r\n");
    SYSTICK_DelayMs(1000);

    APP_AES_RunDemos();

    while(true)
    {
        /* Maintain state machines of all polled MPLAB Harmony modules. */
        SYS_Tasks();
    }

    /* Execution should not come here during normal operation */
    return (EXIT_FAILURE);
}