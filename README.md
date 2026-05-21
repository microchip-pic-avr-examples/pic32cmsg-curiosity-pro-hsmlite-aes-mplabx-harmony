<!-- Please do not change this logo with link -->

<a target="_blank" href="https://www.microchip.com/" id="top-of-page">
   <picture>
      <source media="(prefers-color-scheme: light)" srcset="images/mchp_logo_light.png" width="350">
      <source media="(prefers-color-scheme: dark)" srcset="images/mchp_logo_dark.png" width="350">
      <img alt="Microchip Technologies Inc." src="https://www.microchip.com/content/experience-fragments/mchp/en_us/site/header/master/_jcr_content/root/responsivegrid/header/logo.coreimg.100.300.png/1605828081463/microchip.png">
   </picture>
</a>

# Single- and Multi-Step Symmetric Encryption Using the HSM-Lite AES Accelerator

This example project uses the PIC32CM SG Curiosity Pro development kit to demonstrate symmetric key–based encryption and decryption utilizing the Hardware Security Module Lite (HSM-Lite) and its built-in AES cryptographic accelerator on the PIC32CM SG devices — based on the Arm® Cortex®-M23 processor. This application also uses Arm® TrustZone® technology to secure interactions between sensitive data and non-secure interfaces. The demo shows the encryption, decryption, and validation of a set plaintext sample using the AED-GCM encryption process in both single-step and multi-step approaches.

## Related Documentation
- [PIC32CM SG00 Product Page](https://www.microchip.com/en-us/products/microcontrollers/32-bit-mcus/pic32-sam/pic32cm-sg?utm_source=GitHub&utm_medium=TextLink&utm_campaign=MCU8_PIC32CM-SG00&utm_content=pic32cmsg-curiosity-pro-hsmlite-aes-mplabx-harmony-github&utm_bu=MCU08)
- [HSM-Lite Driver API Reference Documentation](https://onlinedocs.microchip.com/oxy/GUID-3A995555-F08D-4E84-825E-217FB1E1009F-en-US-6/index.html?contextId=CAM)
- [PIC32CM SG00/GC00 Family Data Sheet](https://ww1.microchip.com/downloads/aemDocuments/documents/MCU32/ProductDocuments/DataSheets/PIC32CM-SG00-Family-Data-Sheet-DS60001921.pdf)
- [TrustZone for Cortex-M Documentation](https://developer.arm.com/documentation/100690/latest/)
  
## Software Used
- [MPLAB® X IDE v6.30](https://www.microchip.com/en-us/tools-resources/develop/mplab-x-ide?utm_source=GitHub&utm_medium=TextLink&utm_campaign=MCU8_PIC32CM-SG00&utm_content=pic32cmsg-curiosity-pro-hsmlite-aes-mplabx-harmony-github&utm_bu=MCU08)
- [MPLAB® XC32 v5.00](https://www.microchip.com/en-us/tools-resources/develop/mplab-xc-compilers/xc32?utm_source=GitHub&utm_medium=TextLink&utm_campaign=MCU8_PIC32CM-SG00&utm_content=pic32cmsg-curiosity-pro-hsmlite-aes-mplabx-harmony-github&utm_bu=MCU08)
- [MCC® Harmony v3](https://www.microchip.com/en-us/tools-resources/configure/mplab-harmony?utm_source=GitHub&utm_medium=TextLink&utm_campaign=MCU8_PIC32CM-SG00&utm_content=pic32cmsg-curiosity-pro-hsmlite-aes-mplabx-harmony-github&utm_bu=MCU08)
- [MPLAB® Data Visualizer](https://www.microchip.com/en-us/tools-resources/debug/mplab-data-visualizer?utm_source=GitHub&utm_medium=TextLink&utm_campaign=MCU8_PIC32CM-SG00&utm_content=pic32cmsg-curiosity-pro-hsmlite-aes-mplabx-harmony-github&utm_bu=MCU08)


## Hardware Used
- [PIC32CM SG Curiosity Pro Development Kit](https://www.microchip.com/en-us/development-tool/ev53v42a?utm_source=GitHub&utm_medium=TextLink&utm_campaign=MCU8_PIC32CM-SG00&utm_content=pic32cmsg-curiosity-pro-hsmlite-aes-mplabx-harmony-github&utm_bu=MCU08)  
![PIC32CM SG Curiosity Pro Development Kit](images/pic32cmsg-cpro.png)

## Operation
### What Is Symmetric Key Encryption?
Encryption is the process of converting readable information (plaintext) into an unreadable, scrambled format (ciphertext) using mathematical functions and algorithms. These functions utilize a random, alphanumeric string of predefined length as an input to obscure the plaintext called the key. When the same key is used to encrypt and decrypt data, it is called a _symmetric_ encryption. Otherwise, when different but related keys are used to encrypt and decrypt, the operation is an _asymmetric_ encryption.  

**Figure 1.** Symmetric vs. Asymmetric Encryption  
![figure1](images/fig1.png)

### What Is the HSM-Lite?
The Hardware Security Module Lite (HSM-Lite) peripheral integrates high-performance cryptographic accelerators, a True Random Number Generator (TRNG), and scatter-gather DMA into a single module. The AHB Host port is used for high bandwidth access to system memory for encryption, hashing, and public key operations.

In devices with TrustZone, the HSM-Lite is typically configured to be a secure peripheral, restricting access for the HSM-Lite registers to the secure world only. Secure world firmware provides cryptographic services to the non-secure world using an API. The HSM-Lite has the capability to act as a non-secure Host for these operations.

### What Is AES-GCM?
The Advanced Encryption Standard in Galois/Counter Mode (AES-GCM) is a popular, high-performance authenticated encryption algorithm available on the HSM-Lite. It combines encryption with authentication to provide both confidentiality and integrity. GCM, in particular, is specially suited for symmetric key cryptographic operations as it is easily implemented for most use cases. The process uses a symmetric key and an initialization vector (IV) to encrypt plaintext data while simultaneously generating an authentication tag. During decryption, the ciphertext is decrypted using the same key and IV, and the authentication tag is verified to ensure the data has not been tampered with.

### Single-Step vs. Multi-Step Encryption
This example project demonstrates two approaches to encrypting — single-step and multi-step. Single-step encryption is the most common approach to encryption, where all the plaintext is encrypted at once using a single algorithm and the key. On the other hand, the multi-step encryption approach involves the use of several functions one after the other instead of calling a single one that executes the complete flow. Single-step encryption is efficient and fast but once the key is compromised or the algorithm is cracked, all the data is immediately exposed. Multi-step encryption is more secure and provides better performance, but it requires more time and resources to encrypt and decrypt data. 

### What Is Arm® TrustZone?
TrustZone is a security feature available to some Arm Cortex-M products that enables users to protect not just sensitive data but also the code running inside the device. Critical security firmware, assets, and information can be isolated from the rest of the application. TrustZone enables the division of an application into a Secure zone and Non-Secure zone, with a secure gateway serving as an interface between the two zones. In this application, the code to run the HSM-lite accelerators is in the Secure Zone, with the rest of the application in the Non-Secure zone, as shown in Figure 3.

 **Figure 2.** TrustZone® Setup  
![figure2](images/trustzone.png)

### Demo Overview
- **Demo 1: Single-Step Encryption and Decryption (AES-GCM)**
  - **Step 1:** Encrypts plaintext in a single operation, generating ciphertext and an authentication tag
  - **Step 2:** Decrypts the ciphertext in a single operation and verifies that it matches the original plaintext

**Figure 3.** Single-Step Encryption Demo  
  ![Demo 1 - AES Accelerator](images/demo_1.png)

- **Demo 2: Multi-Step Encryption and Decryption (AES-GCM)**
  - **Step 1:** Encrypts plaintext in multiple steps (chunked processing), generating ciphertext and an authentication tag
  - **Step 2:** Decrypts the ciphertext in multiple steps and verifies it matches the original plaintext

**Figure 4.** Multi-step Encryption Demo  
  ![Demo 2 - AES Accelerator](images/demo_2.png)

> **Note:** The AES 256-bit key and IV are sourced from NIST test vector data and used throughout the demo. The focus is on showcasing single-step versus multi-step processing modes of the AES-GCM operations.

## Opening Projects in MPLAB® X IDE
1. Clone or download this project from GitHub® to the local machine.
2. If downloaded as a `.zip` file, extract the files to a location preferably as close as possible to the root directory (e.g., C:/) before going to the next step.
3. In MPLAB X IDE, go to _File>Open Project_. Navigate to the location where the project was extracted and select the `aes.X` project under the `hsmlite-driver-aes-demo` folder. Click the **Open Project** button to open the project.
    
**Figure 5.** Opening the Project in MPLAB® X IDE  
![figure5](images/fig5.png)

## Running the Example Project in MPLAB® X IDE
1. Connect the Debug USB port of the PIC32CM SG00 Curiosity Pro evaluation kit to the PC using the Micro-USB to USB 2.0 cable.
2. Under the Projects window, right-click the `aes` project name. 
3. In the menu, select Make and Program Device.
4. Under the **Output** tab, wait for the programming to complete.
5. To view the output, launch the MPLAB Data Visualizer by clicking the icon on the toolbar.
6. In MPLAB Data Visualizer, find the Serial COM port for the PICkit™ 4 on board of the PIC32CM SG Curiosity Pro kit. Click the **Display as text in the terminal** button to view the terminal output. 
   
**Figure 6.** Location of Display as Text Button  
![Display as text button](images/DisplayTerminal.png)

7. Press the **RESET** button on the PIC32CM SG00 Curiosity Pro board and the output will be visible in the MPLAB Data Visualizer terminal. 

**Figure 7.** Demo Output  
![output](images/output.png)

## Importing and Running the Project in Visual Studio Code® (VS Code®)
1. In VS Code, go to *File>Open Folder*. Navigate to the location where the project was extracted and open the `hsmlite-driver-aes-demo` folder. Click the **Select Folder** button to open the project. The MPLAB Extension will automatically detect it as an MPLAB project. A pop-up window will appear to ask if you want to import the project. Click **Yes** to import the project.  
>**Note:** VS Code will try to open the other folders in the workspace. It is safe to ignore these prompts.
2. Build the project by pressing CTRL + Shift + P and typing `MPLAB CMake: Clean and Build` in the VS Code Command Palette. Select the default configuration for `aes.X`.
3. Run the project by pressing CTRL + Shift + P and typing `MPLAB: Program Device` in the VS Code Command Palette. Select the default configuration for `aes.X`.
4. Verify that the programming has completed.

**Figure 8.** Program Complete  
![Program Complete](images/ProgramRunning.png)

5. To view the output, launch MPLAB Data Visualizer by pressing CTRL + Shift + P and typing `MPLAB: Data Visualizer` in the VS Code Command Palette.
6. In MPLAB Data Visualizer, find the Serial COM port for the PICkit™ 4 on board of the PIC32CM SG Curiosity Pro kit. Click the **Display as text in the terminal** button to view the terminal output. 
7. Press the **RESET** button on the PIC32CM SG Curiosity Pro board and the output will be visible in the MPLAB Data Visualizer terminal. 

**Figure 9.** Demo Output on VS Code®  
![output](images/outputvscode.png)

## Conclusion
AES-GCM encryption and decryption is a practical, foundational application for secure embedded cryptography. This project utilizes the HSM-Lite peripheral of the PIC32CM SG00 family to perform single-step and multi-step symmetric key operations. It highlights secure processing with Arm® TrustZone® and offers clear instructions for running the demo in MPLAB X IDE and VS Code. 

## Related Projects
For more ways to use the HSM Lite, check out the other example projects:
- [Single- and Multi-step Digest Computation using the HSM-Lite Hash Accelerator](https://github.com/microchip-pic-avr-examples/pic32cmsg-curiosity-pro-hsmlite-hash-mplabx-harmony.git) 
- [Digital Signature Generation and Verification using the HSM-Lite PKE Accelerator](https://github.com/microchip-pic-avr-examples/pic32cmsg-curiosity-pro-hsmlite-pke-mplabx-harmony.git)
- [Random Key Generation using the HSM-Lite's True Random Number Generator (TRNG)](https://github.com/microchip-pic-avr-examples/pic32cmsg-curiosity-pro-hsmlite-trng-mplabx-harmony.git)
- [Secure Message Transmission using HSM-Lite](https://github.com/microchip-pic-avr-examples/pic32cmsg-curiosity-pro-hsmlite-securemsg-mplabx-harmony.git)

For other security peripherals, check out the Physically Unclonable Function (PUF) peripheral examples:
- [Using the Physically Unclonable Function (PUF) Peripheral for Cryptography Operations](https://github.com/microchip-pic-avr-examples/pic32cmsg-curiosity-pro-puf-demo-mplabx-harmony.git)