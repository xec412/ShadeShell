// Common.h
#pragma once

#ifndef COMMON_H
#define COMMON_H

#include <Windows.h>
#include <stdio.h>

/*---------------------------------------------
# Error Handling Macros
-----------------------------------------------*/
#define PRINT_WN_ERR(ApiName)				printf("[-] %ws Failed With Error -> [%d] \n", ApiName, GetLastError())

#define DELETE_HANDLE(H)						\
	if (H && H != INVALID_HANDLE_VALUE) {		\
		CloseHandle(H);							\
		H = NULL;								\
}

#define DELETE_PTR(PTR)							\
	if (PTR != NULL) {							\
		HeapFree(GetProcessHeap(), 0, PTR);		\
		PTR = NULL;								\
}

/*---------------------------------------------
# Key & Encoding Related Values
-----------------------------------------------*/
#define		KEY_LENGTH				32
#define		AES_IV_LENGTH			16
#define		CHACHA20_IV_LENGTH		12
#define		SALSA20_NONCE_LENGTH	8


#define		BASE_N					5  // Base value for both encoding and decoding
#define     CALC_ENC_SIZE(number)  ((number + 4) / BASE_N * 8)
#define     ROUND_UP(number) ((number % 5 == 0) ? (number) : (((number) / 5) + 1) * 5)

/*---------------------------------------------
# CLI Table
-----------------------------------------------*/
typedef struct _CLI_ARGUMENTS {

	PCWSTR FileInput;							/* Input file */
	PCWSTR FileOutput;							/* Output file if write mode is selected */
	PCWSTR FileMode;							/* Read or write */
	
	/* Encryption | Obfuscation | Encoding */
	PCWSTR EncryptionAlgorithm;					/* Can be (xor, aes, chacha20, salsa20) */
	PCWSTR ObfuscationAlgorithm;				/* Can be (ipv6, uuid) */
	PCWSTR EncodingAlgorithm;					/* Currently, only BaseN supported */
	
	/* Decryption | Deobfuscation | Decoding */
	PCWSTR DecryptionAlgorithm;
	PCWSTR DeobfuscationAlgorithm;
	PCWSTR DecodingAlgorithm;

	BOOL OpSelected;
	BOOL IsDecryptMode;
	BOOL IsDeobfuscateMode;
	BOOL IsDecodeMode;
} CLI_ARGUMENTS, *PCLI_ARGUMENTS;

/*---------------------------------------------
# Function Prototypes
-----------------------------------------------*/

/* From Common.c */
BOOL MapFileFromDisk(IN PCWSTR cFileName, OUT PBYTE* ppMappedBuffer, OUT PDWORD pdwMappedSize);
BOOL MapFileToDisk(IN PCWSTR cFileName, IN PBYTE pMappedBuffer, IN DWORD dwFileSize);
BOOL PadBuffer(IN PBYTE InputBuffer, IN SIZE_T InputBufferSize, OUT PBYTE* OutputPaddedBuffer, OUT SIZE_T* OutputPaddedSize);
VOID PrintHexData(IN PCWSTR cName, IN PBYTE pData, IN SIZE_T sSize);
BOOL GenerateSecureRandomBytes(IN PBYTE pByte, IN SIZE_T sSize);
VOID PrintEntropy(PBYTE pPayload, SIZE_T sPayloadSize);

/* From Encryption.c */
VOID XorEncrypt(IN PBYTE pData, IN SIZE_T sSize, IN PBYTE pKey, IN SIZE_T sKeySize);
BOOL AesEncrypt(IN PBYTE pData, IN SIZE_T sSize, IN PBYTE pKey, IN PBYTE pIv, OUT PBYTE* PaddedBuffer, OUT SIZE_T* PaddedSize);
BOOL ChaCha20Encrypt(IN PBYTE pData, IN SIZE_T sSize, IN PBYTE pKey, IN PBYTE pIv);
BOOL Salsa20Encrypt(IN PBYTE pData, IN SIZE_T sSize, IN PBYTE pKey, IN PBYTE pNonce);

/* From Obfuscation.c */
BOOL GenerateUuidOutput(unsigned char* ucBuffer, SIZE_T sBufferSize);
BOOL GenerateIpv6Output(unsigned char* ucBuffer, SIZE_T sBufferSize);

/* From Encoding.c */
VOID BaseNEncode(IN PBYTE InputBuffer, IN SIZE_T InputBufferSize, OUT PBYTE* ppOutputBuffer, OUT PSIZE_T psOutputSize, IN BOOL bEncode);

/* From CLI.c */
VOID PrintBanner();
VOID PrintUsage(IN PCWSTR cProcessName);
BOOL ParseCmdLineArgs(int argc, wchar_t* argv[], OUT PCLI_ARGUMENTS pCliArguments);

/* From Templates.c */
VOID GenerateXorDecryptTemplate();
VOID GenerateAesDecryptTemplate();
VOID GenerateChaCha20DecryptTemplate();
VOID GenerateSalsa20DecryptTemplate();
VOID GenerateBaseNDecodeTemplate();
VOID GenerateUuidDeobfuscateTemplate();
VOID GenerateIpv6DeobfuscateTemplate();

#endif // COMMON_H
