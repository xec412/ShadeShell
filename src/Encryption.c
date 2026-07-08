// Encryption.c
#include <Windows.h>
#include <stdio.h>
#include "Salsa20.h"
#include "Common.h"
#include "ChaCha.h"
#include "aes.h"

/*-----------------------------------------------------------------------
  # XorEncrypt
  - Multi-byte XOR cipher with key wrap-around logic.
  - Loops the key over the payload using a sliding index.
-----------------------------------------------------------------------*/
VOID XorEncrypt(IN PBYTE pData, IN SIZE_T sSize, IN PBYTE pKey, IN SIZE_T sKeySize) {

	for (SIZE_T i = 0, j = 0; i < sSize; i++, j++) {

		if (j >= sKeySize) {
			j = 0;
		}

		pData[i] = pData[i] ^ pKey[j];
	}
}

/*-----------------------------------------------------------------------
  # AesEncrypt
  - AES-256-CBC encryption wrapper using the tiny-aes-c library.
  - Requires payload size to be a multiple of 16 bytes.
-----------------------------------------------------------------------*/
BOOL AesEncrypt(IN PBYTE pData, IN SIZE_T sSize, IN PBYTE pKey, IN PBYTE pIv, OUT PBYTE* PaddedBuffer, OUT SIZE_T* PaddedSize) {
	
	if (!pData || !pKey || !pIv || !sSize)
		return FALSE;

	struct AES_ctx ctx;

	PBYTE					Buffer			= pData;
	SIZE_T					BufferSize		= sSize;

	// Pad the payload in the case it is not a multiple of 16
	if (BufferSize % 16 != 0) {
		
		if (!PadBuffer(pData, sSize, PaddedBuffer, PaddedSize)) {
			return FALSE;
		}

		Buffer			= *PaddedBuffer;
		BufferSize		= *PaddedSize;
	}

	else {
		*PaddedBuffer	= pData;
		*PaddedSize		= sSize;
	}

	AES_init_ctx_iv(&ctx, pKey, pIv);

	AES_CBC_encrypt_buffer(&ctx, Buffer, BufferSize);

	return TRUE;
}

/*-----------------------------------------------------------------------
  # ChaCha20Encrypt
  - Stream cipher encryption using the ChaCha20 algorithm.
  - Operates on a 32-byte key and 12-byte IV per RFC 8439.
-----------------------------------------------------------------------*/
BOOL ChaCha20Encrypt(IN PBYTE pData, IN SIZE_T sSize, IN PBYTE pKey, IN PBYTE pIv) {

	if (!pData || !sSize || !pKey || !pIv)
		return FALSE;

	return chacha_memory(
		pKey, KEY_LENGTH,
		20,
		pIv, CHACHA20_IV_LENGTH,
		1,
		pData,
		(unsigned long)sSize,
		pData
	) == CRYPT_OK;
}

/*-----------------------------------------------------------------------
  # Salsa20Encrypt
  - Stream cipher encryption using the Salsa20 algorithm.
  - Requires a 32-byte key and 8-byte nonce.
-----------------------------------------------------------------------*/
BOOL Salsa20Encrypt(IN PBYTE pData, IN SIZE_T sSize, IN PBYTE pKey, IN PBYTE pNonce) {

	if (!pData || !sSize || !pKey || !pNonce)
		return FALSE;

	salsa20_ctx ctx;

	salsa20_init(&ctx, pKey, pNonce);

	salsa20_crypt(&ctx, pData, sSize);

	return TRUE;
}