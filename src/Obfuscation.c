// Obfuscation.c
#include <Windows.h>
#include <stdio.h>
#include "Common.h"

/*-----------------------------------------------------------------------
  # GenerateUuidString
  - Converts a 16-byte block into a standard UUID string format.
  - Handles little-endian byte ordering for the first 8 bytes.
  - Caller is responsible for freeing the returned buffer.
-----------------------------------------------------------------------*/
char* GenerateUuidString(unsigned char* ucPtr) {

	char* Buffer = (char*)malloc(40);
	if (!Buffer) return NULL;

	sprintf_s(Buffer, 40, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		ucPtr[3], ucPtr[2], ucPtr[1], ucPtr[0],
		ucPtr[5], ucPtr[4],
		ucPtr[7], ucPtr[6],
		ucPtr[8], ucPtr[9],
		ucPtr[10], ucPtr[11], ucPtr[12],
		ucPtr[13], ucPtr[14], ucPtr[15]);

	return (char*)Buffer;
}

/*-----------------------------------------------------------------------
  # GenerateUuidOutput
  - Encodes the payload into a C-style UUID string array.
  - Auto-pads the payload to 16-byte alignment if necessary.
  - Outputs the result to console for copy-pasting into loaders.
-----------------------------------------------------------------------*/
BOOL GenerateUuidOutput(unsigned char* ucBuffer, SIZE_T sBufferSize) {

	if (!ucBuffer || !sBufferSize)
		return FALSE;

	PBYTE						PaddedBuffer		= ucBuffer;
	SIZE_T						PaddedSize			= sBufferSize;
	BOOL						IsPadded			= FALSE;

	// Pad the payload in the case it is not a multiple of 16
	if (sBufferSize % 16 != 0) {
		
		if (!PadBuffer(ucBuffer, sBufferSize, &PaddedBuffer, &PaddedSize))
			return FALSE;

		IsPadded = TRUE;
	}

	ucBuffer		= PaddedBuffer;
	sBufferSize		= PaddedSize;

	printf("char* UuidArray[%d] = { \n\t", (int)(sBufferSize / 16));

	int   Counter	= { 0 };
	char* UUID		= { 0 };

	for (SIZE_T i = 0; i < sBufferSize; i += 16) {

		Counter++;

		// Passing the address of the current 16-byte block
		UUID = GenerateUuidString(&ucBuffer[i]);
		if (!UUID) return FALSE;

		if (i == sBufferSize - 16) {
			printf("\"%s\"", UUID);
		} 
		
		else {
			printf("\"%s\", ", UUID);
		}

		free(UUID);

		if (Counter % 3 == 0) {
			printf("\n\t");
		}
	}

	if (IsPadded)
		DELETE_PTR(PaddedBuffer);

	printf("\n};\n\n");
	
	return TRUE;
}

/*-----------------------------------------------------------------------
  # GenerateIpv6Address
  - Converts a 16-byte block into a valid IPv6 address string.
-----------------------------------------------------------------------*/
char* GenerateIpv6Address(unsigned char* ucPtr) {

	char* Buffer = (char*)malloc(64);
	if (!Buffer) return NULL;

	sprintf_s(Buffer, 64, "%02X%02X:%02X%02X:%02X%02X:%02X%02X:%02X%02X:%02X%02X:%02X%02X:%02X%02X",
		ucPtr[0], ucPtr[1], ucPtr[2], ucPtr[3],
		ucPtr[4], ucPtr[5], ucPtr[6], ucPtr[7],
		ucPtr[8], ucPtr[9], ucPtr[10], ucPtr[11],
		ucPtr[12], ucPtr[13], ucPtr[14], ucPtr[15]);

	return (char*)Buffer;
}

/*-----------------------------------------------------------------------
  # GenerateIpv6Output
  - Encodes the payload into a C-style IPv6 string array.
  - Auto-pads the payload to 16-byte alignment if necessary.
  - Outputs the result to console for copy-pasting into loaders.
-----------------------------------------------------------------------*/
BOOL GenerateIpv6Output(unsigned char* ucBuffer, SIZE_T sBufferSize) {

	if (!ucBuffer || !sBufferSize)
		return FALSE;
		
	PBYTE								PaddedBuffer			= ucBuffer;
	SIZE_T								PaddedSize				= sBufferSize;
	BOOL								IsPadded				= FALSE;

	// Pad the payload in the case it is not a multiple of 16
	if (sBufferSize % 16 != 0) {

		if (!PadBuffer(ucBuffer, sBufferSize, &PaddedBuffer, &PaddedSize))
			return FALSE;

		IsPadded = TRUE;
	}

	ucBuffer		= PaddedBuffer;
	sBufferSize		= PaddedSize;

	printf("char* Ipv6Array[%d] = { \n\t", (int)(sBufferSize / 16));

	int		Counter		= { 0 };
	char*	IPV6		= { 0 };
	
	for (SIZE_T i = 0; i < sBufferSize; i += 16) {

		Counter++;

		IPV6 = GenerateIpv6Address(&ucBuffer[i]);
		if (!IPV6) return FALSE;

		if (i == sBufferSize - 16) {
			printf("\"%s\"", IPV6);
		} 
		
		else {
			printf("\"%s\", ", IPV6);
		}

		free(IPV6);
		
		if (Counter % 3 == 0) {
			printf("\n\t");
		}
	}

	if (IsPadded)
		DELETE_PTR(PaddedBuffer);

	printf("\n};\n\n");

	return TRUE;
}