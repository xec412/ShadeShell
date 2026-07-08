// Common.c
#include <Windows.h>
#include <stdio.h>
#include <bcrypt.h>
#include "Common.h"
#include <ntstatus.h>

#pragma comment(lib, "bcrypt.lib")

/*-----------------------------------------------------------------------
  # MapFileFromDisk Function
  - Opens a file from disk and maps it into the process address space.
  - Uses CreateFileMappingA / MapViewOfFile instead of ReadFile.
-----------------------------------------------------------------------*/
BOOL MapFileFromDisk(IN PCWSTR cFileName, OUT PBYTE* ppMappedBuffer, OUT PDWORD pdwMappedSize) {

	HANDLE						FileHandle				= { 0 },
								FileMappingObject		= { 0 };
	PBYTE						MappedBuffer			= { 0 };
	DWORD						FileSize				= { 0 };
	
	// Open the provided file
	if ((FileHandle = CreateFileW(cFileName, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)) == INVALID_HANDLE_VALUE) {
		PRINT_WN_ERR(TEXT("CreateFileW"));
		goto Leave;
	}

	// Get its size
	if ((FileSize = GetFileSize(FileHandle, NULL)) == INVALID_FILE_SIZE) {
		PRINT_WN_ERR(TEXT("GetFileSize"));
		goto Leave;
	}

	// Create a mapping object of the file
	if ((FileMappingObject = CreateFileMappingW(FileHandle, NULL, PAGE_READONLY, 0, 0, NULL)) == NULL) {
		PRINT_WN_ERR(TEXT("CreateFileMappingW"));
		goto Leave;
	}

	// Map the provided file into the local process
	if ((MappedBuffer = MapViewOfFile(FileMappingObject, FILE_MAP_READ, 0, 0, FileSize)) == NULL) {
		PRINT_WN_ERR(TEXT("MapViewOfFile"));
		goto Leave;
	}

	*ppMappedBuffer			= MappedBuffer;
	*pdwMappedSize			= FileSize;

Leave:
	DELETE_HANDLE(FileHandle);
	if (FileMappingObject) {
		DELETE_HANDLE(FileMappingObject);
	}
	return (*ppMappedBuffer && *pdwMappedSize) ? TRUE : FALSE;
}

/*-----------------------------------------------------------------------
  # MapFileToDisk
  - Creates a new file on disk and maps the processed payload into it.
  - Uses CreateFileMappingA / MapViewOfFile instead of WriteFile.
  - Overwrites the file if it already exists.
-----------------------------------------------------------------------*/
BOOL MapFileToDisk(IN PCWSTR cFileName, IN PBYTE pMappedBuffer, IN DWORD dwFileSize) {

	HANDLE						FileHandle				= { 0 },
								FileMappingObject		= { 0 };
	PBYTE						MappedBuffer			= { 0 };

	if ((FileHandle = CreateFileW(cFileName, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL)) == INVALID_HANDLE_VALUE) {
		PRINT_WN_ERR(TEXT("CreateFileW"));
		goto Leave;
	}

	if ((FileMappingObject = CreateFileMappingW(FileHandle, NULL, PAGE_READWRITE, 0, dwFileSize, NULL)) == NULL) {
		PRINT_WN_ERR(TEXT("CreateFileMappingW"));
		goto Leave;
	}

	if ((MappedBuffer = MapViewOfFile(FileMappingObject, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, dwFileSize)) == NULL) {
		PRINT_WN_ERR(TEXT("MapViewOfFile"));
		goto Leave;
	}

	memcpy(MappedBuffer, pMappedBuffer, dwFileSize);

	FlushViewOfFile(MappedBuffer, dwFileSize);

Leave:
	DELETE_HANDLE(FileHandle);
	if (FileMappingObject) {
		DELETE_HANDLE(FileMappingObject);
	}
	return (MappedBuffer != NULL) ? TRUE : FALSE;
}

/*-----------------------------------------------------------------------
  # PadBuffer Function
  - Ensures the payload is aligned to a 16-byte boundary.
  - Required for block-based algorithms like AES, UUID, and IPv6.
  - Allocates a new heap buffer for the padded payload.
-----------------------------------------------------------------------*/
BOOL PadBuffer(IN PBYTE InputBuffer, IN SIZE_T InputBufferSize, OUT PBYTE* OutputPaddedBuffer, OUT SIZE_T* OutputPaddedSize) {

	PBYTE							PaddedBuffer				= { 0 };
	SIZE_T							PaddedSize					= { 0 };

	PaddedSize		= InputBufferSize + 16 - (InputBufferSize % 16);
	PaddedBuffer	= (PBYTE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, PaddedSize);
	if (!PaddedBuffer) return FALSE;

	memcpy(PaddedBuffer, InputBuffer, InputBufferSize);

	*OutputPaddedBuffer		= PaddedBuffer;
	*OutputPaddedSize		= PaddedSize;

	return TRUE;
}

/*-----------------------------------------------------------------------
  # PrintHexData
  - Formats and prints raw bytes as a C-style unsigned char array.
  - Inserts a newline every 16 bytes for readability.
-----------------------------------------------------------------------*/
VOID PrintHexData(IN PCWSTR cName, IN PBYTE pData, IN SIZE_T sSize) {

	printf("unsigned char %ws[] = { \n", cName);

	for (SIZE_T i = 0; i < sSize; i++) {

		if (i % 16 == 0)
			printf("\n\t");

		if (i < sSize - 1) {
			printf("0x%0.2X, ", pData[i]);
		}

		else {
			printf("0x%0.2X ", pData[i]);
		}
	}

	printf("\n};\n\n\n");
}

/*-----------------------------------------------------------------------
  # GenerateSecureRandomBytes
  - Generates cryptographically secure random bytes via BCryptGenRandom.
  - Used for generating Keys, IVs and Nonces.
-----------------------------------------------------------------------*/
BOOL GenerateSecureRandomBytes(IN PBYTE pByte, IN SIZE_T sSize) {

	NTSTATUS				Status		= { 0 };

	Status = BCryptGenRandom(
		NULL,
		pByte,
		(ULONG)sSize,
		BCRYPT_USE_SYSTEM_PREFERRED_RNG
	);

	if (Status != STATUS_SUCCESS) {
		printf("[-] BCryptGenRandom Failed With Error -> [%lx] \n", Status);
		return FALSE;
	}

	return TRUE;
}

/*-----------------------------------------------------------------------
  # CalculateEntropy
  - Calculates the Shannon Entropy of the given buffer.
  - Returns a value between 0.0 (uniform) and 8.0 (fully random).
-----------------------------------------------------------------------*/
DOUBLE CalculateEntropy(PBYTE pPayload, SIZE_T sPayloadSize) {

	DOUBLE dEntropy = 0.0;
	DOUBLE dProbability = 0.0;
	DOUBLE dCounts[256] = { 0 };

	for (SIZE_T i = 0; i < sPayloadSize; i++) {
		dCounts[pPayload[i]]++;
	}

	for (int i = 0; i < 256; i++) {
		if (dCounts[i] > 0) {
			dProbability = (double)dCounts[i] / sPayloadSize;
			dEntropy -= dProbability * (log(dProbability) / log(2));
		}
	}

	return dEntropy;
}

/*-----------------------------------------------------------------------
  # PrintEntropy
  - Prints a visual entropy analysis report with a progress bar.
  - Warns the user if entropy level may trigger EDR detections.
-----------------------------------------------------------------------*/
VOID PrintEntropy(PBYTE pPayload, SIZE_T sPayloadSize) {

	if (pPayload == NULL || sPayloadSize == 0) return;

	double dEntropy = CalculateEntropy(pPayload, sPayloadSize);
	char* szStatus = "";
	char* szLevel = "";

	if (dEntropy < 5.0) {
		szLevel = "LOW";
		szStatus = "Payload entropy looks normal";
	}

	else if (dEntropy >= 5.0 && dEntropy < 6.8) {
		szLevel = "MEDIUM";
		szStatus = "Payload might be obfuscated or lightly encrypted";
	}

	else {
		szLevel = "HIGH";
		szStatus = "Payload is likely encrypted or compressed (Suspicious)";
	}

	printf("\n  +-----------------------------------------------+\n");
	printf("  |          SHANNON ENTROPY  ANALYSIS              |\n");
	printf("  +-----------------------------------------------+\n");
	printf("  |  Rate   : %.4f    ", dEntropy);

	printf("[");
	int iProgress = (int)(dEntropy * 2.5);
	for (int i = 0; i < 20; i++) {
		if (i < iProgress) printf("#");
		else printf("-");
	}
	printf("] |\n");

	printf("  |  Level  : %-37s |\n", szLevel);
	printf("  |  Status : %-37s |\n", szStatus);
	printf("  +-----------------------------------------------+\n\n");
}