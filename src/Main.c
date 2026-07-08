// Main.c
#include <Windows.h>
#include "Common.h"

#define WIN32_LEAN_AND_MEAN
#define STR L"_DJB2"

/*---------------------------------------------
# Main Function
-----------------------------------------------*/
int wmain(int argc, wchar_t* argv[]) {

    // ========================================================================
    // [1] INITIALIZATION & CMD LINE PARSING
    // ========================================================================

    CLI_ARGUMENTS   CliArguments = { 0 };
    PBYTE           FileBuffer = { 0 };
    DWORD           FileSize = { 0 };
    SIZE_T          BufferSize = { 0 };   // Scope burada olmali — asagida her iki path da kullanir

    if (!ParseCmdLineArgs(argc, argv, &CliArguments)) {
        return -1;
    }

    PrintBanner();

    // ========================================================================
    // [2] PAYLOAD LOADING
    //     Decrypt / Deobfuscate / Decode modlarinda dosya gerekmez,
    //     bu yuzden FileInput NULL kontroluyle atliyoruz.
    // ========================================================================
    if (CliArguments.FileInput) {

        wprintf(L"[*] Mapping the payload file from disk -> %ws \n", CliArguments.FileInput);

        if (!MapFileFromDisk(CliArguments.FileInput, &FileBuffer, &FileSize)) {
            return -2;
        }

        wprintf(L"[i] Payload size -> [%d] Bytes \n\n", FileSize);

        BufferSize = (SIZE_T)FileSize;

        PBYTE HeapBuffer = (PBYTE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, BufferSize);
        if (!HeapBuffer) {
            PRINT_WN_ERR(TEXT("HeapAlloc"));
            return -3;
        }

        memcpy(HeapBuffer, FileBuffer, BufferSize);
        UnmapViewOfFile(FileBuffer);
        FileBuffer = HeapBuffer;
    }

    // ========================================================================
    // [3] ENCRYPTION PART (XOR, AES, CHACHA20, SALSA20)
    // ========================================================================
    if (CliArguments.EncryptionAlgorithm) {
        wprintf(L"[*] Encrypting payload with -> %ws \n\n", CliArguments.EncryptionAlgorithm);

        /* XOR */
        if (_wcsicmp(CliArguments.EncryptionAlgorithm, L"xor") == 0) {

            BYTE XorKey[KEY_LENGTH];
            GenerateSecureRandomBytes(XorKey, sizeof(XorKey));
            XorEncrypt(FileBuffer, BufferSize, XorKey, sizeof(XorKey));

            if (_wcsicmp(CliArguments.FileMode, L"write") != 0 && !CliArguments.ObfuscationAlgorithm && !CliArguments.EncodingAlgorithm) {
                PrintHexData(L"CipherText", FileBuffer, BufferSize);
            }

            PrintHexData(L"XorKey", XorKey, KEY_LENGTH);
        }

        /* CHACHA20 */
        else if (_wcsicmp(CliArguments.EncryptionAlgorithm, L"chacha20") == 0) {

            BYTE ChaCha20Key[KEY_LENGTH];
            BYTE ChaCha20Iv[CHACHA20_IV_LENGTH];

            GenerateSecureRandomBytes(ChaCha20Key, KEY_LENGTH);
            GenerateSecureRandomBytes(ChaCha20Iv, CHACHA20_IV_LENGTH);
            ChaCha20Encrypt(FileBuffer, BufferSize, ChaCha20Key, ChaCha20Iv);

            if (_wcsicmp(CliArguments.FileMode, L"write") != 0 && !CliArguments.ObfuscationAlgorithm && !CliArguments.EncodingAlgorithm) {
                PrintHexData(L"CipherText", FileBuffer, BufferSize);
            }

            PrintHexData(L"ChaCha20Key", ChaCha20Key, KEY_LENGTH);
            PrintHexData(L"ChaCha20Iv", ChaCha20Iv, CHACHA20_IV_LENGTH);
        }

        /* SALSA20 */
        else if (_wcsicmp(CliArguments.EncryptionAlgorithm, L"salsa20") == 0) {

            BYTE Salsa20Key[KEY_LENGTH];
            BYTE Salsa20Nonce[SALSA20_NONCE_LENGTH];

            GenerateSecureRandomBytes(Salsa20Key, KEY_LENGTH);
            GenerateSecureRandomBytes(Salsa20Nonce, SALSA20_NONCE_LENGTH);
            Salsa20Encrypt(FileBuffer, BufferSize, Salsa20Key, Salsa20Nonce);

            if (_wcsicmp(CliArguments.FileMode, L"write") != 0 && !CliArguments.ObfuscationAlgorithm && !CliArguments.EncodingAlgorithm) {
                PrintHexData(L"CipherText", FileBuffer, BufferSize);
            }

            PrintHexData(L"Salsa20Key", Salsa20Key, KEY_LENGTH);
            PrintHexData(L"Salsa20Nonce", Salsa20Nonce, SALSA20_NONCE_LENGTH);
        }

        /* AES */
        else if (_wcsicmp(CliArguments.EncryptionAlgorithm, L"aes") == 0) {

            PBYTE   PaddedBuffer = { 0 };
            SIZE_T  PaddedSize = { 0 };
            BYTE    AesKey[KEY_LENGTH];
            BYTE    AesIv[AES_IV_LENGTH];

            GenerateSecureRandomBytes(AesKey, KEY_LENGTH);
            GenerateSecureRandomBytes(AesIv, AES_IV_LENGTH);
            AesEncrypt(FileBuffer, BufferSize, AesKey, AesIv, &PaddedBuffer, &PaddedSize);

            FileBuffer = PaddedBuffer;
            BufferSize = PaddedSize;

            if (_wcsicmp(CliArguments.FileMode, L"write") != 0 && !CliArguments.ObfuscationAlgorithm && !CliArguments.EncodingAlgorithm) {
                PrintHexData(L"CipherText", FileBuffer, BufferSize);
            }

            PrintHexData(L"AesKey", AesKey, KEY_LENGTH);
            PrintHexData(L"AesIv", AesIv, AES_IV_LENGTH);
        }
    }

    // ========================================================================
    // [4] OBFUSCATION PART (UUID, IPV6)
    // ========================================================================
    if (CliArguments.ObfuscationAlgorithm) {
        wprintf(L"[*] Obfuscating the payload file with -> %ws \n", CliArguments.ObfuscationAlgorithm);

        if (_wcsicmp(CliArguments.ObfuscationAlgorithm, L"uuid") == 0) {
            GenerateUuidOutput(FileBuffer, BufferSize);
        } else if (_wcsicmp(CliArguments.ObfuscationAlgorithm, L"ipv6") == 0) {
            GenerateIpv6Output(FileBuffer, BufferSize);
        }
    }

    // ========================================================================
    // [5] ENCODING PART (BASEN)
    // ========================================================================
    if (CliArguments.EncodingAlgorithm) {
        wprintf(L"[*] Encoding the payload file with -> %ws \n", CliArguments.EncodingAlgorithm);

        if (_wcsicmp(CliArguments.EncodingAlgorithm, L"baseN") == 0) {

            PBYTE   EncodedBuffer = { 0 };
            SIZE_T  EncodedSize = { 0 };

            BaseNEncode(FileBuffer, BufferSize, &EncodedBuffer, &EncodedSize, TRUE);

            if (_wcsicmp(CliArguments.FileMode, L"write") != 0) {
                PrintHexData(L"EncodedText", EncodedBuffer, EncodedSize);
                FileBuffer = EncodedBuffer;
                BufferSize = EncodedSize;
            }
        }
    }

    // ========================================================================
    // [6] DECRYPTING PART — Generates decryption code template
    // ========================================================================
    if (CliArguments.DecryptionAlgorithm) {
        wprintf(L"[*] Generating %ws decryption template \n", CliArguments.DecryptionAlgorithm);

        if (_wcsicmp(CliArguments.DecryptionAlgorithm, L"xor") == 0) {
            GenerateXorDecryptTemplate();
        } else if (_wcsicmp(CliArguments.DecryptionAlgorithm, L"chacha20") == 0) {
            GenerateChaCha20DecryptTemplate();
        } else if (_wcsicmp(CliArguments.DecryptionAlgorithm, L"salsa20") == 0) {
            GenerateSalsa20DecryptTemplate();
        } else if (_wcsicmp(CliArguments.DecryptionAlgorithm, L"aes") == 0) {
            GenerateAesDecryptTemplate();
        }
    }

    // ========================================================================
    // [7] DEOBFUSCATION PART — Generates deobfuscation code template
    // ========================================================================
    if (CliArguments.DeobfuscationAlgorithm) {
        wprintf(L"[*] Generating %ws deobfuscation template \n", CliArguments.DeobfuscationAlgorithm);

        if (_wcsicmp(CliArguments.DeobfuscationAlgorithm, L"uuid") == 0) {
            GenerateUuidDeobfuscateTemplate();
        } else if (_wcsicmp(CliArguments.DeobfuscationAlgorithm, L"ipv6") == 0) {
            GenerateIpv6DeobfuscateTemplate();
        }
    }

    // ========================================================================
    // [8] DECODING PART — Generates decoding code template
    // ========================================================================
    if (CliArguments.DecodingAlgorithm) {
        wprintf(L"[*] Generating %ws decoding template \n", CliArguments.DecodingAlgorithm);

        if (_wcsicmp(CliArguments.DecodingAlgorithm, L"baseN") == 0) {
            GenerateBaseNDecodeTemplate();
        }
    }

    // ========================================================================
    // [9] EXPORT / WRITE PART
    // ========================================================================
    if (_wcsicmp(CliArguments.FileMode, L"write") == 0) {
        wprintf(L"[*] Exporting to -> %ws \n", CliArguments.FileOutput);
        MapFileToDisk(CliArguments.FileOutput, FileBuffer, (DWORD)BufferSize);
    }

    // ========================================================================
    // [10] CLEAN UP & ENTROPY REPORT
    //      NULL guard: decrypt/deobfuscate/decode modunda FileBuffer bos olur
    // ========================================================================
    if (FileBuffer) {
        PrintEntropy(FileBuffer, BufferSize);
        DELETE_PTR(FileBuffer);
    }

    printf("[+] Success \n");

    return 0;
}