// CLI.c
#include <Windows.h>
#include <stdio.h>
#include "Common.h"

/*-----------------------------------------------------------------------
  # PrintBanner
  - Prints the tool banner and a key/IV reminder warning.
-----------------------------------------------------------------------*/
VOID PrintBanner() {
    printf("   _____ _               _      _____ _          _ _   \n");
    printf("  / ____| |             | |    / ____| |        | | |  \n");
    printf(" | (___ | |__   __ _  __| | ___| (___ | |__   ___| | |  \n");
    printf("  \\___ \\| '_ \\ / _` |/ _` |/ _ \\\\___ \\| '_ \\ / _ \\ | |  \n");
    printf("  ____) | | | | (_| | (_| |  __/____) | | | |  __/ | |  \n");
    printf(" |_____/|_| |_|\\__,_|\\__,_|\\___|_____/|_| |_|\\___|_|_|  \n");
    printf("                                                        \n");
    printf("                     [ v2.0 - Stable Release ]                 \n");
    printf("                          Author: xec412                       \n");
    printf("__________________________________________________________________\n\n");

    printf("  /!\\ /!\\ /!\\ /!\\ /!\\ /!\\ /!\\ /!\\ /!\\ /!\\ /!\\ /!\\\n");
    printf(" +----------------------------------------------------------+\n");
    printf(" |                                                          |\n");
    printf(" |   ##  ##  ##  ##  ##  ##  ##  ##  ##  ##  ##  ##  ##   |\n");
    printf(" |                                                          |\n");
    printf(" |         W  A  R  N  I  N  G  !                          |\n");
    printf(" |                                                          |\n");
    printf(" |      DO NOT FORGET TO COPY YOUR KEY & IV !!!            |\n");
    printf(" |      THEY ARE RANDOMLY GENERATED EACH RUN.              |\n");
    printf(" |      LOSS = PAYLOAD UNRECOVERABLE.                      |\n");
    printf(" |                                                          |\n");
    printf(" |   ##  ##  ##  ##  ##  ##  ##  ##  ##  ##  ##  ##  ##   |\n");
    printf(" |                                                          |\n");
    printf(" +----------------------------------------------------------+\n");
    printf("  /!\\ /!\\ /!\\ /!\\ /!\\ /!\\ /!\\ /!\\ /!\\ /!\\ /!\\ /!\\\n\n");
}

/*-----------------------------------------------------------------------
  # PrintUsage
  - Prints usage information to the console.
-----------------------------------------------------------------------*/
VOID PrintUsage(IN PCWSTR cProcessName) {

    wprintf(L"\nUsage:\n");
    wprintf(L"    %ws --f <path to the payload file> --m <read|write> [Operation] [Options]\n\n", cProcessName);

    wprintf(L"Modes:\n");
    wprintf(L"    --m read     : Process and display output to console.\n");
    wprintf(L"    --m write    : Process and save output to file (requires --o).\n\n");

    wprintf(L"Encrypt Operations:\n");
    wprintf(L"    --encrypt  <algo>   : XOR, AES, ChaCha20, Salsa20\n");
    wprintf(L"    --obfuscate <algo>  : UUID, IPv6\n");
    wprintf(L"    --encode <algo>     : BaseN\n\n");

    wprintf(L"Decrypt Operations (no --f required):\n");
    wprintf(L"    --decrypt <algo>    : XOR, AES, ChaCha20, Salsa20\n");
    wprintf(L"    --deobfuscate <algo>: UUID, IPv6\n");
    wprintf(L"    --decode <algo>     : BaseN\n\n");

    wprintf(L"Options:\n");
    wprintf(L"    --o <file>     : Output file path (required for write mode).\n\n");

    wprintf(L"Examples:\n");
    wprintf(L"    %ws --f payload.bin --m read --encrypt AES --obfuscate UUID\n", cProcessName);
    wprintf(L"    %ws --f payload.bin --m write --encrypt XOR --o out.bin\n", cProcessName);
    wprintf(L"    %ws --decrypt AES\n", cProcessName);
    wprintf(L"    %ws --deobfuscate UUID\n", cProcessName);
    wprintf(L"    %ws --decode baseN\n\n", cProcessName);
}

/*-----------------------------------------------------------------------
  # ParseCmdLineArgs
  - Parses and validates command line arguments into CLI_ARGUMENTS struct.
  - Decrypt / Deobfuscate / Decode modes do NOT require --f or --m.
  - Encrypt / Obfuscate / Encode modes require --f at minimum.
-----------------------------------------------------------------------*/
BOOL ParseCmdLineArgs(int argc, wchar_t* argv[], OUT PCLI_ARGUMENTS pCliArguments) {

    // Minimum argument count: at least one flag + value pair
    if (argc < 3) {
        PrintUsage(argv[0]);
        return FALSE;
    }

    // Default mode is read
    pCliArguments->FileMode = L"read";

    /*---------------------------------------
      # Argument Parsing Loop
    -----------------------------------------*/
    for (int i = 1; i < argc; i++) {

        // Input payload file
        if (_wcsicmp(argv[i], L"--f") == 0 && i + 1 < argc) {
            pCliArguments->FileInput = argv[++i];
        }

        // File mode: read or write
        else if (_wcsicmp(argv[i], L"--m") == 0 && i + 1 < argc) {
            pCliArguments->FileMode = argv[++i];
        }

        // Encryption algorithm: XOR, AES, ChaCha20, Salsa20
        else if (_wcsicmp(argv[i], L"--encrypt") == 0 && i + 1 < argc) {
            pCliArguments->EncryptionAlgorithm = argv[++i];
            pCliArguments->OpSelected = TRUE;
        }

        // Obfuscation algorithm: UUID, IPv6
        else if (_wcsicmp(argv[i], L"--obfuscate") == 0 && i + 1 < argc) {
            pCliArguments->ObfuscationAlgorithm = argv[++i];
            pCliArguments->OpSelected = TRUE;
        }

        // Encoding algorithm: BaseN
        else if (_wcsicmp(argv[i], L"--encode") == 0 && i + 1 < argc) {
            pCliArguments->EncodingAlgorithm = argv[++i];
            pCliArguments->OpSelected = TRUE;
        }

        // Decryption algorithm: XOR, AES, ChaCha20, Salsa20
        else if (_wcsicmp(argv[i], L"--decrypt") == 0 && i + 1 < argc) {
            pCliArguments->DecryptionAlgorithm = argv[++i];
            pCliArguments->OpSelected = TRUE;
            pCliArguments->IsDecryptMode = TRUE;
        }

        // Deobfuscation algorithm: UUID, IPv6
        else if (_wcsicmp(argv[i], L"--deobfuscate") == 0 && i + 1 < argc) {
            pCliArguments->DeobfuscationAlgorithm = argv[++i];
            pCliArguments->OpSelected = TRUE;
            pCliArguments->IsDeobfuscateMode = TRUE;
        }

        // Decoding algorithm: BaseN
        else if (_wcsicmp(argv[i], L"--decode") == 0 && i + 1 < argc) {
            pCliArguments->DecodingAlgorithm = argv[++i];
            pCliArguments->OpSelected = TRUE;
            pCliArguments->IsDecodeMode = TRUE;
        }

        // Output file path (required for write mode)
        else if (_wcsicmp(argv[i], L"--o") == 0 && i + 1 < argc) {
            pCliArguments->FileOutput = argv[++i];
        }

        // Help
        else if (_wcsicmp(argv[i], L"--help") == 0) {
            PrintUsage(argv[0]);
            return FALSE;
        }
    }

    /*---------------------------------------
      # Logic Validations
    -----------------------------------------*/

    // [1] DECRYPT / DEOBFUSCATE / DECODE MODE
    //     These generate code templates — no input file required.
    //     Check this BEFORE the FileInput mandatory check.
    if (pCliArguments->IsDecryptMode || pCliArguments->IsDeobfuscateMode || pCliArguments->IsDecodeMode) {

        // Cannot mix encrypt and decrypt flags
        if (pCliArguments->EncryptionAlgorithm || pCliArguments->ObfuscationAlgorithm || pCliArguments->EncodingAlgorithm) {
            wprintf(L"[-] Error -> Mutual Exclusion Violation. Cannot mix encrypt and decrypt flags simultaneously.\n");
            return FALSE;
        }

        // Whitelist: Decryption algorithms
        if (pCliArguments->DecryptionAlgorithm) {
            if (_wcsicmp(pCliArguments->DecryptionAlgorithm, L"xor") != 0 &&
                _wcsicmp(pCliArguments->DecryptionAlgorithm, L"aes") != 0 &&
                _wcsicmp(pCliArguments->DecryptionAlgorithm, L"chacha20") != 0 &&
                _wcsicmp(pCliArguments->DecryptionAlgorithm, L"salsa20") != 0) {
                wprintf(L"[-] Error -> Unknown Decryption Algorithm: '%ws'\n", pCliArguments->DecryptionAlgorithm);
                wprintf(L"[-] Supported: XOR, AES, ChaCha20, Salsa20\n");
                return FALSE;
            }
        }

        // Whitelist: Deobfuscation algorithms
        if (pCliArguments->DeobfuscationAlgorithm) {
            if (_wcsicmp(pCliArguments->DeobfuscationAlgorithm, L"uuid") != 0 &&
                _wcsicmp(pCliArguments->DeobfuscationAlgorithm, L"ipv6") != 0) {
                wprintf(L"[-] Error -> Unknown Deobfuscation Algorithm: '%ws'\n", pCliArguments->DeobfuscationAlgorithm);
                wprintf(L"[-] Supported: UUID, IPv6\n");
                return FALSE;
            }
        }

        // Whitelist: Decoding algorithms
        if (pCliArguments->DecodingAlgorithm) {
            if (_wcsicmp(pCliArguments->DecodingAlgorithm, L"baseN") != 0) {
                wprintf(L"[-] Error -> Unknown Decoding Algorithm: '%ws'\n", pCliArguments->DecodingAlgorithm);
                wprintf(L"[-] Supported: BaseN\n");
                return FALSE;
            }
        }

        // All good — no file needed, return early
        return TRUE;
    }

    // [2] ENCRYPT / OBFUSCATE / ENCODE MODE
    //     From here on, --f is mandatory.

    if (!pCliArguments->OpSelected) {
        wprintf(L"[-] Error -> You Must Select At Least One Operation (--encrypt, --obfuscate, --encode, --decrypt, etc.).\n");
        PrintUsage(argv[0]);
        return FALSE;
    }

    if (!pCliArguments->FileInput) {
        wprintf(L"[-] Error -> --f (Input File) Is Mandatory For Encrypt/Obfuscate/Encode Operations.\n");
        PrintUsage(argv[0]);
        return FALSE;
    }

    // Obfuscation only works with read mode (outputs string arrays to console)
    if (pCliArguments->ObfuscationAlgorithm) {
        if (_wcsicmp(pCliArguments->FileMode, L"write") == 0) {
            wprintf(L"[-] Error -> Obfuscation (UUID/IPv6) Generates String Arrays. Only Compatible With '--m read' Mode.\n");
            PrintUsage(argv[0]);
            return FALSE;
        }
    }

    // Write mode requires an output file path
    if (_wcsicmp(pCliArguments->FileMode, L"write") == 0 && !pCliArguments->FileOutput) {
        wprintf(L"[-] Error -> --o (Output File) Is Mandatory For Write Mode.\n");
        PrintUsage(argv[0]);
        return FALSE;
    }

    // Cannot use --obfuscate and --encode at the same time
    if (pCliArguments->ObfuscationAlgorithm && pCliArguments->EncodingAlgorithm) {
        wprintf(L"[-] Error -> Mutual Exclusion Violation. Cannot use '--obfuscate' and '--encode' simultaneously.\n");
        wprintf(L"[-] Choose EITHER '--obfuscate' (String Arrays) OR '--encode' (BaseN).\n");
        return FALSE;
    }

    // Whitelist: Encryption algorithms
    if (pCliArguments->EncryptionAlgorithm) {
        if (_wcsicmp(pCliArguments->EncryptionAlgorithm, L"xor") != 0 &&
            _wcsicmp(pCliArguments->EncryptionAlgorithm, L"aes") != 0 &&
            _wcsicmp(pCliArguments->EncryptionAlgorithm, L"chacha20") != 0 &&
            _wcsicmp(pCliArguments->EncryptionAlgorithm, L"salsa20") != 0) {
            wprintf(L"[-] Error -> Unknown Encryption Algorithm: '%ws'\n", pCliArguments->EncryptionAlgorithm);
            wprintf(L"[-] Supported: XOR, AES, ChaCha20, Salsa20\n");
            PrintUsage(argv[0]);
            return FALSE;
        }
    }

    // Whitelist: Obfuscation algorithms
    if (pCliArguments->ObfuscationAlgorithm) {
        if (_wcsicmp(pCliArguments->ObfuscationAlgorithm, L"uuid") != 0 &&
            _wcsicmp(pCliArguments->ObfuscationAlgorithm, L"ipv6") != 0) {
            wprintf(L"[-] Error -> Unknown Obfuscation Algorithm: '%ws'\n", pCliArguments->ObfuscationAlgorithm);
            wprintf(L"[-] Supported: UUID, IPv6\n");
            PrintUsage(argv[0]);
            return FALSE;
        }
    }

    // Whitelist: Encoding algorithms
    if (pCliArguments->EncodingAlgorithm) {
        if (_wcsicmp(pCliArguments->EncodingAlgorithm, L"baseN") != 0) {
            wprintf(L"[-] Error -> Unknown Encoding Algorithm: '%ws'\n", pCliArguments->EncodingAlgorithm);
            wprintf(L"[-] Supported: BaseN\n");
            PrintUsage(argv[0]);
            return FALSE;
        }
    }

    return TRUE;
}