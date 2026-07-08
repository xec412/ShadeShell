<h1 align="center">ShadeShell</h1>

<p align="center">
  <strong>A High-Performance Payload Encryption, Obfuscation & Encoding Pipeline Tool</strong>
</p>

<p align="center">
  <img src="docs/screenshots/Banner.png" alt="ShadeShell Banner" width="800">
</p>

---

## 👁️ Overview

**ShadeShell** is a high-performance command-line utility designed to streamline the payload processing pipeline. It allows developers and researchers to chain encryption, obfuscation, and encoding operations together, or generate specific decode/decrypt templates seamlessly.

### ⚡ Performance-Driven Architecture (File Mapping)
To ensure maximum processing speed and efficiency—especially when handling large payloads—ShadeShell completely avoids traditional, high-overhead heap allocations and slow disk operations like `ReadFile` and `WriteFile`. 

Instead, it utilizes Windows **File Mapping (`CreateFileMapping`, `MapViewOfFile`)**. By mapping files directly into the process's virtual memory space, the utility executes pipeline transformations directly on raw memory, drastically reducing I/O bottlenecks and optimizing execution time.

---

## ✨ Features

### 🔐 1. Multi-Cipher Encryption & Obfuscation
* **Ciphers:** Supports **AES-256**, **ChaCha20**, **Salsa20**, and **XOR** encryption.
* **Obfuscation:** Transforms raw payloads into standardized **UUID** or **IPv6** address arrays.
* **Encoding:** Includes **BaseN** encoding/decoding layers.

### 📄 2. Modular Template Generation
Users can dynamically generate clean, ready-to-use C/C++ source code snippets (templates) for any supported cipher, obfuscation array, or encoding format to easily implement decoders in their own projects.

### 📊 3. Shannon's Entropy Calculation
Upon completing any pipeline operation, ShadeShell automatically calculates and prints the exact **Shannon's Entropy** value of the resulting output, providing immediate mathematical feedback on data density.

<p align="center">
  <img src="docs/screenshots/Entropy.png" alt="Shannon's Entropy Calculation Screenshot" width="700">
</p>

---

## 🔄 Operation Modes & CLI Logic

ShadeShell separates **Payload Generation** from **Template Retrieval** depending on your CLI flags.

### 📂 File Input Modes (`--m <read / write>`)
When processing a raw payload via file input, you can determine how the output data is handled:
* **Read Mode:** Processes the input file through the pipeline and prints the transformed shellcode directly to the console window.
* **Write Mode:** Processes the input file and writes the final output directly into a clean `.bin` file.

### ⌨️ CLI Usage Examples

**1. Transforming a Payload (Encryption & Encoding):**
To pass a file through the pipeline (e.g., encrypt with XOR and then encode with BaseN) and output it in Read mode:
```cmd
.\ShadeShell.exe --f <path_to_file> --m read --encrypt xor --encode baseN
```

**2. Requesting a Decoding Template:**
If you already have your payload and just need the source code snippet to decode it inside your loader, call the utility with the target algorithm flags:
```cmd
.\ShadeShell.exe --decrypt xor --decode baseN
```

---

## 🛠️ Build Instructions

To build ShadeShell from source, follow these simple steps:

1. Clone the repository to your local machine:
   ```bash
   git clone https://github.com/xec412/ShadeShell.git
   ```
2. Open the `ShadeShell.slnx` solution file using Visual Studio.
3. Switch the build configuration from **Debug** to **Release** mode.
4. Press **Build Solution** (or `Ctrl+Shift+B`) to compile the project.

---

## 🎨 References

This project was inspired by MalDev Academy's **HellShell** tool. ShadeShell expands upon those original core array-generation concepts by adding a performance-optimized memory-mapped file engine, multi-cipher streaming algorithms, and real-time entropy calculation.

* Original project: [NUL0x4C/HellShell](https://github.com/NUL0x4C/HellShell)

* **Cryptography Libraries:**
  * **ChaCha20 & Salsa20:** Powered by the [LibTomCrypt](https://github.com/libtom/libtomcrypt) toolkit.
  * **AES-256:** Powered by the portable [tiny-AES-c](https://github.com/kokke/tiny-AES-c) implementation.
---

## ⚠️ Disclaimer

This tool is created strictly for educational purposes, software optimization research, and authorized simulations. The developer assumes no liability for any misuse or damage caused by this utility.
