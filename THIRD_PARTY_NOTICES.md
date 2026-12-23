# Third-party notices

ENCVault itself is under the [MIT License](LICENSE). `ENCVaultSetup.exe` also contains the parts below, each under its own license. The full texts are in the [`licenses`](licenses) folder.

| Part | Used for | License |
| --- | --- | --- |
| [Python](https://www.python.org/), with OpenSSL, zlib, bzip2, liblzma and libffi | Runs the programs | [PSF License and others](licenses/Python.txt), OpenSSL: [Apache 2.0](licenses/Apache-2.0.txt) |
| [Tcl/Tk](https://www.tcl.tk/) | Windows and buttons | [Tcl/Tk license](licenses/Tcl-Tk.txt) |
| [cryptography](https://cryptography.io/) | AES-256-GCM, HMAC, HKDF, X25519, Ed25519 | [BSD 3-Clause](licenses/cryptography.txt) or [Apache 2.0](licenses/Apache-2.0.txt) |
| [argon2-cffi](https://github.com/hynek/argon2-cffi) | Argon2id password hashing | [MIT](licenses/argon2-cffi.txt) |
| [argon2-cffi-bindings](https://github.com/hynek/argon2-cffi-bindings) | Connects to the Argon2 library | [MIT](licenses/argon2-cffi-bindings.txt) |
| [Argon2 reference library](https://github.com/P-H-C/phc-winner-argon2) | Argon2id itself | CC0 1.0 or [Apache 2.0](licenses/Apache-2.0.txt) |
| [cffi](https://cffi.readthedocs.io/) | Calls C libraries | [MIT](licenses/cffi.txt) |
| [CustomTkinter](https://github.com/TomSchimansky/CustomTkinter) | Look of the windows | [MIT](licenses/CustomTkinter.txt) |
| [Roboto](https://fonts.google.com/specimen/Roboto) font, copyright 2011 Google Inc. | Text | [Apache 2.0](licenses/Apache-2.0.txt) |
| [darkdetect](https://github.com/albertosottile/darkdetect) | Dark mode | [BSD 3-Clause](licenses/darkdetect.txt) |
| [packaging](https://github.com/pypa/packaging) | Version checks | [BSD 2-Clause](licenses/packaging.txt) or [Apache 2.0](licenses/Apache-2.0.txt) |
| [zxcvbn-python](https://github.com/dwolfhub/zxcvbn-python) | Password strength estimate | [MIT](licenses/zxcvbn-python.txt) |
| [PyInstaller](https://pyinstaller.org/) start code | Turns the programs into .exe files | [GPL 2.0 or later, with an exception](licenses/PyInstaller.txt) that allows any license for the finished program |
| Microsoft Visual C++ runtime | Needed by Python on Windows | Microsoft redistributable terms |

## Word list

`ENCVault/eff_large_wordlist.txt` is based on the [EFF Large Wordlist for Passphrases](https://www.eff.org/document/passphrase-wordlists) by the Electronic Frontier Foundation and Joseph Bonneau, used under a [Creative Commons Attribution license](https://www.eff.org/copyright). The dice numbers were removed. EFF does not endorse ENCVault.
