# ENCVault

[![Latest release](https://img.shields.io/github/v/release/QViper1025/ENCVault)](https://github.com/QViper1025/ENCVault/releases)
[![Tests](https://github.com/QViper1025/ENCVault/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/QViper1025/ENCVault/actions/workflows/tests.yml)
[![Installer check](https://github.com/QViper1025/ENCVault/actions/workflows/installer-check.yml/badge.svg?branch=main)](https://github.com/QViper1025/ENCVault/actions/workflows/installer-check.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

File encryption and a password manager for Windows. ENCVault works fully offline: it never connects to the internet, and there is no account.

**[Download the installer](https://github.com/QViper1025/ENCVault/raw/main/ENCVaultSetup.exe)** (71 MB) for Windows 10 and 11, 64-bit. It needs no Python and no administrator rights.

![The Encrypt tab with three files, a password and the Encrypt button](docs/images/encrypt.png)

> [!IMPORTANT]
> **Files made with ENCVault carry a hidden tag.** It records the original file name, type, size and folder, the date, your computer name and your Windows user name. It is encrypted, it travels with the file, and it cannot be switched off. If somebody else imports, copies or restores your vault with ENCVault, their computer and user name are added, and you can read them if the file comes back to you. Saved passwords are never written into a tag. The [terms of use](ENCVault/TERMS.txt) list everything. Do not use ENCVault for files where this information must not be passed on.

> [!WARNING]
> ENCVault has not had an independent security audit. Do not make it the only place where you keep something irreplaceable. Nobody can recover a lost password, key file or admin passkey.

## What it does

- **Encrypts files** into a vault (`.encvault`) and a separate key (`.enckey`). You need the key *and* its password to open the vault.
- **Checks before it finishes.** A vault and its key are read back and tested before they get their final names. Your original stays unchanged unless you choose to delete it.
- **Password manager** with a built-in generator for passwords, passphrases and keys. Everything is in one encrypted file that only your admin passkey or pattern opens. It locks itself after 5 minutes without use, and copied passwords are cleared from the clipboard after 30 seconds.
- **Recovery key**, if you want one: a second way in when the password is lost.
- **Hidden vault directories** with their own passwords, protected against accidental deletion.
- **Backup, restore and recovery** tools that find missing keys, moved directories and interrupted work.
- **Admin Tool** that shows the hidden tags of your files with their history, and warns when a tag was damaged or altered.
- **Clean uninstall.** Your vault directories and saved passwords are not deleted unless you tick them. The directories are unlocked and put into one zip file, after a warning. Saved passwords go into it too, still encrypted.

![The Passwords tab with saved passwords and the generator](docs/images/passwords.png)

![The Admin Tool with a red alert for an altered tag](docs/images/admin-tool.png)

## Install

1. Download [`ENCVaultSetup.exe`](https://github.com/QViper1025/ENCVault/raw/main/ENCVaultSetup.exe). All published versions are on the [releases page](https://github.com/QViper1025/ENCVault/releases).
2. Start it. The program is not digitally signed, so Windows may show "Windows protected your PC". To check your download first, compare the result of this command with [`SHA256SUMS.txt`](SHA256SUMS.txt):
   ```
   certutil -hashfile ENCVaultSetup.exe SHA256
   ```
   If it matches, choose **More info > Run anyway**.
3. Read the terms of use, choose a folder, and create your own admin passkey. It opens the password manager, the Admin Tool and the uninstaller.

To update, start the new installer and choose the same folder. Your passkey, settings, vaults and saved passwords stay.

The full manual is in [`ENCVault/README.txt`](ENCVault/README.txt). It is also installed with the program.

## Build it yourself

You need Windows, an internet connection and [Python 3.10 or newer](https://www.python.org/downloads/), installed with "Add python.exe to PATH".

1. Download this repository (**Code > Download ZIP**) and unzip it.
2. Open the `ENCVault` folder and double-click `build.bat`.
3. Leave "Installer" ticked and choose **Build**. The result is `ENCVault\dist\ENCVaultSetup.exe`.

A file you build yourself has a different checksum than the published one. That is normal. GitHub also [builds the installer](https://github.com/QViper1025/ENCVault/actions/workflows/build.yml) from every new version of the source code, so everybody can check that it works.

Do not share `dist\ENCVault` or a file named `encvault.admin`. They contain your admin passkey as a hash.

## How it protects your files

| Purpose | Method |
| --- | --- |
| Encryption | AES-256-GCM in 1 MiB blocks, with a new random key for every file |
| Integrity | HMAC-SHA-256 over the whole vault, checked before decrypting |
| Passwords of vaults | Argon2id with 256 MiB to 1 GiB of memory |
| Saved passwords | AES-256-GCM, opened with the admin passkey (Argon2id with 512 MiB) |
| Separate keys | HKDF-SHA-256 |
| Hidden tags | X25519 encryption, Ed25519 signatures, linked entries |

Know the limits:

- The names of vault files are visible. The original names, sizes and types are encrypted.
- Locked directories prevent accidents. They are not encryption and do not stop somebody who controls the computer.
- Whoever has a file can cut off its whole tag. The Admin Tool notices this only for files you made yourself.
- The admin passkey protects all saved passwords. Choose a long one: a pattern is easier to guess.
- The password manager does not fill in passwords in the browser and does not sync.
- Overwriting deleted files is not reliable on SSDs, USB sticks and synced folders.

Section 12 of the [manual](ENCVault/README.txt) has the complete list. To report a security problem, see [SECURITY.md](SECURITY.md).

## What is in this repository

| Path | Contents |
| --- | --- |
| `ENCVaultSetup.exe` | The current installer |
| `SHA256SUMS.txt` | Its checksum |
| `ENCVault/` | Complete source code, tests, manual and `build.bat` |
| `licenses/` | Licenses of the parts ENCVault is built on |

## License

[MIT](LICENSE), copyright 2026 QViper1025. The parts ENCVault is built on have their own licenses, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The installer also shows [terms of use](ENCVault/TERMS.txt), which explain the hidden tag.

Encryption software is restricted in some countries. Check the rules where you live before you download or share it.
