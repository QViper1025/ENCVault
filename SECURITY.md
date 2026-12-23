# Security

ENCVault has not had an independent security audit. Reports are welcome.

## Report a problem

Please do not open a public issue for a security problem. Use **[Report a vulnerability](https://github.com/QViper1025/ENCVault/security/advisories/new)** instead. Only the maintainer can read it.

Describe what happens, how to repeat it, and which version you use (it is shown next to the name in the ENCVault window). Use test files only. **Never send real vaults, key files, password files (`.encpass`), passwords, or your `encvault.admin` file.**

## Supported versions

Only the [latest version](https://github.com/QViper1025/ENCVault/releases) gets fixes.

## Known limits

These are documented and not treated as vulnerabilities:

- Vault directories and the delete protection prevent accidents. They do not stop somebody who controls the computer.
- Whoever has the admin passkey can read all saved passwords and unlock all vault directories with the uninstaller. The vaults in them have their own passwords.
- While the Passwords tab is open, the saved passwords are in the memory of the computer.
- A whole hidden tag can be cut off a file.
- Python cannot guarantee that passwords are wiped from memory.

Section 12 of the [manual](ENCVault/README.txt) has the complete list.
