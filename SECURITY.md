# Security

ENCVault has not had an independent security audit. Reports are welcome.

## Report a problem

Please do not open a public issue for a security problem. Use **[Report a vulnerability](https://github.com/QViper1025/ENCVault/security/advisories/new)** instead. Only the maintainer can read it.

Describe what happens, how to repeat it, and which version you use (it is shown next to the name in the ENCVault window). Use test files only. **Never send real vaults, key files, passwords, or your `encvault.admin` file.**

## Supported versions

Only the [latest release](https://github.com/QViper1025/ENCVault/releases/latest) gets fixes.

## Known limits

These are documented and not treated as vulnerabilities:

- Vault directories and the delete protection prevent accidents. They do not stop somebody who controls the computer.
- Whoever has the admin passkey can unlock all vault directories with the uninstaller, but cannot open the vaults in them.
- A whole hidden tag can be cut off a file.
- Python cannot guarantee that passwords are wiped from memory.

Section 11 of the [manual](ENCVault/README.txt) has the complete list.
