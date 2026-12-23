# Contributing

Bug reports and improvements are welcome.

- **Bugs:** open an [issue](https://github.com/QViper1025/ENCVault/issues). For security problems, follow [SECURITY.md](SECURITY.md) instead.
- **Bigger changes:** open an issue first, so we can agree on the idea before you put work into it.
- **Code:** change the files in `ENCVault/`, then run all six tests from that folder:
  ```
  pip install -r requirements.txt
  python test_core.py
  python test_dirs.py
  python test_store.py
  python test_admin.py
  python test_tags.py
  python test_passwords.py
  ```
  They use temporary folders only. GitHub runs them on Windows for every pull request.
- **File formats:** vaults and keys made with an earlier version must still open.

Never add real vaults, keys, password files (`.encpass`), passwords or an `encvault.admin` file to an issue or a pull request.

Your contributions are published under the [MIT License](LICENSE).
