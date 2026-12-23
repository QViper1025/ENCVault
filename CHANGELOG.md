# Changelog

## 3.3 - 2026-12-23

- New **Passwords** tab: a password manager with the generator built in. It replaces the Generator tab.
  - Opens with the admin passkey or pattern. Locks after 5 minutes without use and when ENCVault closes.
  - Keeps the newest 50 generated passwords, so that one you used but did not save is not lost.
  - Imports password files from a backup or an earlier installation. Nothing is overwritten.
- Backups contain the saved passwords, still encrypted. The Dashboard shows when they changed since the last backup.
- The uninstaller has a separate tick box for saved passwords. Unless you tick it, they go into the zip file, still encrypted.
- Copied passwords are also cleared when ENCVault closes, and Windows is asked not to keep them in the clipboard history.
- Dialogs open centred, with the cursor in the first field.
- Table rows are no longer cut off with large text or high display scaling.

## 3.2 - 2026-12-23

First public release.

- The uninstaller unlocks the vault directories you keep and moves them into one zip file. It warns first, and checks the zip before it removes the originals.
- ENCVault 3 no longer changes or removes an installed ENCVault 2.x.
- Windows fit on small screens and with 125% or 150% display scaling.
- Installing into a folder that still holds hidden vaults from an earlier version works.
- A deep scan no longer offers to delete the shortcuts of another ENCVault copy.

## 3.1

Not published.

- One installer, `ENCVaultSetup.exe`, with terms of use that explain the hidden tag.
- Hidden tags keep a signed history. The Admin Tool shows tags made by other people and warns about damaged or altered ones.
- The uninstaller leaves vaults, keys and backups unticked.
- A damaged tag no longer stops a vault from opening.

## 3.0

Not published.

- Rewritten storage that survives crashes and power cuts, with backup, restore and recovery.
- One admin passkey or pattern for the Admin Tool and the uninstaller.
- Shortcuts that still work after the ENCVault folder was moved.
