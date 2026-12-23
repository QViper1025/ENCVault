=====================================================================
  ENCVault 3.3  -  file encryption for Windows. Works fully offline.
=====================================================================

  1.  What you get
  2.  Install it, or build it (build.bat)
  3.  The shortcuts
  4.  Encrypt, decrypt, store
  5.  Password manager
  6.  Backup, restore, move to another computer
  7.  When something is missing or was interrupted
  8.  Hidden tags and the Admin Tool
  9.  Uninstall
 10.  What must never be lost
 11.  Coming from an older ENCVault
 12.  Security notes and limits
 13.  Troubleshooting
 14.  Running from source, self-tests


---------------------------------------------------------------------
1. WHAT YOU GET
---------------------------------------------------------------------
ENCVault works fully offline: it never connects to the internet and sends nothing.

ENCVaultSetup.exe       The installer. One file, contains everything below.
ENCVault.exe            Encrypts and decrypts files. Starts without a password. Its
                        Passwords tab opens with your admin passkey.
ENCVaultAdmin.exe       Read-only. Shows the hidden tags and their history, the
                        activity log, and warns about tampered tags.
ENCVaultUninstall.exe   Removes ENCVault. Vault directories you keep go into a zip file.
ENCVault Shortcuts      Three shortcuts that can be moved anywhere.
encvault.admin          Your admin passkey or pattern, stored only as a hash.
encvault.manifest       Marks the folder as ENCVault, with checksums of the programs.
TERMS.txt               Terms of use, with the full description of the hidden tags.
.encvault               (hidden) Settings, history, list of vault directories, saved
                        passwords (encrypted).

Every encrypted file becomes two files:
  NAME.encvault   the encrypted data
  NAME.enckey     its key, protected by your password
and, if you want it, a third one:
  NAME.encrec     a recovery key, opened with a recovery code instead of the password


---------------------------------------------------------------------
2. INSTALL IT, OR BUILD IT
---------------------------------------------------------------------
INSTALL (you received ENCVaultSetup.exe)
  1. Start ENCVaultSetup.exe. No Python, no administrator rights and no internet
     are needed.
  2. Read the terms of use and tick both boxes. They explain the hidden tags.
  3. Choose a folder and the shortcuts.
  4. Create your own ADMIN PASSKEY (12+ characters, or six random words) or
     connect at least 8 dots. Write it down. It opens the password manager, the
     Admin Tool and the uninstaller. ENCVault itself starts without it.
  Installing again over an existing ENCVault 3 only updates the programs. Your
  passkey, settings, vault directories, vaults and saved passwords stay.

BUILD (you have the source files with build.bat)
  You do this on a Windows PC with internet access.
  1. Install Python 3.10 or newer from https://www.python.org/downloads/
     Tick "Add python.exe to PATH" in the installer.
  2. Unzip this package, for example to C:\ENCVault-Source
  3. Double-click build.bat. A window asks what to build:
       Installer         dist\ENCVaultSetup.exe - give this file to other people.
                         It contains no passkey, everybody creates their own.
       Portable folder   dist\ENCVault - a ready folder for yourself, for example
                         for a USB stick. You accept the terms and choose your
                         passkey right there. Do not give this folder to other
                         people: it holds your admin passkey as a hash.
  4. Wait until "Done" appears (several minutes).

Building again replaces only the programs in dist\ENCVault. Your settings, vault
directories and vaults in it stay. You are asked whether to keep the passkey.

The ENCVault folder can be moved. When you move it to ANOTHER drive, Windows copies
it but may refuse to delete protected vault directories at the old place. Check the
copy first, then release the old one with the icacls command in section 13 and
delete it.


---------------------------------------------------------------------
3. THE SHORTCUTS
---------------------------------------------------------------------
In "ENCVault Shortcuts":
     Open ENCVault.exe
     Open ENCVault Admin.exe
     Open ENCVault Uninstall.exe

Copy them to the Desktop, the taskbar or any other place. They also work after
the ENCVault folder was moved or renamed: the shortcut looks where ENCVault was
last time, then in the usual folders, then on all drives. If it had to search, it
shows the folder it found and waits for you to click Open. You can also choose the
folder yourself.

Keep "Open ENCVault" at the start of the file name. The word "Admin" or
"Uninstall" in the name decides which program opens.

These are small programs, not normal .lnk files, because a .lnk stops working
when its target is moved.


---------------------------------------------------------------------
4. ENCRYPT, DECRYPT, STORE
---------------------------------------------------------------------
ENCRYPT
  1. Encrypt tab: Add files.
  2. Choose where the vault and the key are saved. Best: different drives.
  3. Type a password twice (12+ characters) or click "Random passphrase".
     The line below shows how easy the password is to guess.
  4. Optional: "Also create a recovery key". Choose a third place for it and write
     down the recovery code. It is shown only once.
  5. Encrypt. Every file shows its own state: Queued, Running, Verifying,
     Committing, Completed, Cancelled or Failed.
  The vault and key only get their final names after both were read back and
  tested. If anything fails, your original file is unchanged.

DECRYPT
  1. Decrypt tab: choose the vault. The key is found by an ID inside the files, so
     renamed files still match.
  2. Enter the password. With a .encrec file, enter the recovery code instead.
  3. Decrypt. Three checks must pass before the file is saved. Existing files are
     never overwritten.

VAULT DIRECTORIES (Library tab)
  Hidden, password-locked folders such as ".Work.vault". You can have as many as
  you like. Each needs its own password of 10 or more characters.
  If you create one inside the ENCVault folder, it travels with it.
  Locked directories show what the delete protection really achieves on that
  drive. "Purge hidden directory..." (small button, bottom right) destroys one
  directory: select it, type its password, confirm.


---------------------------------------------------------------------
5. PASSWORD MANAGER (Passwords tab)
---------------------------------------------------------------------
OPEN IT
  Enter your admin passkey or draw your pattern. The tab locks again with "Lock",
  after 5 minutes without use, and when you close ENCVault.

SAVED
  "Add password" saves a website or service with username, password and notes.
  Click a row to copy the password or the username. Double-click it to see or change
  it. Passwords in the list are hidden until you switch on "Show passwords".

GENERATOR (at the bottom)
  Password      16 to 64 random characters
  Passphrase    4 to 10 random words, easier to type
  256-bit key   for other programs
  "Save..." stores the result as a new entry. The newest 50 generated passwords are
  also kept under "Generated", in case you used one and forgot to save it.

GOOD TO KNOW
  - Everything is in one encrypted file, .encvault\passwords.encpass. Nobody can open
    it without the admin passkey or pattern, and nobody can reset that.
  - Copied passwords are cleared from the clipboard after 30 seconds or when you close
    ENCVault. Windows is asked not to keep them in the clipboard history (Win+V).
  - A pattern is easier to guess than a long passkey. It protects everything here.
  - Backups contain the password file, still encrypted. The Dashboard reminds you when
    it changed since the last backup.
  - "Import..." adds the passwords of another .encpass file, for example from a backup
    or an earlier installation. Enter the admin passkey that ENCVault had when that
    file was saved. Nothing is overwritten: if an entry differs from yours, both stay.
  - It does not fill in passwords in the browser, and it does not sync.


---------------------------------------------------------------------
6. BACKUP, RESTORE, MOVE TO ANOTHER COMPUTER
---------------------------------------------------------------------
BACK UP (Backup tab)
  Choose a folder on another drive. Unlock the directories you want to include.
  To keep vaults and keys apart, also fill in "Keys separately in". Saved passwords
  are always included, as "Saved passwords.encpass".
  Every copy is read back and compared before the backup gets its name.

CHECK
  "Check backup" compares every file. With a password it also decrypts each vault
  as a trial, without writing anything. Do this from time to time.

RESTORE
  Always restores into a new folder. Nothing is overwritten. For saved passwords,
  use Passwords > Import afterwards.

MOVE TO ANOTHER COMPUTER
  Either copy the whole ENCVault folder (if your vault directories are inside it),
  or make a backup with "include settings and history", take it along and use
  Restore there.

Keep one backup on a drive that is normally unplugged. A synced cloud folder is
not a backup, because deletions and damage are synced too.


---------------------------------------------------------------------
7. WHEN SOMETHING IS MISSING OR WAS INTERRUPTED
---------------------------------------------------------------------
The Dashboard shows missing keys, missing or moved directories, vaults without a
checked backup and interrupted operations. Things that could not be checked, such
as locked directories, are shown as "Not checked", never as OK.

The Recovery tab explains each problem and offers what can be done:
  Interrupted encryption   Complete it if both files were already verified, or
                           remove the leftovers. Your original is not affected.
  Moved directory          Reconnect (recognised by its ID, not by its name)
  Missing key              Scan a folder or all drives
  Two copies of the same   Both paths are shown and you choose. ENCVault never
  directory                switches between copies by itself.
ENCVault never deletes an unidentified file on its own.


---------------------------------------------------------------------
8. HIDDEN TAGS AND THE ADMIN TOOL
---------------------------------------------------------------------
Every vault, key, recovery key and vault directory carries a hidden tag. TERMS.txt
lists everything it records. It cannot be switched off.

THE HISTORY TRAVELS WITH THE FILE
  When a file is encrypted, the tag gets its first entry. Importing, exporting,
  copying or restoring it with ENCVault adds an entry with the date, computer and
  Windows user, on every computer where that happens. If somebody decrypts a file,
  changes it and encrypts it again, the new vault continues the old history and says
  that the contents changed.
  Only opening a vault does not change it; that is noted in the activity log of that
  computer. Moving a file with Windows Explorer is not recorded.

WHO CAN READ WHAT
  You                  your own entries, with your admin passkey
  Creator of a vault   also the entries that others added, without their folders
  Everybody else       that there is a tag, the ID of the ENCVault that made it, the
                       number of entries, and whether it is intact

ADMIN TOOL
  Open it with your admin passkey or pattern, then add files or scan a folder.
    Yours                       Your file. "3 later events" = there is more history.
    Tagged by another ENCVault  Somebody else made it. You see the ID, not the details.
    No tag                      Never tagged, or the tag was cut off elsewhere.
    ALERT (red, on top)         TAG DAMAGED OR ALTERED   changed or from another file
                                TAG REMOVED              was tagged here, now gone
                                TAG REPLACED or FORGED   somebody wrote a new one
                                HISTORY SHORTENED        newest entries are missing
                                FILE DAMAGED             the file itself is broken
  Click a row for its history. The tool never changes a file. A damaged tag does not
  stop a vault from being opened.
  Limits: whoever has a file can cut off its whole tag. Your Admin Tool notices this
  for files you made, and ENCVault warns when such a vault is decrypted, but the lost
  entries are gone. Tags made by ENCVault 3.0 have no signature, so the tool cannot
  check somebody else's 3.0 tags for changes.


---------------------------------------------------------------------
9. UNINSTALL
---------------------------------------------------------------------
  1. Close ENCVault and the Admin Tool.
  2. Start "Open ENCVault Uninstall", or use Windows Settings > Apps > ENCVault.
     Unlock it with your admin passkey or pattern.
  3. Review the list.
     Ticked:      programs, settings, history, shortcuts, the Windows app list entry
                  and the uninstaller itself
     NOT ticked   saved passwords
     (yellow box) vault directories
                  vaults and keys saved in other folders
                  ENCVault backups
                  other vaults and ENCVault copies found by "Deep scan all drives"
     Tick only what should be DELETED. "Save this list" writes the list to a file.
  4. Vault directories you do not tick are UNLOCKED and moved into one zip file. Read
     the warning, choose where the zip file goes, and tick the box below it. Saved
     passwords go into the same zip file, still encrypted.
  5. Type the words shown and confirm. They change to DELETE EVERYTHING as soon as
     you tick something in the yellow box.
  6. Close the window. The uninstaller disappears a few seconds later.

THE ZIP FILE WITH YOUR DATA
  - "Saved passwords.encpass" opens only with the admin passkey or pattern you have NOW,
    also after a reinstall. To use it again: new ENCVault > Passwords > Import.
  - It opens with a double-click in Windows, one folder per vault directory. Vaults,
    keys and backups that lie in the ENCVault folder are in it too.
  - The directory passwords no longer protect it. The uninstaller does not ask for them,
    your admin passkey is enough. Everybody who has the zip file can see the folders and
    file names, and can read files in it that ENCVault did not encrypt.
  - The vaults in it stay encrypted. Each still needs its key and its own password. If a
    key is in the same zip, only the password protects that vault.
  - Every file is read back and compared before the originals are removed. If the zip file
    cannot be made (for example no space), nothing is removed. It needs as much free
    space as your directories take up.
  - It is saved on the Desktop, or in your user folder if OneDrive syncs the Desktop.
  - "HOW TO OPEN.txt" in the zip explains how to open or lock the files again.

STAYS WHERE IT IS
  Vaults, keys and backups in other folders. Directories on drives that are not connected
  (they stay locked). Directories that another ENCVault on this computer also uses.
  An installed ENCVault 2.x.
To read the hidden tags later, copy encvault.admin to a safe place BEFORE uninstalling,
and select it in the new Admin Tool.

The whole ENCVault folder is removed, including other files that lie in it. They are
marked in the list and you are asked once more.
If the programs were unpacked directly into a shared folder such as the Desktop or
Downloads, only ENCVault's own files are removed from it.
The source folder with build.bat is separate. Delete it by hand.


---------------------------------------------------------------------
10. WHAT MUST NEVER BE LOST
---------------------------------------------------------------------
File password        Lost: only the recovery key and its code can still open the file.
.enckey file         Lost: only a backup or the recovery key helps.
Recovery code        Shown once. Useless without its .encrec file, and vice versa.
Directory password   Lost: ENCVault no longer opens that directory. The files inside
                     are not encrypted with it, their own passwords still work.
Admin passkey        Lost: your saved passwords are gone for good, tags cannot be read
or pattern           and the uninstaller stays locked. Your vaults are not affected.
Nobody can reset or recover any of these.


---------------------------------------------------------------------
11. COMING FROM AN OLDER ENCVAULT
---------------------------------------------------------------------
- Your .encvault and .enckey files work unchanged.
- Vault directories registered by 2.x on this computer are taken over on the first
  start.
- Old tags: in the Admin Tool choose "Admin file..." and select the old admin.key
  (in %LOCALAPPDATA%\ENCVault), then use your old admin password. Copy admin.key to
  a safe place before uninstalling if you still want to read those tags.
- ENCVault 3 does not remove or change an installed 2.x. Uninstall 2.x with its own
  uninstaller, and make a backup of your vault directories first.
- ENCVault 3.0 to 3.2: install over it. Passkey, settings and vault directories stay.
  Tags made by 3.0 stay readable and get a history from now on.
- Files from the very first version (.keyvault) are not supported.


---------------------------------------------------------------------
12. SECURITY NOTES AND LIMITS
---------------------------------------------------------------------
- AES-256-GCM in 1 MiB blocks, a new random key per file; HMAC-SHA-256 over the
  whole vault, checked first; Argon2id with 256 MiB to 1 GiB for passwords; separate
  keys derived with HKDF-SHA-256.
- ENCVault has NOT had an independent security audit. Do not make it the only place
  where you keep something irreplaceable.
- The directory lock and the Windows delete protection prevent accidents. They are
  not encryption and do not stop an administrator. In many places Windows still
  allows the folder itself to be moved, for example to the Recycle Bin.
- Whoever knows your admin passkey can read all saved passwords and can unlock all vault
  directories with the uninstaller. They cannot open the vaults in them, unless you
  saved the vault passwords in the password manager as well.
- Saved passwords: AES-256-GCM, with a key derived from your admin key, which is itself
  protected by Argon2id with 512 MiB. While the tab is open, the passwords are in the
  memory of this computer. No password manager protects against malware on it.
- The signature in a tag proves which ENCVault folder wrote an entry, not which person.
  Whoever has a copy of your encvault.admin file can write entries in your name.
- The admin passkey is hashed with Argon2id, but the ENCVault folder can be deleted
  or changed by anyone who can write to it. Use a long passkey: whoever has the
  folder can try to guess it offline.
- Vault file names are visible. Original names, sizes and types are encrypted.
- Overwriting deleted files is not reliable on SSDs, USB sticks and synced folders.
- Python cannot guarantee that passwords are wiped from memory.


---------------------------------------------------------------------
13. TROUBLESHOOTING
---------------------------------------------------------------------
build.bat reports BUILD FAILED
    Read the lines above that message. Common causes: Python is missing or was
    installed without "Add python.exe to PATH", no internet, or an antivirus program
    removed a new .exe file.
Windows warns about an unknown publisher, or the antivirus reacts
    The programs are not signed. Allow them only if you built them yourself or trust
    the person you got them from.
"ENCVault is already open"
    Only one copy per ENCVault folder can run, so that two copies cannot overwrite
    each other's data. Look in the taskbar or the Task Manager.
"Windows did not release the protection of this directory"
    Log in as the user who created it. To remove the protection by hand:
        icacls "C:\path\.Work.vault" /remove:d *S-1-1-0
"Not enough free memory"
    Close other programs, or choose a lower key hardening when encrypting.


---------------------------------------------------------------------
14. RUNNING FROM SOURCE, SELF-TESTS
---------------------------------------------------------------------
    pip install -r requirements.txt
    python encvault_app.py
    python encvault_admin.py          (offers to create an admin passkey)
    python encvault_uninstall.py

    python test_core.py               encryption, tampering, power cuts
    python test_dirs.py               vault directories, moving, scanning
    python test_store.py              backup, restore, health checks
    python test_admin.py              admin passkey, installer, uninstaller, shortcuts
    python test_tags.py               hidden tags, history, tamper alerts
    python test_passwords.py          password manager
The tests use temporary folders only.
