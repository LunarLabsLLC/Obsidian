# Browser extension: design decisions

These decisions close the design gaps reported against the first extension build (PR #103). They describe the prototypes in this folder. Nothing here is implemented by this file, and a decision marked "security review" stands only once engineering accepts it.

Prototypes: `extension-popup.html`, `extension-save-prompt.html`, `extension-inline-menu.html`, `extension-setup.html`, `extension-settings.html`, and `extension.html` for all of them over a sample page.

## Defaults

| Topic | Decision | Reason |
| --- | --- | --- |
| Auto-lock | 15 minutes without keyboard or pointer use. Choices: 1, 5, 15 minutes, 1 hour, 4 hours. No "never". | Long enough to finish a sign-in, short enough that an unattended browser locks; a password manager that never locks is not offered. |
| Clipboard | Copied passwords and one-time codes are cleared after 30 seconds, whatever the clipboard holds by then. Choices: 30 seconds, 1 minute, 2 minutes, never. Usernames are not cleared. | The extension cannot check what the clipboard holds without a wider permission, so clearing every time is the safe side. |
| Copy feedback | The row says "Password copied for 30 s" or "Code copied for 30 s", with the chosen time. | The clear also removes anything copied in between, so the time has to be said where the copy happens. |
| Unlock and save, new login | Saved straight after unlock. The popup then shows "Saved the login for … to Personal" with Undo. | The button says what it does, and Undo covers a mistake. |
| Unlock and save, changed password | Nothing is written after unlock. The popup says so and the page shows the Update prompt. | Replacing a stored password without showing it can lock a person out of the account. |
| Open item | Opens the popup on that item's detail. If the browser cannot open the popup, the button is left out. | A button named "Open item" that shows the list does not do what it says. |

## Surfaces

| Topic | Decision | Reason |
| --- | --- | --- |
| No vault | The popup shows "No vault in this browser" with "Add a vault file", which opens the setup tab, and says that this version cannot create a vault. | The honest state: the extension only reads a vault made with the command-line tool. |
| Setup page | A full tab with one button that opens the file chooser. It never asks for the master password and says so. States: choose, adding, not a vault file, too large, browser could not store it, added, already has a vault. | The file chooser closes a popup, and the master password is asked for in the toolbar popup only. |
| Settings | Opens the extension's options page in a tab, from the footer of the popup's list, locked and no-vault views. | The settings need more room than 360 by 600 and must survive the popup closing. |
| Settings while locked | Everything is readable, nothing changes. "Save a copy" and "Remove" still work. The page never asks for the master password. | Lock and clipboard times are security settings; the copy is ciphertext, and removing needs no secret that the browser profile does not already give. Security review. |
| New item | "New login" opens a form inside the popup: name, username, password with Generate, website, vault. Logins only. | No app ships to hand off to, and saving a login is something the extension can already do. |
| Unsaved new login | Back and Cancel ask before discarding. Closing the popup discards the form; it is never written to storage. | Keeping a typed password outside the vault to survive a closed popup is not worth the exposure. |
| Open full vault, Edit | Removed from the popup and the item detail. They return when a desktop app or web vault exists. | No destination ships, and a dead link is worse than no link. |
| Desktop app unlock | The `locked-paired` state stays as a design for later and is not part of this build. | It needs a desktop app. |
| Never ask on this site | "More options" in the save and update prompts holds "Never ask on example.com" and "Saving settings". It covers the whole site, for save and update prompts. Filling is not affected. The login that raised the prompt is not saved. | One site-wide rule matches how fill suggestions already group addresses. |
| Undoing a never-ask | Three places: Undo in the prompt right after choosing it, "Ask again" on a notice in the popup when the tab is on that site, and "Ask again" in the list under Settings › Saving logins. | The person meets the undo where they notice the missing prompt. |
| Never-asked list | Site names are shown only while unlocked; locked shows the count. Removing the vault clears the list. | The list names sites a person has accounts on, and removing the vault must not be a way to read it. Security review. |
| Vault in this browser | Settings shows when the file was added and its size, with "Save a copy" and "Remove". The remove dialog says what is lost and offers the copy first. | Logins saved in the extension exist only in the browser's copy, so there must be a way out before deleting it. |
| Vault filter | Hidden when there is one vault. | Accepted as built. |

## Toolbar icon

State is shown by the shape of the mark, never by a padlock, a badge or a colour. The tooltip carries the same state in words.

| State | Art | Tooltip |
| --- | --- | --- |
| Locked, or no vault | The mark as drawn, on the charcoal tile | "Obsidian (locked)", "Obsidian (no vault)" |
| Unlocked | An open ring, face on, on the same tile | "Obsidian (unlocked)" |

| Size | Used for | Source |
| --- | --- | --- |
| 16, 19, 32, 38 | Toolbar: 16 and 32, plus 19 and 38 for browsers that ask for them | `assets/brand/favicon.svg`, `assets/brand/toolbar-unlocked.svg` |
| 48 | Extensions page | same flat art |
| 128 | Store listing and install dialog | `assets/brand/app-icon-rounded.svg`, `assets/brand/toolbar-unlocked-rounded.svg` |

Output: `assets/brand/platform/extension/locked-{16,19,32,38,48,128}.png` and `unlocked-{16,19,32,38,48,128}.png`. Rebuild with `python3 design/tools/platform_icons.py extension`. The manifest icons use the locked art, which is the brand icon.

## Data needs

| Feature | Data | Rules |
| --- | --- | --- |
| Fill on this exact address only | One boolean per website on a login, off by default, stored with the item. | Passed as the exact-host argument of `fillsOn`. When on, the item is suggested and filled on that host only. It still appears in search and can be copied, and its detail says why fill is off on another address. |
| Recently used | One last-used time per item, stored encrypted with the vault. | Set on fill and on copying a password or code, not on viewing. The popup lists the three most recent that are not already suggested for the tab. The group is left out when empty. |
| Never-asked sites | A set of sites (registrable domains). | Checked before any save or update prompt, including while locked. Names are shown only while unlocked. How it is stored is a security decision. |
| Settings | Lock minutes, clipboard seconds or never, offer-to-save on or off. | Changed only while unlocked. Kept when the vault is removed. |

## Changes the build needs

1. `scripts/build.ts`: copy the twelve PNGs to `icons/`; `action.default_icon` is locked 16, 19, 32, 38; add the settings page and register it as `options_ui` with `open_in_tab`.
2. `src/background/lifecycle.ts`: set the toolbar icon and tooltip on every lock change and when a vault is added or removed; read the lock and clipboard times from settings; "never" schedules no clear.
3. `src/background/prompts.ts`: `afterUnlock` stores new logins only and leaves a changed password as an Update prompt; check the never-asked sites before offering; report "saved" or "update waiting" to the popup.
4. `src/frames/save-prompt.ts`: the More options menu, the "Not asking on this site" state with Undo, and "Open item" carrying the item so the popup opens on its detail.
5. `src/popup/popup.ts`: the no-vault view; Settings in the footer of the list, locked and no-vault views; the New login form over a message that reuses `vault.addLogin`; the three notices; the Recently used group; the exact-address switch; copy feedback with the time; no "Open full vault" or Edit.
6. `src/setup/setup.ts`, `src/pages/setup.html`: a visible button that opens the file chooser, since the hidden input shows no focus; the states and wording of the prototype; the link to Settings when a vault exists.
7. New settings page: as `extension-settings.html`, with controls disabled while locked.
8. `src/background/vault.ts`: store and pass the exact-host flag, record last-used times, hand out the encrypted store for "Save a copy", remove the vault and clear the never-asked sites with it.
9. Styles: `shared/base.css` now holds `.page`, `.setting` and the disabled switch; `shared/extension.css` holds the popup additions and the `.ext-page`, `.ext-sites` rules. The build already copies both files.

## Wording that must stay true

Engineering confirms each of these before it ships, or the wording changes:

- "Obsidian also locks when the computer locks and when the browser closes."
- "Empties the clipboard when the time is up, even if you have copied something else since."
- "A vault file is at most 256 MB."
- "Unless you moved it, the command-line tool keeps it at `~/.local/share/obsidian/vault.sqlite`", which is the Linux path; other systems need their own.
- "This version does not sync. Changes made with the command-line tool do not reach the browser's copy."

## Known limit

In a one-line list row the copy feedback is cut short when the item belongs to another site, and the row's hover actions cover its end. The full sentence is announced to screen readers. A wider place for this note is a later design task.
