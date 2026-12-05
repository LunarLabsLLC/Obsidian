# Revoke a device, and a Recovery Key that waits to be saved: design decisions

Engineering is changing revocation so that revoking a device also replaces the Recovery Key (#149, PR #224, upstream [Astra#99](https://github.com/ScalaStudios/Astra/pull/99)). This file designs the flow around that change, and answers #178 (the recovery kit that was never confirmed) with the same screen. It describes the prototypes in this folder. Nothing here is implemented by this file. Every row that touches security is a design proposal that stands only once engineering accepts it; the open ones are collected under "For engineering to decide".

Prototypes: `revoke-device.html` (desktop app: the device list, the confirmation, its errors, a revocation that did not finish, and the reminders) and `recovery-key.html` (the Recovery Key screen that comes first after an unlock). Every state is listed in `index.html` and opens with `?state=`. In the confirmation, the word `correct` is the right master password.

The Recovery Key screen is not a new screen. It is the sign-up kit screen, built by one shared builder, `shared/recovery.js`, which `onboarding.html` now uses too.

## The pattern

A Recovery Key that the person has not confirmed, or a revocation that has not finished, is a state of the account. It is not a state of a screen. So it survives a lock, a quit and a crash, and the app acts on it at one place: right after unlock.

| Account state after unlock | What comes first | Can the vault be opened first? |
| --- | --- | --- |
| A revocation was started and has not finished | "Finishing the revocation", then the new kit. If the server cannot be reached: "The revocation is not finished". | Yes, with a reminder. The kit the person already has still works. |
| A new Recovery Key was made by a revocation and is not confirmed | The kit screen with the new key | Yes, with reminders (proposal, see "For engineering to decide") |
| The sign-up kit was never confirmed (#178) | The kit screen with the same keys as at sign-up | No. The account has no saved kit at all, and it has not been connected to a server yet. |
| The stored key cannot be read | "Obsidian cannot show the new Recovery Key", then a newer key | Yes, with reminders |

The key is never "shown once". Obsidian keeps it on the device, sealed with the vault, until the person has saved the kit and proved it by typing four characters from the saved copy. Only then is the stored copy deleted.

## How it was checked

| Check | Result |
| --- | --- |
| Captures | 124 screenshots in headless Chromium 157: each of the 31 states of the two prototypes in dark and in light, at 1280 by 800 and at 390 wide with touch. No console error and no page error in any of them. Every state was looked at in at least one theme at each width. |
| Automated accessibility | axe-core 4.10.2 with the WCAG 2.0, 2.1 and 2.2 A and AA rules: all 31 states in both themes at both widths. 124 runs, no violation. A run with two planted faults (a field without a label, an error in a low-contrast colour) reported both, so the rules do run. |
| Keyboard | The whole flow was driven by keyboard only in headless Chromium, at 1280 and at 390: open the confirmation, submit it empty, submit a wrong password, close it with Escape, revoke, try Escape while revoking, land on the kit screen, continue before saving, save, check with the old kit's characters, check with the new ones, return to the device list. Then the four after-unlock screens and the two reminders. 20 expectations at each width, all met, no page error. The focus orders below are the recorded ones. |
| Sign-up kit after the shared builder | The 13 states of `onboarding.html` were captured on this branch and on main, in both themes at both widths: 52 pairs. 51 are identical pixel for pixel. The one that is not, `theme-system` in dark at 1280, also differs between two captures of main, and a second capture of this branch is identical to main's. The kit and check steps were also driven in the browser: continue before saving, save, a wrong check, a right check, Back. Seven expectations, all met. |
| Existing prototypes | The seven other prototypes that load `shared/security.js` or `shared/vault.js` (`desktop-vault.html`, `web-vault.html`, `tablet.html`, `mobile-app.html`, `security-center.html`, `share-links.html`, `ssh-keys.html`) were compared with main the same way: 141 states, 564 pairs. 555 are identical on the first capture. The other nine are identical on a second capture of both sides, so they are capture noise, not a change. |
| Not checked | A real screen reader. The roles, names and live regions below are what the markup declares, not what a screen reader was heard to say. Nothing was run in a real desktop build, on a phone or in the extension; those surfaces are described under "Other surfaces", not drawn. |

## The flow

| Step | States | What happens |
| --- | --- | --- |
| 1. Choose the device | `devices` | Security Center, "Devices and sign-ins". Each device other than this one has a "Revoke" button. |
| 2. Confirm | `revoke`, `revoke-empty`, `revoke-wrong`, `revoke-offline`, `revoke-key-waiting` | A dialog names the device, says what revoking does and does not do, says the Recovery Key is replaced, and asks for the master password. |
| 3. Revoke | `revoking`, `revoke-failed`, `revoke-unfinished` | The dialog stays open and cannot be closed while the revocation runs. |
| 4. New kit | `key`, `key-unsaved`, `key-saved` | The Recovery Key screen with the new key and the whole kit. |
| 5. Check | `check`, `check-wrong`, `check-failed` | Type the last four characters of the Recovery Key from the saved copy. |
| 6. Done | `done` | What to do with the old kit, what old backups need, and what to do if the device was stolen. |
| Later | `vault-key-waiting`, `attention-key-waiting`, `devices-key-waiting`, `recovery-key-waiting`, `resume-key` | If the person opened the vault first, reminders stay until the kit is saved, and the kit screen comes back at each unlock. |
| Interrupted | `resume-finishing`, `resume-failed`, `vault-unfinished`, `attention-unfinished`, `devices-unfinished` | The next unlock finishes the revocation, or says that it is not finished. |

## Decisions

| Topic | Decision | Reason |
| --- | --- | --- |
| Where it starts | The existing "Revoke" button on a device row in the Security Center. No new entry point. | A person looking for a lost phone goes to the list of devices. The list already exists. |
| The confirmation | A dialog with the device name in the title, the device's last activity under it, and three facts, each with an icon: it stops syncing, it keeps what it has, the Recovery Key is replaced. | Under stress people read the title and the button. The title names the device so the wrong one is not revoked. The three facts are short enough to be read, and the third is the one that surprises. |
| "Cannot erase" | The second fact says revoking cannot erase the device. | It is true, and a person who believes the stolen phone is now empty will not change the passwords on it. |
| The Recovery Key before the click | The dialog says the Recovery Key is replaced and the saved kit stops working, before anything happens. The field hint repeats the reason. | The replacement cannot be undone. Learning it afterwards would feel like a penalty for doing the right thing. |
| Re-authentication | The master password, typed, every time. No biometric and no "remember for a while". | Revoking changes how the account is recovered. A person who finds an unlocked laptop should not be able to do it. It is also the guard against a careless click: the red button does nothing without the password. Proposal, engineering decides. |
| Focus in the dialog | Focus starts in the password field. Enter in an empty field revokes nothing and says so. | The design system puts focus on the first field of a dialog. With a required password, the destructive button cannot be reached by one stray Enter. |
| No typed device name | The person does not type the device name to confirm. | The password already stops a careless click, and typing a name on a phone keyboard while a device is being stolen is cost without safety. |
| While it runs | The button reads "Revoking" with a spinner. Cancel, Close and Escape are off. One line says to keep Obsidian open. | Closing the app in the middle is the one thing the person can do wrong here. If they do it anyway, the interrupted flow below takes over. |
| Three kinds of failure | The copy always says what changed: "nothing was revoked" (wrong password, offline, server did not answer), or "not finished" (it started, the device can still sync). | "Something went wrong" is useless after a theft. The person needs to know whether the phone is out or not. |
| When the key is shown | Only after the revocation is in force. | Until then the old kit still works. A kit for a revocation that may never finish would leave two kits and no way to know which one is valid. |
| One kit screen | The new key is shown on the sign-up kit screen: the same layout, Save kit, Print, and the same check. | It is the screen people have already used once, and it is one component to keep correct. |
| What differs from sign-up | A line above the heading that says why the screen is here. "New" and "Not changed" on the two keys. A "Made" line on the kit. A dated file name. "Open my vault first". A note that the screen comes back. | Each one answers a question the sign-up screen never raises: why am I seeing this, which key changed, which paper is the current one, can I do this later. |
| The Secret Key in the new kit | The kit prints the Secret Key again, marked "Not changed". | One complete kit replaces the old one. A person should never have to keep half of an old kit. |
| Telling kits apart | The kit carries "Made: 2 Dec 2026 · replaces earlier kits", and the file is named `obsidian-recovery-kit-2026-12-02.txt`. | Two printed kits in one drawer look the same. The date is what tells the person which to keep. |
| A confirmation that survives a careless click | Three steps. "I saved it, continue" does nothing until Save kit or Print was used. Then the person types the last four characters of the Recovery Key from the saved copy. Only then does Obsidian delete its own copy. | A checkbox proves a click. Typing four characters from the copy proves that a copy exists and can be read. The old kit's characters do not match, so it also proves it is the new kit. |
| Mismatch in the check | One message for every mismatch, and it names the most likely cause: the old kit. | The app does not need to remember anything about the old key to be helpful. |
| The key stays until confirmed | The key is kept on the device until the check passes. Locking, quitting or a crash does not lose it. The screen says so. | The brief: no "shown once and gone". It also removes the reason to hurry, which is when people skip saving. |
| "Open my vault first" | Offered on the new kit after a revocation. Not offered on the sign-up kit. | After a theft the first need is the vault: to change the email and bank passwords. Blocking the vault behind a printer would push people to click through. At sign-up there is nothing in the vault yet. Proposal, engineering decides. |
| Reminders | While the new kit is not saved: a banner above the item list, an entry under "Needs attention", and the "Recovery kit" row reads "Not saved yet". None can be dismissed. | The old kit is dead and the new one exists only on this device. That is the most fragile moment of the account, so it stays visible wherever the person works. |
| Old kit and old backups | Explained on the last screen, after the new kit is safe. The kit screen itself only says that the old kit no longer recovers the account. | During the stressful part the screen has one job. The detail about backups is needed once, when deciding what to do with the old paper. |
| Advice after a theft | The last screen says the device keeps the items it had and that the most important passwords should be changed, and when to change the master password. | Revocation is where the app has the person's attention. It makes no claim that the stolen copy is gone. |
| Interrupted revocation | The next unlock finishes it before anything else, then shows the kit with a line that says when it finished. If the server cannot be reached, the screen says the device can still sync, and offers "Try again" and "Open my vault". | The person started something important and may not know whether it happened. The app tells them at the first moment it can. |
| Not finished, in the app | A red banner above the item list, an entry under "Needs attention", and the device row reads "Not revoked yet" with "Try again". Obsidian also tries again at each unlock and at each sync. | The device is still in. That is an error state, so it uses the danger status, with an icon and words. |
| The old kit while not finished | The copy says "Keep the recovery kit you have until Obsidian shows you a new one." | Until the revocation is in force the old kit is the only kit. |
| After the revocation | The device leaves the device list. A line above the list says when it was revoked. "Recent sign-ins" keeps its history. | The list answers "what can reach my account now". A greyed-out row would make people ask whether it worked. |
| A stored key that cannot be read | A screen that says so and makes a newer key after the master password is typed. | A dead end here would leave the account with no kit at all. |
| Counts | "Needs attention" counts the waiting key or the unfinished revocation. "Devices and sign-ins" counts a device that is not revoked yet. "Recovery" counts a kit that is not saved. | The counts are what people scan. |
| Lock on the kit screen | The kit screen has a "Lock Obsidian" button in its bar, and the idle lock applies to it again. | The screen shows both keys. Because the key now survives a lock, the ten-minute grace that #209 gives the idle lock on this screen is no longer needed. |

## The sign-up kit that was never confirmed (#178)

The same screen answers #178. State `resume-signup`.

| Topic | Decision | Reason |
| --- | --- | --- |
| After unlock | If the sign-up kit was never confirmed, the kit screen comes first, with the same Secret Key and Recovery Key that were made at sign-up. | The keys are still sealed in the store. Showing them again loses nothing and needs no new key. |
| Why it is here | A line above the heading: "Obsidian locked before this kit was saved. These are the same keys that were made when you created the account on 2 Dec 2026." | Without it the person may think a second kit was made and that the first notes are wrong. |
| The rest of the screen | The sign-up copy, unchanged. The step line still reads "Step 2 of 5 · Recovery kit". | It is the same step of the same sign-up, picked up again. |
| No way round | No "Back", no "Open my vault first", no discard. After the check the flow goes on to the next sign-up step. | An account whose kit was never saved must not start to fill with items. Deleting an unfinished local account is a different action and belongs on the lock screen, outside this flow. |
| The note | "These keys stay on this device until you confirm you saved them. This screen comes back each time you unlock." | It says what happens if the lock comes again. |

## Copy: the confirmation

| Place | Text |
| --- | --- |
| Row button | Revoke. Accessible name: "Revoke Phone (Android)". |
| Title | Revoke Phone (Android)? |
| Under the title | Active today. |
| Fact 1 | It stops syncing and gets nothing new from your account. |
| Fact 2 | It keeps what it already has. Revoking cannot erase a device. |
| Fact 3 | Your Recovery Key is replaced. Obsidian shows you a new recovery kit next, and the kit you saved before stops working. |
| Fact 3, while a new key waits | Your Recovery Key is replaced again. The key that is waiting to be saved is dropped, and Obsidian shows you a newer kit next. Save only the newest. |
| Field | Master password |
| Hint | Asked again because revoking replaces your Recovery Key. |
| Buttons | Cancel · Revoke device |
| Empty | Enter your master password to revoke this device. |
| Wrong password | That password did not match, and nothing was revoked. Check Caps Lock and your keyboard layout. |
| Offline | **This device is offline.** Revoking needs a connection to vault.example.org. Nothing has changed. Reconnect and choose Revoke again. |
| Running | Button: Revoking. Line: Revoking Phone (Android). Keep Obsidian open until this finishes. |
| Server did not answer | **Phone (Android) was not revoked.** vault.example.org did not answer, and nothing has changed. Check your connection and try again. Button: Try again. |
| Connection lost part-way | Title: Phone (Android) is not revoked yet. **The revocation is not finished.** The connection to vault.example.org dropped part-way, so that device can still sync. Obsidian finishes it the next time it reaches the server. Keep the recovery kit you have until Obsidian shows you a new one. Buttons: Close · Try again. |

## Copy: the new kit

| Place | Text |
| --- | --- |
| Bar | New Recovery Key · Step 1 of 2 · Save the kit. Button: Lock Obsidian. |
| Above the heading, right after revoking | **Phone (Android) is revoked.** It stopped syncing today at 16:02. |
| Above the heading, after a finished interruption | **Phone (Android) is revoked.** The revocation you started at 16:02 finished today at 16:21. |
| Above the heading, at a later unlock | **You revoked Phone (Android) on 2 Dec 2026.** Its new recovery kit has not been saved yet. |
| Above the heading, after an unreadable key | **A new Recovery Key was made today at 16:30.** It replaces the one that could not be read. |
| Heading | Save your new recovery kit |
| Lead | Revoking a device replaces your Recovery Key, so the revoked device cannot use what it knew about the old one. |
| Recovery Key | New. It recovers your account by itself if you forget your master password. |
| Secret Key | Not changed. It is in this kit again, so this kit replaces the old one completely. |
| Warning | The kit you saved before no longer recovers this account. Until you save this one, you have no working recovery kit. |
| Buttons | Save kit · Print · I saved it, continue · Open my vault first |
| After saving | Saved as obsidian-recovery-kit-2026-12-02.txt |
| After printing | Sent to the printer |
| Continue before saving | Save or print the kit before you continue. |
| Note | The new key stays on this device until you confirm you saved it. This screen comes back each time you unlock. |
| Kit, first line | Made: 2 Dec 2026 · replaces earlier kits |

## Copy: the check and the last screen

| Place | Text |
| --- | --- |
| Bar | New Recovery Key · Step 2 of 2 · Check the kit |
| Heading | Check your new kit |
| Lead | Open the kit you just saved and enter the last four characters of its Recovery Key. This confirms the copy is readable and that it is the new kit. |
| Field | Last four characters of the Recovery Key |
| Mismatch | That does not match the new Recovery Key. Check the last group in the kit you saved today. The kit from before has a different key. |
| Buttons | Show the kit again · Confirm |
| Could not be recorded | **Obsidian could not record that you saved the kit.** The new key is still kept on this device. Try again. Button: Try again. |
| Last screen, status | Saved and checked |
| Last screen, heading | Your new recovery kit is saved |
| Last screen, lead | Obsidian has deleted its copy of the new Recovery Key. From now on the key exists only in the kit you saved. |
| Group 1 | The kit you saved before |
| Group 1, fact 1 | Its Recovery Key no longer recovers your account. |
| Group 1, fact 2 | Backup files made before today that open with the Recovery Key still need the old key. The new key does not open them. |
| Group 1, fact 3 | If you keep such backups, write “Replaced 2 Dec 2026” on the old kit and keep it with them. If you have none, destroy the old kit. |
| Group 2 | If the device was lost or stolen |
| Group 2, fact 1 | It keeps the items it already had. Change the passwords that matter most, starting with email and banking. |
| Group 2, fact 2 | If someone could know your master password, change it in Settings › Security. |
| Buttons | Open vault · Back to devices |

## Copy: after unlock

| Place | Text |
| --- | --- |
| Finishing, heading | Finishing the revocation |
| Finishing, lead | You revoked Phone (Android) today at 16:02, and Obsidian closed before the revocation finished. |
| Finishing, progress | Reaching vault.example.org. This takes a moment. |
| Not finished, heading | The revocation is not finished |
| Not finished, lead | You started it today at 16:02, and Obsidian closed before it went through. |
| Not finished, banner | **Phone (Android) can still sync.** vault.example.org could not be reached, so the revocation has not reached the server. |
| Not finished, fact 1 | Obsidian tries again each time you unlock and each time it syncs. |
| Not finished, fact 2 | Keep the recovery kit you have until Obsidian shows you a new one. |
| Not finished, buttons | Try again · Open my vault |
| Unreadable, heading | Obsidian cannot show the new Recovery Key |
| Unreadable, lead | Make a new Recovery Key. It replaces the one that cannot be read, and Obsidian shows you its kit next. |
| Unreadable, banner | **The copy kept on this device is damaged.** The key made when you revoked Phone (Android) cannot be read, so it cannot be saved. |
| Unreadable, field and hint | Master password · Asked again because this replaces your Recovery Key. |
| Unreadable, wrong password | That password did not match, so no new key was made. Check Caps Lock and your keyboard layout. |
| Unreadable, buttons | Make a new Recovery Key · Open my vault first |
| Sign-up kit, above the heading | **Obsidian locked before this kit was saved.** These are the same keys that were made when you created the account on 2 Dec 2026. |
| Sign-up kit, note | These keys stay on this device until you confirm you saved them. This screen comes back each time you unlock. |

## Copy: reminders

| Place | Text |
| --- | --- |
| Above the item list, key not saved | **Your new Recovery Key is not saved.** The kit you saved before no longer works. Save the kit |
| Above the item list, not revoked yet | **Phone (Android) is not revoked yet.** It can still sync. Try again |
| Needs attention, key not saved | **Your new Recovery Key is not saved.** It was made when you revoked Phone (Android) today at 16:02. The kit you saved before no longer recovers this account. Button: Save the kit. |
| Needs attention, not revoked yet | **Phone (Android) is not revoked yet.** The revocation you started today at 16:02 has not reached vault.example.org, so that device can still sync. Obsidian tries again each time it syncs. Button: Try again. |
| Device row, not revoked yet | Status: Not revoked yet. It can still sync. Active today. Button: Try again. Accessible name: "Try again to revoke Phone (Android)". |
| Above the device list, after revoking | Phone (Android) was revoked today at 16:02. |
| Recovery kit row, not saved | Status: Not saved yet. Made on 2 Dec 2026 when Phone (Android) was revoked. The kit you saved before no longer recovers this account. The new key stays on this device until you confirm you saved it. Button: Save the kit. |
| Recovery kit row, saved | Status: Saved. Made on 2 Dec 2026 when Phone (Android) was revoked. You confirmed you kept a copy. Button: Replace. |

## Focus, keyboard and screen readers

| Surface | Behaviour |
| --- | --- |
| Device row | The button reads "Revoke" and is named "Revoke Phone (Android)", so a list of buttons tells the devices apart. |
| Confirmation, order | Opens with focus in "Master password". Tab: Show master password, Cancel, Revoke device, Close. The dialog is modal and named by its title. |
| Confirmation, facts | The three facts are a list before the field, read in order with the rest of the dialog. They add no tab stop. The field is described by its hint. |
| Confirmation, keys | Enter in the field submits. Escape and Close cancel and return focus to that device's "Revoke" button. |
| Confirmation, errors | Empty and wrong password keep focus in the field, set `aria-invalid`, select the typed text, and show the message in place of the hint. The message has `role="alert"` and the field is described by it. Typing clears it. |
| Confirmation, offline | Focus starts on Cancel. The reason is a `role="status"` banner. The field and "Revoke device" are disabled. |
| Revoking | Focus moves to the button, which is `aria-busy` and reads "Revoking". The line under the field is `role="status"`. Cancel and Close are disabled and Escape does nothing. |
| Server did not answer | A `role="alert"` banner at the top of the dialog. Focus moves to "Try again". The password is still in the field, so one Enter tries again. |
| Connection lost part-way | The title changes to "Phone (Android) is not revoked yet". A `role="alert"` banner. Focus moves to "Try again"; "Close" replaces "Cancel". |
| Kit screen, arrival | Focus moves to the heading. The heading is described by the line above it, so "Save your new recovery kit" is followed by "Phone (Android) is revoked. It stopped syncing today at 16:02." |
| Kit screen, order | Save kit, Print, I saved it, continue, Open my vault first, Lock Obsidian. |
| Kit screen, saving | Focus stays on the button that was used. "Saved as …" appears in a `role="status"` element. "Save kit" stops being the primary button and "I saved it, continue" becomes it. |
| Kit screen, continue before saving | Focus moves to "Save kit" and "Save or print the kit before you continue." is shown with `role="alert"`. |
| Kit preview | A `figure` named "Recovery kit preview" with a description list. Each key is split into groups so it is read group by group. |
| Check, order | Focus moves to the heading. Tab: the four-character field, Show the kit again, Confirm, Lock Obsidian. Enter in the field confirms. |
| Check, mismatch | Focus stays in the field, the text is selected, `aria-invalid` is set, and the message has `role="alert"`. The letter O is read as zero, as on the lock screen. |
| Last screen | Focus moves to the heading. The two groups are sections named by their `h2`. Tab: Open vault, Back to devices, Lock Obsidian. |
| After unlock | Each screen has one `h1` and focus moves to it. "Reaching vault.example.org" is `role="status"`. "Phone (Android) can still sync." is `role="alert"`. Not finished, Tab: Try again, Open my vault, Lock Obsidian. Unreadable, Tab: Master password, Show master password, Make a new Recovery Key, Open my vault first. |
| Sign-up kit after unlock | Tab: Save kit, Print, I saved it, continue. There is no fourth control. |
| Reminders | Banners are `role="status"`. Their action is a real button inside the sentence: "Save the kit", "Try again". The banner above the item list comes before the search field in the tab order. |
| Colour | No state is told by colour alone: every banner and status has an icon and words. "Not revoked yet" uses the danger status, "Not saved yet" the warning status. |
| Targets | At desktop density every control in the two prototypes is at least 24 by 24 px, the WCAG 2.2 AA minimum. The actions inside a sentence are inline. Phone layouts use the 44 px controls of the mobile prototypes. |
| Motion | The dialog rising in and the spinners. Both follow the reduced-motion setting of the shared styles. |

## Error and interrupted states

| What happened | What changed | What the person sees | Way out |
| --- | --- | --- | --- |
| No password typed | Nothing | Message under the field | Type the password |
| Wrong password | Nothing | Message under the field, text selected | Type again |
| This device is offline | Nothing | Banner in the dialog, controls disabled | Cancel, reconnect, choose Revoke again |
| Server did not answer | Nothing | Banner in the dialog, "Try again" | Try again, or Cancel |
| Connection lost part-way | The revocation started. The device can still sync. The old kit still works. | Banner in the dialog, then reminders in the vault, under Needs attention and on the device row | Try again. Obsidian also tries at each unlock and each sync. |
| The app quit while revoking | The same as above, or the revocation finished without the kit being shown | At the next unlock: "Finishing the revocation", then the kit, or "The revocation is not finished" | Automatic, then Try again |
| The app quit on the kit screen | The device is revoked. The key is kept. | At the next unlock: the kit screen with "You revoked Phone (Android) on 2 Dec 2026." | Save the kit |
| Continue before saving | Nothing | Message next to Save kit | Save or print |
| Wrong characters in the check | Nothing. The key is kept. | Message under the field | Type the characters from the new kit, or Show the kit again |
| The confirmation could not be recorded | Nothing. The key is kept. | Banner on the check screen | Try again |
| The stored key cannot be read | The device is revoked. No kit can be shown. | "Obsidian cannot show the new Recovery Key" | Type the master password to make a newer key |

## Other surfaces

Only the desktop app is drawn. The others follow the same states and the same copy.

| Surface | How the flow maps |
| --- | --- |
| Mobile app | The device list is the compact Security Center of `mobile-app.html`. The confirmation is a full-height sheet with the same three facts and the password field above the keyboard; the two buttons are full width, "Revoke device" last. The kit screen is a full page: the reason line, the heading, the two keys, the warning, Save and Print, then the kit preview below the fold, as at 390 in the prototype. "Save kit" opens the system share sheet, "Print" the system print dialog. The check uses the same four-character field with capitals on. Biometric unlock is not accepted for the confirmation. |
| Tablet | The desktop layout: dialog over the three-column vault, kit screen with the preview beside the text in landscape and below it in portrait. |
| Browser extension | Never in the toolbar popup, which closes when it loses focus. The flow runs in a full extension tab with the desktop layout, opened from wherever the extension lists devices and from every reminder. While a kit is not saved, the popup shows one row above the item list, "Your new Recovery Key is not saved", that opens that tab. After unlock in the popup, the same row is shown instead of the kit screen, and the items stay usable only if engineering allows the vault to be opened first. |
| Web vault | The threat model keeps changes to recovery out of the web vault. The web vault lists devices without "Revoke" and says where it can be done: "To revoke a device, use an Obsidian app or the browser extension." It cannot show a waiting key, because the key is kept on the device that revoked. |
| Command line | `obsidian device revoke` prints the new key once (PR #224). The same rule should hold there: keep the key until it is confirmed, or write it to a kit file. PR #224 lists this as an open item. |

## Changes to existing screens

| Screen | Change |
| --- | --- |
| Sign-up kit and check (`onboarding.html`) | Built by `shared/recovery.js`. No change to what is drawn. |
| Security Center, device row | The "Revoke" button is named with its device and opens the confirmation. A device can read "Not revoked yet" with "Try again". A revoked device leaves the list. |
| Security Center, Needs attention | Can show an entry for a waiting key or an unfinished revocation, above the findings. |
| Security Center, Recovery | The "Recovery kit" row can read "Not saved yet" with "Save the kit", and says when and why the kit was made. |
| Vault, item list | Can show one banner above the search field. |
| Desktop app text | The kit warning in the desktop build says the keys are shown only this one time. With this design that is no longer true and the sentence should go. The same holds for "shown once" in the key hierarchy notes. |

## Facts the copy relies on

| Copy | Fact | Source |
| --- | --- | --- |
| "Your Recovery Key is replaced." | A revocation is refused unless it replaces the Recovery Key. | PR #224 |
| "the revoked device cannot use what it knew about the old one" | The revoked device held the backup authenticator and the recovery sealing key that belong to the old Recovery Key. | #149, PR #224 |
| "It keeps what it already has. Revoking cannot erase a device." | Revocation cannot erase copies the device already holds. | PR #224, ADR 0011 |
| "Backup files made before today … still need the old key." | Backups made before a revocation open only with the Recovery Key they were made under. | PR #224 |
| "The new key stays on this device until you confirm you saved it." | The store keeps a sealed pending Recovery Key and can return it after unlock. | `pending_recovery_key` in `obsidian-vault` |
| "Obsidian has deleted its copy of the new Recovery Key." | Confirming removes the pending key from the store. | `confirm_recovery_key` in `obsidian-vault` |
| "Obsidian tries again each time you unlock" | A pending rotation is finished on unlock. | `rotation_pending`, `finish_on_unlock` in `obsidian-vault` |
| "The kit you saved before no longer recovers this account." | Assumed to follow from the replacement. | Engineering to confirm |
| "Secret Key: Not changed." | Assumed. | Engineering to confirm |
| "and each time it syncs" | Proposed. | Engineering to decide |

## For engineering to decide

These touch security. The prototypes show a proposal for each so the flow can be judged; none is settled by design.

| Question | What the prototype shows |
| --- | --- |
| Who makes the key, and when is it shown? PR #224 expects the app to make and show a key before revoking. Astra#99 has the core make it, keep it until confirmed, and return it from the revocation. | The Astra#99 shape: the key is shown only after the revocation is in force, and the core keeps it until confirmed. |
| May the vault be opened while a replacement key is not confirmed? Today the store refuses to sync in that state. | "Open my vault first" opens the vault with reminders, and the vault syncs. If sync has to stay off, the reminder must say so, and the button should read "Open my vault without syncing". |
| May a second device be revoked while a key waits? A stolen bag can hold two devices. | Yes. The waiting key is dropped and only the newest key is shown. |
| Which credential confirms a revocation? | The typed master password, every time. No biometric. |
| Can the app tell "nothing changed" from "started, not finished"? | The copy depends on it. Every error says which one it is. |
| Is an unfinished revocation retried at each sync as well as at unlock? Can it be cancelled? | Retried at both. No cancel is offered. |
| Does the old kit keep working until the revocation is in force? | The copy says to keep the old kit until a new one is shown. |
| Does a revocation leave the Secret Key unchanged? | The kit says "Not changed" and prints it again. |
| Restoring a backup made before a revocation needs the old key. Such a file cannot be told from one forged by the revoked device, which is the attack #149 closes. Should restore refuse it, or warn? | Not drawn. The last screen only says that old backups need the old key. A restore-time warning needs its own design once an app can make Recovery Key backups. |
| No app surface makes Recovery Key backups today. Should the two backup sentences on the last screen ship now, or with the first such surface? | They are shown. |
| Can another device of the same account know that a key waits on this one? | Not drawn. Reminders appear only on the device that holds the key. |
| When the stored key cannot be read, can a newer key be made with the master password alone? | Yes, after the master password. |
| Should the kit carry a "Made" line and a dated file name? | Yes. It changes the kit text. |
| May the idle lock apply on the kit screen again, now that the key survives a lock? | Yes. |
| Does the mobile kit screen need the system's protection against screenshots and the app switcher preview? | Not drawn. It should match the sign-up kit screen. |

## Not prototyped

- Mobile, tablet, extension and web vault layouts. They are described above.
- Revoking several devices in one step.
- Revoking this device, which is "Sign out".
- A device revoked by another device: what the revoked device shows, and what the other devices of the account show when the Recovery Key was replaced elsewhere.
- Restoring a backup that needs an old Recovery Key.
- Organization policies on who may revoke.
