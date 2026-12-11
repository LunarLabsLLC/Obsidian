# Browser extension: design decisions

These decisions close the design gaps reported against the first extension build (PR #103). They describe the prototypes in this folder. Nothing here is implemented by this file, and a decision marked "security review" stands only once engineering accepts it.

A review of the running build from PR #114 (Chromium, light and dark, real toolbar popup) changed some rows below and added "Changes after the build review". The prototypes are not redrawn for those changes; where a prototype and this file differ, this file is right.

A review of the running build from PR #130 (Chromium 157, headless, light and dark), which fixes the boundary findings #126, #127 and #128, replaced the two "Unlock and save" rows with "Unlock with a login waiting", added the two inline menu rows at the end of Surfaces, and added "Changes after the boundary review". The prototypes are not redrawn for these either.

A second review of the PR #130 build, at 22c785b with those changes in it (Chromium 157, headless in light and dark, and one headed run on a private display for the toolbar popup over the page prompt), answered the six questions that PR left for design. It added the "New login, saved" row, changed the "New login, website" row, and added "After the review of the boundary build". Where that section and an older one differ, that section is right.

A third review of the PR #130 build, at a10ac78 (Chromium 157, headless, light and dark, beside a build of main for comparison), looked at what the capture rules of #126 and the frame rule of #128 show the person: a password typed while it is shown, a sign-in button outside a form, a username the person did not type, and a login inside a frame. It added the last five rows of Surfaces and "After the review of the capture rules". The prototypes are not redrawn for these.

A fourth review of the PR #130 build, at 9349217 (Chromium 157, headless, light and dark), looked at the save prompt after the second security re-review fixed its frame at 320 by 400 pixels: every state of the prompt, the new "Already saved" state, the list for several saved logins, and a second account on a site with one saved login. It changed the "Save prompt, username" and "Save prompt, login already saved" rows, added the four "Save prompt" and "Update prompt" rows after them, and added "After the review of the prompt states". Where that section and an older one differ, that section is right. The prototypes are not redrawn for these.

Prototypes: `extension-popup.html`, `extension-save-prompt.html`, `extension-inline-menu.html`, `extension-setup.html`, `extension-settings.html`, and `extension.html` for all of them over a sample page.

## Defaults

| Topic | Decision | Reason |
| --- | --- | --- |
| Auto-lock | 15 minutes without keyboard or pointer use. Choices: 1, 5, 15 minutes, 1 hour, 4 hours. No "never". | Long enough to finish a sign-in, short enough that an unattended browser locks; a password manager that never locks is not offered. |
| Clipboard | Copied passwords and one-time codes are cleared after 30 seconds, whatever the clipboard holds by then. Choices: 30 seconds, 1 minute, 2 minutes, never. Usernames are not cleared. | The extension cannot check what the clipboard holds without a wider permission, so clearing every time is the safe side. |
| Copy feedback | The row says "Password copied for 30 s" or "Code copied for 30 s", with the chosen time: "for 30 s", "for 1 min", "for 2 min". With "never" it says "Password copied" and no time. The line is never cut short: the name of the login gives way to it. | The clear also removes anything copied in between, so the time has to be said where the copy happens. |
| Copy from a login for another place | Copying from a login that does not fill on this tab adds a warning between the list and the footer: "This login is for **mail.example**, not this site. Check where you paste it." It stays until it is dismissed, another copy replaces it or the popup closes. A login that fills on this tab gets no warning. | The row line lasts 1.5 seconds and is drawn as a success. A warning about where the password is about to go is neither, and it does not fit in a one-line row. |
| Pick that fills nothing | When a pick in the popup fills nothing, the popup stays open and a warning sits above the list: "Obsidian could not fill on this page. The sign-in form may be in a part of the page that Obsidian does not fill. Copy the username and the password from the login instead." The last sentence names only what the login holds: the username, the password, or both. The row keeps its username and its focus, and its copy buttons are used as before. Pressed from the item's detail, the same warning sits under Fill. It is said once to a screen reader, stays until the popup closes and is out of the way while a search is typed, as the other notices are. | The answer used to replace the username for 1.5 seconds, in the colour of "Password copied". A person looking at the page missed it, and a failure read as a success. |
| Unlock with a login waiting | Unlocking never writes to the vault, and the popup button always reads "Unlock". After unlock every waiting login is checked against the vault: a new login becomes "Save this login?" on its page, a changed password becomes "Update saved password?", and a login that is already saved is dropped. This is the same on the active tab and on every other tab. A waiting login is dropped when its tab closes. Security review. | While locked the extension cannot tell a new login from a changed or an already saved one, so "Unlock and save" named an outcome it could not know: in the build the same button ended in "Nothing was changed" for a changed password. Neither the locked prompt nor the popup shows the username, so the earlier rule wrote a login the person had not been shown, and always to Personal. The Save prompt shows the name, username, password, website and vault before anything is written. The review in #127 asked for this. It costs one more press than saving straight after unlock. |
| Countdown for a waiting login | The time in "It is held in memory for 4:55 more" counts down on screen every second and is never inside a live region. A screen reader is told three things and nothing else. When the popup opens: the whole sentence, once, with the time in words, "4 minutes 55 seconds". While it stays open: one short line at 4, 3, 2 and 1 minutes, at 30 seconds and at 10 seconds, "The login for **new.example** is held for 2 minutes more." At the end: the banner changes to "The login for **new.example** was dropped. Nothing was saved. To save it, sign in on the page again." and that sentence is said once. #377. | In the build the banner was a status region with the time inside it. Orca read out every second, over the person's own typing of the master password, and on opening it read the site name and not the sentence. A sighted person can glance at the time when they want to; the spoken lines give the same at the moments that matter, closer together near the end, when the login is about to go. At zero the banner stayed at "0:00 more", which no longer said what had happened. |
| Open item | Opens the popup on that item's detail. If the browser cannot open the popup, the button is left out. | A button named "Open item" that shows the list does not do what it says. |

## Surfaces

| Topic | Decision | Reason |
| --- | --- | --- |
| No vault | The popup shows "No vault in this browser" with "Add a vault file", which opens the setup tab, and says that this version cannot create a vault. | The honest state: the extension only reads a vault made with the command-line tool. |
| Setup page | A full tab with one button that opens the file chooser. It never asks for the master password and says so. States: choose, adding, not a vault file, too large, browser could not store it, added, already has a vault. | The file chooser closes a popup, and the master password is asked for in the toolbar popup only. |
| Settings | Opens the extension's options page in a tab, from the footer of the popup's list, locked and no-vault views. | The settings need more room than 360 by 600 and must survive the popup closing. |
| Settings while locked | Everything is readable, nothing changes. "Save a copy" and "Remove" still work. The page never asks for the master password. A locked setting is shown as a value in secondary text, not as a dimmed control: a select loses its arrow, and the switch has "On" or "Off" written beside it. | Lock and clipboard times are security settings; the copy is ciphertext, and removing needs no secret that the browser profile does not already give. Security review. The disabled text colour is 2.0:1 on the light canvas and 3.2:1 on the dark one, and Chromium draws a disabled select at 70% opacity on top of that, which is not readable. |
| Settings with no vault | The banner reads "**No vault in this browser.** Add a vault file and unlock it to change these settings." The settings are shown as when locked, and the never-asked note reads "No sites." | "Obsidian is locked. Unlock it from the toolbar popup" sends the person to a popup that has nothing to unlock. |
| New item | "New login" opens a form inside the popup: name, username, password with Generate, website, vault. Logins only. The vault choice is hidden when there is one vault. | No app ships to hand off to, and saving a login is something the extension can already do. |
| New login, website | The field starts with the tab's own scheme and host, so `http://` on an http page, and with the tab's port when the port is not the default for the scheme. The line under the field follows what is typed: "Fills on any address at example.com." for an address that can be filled on, "Without a website, this login is never suggested for filling." when the field is empty, and no line while the error shows. The error reads "Enter a website address, such as example.com, or leave this empty." | A login saved with an https address does not fill on an http page, so prefilling https on an http page makes a login that cannot fill where it was made. A hint that keeps naming the tab's site under a different or invalid address states something false. Since PR #130 the port decides the match for an IP address and for an exact address login, so leaving the port out has the same result: a login made on `127.0.0.1` with a port did not fill on the tab it was made on. |
| New login, saved | After Save the list shows "Saved the login for **new.example** to Personal." with Undo, as `banner status--success`. Without a website it reads "Saved **Name** to Personal." Undo removes the login and is announced as "Removed the saved login". The notice goes when the popup closes. | It answers a Save the person pressed in the popup and names the vault, which the form hides when there is one vault. It is not the notice that followed "Unlock and save", which is gone. |
| Unsaved new login | Back and Cancel ask before discarding. Closing the popup discards the form; it is never written to storage. | Keeping a typed password outside the vault to survive a closed popup is not worth the exposure. |
| Popup after a sign-in with no offer | On a tab where a sign-in got no save offer and the site has no saved login, "No saved login for **new.example**" gains one paragraph between its title and "New login for this site": "Obsidian made no offer to save the password entered here. It offers only a password that was hidden both while you typed or pasted it and when you signed in." The page tells the background that a sign-in was missed and nothing else: no username, password, field name or length. The background keeps the site and the time for that tab for five minutes at most; an offered sign-in, another site in the tab, a closed tab and a locked vault each drop it. The popup says nothing on a site that has a saved login, on a never-asked site or while offers are off. Nothing is drawn in the page and the toolbar icon does not change. | The first sentence does not say "the sign-in you just made": a press on "show password" with a password in the field raises the same flag before any sign-in, and the sentence has to be true then too. On a site with saved logins Obsidian cannot tell whether the login just used is one of them without comparing a value it did not accept. |
| Open full vault, Edit | Removed from the popup and the item detail. They return when a desktop app or web vault exists. | No destination ships, and a dead link is worse than no link. |
| Desktop app unlock | The `locked-paired` state stays as a design for later and is not part of this build. | It needs a desktop app. |
| Never ask on this site | "More options" in the save and update prompts holds "Never ask on example.com" and "Saving settings". It covers the whole site, for save and update prompts. Filling is not affected. The login that raised the prompt is not saved. The site name is written in full and wraps. | One site-wide rule matches how fill suggestions already group addresses. A rule that silences a site has to show which site. |
| Menus | A menu is never wider than its window less 16 pixels, and never wider than 320. A label that does not fit wraps; it is not cut with an ellipsis. | In the 320 pixel prompt frame a 320 pixel menu lost 8 pixels off the right edge. |
| Undoing a never-ask | Three places: Undo in the prompt right after choosing it, "Ask again" on a notice in the popup when the tab is on that site, and "Ask again" in the list under Settings › Saving logins. | The person meets the undo where they notice the missing prompt. |
| Never-asked list | Site names are shown only while unlocked; locked shows the count: "1 site. Unlock Obsidian to see or change it.", "3 sites. Unlock Obsidian to see or change them.", and "No sites." alone when the count is zero. Removing the vault clears the list. | The list names sites a person has accounts on, and removing the vault must not be a way to read it. Security review. "0 sites. Unlock Obsidian to see or change them." asks for an unlock that shows nothing. |
| Vault in this browser | Settings shows when the file was added and its size, with "Save a copy" and "Remove". The remove dialog says what is lost and offers the copy first. The copy is named `obsidian-vault-YYYY-MM-DD.sqlite` with the date of the person's own clock, not UTC, and the page then says "Download started: obsidian-vault-2026-12-03.sqlite". | Logins saved in the extension exist only in the browser's copy, so there must be a way out before deleting it. The page starts the download and is not told how it ends, so "Saved … to your downloads" claims more than it knows. |
| Vault filter | Hidden when there is one vault. | Accepted as built. |
| Popup height | 360 wide and 600 tall when the browser allows it. When the browser gives the popup less height, the popup takes that height: the top bar and the footer stay in view, the list or form between them scrolls, and the popup as a whole never scrolls. | On a 640 pixel tall screen Chromium gave the popup 560 pixels. The fixed 600 pixel page then scrolled inside it and Generator, New login and Settings were cut off. |
| Tooltips | A tooltip is hidden while the menu its button opened is showing. In a frame placed on a page, a tooltip opens towards the inside of the frame. | The "More options" tooltip showed behind its own menu, and the "Generate another" tooltip opened upwards out of the inline menu's frame and was cut off. |
| Inline menu, new password | First focus goes to "Use this password", at the moment set by "Inline menu, first moment". | Focus fell on "Generate another", so Enter replaced the password instead of using it. |
| Setup, "Vault added" | The small toolbar icon in step 1 has a 1 pixel outline in the default border colour. | The charcoal tile disappears on the dark canvas, and the step asks the person to find that icon. |
| Inline menu inside a modal dialog | The menu opens for a field inside the page's own modal dialog: the host is a child of that dialog and is shown as a manual popover, so the rows are drawn over the dialog, 320 wide and 4 px under the field, upward when there is no room. Escape in the field or in the rows closes the menu and leaves the dialog open; the next Escape is the page's. The menu goes away when the page closes the dialog, when a dialog in the chain stops being modal, and when anything else enters the top layer. A transform, filter or other effect the page puts on the dialog refuses the menu and shows the note, as on any other page. #131. | The dialog is where sign-in forms live on ordinary pages, and before this the menu opened behind it. Drawing it inside the dialog keeps the page's own Escape order and needs no new exposure: the menu is still watched every 100 ms and a pick still waits 500 ms, so the page cannot move or cover the rows unnoticed. An effect on the dialog is a containing block for the menu's own fixed frame, which would paint it moved or scaled, so that case stays refused. |
| Inline menu, not shown | The menu stays closed while the page has something open in the top layer (a popover, full screen, or a modal dialog other than the one holding the field, see "Inline menu inside a modal dialog") or an effect on the whole page. That is a security rule from #128 and it stays as built. The marker is still shown. Pressing it, or Arrow Down in the field, shows a note where the menu would be, above the field when there is no room under it: "Obsidian is not showing its menu because this page could hide or alter it. To fill, use the Obsidian button in your browser toolbar." The note keeps that place when the page scrolls or the window changes size. Focus returns to the field. The same note is shown when this rule closes a menu that was open, and when it refuses a pick made as the page hid the menu. The note is text only, is announced once, and goes away on Escape in the field or on the marker, on typing in the field, when the field and the marker lose focus, and when a menu opens. Security review. | In the build the marker did nothing in these cases and gave no reason, on a page with a small cookie popover, on a page with a filter on `<html>`, and for a sign-in form inside a modal dialog. A menu closed by a popover the page opened left focus on the page body. A control that is shown has to answer, and the toolbar popup is the place that still fills. |
| Marker and note under a moved container | The marker is drawn inside its field at the right edge, and the note 4 px under the field, whatever the page puts on an ancestor of the field: a transform, a filter, containment or anything else that makes the ancestor the box that fixed content is measured from. Both are drawn at the ancestor's scale, as the field is: in a container shown at 90% the marker is 25 px wide and 5.4 px from the field's edge. Both ride with a container that slides or grows in after they were placed. Their place in the page stays next to the field. No rule about the menu changes: it still hangs from the page root or from the field's modal dialog and is refused where #128 and #131 refuse it, so in a moved dialog the marker sits in the field and a press shows the note. A rotated or skewed ancestor is not handled. #368. | A card that slides in and a dialog centred with a translate are ordinary homes for a sign-in form. In the build the marker was drawn 155 px from its field on such a card, and outside the dialog, where it read as a stray button and gave the dialog scrollbars. The marker holds no secret and a press only asks for the menu, which keeps every refusal, so drawing it at the field gives the page nothing it did not have. Leaving the marker out under a transform would take away the one control that leads to the note and to the toolbar popup. |
| Inline menu, first moment | For as long as picks are ignored after the menu appears, the rows and "Use this password" do not react: no hover fill, no pressed state, the default pointer. Their text stays at full contrast. Focus is on the menu itself. When picks start to count, the first row or "Use this password" takes focus and shows the focus ring, and hover works. There is no message, countdown, spinner or dimming. The same wait starts again each time the menu moves, on a scroll or a resize, with the same look, and focus stays where it was. A pick that is still refused in that wait closes the menu and returns focus to the field, never to the page body. | The wait is a security rule from #128 and it stays. As built, the first row had the focus ring and the hover fill from the first frame, and a press or Enter during the wait did nothing with no sign of it; Arrow Down then Enter always lost the Enter. The wait is when the person should read the row, so the row is not dimmed. |
| Save prompt, username | "Save this login?" always has a "Username or email" field the person can type in, under Name. It starts with the username Obsidian read from the page, or empty. When it starts empty, the line under it reads "Obsidian only reads a username you type or paste on the page. Add it here to save it." and stays while the person types. An empty field is allowed and saves a login without a username. The prompt does not take focus from the page. The username never decides which prompt shows; see "Save prompt, which one shows". | Since #126 a username counts only if the person entered it key by key or Obsidian filled it. One the site put in the field, the browser filled, or the person picked from the browser's suggestions is read as empty. In the build the prompt then had no Username row at all, the login was saved without one, and the extension has no way to add it afterwards. The review of 22c785b offered this way out: show the person exactly which username will be stored. |
| Save prompt, login already saved | When a login saved for the site, one that fills on the page, has the password that was typed, the login counts as saved whatever the username, and no prompt is shown. After an unlock it is dropped with "**Example Bank** is already saved. Nothing was changed." When a captured value was pasted, the frame is shown all the same; see "Save prompt, already saved". Engineering's ruling on PR #130. | In the build a person whose site had put their saved username in the field, and who typed the saved password, was asked "Save this login?" with no username, where main asked nothing. A changed password was offered as a new login instead of "Update saved password?". The password-only step of a two-step sign-in has asked "Save this login?" for a saved login since before PR #130. |
| Save prompt, which one shows | Only the site and the typed password decide, never a username. No saved login that fills on the page: "Save this login?". One of them has the typed password: no prompt. Exactly one, with another password: "Update saved password?" naming it. Several, none with the typed password: "Update saved password?" with a list. A username or password dragged into its field is never offered. Engineering's rulings on PR #130; design does not change them. | A prompt chosen by a username the page can set would tell the page which usernames are saved, which is #126. A page can choose what a person drags into a field. |
| Save prompt, frame | The frame is 320 by 400 pixels in every state. Inside, every state is a title bar, a body and an action bar, the anatomy of the toolbar popup's forms. The two bars never move. The body takes the 312 pixels left and scrolls by itself when its content is taller. Action bars: Save has Not now and Save; Update has Not now and Update; Saved has Undo and Close, with "Open item" as a link in the body; Already saved and Login not saved have Close; Not asking has Undo and Close; Locked has Not now and Unlock to save. | The size is a security rule from the second re-review of PR #130: the frame's size must tell the page nothing about the vault. In the build the content sat at the top of the card with up to 273 pixels of it empty underneath, and the whole card scrolled, buttons included. With the bar fixed, the button under the pointer after a press on Save is the right-hand one of Saved, so that one is Close: a double-click saves and closes. |
| Save prompt, how long it stays | "Saved", after the person's own Save or Update, closes eight seconds after that press. A press, a key or a pointer move inside the prompt starts the eight seconds again. The count runs in the background with the login, so a navigation inside it shows "Saved" for what is left, and once it has closed, by itself or with Close or Dismiss, it is not shown again on a later page of the site. Until the five minutes are up the toolbar popup keeps the notice for it, "Saved the login for **new.example** to Personal." or "Password updated in **Example Mail**.", each with Undo. "Save this login?", "Update saved password?" and "Already saved" that nobody touched all close at the five-minute mark, when the held password is dropped anyway, and so does "Unlock to save this login". #194. | The page sees when the frame goes, so every state the page could tell apart closes on one schedule: eight seconds only after a press the page already knew about, and the five-minute mark for everything else. A frame that stayed past the mark for a locked vault and went for an unlocked one would tell the page whether the vault was locked, which is a bit it has no other way to read, so "Login not saved" closes on the mark as well and stays the frame's own answer when the background has forgotten the login. Undo outlives the frame in the popup, which is what lets the frame be short-lived at all. |
| Save prompt, already saved | Shown only when a captured value was pasted and the login is saved with that password. Title "Already saved", the sentence "**Example Bank** is already saved with this password. Nothing was changed.", and Close. It does not go away by itself. | The page has to see the same frame whether a pasted login is new, changed or saved, because a page can put a guess on the clipboard. The state asks for nothing, so it says what happened and offers the way out. |
| Save prompt, the login it is about | "Saved" and "Already saved" show the login under their sentence, drawn as "Update saved password?" draws one login: tile, name, username. After Save it is the name and the username that were stored. After Update and in "Already saved" it is the saved login. The row is not a control: it lines up with the sentence, does not react to the pointer and takes no press. A login stored without a username shows its name alone. A "Saved" is not shown again on a later page of the site, see "Save prompt, how long it stays". | The prompt is the one place that shows what was just written, and the username in "Save this login?" can be changed before Save. As built, "Saved" named the login and not its username, and "Already saved" gave nothing to tell two accounts on a site apart. As built the row in "Update saved password?" was set in 8 pixels from the sentence and took the hover fill of a menu row, so it looked like something to press. |
| Update prompt, several logins | The sentence reads "The password you just used on **team.example** is different from each saved login." Under it a `fieldset` with the legend "Choose the login to update" holds one radio button per login, name first and username under it, none chosen. Update is unavailable until one is chosen. Tab reaches the list as one stop, the arrow keys move and choose, Space chooses the focused login. | With several logins and no username to go by, the person has to say which password is replaced, and nothing is chosen for them because the wrong choice overwrites a password. The instruction is the legend, so it is announced as the name of the group. |
| Update prompt, another account | "Update saved password?" has the link "Save as a new login instead" under the login row or the list. A press turns the prompt into "Save this login?" with the username the person typed on the page, or an empty field with its line. Nothing is written until Save. Focus goes to the title. Security review. | With only the password deciding, a second account on a site with one saved login is offered Update for the other account's login, where main offered "Save this login?". Without the link the only button that does anything replaces the wrong password. |
| Settings, saving logins | The line under "Offer to save and update logins" reads "After you type a password and sign in, a prompt on the page offers to save a new login or a changed password. Some sign-ins get no prompt, for example when the browser filled the password or it was typed while shown. Save those with New login in the toolbar popup." | "A prompt appears on the page after you sign in with a login that is new or has a changed password." is no longer true for the sign-ins in the next row. |
| Sign-in with no save offer | A password typed while a "show password" control has the field as text, and a password the browser or another tool filled, get no save or update prompt. These are security rules from #126 and stay as built. A sign-in sent with a button that is not the submit control of the field's form is offered once the field leaves the page, #189. Nothing is drawn in the page and the toolbar icon does not change. The way to save such a login is "New login for this site" in the toolbar popup, where the person types it again. The popup says why when it knows a sign-in was missed, #188. | A missing prompt saves nothing wrong, so it does not hold PR #130. A note in the page would show on every sign-in the browser filled, saved or not, and Obsidian cannot tell which without comparing a value it did not accept. |
| Login inside a frame | The inline menu is never shown inside a frame, in any browser. That is a security rule from #128 and stays as built. A pick in the toolbar popup fills the sign-in form inside a frame when the top document has no visible password field, exactly one frame of the tab in which Obsidian runs has one, and that frame and every ancestor of it have the tab's own origin (#355). A login field in such a frame gets the marker, and a press or Arrow Down shows the note, whose last sentence is then true. Every other case fills nothing, leaves the warning in "Pick that fills nothing" and gets no marker: a frame of another origin, same site or not, two candidate frames, a sandboxed frame, a frame of the tab's origin inside a frame of another origin, and an `about:blank` or `srcdoc` frame, where no content script runs. | The parent page can move or cover a frame and the frame cannot see it, which is about a press made inside the page; a pick is made in a window the page cannot draw over. A parent of the same origin can already read its frame's fields, so the fill reaches nothing the top document could not reach, and it replaces a path that put the password on the clipboard. |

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
3. `src/background/prompts.ts`: `afterUnlock` stores nothing and turns every waiting login into its page's Save or Update prompt (see "Changes after the boundary review"); check the never-asked sites before offering; report "save waiting", "update waiting" or "already saved" to the popup.
4. `src/frames/save-prompt.ts`: the More options menu, the "Not asking on this site" state with Undo, and "Open item" carrying the item so the popup opens on its detail.
5. `src/popup/popup.ts`: the no-vault view; Settings in the footer of the list, locked and no-vault views; the New login form over a message that reuses `vault.addLogin`; the three notices; the Recently used group; the exact-address switch; copy feedback with the time; no "Open full vault" or Edit.
6. `src/setup/setup.ts`, `src/pages/setup.html`: a visible button that opens the file chooser, since the hidden input shows no focus; the states and wording of the prototype; the link to Settings when a vault exists.
7. New settings page: as `extension-settings.html`, with controls disabled while locked.
8. `src/background/vault.ts`: store and pass the exact-host flag, record last-used times, hand out the encrypted store for "Save a copy", remove the vault and clear the never-asked sites with it.
9. Styles: `shared/base.css` now holds `.page`, `.setting` and the disabled switch; `shared/extension.css` holds the popup additions and the `.ext-page`, `.ext-sites` rules. The build already copies both files.

## Changes after the build review

Found in the running build from PR #114, most important first. Paths are under `extension/` unless they start with `shared/`.

1. `src/background/prompts.ts` (`afterUnlock`), `src/background/index.ts` (`tabs.onRemoved`): replaced by item 1 of "Changes after the boundary review", which stores nothing after unlock. What stays from this item: every waiting login goes through `classify` again and is shown as its own tab's prompt, or dropped if it is saved by then, and a waiting login is dropped when its tab closes.
2. `src/popup/popup.ts`, New login website: start the field with the tab's scheme and host; make the hint follow the typed address, with the empty and invalid cases above; replace the error text.
3. `src/pages/app.css`: the popup takes the height the browser gives it instead of a fixed 600. Check it on a screen 640 pixels tall: no page scrollbar, footer in view.
4. `src/settings/settings.ts`: the no-vault banner; "No sites." at zero; the word "On" or "Off" before the locked switch, in `c-secondary t-body-sm`, hidden from assistive technology because the switch already states it; the local date in the file name; "Download started: …".
5. `src/frames/inline-menu.ts`: first focus on "Use this password" in the new-password view; the "Generate another" tooltip is `end`, not `top-end`.
6. `src/frames/save-prompt.ts` (`savedBody`): no longer applies. Nothing is saved by unlocking, so every saved prompt comes from Save and already names the vault.
7. Style rules, to be added as written. Rendered in Chromium in both themes before being written here.

In `shared/base.css`, after the `[data-tip]` position rules:

```css
[data-tip][aria-expanded="true"]::after { display: none; }
```

In `shared/extension.css`, after the existing `.ext-page__icon` rule:

```css
.ext-page__icon { outline: 1px solid var(--color-border-default); border-radius: var(--radius-sm); }
.ext-page .setting > select:disabled {
  padding-right: var(--space-12);
  background-image: none;
  color: var(--color-text-secondary);
  opacity: 1;
}
```

The locked select then reads 7.5:1 on the light canvas and 9.1:1 on the dark one.

Not reviewed in a running build: Firefox, the toolbar icon in a real toolbar, more than one vault, the prompt after its five minute hold, and the setup page's "could not store" state.

## Changes after the boundary review

Found in the running build from PR #130 at commit 39415d8, Chromium 157, headless, light and dark. Paths are under `extension/` unless they start with `shared/`. Items 2 and 3 keep the security rules of #128 exactly as built and change only what the person is shown. Each item stands once engineering accepts it.

1. Unlocking never writes.
   - `src/background/prompts.ts` (`afterUnlock`): remove the `store` call. Classify every waiting login again and refresh its prompt, on the active tab as on the others; drop one that is already saved. Report the active tab's outcome to the popup: save waiting with the host, update waiting with the item title, or already saved with the item title. The "saved" notice that followed an unlock goes. The notice after the popup's own New login keeps its Undo and `popup:undo` (see "New login, saved").
   - `src/popup/popup.ts`: the unlock button always reads "Unlock". The banner while a login waits reads "A login for **new.example** is waiting. Nothing is saved until you confirm it on the page. It is held in memory for 4:59 more and dropped if you close this popup."
   - `src/popup/popup.ts`, notices after unlock, all `banner status--info`: new login, "The login for **new.example** is not saved yet. The page now asks whether to save it."; changed password, as built; already saved, "**Example Bank** is already saved. Nothing was changed."
   - `src/popup/popup.ts`, `src/background/index.ts`: when the popup was opened by the prompt's "Unlock to save" button and the login needs an answer, the popup closes itself after a successful unlock. Opened from the toolbar, or with nothing to answer, it stays open and shows the notice. The toolbar popup opens over the top right corner of the page, which is where the prompt sits; this overlap was not captured, because the headless build shows the popup as a surface of its own.
   - `src/frames/save-prompt.ts` (`lockedBody`): the sentence becomes "Obsidian is locked. Unlock it to check the login you just used on **new.example**. Nothing is saved until you confirm here." The title "Unlock to save this login" and the button "Unlock to save" stay.
   - `src/frames/save-prompt.ts`: if focus is inside the prompt when it changes from locked to Save or Update, focus goes to the prompt's title, not to Save or Update, so a held or repeated Enter from the master password field cannot also confirm. If focus is somewhere else at that moment (in the toolbar popup, in another tab or in another window), the prompt takes none. The next time the prompt's frame gets the window's focus, focus goes to the title, unless a control in the prompt already has it.
2. A menu that is not shown says so.
   - `src/content/index.ts` (`openMenu`, the 100 ms watch): when `hiddenByPage` refuses or closes the menu, add the note to the marker's shadow root at the menu's position, 4 pixels under the field and at the menu's `left`, and focus the field. The marker keeps `aria-expanded="false"` and has `aria-describedby` pointing at the note while it shows. The note is a `<p role="status">` with the sentence from "Inline menu, not shown". Remove it on Escape, on a trusted `input` in the field, when focus leaves both the field and the marker, on the next press of the marker, and when a menu opens. No timer.
   - `src/content/index.ts` (`STYLE`), in literal values because the page's shadow root has no tokens; the colours are the marker's:

     ```css
     p { position: fixed; z-index: 2147483647; box-sizing: border-box; max-width: 320px; margin: 0; padding: 8px 12px; border: 1px solid #c9c4b8; border-radius: 6px; background: #0d0e10; color: #edece8; font: 500 12px/16px system-ui, sans-serif; text-align: start; pointer-events: none; }
     ```

     The text is 16.3:1 on its tile, and 16.4:1 when both are inverted. Rendered with these values on a light page with a popover open, under `html { filter: invert(1) hue-rotate(180deg) }`, and inside a modal dialog; readable in all three, and typing in the field went on after the note showed.
   - Security review: the note is drawn in the page, so a page can cover it. It holds no secret and no control.
3. Rows that do not react until picks count.
   - `src/frames/inline-menu.ts`, matches and new-password views: `#menu` gets `tabindex="-1"`, `aria-labelledby` pointing at the existing heading, and `data-settling` whenever `settled()` is false. On render focus goes to `#menu`. When `settled()` turns true, remove `data-settling` and, if focus is still on `#menu` or on the frame's body, focus the first row or "Use this password". When it turns false again, put `data-settling` back. The look reads the same value as the guard, never a timer of its own, so the two cannot disagree. Escape closes the menu at any time.
   - `shared/extension.css`, after the `.inpage .row:focus-visible` rule:

     ```css
     .inpage[data-settling] :is(.row, .btn--primary) { pointer-events: none; }
     .inpage[tabindex="-1"]:focus-visible { outline: 0; }
     ```

     Rendered in Chromium 157 in both themes. With these rules in the build: a press during the wait did nothing and showed nothing; Arrow Down then Enter did nothing and did not submit the page's form; the focus ring arrived when picks began to count; Escape during the wait closed the menu and returned focus to the field.
   - Measured in the build as it is: a pick counts from about 0.6 seconds after the rows appear (ignored at 0.57, accepted at 0.62). In the code the 500 ms start when the visibility observer first reports, and that observer has a 100 ms delay. The length is engineering's to set. A shorter wait is better for the person as long as the rule holds.

Left open:

- A person who uses a tool that puts a filter on every page, which PR #130 says some dark mode extensions do, gets no inline menu on any site and fills from the toolbar popup. Design accepts that cost for the rule.
- Showing a non-default port in the match label, listed as optional in PR #130, is decided in "After the review of the boundary build": it is required.

Not reviewed in a running build for these changes: Firefox, a screen reader. The real toolbar popup over the page prompt was looked at in the second review.

## After the review of the boundary build

Found in the running build from PR #130 at 22c785b: Chromium 157, headless in light and dark, a scratch profile and a test vault. The toolbar popup was driven as its own target, and once in a headed window on a private display. Paths are under `extension/` unless they start with `shared/`. Nothing here changes a security rule from #126, #127 or #128.

The three decisions are in the build as written above: the locked prompt and its sentence, "Save this login?" and "Update saved password?" after unlock with nothing written, the three popup notices, the note under the field with a popover open, with a filter on `<html>` and inside a modal dialog, and rows that do not react for the first moment.

Answers to the six questions PR #130 left for design:

| Question | Answer | Reason |
| --- | --- | --- |
| The popup's New login still shows a "saved" notice with Undo | Stays. See "New login, saved". | It confirms a save the person asked for. |
| The settling look does not know about a move of the menu | To change, #141. Not a reason to hold PR #130. | A press on a row 150 ms after a 40 pixel scroll filled nothing, closed the menu and left focus on the page body, while the row had its focus ring. The refusal is the rule; the look has to say it. |
| The popup closing itself after unlock is not tested | The behaviour is accepted as built. It is tested in `test/e2e/popup-unlock.e2e.test.ts`, with the focus that follows (#143). | From the prompt's "Unlock to save" the popup closed 0.2 seconds after Enter and the page read "Save this login?". Opened from the toolbar it stayed open with its notice. Headed, the open popup covers about two thirds of the page prompt, so it has to close. |
| The wait is 500 ms from the visibility observer's first report | Accepted. | Measured from the menu becoming visible to picks counting: 0.57 to 0.59 seconds in ten runs. The 500 ms are security's minimum and the rest is the observer's own delay. The look needs no change for it. |
| A prompt frame of one fixed height | Not wanted. The frame keeps the height of its state. | At 320 pixels wide the states are 243 (locked), 332 (Save, one vault), 298 (Update) and 127 (Saved) pixels tall. One height for all leaves 205 pixels of empty card under "Saved", or an unseen area that takes presses meant for the page. If engineering needs the state hidden from the page's geometry, that is a security decision, and design then draws the states to one height. |
| Showing a port in the match label | Required, not optional. The rule is below; the wording is #142. | With the port in the match, the build says "Set to fill on **bank.example** only. This tab is **bank.example**, so fill is off here" on another port, and "Fills on any address at 127.0.0.1." for a login that fills on one port. |

The port rule: wherever the popup names the address a login fills on, and the port takes part in the match (exact address on, or the host is an IP address), a port that is not the default for the scheme is written with the host, as in `bank.example:8443`. A default port is never written. The tab's address is written the same way when it stands in the same sentence. A login for an IP address has no exact address switch, because it cannot be turned off; its detail says "Fills on **192.168.1.10:8080** only. A login for an IP address never fills on another address or port."

Where the build and this file differ:

1. `src/popup/popup.ts`, New login: the Website field starts with scheme and host only. On a tab at an IP address with a port the saved login does not fill on that tab, and its detail then reads "Set to fill on **127.0.0.1** only. This tab is **127.0.0.1**, so fill is off here". The field starts with the port too when it is not the default. This is the one change asked for in PR #130 itself: the list response carries the tab's port and the field's first value includes it.
2. `src/content/index.ts`, the note: it kept its place in the window when the page scrolled, while the field and the marker moved. Changed in #141: it is placed again in the scroll and resize handler that places the marker and the menu.
3. `src/content/index.ts`, the note: Escape removed it while focus was in the field, not while focus was on the marker. Changed in #141: it goes in both cases.
4. `src/content/index.ts` (`fill`): a refused pick closed the menu with no note and no focus. Changed in #141: the note is shown when the page hid the menu, and focus goes back to the field when the menu had just moved.
5. `src/frames/save-prompt.ts`: when the popup had closed after unlock, focus inside the prompt was on its body, not on the title. Changed in #143: focus goes to the title when the prompt's frame has the window's focus again. A repeated Enter cannot confirm in either case.

Also seen, and not caused by PR #130: in a headed Chromium with a new profile the browser's own "Save password?" bubble opens over the top right of the page and covers all but about 130 pixels of the Obsidian prompt. What the build does about it is under "The browser's own offer to save passwords" below, #144.

Not reviewed in a running build: Firefox, a screen reader, more than one vault, a note for a field at the bottom edge of the window.

## After the review of the capture rules

Found in the running build from PR #130 at a10ac78, beside a build of main's extension at fec7507: Chromium 157, headless, light and dark, a scratch profile and the test vault. The popup was opened as a tab of its own at its 360 pixel width. Paths are under `extension/` unless they start with `shared/`. Nothing here loosens a rule from #126 or #128. Items marked "Security review" stand once engineering accepts them.

What each build did with the same page and the same typing, vault unlocked:

| Sign-in | main | PR #130 |
| --- | --- | --- |
| Password typed while hidden, submit clicked | Save prompt | Save prompt |
| Typed hidden, shown and hidden again without typing | Save prompt | Save prompt |
| Typed while shown, hidden again before submit | Save prompt | nothing |
| All but the last character typed hidden, the last one typed while shown | Save prompt | nothing |
| Typed while shown and still shown at submit | nothing | nothing |
| Click on a `<button type="button">` outside a form | Save prompt | nothing |
| Click on a `[role=button]` | Save prompt | nothing |
| Click on a `<button type="button">` inside a form | Save prompt | nothing |
| Enter in the password field, no form | Save prompt | Save prompt |
| Enter in the username field, no form | Save prompt | nothing |
| New site, username put there by the site, password typed | Save prompt with the username | Save prompt with no Username row |
| Saved login, username put there by the site, saved password typed | nothing | "Save this login?" with no Username row |
| Saved login, username put there by the site, changed password typed | "Update saved password?" | "Save this login?" with no Username row |
| Saved login, password-only step, saved password typed | "Save this login?" | "Save this login?" |
| Same-site frame: click in the field | marker, and the menu on a press | no marker, no menu, no note |
| Same-site frame: pick the suggested login in the popup | "Could not fill on this page", fields empty | the same |
| Same-site frame: login typed and submitted in the frame | Save prompt on the page | Save prompt on the page |

A login saved from the prompt with no Username row has no username anywhere: the list shows the site under its name, the detail has Password and Website only, and the inline menu row has one line. A pick fills the password and leaves the username field alone. The extension cannot edit a saved login, so the username cannot be added later.

From the code, not run: a username picked from the browser's own suggestion list, or filled by the browser, is read as empty in the same way, and a password the browser or another extension filled gets no prompt.

Asked for in PR #130 itself:

1. `src/frames/save-prompt.ts` (`saveBody`): the Username row leaves the `dl`. A field goes under Name: `div.field` with `label.field__label` "Username or email", `input.input.ident#username` (`type="text"`, `autocomplete="off"`, `autocapitalize="off"`, `spellcheck="false"`, value from the view) and, only when that value is empty, `p.field__hint.t-label#username-hint` with the sentence from "Save prompt, username", named by the input's `aria-describedby`. No `autofocus`. The label is the one the popup's New login uses. Rendered in the build in both themes through a patch that is not part of any PR: the hint takes two lines, and the prompt is 337 pixels tall with a username and 381 without.
2. `src/shared/messages.ts`, `src/background/index.ts`, `src/background/prompts.ts` (`save`): `prompt:save` carries the field's value, trimmed and cut at 256 characters like the title. `save` puts it on the waiting login and runs `classify` again before writing. "save" stores it. "update" writes nothing and refreshes the prompt, which then reads "Update saved password?" with focus on its title. "saved" writes nothing and closes the prompt. Security review: the value is typed in the extension's own frame, like Name. Update still needs its own press.
3. `src/background/prompts.ts` (`classify`): when the username is empty, a login from `candidates` that fills here and whose password equals the captured one is the match, and the state is "saved". A login with no password is skipped (#163). With no such login the state is "save". Security review: no prompt then tells the page that the password the person just typed there is saved for the site. With a typed username the page can see the same today.
4. `src/settings/settings.ts`, the description of "Offer to save and update logins": the three sentences from "Settings, saving logins".
5. The description of PR #130 says the toolbar popup still fills inside a same-site frame. In the build it does not. The description says what the build does.

If engineering rules item 3 out, that goes into an ADR and items 1 and 2 carry the case alone: the person is then asked to save a login they already have, and types its username to reach "Update saved password?".

Left for later:

- The popup says why a sign-in got no offer: #188.
- Filling a login inside a frame from the popup, a refusal that stays on screen, and a failure that is not drawn in the success colour: #190. In the build "Could not fill on this page" replaces the username for 1.5 seconds in `--color-status-success-fg`.

Not reviewed in a running build: Firefox, a screen reader, the real toolbar popup over the page, the browser's own autofill and suggestion list, more than one vault, a cross-site frame.

## After the review of the prompt states

Found in the running build from PR #130 at 9349217: Chromium 157, headless, light and dark, a scratch profile and the test vault. The popup was opened as a tab of its own at its 360 pixel width. Paths are under `extension/` unless they start with `shared/`. The fixed size of the frame, what picks the prompt and the drop rule are engineering's and are not changed here. Items marked "Security review" stand once engineering accepts them.

This section replaces the answer "A prompt frame of one fixed height: not wanted" in "After the review of the boundary build". Engineering needs the state hidden from the page's geometry, and that row said design would then draw the states to one height.

Inside the 400 pixel frame the card is 398 pixels tall and the title bar 41. The build draws the content from the top:

| State | Content ends at | Empty card under it |
| --- | --- | --- |
| Saved | 126 | 273 |
| Already saved | 146 | 253 |
| Not asking | 226 | 173 |
| Locked | 242 | 157 |
| Update, one login | 297 | 102 |
| Save, username read | 336 | 63 |
| Save, username empty | 380 | 19 |
| Update, two logins | 385 | 14 |

`#prompt` scrolls as a whole, title bar and buttons included. Nothing in the test vault is tall enough to show it. From the measured heights, not run: a third login adds 50 pixels and puts Not now and Update almost wholly below the fold, and Save with an empty username and a vault picker is 21 pixels taller than the card.

The several-logins list, run from the keyboard: Tab goes More options, Dismiss, the first login (focused, not chosen), Show password, Not now, and skips Update while it is unavailable. Arrow Down moved to the second login and chose it. After a choice Update is the last stop. A whole row takes a press, 294 by 46 pixels. The accessibility tree, read from the build with no screen reader run, has the group "Login to update", two radio buttons named by name and username, and the button "Update" as disabled with no description.

A second account: with one login saved for `bank.example`, a sign-in there with another username typed by hand shows "Update saved password?" for **Example Bank**, `alice@bank.example`, with Not now and Update.

Asked for in PR #130 itself:

1. `src/frames/save-prompt.ts`: each state returns one element with the class `inpage__state`, the `form` for Save and Update and a `div` for the rest, with exactly two children: `div.inpage__body` and `div.inpage__actions`. The lines that sat under the buttons in Locked and Not asking move into the body. `role="status"` moves from the wrapper to the body, and in Saved to the sentence, so the buttons are not read as part of the status. Saved has Undo and Close in the bar, Close calling `dismiss`, and `button.link-btn` "Open item" in a `p` under the sentence when the popup can be opened.
2. `src/pages/app.css`: `#prompt` is `display: flex; flex-direction: column; height: 100vh;` and no longer scrolls.
3. `shared/extension.css`, after `.inpage__actions .btn`:

   ```css
   .inpage__state { display: flex; flex: 1; flex-direction: column; min-height: 0; }
   .inpage__state > .inpage__body { flex: 1; min-height: 0; overflow-y: auto; scrollbar-width: thin; }
   .inpage__state > .inpage__actions { flex: none; padding: var(--space-8) var(--space-12); border-top: 1px solid var(--color-border-default); }
   ```

4. `src/frames/save-prompt.ts` (`updateBody`): after the login row or the list and before the password, `p.t-label` holding `button.link-btn` "Save as a new login instead". For several logins the sentence loses "Choose the one to update." and the legend becomes "Choose the login to update", so that two logins and the link fit the body without scrolling.
5. `src/shared/messages.ts`, `src/background/index.ts`, `src/background/prompts.ts`: the link sends `prompt:as-new` with the token. For an entry of that tab in the state "update", with the vault unlocked, the state becomes "save", the target and the choices are cleared and the prompt is refreshed. Nothing is written. Security review: the switch is a press inside the extension's frame, the frame keeps its size and place, and no value from the page takes part.

Rendered in the build in both themes through a patch that is not part of any PR:

- Every state has a title bar of 41 pixels, a body of 312 and an action bar of 45, in a frame of 320 by 400.
- Save with an empty username and Update with two logins and the link fit with nothing scrolling. The second is exactly 312 pixels, so a site name long enough to wrap the sentence onto a third line scrolls the body.
- With three logins the body scrolls, 397 pixels of content in 312, and the title bar, Not now and Update stay in place.
- The Tab order of Update is More options, Dismiss, the list, Save as a new login instead, Show password, Not now, Update. Saved: Dismiss, Open item, Undo, Close.
- From a second account the link gave "Save this login?" with `second@bank.example` in the field and focus on the title.
- A double-click on Save left the login in the vault and the prompt closed.
- "Login not saved" has both of its lines in the body and Close in the bar. It is the frame's own answer when the background has forgotten the login; the five-minute mark closes the frame, see "Save prompt, how long it stays".

Not run: more than one vault. From the heights, Save with an empty username and the vault picker is 26 pixels taller than the body and scrolls, with Not now and Save in view.

Accepted as built: "Already saved" with its sentence and Close; the list with none chosen and Update unavailable until a choice; nothing drawn for a dropped value.

Left for later:

- The popup notice after an unlock with several logins waiting reads "**team.example** is already saved with a different password. Nothing was changed. The page now asks whether to update it." It becomes "The password you just used on **team.example** is different from each saved login. Nothing was changed. The page now asks which one to update.": #192.
- "Update" takes the legend as its description while nothing is chosen, and stays reachable so that a press on it leads to the list: #193.

Not reviewed in a running build: Firefox, a screen reader, more than one vault, the real toolbar popup over the page.

A screen reader was run later, for #193, Orca 48.1 in Chromium 156 in a headed session with a real keyboard: entering the list reads "Choose the login to update panel" and "Team Ivy ivy@team.example not selected radio button."; "Update" with nothing chosen reads "Update button grayed." and "Choose the login to update."; after a choice it reads "Update button." alone. Enter in the list with the first login focused and none chosen moved nothing and read nothing, so in that one case the prompt now says "Choose the login to update" through a polite region: #193.

## Secret Key entry and unlock

Designed in the prototypes for #310. Nothing in this section is built: the extension cannot unlock a vault that needs a Secret Key until the wasm module has the calls listed under "What the build needs" (#162). Until then the build keeps the stop-gap from #212.

The basis is engineering's ruling on #310: the key is entered once, kept in extension local storage next to the vault file, never synced, never sent to a page or content script, and removed with the vault. Unlock combines it with the master password as the command-line tool does.

States: `extension-setup.html` from `key` to `key-saved` and `unsupported`, `extension-popup.html` `locked-no-key` and `locked-refused`, `extension-settings.html` `key-missing` and `remove-key`.

| Topic | Decision | Reason |
| --- | --- | --- |
| Where the key is entered | On the setup page, in a tab. Never in the toolbar popup and never in a page. | The key is 34 characters copied from a kit in another window or on paper. The popup closes when it loses focus and would lose what was typed. One place means one field to build and review. |
| When | Right after the vault file is chosen, as a second step on the same page. The file is added only together with a key that passes its check. Until then nothing is stored. | A vault in the browser that cannot be unlocked is a dead end the person meets later, in the popup, away from the kit. |
| The field | One text field with `S1-` drawn in front of it and the key shown as typed, in 8 groups of 4. Hyphens are added while typing, O is read as zero, I and L as one, and lower case is accepted. A paste of the whole line from the kit works: everything up to `S1` is dropped. "27 / 32" on the label line counts the characters. | The same field as the new-device sign-in in `new-device.html`, so the key is entered the same way everywhere. It is shown, not masked: 32 characters cannot be compared with a kit blind. |
| Checking the key | On "Add the vault", never while typing. Too few characters: "The Secret Key has 32 characters after S1. This one has 27." A key that fails its check: "This key does not pass its check for this vault. A character is mistyped, or the key belongs to a different vault. Compare each group with your kit. Nothing was added." Focus returns to the field, which is marked invalid and described by the error. The error goes at the next keystroke. | The key carries a check against the vault's account, so a typing mistake is caught on this page, before the master password is asked for anywhere. |
| Locked popup, key in this browser | Unchanged: "Obsidian is locked" and the master password. | The key is not something to think about at each unlock. |
| Locked popup, key not in this browser | "This vault needs its Secret Key", one sentence saying why, and one button, "Enter the Secret Key", which opens the setup page on the key step. No password field. | No password can unlock it, so a password field invites a try that has to fail. This covers vaults added before the key step existed and a key removed in Settings. It replaces the stop-gap from #212. |
| Refused unlock with a key kept | "That did not unlock this vault. The master password or the Secret Key kept in this browser is wrong. Obsidian cannot tell which." After a refusal, and only then, "Enter the Secret Key again" appears under Unlock and opens the setup page to replace the key. A vault without a Secret Key keeps "That password did not unlock this vault." | The kept key passed its check when it was entered, but the check ties it to the account only. A key that has since been replaced with the command-line tool still passes and no longer unlocks, so the sentence cannot blame the password. The way out is held back until a refusal so that a mistyped password does not send anyone to look for a kit. |
| Settings | "Vault in this browser" gets a "Secret Key" row. Kept: "Kept in this browser since 2 Dec 2026, next to the vault. It is not synced and not part of a saved copy. With it here, your master password alone unlocks the vault in this browser." with "Remove the key". Not kept: "Not in this browser. The vault cannot be unlocked here until you enter it." with "Enter the Secret Key", and the locked banner carries the same link. A vault that needs no Secret Key has no such row. The key is never shown. | What keeping the key costs is said where it can be undone. The command-line tool says the same of a key it keeps in a file. |
| Removing the key | A dialog says that Obsidian locks, that the vault stays and that the kit is needed to get back in. "Keep the key" has focus. It works while locked. Afterwards focus moves to "Enter the Secret Key" in the same row and the change is announced. Removing the vault removes the key with it, and that dialog says so. | Removing needs no secret and only takes access away, like removing the vault. |
| A vault this version cannot open | "**vault.sqlite** is an Obsidian vault file, but this version of the extension cannot open it. Nothing was added." with "Update the extension, then add the file again. The file still opens with the command-line tool that made it." | "Not an Obsidian vault file" is false for it and sends the person to look for another file. |
| Focus and Tab order | Each step moves focus to the page title. Key step: Secret Key, Add the vault, Choose another file. Reached from the popup or Settings: Secret Key, Save the Secret Key, Open settings. | As on the rest of the setup page. |
| Busy | "Add the vault" becomes "Adding the vault" with a spinner and ignores a second press. Reached from the popup the button reads "Save the Secret Key", then "Saving the Secret Key". | As "Choose a file" on the same page. |

Engineering confirms each of these before it ships, or the wording changes:

- "This browser keeps the Secret Key next to the vault, so you enter it once. After that the toolbar popup asks for your master password only."
- "With the key kept here, the vault in this browser is protected by your master password alone. The key is not synced, and no page you visit can read it."
- "It is not synced and not part of a saved copy." Save a copy writes the vault file and nothing else.
- "Obsidian locks now." in the dialog that removes the key.
- "The extension never shows the key."
- "Obsidian cannot tell which.", said of the master password and the kept key.
- "The key is in your recovery kit, on the line that starts with Secret Key." The command-line tool prints the kit with that line when it makes the vault and when it replaces the key.
- "The file still opens with the command-line tool that made it."

What the build needs from the wasm module, tracked in #162:

1. An unlock that takes the master password and the Secret Key.
2. From the stored vault bytes and without any secret: whether the vault needs a Secret Key, and the account its key is checked against.
3. A check of a typed key against that account that needs no password and tells apart wrong characters or length, a kind of key this version does not read, and a failed check.
4. A refused unlock told apart from a file that cannot be read.
5. For the tests, a way to make a vault that needs a Secret Key.

Open for engineering:

- Whether a login that is waiting to be saved is still held while the popup shows "This vault needs its Secret Key".
- A key of a later kind. Proposed: "This key starts with S2. This version of the extension reads keys that start with S1. Update the extension, then enter the key again."

Reviewed in the prototypes only, in Chromium 157 under a virtual display, in light and dark: the setup page at 1280 and 390 wide, the popup at 360 by 600 and Settings at 1280 and 390. Of 74 captures (37 states, two themes) none scrolls sideways, none logs an error, and axe-core 4.10.2 reports nothing, run against WCAG 2.0 to 2.2 A and AA in light and for contrast in dark. The key step was walked with the keyboard: the Tab order is the one above, and a key typed in lower case with spaces, a pasted kit line and a key without hyphens all come out as the same 8 groups. Both errors return focus to the field, marked `aria-invalid="true"`. The states this work did not change (setup `choose`, `adding`, `wrong-file`, `added` and `existing`, popup `locked` and `suggested`) are pixel for pixel what they are on `main`. Not reviewed: a screen reader, Firefox, and anything built. The field's formatting in the prototype is a stand-in: the build reads the key with the core parser.

## Wording that must stay true

Engineering confirms each of these before it ships, or the wording changes:

- "Obsidian also locks when the browser closes." The sentence no longer names the computer locking: engineering reports that Firefox does not tell an extension when the computer locks (Mozilla bug 1395199), so it cannot be said for every browser.
- "Without a website, this login is never suggested for filling."
- "Empties the clipboard when the time is up, even if you have copied something else since."
- "A vault file is at most 256 MB."
- "Unless you moved it, the command-line tool keeps it at `~/.local/share/obsidian/vault.sqlite`", which is the Linux path; other systems need their own.
- "This version does not sync. Changes made with the command-line tool do not reach the browser's copy."
- "Nothing is saved until you confirm it on the page." and "Nothing is saved until you confirm here."
- "Obsidian is not showing its menu because this page could hide or alter it." Every cause of a refused menu has to fit these words.
- "To fill, use the Obsidian button in your browser toolbar." Run at a10ac78 on a plain page: the pick in the popup filled both fields. Not run with a popover open or an effect on the page. Inside a frame the popup does not fill, so the sentence is never shown there.
- "Obsidian only reads a username you type or paste on the page." A username Obsidian filled is not read from the page. Since 9349217 text dragged into the field does not count, and the line never said it did.
- "Some sign-ins get no prompt, for example when the browser filled the password or it was typed while shown." and "Save those with New login in the toolbar popup."
- "**Example Bank** is already saved with this password. Nothing was changed." The login named is the one whose password matched.
- "Save as a new login instead" The Save it leads to adds a login and leaves every saved login as it was.
- "Fills on **bank.example:8443** only." and "A login for an IP address never fills on another address or port." Design read both off `fillsOn` in PR #130.
- "**This vault also needs its Secret Key.** This version of the extension cannot unlock it with any password. It still opens with the command-line tool." The last sentence goes if it is not true of every vault the extension refuses for a Secret Key.
- The port sentences of #142: "Set to fill on **A:port** only. This tab is **B:port**, so fill is off here; copying still works." for an exact address login, "Saved for **A:port**. This tab is **B:port**, so fill is off here; copying still works." for a login for an IP address, "Fills on **ip:port** only." for a typed IP address, "Fill on **B:port**" on the Fill button and in the name of a suggested row, and "This login is for **A:port**, not this address. Check where you paste it." The port is written only when it is not the default for the scheme and only when it decides the match (exact address on, or an IP address). Checked against `fillsOn`: an item with exact on or an IP host fills only when host and port are equal, and the parsed port is empty for a default port, so the label never shows a port the match ignores.
- The scheme sentences of #142: "Saved for a secure address (**https**). This tab is not secure (**http**), so fill is off here; copying still works." and "This login is for a secure address (**https**). This tab is not secure (**http**). Check where you paste it." They are shown only when the scheme alone decides: the login is for https, the tab is http, and `fillsOn` gives true for the same tab address over https. They come before the port and site sentences.
- "This login is for **mail.example**, not this site. Check where you paste it." It is shown exactly when `fillsOn` is false for the tab, and "site" becomes "address" when the port decides.

## After the review of the popup copy line

Found in the running build at 067bd56 and changed in the build that closes #309, #255 and #142: Chromium 157, headless, light and dark, a scratch profile and a review vault. The popup was opened as a tab of its own at 360 by 600, and at 360 by 300 for 200 % zoom. This section replaces "Known limit", which said the copy line was cut short.

| Case | Before | After |
| --- | --- | --- |
| Password copied from a login for another site | The line needs 321 pixels and has 210. It ends in an ellipsis under the row's hover actions. | "Password copied for 30 s" in full. Warning of two lines, 58 pixels. |
| The same from an exact address login on another port | Needs 421 pixels, has 210. | Warning of three lines, 78 pixels. |
| A 70 character address with a port, clear time 2 minutes | Not readable. | "Password copied for 2 min" in full, the name cut to 141 pixels. Warning of four lines, 98 pixels, nothing scrolls sideways. |
| An https login on an http tab at the same address | "· for bank.example, not this site" on a tab at bank.example, in the success colour. The detail note named the same address twice. | The two scheme sentences. |
| A login for an IP address on its own tab | "Fill on 127.0.0.1" | "Fill on 127.0.0.1:34387" on the button and in the name of the suggested row. |
| More options on a 70 character site name | Menu 320 pixels wide in a 320 pixel frame, 8 pixels off the right edge, label cut to "Never ask on international-cooperative…" | Menu 304 pixels wide with 8 on each side, the name on three lines. |

| Topic | Decision | Reason |
| --- | --- | --- |
| Place of the warning | Between the list and the footer, in the banner with the warning colour and icon. The list gets shorter by its height and no row moves. If the row that was copied from would be covered, the list scrolls just enough to keep it in view. | A banner above the list pushes every row down while the pointer is still over the row that was pressed, so a second press lands on another login. |
| Row actions during the confirmation | For the 1.5 seconds the row shows the confirmation its hover actions are not drawn. They still take a press. | The actions cover the end of the line. Removing them would let a second press fall through to the row, which opens the login or, on a suggested row, fills it and closes the popup. |
| Dismiss | An icon button in the warning. It ignores a press in the first half second. Afterwards it removes the warning and moves focus to the row that was copied from. | At 200 % zoom the list has to scroll to keep the row in view, and the button can arrive under a pointer that is still pressing. |
| What a screen reader hears | One polite announcement: "Password copied for 30 s. This login is for mail.example, not this site. Check where you paste it." The warning itself is a note, not a live region. | Two live regions changing at once are read twice or out of order. |
| Focus | Copying with the keyboard leaves focus on the row. The Tab order with a warning shown is the search box, Lock, the list, Dismiss, Generator, New login, Settings. | The keyboard shortcuts copy from the row that has focus, so focus has to stay there for the next one. |

Measured in the build: the row that was copied from did not move in any case at 360 by 600. At 360 by 300 with the last row copied from, the list scrolled by the 58 pixels of the warning and the row stayed in view. The announcement was read from the live region once per copy. No screen reader was run.

Left for later:

- "Fills on any address at **bank.example**." under the exact address switch says nothing of the scheme. A login saved for https does not fill on an http address of the same site.
- "Could not fill on this page" is still drawn in the success colour of the row line: #190.
- A second copy from the same row inside the 1.5 seconds keeps the first confirmation on the row. The warning is replaced as it should be.
- `extension-popup.html` in the prototypes still shows the one-line wording.

Not reviewed in a running build: a screen reader, the real toolbar popup over the page, browser zoom in the real popup.

## A vault file that cannot be read

Designed and built for #342. Since #341 the wasm module tells a file it cannot read (`unreadable`) apart from a refused unlock and from a version it does not support. Before this, the setup page called such a file "not an Obsidian vault file", the popup asked for a master password that could not work and answered "That password did not unlock this vault.", and the setup page opened on the key step stayed blank.

States: `extension-setup.html` `unreadable` and `stored-unreadable`, `extension-popup.html` `locked-unreadable`, `extension-settings.html` `unreadable` and `remove-unreadable`.

| Topic | Decision | Reason |
| --- | --- | --- |
| Choosing a file that cannot be read | "**vault-copy.sqlite** could not be read. The file is damaged or incomplete, or it is not an Obsidian vault file. Nothing was added." Under the path hint: "If the command-line tool still opens your vault, choose the file from the path above. If it does not, restore the file from a backup." | The module cannot tell a damaged vault from another program's database, so the sentence names both. The hint about exports stays with files that are not databases at all. The next step starts from the one file that is known to be the vault. |
| Popup, copy in the browser cannot be read | "This vault cannot be read", a danger banner "**The copy in this browser is damaged.** No password can unlock it.", "Remove the vault in Settings, then add your vault file again.", one button, "Open settings", and under it "Logins saved only in this browser may be lost. The file you added the vault from is not changed." No password field and no footer. | A password field invites tries that have to fail and blames the password. The only way out is in Settings, so the footer's Settings button would be a second control to the same place. What may be lost and what is safe is said before anything is removed. |
| Found at unlock | When the file's header reads but the unlock reports `unreadable`, the form is replaced by the same view and focus moves to "Open settings". The same now happens when the unlock finds the Secret Key missing: focus moves to "Enter the Secret Key". | Same condition, same words. Replacing the form used to leave focus on nothing. |
| Setup page with a copy that cannot be read | Whatever step was asked for, the page shows "The vault in this browser cannot be read", the banner with "No password or Secret Key can unlock it.", the next step with the sentence about what may be lost, and "Open settings" as the primary button. The tab is titled the same. | On the key step the page stayed blank, and without a step it sent the person to the toolbar to unlock. |
| Settings | A danger banner replaces the locked banner: "**The vault in this browser cannot be read.** The copy kept here is damaged, so Obsidian cannot be unlocked and these settings cannot be changed. Remove it under Vault in this browser, then add your vault file again." "Vault in this browser" links to that group. The vault row reads "Added 2 Dec 2026 · 412 KB. This copy is damaged. A saved copy is the same damaged file." There is no Secret Key row. The never-asked sites line reads "3 sites. Removing the vault clears this list." | The locked banner tells the person to unlock from the popup, which cannot work, and the controls stay off with no reason given. The group is below the fold at 1280 by 800 and at 390 wide. "Save a copy" stays: those bytes may be all that is left of logins saved only in this browser. |
| Removing it | The same dialog. Its last line reads "This copy is damaged. A saved copy is the same damaged file." in place of "To keep those logins, save a copy first." "Remove" stays a plain button and the dialog keeps its danger button, with focus on "Keep the vault". | "To keep those logins" promises what a damaged copy cannot give. The step deletes data, so it keeps its confirmation even though it is the way forward. |
| Announcing | The banner is an alert in the popup, on the setup page and in Settings. | It is an error that changes what the person can do. In the popup focus lands on the button, which alone does not say why. |

Engineering confirms each of these before it ships, or the wording changes:

- "No password can unlock it." and "No password or Secret Key can unlock it." They are shown for every `unreadable`, from reading the file and from unlocking it.
- "The copy in this browser is damaged." The module reports `unreadable` for every failure that is not a refused unlock or a version it does not support.
- "Logins saved only in this browser may be lost."
- "The file you added the vault from is not changed."
- "A saved copy is the same damaged file." Save a copy writes the stored bytes as they are.
- "Removing the vault clears this list."
- "If the command-line tool still opens your vault", said of a file the extension could not read.

Open for engineering:

- A login waiting to be saved is not mentioned in this view, as in "This vault needs its Secret Key".
- A copy found unreadable only at unlock is remembered in memory. After the background restarts the popup asks for the master password once more and arrives at the same view, and until then Settings shows the locked banner.
- A stored copy of a later version (`unsupported`) still gets the refusal wording in the popup, and the setup page shows "This browser already has a vault."

Reviewed in the build of this change, in Chromium 157 under a virtual display with a scratch profile and a review vault cut to half its length: the popup opened as a tab at 360 by 600 and at 360 by 300, the setup page and Settings at 1280 by 800 and at 390 by 844, in light and dark. Of 26 captures (13 views, two themes) none scrolls sideways and axe-core 4.10.2 reports nothing, run against WCAG 2.0 to 2.2 A and AA in both themes. The new prototype states were captured the same way, 18 captures, with no error logged. In the build, focus is on "Open settings" when the popup opens and after an unlock that finds the copy damaged, on "Keep the vault" in the dialog and on the page title after the vault is removed. The link in the Settings banner scrolls the group into view. Every kind of damage tried on a real vault file (cut short, a page of zeros, a page of noise, the header alone) was already reported when the file was read, so the view after an unlock was reached by damaging the stored copy while the password form was open.

Not reviewed: a screen reader, the real toolbar popup over a page, and Firefox by eye. Firefox ran the browser tests only.

## The browser's own offer to save passwords

Designed and built for #144, the first of its three options. The switch that would turn the browser's offer off for the person needs the `privacy` permission and waits for engineering and a maintainer. No prototype state was added: the two pages are reviewed in the build.

Seen in headed runs under a virtual display, new profiles, 1280 pixels wide: Chromium 157 opens its "Save password?" bubble, 448 pixels wide, over the top right of the page and leaves about 126 pixels of the Obsidian prompt uncovered. Firefox 160 opens its doorhanger under the key icon at the left of the address bar, clear of the prompt, so there the person gets two questions and nothing is covered.

| Topic | Decision | Reason |
| --- | --- | --- |
| Setup, "Vault added" | A third step, shown only right after a vault was added. Chromium: "Turn off the browser's own offer to save passwords, or it asks about every sign-in too and covers most of Obsidian's prompt. In Chrome and Chromium, open the password settings and turn off "Offer to save passwords and passkeys"." Firefox: "Turn off Firefox's own offer to save passwords, or it asks about every sign-in too, next to Obsidian's prompt. Open `about:preferences#passwordsAutofill` in a new tab and clear "Ask to save passwords"." | The person has just chosen Obsidian for their passwords, and this is the one moment the extension has their attention on a full page. The reason is the one each browser was seen to give, no more. |
| Settings, saving logins | A row under "Offer to save and update logins", titled "The browser's own offer to save passwords" or "Firefox's own offer to save passwords": "Obsidian cannot see or change this setting. While it is on, the browser asks about every sign-in too and covers most of Obsidian's prompt." and the same instruction. It is there with no vault and while locked, and its button works in both. | The step in setup is seen once. The row is not a vault setting, so a lock does not disable it. |
| One press where the browser allows it | Chromium: "open the password settings" in the step is a link button, and the row has "Open password settings"; both open `chrome://password-manager/settings` in a new tab. Firefox: a copy button after the address in the step, and "Copy the address" in the row, both answering "Address copied". | Run in the builds: Chromium opens that page for an extension and refuses a plain link to it; Firefox refuses to open an `about:` page for an extension ("Illegal URL"). |
| What it never says | That the browser's offer is on, or that Enter saves the password in the browser. | Without the permission Obsidian cannot read the setting. The second does happen, on one path: in Chromium 156 with a window manager and real keys, after a sign-in while locked and an unlock through the toolbar popup, focus is on Save in the browser's bubble when the popup closes, and Enter put the login in the browser's own store. It was seen on one platform and where focus goes is the window system's choice, so it is not in a sentence every person reads. After a sign-in while unlocked the bubble does not have focus. |
| Other Chromium browsers | The instruction names Chrome and Chromium. | The address and the label were checked there only. |
| The inline copy button | `.ext-page__inline` has a block margin of -4 pixels. | The 24 pixel button made its line 3 pixels taller than the lines around it once the text ran to more than one line. |

Reviewed in the build of this change with scratch profiles: Chromium 157 at 1280 by 800 and 390 by 844, light and dark; Firefox 160 at 1280 wide in light and at 500 wide in dark, the narrowest window it opens. Nothing scrolls sideways. axe-core 4.10.2 reports nothing on either page in Chromium, run against WCAG 2.0 to 2.2 A and AA in both themes. In Chromium a press on the link in setup and on the button in Settings each open the browser's page, the button also while locked; with no vault the row is there and its button is enabled. In Firefox both copy buttons answer "Address copied" and the clipboard then holds the address.

Not reviewed: a screen reader, and Chromium browsers other than Chromium itself.
