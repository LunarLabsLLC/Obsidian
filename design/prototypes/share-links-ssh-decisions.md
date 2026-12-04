# Share by link and SSH keys: design decisions

These decisions cover two owner requests of 2026-12-04: sharing a secret by link (#42) and SSH keys (#49). They describe the prototypes in this folder. Nothing here is implemented by this file. A row marked "security review" is a design proposal that stands only once engineering accepts it; the open ones are collected under "For engineering to decide".

Revised on 2026-12-04 for three maintainer decisions:

| Decision | Where it was made | What changed here |
| --- | --- | --- |
| Share links also cover Wi-Fi networks, cards and API credentials | [Comment on #42](https://github.com/ScalaStudios/Obsidian/issues/42#issuecomment-7407855980) | The share sheet, the item chooser, the item menu, the revoke dialog and the recipient page. |
| Ed25519 is the default SSH key. The post-quantum key is not offered in the first version. RSA stays under compatibility options. ECDSA keys are not generated. | [Comment on #49](https://github.com/ScalaStudios/Obsidian/issues/49#issuecomment-7411955233) | The generate form, the key item, the key list and import. The two-key item is gone. |
| The warning wording is fixed and names its source, the CISA, NSA and NIST factsheet. Exported private keys are passphrase-protected by default. | The same comment on #49 | The warning banner, "Why" and export. |

The revision also answers an open item from #226, the post-quantum device-pairing code. It is at the end of this file.

Prototypes: `share-links.html` (desktop app: share sheet, links on an item, list of every link), `share-viewer.html` (the public page a link opens), `ssh-keys.html` (desktop app: key item, generate, import, export). Every state is listed in `index.html` and opens with `?state=`. The states of `ssh-keys.html` named "Later" show where the post-quantum key will be offered. They are not part of the first version.

The recipient page is the only surface here that a person without Obsidian sees. It is drawn for a phone first and follows the system light or dark setting.

## How it was checked

| Check | Result |
| --- | --- |
| Captures | 356 screenshots in headless Chromium 157: each of the 89 states of the three prototypes in dark and in light, at 1280 by 800 and at 390 wide with touch. No console error in any of them. The new and changed states were looked at in both themes and at both widths. |
| Against the version before this revision | Every capture that exists in both versions was compared pixel by pixel: 300 pairs. 200 are identical. The 100 that differ are the intended changes: `unavailable`, `new-item` and `all-empty` in `share-links.html` (the list of types in the copy, and a passkey as the type that cannot be shared); `ready`, `ready-last` and `opening` in `share-viewer.html` (the intro sentence); and the states of `ssh-keys.html`, all of them at 1280 because the key list changed, and at 390 those whose form, item or dialog changed. |
| Automated accessibility | axe-core 4.10.2 with the WCAG 2.0, 2.1 and 2.2 A and AA rules: all 89 states in both themes at 1280, and the recipient page again at 390. 234 runs, no violation. |
| Keyboard | The new and changed flows were driven by keyboard only in headless Chromium: the share sheet for a card from open to created to closed, a card link revoked, the item chooser, the three new recipient pages, generate with both key types, "Why", export, and import of an ECDSA and a post-quantum key. The focus orders below are what that run recorded. It found one defect, now fixed: after a link was created, closing the sheet left focus on the page instead of on a control. |
| Existing prototypes | The 47 states of `desktop-vault.html`, `web-vault.html`, `tablet.html` and `mobile.html` were captured on this revision and on the version before it. 44 are identical. The other three (the desktop loading skeleton and two accent states of the web vault) differ by a fraction of one colour step between two captures of the same version, and each matches a repeat capture of the earlier version exactly. This revision changes no file those prototypes load. |
| Not checked | A real screen reader. The roles, names and live regions below are what the markup declares, not what a screen reader was heard to say. |

## Share by link

### Decisions

| Topic | Decision | Reason |
| --- | --- | --- |
| Where it starts | "Share by link" is an icon button in the item header and an entry in the item menu, on logins, notes, documents, Wi-Fi networks, cards and API credentials. On other types the menu entry is shown disabled with "Links can share logins, notes, documents, Wi-Fi networks, cards and API credentials." | #42 names the first three; the maintainer added the other three on 2026-12-04. A missing entry reads as a bug; a disabled one with the reason does not. |
| Wi-Fi networks and API credentials | The sheet is the one a login gets, with nothing added. The link carries every field: network name, password and security type; key ID, secret, endpoint and expiry date. | Neither type asks the sender for a decision a login does not. |
| Cards, for the sender | The sheet adds one line with the warning icon, above the line about copying: "This link carries the card number, the expiry and the security code. That is enough to pay with the card." Expiry, views and who can open it start where they do for every link. Security review for those starting values. | It is the one fact that differs for a card. It is said once, at the moment the sender decides, and it does not block. |
| Icon | A new icon name, `action.share-link`, drawn as a link. `action.share` keeps the person-plus glyph for sharing with an account. | The two kinds of sharing reach different people and must not look the same. |
| Sharing a text | The sidebar has "Shared links". Its "New link" opens the same sheet with Text or Item. A text has an optional title and is never stored as an item. | A text link has no item to hang from, so it needs a home where it can be found and revoked. |
| What is shared | A copy of the item as it is when the link is made. The sheet says so: "The link shows a copy of this item as it is now. Changes you make later are not shared." | A recipient who sees an old password after the sender changed it must not be a surprise to the sender. |
| No promise about copying | The sheet says, above the settings: "Whoever opens the link can copy or save what it shows. Expiry and Revoke stop new views. They do not take back what was already seen." The recipient page has Copy on every field and "Save to Obsidian". | Threat model X5. Nothing on either side implies that view limits, expiry or revoke control what a recipient keeps. |
| Expiry | 1 hour, 1 day, 7 days, 14 days, 30 days. Default 7 days. The date and time it ends is written under the control and updates as the choice changes. Security review for the default. | The range the owner asked for, as five choices that fit one row at phone width. |
| Views | 1, 5, 10, No limit. Default 5. "Showing the secret counts as a view. Loading the page does not." Security review for the default. | Link previews and scanners load pages; the recipient page asks for a press before it shows anything (threat model 14c). |
| Who can open it | One choice of three: "Anyone with the link", "Anyone with the link and a passcode", "Only people I name". | A passcode and named recipients are alternatives in #42, so they are one radio group, not two switches. |
| Passcode | A generated four-word passcode, editable, with "Generate another passcode". Hint: "Send the passcode separately from the link, for example in a call." After the link is made it is shown once with "Copy passcode" and "Send it separately from the link. It is not shown again." Security review. | A generated passcode is stronger than a typed one and is easy to read out. |
| Named people | A text area, one address per line. Hint: "Each person confirms their address with a code the server emails them before the link opens. The server stores these addresses to send the codes." | The sender has to know that the addresses leave the vault. |
| Who sends the link | The sender, always. "Send this link yourself, in a message or an email. The server never receives the part after #, so it cannot send the link for you." | The key is in the fragment. A server that emailed the link would hold the key. |
| After creating | The sheet becomes "Link created": the link with the key part dimmed, "Copy link" as the primary action with focus on it, the passcode if there is one, and three facts: when it stops, how many times it opens, who can open it. | Copying is the only thing left to do, so it is the default action. |
| Links on an item | A "Shared links" section at the end of the item, one row per link: who can open it, views left, expiry with the time left, and for named people who has opened it. Each row has "Copy link" and "Revoke". The item header shows "3 open links", which moves focus to the section. | The owner asked for views remaining, expiry and revoke on the item. |
| Ended links | Collapsed under "Show 3 ended links". Each has a neutral badge, Expired, Used up or Revoked, and one line saying when and how often it was opened. No actions. | Ended links are history. They stay out of the way but answer "was this ever opened". |
| All links | The "Shared links" page is a table: Shared, Who can open, Views, Expires, actions. Below 640 px of width it becomes stacked rows with the column name before each value. | The one place to see and revoke every link, including texts. |
| Revoke | Asks first. "Revoke this link?" with Cancel as the default button and "Revoke link" as the danger button. The body says how often the link was opened. If it was opened, it ends with the next step for that type of item. Login: "If the password could have reached the wrong person, change it on Example Mail." Wi-Fi network: "change it on the router." Card: "If the card details could have reached the wrong person, ask the bank that issued the card to block it." API credential: "If the secret could have reached the wrong person, replace it where it was issued." Notes and documents get no such line. | Revoke cannot be undone and does not undo a view; the dialog says both. What to do about a view differs by type, and only the first four have something to change. |
| Revoke that fails | The row stays and says "Not revoked: the server did not answer. This link still opens." with "Try again". | The dangerous mistake is believing a link is dead when it is not. |
| Offline, local vault | The sheet opens with a banner and the settings disabled: "This device is offline." or "This vault is on this device only." with "Connect to a server". Focus starts on Cancel. Lists show "Offline. Counts as of 15:58." | A link needs the server. The person learns why at the moment they ask. |
| Organization limits | A banner names the organization and the limit, and choices outside the limit are removed, not disabled: "Example Works limits links from its vaults. They stop opening after 7 days at most and always need a passcode or named people." | ADR 0002 section 6 lets a policy limit share links. A removed choice cannot be picked by mistake. |
| Files | An item with a file says so in the summary: "includes passport-sample.pdf, 1.2 MB". Too large: "This item is too large to share by link. Its file is 61 MB and a link carries up to 50 MB on this server." The 50 MB is a placeholder. | The size is known before the upload, so the refusal comes before the wait. |
| No email on the server | "Only people I name" is disabled with "Not available: this server is not set up to send email." | A self-hosted server may have no mail. |

### Copy: sender

| State | Copy |
| --- | --- |
| Sheet title | "Share by link". After creating: "Link created". |
| Buttons | "Cancel", "Create link". While creating: "Creating link" with a spinner and "Encrypting on this device." After a failure: "Try again". After creating: "Done". |
| Text link | "Title (optional)" with "Shown above the text to whoever opens the link, and in your list of links." and "Text to share". |
| Choose an item | "Item to share", button "Choose an item", hint "Logins, notes, documents, Wi-Fi networks, cards and API credentials can be shared by link." "Wi-Fi" is set with a non-breaking hyphen so it never splits across two lines. |
| Card | "This link carries the card number, the expiry and the security code. That is enough to pay with the card." |
| Text missing | "Enter the text to share." |
| Item missing | "Choose an item to share." |
| Address not complete | "“ben.sample@example” is not a complete email address." |
| Could not create | "The link was not created. The server did not answer, and nothing was shared. Check your connection and try again." |
| Created, facts | "Stops opening on 9 Dec 2026, 16:00". "Opens once", "Opens 5 times at most" or "No limit on views". "Anyone with the link can open it", "Needs the passcode" or "Opens for ada.sample@example.com and ben.sample@example.net after they confirm their address". |
| Created, last line | "You can copy the link again or revoke it under Shared links on this item." For a text: "under Shared links in the sidebar." |
| Row, views | "3 of 5 views left", "Opens once, not opened yet", "Opened once", "Opened 6 times", "Not opened yet". |
| Row, expiry | "Expires 9 Dec 2026, 14:10 (in 7 days)". |
| Row, named people | "ada.sample@example.com opened it 2 Dec 2026", "ben.sample@example.net has not opened it". |
| Ended row | "Opened once, 20 Nov 2026, 08:12". "Expired 12 Nov 2026, 10:00 · Never opened". "Revoked 30 Oct 2026, 17:21 · Opened 3 times before that". |
| Revoke dialog | "The link stops opening as soon as the server has the request." Then "It has been opened 2 times. Whoever opened it may have kept what it showed." or "It has not been opened." |
| Announcements | "Link created", "Link revoked", "Link copied", "New passcode generated". |
| All links, intro | "Every link made from this account. A link shows a copy of an item or a text to someone without an Obsidian account, and stops opening when it expires, runs out of views or is revoked." |
| No links | "No shared links". "A link lets someone without an Obsidian account open a copy of one item, or a text, in their browser. To share an item, open it and choose Share by link." Button "Share a text". |

### The recipient page

| Topic | Decision | Reason |
| --- | --- | --- |
| Page title | "Shared secret · Obsidian". Ended links: "Link no longer opens · Obsidian". Problems: "Link problem · Obsidian". After saving: "Saved · Obsidian". Never the item's name. The separator is ` · `, never a pipe. | The title lands in browser history, tab lists and link previews. Security review. |
| Description | "Someone shared a secret with you through Obsidian. Open the link to see it. A link can expire or stop opening after a set number of views." The Open Graph and Twitter titles and description repeat the page title and this text, and are the same for every link. | A preview that differs per link would say something about the secret. Security review. |
| Indexing and referrer | `noindex, nofollow` and `no-referrer`. Security review. | A share page has no business in a search index, and its address should not travel in a referrer. |
| Press before showing | The page opens on "A secret was shared with you" with when the link ends, how many views are left, and "Show the secret". Nothing is fetched or counted until that press. | Threat model 14c: a preview bot must not use a view. |
| Before the press, for every type | The page does not say what kind of item the link holds. A card link opens on the same page as any other: no type, no card brand, no last digits, no cardholder, no item name. The intro names kinds of secret in general, and the title and preview stay "Shared secret · Obsidian". | The type is inside the encrypted copy, so the server cannot know it. What the page shows before the press is also what a preview bot, a browser history and a person looking over a shoulder see. Security review. |
| Sender | The page never names the sender. | The server does not know who the recipient expects, and a name on an unauthenticated page is a phishing aid. Security review. |
| Shown secret | The item's name and type, then the fields as the app shows them: label, value, Copy, and Show on hidden values. Addresses in a shared item are text, not links. | The same field rows as the vault, so nothing new to learn. A page that holds a secret should not offer a link away from itself. Security review for the links. |
| Wi-Fi network | "Wi-Fi network shared with you by link". Network name, password (hidden, with Show and Copy) and security type, each with Copy. | As the app shows it. |
| API credential | "API credential shared with you by link". Key ID, secret (hidden, with Show and Copy), endpoint and expiry date, each with Copy. The endpoint is text, not a link. | The endpoint follows the rule for addresses in a shared item. |
| Card, after the press | "Card shared with you by link". Cardholder and expiry in plain text. Card number and security code hidden, each behind its own Show. Copy works on a hidden value without showing it. A PIN, if a link carries one, is hidden the same way. | The name and the expiry cannot pay on their own. The number and the code can, so neither appears until it is asked for, and each is asked for separately. |
| Card masking | A hidden value is the system's mask: twelve dots, the same for the number and for the code, announced as "Hidden". No digit of the number is shown, not the last four. The vault's own card item hides both values the same way, so the two agree. | A mask of one fixed length does not give away how long the value is. The last four digits help a card's owner tell their own cards apart; the recipient has one card in front of them, under the name its sender gave it. Security review. |
| Card number, shown | In the secret typeface, in groups of four as it is stored, with digits in the digit colour: "0000 0000 0000 0000". The button becomes "Hide card number" and puts the mask back. "Copy card number" gives the digits without the spaces. | Groups of four are how a card is printed and read out. A payment form takes the digits. |
| View count after showing | "This used one view. The link opens 3 more times, until 9 Dec 2026, 14:10." On the last view, as a warning: "This was the last view. The link will not open again. Copy or save what you need before you close or reload this page." | The recipient learns what reloading costs before they reload. |
| Save to Obsidian | A secondary button under the fields: "Save to Obsidian", with "Saving puts a copy in your own vault. If you do not use Obsidian, copy what you need before you close this page." | Saving is offered, not pushed. The page must work for someone who will never install anything. |
| Saved | The page is replaced by "Saved to Obsidian" and no longer holds the secret. | A page left open on a shared screen should not keep showing a secret that is already safe. |
| Save not confirmed | If the page cannot tell whether the app took it: "Obsidian was asked to save this. Look in the app to see that it arrived. If nothing opened, Obsidian may not be installed on this device." The secret stays on the page. | The page must not claim a save it cannot see. Whether it can see one is for engineering. |
| Ended links | Expired, revoked and used up each say which, and what to do. Used up adds: "If you did not open it yourself, tell the sender. Someone else may have seen what it held." Security review for telling these apart. | The recipient's next step differs: wait for a new link, or raise an alarm. |
| Wrong and incomplete links | "This link is incomplete" when the part after # is missing or short; "This link does not open anything" when the server knows no such link. | A link cut by a chat app is the common failure, and it has a fix the recipient can do alone. |
| Footer | "This page decrypts the secret in your browser. The key is the part of the link after #, and your browser does not send that part to the server." and "What is Obsidian?". Security review for the sentence. | One plain sentence on why the page can be trusted with the link, and one way to find out what sent it. |
| Phone | One column, 16 px gutters, 44 px controls and field buttons on touch. The primary button is the full width. | Most links are opened from a message on a phone. |
| No JavaScript | "This page needs JavaScript" with the reason. | The secret is decrypted in the browser, so the page cannot degrade to plain HTML. |

### Copy: recipient page

| State | Heading | Text | Controls |
| --- | --- | --- | --- |
| `ready` | A secret was shared with you | "Someone sent you this link to give you a password, a card, a note, a file or another secret through Obsidian, a password manager. You do not need an account." Facts: "Available until 9 Dec 2026, 14:10", "Can be shown 4 more times. Showing it now uses one." | Show the secret |
| `ready-last` | as above | Fact: "Can be shown once more." Note: "This is the last time this link opens. Be ready to copy or save what it shows." | Show the secret |
| `checking` | Checking the link | Two skeleton lines. | none |
| `opening` | as `ready` | "Decrypting on this device." | button reads "Decrypting" with a spinner |
| `passcode` | Enter the passcode | "The person who sent this link set a passcode. They should have given it to you separately from the link." Field "Passcode". | Show the secret |
| `passcode-wrong` | as above | "That passcode did not open this link. Check it with the person who sent it. Capital letters and hyphens count." | Show the secret |
| `passcode-limited` | as above | "Too many passcodes did not match. You can try again in 15 minutes. The link has not been used." The time counts down by the minute and ends with "in less than a minute". | field and button disabled |
| `email` | Confirm your email address | "This link opens only for people its sender named. Enter your address and the server emails you a code." Field "Email address". | Email me a code |
| `email-code` | Enter the code | "If ada.sample@example.com is an address the sender named, a 6-digit code is on its way to it. The code works for 10 minutes." Field "Code from the email". | Show the secret, Use another address, Send the code again |
| `email-code-wrong` | as above | "That code is not right or is too old. Use the newest email, or send the code again." | as above |
| `shown` | the item's name | "Login shared with you by link". "This used one view. The link opens 3 more times, until 9 Dec 2026, 14:10." | Copy and Show on fields, Save to Obsidian |
| `shown-last` | the item's name | "This was the last view. The link will not open again. Copy or save what you need before you close or reload this page." | as above |
| `shown-text` | the text's title | "Text shared with you by link". The text in a monospace block. | Copy text, Save to Obsidian |
| `shown-file` | the item's name | "Document shared with you by link". The file's name and size. | Download, Copy on fields, Save to Obsidian |
| `shown-wifi` | the item's name | "Wi-Fi network shared with you by link". Network name, Password, Security. | Copy network name, Show password, Copy password, Copy security, Save to Obsidian |
| `shown-card` | the item's name | "Card shared with you by link". Cardholder, Card number, Expiry, Security code. | Copy cardholder, Show card number, Copy card number, Copy expiry, Show security code, Copy security code, Save to Obsidian |
| `shown-card-number` | the item's name | as above, with the number shown: "0000 0000 0000 0000". | "Show card number" reads "Hide card number" |
| `shown-api` | the item's name | "API credential shared with you by link". Key ID, Secret, Endpoint, Expires. | Copy key ID, Show secret, Copy secret, Copy endpoint, Copy expires, Save to Obsidian |
| `saving` | the item's name | unchanged | button reads "Opening Obsidian" with a spinner |
| `saved` | Saved to Obsidian | "Example Mail is now in your vault. This page no longer shows it, and you can close it." | none |
| `save-unconfirmed` | the item's name | "Obsidian was asked to save this. Look in the app to see that it arrived. If nothing opened, Obsidian may not be installed on this device." | as `shown` |
| `expired` | This link has expired | "It stopped opening on 9 Dec 2026, 14:10. Ask the person who sent it for a new link." | none |
| `revoked` | This link was revoked | "The person who made it turned it off. Ask them for a new link if you still need what it held." | none |
| `used-up` | This link has been used up | "It has been opened as many times as its sender allowed." "If you did not open it yourself, tell the sender. Someone else may have seen what it held." | none |
| `incomplete` | This link is incomplete | "The part after the # sign is missing or cut short, and that part is the key." "Copy the whole link from the message again, including everything after the #. Nothing was used: an incomplete link does not count as a view." | none |
| `wrong` | This link does not open anything | "No secret matches it. It may have been mistyped, or removed after it ended." "Ask the person who sent it to check the link." | none |
| `network` | The server did not answer | "The secret was not shown and no view was used. Check your connection and try again." | Try again |
| `unsupported` | This browser cannot open the link | "The secret is decrypted on your device, and this browser is missing what that needs." "Update the browser, or open the link in another one." | none |

The passcode pause of 15 minutes and the code lifetime of 10 minutes are placeholders for engineering's numbers.

### Focus, keyboard and screen readers

| Surface | Behaviour |
| --- | --- |
| Share sheet, order | Opens with focus on the chosen expiry. Tab: expiry, views, who can open it, the passcode or addresses when shown, Cancel, Create link, Close. Each of the three groups is one tab stop; arrow keys move and choose inside it. For a text link the order starts with Title, then Text to share. |
| Share sheet, keys | Enter in a field creates the link. Escape closes the sheet and returns focus to the control that opened it. Once a link was created the item behind the sheet has been drawn again, so focus goes to "Share by link" in the item header, or to "New link" on the Shared links page. |
| Share sheet, card | The card line is a `role="note"` paragraph before the settings, read in order with the rest of the sheet. It adds no tab stop. In an 800 px window the sheet fits without scrolling; with a passcode or named people its body scrolls, as the login sheet's already does with named people. |
| Share sheet, blocked | When the sheet cannot create a link, focus starts on Cancel and the reason is a banner with `role="alert"` or `role="status"`. The settings are a disabled fieldset. |
| Share sheet, errors | A failed check moves focus to the field, sets `aria-invalid`, and shows the message in an element the field is described by, with `role="alert"`. |
| Creating | Focus stays on the button, which is `aria-busy` and reads "Creating link". "Encrypting on this device." is a `role="status"` line. |
| Created | The heading changes to "Link created", focus moves to "Copy link", and "Link created" is announced. Tab: Copy link, Copy passcode, Done, Close. |
| Link rows | "Copy link" and "Revoke" are described by their row's text, so they are announced with who can open the link, the views left and the expiry. |
| Revoke | Opens with focus on Cancel. Tab: Cancel, Revoke link, Close. Escape cancels and returns focus to the row's Revoke. After revoking, focus moves to the "Shared links" heading and "Link revoked" is announced. |
| Ended links | "Show 3 ended links" is a button with `aria-expanded`; focus stays on it. |
| All links | A real table with column headers. At narrow widths each cell carries its column name as visible text. |
| Recipient page, focus | Each state has one `h1`. On every state change focus moves to the field that needs typing, or to the `h1` when there is none, so the new state is read from its heading. |
| Recipient page, order | Ready: heading, Show the secret, What is Obsidian?. Shown: heading, then per field Copy and Show, Save to Obsidian, What is Obsidian?. |
| Recipient page, card | Heading, Copy cardholder, Show card number, Copy card number, Copy expiry, Show security code, Copy security code, Save to Obsidian, What is Obsidian?. Enter or Space on "Show card number" shows the number and renames the button "Hide card number" with `aria-pressed="true"`; the same key hides it again. Copy announces "Card number copied". |
| Recipient page, fields | The passcode, email and code fields are described by the intro paragraph and by their error. Enter submits. The code field is `inputmode="numeric"` with `autocomplete="one-time-code"`. |
| Recipient page, status | Wrong passcode and wrong code are `role="alert"`. The view-count banner and "Decrypting on this device." are `role="status"`. The pause time is `role="timer"` and changes once a minute. |
| Hidden values | Show and Hide are one button with `aria-pressed`. Copy announces "Password copied". |
| Colour | No state is told by colour alone: every banner and badge has an icon and words, in the system's status shapes. |
| Motion | The only motion is the dialog rising in and the spinners; both follow the reduced-motion setting of the shared styles. |

### Loading and error states

| Where | State |
| --- | --- |
| Links on an item | `loading`: two skeleton rows under the heading, `aria-busy`. |
| Sheet | `creating`, `create-failed`, `offline`, `local`, `share-policy`, `share-no-mail`, `share-too-large`, `share-people-invalid`, `new-text-empty`. |
| Rows | `revoke-failed`. |
| Recipient page | `checking`, `opening`, `saving`; `passcode-wrong`, `passcode-limited`, `email-code-wrong`; `expired`, `revoked`, `used-up`, `incomplete`, `wrong`, `network`, `unsupported`; no JavaScript. |

## SSH keys

### Decisions

| Topic | Decision | Reason |
| --- | --- | --- |
| Default key | Ed25519, selected when the form opens: "The most widely supported modern key. Servers need OpenSSH 6.5 or newer." No "Recommended" chip. | Maintainer decision on #49: all four council seats advised against the post-quantum key as the default today. The selected radio is the recommendation; a chip beside it would say the same thing twice. |
| Post-quantum key in the first version | Not offered. It is not in Generate, not a companion key and not a mark on other keys. Importing one is refused: "Obsidian cannot import this kind of key yet (ssh-mldsa44-ed25519). Nothing was imported." Security review for the refusal. | #49: no reviewed library exists yet. A choice the app cannot back with reviewed code is not shown. |
| One key per item | An item holds one key. The tick box "Also create an Ed25519 key for older servers" and the item with two keys are removed. | They existed to make a post-quantum default usable on servers that do not accept it. With Ed25519 as the default nothing needs a companion. |
| RSA | Under the caption "Compatibility options", below Ed25519: "For servers that do not accept Ed25519. Accepted by almost every SSH server, including very old ones." 3072 or 4096 bits, default 4096. The caption is visible, not a closed section. | #49: RSA stays under compatibility options. With two choices in the group, a closed section would hide half of it behind a press and take the choice out of the arrow keys. |
| ECDSA | Cannot be generated. An ECDSA key a person already has can be imported, and carries the same warning as RSA. | #49 defers ECDSA generation. Existing keys must still come in. |
| The warning | Choosing RSA shows a warning banner under the choice, as one paragraph: "**RSA keys are not quantum-resistant.** CISA, NSA and NIST advise preparing to move to post-quantum cryptography. Prefer Ed25519. Ed25519 is not quantum-resistant either; it is the most widely supported modern key. Read the CISA, NSA and NIST factsheet (PDF)". | The wording decided on #49, adjusted for the first version as the next row says. |
| How the wording is adjusted | Three changes, and no others. (1) "RSA and ECDSA keys" becomes the one type on screen: "RSA keys" in Generate and on an RSA key, "ECDSA keys" on an imported ECDSA key. (2) "Prefer Ed25519, or the post-quantum key on OpenSSH 10.6 or newer." becomes "Prefer Ed25519." (3) The Ed25519 note follows it directly in the same paragraph. When the post-quantum key ships, the decided sentence returns in full; the state `later-generate-rsa` shows it. | The decided sentence points to a key the first version does not offer. The note is kept next to "Prefer Ed25519" so that advice is never read without it. |
| Where the Ed25519 note appears | Only next to the advice to prefer Ed25519: in the warning banner and in "Why". An Ed25519 key carries no badge and no warning. | #49: the earlier text implied that Ed25519 is quantum-safe, and the note corrects that where the implication arises. On the default key, with no post-quantum key to move to, a mark would warn about something the person cannot act on. |
| The factsheet link | "Read the CISA, NSA and NIST factsheet (PDF)", to the address given on #49. It opens in the browser with `rel="noreferrer"`. | It is the source the sentence names. A link that opens a PDF says so. |
| Warning, not alarm | The banner uses the warning status, a triangle and amber, not the danger status. "Generate key" keeps its name, stays enabled and asks for no extra confirmation. Nothing blinks, blocks or repeats. | The person may have a server that takes nothing else. The choice is theirs once they have read one paragraph. |
| The mark on a saved key | RSA and ECDSA keys carry a warning badge "Not quantum-resistant" on the type line and a "Why" link. "Why" opens the same paragraph, the factsheet link and "Generate an Ed25519 key". | The mark is where the person reads the key type. It is not in the item list and not a banner on every visit. The badge uses the decision's word. |
| Item view | Type with the algorithm name, Public key in a three-line block with "Copy public key", Fingerprint with Copy. Then the private key row and the comment. | The owner's list: view public key and fingerprint, copy public key, export. |
| "Accepted by" and the server version line | Removed from the first version. | They told the two keys of one item apart by server version. Every key the first version makes is accepted by any OpenSSH from 6.5 on, so the line answered a question the first version does not raise. They return with the post-quantum key. |
| Public key block | Three lines, then cut with an ellipsis. "Show the whole key" opens it; "Show less" closes it. Copy always copies the whole key. | An RSA 4096 public key runs past three lines and gets the toggle. Ed25519 fits and gets none. |
| Private key | Never shown on screen. The row says "Kept in this item" and "Encrypted with the rest of your vault. Obsidian does not show a private key on screen.", with "Export". | There is no reason to read a private key, and a screen is the easiest place to lose one. |
| Export | A dialog. What to export: "Public key" with "Safe to give to servers and to other people." or "Private key" with "Whoever has this file can sign in as you." The file name is shown: "Saved as laptop-key-ed25519.pub in OpenSSH format. You choose the folder next." | The public key is the default because it is the one that is safe to hand out. |
| Private key export | Passphrase-protected by default, as decided on #49. Choosing "Private key" shows "Passphrase for the exported file", and Export without one is refused with "Enter a passphrase, or choose to export without one." "Export without a passphrase" is a tick box, not ticked, that shows a warning when it is: "The file will hold the private key unprotected. Anyone who can read the file can use the key. Delete it once it is where it needs to be." | The protected file is what a person gets without deciding anything. The way out stays for tools that need an unprotected file and is said plainly. Whether it stays is for engineering. |
| Import | The form's second mode. "Choose a file" or "Paste from the clipboard", with "For example id_ed25519, not the .pub file. Obsidian reads the key on this device and keeps a copy in your vault. The file is not changed or deleted. A pasted key is read from the clipboard without being shown." Security review for the clipboard read. | A private key pasted into a visible field would be on screen. |
| Import, after reading | Shows what was read, Type, Fingerprint, Comment, and only then asks for a Title, filled from the comment. | The person confirms it is the key they meant by its fingerprint before naming it. |
| Import, protected file | "Passphrase for this key" with "This key file is protected by a passphrase. Obsidian needs it once to read the key." and "Unlock key". | The passphrase is asked for once and is not kept. How the key is then stored is for engineering. |
| Import, RSA or ECDSA | The badge on the type line and the warning banner under what was read, naming the type. "Import key" stays enabled. | An existing key must be importable; the person is told what it is. |
| Import, DSA | Refused: "Obsidian cannot import this kind of key (ssh-dss). OpenSSH removed DSA keys in release 10.0." Security review. | A key no current OpenSSH accepts is not worth carrying. |
| Edit | Title and comment only. "The key itself cannot be edited. To replace it, generate a new key, add it to your servers, then remove this one from them." | A key is replaced, not changed. |
| Comment | Optional. "Ends the public key line so you can tell keys apart on a server. Servers and their admins can read it." | It is the one field that leaves the vault with the public key. |

### Where the post-quantum key appears later

Drawn in the four states named "Later". None of it is in the first version, and none of it is built until a library passes the tests listed in the decision on #49.

| Where | Design | State |
| --- | --- | --- |
| Generate | A third choice between Ed25519 and "Compatibility options", titled exactly "Early post-quantum, OpenSSH 10.6 or newer", with "ML-DSA-44 combined with Ed25519 in one key. Servers running an older OpenSSH do not accept it." Ed25519 stays selected when the form opens. There is no companion tick box. The order is the default, then the early choice, then the fallback. | `later-generate`, `later-generate-pq` |
| The warning | The decided sentence in full: "**RSA and ECDSA keys are not quantum-resistant.** CISA, NSA and NIST advise preparing to move to post-quantum cryptography. Prefer Ed25519, or the post-quantum key on OpenSSH 10.6 or newer. Ed25519 is not quantum-resistant either; it is the most widely supported modern key." with the factsheet link. | `later-generate-rsa` |
| Key item | Type "ML-DSA-44 + Ed25519" with `ssh-mldsa44-ed25519` and no badge. The public key is 1,828 characters, measured on a key made with OpenSSH 10.6p2, so the block is cut to three lines with "Show the whole key". "Accepted by: Servers running OpenSSH 10.6 or newer" returns, and so does the last line: "To see which OpenSSH a server runs, connect with `ssh -v user@host` and read the line that says “remote software version”." | `later-key-pq` |
| List row | "Post-quantum · ci@example.org". | `later-key-pq` |
| Import | The refusal of `ssh-mldsa44-ed25519` keys ends. | not drawn |
| Left for then | Whether an Ed25519 key gets a mark once a post-quantum key can be generated, and what the choice says about hosting services. The decision on #49 notes that GitHub and GitLab do not document support; the sentence will be written against what is true when the key ships. | not drawn |

### Copy: SSH keys

| State | Copy |
| --- | --- |
| Form title, modes | "New SSH key". "Generate", "Import". |
| Key type | "Key type". "Ed25519": "The most widely supported modern key. Servers need OpenSSH 6.5 or newer." Caption "Compatibility options". "RSA": "For servers that do not accept Ed25519. Accepted by almost every SSH server, including very old ones." "Key size in bits": 3072, 4096. |
| Warning, first version | "RSA keys are not quantum-resistant. CISA, NSA and NIST advise preparing to move to post-quantum cryptography. Prefer Ed25519. Ed25519 is not quantum-resistant either; it is the most widely supported modern key." For an imported ECDSA key it starts "ECDSA keys are not quantum-resistant." |
| Link | "Read the CISA, NSA and NIST factsheet (PDF)" |
| Badge, "Why" | "Not quantum-resistant". "Why". In the popover: the warning paragraph, the link, "Generate an Ed25519 key". |
| Buttons | "Generate key". While working: "Generating" with a spinner and "Generating on this device." After a failure: "Try again". Import: "Import key". |
| Under the form | "The key is generated on this device and saved encrypted in the vault you choose." Security review. |
| Title missing | "Give this key a title." |
| Could not generate | "The key was not generated. Nothing was saved. Try again, and if it keeps failing, restart Obsidian." |
| Generated, imported | "Key saved to Personal. Add the public key to each server or service you sign in to." |
| List row | "Ed25519 · mara@laptop", "RSA 4096 · mara@nas". |
| Wrong passphrase | "That passphrase did not unlock the key. Check Caps Lock and try again." |
| Public key chosen | "That is a public key. Choose the private key file, usually the same name without .pub." |
| Not a key | "That file is not an SSH private key. Nothing was imported." |
| Post-quantum key chosen | "Obsidian cannot import this kind of key yet (ssh-mldsa44-ed25519). Nothing was imported." |
| Already in the vault | "This key is already in your vault. It is the key in Deploy key (build runner), in Example Works." with "Open that item". "Import key" is disabled. |
| Export, passphrase missing | "Enter a passphrase, or choose to export without one." |
| Export, passphrase hint | "The file is encrypted with it. SSH asks for it when the key is used." |
| Announcements | "Public key copied", "Fingerprint copied", "Saved laptop-key-ed25519", "Key generated and saved to Personal", "Key imported and saved to Personal". |

### Focus, keyboard and screen readers

| Surface | Behaviour |
| --- | --- |
| New key form | Opens with focus on the chosen mode, Generate or Import. The header holds the vault, Cancel and the primary button, as in every item form, so they come before the fields in tab order. Then: mode, Title, key type, the options under the chosen type, Comment. Enter in a field submits. After generating, focus moves to the item and "Key generated and saved to Personal" is announced. |
| Key type | One radio group, one tab stop; arrow keys move and choose. Down from Ed25519 chooses RSA and shows its options directly under it; Up returns to Ed25519 and removes them. |
| The warning banner | `role="status"`, so it is announced when RSA is chosen without moving focus. Tab from RSA goes to the key size, then to the factsheet link, then to Comment. |
| Title missing | Focus moves to Title, which is `aria-invalid` and described by "Give this key a title." |
| Import | Tab: mode, Choose a file, Paste from the clipboard. After a key is read focus moves to Title; with an RSA or ECDSA key the factsheet link comes before it. For a protected file focus moves to the passphrase; Enter there unlocks the key. Errors are `role="alert"` under the two buttons. |
| "Why" | A link-style button named "Why RSA is marked not quantum-resistant", with `aria-expanded`. It opens a popover with focus on the factsheet link; Tab reaches "Generate an Ed25519 key". Escape closes it and returns focus to "Why". |
| Public key | The block is a labelled group. "Show the whole key" has `aria-expanded`. |
| Export | Opens with focus on "Public key". Tab: what to export, then the passphrase, its Show button and the tick box when Private key is chosen, Cancel, Export, Close. Enter with no passphrase moves focus to the passphrase, which is `aria-invalid`. After the export the dialog closes, focus returns to "Export" and "Saved laptop-key-ed25519" is announced. |
| Badge | "Not quantum-resistant" is text with the warning icon, never colour alone. |

### Facts the copy relies on

| Claim in the interface | Source, read on 2026-12-04 |
| --- | --- |
| "CISA, NSA and NIST advise preparing to move to post-quantum cryptography" | The factsheet "Quantum-Readiness: Migration to Post-Quantum Cryptography" by CISA, NSA and NIST, three pages, dated August 17, 2023, read from the address given on #49. It says the three agencies "urge organizations to begin preparing now by creating quantum-readiness roadmaps". |
| "RSA and ECDSA keys are not quantum-resistant" | The same factsheet lists RSA, ECDH and ECDSA as public-key algorithms that "will need to be updated, replaced, or significantly altered to employ quantum-resistant PQC algorithms". |
| "Ed25519 is not quantum-resistant either" | Not in the factsheet: it does not name Ed25519 or EdDSA, and it is written for organizations, not about SSH keys. The sentence is the maintainer's, from the council review recorded on #49. Engineering confirms it. |
| "the most widely supported modern key" | The decision on #49. Design did not measure it. |
| Ed25519 needs OpenSSH 6.5 | OpenSSH release notes, 6.5. |
| "OpenSSH removed DSA keys in release 10.0" | Release notes, 10.0 (2025-04-09). |
| Fingerprints are shown as SHA256 | `ssh-keygen(1)`: the default fingerprint hash is sha256. |
| The post-quantum key type is `ssh-mldsa44-ed25519` and servers need OpenSSH 10.6 | Release notes: the type was experimental in 10.4 (2026-07-06) and enabled in 10.6 (2026-10-06). `ssh -Q key` on OpenSSH 10.6p2 lists it. Used in the import refusal and in the Later states only. |
| "remote software version" | The text is in the OpenSSH 10.6p2 client, in its debug output. Later states only. |

## Shared changes

| Change | Why |
| --- | --- |
| `shared/vault.js` takes optional hooks: sidebar pages, item menu entries, header actions, a line in the item meta, a replacement or addition for the item body, and a replacement form. | The two prototypes extend the vault shell instead of copying it. With no hooks the shell behaves as before. |
| `shared/base.css` gains `.option__sub`. | Fields that belong to a chosen radio, indented under it: the passcode, the addresses, the key size, the export passphrase. |
| `action.share-link` in the icon manifest and both icon sets. | See "Icon" above. |
| `shared/share.css`, `shared/ssh.css`. | The link box, link rows and table, the recipient page, the key block and key type list. |

## Data needs

| Need | For |
| --- | --- |
| Per link: who can open it, view limit and views used, expiry, when and why it ended, and for named people whether each has opened it | Rows, the table, the revoke dialog. |
| Whether the sender's app can show a link again after it was made | "Copy link" on rows. If it cannot, the created sheet must say "This is the only time the link is shown" and the rows lose "Copy link". |
| Whether the server can send email, and the organization's link limits | The sheet's disabled choice and policy banner. |
| The size limit for a shared file | The too-large refusal, before upload. |
| For the recipient page before anything is shown: whether the link exists, how it ended, when it ends, views left, and which gate it has | Every state before "Show the secret". |
| Per key: type, size or curve, public key, SHA256 fingerprint, comment | The item view. |
| On import: the same, whether the file is protected, and whether the key is already in a vault | The import summary and the duplicate notice. |

## For engineering to decide

These touch security. The prototypes show a proposal for each so the flow can be judged; none is settled by design.

| Question | What the prototype shows |
| --- | --- |
| Link preview text, page titles, `noindex` and `no-referrer` | Generic, the same for every link, never the item's name. |
| What the page shows before the press or the passcode | When the link ends and how many views are left. |
| Whether expired, revoked and used-up links look different to a visitor, or all read as one | Three different pages. |
| Whether a wrong key, a wrong passcode or an incomplete link uses a view | "The link has not been used" and "an incomplete link does not count as a view". |
| The limit on wrong passcodes | A 15 minute pause. |
| What a card's page shows once the link is opened | Cardholder and expiry in plain text; number and security code hidden behind their own Show; no digit of the number before that. |
| Whether a card link starts with a shorter expiry and a single view | The same starting values as every link, 7 days and 5 views. |
| What "Copy card number" puts on the clipboard | The digits without spaces. |
| The email step: wording that does not confirm an address, and how long a code lasts | "If ada.sample@example.com is an address the sender named", 10 minutes. |
| Whether a shared login carries its one-time code | The copy shows every field of the item, the one-time code included. |
| Whether addresses in a shared item are links | Text. |
| The footer sentence and "The server never receives the part after #" | As written above. |
| Whether the link and the passcode can be shown again by the sender's app | The link can be copied again from its row; the passcode is shown once. |
| Clearing the clipboard after a link, a passcode or a card number is copied | Not shown. |
| Default expiry and views; the file size limit; how long ended links are kept | 7 days, 5 views, 50 MB, kept. |
| How "Save to Obsidian" hands the secret to the app, whether the page can learn that it arrived, and whether it uses a view | A button that opens the app, with both a confirmed and an unconfirmed result. |
| Naming the sender on the page | Never named. |
| The warning as adjusted for the first version, and the source of "Ed25519 is not quantum-resistant either" | The three adjustments under "How the wording is adjusted". The factsheet does not name Ed25519. |
| Importing an `ssh-mldsa44-ed25519` key before the post-quantum key ships | Refused: "Obsidian cannot import this kind of key yet". |
| Importing ECDSA keys in the first version | Imported, with the warning. Only generation is deferred. |
| "The key is generated on this device and saved encrypted in the vault you choose." | As written. |
| Private key export: asking for the master password again, rules for the passphrase, and whether export without a passphrase stays | A passphrase by default, as decided on #49. A tick box and a warning to go without. No master password prompt is drawn. |
| Reading a pasted key from the clipboard without showing it | A button, no visible field. |
| Refusing DSA keys | Refused with the reason. |
| How an imported key that had a passphrase is stored | "Obsidian needs it once to read the key." |
| RSA at 2048 bits on import | Imported with the same warning as any RSA key. Generate offers 3072 and 4096 only. |

## For the owner

Should a card's PIN travel in a link? The sample card has none, and the prototype treats a PIN as one more hidden field. Design recommends leaving it out of links: someone paying with a shared card online does not type the PIN, and a PIN that must reach a person can go as a text link of its own.

## Not prototyped

- The mobile, web vault and extension versions of the share sheet and the key item. They follow the desktop design.
- The email that carries the code to a named person.
- The organization admin screen that sets link limits.
- Using a key from the vault as an SSH agent, and signing Git commits. Both are deferred on #49.
- The system file chooser and the folder chooser for export.
- A code to scan for joining a shared Wi-Fi network from the recipient page.
- The device-pairing screens. The open item below says what they need.

## Open item: the device-pairing code with post-quantum keys

Engineering's proposal, step 6 of the plan on #226: with the post-quantum suite the new device's sealing key grows from 32 to 1216 bytes. Instead of putting the key in the pairing QR code, put a 32-byte hash of it in the code and fetch the full key over the pairing mailbox, so the code stays as dense as it is today. The plan asks for design sign-off.

**Does it need a UI change?** The code itself: none. The steps around it: three small additions, below. Design signs the proposal off on that basis, with the questions at the end open.

No pairing screen is prototyped yet, so nothing in this PR changes. This section is the brief for when they are drawn.

### Why the hash is right for the screen

| Code holds | Payload | QR version | Modules per side |
| --- | --- | --- | --- |
| The key, today | about 150 bytes | 7 to 8 | 45 to 49 |
| The post-quantum key | about 1400 bytes | 27 to 31 | 125 to 141 |
| A hash of the key | about 150 bytes | 7 to 8 | 45 to 49 |

Payload sizes are from #226. Versions were measured with segno 1.6.6 in byte mode at error correction L and M. Drawn 240 px wide, a 49-module code has modules of 4.9 px and a 141-module code has modules of 1.7 px. To keep the 4.9 px modules the larger code would be about 690 px wide, wider than a phone screen, and the new device is often a phone. No pairing code is rendered anywhere today (ADR 0002), so neither density has been scanned in a test. With the hash, the denser one never needs one.

### What stays as it is

The size, quiet zone and colours of the code, the viewfinder and its states, and the step where the person compares the verification code on both devices. Nothing on these screens says "post-quantum" or "quantum-safe": the person does not choose a suite, and the app makes no claim there.

### What the flow gains

| Moment | Today | With the hash | Design |
| --- | --- | --- | --- |
| New device, before the code appears | The code can be drawn at once. | The device first has to put its key where the other device can fetch it. | The code appears only after that succeeded. Until then its square is a skeleton with "Preparing the code". If the server does not answer: "The code could not be prepared. The server did not answer." with "Try again". A code that cannot be completed is never shown. |
| Approving device, after the scan | The verification code is derived from the scanned code at once. | The device fetches the key and checks it against the hash first. | No new screen. The step after the viewfinder opens with a `role="status"` line, "Checking the new device", shown only if the check takes longer than about a second. The verification code appears after the check passed, not before. |
| The key cannot be fetched | Does not exist. | New. | "The new device's key could not be fetched. Nothing was approved." with "Try again". Once the code's 10 minutes are over: "This code has expired. Show a new code on the new device." |
| The fetched key does not match the code | Does not exist. | New, and the one that matters. | A full stop in the danger status: "This code does not match what the server sent. The device was not approved." Then: "Start again with a new code. If it happens again, stop and tell the person who runs your server." No "Approve anyway", and no retry with the same code. Security review for the wording. |

### Questions for engineering

| Question | Why design needs the answer |
| --- | --- |
| Does the new device have to reach the server before it can show the code, and was that already so? | If pairing could start without the server before, "Preparing the code" and its failure are a new requirement the person will notice. |
| Is the verification code, and the fix for #148, computed over the full key or over the hash? | Either way the code is shown only after the hash check. The answer decides whether the check can fail after the person has already read a code. |
| What does an app from before the change do with a new code, and a new app with an old one? | Design needs one sentence for it, for example "Update Obsidian on this device to approve the new one." |
| Does fetching the key use up a mailbox's single read, or count toward the limit of 5 pairing mailboxes per ten minutes per account (ADR 0003)? | "Try again" after a failed fetch must not end the pairing. |
| Is a mismatch reported anywhere, or only shown? | The message tells the person to speak to whoever runs the server. If the app reports it too, the message says so. |
