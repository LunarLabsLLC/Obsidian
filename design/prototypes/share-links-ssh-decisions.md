# Share by link and SSH keys: design decisions

These decisions cover two owner requests of 2026-12-04: sharing a secret by link (#42) and SSH keys (#49). They describe the prototypes in this folder. Nothing here is implemented by this file. A row marked "security review" is a design proposal that stands only once engineering accepts it; the open ones are collected under "For engineering to decide".

Prototypes: `share-links.html` (desktop app: share sheet, links on an item, list of every link), `share-viewer.html` (the public page a link opens), `ssh-keys.html` (desktop app: key item, generate, import, export). Every state is listed in `index.html` and opens with `?state=`.

The recipient page is the only surface here that a person without Obsidian sees. It is drawn for a phone first and follows the system light or dark setting.

## How it was checked

| Check | Result |
| --- | --- |
| Captures | 213 screenshots in headless Chromium 157: every state of the three prototypes in the dark theme at 1280 by 800, the recipient page in light and dark at 1280 and at 390 wide with touch, and chosen desktop states in light and at 390 wide. No console error in any of them. |
| Automated accessibility | axe-core 4.10.2 with the WCAG 2.0, 2.1 and 2.2 A and AA rules on all 80 states in both themes (160 runs). One finding, a warning banner inside a definition list, was fixed. |
| Keyboard | Each flow was driven by keyboard only in headless Chromium: open, move, submit, error, Escape. The focus orders below are what that run recorded. |
| Existing prototypes | `desktop-vault.html`, `web-vault.html` and `tablet.html` render as before; the changes to the shared vault shell are opt-in. |
| Not checked | A real screen reader. The roles, names and live regions below are what the markup declares, not what a screen reader was heard to say. |

## Share by link

### Decisions

| Topic | Decision | Reason |
| --- | --- | --- |
| Where it starts | "Share by link" is an icon button in the item header and an entry in the item menu, on logins, notes and documents. On other types the menu entry is shown disabled with "Links can share logins, notes and documents." | #42 names those three. A missing entry reads as a bug; a disabled one with the reason does not. |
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
| Revoke | Asks first. "Revoke this link?" with Cancel as the default button and "Revoke link" as the danger button. The body says how often the link was opened and, for a login, "If the password could have reached the wrong person, change it on Example Mail." | Revoke cannot be undone and does not undo a view; the dialog says both. |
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
| Choose an item | "Item to share", button "Choose an item", hint "Logins, notes and documents can be shared by link." |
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
| No links | "No shared links". "A link lets someone without an Obsidian account open one login, note, document or text in their browser. To share an item, open it and choose Share by link." Button "Share a text". |

### The recipient page

| Topic | Decision | Reason |
| --- | --- | --- |
| Page title | "Shared secret · Obsidian". Ended links: "Link no longer opens · Obsidian". Problems: "Link problem · Obsidian". After saving: "Saved · Obsidian". Never the item's name. The separator is ` · `, never a pipe. | The title lands in browser history, tab lists and link previews. Security review. |
| Description | "Someone shared a secret with you through Obsidian. Open the link to see it. A link can expire or stop opening after a set number of views." The Open Graph and Twitter titles and description repeat the page title and this text, and are the same for every link. | A preview that differs per link would say something about the secret. Security review. |
| Indexing and referrer | `noindex, nofollow` and `no-referrer`. Security review. | A share page has no business in a search index, and its address should not travel in a referrer. |
| Press before showing | The page opens on "A secret was shared with you" with when the link ends, how many views are left, and "Show the secret". Nothing is fetched or counted until that press. | Threat model 14c: a preview bot must not use a view. |
| Sender | The page never names the sender. | The server does not know who the recipient expects, and a name on an unauthenticated page is a phishing aid. Security review. |
| Shown secret | The item's name and type, then the fields as the app shows them: label, value, Copy, and Show on hidden values. Addresses in a shared item are text, not links. | The same field rows as the vault, so nothing new to learn. A page that holds a secret should not offer a link away from itself. Security review for the links. |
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
| `ready` | A secret was shared with you | "Someone sent you this link to give you a password, a note or a file through Obsidian, a password manager. You do not need an account." Facts: "Available until 9 Dec 2026, 14:10", "Can be shown 4 more times. Showing it now uses one." | Show the secret |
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
| Share sheet, keys | Enter in a field creates the link. Escape closes the sheet and returns focus to the control that opened it. |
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
| Default key | "Post-quantum", marked "Recommended": "ML-DSA-44 combined with Ed25519 in one key. Servers need OpenSSH 10.6 or newer." | The owner's default. The name says what it is for; the algorithm is in the line under it for people who look for it. |
| Second key by default | With the post-quantum key chosen, "Also create an Ed25519 key for older servers" is ticked: "OpenSSH 10.6 came out in October 2026, so many servers do not accept the post-quantum key yet. Use the Ed25519 key on those and the post-quantum key everywhere else." Both keys live in one item. | Without it the default key fails on most servers today and the person falls back to whatever they had. The tick can be removed. |
| Ed25519 | Second in the list: "For servers that do not accept the post-quantum key yet. Not post-quantum. Servers need OpenSSH 6.5 or newer." No warning banner. | It is the right fallback, and it is said plainly that it is not post-quantum. |
| RSA and ECDSA | Under a caption, "Older types, for servers that accept nothing newer". RSA offers 3072 and 4096 bits, default 4096. ECDSA offers P-256, P-384 and P-521. | They stay reachable for the servers that need them, below the two better choices. |
| The warning | Choosing RSA or ECDSA shows a warning banner under the choice: "**RSA keys are not safe against future quantum computers.** US agencies (NSA, CISA) advise moving to post-quantum cryptography now. Use the post-quantum key unless a server only accepts RSA. Read the guidance on cisa.gov". The same for ECDSA. Security review for the sentence and the link. | The owner's copy. It states the fact, names who says so, says what to do instead, and links the source. |
| Warning, not alarm | The banner uses the warning status, a triangle and amber, not the danger status. "Generate key" keeps its name, stays enabled and asks for no extra confirmation. Nothing blinks, blocks or repeats. | The person may have a server that takes nothing else. The choice is theirs once they have read one sentence. |
| The mark on a saved key | In the item, the type line carries a badge and a "Why" link. RSA and ECDSA: a warning badge "Not post-quantum". Ed25519: a neutral badge "Not post-quantum". The post-quantum key has no badge. "Why" opens the same sentence with the cisa.gov link and "Generate a post-quantum key". | The mark is where the person reads the key type. It is not in the item list and not a banner on every visit. |
| Why Ed25519 is neutral | "Ed25519 keys are not safe against future quantum computers. They are still the right key for a server that does not accept the post-quantum key yet, which means OpenSSH older than 10.6. Move each server to a post-quantum key once it is updated." | Honest about the limit without warning against the fallback the app itself offers. Security review. |
| Item view | Per key: Type with the algorithm name, Public key in a three-line block with "Copy public key" and "Show the whole key", Fingerprint with Copy, "Accepted by". Then the private key row, the comment, and how to find a server's OpenSSH version. | The owner's list: view public key and fingerprint, copy public key, export. |
| Public key block | Three lines, then cut with an ellipsis. "Show the whole key" opens it; "Show less" closes it. Copy always copies the whole key. | A post-quantum public key is 1,828 characters, measured on a key made with OpenSSH 10.6p2. Ed25519 fits in three lines and gets no toggle. |
| Private key | Never shown on screen. The row says "Kept in this item" and "Encrypted with the rest of your vault. Obsidian does not show a private key on screen.", with "Export". | There is no reason to read a private key, and a screen is the easiest place to lose one. |
| Which server takes which key | "Accepted by" on each key, and one line at the end: "To see which OpenSSH a server runs, connect with `ssh -v user@host` and read the line that says “remote software version”." | The person needs to know which of two public keys to paste where. |
| Export | A dialog. Key (when the item has two), What to export: "Public key" with "Safe to give to servers and to other people." or "Private key" with "Whoever has this file can sign in as you." The file name is shown: "Saved as laptop-key-mldsa44-ed25519.pub in OpenSSH format. You choose the folder next." | The public key is the default because it is the one that is safe to hand out. |
| Private key export | Asks for a passphrase for the file. "Export without a passphrase" is a tick box that shows a warning: "The file will hold the private key unprotected. Anyone who can read the file can use the key. Delete it once it is where it needs to be." Security review. | Protected is the default; unprotected is possible for the tools that need it, and is said plainly. |
| Import | The form's second mode. "Choose a file" or "Paste from the clipboard", with "For example id_ed25519, not the .pub file. Obsidian reads the key on this device and keeps a copy in your vault. The file is not changed or deleted. A pasted key is read from the clipboard without being shown." Security review for the clipboard read. | A private key pasted into a visible field would be on screen. |
| Import, after reading | Shows what was read, Type, Fingerprint, Comment, and only then asks for a Title, filled from the comment. | The person confirms it is the key they meant by its fingerprint before naming it. |
| Import, protected file | "Passphrase for this key" with "This key file is protected by a passphrase. Obsidian needs it once to read the key." and "Unlock key". | The passphrase is asked for once and is not kept. How the key is then stored is for engineering. |
| Import, RSA or ECDSA | The same warning banner as in Generate, under what was read. "Import key" stays enabled. | An existing key must be importable; the person is told what it is. |
| Import, DSA | Refused: "Obsidian cannot import this kind of key (ssh-dss). OpenSSH removed DSA keys in release 10.0." Security review. | A key no current OpenSSH accepts is not worth carrying. |
| Edit | Title and comment only. "The key itself cannot be edited. To replace it, generate a new key, add it to your servers, then remove this one from them." | A key is replaced, not changed. |
| Comment | Optional. "Ends the public key line so you can tell keys apart on a server. Servers and their admins can read it." | It is the one field that leaves the vault with the public key. |

### Copy: SSH keys

| State | Copy |
| --- | --- |
| Form title, modes | "New SSH key". "Generate", "Import". |
| Buttons | "Generate key". While working: "Generating" with a spinner and "Generating on this device." After a failure: "Try again". Import: "Import key". |
| Under the form | "The key is generated on this device and saved encrypted in the vault you choose." Security review. |
| Title missing | "Give this key a title." |
| Could not generate | "The key was not generated. Nothing was saved. Try again, and if it keeps failing, restart Obsidian." |
| Generated | "Key saved to Personal. Add the post-quantum public key to servers running OpenSSH 10.6 or newer, and the Ed25519 public key to older ones." |
| Imported | "Key saved to Personal. Add the public key to each server or service you sign in to." |
| RSA, ECDSA hints | "Accepted by almost every SSH server, including very old ones." "Servers need OpenSSH 5.7 or newer." |
| Accepted by | "Servers running OpenSSH 10.6 or newer", "Servers running OpenSSH 6.5 or newer", "Servers running OpenSSH 5.7 or newer", "Almost every SSH server, including very old ones". |
| List row | "Post-quantum and Ed25519 · mara@laptop", "RSA 4096 · mara@nas". |
| Wrong passphrase | "That passphrase did not unlock the key. Check Caps Lock and try again." |
| Public key chosen | "That is a public key. Choose the private key file, usually the same name without .pub." |
| Not a key | "That file is not an SSH private key. Nothing was imported." |
| Already in the vault | "This key is already in your vault. It is the key in Deploy key (build runner), in Example Works." with "Open that item". "Import key" is disabled. |
| Export, passphrase missing | "Enter a passphrase, or choose to export without one." |
| Export, passphrase hint | "The file is encrypted with it. SSH asks for it when the key is used." |
| Announcements | "Public key copied", "Fingerprint copied", "Saved laptop-key-mldsa44-ed25519.pub", "Key imported and saved to Personal". |

### Focus, keyboard and screen readers

| Surface | Behaviour |
| --- | --- |
| New key form | Opens with focus on the chosen mode, Generate or Import. The header holds the vault, Cancel and the primary button, as in every item form, so they come before the fields in tab order. Then: mode, Title, key type, the option under the chosen type, Comment. Enter in a field submits. |
| Key type | One radio group, one tab stop; arrow keys move and choose. Choosing a type shows its options directly under it, so they are next in tab order. |
| The warning banner | `role="status"`, so it is announced when RSA or ECDSA is chosen without moving focus. Its link is in the tab order after the size or curve. |
| Title missing | Focus moves to Title, which is `aria-invalid` and described by "Give this key a title." |
| Import | Tab: mode, Choose a file, Paste from the clipboard. After a key is read focus moves to Title. For a protected file focus moves to the passphrase; Enter there unlocks the key. Errors are `role="alert"` under the two buttons. |
| "Why" | A link-style button named "Why RSA is marked not post-quantum", with `aria-expanded`. It opens a popover with focus on the guidance link. Escape closes it and returns focus to "Why". |
| Public key | The block is a labelled group. "Show the whole key" has `aria-expanded`. |
| Export | Opens with focus on the chosen key, or on "Public key" when the item has one key. Tab: key, what to export, the passphrase and its Show button and the tick box when Private key is chosen, Cancel, Export, Close. Escape closes it and returns focus to "Export". |
| Badges | "Not post-quantum" is text with an icon. The warning and neutral marks differ by icon shape and by colour. |

### Facts the copy relies on

| Claim in the interface | Source, read on 2026-12-04 |
| --- | --- |
| The post-quantum key type is `ssh-mldsa44-ed25519` and servers need OpenSSH 10.6 | OpenSSH release notes: the type was experimental in 10.4 (2026-07-06) and enabled in 10.6 (2026-10-06). `ssh -Q key` on OpenSSH 10.6p2 lists `ssh-mldsa44-ed25519`. Keys made with the experimental format have to be made again. |
| "OpenSSH 10.6 came out in October 2026" | Release notes, 10.6 dated 2026-10-06. |
| Ed25519 needs OpenSSH 6.5 | Release notes, 6.5. |
| ECDSA needs OpenSSH 5.7 | Release notes, 5.7 (2011-01-24), curves nistp256, nistp384 and nistp521. |
| "OpenSSH removed DSA keys in release 10.0" | Release notes, 10.0 (2025-04-09). |
| Fingerprints are shown as SHA256 | `ssh-keygen(1)`: the default fingerprint hash is sha256. |
| "remote software version" | The text is in the OpenSSH 10.6p2 client, in its debug output. |
| The guidance link | `https://www.cisa.gov/quantum`, CISA's Post-Quantum Cryptography Initiative, which says organizations must begin preparing now. |
| Not confirmed | The page behind the link does not name RSA, ECDSA or Ed25519, and the NSA's own page refused an automated read. The sentence "US agencies (NSA, CISA) advise moving to post-quantum cryptography now" is the owner's and needs engineering to confirm its source before it ships. |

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
| The email step: wording that does not confirm an address, and how long a code lasts | "If ada.sample@example.com is an address the sender named", 10 minutes. |
| Whether a shared login carries its one-time code | The copy shows every field of the item, the one-time code included. |
| Whether addresses in a shared item are links | Text. |
| The footer sentence and "The server never receives the part after #" | As written above. |
| Whether the link and the passcode can be shown again by the sender's app | The link can be copied again from its row; the passcode is shown once. |
| Clearing the clipboard after a link or passcode is copied | Not shown. |
| Default expiry and views; the file size limit; how long ended links are kept | 7 days, 5 views, 50 MB, kept. |
| How "Save to Obsidian" hands the secret to the app, whether the page can learn that it arrived, and whether it uses a view | A button that opens the app, with both a confirmed and an unconfirmed result. |
| Naming the sender on the page | Never named. |
| "Not post-quantum" on Ed25519 and the sentence that explains it | A neutral badge and "Why". |
| The NSA and CISA sentence and its link | As the owner wrote it, linking to cisa.gov/quantum. |
| "The key is generated on this device and saved encrypted in the vault you choose." | As written. |
| Private key export: asking for the master password again, rules for the passphrase, and whether export without a passphrase is allowed | A passphrase by default, a tick box and a warning to go without. No master password prompt is drawn. |
| Reading a pasted key from the clipboard without showing it | A button, no visible field. |
| Refusing DSA keys | Refused with the reason. |
| How an imported key that had a passphrase is stored | "Obsidian needs it once to read the key." |
| RSA at 2048 bits on import | Imported with the same warning as any RSA key. Generate offers 3072 and 4096 only. |

## For the owner

Should Wi-Fi networks, cards and API credentials be shareable by link? #42 names logins, notes and documents, and the prototype stops there.

## Not prototyped

- The mobile, web vault and extension versions of the share sheet and the key item. They follow the desktop design.
- The email that carries the code to a named person.
- The organization admin screen that sets link limits.
- Using a key from the vault as an SSH agent.
- The system file chooser and the folder chooser for export.
