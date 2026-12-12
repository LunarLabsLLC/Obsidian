# Security Center: design decisions for the first desktop build

Issue #52. The core crate `obsidian-security` and the CLI already work out weak and reused passwords and run the breach check. This file decides what the desktop app shows for them. It describes `security-center.html` in this folder. Nothing here is implemented by this file, and the section on the breach check stands only once engineering accepts it.

The component contract in the design docs (components, section 11) still holds. Where a row below differs from it, this file is right and the contract is updated with it.

Prototype: `security-center.html?state=<state>&mode=light|dark`. States: `overview`, `finding-menu`, `item-finding`, `dismissed`, `hidden`, `breached`, `reused`, `weak`, `breach-explainer`, `breach-first-run`, `breach-running`, `breach-failed`, `breach-refused`, `breach-off`, `breach-mirror`, `breach-server-off`, `checking`, `all-clear`, `clear-unchecked`, `all-dismissed`, `no-passwords`. The states named "Later" (`two-step`, `expiring`, `devices`, `recovery`, `recovery-hold`) show checks that have no data yet. The phone layout of the same component is in `mobile-app.html` (`security-*` states).

## Information architecture

| Topic | Decision | Why |
| --- | --- | --- |
| Where it lives | A page in the vault shell, opened from "Security Center" in the sidebar, as in the prototype. Not a dashboard: no score, grade, gauge or tiles of numbers. | The person comes here to work through a list. A score invites watching a number; a list invites fixing things. The counts sit in the list of checks, where they also navigate. |
| Checks in the first build | Needs attention, Found in a breach, Reused passwords, Weak passwords, Dismissed. In that order. | These are the checks core can answer today. A check with no data behind it is not listed, not even greyed out: a row that can never show anything teaches people to ignore the list. |
| Order of the checks | By how much the finding matters: breach, reused, weak. | The contract listed weak first. A leaked password is the one to act on first, so it leads, in the list of checks and inside Needs attention. |
| Needs attention | One row per item, however many findings it has. Sorted: in a breach list first, then reused (the password shared by the most items first), then weak (Weak before Fair). Ties by title. | One item is one job: change that password. Three rows for one password would triple the count for a single fix. |
| Summary line | "8 things to look at" or "Nothing needs attention", then "14 passwords checked on this device." and, when something is dismissed, a link "2 dismissed". It also says when the breach check has not run or did not finish. | The number of passwords checked is what makes "nothing found" believable. The dismissed link keeps hidden findings one step away. |
| "Check now" | Removed from the summary line. Weak and reused are worked out again whenever the page opens and whenever an item changes while it is open. "Check now" belongs to the breach check, which is the only one that takes a decision to run. | A button that re-runs something already current does nothing the person can see. |
| Sidebar | No count on the "Security Center" row. | The sidebar counts are item counts. A findings count beside them would read as one more item count and would be on screen all day. |
| In the vault itself | An item with a finding keeps the marker the vault list already draws and the badge in the item header, both naming the most serious finding. Under the header the item shows one notice: "This password is in a breach list and is easy to guess. Change it on shop.example.net, then save the new one here with Edit." State `item-finding`. | The fix happens on the item, and most people will meet a finding there before they open Security Center. The sentence says what was found and the two steps, in order. |
| Browser extension popup | Security Center does not go in the popup, and the extension runs none of the checks. The popup shows nothing about findings in the first build. | The popup is a small surface that closes when the person clicks away, made for the page in front of them. Working through a list needs a window that stays open. Running the checks there would also have the extension read every password in the vault and send the breach lookups, which is work for the app the person opened to look after the vault. |

## Finding rows and severity

| Topic | Decision | Why |
| --- | --- | --- |
| Levels | Two. "In a breach list" is drawn as danger. "Reused", "Weak" and "Fair" are drawn as warning. Each is an icon and a word, never colour alone. | The design language keeps red for something that is wrong now. A password in a public list is. A reused or guessable one is a risk that has not happened yet. |
| Weak and Fair | A weak finding carries the strength meter's own word: "Weak" for a score of 0 or 1, "Fair" for 2. Both are listed and both count. | Core lists every password that scores below 3. The item form calls a score of 2 "Fair", so a row that called it "Weak" would contradict the form. |
| What a row holds | Item tile and title; then the line the vault list shows under the title (the username for a login) and the vault; then the labels; then one short sentence. | Two logins for one site differ only by username, and the same title can sit in two vaults. |
| The sentence | Breach: "The password is known. Change this one first." Reused: "Same password as Example Works SSO and Git Forge." (from four items on: "Same password as Example Works SSO and 2 other items."). Weak: "Easy to guess." Fair: "Could be guessed with enough tries." | It says what was found in words a label cannot. The longer explanation, "It does not mean this account was broken into", is said once under the heading of Found in a breach and not on every row. |
| Not shown | How many times a password was seen in breaches, the password's length, a score number. | The count is the same advice at 1 and at 10,000. Length on screen tells a bystander something about the password. |
| Opening | Pressing a row opens its item in the vault. There is no "Change password" or "Open item" button on the row. A row has a button of its own only when the fix is something other than opening the item (later checks: "Set up", "Review"). | Every password row has the same action, so eight buttons with the same words said nothing and outweighed the findings. "Change password" also promised something the app cannot do: the password is changed on the site. |
| Coming back | Security Center keeps the selected check and the scroll position when the person returns from the item. | Working through a list means going there and back once per item. |
| More menu | "Open website" (only when the item has one) and "Dismiss". On a row with several findings there is one Dismiss per finding: Dismiss "In a breach list", Dismiss "Weak". | Opening the site is the first step of the fix. A single Dismiss on a row with two findings would not say which one goes. |
| Reused passwords | Grouped under "Same password in 3 items", largest group first. Rows in a group do not repeat the sentence. | The group is the finding. |
| Items the person cannot edit | The finding is listed. The notice on the item ends with "You can view this item but not edit it. Ask someone who can edit Example Works to change it." instead of the Edit step. Not drawn. | The risk is theirs too, but the fix is not. |
| Known limit | The same account saved twice shows as reused. Dismissing is the way out in the first build. | Core compares passwords, not accounts. Telling duplicates apart is a check of its own. |

## Empty and loading states

| State | What it shows |
| --- | --- |
| Nothing found (`all-clear`) | "Nothing to do here". "None of your 14 passwords is weak or reused. None is in the breach list, last checked today at 15:40." |
| Nothing found, breach check off or not run (`clear-unchecked`) | The same without the breach sentence, and instead: "The breach check is off, so Obsidian cannot say whether one has leaked." The all-clear never covers a check that did not run. |
| Everything dismissed (`all-dismissed`) | "Nothing left to do here". "Everything Obsidian found is dismissed: 9 findings." with "Show dismissed". |
| No passwords (`no-passwords`) | Summary "Nothing to check yet". "No passwords to check yet". "Logins and other items with a password are checked here as you add them." |
| One check empty | "No password is used in more than one item." "No password is rated Weak or Fair." "None of your passwords is in the breach list." |
| Checking (`checking`) | Summary "Checking". Five placeholder rows. No counts in the list of checks until the answer is in. Shown only if the checks take longer than a moment. |
| Breach check running (`breach-running`) | "Breach check running". "Have I Been Pwned has answered 9 of 14 lookups. You can keep working. The check stops if Obsidian locks." Findings appear as they are found. |
| Breach check did not finish (`breach-failed`) | "Breach check did not finish". "Have I Been Pwned stopped answering after 9 of 14 lookups. The passwords behind the other 5 were not checked. Nothing in your vault changed." with "Try again". Findings from the answered lookups stay. The summary line says the check did not finish. |
| Breach check did not run, the source leads here (`breach-refused`) | "Breach check did not run". With a mirror set: "mirror.example, set by the admin of vault.example, leads to this device, so Obsidian did not connect to it. No part of any password was sent this time. Ask the admin to change that setting, then try again." Without one: "The address for Have I Been Pwned leads to this device, so Obsidian did not connect to it. No part of any password was sent this time. A network filter or DNS blocker can cause this. Allow api.pwnedpasswords.com there, then try again." All three buttons stay: "How it works", "Try again", "Turn off". Nothing is sent, so no finding changes and none is lost. The summary line and the nav chip say the check did not run, as they do for a setting that cannot be read. |

A screen reader is told when a breach run starts and when it ends, with the result. It is not told each lookup (#377). A run that stops before it connects is announced as such: "Breach check stopped before connecting. The list set by your server leads to this device. No part of any password was sent.", or "The address for Have I Been Pwned leads to this device." when no mirror is set.

## Dismissing

| Topic | Decision | Why |
| --- | --- | --- |
| One kind | "Dismiss" only. "Exclude from the check" is removed from the design. | Two ways to hide a row, with a difference nobody could guess from the names. |
| What it does | Hides one finding on one item until that item's password changes. Then the new password is checked like any other. | A person dismisses "weak" for a four-digit PIN the site insists on. If the PIN changes, the question is fair to ask again. |
| Whose | The person's own. Dismissing a finding on an item in a shared vault hides it for nobody else. | Hiding a breached password from every other member is not one member's call. |
| Undo | The row is replaced by "Dismissed: NAS admin, weak." with "Undo", and focus moves to Undo. | Nothing is hidden without a way back in the same place. |
| Where they go | "Dismissed" in the list of checks, with a count. Each row has "Show again". The button was "Check again" in the contract. | A dismissed finding is still checked. It is only not shown. |
| Counting | Dismissed findings are not counted in "things to look at". The summary line links to them whenever there are any. | The count is work left. The link keeps it honest. |
| Breach findings | Can be dismissed like the others. | A throwaway account is the person's call. While a finding is dismissed, the item shows no notice and no marker for it. |

## Breach check: what it reveals and when

Every sentence in this section is a security statement and needs security review before it ships in the app.

| Topic | Decision |
| --- | --- |
| Before anything is sent | Nothing leaves the device until the person answers the first-run notice (ADR 0010 F5). The notice says what is compared with what, that only the first 5 characters of each SHA-1 hash leave the device, and how many lookups it will make. "Start checking", "Leave it off", "How it works". State `breach-first-run`. |
| What the service can see | Said in "How it works": for each lookup, those 5 characters, the time and this device's network address. It also sees how many lookups there are, about one for each different password, and could tell when the same set is checked again. It never gets a password, a full hash, a site, a username or the account. The earlier text named only the 5 characters and the address. |
| What a finding means | "A password in a list of leaked passwords is known to attackers, whichever account it leaked from. It does not mean this account was broken into." |
| When it runs | Once when the person chooses "Start checking". After that, when Obsidian is unlocked and the last run is more than 7 days old, and when the person presses "Check now". Never when an item is saved, and never while locked. |
| Why not at save | A lookup made the moment a password is saved ties one lookup to one moment and one new account. A weekly run sends them together. |
| The line on the page | "Breach check on. Last run today at 15:40 against Have I Been Pwned. Runs again in 7 days." with "How it works", "Check now" and "Turn off". On a mirror it names the mirror and who set it. |
| Turning it off | Stops the lookups and removes the findings the check produced. The page says the check is off and that Obsidian cannot tell whether a password has leaked. Off for the whole server (#85) has no "Turn on" and says the admin turned it off. |

## What engineering must expose

When this was decided the desktop app had no command for any of this, so the screen is not built in this change. #404 has since added part of the list to the desktop command layer. Each item ends with where it stands after #404.

1. **The local report.** Passwords checked; and for each item with a finding: a handle to open it, title, the vault list's second line, vault name, website host if it has one, whether the person can edit it, the score (0, 1 or 2) if it is weak, and the other items that share its password if it is reused. Items in the trash are left out. *Exposed: `security_report`.*
2. **When it is worked out.** On opening Security Center and when an item changes. If the marker in the vault list ships, also after unlock. *The screen's part now: it asks for the report at those moments.*
3. **The same strength word everywhere.** The item form scores a password on its own. The report also counts the username, the email and the title against it. The same password can read "Good" in the form and be listed as "Fair" here. Both must use the same inputs. *Open: the item form still scores the password alone.*
4. **Breach check, before a run.** Whether the person has answered the first-run notice and how; how many lookups a run would make, worked out without sending anything; the source in use (Have I Been Pwned, a mirror and who set it, or off for the server, #85). *Partly exposed: `breach_plan` gives the number of passwords and lookups and sends nothing. Open: the answer to the first-run notice, and the source in use (the command takes the source it is handed; the server's pin is #393).*
5. **Breach check, a run.** Start; progress as lookups answered out of the total; stop on lock; the result when a lookup fails part-way (which lookups were answered, so the findings from those can be shown); the time of the last finished run; the weekly run when due. *Partly exposed: `breach_check` runs the lookups and stops when the vault locks. When a lookup fails it returns how many were answered out of the total, with the findings from those. Open: progress while a run is going (the command answers once, at the end), the time of the last finished run, and the weekly run.*
6. **Breach results that last.** The findings survive a restart, are stored encrypted, are dropped for an item when its password changes, and are all dropped when the check is turned off. *Open: nothing keeps a breach result yet.*
7. **Dismissals.** Dismiss and show again for one finding on one item; the list of dismissed findings; a dismissal ends when that item's password changes; a dismissal on a shared item is not visible to other members. Kept across restarts. Syncing them to the person's other devices is wanted and can follow. *Exposed: `dismiss_finding` and `show_finding`; the report marks dismissed findings, and a dismissal is stored in the item's encrypted record. The shared-item rule waits for shared vaults.*
8. **What a lookup carries.** The exact request: the path, the padding header, and whatever identifies the app (a user agent), so the "How it works" text is exact. *Known: one GET per lookup to `{source}/range/{the first five characters of the password's SHA-1}`, with the header `add-padding: true` and the user agent `obsidian-cli`, sent from the app's Rust side and not from its window.*

## Not in the first build

Two-step available, Expiring or due, Devices and sign-ins and Recovery (no data yet; their states stay in the prototype as "Later"). A guided change-password flow. Telling a duplicate item from a reused password. Anything in the browser extension.
