# Changelog

All notable changes to this project are documented here. The format follows [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-16

### Breaking Changes

- **crypto:** A vault password slot sealed from a password that
contains compatibility characters no longer opens with the unfolded
form. No Obsidian data exists yet.
- **vault:** The vault record format changes from Entry to
Record, and the FFI entry, code and import functions are removed.
- **vault:** Passwords that met the old 8-character rule but
fail the new policy are refused when a vault, backup or master
password is set. Existing slots still unlock.
- **vault:** Stores at schema 3 and commits at format 3 no longer
open; VaultError::AccountUnsupported is removed.
- **vault:** Revoking a device now requires a replacement Recovery
Key. Callers that revoke with RotationRecovery::Entered or None now get
- **crypto:** Every object that carries a suite id now uses 2;
objects written with suite 1 are refused.
- **keys:** Every object that carries a suite id now uses 2;
objects written with suite 1 are refused.
- **ffi:** Revoke_device and resume_rotation take a new optional
transport argument.
- **server:** POST /v1/auth/lookup is removed, signin and recover take
--account instead of --email, and sign_in takes an account id.

* security(server): clear unsafe stored emails in migration 0008

The strict addr-spec in normalize_email only guards new writes. A row
written by migrations 0003 to 0007 can still hold a display-name form
such as `x <victim@example.com>`, and Mailer::send feeds the stored
string straight to lettre's Mailbox parser, so a server with SMTP
configured keeps delivering recovery notices to the smuggled mailbox.
0008 now nulls every stored address holding an RFC 5322 special on both
dialects, in the same migration that drops the unique index.
- **core:** The pairing version goes from 1 to 3 and clients refuse a
server without the pairing_commit_reveal capability, so both devices and the
server must be upgraded together.
- **ffi:** The pairing version goes from 1 to 3 and clients refuse a
server without the pairing_commit_reveal capability, so both devices and the
server must be upgraded together.
- **crypto:** Every receipt, request proof and recovery proof body
now carries sig_alg, so bodies written without it are refused and older
clients cannot verify the new ones.
- **keys:** ShareGrant::open is no longer public; use
- **ffi:** ObsidianStore::breach_lookups, breach_answer,
BreachRequestView and BreachHeader are removed from the FFI. No
Swift or Kotlin caller used them.
- **ffi:** Replace breach_check with breach_plan, set_breach_consent
and run_breach_check.

### Security

- **server:** Bound login and replay tables per source and device
- **server:** Check key files on the opened descriptor
- **sync:** Refuse receipts dated ahead of the local clock
- **cli:** Mark clipboard copies as sensitive on wayland
- **cli:** Zeroize agent messages and unbuffered secret reads
- **core:** Keep the secret key in the linux keystore (#116)
- **attachments:** Re-encrypt attachments after a device revocation (#118)
- **desktop:** Stop background sync from resetting the idle clock (#207)
- **ffi:** Require hardware protection to approve a pairing (#214)
- **cli:** Do not print untrusted server error text raw (#221)
- **cli:** Skip the account line on stdin when the agent answers (#201)
- **server:** Read only the snapshot rows that fit the page (#196)
- **release:** Pin tool hashes and lock release npm deps (#182)
- **vault:** Bind the outbox table to the sealed account state (#220)
- **sync:** Bound the unverified history a paged pull buffers (#185)
- **server:** Quota pending sign-up and enrolment tables (#186)
- **import:** Clean file-supplied column names and type strings (#210)
- **keystore:** Report a failed Secret Key removal on sign-out (#204)
- **sync:** Verify a pairing registry advance page by page (#238)
- **extension:** Tie save and fill to real user actions (#130)
- **crypto:** Seal with x-wing hpke from genesis (#233)
- **extension:** Bind autofill to the document security origin (#199)
- **deps:** Update serde_json to 1.0.157 (#293)
- **cli:** Keep key material out of json in three more commands (#261)
- **extension:** Close two clickjacking gaps in menu and prompt (#295)
- **desktop:** Never pass a website url through a shell (#291)
- **server:** Bump the distroless base past libc6 CVE-2026-136270 (#318)
- **server:** Rate-limit snapshot reads per account (#268)
- **sync:** Keep a pending rotation on an unsigned answer (#270)
- **desktop:** Lock at once while a sync is in flight (#299)
- **deps:** Bump lettre for rustsec advisories (#333)
- **server:** Admit only light sources into a crowded replay cache (#328)
- **server:** Cap, charge and stop replaying the registry (#334)
- **core:** Accept only canonical account ids in a kit payload (#339)
- **core:** Confirm a revocation key by typing it back (#357)
- **desktop:** Hide the locked account id and pin the connect lock (#358)
- **sync:** Keep a pending identity on an unsigned answer (#360)
- **breach:** Honour the breach source the server pins (#393)
- **net:** Cap and pin the breach range client (#421)
- **keystore:** Seal the Windows Secret Key with DPAPI (#432)
- **android:** Keep recovery key and drop stale writes (#441)
- **server:** Record request proofs before reading the body (#472)
- **server:** Look the device up again after the body is read (#477)
- **server:** Limit how slowly a request may arrive (#481)
- **server:** Cap open connections per source address (#485)
- **cli:** Stop a stuck client from holding the agent open (#491)
- **server:** End sign-in when a device is revoked (#503)
- **windows:** Restrict legacy secret key files (#532)
- **sync:** Refuse post-dated receipts on pairing snapshots (#544)
- **extension:** Check passkey rp ids against the psl (#547)
- **windows:** Restrict sensitive files to the current user (#546)
- **cli:** Close review 1 findings r5 r6 r16 and import cap (#549)
- **vault:** Refuse registry entries signed by browser devices (#550)
- **ffi:** Guard native breach lookups against local peers (#552)
- **passkey:** Hide signing keys and bind wasm ceremonies (#553)
- **windows:** Restrict the data directory to the current user (#554)
- **keys:** Drop verification when a pinned identity rotates (#565)
- Close out review 1 low and info findings (#569)
- **server:** Bind org id and subject into the audit hash chain (#586)
- **http:** Enforce breach source checks with proxies (#621)
- **extension:** Bind save prompt recovery to its token (#635)
- **extension:** Isolate clipboard clearing state (#636)
- **extension:** Isolate vault setup metadata (#639)
- **extension:** Bind frame actions to live sessions (#643)
- **linux:** Isolate the appimage web process where supported (#646)
- **windows:** Restrict desktop app-data file writes (#649)
- **ci:** Isolate pull request jobs from the docker socket (#652)

### Features

- **core:** Import astra core crates under obsidian labels
- **account:** Add account key layer with opaque login
- **model:** Add the password manager item model
- **keys:** Add vault keys, identity keys and vault sharing
- **account:** Bind device enrolment to the opaque login session
- **server:** Add server skeleton with opaque login and signed requests
- **generator:** Add password, passphrase and username generator
- **vault:** Unlock the store with the account secret key and password
- **cli:** Add the obsidian command-line client
- **vault:** Add relay checks for server-side verification
- **sync:** Add a blocking session driver
- **server:** Add sync storage and endpoints
- **cli:** Generate passwords, passphrases and usernames
- **keys:** Expose the vault manifest key and record limits
- **cli:** Add account change-password and rotate-secret-key
- **server:** Add attachment blob store with fs and s3 backends
- **account:** Bind credential changes and add a login decoy
- **vault:** Add the sign-in identity and loopback server urls
- **sync:** Add auth wire types, sign-in and the join driver
- **server:** Sign in by email, audit abandoned logins
- **cli:** Sign up, sign in and sync against a server
- **design:** Add thirteen themes and css token output
- **design:** Add the open icon set with its license
- **brand:** Add platform app icons for every target
- **design:** Add interactive prototypes for every surface
- **sync:** Carry identity rotation and vault adds after linking
- **cli:** Change credentials and create vaults on linked stores
- **sync:** Rotate vault keys over sync with rekey commits
- **cli:** Rotate account keys across linked devices
- **sync:** Carry device enrolment and vault delete over sync
- **server:** Record attachment ids write-once in the database
- Bootstrap tooling, core crates, server, cli sync and design system (#88)
- **vault:** Add a byte store and clock seam for wasm
- **wasm:** Add the obsidian-wasm binding crate
- **wasm:** Split vault creation into a setup module
- **wasm:** Run the vault in wasm and add the obsidian-wasm crate (#94)
- **design:** Use iconsax free icons as the default set (#96)
- **crypto:** Add a key purpose for encrypted exports
- **vault:** Land an import batch in one transaction
- **import:** Map whole items and add the encrypted export format
- **cli:** Add import and encrypted export commands
- **cli:** Add importers and an encrypted export (#98)
- **server:** Self-hosting image and plaintext canary test (#99)
- **sync:** Device lifecycle, recovery kit and recovery hold (#102)
- **design:** Close the extension design gaps (#106)
- **desktop:** Add the tauri desktop app for linux (#104)
- **desktop:** Add the tauri desktop app for linux (#104)
- **core:** Add client-side security report and breach checks (#109)
- **server:** Add encrypted attachments and smtp notices (#110)
- **extension:** Add the mv3 extension for chromium and firefox (#103)
- **desktop:** Implement the design review handoff (#112)
- **extension:** Implement the extension design decisions (#114)
- **sync:** Link pre-rotated vaults and resume stopped approvals (#113)
- **server:** Pin breach source and two-step minimum from the env (#121)
- **ssh:** Generate, import and export ssh keys (#228)
- **ffi:** Serve vault reads while a released write runs (#330)
- **extension:** Say in the popup why a sign-in got no save offer (#361)
- **import:** Read browser and Apple Passwords CSV exports (#370)
- **extension:** Show the login in the Saved and Already saved prompts (#372)
- **server:** Set or clear the account contact email after signup (#374)
- **server:** Report the pinned breach source and two-step minimum (#380)
- **extension:** Point at the browser's own save-password offer (#376)
- **import:** Read LastPass and Dashlane exports (#373)
- **import:** Read 1Password 1PUX exports (#378)
- **extension:** Offer to save a sign-in sent by a button outside a form (#383)
- **extension:** Close the Saved prompt eight seconds after the press (#385)
- **extension:** Open the inline menu inside the page's modal dialog (#386)
- **extension:** Fill a sign-in form inside a frame of the tab's origin (#384)
- **import:** Read KeePass KDBX 4 databases (#382)
- **security:** Dismiss findings and expose the Security Center (#404)
- **cli:** Print a human panic message instead of a backtrace (#405)
- **server:** Share sign-in state across replicas (#396)
- **desktop:** Add the Security Center screen (#412)
- **core:** Expose vault items and login editing over the ffi
- **android:** Add the phone and tablet app over the rust core
- **cli:** Secret references, obsidian run and .env items (#428)
- **desktop:** Say when a breach source leads back to this device (#445)
- **apple:** Add the ios, ipados and macos app (#451)
- **apple:** Add the app icon set (#480)
- **vault:** Remove device unlock with a fresh credential (#478)
- **apple:** Unlock with the Recovery Key and set a new password (#498)
- **cli:** Read notes and custom field values from stdin (#494)
- **core:** Add the sealed share link format (#499)
- **server:** Add share links that expire and count views (#502)
- **cli:** Read quoted .env values that span lines (#504)
- **vault:** Write backups and exports in sealed chunks (#505)
- **android:** Unlock with the recovery key (#507)
- **cli:** Create, open and revoke share links (#506)
- **core:** Add a passkey authenticator (#510)
- **apple:** Hide the Recovery Key while checking it was saved (#512)
- **brand:** Replace the mirror mark with the padlock (#514)
- **brand:** Recolor the padlock to amethyst (#515)
- **desktop:** Reorder custom fields (#517)
- **desktop:** Join vault search and new item (#518)
- **android:** Expire revealed vault fields (#520)
- **android:** Confirm the recovery key with it hidden (#523)
- **desktop:** Reveal one-time code setup QR codes (#529)
- **android:** Add compact navigation and password generation (#537)
- **server:** Export the verified instance audit ledger (#531)
- **sharing:** Add desktop share links and a recipient viewer (#527)
- **desktop:** Persist and schedule consented breach checks (#526)
- **core:** Verify a signed shared-vault membership log (#545)
- **sync:** Enforce instance maintenance mode (#534)
- **org:** Create an organization with a verified owner (#548)
- **ssh:** Add openssh signing and agent protocol framing (#556)
- **keys:** Add scoped service account identity and grants (#555)
- **keys:** Add pre-sealed emergency access grants (#557)
- **extension:** Orchestrate passkey ceremonies in background (#559)
- **desktop:** Add single-use ssh signing approval state (#561)
- **org:** Update signed org policy with monotonic sequence (#558)
- **ssh:** Add unix socket transport for ssh agent (#560)
- **server:** Add signed audit ledger checkpoints (#563)
- **keys:** Add org recovery key and member enrolment (#564)
- **desktop:** Verify credentials before signing ssh requests (#567)
- **server:** Add emergency access waiting-period endpoints (#566)
- **extension:** Add passkey policy gate and content bridge (#568)
- **desktop:** Run the ssh agent socket when enabled (#570)
- **server:** Revoke emergency grants and refuse browser devices (#571)
- **ssh:** Check macos agent peers and serve clients concurrently (#572)
- **server:** Store and verify shared-vault membership entries (#573)
- **server:** Add owner-scoped org audit log read (#575)
- **server:** Register and revoke scoped service account grants (#576)
- **server:** Let owners grant org admins audit read (#583)
- **server:** Add an operator maintenance command
- **vault:** Publish account keys in the registry genesis
- **server:** Refuse vault reads for ended service account grants (#587)
- **cli:** Show a one-time code setup QR code on the terminal (#588)
- **extension:** Convert passkey results into page credentials (#590)
- **extension:** Add the main-world passkey page hook (#594)
- **server:** Store org recovery enrolments and revocations (#595)
- **server:** Export one org's audit entries for operators (#596)
- **server:** Verify org recovery enrolments against the org key (#598)
- **cli:** Hold uploads and show the banner during maintenance (#597)
- **desktop:** Prompt before signing with an SSH key (#605)
- **keystore:** Store Linux device wrapping keys (#610)
- **audit:** Record service-account snapshot reads (#611)
- **desktop:** Explain findings and respect read-only access (#613)
- **android:** Show local password security findings (#631)
- **linux:** Add optional desktop device unlock (#634)
- **cli:** Export scoped organization audit metadata (#637)
- **android:** Add manual breach checks (#638)
- **tracking:** Link GitHub issues to Plane
- **desktop:** Bind Linux open shortcut once via portal
- **ffi:** Surface maintenance outcome from shared sync
- **keys:** Verify membership entries at the issuer registry head (#650)
- **server:** Send owner email notices for emergency access (#659)
- **server:** Add organization groups and membership management (#660)
- **cli:** Manage ssh keys and export git signing config (#654)
- **cli:** Add scoped service-account grant commands (#655)
- **server:** Bind org groups to vaults (#661)
- **cli:** Request, deny and revoke emergency grants (#662)

### Bug Fixes

- **account:** Refuse trailing bytes after opaque messages
- **vault:** Merge concurrent folder renames by last writer
- **core:** Move the key rotation divergence out of the fuzz note
- **server:** Begin sqlite writes immediately and refuse busy as 503
- **server:** Serialise audit appends across processes on postgres
- **fuzz:** Build the agent request target with the secret json type
- **vault:** Check password strength only where one is chosen
- **cli:** Pluralise counts in import and export output
- **extension:** Apply the build review of the mv3 extension (#120)
- **sync:** Percent-encode the snapshot page token in paged pulls (#184)
- **keystore:** Scope the keyring item by the absolute data directory (#205)
- **desktop:** Keep idle auto-lock from dropping an unconfirmed kit (#209)
- **desktop:** Keep the value of a renamed unrevealed hidden field (#211)
- **cli:** Check the leftover secret key before releasing a recovery (#222)
- **cli:** Let the agent send replies larger than one mebibyte (#218)
- **vault:** Restore a backup whose parent folder was nested since (#206)
- **vault:** Stage no outbox items before the first sync (#208)
- **cli:** Print the recovery kit when the kit file cannot be written (#203)
- **server:** Release a deleted vault's records and quota (#197)
- **vault:** Rebase folder deletes and keep the folder tree two levels (#200)
- **desktop:** Keep field sections when an item is edited (#213)
- **extension:** Remove stale save prompts and race-free e2e waits (#232)
- **vault:** Keep restored vault ids stable across key rotation (#217)
- **import:** Treat items with different secrets as distinct duplicates (#215)
- **sync:** Carry an open revocation epoch across registry pages (#243)
- **vault:** Rebase item sync merges against the base, not clocks (#223)
- **server:** Fair eviction tie-break and bounded expiry queue (#258)
- **extension:** Make the last refreshIcon call win (#259)
- **extension:** Ignore stale settings state replies (#260)
- **extension:** Explain the unavailable update button (#265)
- **extension:** Show the port where it decides a fill (#266)
- **cli:** Stage the new secret key during server recover (#269)
- **desktop:** Fix two low-severity sign-out and export findings (#304)
- **desktop:** Merge a stale edit form onto the current item (#301)
- **cli:** Prefer an exact title over an id prefix (#296)
- **cli:** Wipe agent reply buffers and send one output format (#267)
- **extension:** Say a vault needs a Secret Key, not a wrong password (#212)
- **sync:** Accept own landed commit after a lost push reply (#292)
- **vault:** Survive a crash between commit and anchor write (#294)
- **registry:** Accept an epoch then its signer's replacement (#297)
- **import:** Keep proton pass sections and identity extras (#298)
- **server:** Fix three low-severity sync server findings (#306)
- **extension:** Word the unlock notice for several saved logins (#264)
- **extension:** Store a login once and keep a waiting one alive (#300)
- **cli:** Fix three low-severity cli and import findings (#302)
- **vault:** Fix two low-severity merge and backup findings (#303)
- **desktop:** Keep an unconfirmed recovery kit across a lock (#329)
- **desktop:** Resume a server link that was interrupted (#332)
- **extension:** Keep popup copy feedback and prompt menus readable (#335)
- **vault:** Raise the outbox cap above realistic imports (#327)
- **cli:** Say when an account id is registered with other credentials (#336)
- **extension:** Unlock a vault made by the command-line tool (#341)
- **desktop:** Show a failed sign-out and a plain export write error (#344)
- **desktop:** Polish the account id sign-in flow (#346)
- **extension:** Say when the vault file cannot be read (#348)
- **cli:** Name the sync that fails after a credential change (#347)
- **desktop:** Report the entries and columns an import leaves out (#345)
- **server:** Finish the low-severity re-audit findings (#352)
- **extension:** Keep the prompt after unlocking a saved login (#351)
- **extension:** Say why a pick was refused and keep the note in place (#353)
- **core,cli:** Finish the re-audit lows that need no decision (#356)
- **desktop:** Lock on screen lock and sleep on every platform (#362)
- **vault:** Never skip the attachment re-seal for an abandoned revoke (#364)
- **extension:** Hold a waiting login through a worker restart (#354)
- **extension:** Keep a notice in the popup when a pick fills nothing (#359)
- **desktop:** Scope the screen-lock sentence in settings by platform (#366)
- **server:** Renumber the pairing reveal migration to 0011 (#367)
- **extension:** Return focus to the prompt title after unlock (#369)
- **keys:** Fingerprint a share grant at the identity's own suite (#375)
- **extension:** Say why Enter in the logins list did nothing (#379)
- **hooks:** Always run pre-push checks on a merge-only push (#388)
- **extension:** Draw the marker at its field under a transform (#389)
- **extension:** Say the waiting-login countdown at set moments (#390)
- **ci:** Keep a slot holder alive past the job it guards (#409)
- **desktop:** Lockout said once, dialog body scrolls from keys (#420)
- **android:** Leave a session a newer unlock owns alone (#448)
- **extension:** Keep a field click made before hello is answered (#464)
- **android:** Apply the design review to the vault screens (#463)
- **android:** Turn on device unlock with the typed password (#482)
- **vault:** Keep a carried password through identity rotations (#483)
- **extension:** Settle the menu on its latest sighting (#488)
- **desktop:** Keep old exports and newer-client data on save (#489)
- **deploy:** Keep client addresses apart behind Docker (#493)
- **ffi:** Keep data from newer clients when a login is edited (#497)
- **admin:** Stack health rows in narrow layouts (#519)
- **extension:** Reset settle after missed samples (#521)
- **extension:** Keep refused prompt actions in place (#522)
- **desktop:** Allow pending recovery kit checks (#525)
- **pairing:** Resume interrupted device approval from a qr (#533)
- **desktop:** Associate validation errors with their fields (#535)
- **linux:** Package the AppImage desktop icon aliases (#538)
- **linux:** Restore WebKit sandbox paths in AppImages (#540)
- **extension:** Retain encrypted private state across locks (#530)
- **cli:** Keep breach findings when a lookup fails part-way (#584)
- **server:** Renumber the org audit migration to 0019
- **server:** Renumber the org audit migration to 0019
- **ci:** Leave empty image outputs when the image job is skipped (#592)
- **desktop:** Correct security badges and dismissal controls (#599)
- **desktop:** Distinguish security center coverage states (#600)
- **desktop:** Focus Undo after dismissing a security finding (#603)
- **windows:** Register lock and suspend watchers independently (#604)
- **ci:** Use the Pixel 6 profile for Android instrumentation (#606)
- **recovery:** Retire enrolments tied to older org policies (#612)
- **desktop:** Cancel a pending unlock when the vault locks (#614)
- **sync:** Refuse queued writes after maintenance starts (#615)
- **desktop:** Clear sign-in credentials on lock (#617)
- **server:** Serialize maintenance with guarded writes (#616)
- **linux:** Lock on additional screensaver signals (#619)
- **linux:** Resolve the Debian launcher icon (#620)
- **security:** Describe partial breach results accurately (#622)
- **linux:** Match the Debian launcher to the Wayland app id (#624)
- **desktop:** Keep protected recovery out of fallback files (#625)
- **desktop:** Serialize account changes and keep discard retryable (#626)
- **desktop:** Announce unlock errors to screen readers (#627)
- **windows:** Show auto-lock listener registration in settings (#628)
- **security:** Explain when a proxy blocks breach checks (#630)
- **linux:** Scope logind locks to the current session (#633)
- **extension:** Keep popup controls visible at narrow widths (#640)
- **extension:** Announce repeated unlock errors (#642)
- **extension:** Keep focused save prompt actions available (#644)
- **extension:** Keep focus visible around save prompts
- **ci:** Allow main-only windows-desktop job in pipeline contract test (#658)

### Performance

- **wasm:** Drop unused sqlite extensions from the wasm build (#129)

### Refactoring

- **vault:** Remove the unused astra envelope code

### Documentation

- Add governance, security policy and brand assets
- **spikes:** Add s5 linux tauri pass/fail criteria
- **spikes:** Record s5 linux tauri results
- **spikes:** Add s9 server data layer pass/fail criteria
- **spikes:** Record s9 server data layer results
- **agents:** Track all work in github issues
- **spikes:** Write s4 mv3 extension pass/fail criteria
- **spikes:** Record s4 mv3 extension results
- **roadmap:** Record phase 1 status and decided owner items
- **roadmap:** Record the icon licensing decision (#93)
- **design:** Record the extension build review decisions (#117)
- **design:** Record the extension boundary review decisions (#132)
- **design:** Record the review of the extension boundary build (#165)
- **design:** Record the extension capture review decisions (#191)
- **design:** Record the prompt states review decisions (#225)
- **design:** Prototype share links and ssh keys (#227)
- **design:** Prototype revoking a device with a new recovery key (#242)
- **design:** Prototype the extension secret key entry and unlock (#338)
- **design:** Specify the desktop Security Center (#392)
- **server:** Add the restore commands for PostgreSQL (#496)
- License the project under gpl-3.0 (#501)
- **tracking:** Use plane for obsidian work items (#536)
- **roadmap:** Record verified milestones and open gates (#528)
- **agents:** Run builds and hooks on boat (#543)
- **security:** Limit the windows file risk to kits and exports (#574)
- **security:** Refresh security policy and disclosure guidelines (#657)
- Add claude rules, skills, and component guides (#656)

### Build

- **docker:** Add server image and personal compose example
- **fuzz:** Refresh the fuzz lockfile after the store merge
- **fuzz:** Refresh the fuzz lockfile after the security fixes
- Add a maidfile for common development tasks (#397)
- Move extension and desktop to typescript 7 (#401)
- Update bun to 1.4.5 (#492)
- **apple:** Add the privacy manifest and iPad orientations (#513)
- **release:** Verify reproducible signed Linux payloads (#542)
- **flatpak:** Stage the x86-64 tray candidate (#607)

### CI

- Add path-filtered workflow with a single ci-ok gate
- Run the server postgres tests in the rust job
- Fuzz every target on a schedule outside the ci-ok gate
- Verify signature vectors with pyca/cryptography
- Run the blob store tests against three s3 servers
- Shrink the rust job build to fit the runner disk
- Build the wasm modules and run the headless test
- Build and test the wasm setup module
- Run jobs on the organisation's self-hosted runners (#108)
- **shipyard:** Mirror the github ci pipeline on shipyard (#122)
- **shipyard:** Drop the pat and use shipyard job controls (#124)
- Drop the github actions workflow in favour of shipyard (#140)
- **shipyard:** Give each job its own cargo target volume (#253)
- **release:** Fail the run when the ref is not protected (#311)
- Pin commitlint, the release node version and lockfile updates (#263)
- List the source path of a moved file in the path filter (#305)
- **shipyard:** Filter the wasm job and add a nightly advisory job (#314)
- **extension:** Cap concurrent browser jobs on a runner host (#407)
- Cache the wasm build (#402)
- **android:** Build the apk and run the jvm unit tests
- Run browser tests in parallel and drop superseded runs (#447)
- Keep pull requests out of the caches main reads (#508)
- **extension:** Add a manual boat test workflow (#524)
- **image:** Write a syft sbom of the server image (#582)
- **android:** Run instrumentation on a manual Boat workflow (#601)
- **android:** Run Boat instrumentation on pull requests (#609)
- Retrigger shipyard after github app install
- Retrigger shipyard after pipeline import
- **shipyard:** Sync pipeline.yml to Shipyard after main merges
- **deny:** Except the gdk wayland build-time advisories
- **windows:** Run desktop tests on the shipyard windows runner (#623)
- Gate releases on shipyard and a private runner (#653)

### Tests

- **spec:** Check account vectors independently
- **core:** Port the astra fuzz harness and add new parser targets
- **server:** Sync two devices and refuse a malicious server
- **fuzz:** Add relay_request target for sync server requests
- **server:** Port the sync tests to the item store
- **fuzz:** Cover item, key and agent request decoders
- **spikes:** Build the core as wasm for pages and mv3 extensions
- **spikes:** Run opaque login between wasm and native
- **server:** Check the store on both dialects and under contention
- **server:** Check queries and migrations keep the any conventions
- **cli:** Cover the linked import rollback against a real server
- **desktop:** Run e2e against the built frontend (#119)
- **spec:** Open the hpke recovery slot vector independently (#262)
- **cli:** Read the staged secret key from the kit file (#320)
- **ffi:** Expect a resumed linked revocation to finish (#323)
- **cli:** Assert why the cut-off recovery run failed (#337)
- **server:** Cover pending-table eviction on every route (#331)
- **extension:** Wait for the frame a click's target sits in (#349)
- **vault:** Run the suite floor tests on wasm32 (#381)
- **cli:** Accept a broken pipe when the CLI exits before reading stdin (#403)
- **extension:** Freeze the clock while prompt timers are faked (#406)
- Count passphrase words when a listed word has a hyphen (#410)
- **extension:** Hold e2e frame handles and lost click acks (#416)
- **extension:** Drop the racy focus check before the tab is back (#417)
- **extension:** Stop the prompt redress test racing the driver (#435)
- **extension:** Hold the add wait, key acks and refused picks (#429)
- **server:** Measure auth timing again before failing (#465)
- **cli:** Wait for the test server's own port (#495)
- **extension:** Say so when a pick filled nothing (#500)
- **spec:** Share suite floor and pin downgrade vectors (#509)
- **extension:** Settle the save prompt after closing the popup (#541)
- **account:** Check RFC OPAQUE messages against server wrappers (#539)
- **keys:** Add service account and emergency grant vectors (#562)
- **cli:** Resume an interrupted approval on postgres
- **keys:** Add org recovery enrolment and revocation vectors (#589)
- **desktop:** Verify Linux lock signals on a private bus (#602)
- **ssh:** Verify denied Git tags contain no signature (#618)
- **server:** Reject replaced keys on membership append (#629)
- **cli:** Verify paginated organization audit export (#641)
- **ssh:** Isolate nested git from lefthook GIT_DIR
- **portal:** Ignore dbus fixture tests without private bus

### Chores

- Adopt engineering standards
- **core:** Record the sync divergences from astra
- **spikes:** Add s5 linux tauri spike app and harness
- **spikes:** Add s4 mv3 passkey shim spike and harness
- **spikes:** Add s2 android credential provider spike (#100)
- Merge #577 into merge train 2
- Merge #578 into merge train 2
- Merge #580 into merge train 2

