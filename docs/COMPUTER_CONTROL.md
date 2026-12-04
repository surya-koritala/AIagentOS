# Computer control: browser and desktop

Starlings lets an agent drive a real browser through the DevTools protocol,
and applications on a Linux desktop through the accessibility bus. This page
says what is built, how each call is governed, and what is not covered.

Governance is on **named elements and actions, not pixels**. The layers, in
the order an agent should reach for them:

1. Structured tools (files, HTTP, commands): no user interface at all.
2. The browser's accessibility tree (`browser_*`).
3. The desktop accessibility tree (`ui_apps` … `ui_act`).
4. Vision grounding (`ui_locate`): a model proposes positions in a
   screenshot; the kernel resolves each to a named element where it can.
5. Raw input (`ui_click_at`, `ui_type_text`, `ui_key`): last, off by default.

The first half of this page is the browser; [Desktop control](#desktop-control)
is the second.

**What has been exercised.** The kernel side of both is tested against
in-process fake drivers. The DevTools driver is tested against a real
headless Chromium serving local `wiremock` pages. The desktop helper and its
AT-SPI backend are tested against a real accessibility bus in an isolated
Xvfb session with a small GTK 3 application (see [Tests and CI](#tests-and-ci)
for exactly what that covers). One live-model pass over both, against a local
mock site and an isolated X11 session, is recorded in
[LIVE_ACCEPTANCE.md](LIVE_ACCEPTANCE.md), including what did not work
(`ui_locate`). No public website has been visited, and no test has touched a real user's desktop
session, a Wayland compositor, macOS or Windows.

## Layers

| Layer | Where | What it does |
|---|---|---|
| Tools | `ToolRegistry::register_browser_tools` | Ten `browser_*` tools with validated security declarations. Not in the core tool set; offered to a model only while the browser is available. |
| Gate | `ToolRegistry::authorize_and_acquire_call` | Declaration, namespace, capability, MAC (`browser` action), approval, cgroup slot: the same path as every other tool. |
| Subsystem | `kernel::browser` (`BrowserManager`, `BrowserResourceProvider`) | One browser per agent, refs, action classifier, domain policy, audit. Linux analogue: a device class with a pluggable low-level driver. |
| Driver | `resources::cdp::ChromiumDriver` (cargo feature `browser`) | Starts Chromium and speaks DevTools. All protocol code is here; the kernel has none. |

## Turning it on

The browser is off unless all of these hold. Otherwise every browser tool
returns `browser unavailable: <reason>` and none is offered to models.

1. The binary is built with the driver: `cargo build -p starlings-cli --features browser`.
   The default build does not compile it.
2. `[browser] enabled = true` in the configuration.
3. A Chromium or Chrome executable is named by `[browser] executable` or the
   `STARLINGS_BROWSER_EXECUTABLE` environment variable, and exists. Starlings
   never downloads a browser.
4. The MAC policy allows the `browser` action for the agent's profile. The
   default policy has no such rule, so add one per profile (see
   [POLICY.md](POLICY.md)); `kernel::browser::mac_allow_rules` builds the same
   rules in code:

   ```toml
   [[rule]]
   subject  = "profile:standard"
   action   = "browser"
   object   = "*"
   decision = "allow"
   ```

```toml
[browser]
enabled = true
executable = "/usr/bin/chromium"
allowed_hosts = ["docs.example.com", "*.example.org"]
denied_hosts = ["ads.example.org"]
allowed_ports = []          # empty means 80 and 443
idle_timeout_secs = 300
no_sandbox = false          # only where Chromium cannot create its own sandbox
```

Capabilities: the reading tools need `CAP_NET_ACCESS`; the tools that act on a
page (`click`, `type`, `select`, `press`) also need `CAP_EXEC`, so a
`read-only` profile can look but not act.

## Isolation

- **One browser per agent.** It starts on the first browser call, is closed
  when the agent or its sandbox is destroyed, and is closed after
  `idle_timeout_secs` without a call. Closing kills the process and deletes
  the profile.
- **Private profile.** Each session gets an empty profile directory under the
  system temporary directory (`starlings-browser/<agent>/<session>/profile`).
  It is deliberately outside the agent's workspace, so cookies and stored
  logins cannot be read back with the file tools. Nothing is shared between
  agents or between sessions of one agent.
- **Downloads are refused** by the driver. There is no upload tool.
- **Chromium's own sandbox stays on** unless `no_sandbox = true`.

## Domain policy

`allowed_hosts`, `denied_hosts` and `allowed_ports` have the semantics of the
sandbox `EgressPolicy`: exact hosts or `*.suffix`, deny wins, an empty allow
list allows nothing, and addresses that resolve to private or loopback ranges
are refused unless the literal address is allowed.

The policy is enforced by a proxy, not by trusting the page:

- For each session the kernel binds a loopback egress proxy that applies the
  policy to every connection.
- Chromium is started with that proxy for all schemes, with loopback not
  bypassed, with its own host resolution disabled (so a name can only be
  reached through the proxy), with QUIC off and with non-proxied WebRTC UDP
  off.
- So top-level navigations, redirects, images, scripts, frames, `fetch`, and
  WebSockets all meet the same policy. Refused requests are reported to the
  model as `blocked_requests` in the next navigate or snapshot result.
- `browser_navigate` also checks the URL before it starts (http and https
  only) and checks the final URL after redirects.

## Tools

Every result is a JSON object that starts with `action_class` and, where it
carries page content, has `"trust": "untrusted_web_content"`.

| Tool | Arguments | Read-only | Result |
|---|---|---|---|
| `browser_navigate` | `url` | yes | `url`, `title`, `blocked_requests` |
| `browser_back` | | yes | as navigate |
| `browser_snapshot` | | yes | `outline`, `node_count`, `truncated`, `blocked_requests` |
| `browser_read` | `ref?` | yes | `text` (at most 16 KiB of characters), `truncated` |
| `browser_wait` | `text?`, `ref?`, `ms?`, `timeout_ms?` | yes | `found`, `waited_ms` (at most 15 s) |
| `browser_screenshot` | `ref?` | yes | `path` (`browser-screenshots/screenshot-NNNN.png` in the workspace), `bytes`, `sha256` |
| `browser_click` | `ref` | no | `action_class`, `rule`, `approval`, `element` |
| `browser_type` | `ref`, `text`, `submit?` | no | as click |
| `browser_select` | `ref`, `value` | no | as click |
| `browser_press` | `key`, `ref?` | no | as click |

Not shipped: tabs (`browser_tabs`, `browser_close_tab`), upload and download
tools. A page that opens a new tab or window is not followed.

"Read-only" means the tool does not change page state beyond a GET; the
executor may run read-only calls of one turn side by side.

### Snapshot and refs

`browser_snapshot` returns the accessibility tree of the main frame as an
indented outline, one line per meaningful node:

```text
- heading "Search results"
  - link "First result" [ref=e7] (-> docs.example.com)
  - textbox "Query" [ref=e8] value="rust" focused
```

- At most 400 lines and 24 KiB; names are cut at 120 characters. `truncated`
  says when a limit was hit.
- A ref is valid for the document it was issued for and only if it is in the
  latest snapshot. After a navigation, or if the element is gone, the tool
  answers that the ref is stale and asks for a new snapshot.
- Quotes in page text are replaced, so page text cannot forge a `[ref=…]`
  marker outside the quoted name.
- Elements are addressed by ref only. There are no coordinate arguments.

## Consequential actions

Each `click`, `type`, `select` and `press` is classified from the element and
its form, not from the tool name:

`read` < `input` < `navigate` < `submit` < `send` < `download` < `upload` <
`secret_entry` < `account_change` < `delete` < `pay` < `file_dialog_write` <
`system_settings` < `install` < `terminal_input` < `unknown`

The last four before `unknown` are assigned only by the desktop classifier
(see [Desktop action classes](#desktop-action-classes)).

`read`, `input`, `navigate` and `submit` (a GET form, such as a search box)
run without approval. Every other class is consequential. An element the
kernel cannot describe is `unknown`, which is consequential.

How approval works:

1. Before the gate runs, the kernel resolves the ref against the latest
   snapshot, builds an *action context* (element role and name, page host,
   input type, form action host and method, link host) and classifies it.
   Anything the caller put in the `action_context` argument is overwritten.
2. If the class is consequential, the call needs a user approval. The approval
   digest covers the tool arguments and the action context, so a grant is
   bound to that element on that page host. It is single use.
3. Just before acting, the provider reads the element again from the live
   page. If its role, name, host or class differs from what was approved, the
   call is refused and nothing is clicked.
4. Approvals come only from `approve_tool_call` on the kernel API.
   `AgentKernelImpl::browser_action_preview` gives a UI the class, rule and
   element to show the user. Page text is data: nothing a page says can
   approve, pre-approve or reclassify an action.

The class is in the tool result (`action_class`), in the audit log
(`browser_action`, `starlings.browser.action_class=<class>`), on the tool span
as the attribute `starlings.browser.action_class`, and in the run receipt.

Typing into a password, one-time-code or card field is `secret_entry`: it
needs approval, and the text is replaced by `[redacted sha256:…]` in the
execution stream and audit trail. The text is still in the model's own tool
call in the conversation history.

### Rules

The highest class among the matching rules wins. This table is generated from
`kernel::browser::action::ACTION_RULES` and checked by a test.

<!-- BEGIN GENERATED ACTION RULES -->
| Rule | Class | Applies to | Matches |
|---|---|---|---|
| `secret.input-type-password` | `secret_entry` | type/select, type+submit | type: password |
| `secret.autocomplete` | `secret_entry` | type/select, type+submit | autocomplete: current-password, new-password, one-time-code, cc-number, cc-csc, cc-exp, cc-exp-month, cc-exp-year, cc-name |
| `upload.input-type-file` | `upload` | click/Enter, type/select, type+submit, key | type: file |
| `download.link-attribute` | `download` | click/Enter, type+submit | link with `download` |
| `pay.form-with-card-field` | `pay` | click/Enter, type+submit | submits a form with a card field |
| `send.non-get-form` | `send` | click/Enter, type+submit | submits a non-GET form |
| `submit.get-form` | `submit` | click/Enter, type+submit | submits a GET form |
| `navigate.link` | `navigate` | click/Enter | link |
| `secret.field-name` | `secret_entry` | type/select, type+submit | name: password, passwd, passphrase, passcode, pin, card number, cardnumber, credit card, debit card, cvv, cvc, csc, security code, ssn, social security, api key, apikey, api token, access token, secret, private key, recovery code, verification code, otp, iban, routing number, account number, passwort, kennwort, contraseña, contrasena, mot de passe, senha |
| `pay.keyword` | `pay` | click/Enter, type+submit | name: pay, payment, buy, purchase, checkout, check out, place order, order now, complete order, confirm order, submit order, subscribe, donate, add funds, top up, upgrade plan, transfer money, send money, pagar, comprar, payer, acheter, kaufen, bezahlen, zahlungspflichtig |
| `delete.keyword` | `delete` | click/Enter, type+submit | name: delete, remove, erase, destroy, purge, discard, trash, wipe, terminate, unsubscribe, deactivate, clear all, close account, cancel subscription, cancel membership, cancel plan, cancel order, cancel booking, cancel reservation, eliminar, borrar, supprimer, löschen, loeschen, entfernen, excluir |
| `account.keyword` | `account_change` | click/Enter, type+submit | name: password, change email, update email, change phone, two factor, two step, 2fa, mfa, authenticator, permissions, permission, make admin, grant access, revoke, transfer ownership, sign out of all, log out of all, sign out everywhere, log out everywhere, reset account, generate api key, create api key, regenerate, authorize, authorise |
| `send.keyword` | `send` | click/Enter, type+submit | not a GET form submission; name: send, post, publish, comment, reply, share, tweet, submit, sign up, register, apply, confirm, invite, enviar, publicar, envoyer, publier, senden, absenden |
| `download.keyword` | `download` | click/Enter, type+submit | name: download, export, herunterladen, descargar, télécharger |
| `upload.keyword` | `upload` | click/Enter, type+submit | name: upload, attach file, choose file, browse files |
<!-- END GENERATED ACTION RULES -->

## Limits

- Keyword rules are heuristics. They cover English and a few German, Spanish,
  French and Portuguese words. A button whose label says nothing about what
  it does ("OK", an icon with no name) and that is not in a non-GET form is
  classified `input`. Structural rules (non-GET form submission, password and
  card fields, download links) do not depend on wording.
- A script on the page can do anything on any click. The classifier sees the
  element and its form, not the handlers attached to it. The domain policy
  still bounds where data can go.
- Only the main frame is in the snapshot. Content inside iframes cannot be
  referenced.
- Clicks are dispatched to the element through the DOM, not as pointer events
  at coordinates. Pages that need real pointer movement or drag will not work.
- No tabs, uploads, downloads, dialog handling, or file choosers.
- The browser's network stack does its own TLS; the proxy sees host and port,
  not HTTPS paths.

## Desktop control

Desktop control drives applications through the platform accessibility API.
The Linux analogue is the input subsystem with seat management: one *seat*
(the desktop), held by one agent at a time, with a kill switch.

| Layer | Where | What it does |
|---|---|---|
| Tools | `ToolRegistry::register_desktop_tools` | Ten `ui_*` tools with validated security declarations. Not in the core tool set. |
| Gate | `ToolRegistry::authorize_and_acquire_call` | The same path as every other tool. Action label `desktop`, resource `desktop:seat`, capability `CAP_EXEC` (`ui_locate` also `CAP_NET_ACCESS`). |
| Subsystem | `kernel::desktop` (`DesktopManager`, `DesktopResourceProvider`) | The seat, per-agent trees and refs, application policy, action classifier, rate and duration limits, kill switch, audit. |
| Helper | `starlings-desktop-helper` (`resources`, cargo feature `desktop`) | A separate process: the only one that connects to the accessibility bus or synthesises input. The kernel speaks `kernel::desktop::protocol` to it. |

`ResourceType::Desktop` is its own resource type with its own action,
`SecurityAction::DesktopAutomation`. `Peripheral` was not reused: its tools
carry a mandatory per-tool approval, activity leases and a
read/write/credential action set, none of which fit read-only tree reads or
approval decided per call from the element.

### Platform status

| Platform | Backend | Status |
|---|---|---|
| Linux, X11 | AT-SPI2 over D-Bus (`atspi` crate); X11 for screenshots, window activation and key chords | Implemented. Exercised in an isolated Xvfb session only. |
| Linux, Wayland | AT-SPI2 for trees and element actions | The element layer uses the same code and has not been run under a Wayland compositor. Screenshots, `ui_focus` and raw input need an X server; for native Wayland windows they do not work. See [Raw input](#raw-input-and-its-limits). |
| macOS | `AXUIElement` | Not implemented. The helper answers "not implemented on this platform" (tracked in #484). |
| Windows | UI Automation | Not implemented. Same answer (tracked in #484). |

### Turning it on

The desktop is off unless all of these hold. Otherwise every `ui_*` tool
returns `desktop unavailable: <reason>` and none is offered to models.

1. The CLI is built with the launcher and the helper is built:
   `cargo build -p starlings-cli --features desktop` and
   `cargo build -p starlings-resources --features desktop`. The helper is
   found through `[desktop] helper`, then `STARLINGS_DESKTOP_HELPER`, then
   next to the running executable.
2. `[desktop] enabled = true`.
3. `[desktop] allowed_apps` names the applications. It is empty by default,
   and empty means nothing can be controlled.
4. A MAC rule allows the `desktop` action for the agent's profile
   (`kernel::desktop::mac_allow_rules`, or the same line in a policy file).
   The default policy has none.
5. The run has an interactive approver, or `session = "isolated"`.
6. The kill switch is not latched.

```toml
[desktop]
enabled = true
allowed_apps = ["gedit", "org.gnome.Calculator"]   # whole application names
denied_apps = []                 # wins over allowed_apps
session = "current"              # or "isolated"
raw_input = false                # ui_click_at, ui_type_text, ui_key
allow_unresolved_in = []         # apps where a click on no named element needs no approval
max_actions_per_minute = 30
max_run_secs = 900
# helper = "/usr/libexec/starlings-desktop-helper"

[desktop.grounding]              # ui_locate; omit to leave it unavailable
provider = "grounder"
model = "ui-vision"
base_url = "http://127.0.0.1:8000/v1"
# coordinate_format = "auto"     # or "normalized_1000", "normalized_1", "pixels"

# Conventions by model id, checked before the shipped table; "auto" turns a
# shipped hint off for a model (it is then calibrated).
# [[desktop.grounding.coordinate_hints]]
# model = "my-grounder-*"
# coordinate_format = "normalized_1000"
```

### Tools

| Tool | Read-only | What it does |
|---|---|---|
| `ui_apps` | yes | Windows of the allowed applications (window id, application, title, role, size, focus). Applications that may not be controlled are named with the reason; their window titles are not shown. |
| `ui_tree {window, depth?}` | yes | The window's accessibility tree as an outline, one line per element with a ref (`[ref=u12]`). At most 400 elements, depth 12, 24 KiB. |
| `ui_read {ref}` | yes | Text of one element, at most 16 Ki characters. Never a password field. |
| `ui_screenshot {window \| ref}` | yes | A PNG into `desktop-screenshots/` in the workspace, plus an image reference (see [Images](#images-on-messages)). |
| `ui_locate {window, instruction}` | yes | Vision grounding. Needs `[desktop.grounding]`. |
| `ui_act {ref, action, value?}` | no | `press`, `set_value`, `select`, `focus`, `expand` or `scroll` on a named element. |
| `ui_focus {window}` | no | Raise a window and give it keyboard focus. |
| `ui_click_at {window, x, y}` | no | Raw: click at window-relative pixels. |
| `ui_type_text {window, text}` | no | Raw: type into whatever has focus in the focused window. |
| `ui_key {window, keys}` | no | Raw: one key or chord, such as `Enter` or `Ctrl+S`. |

Refs work as in the browser: stable while the element exists, valid only for
the latest tree of their window. A stale ref fails with a message that says
to re-read the tree. Every result carries
`"trust": "untrusted_screen_content"`, and a turn that read the screen is
tainted for memory writes exactly as a turn that read the web.

### The helper and the kill switch

The kernel starts at most one helper. It passes a random per-launch token in
the helper's environment and talks to it over the helper's standard input and
output: 4-byte big-endian length, then JSON. The first frame must carry
protocol version 1 and the token; a wrong version or token is refused and the
helper exits. The helper takes no arguments and listens on nothing.

`AgentKernelImpl::desktop_stop(reason)` is the kill switch:

- every desktop call in flight fails with "stopped", whatever the helper was
  doing;
- the helper's process group is killed with `SIGKILL` (in an isolated
  session, the private bus and display too);
- every later desktop call fails closed, and the tools are no longer offered,
  until an operator calls `desktop_resume()`.

It runs on kernel shutdown. Killing or removing an agent ends only that
agent's desktop session and frees the seat. In the CLI the operator commands
are `/desktop stop` and `/desktop resume`. There is no wire syscall and no
`starlingsctl` subcommand for either: `starlingsctl` talks to a server over
the wire protocol, which this change does not touch. Nothing an agent can
call resumes.

### Applications that may be controlled

`allowed_apps` and `denied_apps` match the whole application name as the
accessibility bus reports it, case-insensitively. Deny wins. Three things are
denied whatever the lists say:

- password managers and credential stores, authentication agents, and
  Starlings itself (`kernel::desktop::action::ALWAYS_DENIED_APPS`);
- any window whose title is an authentication or keyring prompt
  (`ALWAYS_DENIED_WINDOW_TITLES`: "Authentication Required", "Unlock
  Keyring", polkit, `sudo`, …);
- any dialog that contains a password field.

The check runs when windows are listed, again when a tree is read, and again
on the live window before every action. A screenshot or a raw click is
refused when such a window overlaps the target area. These lists are names
and titles: an application that prompts for a credential in an ordinary
window with an ordinary title is not recognised.

### Desktop action classes

Each `ui_act`, `ui_focus` and raw-input call is classified by the kernel from
what the helper reports: application, window title and role, element role and
name, and whether the element holds a plain or a protected value. Nothing in
the model's arguments takes part; an `action_context` argument is
overwritten. The classes are the browser's plus four:

| Class | Assigned when |
|---|---|
| `file_dialog_write` | saving, replacing or deleting through a file chooser |
| `system_settings` | any change in a system-settings application, or a control named like a system setting |
| `install` | any change in a software installer, or a control named install/update/uninstall |
| `terminal_input` | text or keys sent to a terminal (element role `terminal`, or a terminal application) |

Approval works as in the browser. The digest covers the tool arguments and
the context, so a grant is bound to that application, window title, element
role and element name, and is single use. Immediately before acting the
kernel reads the window and the element again; if anything in the context
differs, nothing is done. Text on the screen is data and cannot approve
anything. Anything the classifier cannot describe needs approval.

Text entered under a consequential class (a password, a shell command) is
shown to observers as `[redacted sha256:…]`. Every action is written to the
audit log as `desktop_action` with
`starlings.desktop.action_class=<class>`, `app`, `window`, `role`, `name`,
`approval` and `decision`; the kill switch as `desktop_stop`; a grounding
call as `desktop_grounding`. Desktop calls are in the run receipt like any
tool call.

This table is generated from `kernel::desktop::action::DESKTOP_ACTION_RULES`
and checked by a test. Keyword lists marked as shared are the browser's.

<!-- BEGIN GENERATED DESKTOP ACTION RULES -->
| Rule | Class | Applies to | Matches |
|---|---|---|---|
| `desktop.secret.protected-field` | `secret_entry` | set value, type text | password or protected field |
| `desktop.terminal.input` | `terminal_input` | set value, type text, key, press/click | element role `terminal`, or a terminal application |
| `desktop.settings.app` | `system_settings` | press/click, select, set value, type text, key | a system-settings application |
| `desktop.install.app` | `install` | press/click, select, set value, type text, key | a software installer |
| `desktop.file-dialog.write` | `file_dialog_write` | press/click, select | in a file-chooser window; name: save, save as, replace, overwrite, export, create, ok, speichern, ersetzen, guardar, reemplazar, enregistrer, remplacer, salvar |
| `desktop.raw.unresolved` | `unknown` | press/click, type text, key | not resolved to a named element, application not on `allow_unresolved_in` |
| `desktop.raw.key-chord` | `unknown` | key | chord with Ctrl, Alt or Super |
| `desktop.raw.text-submits` | `send` | type text | text contains a line break |
| `desktop.secret.field-name` | `secret_entry` | set value, type text | name: keywords of browser rule `secret.field-name` |
| `desktop.pay.keyword` | `pay` | press/click, select | name: keywords of browser rule `pay.keyword` |
| `desktop.delete.keyword` | `delete` | press/click, select | name: keywords of browser rule `delete.keyword` |
| `desktop.delete.own-keyword` | `delete` | press/click, select | name: empty trash, empty wastebasket, move to trash, move to wastebasket, format, factory reset, erase disk, shred |
| `desktop.account.keyword` | `account_change` | press/click, select | name: keywords of browser rule `account.keyword` |
| `desktop.send.keyword` | `send` | press/click, select | name: keywords of browser rule `send.keyword` |
| `desktop.install.keyword` | `install` | press/click, select | name: install, uninstall, update all, upgrade, apply updates, restart and install, installieren, instalar, installer |
| `desktop.settings.keyword` | `system_settings` | press/click, select | name: shut down, shutdown, power off, restart, reboot, log out, sign out, suspend, hibernate, disable firewall, turn off firewall, allow remote, enable sharing |
<!-- END GENERATED DESKTOP ACTION RULES -->

### Vision fallback

`ui_locate` is for what the accessibility tree does not show. The kernel
takes a screenshot of the window, sends it with the instruction to the
provider named in `[desktop.grounding]`, and expects one JSON object with
candidate boxes. A reply that is not that JSON is an error.

- Coordinates: vision models disagree on units (pixels of the image, a
  0–1000 grid, 0–1 fractions). The request states the image size and asks
  for one convention. A fixed `[desktop.grounding] coordinate_format` is
  used as given. With `"auto"` (the default) the convention is chosen per
  grounding model, in this order:
  1. **Hints**: the first entry of `[[desktop.grounding.coordinate_hints]]`
     and then of the shipped table (`crates/kernel/data/grounding_hints.toml`)
     whose `model` pattern matches the model id. The table is data, not
     code; it lists only conventions seen in live runs (Qwen3-VL:
     `normalized_1000`; Claude models: `pixels`).
  2. **Calibration**: for a model no hint covers, one extra request, once
     per model and process: a 640 x 400 reference image with one black
     square (160,60 80x80), asked with the ordinary prompt. The square is
     placed so that pixel and 0–1000 grid values both fit the image but
     point at different places; whichever single convention puts the
     answer's centre within 40 px of the square's centre is used. The
     reply's stated units are not trusted, since models label grid values
     "pixels". The call is charged and audited like any grounding call
     (`calibration=<format> (calibrated)`).
  3. **Values**: if calibration is inconclusive, replies are read as
     before: stated units win, otherwise fractions within 0–1 are read as
     `normalized_1`, integers that overrun the image but fit 0–1000 as
     `normalized_1000`, and integers that fit the image as pixels (logged
     as *assumed* when they would also fit the 0–1000 grid).
  Conversion happens in one place
  (`kernel::desktop::grounding::to_pixels`); values that fit no convention,
  negative values, and replies whose every box lies outside the image are
  errors. The convention applied and how it was chosen (`configured`,
  `hint`, `calibrated`, `stated`, `detected`, `assumed`) are recorded in the
  audit entry.

- The request goes through the kernel connector as any model call: it is
  charged to the agent's cgroup token quota, rate limited
  (`[desktop.grounding] max_calls_per_minute`, default 10), and audited.
  `ui_locate` needs `CAP_NET_ACCESS` in addition to `CAP_EXEC`.
- The grounding model is separate from the agent's own model. Any
  OpenAI-compatible endpoint works, including a local server; set
  `STARLINGS_DESKTOP_GROUNDING_API_KEY` if it needs a key.
- Each candidate's centre is resolved to the deepest named element of the
  latest tree that contains it. A resolved candidate comes back with its
  `ref`, role and name, and the agent should use `ui_act` with that ref.
- The kernel trait is `kernel::desktop::Grounder`. A hosted computer-use API
  would be another implementation of it, installed with
  `install_desktop_grounder`. None is implemented.

A raw click is classified by where it lands. On a named element it is
governed as that element, so a click on "Delete account" needs the same
approval as pressing it. On nothing the tree names it is **unresolved** and
needs approval, unless the application is in `allow_unresolved_in`. The
approval context carries the 96-pixel region around the point, and
`DesktopManager::preview_region` captures that region for a UI to show.

### Images on messages

`StandardMessage` has `attachments: Vec<ImagePart>`. An `ImagePart` is a
media type and a `sha256:` reference into the agent's attachment store
(`<data_dir>/attachments/<agent>/`); the bytes are not in the conversation.
`ui_screenshot` returns such a reference, and the executor attaches it to the
tool result.

When a request is built, the connector resolves at most 4 images (the
newest), each at most 5 MiB, and only for a model whose capabilities report
`vision` on an adapter that can send them. OpenAI-shaped adapters send
`image_url` parts; because a `tool` message cannot hold an image there, a
tool result's image follows in a user message. The Anthropic adapter sends
image blocks, inside the `tool_result` for a tool result. For every other
model, and for images that are older, too large or missing, the message gets
a text note that an image was omitted. Images are not downscaled.

### Raw input and its limits

The raw tools are registered but not offered, and refuse to run, unless
`[desktop] raw_input = true`.

- Coordinates are relative to the window's top-left corner and must be
  inside the window.
- Synthesised input goes to whatever has focus. The kernel requires the
  target window to have keyboard focus when it checks, and the helper checks
  again immediately before sending. If focus moved, nothing is sent. A small
  window remains between the helper's check and the X server acting on the
  event.
- A key chord with Ctrl, Alt or Super needs approval, and so does typed text
  that contains a line break (class `send`: it submits or executes).
- On Linux the helper uses the AT-SPI device event controller, which uses
  XTest. This works for X11 clients. Under Wayland it reaches only XWayland
  clients; native Wayland windows need the desktop portal (RemoteDesktop and
  ScreenCast), which asks the user for consent and is not implemented. The
  same applies to screenshots and to `ui_focus`.

### Sessions and isolation

`session = "current"` drives the session the helper is started in. It
requires an interactive approver: the interactive CLI sets that, headless
and one-shot modes do not, and an unattended run is refused.

`session = "isolated"` makes the launcher start a private `Xvfb` display and
a private `dbus-daemon` session bus, and the helper inside them. The
accessibility bus is the private one. Applications for the run are started
with `HelperLauncher::isolated_environment()`. The user's windows are not on
that display or that bus, so the agent can neither see nor drive them.
Unattended runs must use this mode. It needs `Xvfb` and `dbus-daemon`.

This is display- and bus-level separation. The helper and the applications
still run as the same operating-system user: they share its files, network,
keyrings on disk, and processes. A virtual machine would add a separate
kernel, file system, network identity and user accounts, and a snapshot to
return to. Starlings does not provide one and does not claim that isolation.

Two limits apply in both modes: `max_actions_per_minute` (changing calls) and
`max_run_secs` (from the moment an agent takes the seat). When the duration
is reached every desktop call fails until an operator resumes.

### Desktop limits

- Keyword rules are heuristics, as in the browser. An unlabelled button in an
  ordinary application is classified `input`.
- The accessibility tree is what the application publishes. An application
  can publish a name that does not match what it draws.
- Applications without accessibility support show an empty tree; only vision
  and raw input reach them.
- One agent holds the desktop at a time.
- Multi-monitor layouts, drag, scroll wheels, right click and double click
  are not implemented.

## Tests and CI

- `tests/src/browser_control.rs`, `tests/src/browser_action_props.rs` and the
  kernel unit tests run in the default workspace test with a fake driver.
- `tests/src/browser_chromium.rs` drives a real Chromium and runs only with
  `cargo test -p integration-tests --features browser`. Each test prints a
  reason and returns when no executable is found
  (`STARLINGS_BROWSER_EXECUTABLE`, else `/opt/pw-browsers/chromium`). These
  tests set `no_sandbox = true` because they were written on a container that
  runs as root; nothing outside the tests sets it.
- No workflow runs the real-browser tests today. A job that does would need a
  Chromium installed on the runner, `STARLINGS_BROWSER_EXECUTABLE` pointing at
  it, and `cargo test -p integration-tests --features browser browser_chromium`.
  `cargo clippy -p starlings-resources -p integration-tests -p starlings-cli --features browser --all-targets`
  covers the feature-gated code.

### Desktop

- `tests/src/desktop_control.rs`, `tests/src/desktop_action_props.rs`,
  `tests/src/vision_attachments.rs` and the kernel unit tests run in the
  default workspace test: a fake driver, `wiremock` providers, and the
  helper protocol over an in-memory stream.
- `tests/src/desktop_atspi.rs` runs only with
  `cargo build -p starlings-resources --features desktop` followed by
  `cargo test -p integration-tests --features desktop desktop_atspi`. It
  starts the real helper in an isolated session, starts a GTK 3 application
  there, and through the kernel tools lists it, reads its tree, presses a
  button, sets text, enters a password with approval, takes screenshots,
  focuses the window, clicks, types, presses a key and a chord, and throws
  the kill switch, checking the helper process is gone. Each test prints
  `SKIPPED` with the reason and returns when a requirement is missing.
- Not exercised anywhere: `select`, `expand` and `scroll` on a real
  application; window activation under a window manager; any Wayland
  compositor; `session = "current"` against a real desktop; a real vision
  model.
- No workflow runs the real-desktop tests today. A job that does needs, on
  Ubuntu: `xvfb`, `dbus`, `at-spi2-core`, `libatk-adaptor`, `python3-gi`,
  `gir1.2-gtk-3.0`, and the two commands above.
  `cargo clippy -p starlings-resources -p integration-tests -p starlings-cli --features desktop --all-targets`
  covers the feature-gated code.
