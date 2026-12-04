# Computer control: the browser

Starlings lets an agent drive a real browser through the DevTools protocol.
This page says what is built, how each call is governed, and what is not
covered. Desktop control (screen, pointer, keyboard outside a browser) is not
implemented.

**What has been exercised.** The kernel side is tested against an in-process
fake driver, and the DevTools driver against a real headless Chromium serving
local `wiremock` pages. No live model has driven the browser, and no public
website has been visited by any test.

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
`secret_entry` < `account_change` < `delete` < `pay` < `unknown`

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
