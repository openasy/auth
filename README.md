# @openasy/auth

Sign-in shared by every [OpenAsy](https://github.com/openasy) product, so each one signs people in the same way and
no product writes its own password, session or MFA code ([ADR 0002](https://github.com/openasy/openasy.github.io/blob/main/docs/decisions/0002-authentication.md),
[ADR 0003](https://github.com/openasy/openasy.github.io/blob/main/docs/decisions/0003-authorization.md)).

Each product embeds it and keeps its own users in its own SQLite file, so a product still runs alone (ADR 0001).

| | |
| --- | --- |
| Local accounts | Argon2id (Node's built-in `crypto.argon2`), 12 characters minimum, throttled after 10 failures |
| Second factors | Authenticator apps (TOTP, RFC 6238, codes used once), passkeys (WebAuthn), ten single-use recovery codes. Required for owners and admins who sign in with a password |
| Passkeys alone | Sign in with only a passkey when the device verified the person (biometrics or PIN) |
| OIDC | Any OpenID Connect provider (Entra ID, Okta, Google, Keycloak, Authentik, Zitadel, OpenAsy Identity). Code flow with PKCE, state and nonce; groups mapped to roles on every sign-in |
| Sessions | Opaque id in an `HttpOnly`, `SameSite=Lax`, `__Host-` cookie; only its hash is stored. 60 minutes idle, 12 hours at most, listed and revocable. Bound to the browser and operating system: a copied cookie used elsewhere ends the session |
| Roles | Owner, Admin, Editor, Viewer, per product. At least one owner always remains. With `users: true`, also User: people who use the product's applications, such as Identity's, without managing it |
| Access file | `OPENASY_ACCESS`: one YAML file gives every product's roles to groups and people, and is the only way in while it is used (ADR 0074) |
| API tokens | One product, one role (at most the creator's), always an expiry, shown once, only the hash is stored |
| CSRF | Unsafe requests with the session cookie must come from the product's origin |

SAML 2.0, LDAP, trusted proxy headers and GitHub sign-in are planned (see ADR 0002).

## Install

Each release attaches the built package to its [GitHub release](https://github.com/openasy/auth/releases); no registry or token is needed.

```bash
npm install https://github.com/openasy/auth/releases/download/v0.13.0/openasy-auth-0.13.0.tgz
```

Node 26 or later.

## Use it in a product

```ts
import { createAuth, AuthError, sendProblem } from "@openasy/auth";

const auth = createAuth({
  db, // the product's DatabaseSync; tables are added with an auth_ prefix
  product: "vulns",
  productName: "OpenAsy Vulnerabilities",
  origin: "https://vulns.example.com",
  secretsKey, // 32 bytes from a mounted secret (ADR 0021); TOTP secrets are encrypted with it
  oidc: [{ id: "corp", name: "Corp SSO", issuer: "https://login.example.com", clientId: "vulns", clientSecret, roleMapping: { "vulns-admins": "admin" } }],
  onEvent: (e) => log("info", "auth", e), // the audit log's events, for a SIEM (ADR 0013)
});

createServer(async (req, res) => {
  if (await auth.handle(req, res)) return; // everything under /api/v1/auth
  try {
    const who = auth.authorize(req, "editor"); // 401 or 403 as AuthError
  } catch (err) {
    if (err instanceof AuthError) return sendProblem(res, err);
    throw err;
  }
});

const link = auth.setupLink(); // print on first start: creates the owner (ADR 0013)
setInterval(() => auth.purge(), 5 * 60_000);
```

The OIDC redirect URI to register at the provider is `<origin>/api/v1/auth/oidc/<id>/callback`.

### Identity providers

`PRESETS` (also at `@openasy/auth/presets`, without Node imports, for screens) holds the name, scopes, groups claim
and setup steps for Keycloak, Microsoft Entra ID, Okta, Google, authentik, ZITADEL and OpenAsy Identity. In the
environment, `OPENASY_OIDC_PROVIDER=keycloak` makes them the defaults; the other variables still win.

- **Groups** are read from the ID token, or from userinfo when the token has none. `groupsClaim` is a claim name or a
  dotted path into nested claims: `realm_access.roles` for Keycloak realm roles. A list, one name, or an object whose
  keys are the names (ZITADEL's `urn:zitadel:iam:org:project:roles`) all work.
- **Settings, Sign-in:** owners add providers under `/providers` as well as in the environment. The client secret is
  sealed with the secrets key and never returned. Removing a provider, or pointing it at another issuer, unlinks the
  people who signed in through it, so another provider's account with the same subject is never taken for theirs.
  `allowInsecureIssuers` allows http:// issuers there, for tests and local providers only.
- **A ready Keycloak:** [`examples/keycloak`](./examples/keycloak) starts Keycloak with a realm in which every OpenAsy
  product is a client, with groups and a groups claim. CI signs in through it on every change.
- **Passwords another directory keeps:** `externalPasswords: { managedBy, verify }` lets a product say whose password
  lives elsewhere, such as Active Directory: it is checked there at sign-in, and they cannot set one here.
- **Which second factor:** a session knows whether it was opened with a code, a passkey or a recovery code
  (`factor`), so a product can ask for a passkey.
- **Groups for the product:** `onOidcSignIn({ userId, provider, groups })` runs after each sign-in through a
  provider, so a product can keep the groups; Identity does.
- **Straight to the provider:** `autoRedirect` on a provider, `OPENASY_OIDC_AUTO_REDIRECT=true` in the environment
  or the switch under Settings, Sign-in, makes the sign-in screen
  open that provider instead of the product's form. With a session there already, people land in the product without
  seeing a screen. It does not happen after signing out, after a failed sign-in, or with `?local=1` in the address,
  which is how an owner signs in while the provider is down. At most one provider has it.
- **Too many groups:** Microsoft Entra ID leaves the groups out of a token when there are too many. With a role
  mapping, the person is refused with what to change, rather than given the wrong role.

### The access file

`OPENASY_ACCESS` names a YAML file that says who has which role in each product, the same file for every product
(ADR 0074). The install keeps it in `inventory/access.yaml` next to the hosts and endpoints files (ADR 0052) and may
review changes to it in git; it holds no secret.

```yaml
access:
  - person: ayse@example.com # one person, by their email address
    products: "*" # every product
    role: owner
  - group: openasy-admins # a group as the sign-in provider sends it
    products: "*"
    role: admin
  - group: ops
    products: [infra, logs, uptime] # product ids, as in OPENASY_PRODUCTS
    role: editor
```

- **The highest role wins.** A person gets the highest role any rule gives them in the product. `user` counts only
  where the product has users, such as Identity. Each product needs at least one owner in the file.
- **Groups come from the provider.** They are the names in the token, so the file works with Identity, Keycloak,
  Entra ID or any other provider. Each sign-in keeps the groups the provider sent, so a change to the file reaches
  people without a new sign-in. A product that keeps groups itself, as Identity does, passes `groupsOf`.
- **The file is the only way in.** While it is used, the role mapping of providers is not, and Settings, Members can
  no longer invite people or change roles; it shows the rule each role comes from. A product with users, such as
  Identity, still invites people as `user`, and a rule that names them gives them its role. Disabling someone at once,
  new password links and API tokens stay there. A token never has more than its creator: one that does is revoked.
- **A change applies within a minute.** The file is checked every minute. People get their new role at once; people it
  no longer names are disabled and signed out, and let in again when it names them. A file with a mistake leaves its
  last good version in place, even across a restart, and Members says what to fix. People who signed in through a
  provider before this version keep their role until their next sign-in, when their groups are known.
- **First start.** The setup link creates the account of someone the file gives a role, with that role.

`GET /api/v1/auth/access` returns the file's state; `auth.access.read()` checks it now and `auth.access.reapply()`
gives everyone their role again after `groupsOf` changed.

The OpenAPI description of the routes is `authOpenApi()`; serve `mergeOpenApi(yourSpec)` so your API reference includes
sign-in. `test/contract.test.ts` checks every response against it. Each product reads the secrets key with
`readSecretsKey(path)` and one OIDC provider from its environment with `oidcFromEnv(process.env, "VULNS_")`. The
variables have the same names in every product, like `OPENASY_PRODUCTS`, so an install sets them once; only the
client differs, because each product is its own application at the provider:

| Variable | |
| --- | --- |
| `OPENASY_OIDC_ISSUER`, `OPENASY_OIDC_CLIENT_ID`, `OPENASY_OIDC_CLIENT_SECRET` | Required to turn it on. The client is this product's |
| `OPENASY_OIDC_PROVIDER` | `keycloak`, `entra`, `okta`, `google`, `authentik`, `zitadel` or `openasy-identity`: that provider's defaults |
| `OPENASY_OIDC_NAME` | On the button: "Continue with ...". Default `SSO` |
| `OPENASY_OIDC_SCOPES` | Default `openid email profile`; add the scope that carries groups |
| `OPENASY_OIDC_GROUPS_CLAIM` | Default `groups`; a dotted path such as `realm_access.roles` reads nested claims |
| `OPENASY_OIDC_ROLE_MAPPING` | `openasy-admins=admin,staff=viewer`: the role follows the groups on every sign-in. Not used with `OPENASY_ACCESS` |
| `OPENASY_OIDC_DEFAULT_ROLE` | Role for people nobody invited. Unset: only invited people and mapped groups get in |
| `OPENASY_OIDC_ALLOWED_DOMAINS` | Comma-separated email domains, for providers anyone can join (Google) |
| `OPENASY_OIDC_AUTO_REDIRECT` | `true`: the sign-in page opens the provider straight away |

Before 0.5.0 the names had the product's prefix (`VULNS_OIDC_ISSUER`). The second argument still reads those when the
shared name is unset, with a deprecation warning; a later release drops them.

```tsx
import { AuthGate, AccountSettings, MembersSettings, SignInSettings, TokensSettings, useAuth } from "@openasy/auth/react";

<BrandProvider brand={{ name: "OpenAsy" }} locale={locale}>
  <AuthGate product="OpenAsy Vulnerabilities">
    <Product /> {/* useAuth(): me, can("editor"), signOut(), expired() */}
  </AuthGate>
</BrandProvider>;
```

**The install's brand (ADR 0053):** `OPENASY_ORGANIZATION`, `OPENASY_ACCENT` (`#rrggbb`), `OPENASY_LOGO`, the path
of a mounted SVG, PNG or WebP file up to 512 KB in any shape, and `OPENASY_FAVICON`, a square SVG, PNG or ICO up to
128 KB, are read at start. `GET /methods` sends them and the pictures are served from `GET /brand/logo` and
`GET /brand/favicon`, an SVG in a sandbox. A wrong value is left out with a warning in the log. In the web UI,
`useInstallBrand()` returns them for `BrandProvider` and makes the favicon the tab's icon:
`brand={{ name: "OpenAsy", ...useInstallBrand() }}`. A logo stands for the brand: the sign-in screen shows it at a
fixed height, without the brand's name.

Settings pages: `AccountSettings` for everyone, `MembersSettings` and `TokensSettings` for admins, and
`SignInSettings` for identity providers: admins see them, owners add them from a preset with that provider's steps and
redirect URI, check the issuer and map groups to roles. With a provider set up, the first-start setup page also offers
to become the owner through it.

**With Identity (ADR 0033):** when the provider is `openasy-identity`, Identity keeps the people who sign in through
it, and `GET /me` names it in `managedBy`. `AccountSettings` and `MembersSettings` send the browser to Identity's
Account and People pages, with the product's page the person came from in `?from=`, so Identity offers the way back.
`useAccountMenu()` leaves Members, Sign-in and Account out of the product's menu then, and gives AppShell's user
menu where to manage the account and how to sign out: `footerNav={account.settings(footerNav)}` and
`user={{ name, role, ...account.user }}`.
`AuthGate` keeps the theme and language of the browser the person's own: it reads them from Identity's
`GET /me/preferences` when the page opens and whenever the person comes back to it, and sends a choice made in the product
there, so a change made in one product or in Identity shows in all of them. The name shown is Identity's too. Without
Identity, they are kept by the product itself, so they follow the person from browser to browser. Identity passes
`preferenceOrigins`, the origins of its applications, so their pages may call it with its session cookie; this works
when the products share a site, such as `id.example.com` and `vpn.example.com`, and with Identity set in the
environment. The product's content security policy names it in `connect-src`: `identityOrigin(process.env)` returns
its origin.

The screens speak English, Turkish and German, in the `locale` given to `BrandProvider` (`useLocalePreference()` from
`@openasy/ui` 0.6.0 or later). Their words are in `src/messages/en.json`, `tr.json` and `de.json`, in i18next's `auth`
namespace. Messages from the server and each provider's setup
steps are still in English.

In the web UI, `@openasy/auth/client` calls the same routes, including the browser's passkey prompts:

```ts
import { auth, takeAuthParams } from "@openasy/auth/client";

const { setup, link, error } = takeAuthParams(); // one-time tokens from ?setup= and ?link=
const methods = await auth.methods();
const result = await auth.signIn(email, password); // { status: "mfa-required" } → auth.verifyCode(code)
```

The screens themselves are in [`@openasy/ui`](https://github.com/openasy/ui).

### Audit log

`createAuth` keeps an audit log in the product's database (ADR 0013), shown by `<AuditLog />` and read at
`GET /api/v1/auth/audit`. A product writes nothing for it: `handle()` sees every request and `authorize()` knows who
makes it.

- **What is in it:** sign-ins and failures, changes to members, tokens and providers, every request that changes
  something and needs the editor role or higher, and every request refused for want of a role. For a request it holds
  the method, the path without its query, the status and the address, never the body.
- **What is not:** reading, and what every viewer may do.
- **It cannot be changed:** the database refuses an update, and a deletion before 400 days. Someone who can write to the
  database file can still get around that, so send the product's JSON log to a SIEM, which gets the same events.
- **A script's repeated calls** are kept 60 times an hour per person or token and path. One more entry then says that
  it went on.

A product with a log of its own passes `audit: false`.

### Backups

The same package copies the product's SQLite file (ADR 0012): once a day, and before every upgrade. `purge()` starts the
copy that is due. In the product's `openDb`, before its migrations run:

```ts
if (row.v > 0 && row.v < MIGRATIONS.length) backupBeforeUpgrade(db); // throws, and nothing is migrated, when no copy can be made
```

- A copy is compressed, encrypted with a key derived from `secretsKey`, read back, opened and checked before it is
  listed. Without `secretsKey` it is only compressed.
- Copies go to `backups/` next to the database. **That is the same disk:** copy the folder to another machine, or mount
  one and name it in `OPENASY_BACKUP_DIR`. Keep the secrets key somewhere else; without it a copy cannot be restored.
- `OPENASY_BACKUP_KEEP` is `7,4,12` (daily, weekly, monthly) unless set, or `off`. The last 5 made before an upgrade
  and the last 5 made by hand are kept too.
- Only the SQLite file is copied. What a product keeps elsewhere, such as log lines, metrics, or the data of Stalwart,
  OpenCloud, Vaultwarden and Synapse, needs a backup of its own.

`<BackupsSettings />` shows them. Restoring is a command, with the product stopped:

```bash
docker compose stop crm
docker compose run --rm crm node_modules/@openasy/auth/dist/backup-cli.js list
docker compose run --rm crm node_modules/@openasy/auth/dist/backup-cli.js restore latest   # or a name from the list
docker compose start crm
```

On a new server, copy the backup file and the key there first and give the file's path instead of a name. The database
that was replaced stays next to the new one.

## Routes

All under `/api/v1/auth`. Errors are RFC 9457 problems with a stable `code`.

| Route | Who |
| --- | --- |
| `GET /methods` | anyone: password on or off, OIDC providers, whether setup is needed, the brand |
| `GET /brand/logo` | anyone: the logo from `OPENASY_LOGO` |
| `GET /brand/favicon` | anyone: the tab icon from `OPENASY_FAVICON` |
| `POST /setup` | the holder of the first-start link |
| `POST /login`, `POST /login/mfa`, `POST /login/passkey/options`, `POST /login/passkey` | anyone |
| `GET /oidc/:id/start`, `GET /oidc/:id/callback` | anyone |
| `POST /logout` | signed in |
| `GET`, `POST /links/:token` | the holder of an invitation or password link |
| `GET`, `PATCH /me`, `POST /me/password`, `GET /me/sessions`, `DELETE /me/sessions/:id` | signed in |
| `GET`, `PATCH /me/preferences` | signed in, also from the pages of `preferenceOrigins` |
| `POST /me/totp`, `POST /me/totp/confirm`, `DELETE /me/totp`, `POST /me/recovery-codes` | signed in |
| `POST /me/passkeys/options`, `POST /me/passkeys`, `DELETE /me/passkeys/:id` | signed in |
| `GET`, `POST /members`, `PATCH`, `DELETE /members/:id`, `POST /members/:id/reset` | admin (owners for owners) |
| `GET`, `POST /tokens`, `DELETE /tokens/:id` | admin |
| `GET /audit` | admin: the audit log, in pages, with `type` and `q` |
| `GET`, `POST /backups` | admin: the backups, and one more now |
| `GET /providers` | admin: identity providers from the environment and from Settings, never their secrets |
| `POST /providers`, `PATCH`, `DELETE /providers/:id`, `POST /providers/discover` | owner: a role mapping can make anyone in a group an owner |

## Not built yet

- Email: invitations and password resets are links an admin passes on.
- Binding sessions to a key held by the device (Device Bound Session Credentials), once browsers support it widely.
- A continuous copy to S3-compatible storage (ADR 0012).

## Licence

Apache-2.0, like `@openasy/ui`, so anyone can build on it. The products that use it are AGPL-3.0 (ADR 0008).
