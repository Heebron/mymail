# MyMail

MyMail is a combined, concurrent SMTP receiving and IMAP4rev1 server written
in Go. Messages are stored as standard Maildir files, with one mailbox per
configured user. The binary is designed to run as a long-lived `systemd`
service or as a Kubernetes StatefulSet.

This is a vibe-coding experiment. All code in the project was written by the JetBrains Junie agent. I am only
providing guidance and correction through prompting. So far this has been a success. I am now using
this as my IMAP and SMTP production capability.

## Documentation

- [Configuration and local operation](config.example.yaml) — complete example
  with listener, TLS, authentication, and mailbox settings.
- [Split deployment examples](config-split-local.yaml) ([remote config](config-split-remote.yaml)) —
  separate, role-specific configurations for the local mailbox server and
  public SMTP relay.
- [Public Internet deployment](INTERNET_DEPLOYMENT.md) — DNS, TLS, firewall,
  sender authentication, and delivery guidance.
- [Security notes](SECURITY.md) — implemented hardening, operator actions, and
  known limitations.
- [IMAP and SMTP conformance report](CONFORMANCE.md) — RFC findings, status,
  and known deviations.
- [`mymail-password` guide](CMD_MYMAIL-PASSWORD.md) — generate bcrypt hashes
  without putting plaintext passwords in command arguments.
- [Contributing](CONTRIBUTING.md) — development workflow and review standards.
- Go package comments — API behavior and extension points for `auth`, `config`,
  `dkim`, `health`, `imap`, `logging`, `maildir`, `plugins`, and `smtp`.

## Features

- Atomic Maildir delivery using `tmp` followed by a rename into `new`; IMAP
  reads both `new` and `cur` and preserves message UIDs when files move or are
  reordered.
- Concurrent SMTP sessions with `EHLO`, `MAIL`, `RCPT`, `DATA`, `RSET`, `AUTH
  PLAIN`, and `AUTH LOGIN`.
- Recipient validation prevents delivery to unknown users on configured local domains;
  recipients at other domains are forwarded to that domain's MX host only after SMTP
  authentication.
- `EHLO` advertises `SIZE`, `8BITMIME`, and `ENHANCEDSTATUSCODES`. `VRFY` returns
  `252` without confirming whether a mailbox exists. Bare `RCPT TO:<postmaster>`
  maps to `postmaster@<hostname>`.
- Accepted SMTP messages receive a `Received:` trace header and local deliveries
  receive an envelope-derived `Return-Path:`. Partial external delivery is
  accepted once any recipient succeeds, with an RFC 3464 failure report sent to
  the envelope sender; messages with a null sender are never bounced.
- Outbound DKIM message signing (RFC 6376) with RSA-SHA256, relaxed header and
  body canonicalization, configurable domain, selector, and keys, and optional
  per-From-domain keys with a default fallback.
- Receiving-side processor chain for spam filtering, malware scanning, or
  other application-specific policies, with independent processing for each
  local mailbox in a multi-recipient message.
- IMAP4rev1 access to `INBOX` and user-created folders, including `CAPABILITY`, `NOOP`, `LOGIN`,
  `AUTHENTICATE`, `SELECT`, `EXAMINE`, `LIST`, `LSUB`, `NAMESPACE`, `ID`,
  `IDLE` notifications for newly delivered messages, `STATUS`, `APPEND`, `FETCH`,
  `STORE`, `SEARCH`, `COPY`, `CHECK`,
  `EXPUNGE`, `CLOSE`, `LOGOUT`, and the corresponding `UID FETCH`, `UID STORE`,
  `UID SEARCH`, `UID COPY`, and `UID EXPUNGE` actions. `APPEND` and `UID COPY`
  return `APPENDUID` and `COPYUID` with the `UIDPLUS` capability;
  `STARTTLS` is available when TLS is configured.
- IMAP `CAPABILITY` advertises `LITERAL+`, `SASL-IR`, `NAMESPACE`, `ID`,
  `IDLE`, and `UIDPLUS`; when TLS is required, it reports `LOGINDISABLED`
  until the connection is encrypted.
- IMAP `SEARCH` supports flag, date, size, address, header, body, text, sequence,
  and UID criteria with boolean combinations. `FETCH` supports ALL/FAST/FULL,
  partial BODY sections, and the requested items; non-PEEK BODY and RFC822
  downloads set `\Seen`.
- Mailbox UIDNEXT is persisted and never decreases after expunges. UIDVALIDITY
  stays stable for existing mailboxes and changes when a mailbox is recreated;
  legacy UID lists continue to use validity 1.
- Authenticated users can create, select, rename, and delete Maildir folders
  with `CREATE`, `LIST`, `SELECT`, `RENAME`, and `DELETE`; folders are listed as
  top-level siblings of `INBOX`, while nested folders use dot notation. The
  server also accepts `INBOX.Parent.Child` and `INBOX/Parent/Child` aliases, and
  folder messages can be appended to or copied into the selected user's folders.
- Structured SMTP logs show connection actions, recipient routing, processing
  decisions, and local or forwarded delivery outcomes; authentication payloads
  and message contents are redacted.
- Structured logs include every IMAP action and session state; authentication
  credentials are redacted. Production logs are queued asynchronously so a
  slow log destination does not block SMTP or IMAP request handling. The
  bounded queue drops records under sustained output overload and is drained
  during graceful shutdown.
- Shared SMTP and IMAP authentication throttling defaults to five attempts per
  connection, applies exponential backoff after failures, and tracks failures
  by source IP and account/source pair. IPv6 addresses are grouped by `/64`.
  Failed-authentication responses are delayed by at most one second by default;
  a successful login clears only that account/source pair, not source-IP
  failures for other accounts.
- Per-user mailbox resolution with bcrypt password hashes and backward-compatible
  cleartext or SHA-256 authentication.
- YAML configuration with sensible development defaults.

## Build and deploy

```sh
make VERSION=v1.0.0 mymail
./mymail -version
```

The Makefile also provides cross-compilation targets for Windows (`make
windows`), macOS (`make mac`), Raspberry Pi (`make raspberry-pi`), and RISC-V
(`make risc-v`). These targets indicate supported build platforms, but only
the Linux build has been tested; the other platform builds have not yet been
runtime-tested on their target systems.

### `systemd`

Install the service unit, configuration, and binary:

```sh
install -Dm644 deploy/mymail.service /etc/systemd/system/mymail.service
install -Dm644 config.example.yaml /etc/mymail/config.yaml
install -Dm755 mymail /usr/local/bin/mymail
```

Run the daemon with the default configuration path or select another file:

```sh
./mymail
./mymail -config /etc/mymail/config.yaml
./mymail -version
```

The `-version` flag prints the embedded version and exits without loading the
configuration. `make` derives `VERSION` from the latest Git tag and revision
by default; pass `VERSION=...` to set an explicit release version. Builds also
embed `BUILT_ON` as a UTC RFC3339 timestamp, generated automatically by
`make`; `make image` builds and reuses the static, stripped binary after UPX
compression instead of compiling in the Dockerfile. Direct `go build` commands
use the `devel` and `unknown` fallbacks unless they provide
`-ldflags "-X main.version=... -X main.builtOn=..."`. The startup log includes
both values.

Edit `/etc/mymail/config.yaml`, create the service account and Maildir state
directory, then start the daemon:

```sh
useradd --system --home-dir /var/lib/mymail --shell /usr/sbin/nologin mymail
install -d -o mymail -g mymail /var/lib/mymail
systemctl enable --now mymail
```

The daemon handles `SIGINT` and `SIGTERM` with a graceful shutdown. The
shutdown sequence is:

1. The signal cancels the daemon context and `/readyz` immediately returns
   `503`, removing the instance from service. `/healthz` continues to return
   `200` while the protocol listeners drain.
2. The SMTP and IMAP listeners stop accepting new connections. Existing
   connections are closed, and the daemon waits for their handlers to finish.
   This protocol drain has no application-level timeout; configure the process
   supervisor's stop timeout if a hard upper bound is required.
3. After all SMTP and IMAP listener goroutines finish, the health server stops
   accepting requests and waits up to five seconds for in-flight health
   requests to complete. The five-second timeout applies only to the health
   server shutdown.

The daemon exits after all listener goroutines have stopped. A supervisor may
forcibly terminate it if its configured stop timeout expires before this
sequence completes.

The default listeners are inbound SMTP `:25` (accepts ordinary MX mail without
TLS and makes `AUTH` available only after `STARTTLS`), SMTP submission `:587`
(always requiring `STARTTLS`), optional implicit-TLS SMTP submission `:465`,
and IMAP `:1143`.
Use a reverse proxy, firewall rules, or privileged socket activation when
exposing standard ports. Configure one or more certificate pairs in `server_certs:` to
enable `STARTTLS` on `smtp_listen` and `imap_listen`, and implicit TLS on
`smtp_tls_listen` and `imap_tls_listen`. MyMail chooses among certificates by
SNI and uses the first `server_certs:` entry as the default. The legacy
`tls_cert_file`/`tls_key_file` pair remains supported but is deprecated; when
set, it remains the primary default, so migrate it into the first `server_certs:` entry.
The cleartext SMTP listener is configured with `smtp_cleartext_listen`.
The checked-in `config.example.yaml` demonstrates STARTTLS with certificate
paths under `/etc/mymail`; install those files before starting the service,
because the SMTP listeners require a certificate and key. For split deployments,
use the separate [`config-split-local.yaml`](config-split-local.yaml) and
[`config-split-remote.yaml`](config-split-remote.yaml) examples.

### Kubernetes

The [`k8s/`](k8s/) directory provides a Kustomize deployment with a
StatefulSet, persistent Maildir storage, mail services, and liveness and
readiness probes. Before applying it, update the container image and storage
settings for your cluster and make the MyMail configuration available at
`/mymail-data/config.yaml` on the persistent volume.

Preview and apply the manifests with:

```sh
kubectl kustomize k8s
kubectl apply -k k8s
```

The Kubernetes deployment exposes SMTP, submission, implicit-TLS SMTP, IMAP,
and implicit-TLS IMAP through a `LoadBalancer` service. During pod shutdown, readiness fails
immediately and the pod has up to 180 seconds to drain existing connections.

The StatefulSet also includes a `spamd` sidecar. Build and publish the image
before applying the manifests:

```sh
docker build -f spamd/Dockerfile \
  -t nexus.thepratts.info/pratt-registry/pratt/mymail-spamd:latest .
docker push nexus.thepratts.info/pratt-registry/pratt/mymail-spamd:latest
```

The sidecar listens only on pod loopback at `127.0.0.1:783` and shares the
`/mymail-data` volume with MyMail. Enable the `spamd` plugin in the mounted
`config.yaml` with `address: 127.0.0.1:783`, omit `user`, and set
`maildir_root: /mymail-data`. SpamAssassin then reads each mailbox's
`/mymail-data/<mailbox>/.spamassassin` directory. The sidecar's parent runs as
root so it can signal its workers during shutdown; workers drop to UID/GID
`10001`, matching the StatefulSet storage-permission initializer. Only the
`KILL`, `SETGID`, and `SETUID` capabilities are retained for this transition
and shutdown handling. Its readiness and liveness checks inspect the
sidecar's `/proc/net/tcp` table for port `783` in `LISTEN` state. They do not
open a connection to `spamd` or send a SPAMC request, so the checks cannot
produce protocol warnings.

### `mymail-send`

`mymail-send` is a small SMTP client for sending test messages. Build it with:

```sh
go build -o mymail-send ./cmd/mymail-send
```

Send a message through the default SMTP submission listener:

```sh
./mymail-send -from user-4821@mail.example.test -to user-4821@mail.example.test \
  -username user-4821@mail.example.test -password changeit
```

The `-from` and `-to` options are required. Use `-server host:port` for
another endpoint; it defaults to `127.0.0.1:587`. The client also accepts
`-subject` and `-body`, plus repeatable or comma-separated `-to`, `-cc`, and
`-bcc` options. CC addresses are included in the message headers; BCC addresses
are submitted to SMTP but are omitted from the message. Provide `-username`
and `-password` together to authenticate.

By default, `mymail-send` negotiates STARTTLS encryption if advertised by the
server. Direct implicit TLS (SMTPS, e.g. port 465) can be enabled with `-tls`
(or `-smtps`). Use `-insecure-tls` (or `-k`) to accept self-signed or internal
server certificates, and `-insecure-auth` to permit cleartext authentication over
unencrypted connections when testing without TLS. SMTP authentication is required
when relaying to an external domain, while local deliveries can still be accepted
without authentication.

Recipients whose domain is not configured as local are relayed directly to the
domain's MX host on port 25 only for authenticated SMTP sessions. MyMail tries MX
hosts in preference order but stops on a permanent (`5xx`) response. If delivery
fails, it returns a temporary SMTP failure. Unauthenticated external recipients
are rejected during `RCPT TO`; this prevents the server from operating as an
open relay.

## Configuration

`config.example.yaml` contains the complete schema. User keys are full email
addresses (for example `alice@example.test`) and are used as login IDs. If
`mailbox` is omitted, it defaults to the full email address; otherwise it is
the directory name below `maildir_root` and must not contain path separators.
A user's optional `aliases` list routes additional recipient addresses to the
same mailbox without creating separate login accounts. Aliases are for delivery
only: authenticated senders must use their primary login address in `MAIL FROM`
and the message `From` header. DKIM signing is selected using that primary
address's domain; sending as an alias is rejected. For example:

```yaml
users:
  user-4821@mail.example.test:
    password_hash: ${MYMAIL_USER_4821_PASSWORD_HASH}
    mailbox: user-4821
    aliases:
      - alias-7f2@example.test
      - alias-19c@example.test
      - alias-4a8@example.test
```

Alias domains are treated as configured local domains, so unknown recipients
at those domains are rejected rather than forwarded. For new deployments, use
`password_hash` with a bcrypt hash, supplied through a protected environment
variable, and restrict the configuration file to the service account. Legacy
`password` and `password_sha256` values remain supported but should be migrated.

Configure `postmaster@<hostname>` as a user or as an alias to an existing
mailbox. The SMTP server maps the required bare `RCPT TO:<postmaster>` form to
that address, so it must be routable locally.

When `split_mode: on` and `split_listen` is configured, `split_ca_cert_file` is
required to authenticate the connecting split peer's client certificate. Use a
CA that signs the local side's certificate; configure the same CA on the local
side when it is needed to verify a privately signed remote certificate.
Configure `split_tls_cert_file` and `split_tls_key_file` to use a dedicated
certificate pair on the split link; otherwise MyMail reuses the first
configured SMTP TLS pair (`server_certs:` entry, or the deprecated file pair when set).
The split pair acts as a client certificate on a local instance
and a server certificate on a remote instance, so a bidirectional instance
needs both EKUs or no EKU restriction.
In a remote-only split deployment (`split_listen` without `split_connect`), do
not configure `users` on the remote: the local publishes mailbox addresses and
aliases for routing and checks SMTP authentication requests over the split
link. When the local disconnects, the remote clears the published address list
and cannot authenticate local users until it reconnects.
See the [`config-split-local.yaml`](config-split-local.yaml) and
[`config-split-remote.yaml`](config-split-remote.yaml) files for documented
role-specific examples.
On the local side, keep the remote certificate hostname in `split_connect`.
When local DNS masking resolves it to the wrong address, set `split_connect_ip`
to the remote's IP: the TCP connection uses that address while TLS still
verifies the hostname from `split_connect`. `split_ignore_server_name: true` is
a weaker alternative because it skips hostname verification while retaining
CA-chain verification; if used, pair it with a private `split_ca_cert_file`.
A remote-only instance does not need local SMTP certificates configured: each
time the local connects, it reads and sends all configured SMTP certificate
pairs over the verified split link. The remote serves all received certificates
on its SMTP listeners, choosing by SNI; the first pair is the fallback when no
certificate matches. Certificates are therefore renewed only on the local and
reach the remote on the next reconnect. The remote still needs its own
`split_tls_cert_file` and `split_tls_key_file` for the split listener, because
that certificate is required before the link exists; issue it from your private
split CA and set `split_ca_cert_file` to that CA on the local. The local does not
send its keys when `split_insecure_skip_verify` is enabled. Certificates
configured on the remote with `server_certs:` (or the deprecated file pair) are served
until the local's first certificate update arrives.
The local and remote must run the same MyMail version (the `-version` output).
The split handshake exchanges both versions; on a mismatch, both instances log
an error showing `local_version` and `remote_version`, and the remote closes the
connection. The local retries every 10 seconds, so the link comes back once both
sides run the same build. Builds that predate the version exchange are reported
as an unknown version, so upgrade both instances together.
Split-link `SendMail`, `SubmitMail`, and mailbox-list frames are independently
DEFLATE-compressed when the payload is at least 1 KiB and compression reduces
its size. Authentication, certificate, and control frames are never compressed,
and each frame uses a fresh compression context to avoid mixing data across
messages.
### `mymail-password`

`mymail-password` reads a password from standard input and prints a bcrypt hash
for the user's `password_hash` field. Build it with:

```sh
go build -o mymail-password ./cmd/mymail-password
```

Read the password without echoing it, then pipe it to the tool; this keeps the
plaintext out of the command history and process arguments:

```sh
read -s -r -p 'Password: ' MYMAIL_PASSWORD
printf '\n'
export MYMAIL_USER_PASSWORD_HASH="$(printf '%s\n' "$MYMAIL_PASSWORD" | ./mymail-password)"
unset MYMAIL_PASSWORD
```

Set `MYMAIL_USER_PASSWORD_HASH` in the daemon's environment and reference it as
`password_hash: ${MYMAIL_USER_PASSWORD_HASH}`. Positional password arguments
are rejected, passwords must be 1–72 bytes, and the bcrypt cost defaults to
`bcrypt.DefaultCost`; use `-cost` to override it when required.

### `mymail-dkim`

`mymail-dkim` generates RSA private and public key pairs, PEM files, and the corresponding DNS TXT record for DKIM sender authentication. Build it with:

```sh
go build -o mymail-dkim ./cmd/mymail-dkim
```

Run `mymail-dkim` with your domain and selector to generate keys and the DNS record:

```sh
./mymail-dkim -domain example.com -selector default
```

You can also specify an output directory to write the generated files (`<selector>.private.key` with `0600` permissions, `<selector>.public.key`, and `<selector>.dns.txt`):

```sh
./mymail-dkim -domain example.com -selector default -out /etc/mymail
```

JSON output is also supported via `-json`:

```sh
./mymail-dkim -domain example.com -selector default -json
```

Configuration values may contain `${ENV_VARIABLE}` placeholders; variables
defined in the daemon's environment are substituted when the file is loaded.
For example:

```yaml
maildir_root: ${HOME}/mymail
```

Placeholders for variables that are not defined are left unchanged.

Plugins may be configured as an ordered list of objects. Each object contains
a plugin `name`, an optional `whitelist` of recipient addresses, and an optional
string key/value `config` map passed to that plugin's `Initialize` method:

```yaml
plugins:
  - name: example-plugin
    whitelist:
      - ken@example.test
    config:
      endpoint: ${EXAMPLE_PLUGIN_ENDPOINT}
      token: ${EXAMPLE_PLUGIN_TOKEN}
```

Plugin setting values support the same environment expansion as other
configuration values. Whitelist addresses also support environment expansion.
An omitted or empty whitelist means the plugin runs for every recipient. A
non-empty whitelist is matched case-insensitively against the current local
envelope recipient; list aliases separately if the plugin should run for them.
For messages constructed without a per-mailbox recipient, the whitelist matches
if any address in `Recipients` is listed.

MyMail includes the `spamd` plugin for SpamAssassin filtering and training, and
the `dmarc` plugin for DMARC aggregate reports. The latter recognizes gzip,
ZIP, and plain XML reports and adds a human-readable HTML attachment while
leaving the original report intact. It ignores and corrects a transfer encoding
declared on a multipart body, which some senders set incorrectly. Configure
`dmarc` before `spamd`, and set a whitelist for the report recipients: a
recognized report is augmented and
stops further plugin processing, while unrelated or invalid messages continue
to spamd. This avoids changing the message before SpamAssassin sees ordinary
mail; the added report attachment does invalidate the sender's DKIM body hash.
`max_report_size` and `max_message_size` optionally set positive byte limits
(defaults: 10 MiB and 25 MiB).

Plugins run in registration order for each local mailbox delivery. A plugin
may return `StopChain` with an accepted result to preserve its message changes
and skip remaining plugins for that mailbox; rejected, temporary-failure, and
discard decisions already stop processing. Plugin messages expose both the
full envelope `Recipients` list and the current mailbox's `Recipient` address.

`smtp_listen` always requires `STARTTLS` before authentication or submission.
Configure at least one pair in `server_certs:` to enable TLS on SMTP and IMAP listeners;
the legacy `tls_cert_file` and `tls_key_file` fields remain accepted for
compatibility but are deprecated. Move that pair to the first `server_certs:` entry when
migrating. Set `smtp_tls_listen` to add an implicit-TLS SMTP endpoint, normally
`0.0.0.0:465`; `imap_tls_listen` adds an implicit-TLS IMAP endpoint. The `server_certs:`
setting is a list of objects with `cert` and `key` file paths; every configured
pair is served by SMTP and IMAP listeners, selected by the client's SNI name.
The first entry is the default when the deprecated pair is not configured. TLS
certificate and key paths may use environment variables. Set
`imap_require_starttls: true` to require STARTTLS before IMAP authentication.
The example configuration
enables both settings.

Authentication throttling is enabled by default and is shared by all SMTP and
IMAP listeners. All limits are configurable in the `auth_throttle` section;
the defaults allow five attempts per connection, 20 failures per source IP,
and 10 failures per account and source IP/network within a 15-minute window.
IPv6 addresses in the same `/64` share both limits. Failed attempts begin with
a one-second backoff that grows exponentially to one minute. For example:

```yaml
auth_throttle:
  max_attempts_per_connection: 5
  max_failures_per_ip: 20
  max_failures_per_account: 10
  backoff_base: 1s
  backoff_max: 1m
  response_delay_max: 1s
  failure_window: 15m
```

The settings are:

- `max_attempts_per_connection` limits the number of authentication checks on
  one SMTP or IMAP connection. The next check after the limit is rejected and
  SMTP closes the connection; IMAP returns a `BYE` response. This counter is
  separate for every connection.
- `max_failures_per_ip` tracks failed authentications from one source IP across
  all SMTP and IMAP connections. When the count reaches this value, failures
  use `backoff_max`; it is not a permanent IP ban.
- `max_failures_per_account` tracks failed authentications for one normalized
  account ID and source IP/network across both protocols. IPv6 sources are
  grouped by `/64`. When the count reaches this value, failures use
  `backoff_max`; it is not a permanent account ban or a global account lockout.
- `backoff_base` is the delay after the first failed authentication. Subsequent
  failures increase the delay exponentially until `backoff_max` is reached.
- `backoff_max` is the largest delay imposed after a failed authentication and
  also the delay used when either failure threshold has been reached. It is the
  lockout window, not the time a connection is held open; it must be at least
  as long as `backoff_base`.
- `response_delay_max` bounds how long SMTP or IMAP waits before returning a
  failed-authentication response. It prevents the server from holding a TCP
  connection for the full backoff, defaults to one second, and may be shorter
  than `backoff_max`.
- `failure_window` controls how long an IP or account's failure state remains
  active. If no failure occurs during this period, its failure count and
  backoff state expire. A successful authentication clears only the matching
  account/source state and never clears source-IP failures for other accounts.

All duration values use Go duration syntax, such as `500ms`, `1s`, `5m`, or
`1h`. Every numeric limit and duration must be greater than zero. Omitting the
`auth_throttle` section, or omitting an individual setting, uses the defaults
shown above. Any configured value must be valid; the settings are not separate
on/off switches. Because the limiter is shared, a failed SMTP login contributes
to the same IP and account state used by IMAP.

For each authentication attempt, the shared limiter first increments the
connection's attempt counter and checks the source IP and normalized account
ID/source pair for an active backoff. Attempts over `max_attempts_per_connection` are
rejected. If either the IP or account is in backoff, authentication is rejected
without checking the password. Otherwise, normal authentication proceeds; a
failure records state for both the IP and account/source pair, while a
successful login clears only the matching account/source pair. Access to the
limiter is synchronized across concurrent SMTP and IMAP connections.

Backoff starts at `backoff_base` and doubles after each failure for the same
key, up to `backoff_max`. Once either failure threshold is reached, the maximum
backoff is used. Failure state expires after `failure_window` without another
failure. IP addresses are normalized by removing their port; IPv6 addresses
are grouped by `/64`. Account IDs are trimmed and converted to lowercase.
Because account failures are source-scoped, distributed guesses from many
source networks can avoid the account-specific threshold.

After each failed authentication, SMTP and IMAP wait for the newly calculated
backoff duration capped at `response_delay_max`, then return the normal failure
response. The wait is bounded and occurs after the limiter releases its mutex;
attempts rejected because of an active backoff or connection limit are not held
open.

SMTP reports an exhausted connection limit and closes the connection; IMAP
reports a `BYE` response. Each allow, backoff, connection-limit, failure, and
reset decision is emitted as a structured authentication throttle log without
password data.

## SMTP processors

Processors implement `plugins.Processor` and are run in registration order
after a message with a local delivery destination has been read and before it
is delivered. Forwarded-only messages bypass the processor chain. MyMail calls
`Initialize` for every registered processor before opening the mail listeners;
an initialization error is logged as a warning and that processor is omitted
from processing. A processor can update `Message.Data` and set `Message.Folder`
(or return a folder in its `Result`) to route a locally delivered message to a
Maildir++ folder:

```go
spamFilter := plugins.NewKeywordSpamFilter("buy now", "free money", "viagra")
```

For each locally delivered message, `Message.Mailbox` contains the canonical
resolved mailbox name and `Message.Maildir` contains that mailbox's absolute
Maildir path. A message addressed to multiple local mailboxes is processed
once for each mailbox, so a processor can keep per-mailbox state.

Register processors on the chain before starting the listeners:

```go
processors := plugins.New()
_ = processors.Add(spamFilter)
```

Processors must implement `Initialize(context.Context, map[string]string) error`
in addition to `Name` and `Process`. `Initialize` receives the string settings
configured for the processor name, or `nil` when no settings are configured.
The chain emits structured logs when each processor starts and completes
initialization or message processing, and when either operation fails. These
events include the processor name, and processing completion events include the
decision; message contents and initialization settings are not logged.

See `plugins/example_test.go` for a complete, executable example that builds
the chain and processes a message.

`KeywordSpamFilter` is deliberately a small example, not a production spam
classifier. Replace it with a processor that calls the spam-scoring service or
library used by your deployment. Do not register it if the configured keywords
are not appropriate for your users.

Processor instances must be safe for concurrent calls. Returning an error or
panicking logs a warning, restores the original message, and accepts delivery
without the failed processor's changes. Returning `Reject`, `TemporaryFailure`,
or `Discard` stops the chain. The command registers the built-in `spamd`
processor when it appears in the `plugins` configuration; unsupported plugin
names prevent startup. With no configured plugins, the chain remains empty,
making it a safe extension point for application-specific processors.

### Per-mailbox SpamAssassin

The built-in `spamd` processor sends the current `Message.Mailbox` as the
SPAMC `User` header. Omit the plugin's `user` setting when using SpamAssassin
virtual configuration; the setting is retained only as a fallback for plugin
callers that do not provide a mailbox. Run `spamd` with a virtual config
directory whose `%u` component is the MyMail mailbox name:

```sh
spamd \
  --listen=127.0.0.1 \
  --port=783 \
  --username=mymail \
  --nouser-config \
  --virtual-config-dir=/mnt/probox/@email/%u/.spamassassin \
  --allowed-ips=127.0.0.1 \
  --allow-tell
```

For a mailbox named `user-4821`, SpamAssassin will use
`/mnt/probox/@email/user-4821/.spamassassin` for `user_prefs` and Bayes files,
alongside `/mnt/probox/@email/user-4821/Maildir`. The `spamd` service account
must be able to read each Maildir and write each `.spamassassin` directory;
keep the daemon restricted to localhost or another protected network.

## Tests

Run the tests from this directory with:

```sh
MYMAIL_TEST_SENDER=test-sender@example.test \
MYMAIL_TEST_USERNAME=test-user \
MYMAIL_TEST_ADDRESS=test-user@mail.example.test \
GOWORK=off go test -race ./...
```

`GOWORK=off` is needed when the parent directory has a Go workspace that does
not include this standalone module. `MYMAIL_TEST_SENDER` supplies the sender
address, while `MYMAIL_TEST_USERNAME` and `MYMAIL_TEST_ADDRESS` supply the
test mailbox credentials without storing personal identifiers in the
repository.

### Services
[Email Setup Test](https://emailsetuptest.com/) is a web site that generates a unique email address to which you send an
email. It processes that email and gives a deliverability report.