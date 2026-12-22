# Desktop sharing

The system-bus service is `dev.enzim.Remote1`, object
`/dev/enzim/Remote1`, interface `dev.enzim.Remote1`. Methods return one bounded
JSON string. Every request has `schema: 1`; extra fields are refused. Use
`GetCapabilities` before offering a protocol. Remote login and RDP are separate
capabilities and remain unavailable.

The [listener lifetime contract](LISTENER_LIFETIME.md) reserves the endpoint
before firewall admission and retains it through uncertain cleanup. `QueryDesktop`
reports `endpoint_reserved` and `cleanup_pending`; neither proves a working
encrypted provider. Validate installed lifecycle behavior against matching
service, compositor and provider versions before deployment.

## Configure

`ReviewDesktop` accepts `{schema, configuration}`. Configuration is:

```json
{
  "schema": 1,
  "enabled": true,
  "mode": "session-sharing",
  "listen_address": "192.0.2.1",
  "port": 5900,
  "allowed_networks": ["192.0.2.0/24"],
  "view_only": true,
  "max_fps": 15,
  "output": null
}
```

Choose a currently assigned, explicit address and matching client networks; there
is no wildcard exposure. `max_fps` is bounded and `output` optionally names a
current output. The example address is documentation, not a default. Locking,
leaving or closing the session ends sharing. [Unattended sharing](#unattended-sharing)
starts it again on its own.

The response contains `plan` and `plan_sha256`. Show its security and stop
consequences before calling `ApplyDesktop` with the same configuration,
`plan_sha256`, `allow_interaction: true` and `valid_for_ms` (1,000–150,000).
Administrator authentication is fresh, never cached by this service. Cancellation,
caller disappearance, deadline expiry or changed session/process/configuration
invalidates approval. A lost response means the outcome must be queried; do not
replay the mutation automatically. Changing configuration disconnects existing
desktop clients. It does not disconnect SSH clients.

`QueryDesktop` takes no arguments and reports configuration, actual verified
listener status, unit state and lifecycle consequences. Do not equate an active
systemd unit with a working listener. Missing providers and uncertain state must
remain visible. `ReviewStopDesktop` accepts only `{schema: 1}`; send the returned
digest to `StopDesktop` with the interaction/deadline fields. Stopping sharing
closes desktop connections and preserves SSH sessions.

`QueryDesktop.viewers` is `{status: "available", connected_count, clients}` when
the observation succeeds. Each client has a provider ID, address and username
(the latter two may be null). These are display-only values, never authorization
subjects. WayVNC's `client-list` enumerates initialized, authenticated clients;
pending TCP/TLS handshakes are not viewers. Observations use the current grant's
private control socket and require its kernel peer to be the retained installed
WayVNC process in the approved service cgroup. Replies are bounded to 64 clients,
64 KiB and one second. Failure returns `status: "unavailable"` with null count
and clients. An inactive service with no process reports zero.

A successful query registers its unique bus sender for the bodyless, directed
`DesktopChanged()` invalidation signal on the same object/interface. The service
checks changes every two seconds, reauthenticating each sender, and tracks at most
eight observers. Subscribe before querying, then requery on invalidation. Changes
to configuration, listener, lifecycle, uncertainty or viewer details invalidate
the result. Also invalidate on service owner loss/replacement; the service retains
its normal idle exit, so visible consumers should refresh periodically (for example
every ten seconds). Signals carry no account, address or credential data. Viewer
changes are deliberately excluded from reviewed mutation digests.

## Unattended sharing

Unattended sharing starts the approved desktop sharing again whenever its owner
is signed in on this computer, without a new approval. Turn it on while sharing
runs: `ReviewDesktopUnattended` accepts `{schema: 1, unattended: true}` and
`SetDesktopUnattended` takes the same field with the plan digest and approval
fields of `ApplyDesktop`. It needs administrator approval, the encrypted VNC
provider, a running firewalld and a listen address on a NetworkManager
connection. `{unattended: false}` turns it off without stopping current
sharing; the next time sharing ends, it stays off. `StopDesktop` also turns it
off, and its plan says so in `unattended_turned_off`.

While it is on, `enzimos-desktop-sharing-autostart@UID.service` runs as root.
On every logind, firewalld or NetworkManager change, and at least every 15
seconds, it starts sharing when all of these hold:

- the owner's display session is local, Wayland, active and unlocked;
- the listen address is on the reviewed interface and NetworkManager
  connection, in the reviewed zone while firewalld runs;
- no other desktop operation or firewall cleanup is pending.

The grant binds that session and compositor exactly as an interactive approval
does. The configuration, sharing password, certificate, view-only setting and
firewall lease are unchanged, so the Shell shows its sharing indicator and
viewers need the password. Sharing still ends on lock, sign-out and a network
change, and starts again after unlock, sign-in or the network's return. Failed
starts are retried with a growing pause of up to ten minutes.

Sharing needs the owner's compositor, so it never starts before sign-in. With
automatic sign-in it starts at boot; a locked screen still ends it until
someone unlocks.

`ApplyDesktop` keeps unattended sharing on for the new configuration and
records its network. It is refused if that network has no NetworkManager
connection. `QueryDesktop` reports `autostart` and `unattended`, which holds the
recorded configuration and interface or `null`.

### Unattended state

Root keeps one file per account, `/var/lib/enzimos/remote/desktop/UID/unattended.json`,
mode 0600. Schema 1 has exactly `schema uid configuration network`:
`configuration` is the reviewed VNC configuration and `network` is one row of the
[SSH network identity](SSH_APPROVAL_STATE.md) format, with a zone and a
connection UUID. The file is written only when an administrator approves.

- Releases without unattended sharing never read the file, and its watcher unit
  is not installed. Sharing behaves as before: a downgrade turns unattended
  sharing off and nothing is refused. The file stays, so an upgrade turns it on
  again. Turn it off before downgrading if a later upgrade should not.
- A file that is not JSON or has another schema is treated as off and left in
  place. A schema-1 file with invalid fields is refused.
- Grants in `/run` may carry `connection`, the reviewed NetworkManager
  connection, which sharing then requires. Grants without it are accepted.
  Grants last only until reboot, so a release that does not know the field sees
  it only after a downgrade without a reboot. That release then refuses to start
  sharing from it until it is approved again.

## Credentials and transport

WayVNC offers encrypted VeNCrypt X509Plain only. No unauthenticated, legacy DES
or plaintext fallback is enabled. The private owner files are under
`~/.local/share/enzimos/remote-desktop`; use the library's bounded, ownership-checked
`desktop_identity.read` to obtain the certificate fingerprint and
sharing password. These are separate from the administrator and disk passwords.
The service never puts the password in process arguments or public status.
Reveal/copy credentials only as an explicit local owner action; never log them.
The owner can choose the password with `set-sharing-password`, which reads it
from standard input: 12 to 128 printable ASCII characters without a space at
either end, none of them cut off by VeNCrypt or WayVNC's configuration file. An
empty input generates one. Sharing uses the new password from its next start, and
a renewed certificate keeps it.
Clients must verify the displayed certificate fingerprint. Starting sharing can
replace expired credentials or finish recovering an interrupted setup.

The process runs as the verified desktop owner. Root approves an immutable
run-only systemd credential; capture remains unprivileged. Logind and the exact
compositor/socket identity are checked before and during the session. A Root
firewall guard unit, bound to the sharing unit, restores the scoped lease after a
firewalld reload or restart. On every firewalld or NetworkManager change, and at
least every 15 seconds, it checks the reviewed interface, zone and, when the grant
records one, NetworkManager connection. While they no
longer apply only the lease's reject rule stays, and after 20 seconds sharing
ends. While firewalld is stopped, sharing continues unfiltered.

## Firewall metadata authority

The sharing worker has no local seat, so firewalld does not normally authorize
its configuration-info reads. The packaged polkit rule permits only that read-only
action from the Root-managed `enzimos-desktop-sharing@UID.service` system unit
with `NoNewPrivileges` enabled. User units cannot satisfy this system-unit identity.
Firewall writes retain ordinary administrator authorization. The rule exposes
firewall metadata to the sharing unit, not credentials or configuration mutation.
The worker subscribes before its initial read and rechecks the session and the
reviewed network on logind and firewalld events.
