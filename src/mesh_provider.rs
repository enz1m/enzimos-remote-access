// SPDX-License-Identifier: MIT
//! Private network providers (Tailscale and NetBird): status, connection and removal through
//! each provider's own command-line client, with fixed argument vectors and bounded output.
//!
//! A key never reaches an argument vector, the journal or a file: the client reads it from its
//! standard input.
use enzimos_platform::{Error, Result, json, process, require};
use serde_json::{Value, json as value};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Duration};

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
const FIREWALL_CMD: &str = "/usr/bin/firewall-cmd";
const FIREWALL_OFFLINE_CMD: &str = "/usr/bin/firewall-offline-cmd";
const OUTPUT: usize = 1024 * 1024;
/// Firewall zone of every provider's tunnel interface.
pub const ZONE: &str = "enzimos-mesh";
/// Phone Link signaling and media ports opened in [`ZONE`] while Phone Link over private
/// networks is on.
pub const PHONE_LINK_PORTS: [&str; 2] = ["9470/tcp", "9471-9599/udp"];
/// Root-only runtime directory for interactive logins.
const RUNTIME: &str = "/run/enzimos-remote/mesh";
/// Root-only record of the server each provider was connected to.
const STATE: &str = "/var/lib/enzimos/remote/mesh";

/// A provider this service can drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    /// Tailscale, or a self-hosted Headscale server.
    Tailscale,
    /// NetBird, cloud or self-hosted management.
    Netbird,
}

/// How the computer signs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// The provider's sign-in page, opened in the user's browser.
    Browser,
    /// A Tailscale auth key or NetBird setup key.
    Key,
}

impl Provider {
    /// Every provider, in display order.
    pub const ALL: [Self; 2] = [Self::Tailscale, Self::Netbird];

    /// Stable identifier on the wire.
    pub fn id(self) -> &'static str {
        match self {
            Self::Tailscale => "tailscale",
            Self::Netbird => "netbird",
        }
    }

    /// The provider with identifier `id`.
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|provider| provider.id() == id)
    }

    /// The provider whose tunnel interface is `interface`.
    pub fn from_interface(interface: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|provider| provider.interface() == interface)
    }

    /// Tunnel interface name.
    pub fn interface(self) -> &'static str {
        match self {
            Self::Tailscale => "tailscale0",
            Self::Netbird => "wt0",
        }
    }

    /// Daemon unit.
    pub fn unit(self) -> &'static str {
        match self {
            Self::Tailscale => "tailscaled.service",
            Self::Netbird => "netbird.service",
        }
    }

    fn cli(self) -> &'static str {
        match self {
            Self::Tailscale => "/usr/bin/tailscale",
            Self::Netbird => "/usr/bin/netbird",
        }
    }

    /// Whether the provider's package is installed.
    pub fn installed(self) -> bool {
        Path::new(self.cli()).is_file()
            && Path::new("/usr/lib/systemd/system")
                .join(self.unit())
                .is_file()
    }

    fn login_unit(self) -> String {
        format!("enzimos-mesh-login-{}.service", self.id())
    }

    fn login_output(self) -> String {
        format!("{RUNTIME}/{}.login", self.id())
    }

    /// Network ranges the provider assigns tunnel addresses from, as the default client
    /// networks of a listener on its interface.
    pub fn networks(self) -> &'static [&'static str] {
        match self {
            Self::Tailscale => &["100.64.0.0/10", "fd7a:115c:a1e0::/48"],
            Self::Netbird => &["100.64.0.0/10"],
        }
    }
}

/// Connection state as Settings shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Signed in and the tunnel is up.
    Connected,
    /// Signed in and starting.
    Connecting,
    /// Signed in, tunnel switched off.
    Stopped,
    /// Never signed in, signed out, or waiting for a browser sign-in.
    NeedsLogin,
    /// The node key or session expired.
    Expired,
    /// The daemon is not running.
    Off,
}

impl State {
    fn wire(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Connecting => "connecting",
            Self::Stopped => "stopped",
            Self::NeedsLogin => "needs-login",
            Self::Expired => "expired",
            Self::Off => "off",
        }
    }
}

/// One provider's observed state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// Connection state.
    pub state: State,
    /// Device name in the network.
    pub name: Option<String>,
    /// Fully qualified DNS name in the network.
    pub dns_name: Option<String>,
    /// Tunnel addresses.
    pub addresses: Vec<String>,
    /// When the node key or SSO session expires (RFC 3339).
    pub expiry: Option<String>,
    /// Peers online now.
    pub online: usize,
    /// Peers known.
    pub total: usize,
    /// Coordination server the daemon reports.
    pub server: Option<String>,
    /// The browser sign-in page while one is waiting.
    pub login_url: Option<String>,
    /// The node's public key.
    pub public_key: Option<String>,
}

fn text(value: &Value, max: usize) -> Option<String> {
    value
        .as_str()
        .map(|s| s.trim_end_matches('.'))
        .filter(|s| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control))
        .map(str::to_owned)
}

fn addresses(values: impl IntoIterator<Item = Value>) -> Vec<String> {
    values
        .into_iter()
        .filter_map(|value| {
            let raw = value.as_str()?;
            let address = raw.split('/').next()?;
            address
                .parse::<std::net::IpAddr>()
                .ok()
                .map(|ip| ip.to_string())
        })
        .take(8)
        .collect()
}

/// Parse `tailscale status --json`.
pub fn parse_tailscale(v: &Value, now: &str) -> Status {
    let me = &v["Self"];
    let expiry = text(&me["KeyExpiry"], 64);
    let expired = expiry
        .as_deref()
        .is_some_and(|expiry| expiry.get(..19) < now.get(..19));
    let state = match v["BackendState"].as_str() {
        _ if expired => State::Expired,
        Some("Running") => State::Connected,
        Some("Starting") => State::Connecting,
        Some("Stopped") => State::Stopped,
        _ => State::NeedsLogin,
    };
    let peers = v["Peer"].as_object();
    let signed_in = matches!(
        state,
        State::Connected | State::Connecting | State::Stopped | State::Expired
    );
    Status {
        state,
        name: signed_in.then(|| text(&me["HostName"], 253)).flatten(),
        dns_name: signed_in.then(|| text(&me["DNSName"], 253)).flatten(),
        addresses: if signed_in {
            addresses(me["TailscaleIPs"].as_array().cloned().unwrap_or_default())
        } else {
            Vec::new()
        },
        expiry,
        online: peers.map_or(0, |peers| {
            peers.values().filter(|peer| peer["Online"] == true).count()
        }),
        total: peers.map_or(0, serde_json::Map::len),
        server: None,
        login_url: text(&v["AuthURL"], 2048).and_then(|url| login_url(&url)),
        public_key: signed_in.then(|| text(&me["PublicKey"], 128)).flatten(),
    }
}

/// Parse `netbird status --json`.
pub fn parse_netbird(v: &Value) -> Status {
    let state = match v["daemonStatus"].as_str() {
        Some("Connected") => State::Connected,
        Some("Connecting") => State::Connecting,
        Some("Idle") => State::Stopped,
        Some("SessionExpired") => State::Expired,
        _ => State::NeedsLogin,
    };
    let fqdn = text(&v["fqdn"], 253);
    Status {
        state,
        name: fqdn
            .as_deref()
            .and_then(|fqdn| fqdn.split('.').next())
            .map(str::to_owned),
        dns_name: fqdn,
        addresses: addresses(
            [&v["netbirdIp"], &v["netbirdIpv6"]]
                .into_iter()
                .filter(|value| value.is_string())
                .cloned(),
        ),
        expiry: text(&v["sessionExpiresAt"], 64),
        online: v["peers"]["connected"]
            .as_u64()
            .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX)),
        total: v["peers"]["total"]
            .as_u64()
            .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX)),
        server: text(&v["management"]["url"], 512),
        login_url: None,
        public_key: text(&v["publicKey"], 128),
    }
}

/// The sign-in page a client printed: its first `https://` token, or `http://` token for a
/// self-hosted server on a private network.
pub fn login_url(output: &str) -> Option<String> {
    output
        .split_whitespace()
        .find(|token| {
            token.starts_with("https://")
                || token
                    .strip_prefix("http://")
                    .is_some_and(|rest| server_url(&format!("http://{rest}")).is_ok())
        })
        .map(|token| token.trim_end_matches(['"', ',', '}']))
        .filter(|url| url.len() <= 2048 && url.bytes().all(|b| b.is_ascii_graphic()))
        .map(str::to_owned)
}

/// Validate a self-hosted coordination or management server URL.
///
/// # Errors
///
/// Refuses anything but `https://host[:port][/path]`, and plain `http` except to a
/// private-network or loopback host.
pub fn server_url(url: &str) -> Result<String> {
    let invalid = || Error("mesh-server-url-invalid".into());
    require(
        url.len() <= 512 && url.bytes().all(|b| b.is_ascii_graphic()),
        "mesh-server-url-invalid",
    )?;
    let (secure, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else {
        (false, url.strip_prefix("http://").ok_or_else(invalid)?)
    };
    let authority = rest.split('/').next().ok_or_else(invalid)?;
    require(
        !authority.is_empty()
            && !authority.contains('@')
            && !rest.contains(['?', '#', '\\'])
            && authority
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b)),
        "mesh-server-url-invalid",
    )?;
    if !secure {
        let host = authority
            .rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
            .map_or(authority, |(host, _)| host);
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let private = match host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => ip.is_private() || ip.is_loopback(),
            Ok(std::net::IpAddr::V6(ip)) => {
                ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00
            }
            Err(_) => host == "localhost",
        };
        require(private, "mesh-server-url-insecure")?;
    }
    Ok(url.trim_end_matches('/').to_owned())
}

/// Validate a device name.
///
/// # Errors
///
/// Refuses anything but a DNS label of at most 63 characters.
pub fn hostname(name: &str) -> Result<String> {
    require(
        (1..=63).contains(&name.len())
            && !name.starts_with('-')
            && !name.ends_with('-')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "mesh-hostname-invalid",
    )?;
    Ok(name.to_ascii_lowercase())
}

/// Validate a key read from the caller's sealed file.
///
/// # Errors
///
/// Refuses empty, oversized or non-printable keys.
pub fn key(bytes: &[u8]) -> Result<Vec<u8>> {
    let trimmed = bytes.trim_ascii();
    require(
        (8..=512).contains(&trimmed.len()) && trimmed.iter().all(u8::is_ascii_graphic),
        "mesh-key-invalid",
    )?;
    let mut key = trimmed.to_vec();
    key.push(b'\n');
    Ok(key)
}

/// The client arguments that connect `provider`. A key is read from standard input.
pub fn up_args(
    provider: Provider,
    method: Method,
    server: Option<&str>,
    hostname: Option<&str>,
) -> Vec<String> {
    let mut args: Vec<String> = match provider {
        Provider::Tailscale => [
            "up",
            "--json",
            "--reset",
            "--netfilter-mode=off",
            "--accept-routes=false",
            "--ssh=false",
            "--accept-dns=true",
        ]
        .map(str::to_owned)
        .to_vec(),
        Provider::Netbird => ["up", "--disable-firewall", "--no-browser"]
            .map(str::to_owned)
            .to_vec(),
    };
    match (provider, server) {
        (Provider::Tailscale, Some(url)) => args.push(format!("--login-server={url}")),
        (Provider::Netbird, Some(url)) => args.extend(["--management-url".into(), url.into()]),
        (_, None) => {}
    }
    if let Some(name) = hostname {
        args.push(match provider {
            Provider::Tailscale => format!("--hostname={name}"),
            Provider::Netbird => format!("--hostname={name}"),
        });
    }
    if method == Method::Key {
        args.push(match provider {
            Provider::Tailscale => "--auth-key=file:/dev/stdin".into(),
            Provider::Netbird => "--setup-key-file=/dev/stdin".into(),
        });
        if provider == Provider::Tailscale {
            args.push("--timeout=60s".into());
        }
    }
    args
}

/// A network identity for a listener on a tunnel interface, in place of a NetworkManager
/// connection: the provider and a digest of the node's public key. Signing in again under a
/// new key is a new network.
pub fn node_identity(provider: Provider, public_key: &str) -> String {
    let digest = Sha256::digest(public_key.as_bytes());
    let hex = digest
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    format!("mesh-{}-{hex}", provider.id())
}

fn run(program: &str, args: &[&str], input: &[u8], seconds: u64) -> Result<process::Output> {
    process::run(program, args, input, Duration::from_secs(seconds), OUTPUT)
}

fn systemctl(args: &[&str]) -> Result<bool> {
    Ok(run(SYSTEMCTL, args, &[], 60)?.status.success())
}

/// Whether the provider's daemon runs.
///
/// # Errors
///
/// Fails when systemctl cannot run.
pub fn running(provider: Provider) -> Result<bool> {
    systemctl(&["is-active", "--quiet", "--", provider.unit()])
}

fn now_rfc3339() -> String {
    run("/usr/bin/date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"], &[], 5)
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// Observe one provider.
///
/// # Errors
///
/// Fails when the daemon runs but its client output cannot be read.
pub fn status(provider: Provider) -> Result<Status> {
    if !running(provider)? {
        return Ok(Status {
            state: State::Off,
            name: None,
            dns_name: None,
            addresses: Vec::new(),
            expiry: None,
            online: 0,
            total: 0,
            server: recorded_server(provider),
            login_url: None,
            public_key: None,
        });
    }
    let output = run(provider.cli(), &["status", "--json"], &[], 15)?;
    let body = json::decode(&output.stdout, OUTPUT)
        .map_err(|_| Error(format!("mesh-{}-status-unavailable", provider.id())))?;
    let mut status = match provider {
        Provider::Tailscale => parse_tailscale(&body, &now_rfc3339()),
        Provider::Netbird => parse_netbird(&body),
    };
    if status.server.is_none() {
        status.server = recorded_server(provider);
    }
    if status.state == State::NeedsLogin && status.login_url.is_none() {
        status.login_url = pending_login(provider);
    }
    Ok(status)
}

fn pending_login(provider: Provider) -> Option<String> {
    if !systemctl(&["is-active", "--quiet", "--", &provider.login_unit()]).ok()? {
        return None;
    }
    let bytes = enzimos_platform::files::read_optional(
        Path::new(&provider.login_output()),
        64 * 1024,
        Some(0),
        true,
    )
    .ok()??;
    login_url(&String::from_utf8_lossy(&bytes))
}

/// The status reply row for `provider`.
pub fn row(provider: Provider, status: Option<&Status>, phone_link: bool) -> Value {
    let Some(status) = status else {
        return value!({"id":provider.id(),"installed":false});
    };
    value!({
        "id": provider.id(),
        "installed": true,
        "interface": provider.interface(),
        "state": status.state.wire(),
        "name": status.name,
        "dns_name": status.dns_name,
        "addresses": status.addresses,
        "expiry": status.expiry,
        "peers": {"online": status.online, "total": status.total},
        "server": status.server,
        "custom_server": recorded_server(provider).is_some(),
        "login_url": status.login_url,
        "phone_link": phone_link,
    })
}

fn state_path(provider: Provider) -> std::path::PathBuf {
    Path::new(STATE).join(format!("{}.json", provider.id()))
}

/// The self-hosted server recorded when the provider was connected, if any.
fn recorded_server(provider: Provider) -> Option<String> {
    let bytes = enzimos_platform::files::read_optional(&state_path(provider), 4096, Some(0), true)
        .ok()??;
    let record = json::decode(&bytes, 4096).ok()?;
    record["server"]
        .as_str()
        .and_then(|url| server_url(url).ok())
}

fn private_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let metadata = std::fs::symlink_metadata(path)?;
    require(
        metadata.is_dir() && metadata.uid() == 0,
        "mesh-state-directory-authority",
    )?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn record_server(provider: Provider, server: Option<&str>) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = state_path(provider);
    if server.is_none() {
        return match std::fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        };
    }
    private_directory(Path::new(STATE))?;
    let temporary = path.with_extension("json.new");
    let _ = std::fs::remove_file(&temporary);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    file.write_all(&json::canonical(&value!({"server": server}))?)?;
    file.sync_all()?;
    std::fs::rename(&temporary, &path)?;
    Ok(())
}

/// A connection request after validation.
pub struct Request {
    /// The provider.
    pub provider: Provider,
    /// How to sign in.
    pub method: Method,
    /// Self-hosted server, if any.
    pub server: Option<String>,
    /// Device name, if any.
    pub hostname: Option<String>,
}

fn refusal(provider: Provider, output: &process::Output) -> Error {
    let text = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase()
        + &String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    let code = if text.contains("invalid key")
        || text.contains("authkey")
        || text.contains("setup key")
        || text.contains("invalid setup")
        || text.contains("unauthenticated")
    {
        "mesh-key-refused"
    } else if text.contains("timeout")
        || text.contains("deadline")
        || text.contains("connection refused")
    {
        "mesh-server-unreachable"
    } else {
        "mesh-connect-failed"
    };
    eprintln!("mesh {} connect refused", provider.id());
    Error(code.into())
}

/// Start the daemon, then sign in. With a key the call returns once connected; with the
/// browser it returns the sign-in page while a transient unit waits for the sign-in.
///
/// # Errors
///
/// Fails when the daemon does not start, the key or server is refused, or no sign-in page
/// appears.
pub fn connect(request: &Request, secret: Option<&[u8]>) -> Result<Value> {
    let provider = request.provider;
    require(provider.installed(), "mesh-provider-not-installed")?;
    require(
        systemctl(&["enable", "--now", "--", provider.unit()])?,
        "mesh-daemon-unavailable",
    )?;
    let _ = systemctl(&["stop", "--", &provider.login_unit()]);
    wait_for_daemon(provider)?;
    let args = up_args(
        provider,
        request.method,
        request.server.as_deref(),
        request.hostname.as_deref(),
    );
    record_server(provider, request.server.as_deref())?;
    if request.method == Method::Key {
        let key = secret.ok_or_else(|| Error("mesh-key-invalid".into()))?;
        let refs = args.iter().map(String::as_str).collect::<Vec<_>>();
        let output = run(provider.cli(), &refs, key, 90)?;
        if !output.status.success() {
            return Err(refusal(provider, &output));
        }
        return Ok(value!({"status":"connected"}));
    }
    private_directory(Path::new(RUNTIME))?;
    let unit = provider.login_unit();
    let output_path = provider.login_output();
    let _ = std::fs::remove_file(&output_path);
    let mut run_args = vec![
        "--quiet".to_owned(),
        "--collect".to_owned(),
        format!("--unit={unit}"),
        "--property=RuntimeMaxSec=900".to_owned(),
        "--property=UMask=0077".to_owned(),
        format!("--property=StandardOutput=truncate:{output_path}"),
        "--property=StandardError=inherit".to_owned(),
        "--".to_owned(),
        provider.cli().to_owned(),
    ];
    run_args.extend(args);
    let refs = run_args.iter().map(String::as_str).collect::<Vec<_>>();
    let output = run(SYSTEMD_RUN, &refs, &[], 30)?;
    require(output.status.success(), "mesh-connect-failed")?;
    for _ in 0..60 {
        std::thread::sleep(Duration::from_millis(500));
        let observed = status(provider)?;
        if observed.state == State::Connected {
            return Ok(value!({"status":"connected"}));
        }
        if let Some(url) = observed.login_url.or_else(|| pending_login(provider)) {
            return Ok(value!({"status":"login-url","url":url}));
        }
        if !systemctl(&["is-active", "--quiet", "--", &unit])? {
            let observed = status(provider)?;
            if observed.state == State::Connected {
                return Ok(value!({"status":"connected"}));
            }
            return Err(Error("mesh-connect-failed".into()));
        }
    }
    Err(Error("mesh-login-url-unavailable".into()))
}

fn wait_for_daemon(provider: Provider) -> Result<()> {
    for _ in 0..40 {
        if run(provider.cli(), &["status", "--json"], &[], 10)
            .is_ok_and(|output| json::decode(&output.stdout, OUTPUT).is_ok())
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(Error("mesh-daemon-unavailable".into()))
}

/// Take the tunnel down; the node stays registered.
///
/// # Errors
///
/// Fails when the client refuses.
pub fn disconnect(provider: Provider) -> Result<()> {
    let _ = systemctl(&["stop", "--", &provider.login_unit()]);
    if !running(provider)? {
        return Ok(());
    }
    require(
        run(provider.cli(), &["down"], &[], 60)?.status.success(),
        "mesh-disconnect-failed",
    )
}

/// Sign the computer out so it leaves the network.
///
/// # Errors
///
/// Fails when the client refuses.
pub fn logout(provider: Provider) -> Result<()> {
    let _ = systemctl(&["stop", "--", &provider.login_unit()]);
    if !running(provider)? {
        return Ok(());
    }
    let args: &[&str] = match provider {
        Provider::Tailscale => &["logout"],
        Provider::Netbird => &["deregister"],
    };
    let output = run(provider.cli(), args, &[], 60)?;
    if !output.status.success() && provider == Provider::Netbird {
        // A peer never registered has nothing to deregister.
        let _ = run(provider.cli(), &["down"], &[], 60);
    }
    record_server(provider, None)?;
    Ok(())
}

/// Sign out and stop the daemon before System1 removes the package.
///
/// # Errors
///
/// Fails when the daemon cannot be stopped.
pub fn prepare_removal(provider: Provider) -> Result<()> {
    if let Err(error) = logout(provider) {
        eprintln!("mesh {} sign-out before removal: {error}", provider.id());
    }
    require(
        systemctl(&["disable", "--now", "--", provider.unit()])?,
        "mesh-daemon-stop-failed",
    )
}

/// Whether firewalld runs: `firewall-cmd --state` succeeds only while it does.
fn firewalld_running() -> Result<bool> {
    Ok(run(FIREWALL_CMD, &["--state"], &[], 30)?.status.success())
}

/// Whether Phone Link's ports are open in [`ZONE`].
///
/// Reads the saved configuration offline while firewalld is stopped.
///
/// # Errors
///
/// Fails when the firewall configuration cannot be queried.
pub fn phone_link() -> Result<bool> {
    let zone = format!("--zone={ZONE}");
    let query = format!("--query-port={}", PHONE_LINK_PORTS[0]);
    let output = if firewalld_running()? {
        run(FIREWALL_CMD, &["--permanent", &zone, &query], &[], 30)?
    } else {
        run(FIREWALL_OFFLINE_CMD, &[&zone, &query], &[], 30)?
    };
    Ok(output.status.success())
}

/// Open or close Phone Link's ports in [`ZONE`], permanently and in the running firewall.
///
/// While firewalld is stopped only the saved configuration changes, so the choice
/// applies once firewalld starts; nothing filters the tunnel until then.
///
/// # Errors
///
/// Fails when firewalld refuses.
pub fn set_phone_link(on: bool) -> Result<()> {
    let zone = format!("--zone={ZONE}");
    let running = firewalld_running()?;
    let passes: &[Option<&str>] = if running {
        &[Some("--permanent"), None]
    } else {
        &[None]
    };
    let program = if running {
        FIREWALL_CMD
    } else {
        FIREWALL_OFFLINE_CMD
    };
    for permanent in passes {
        for port in PHONE_LINK_PORTS {
            let action = format!("--{}-port={port}", if on { "add" } else { "remove" });
            let mut args = vec![zone.as_str(), action.as_str()];
            if let Some(flag) = permanent {
                args.insert(0, flag);
            }
            let output = run(program, &args, &[], 30)?;
            let detail = String::from_utf8_lossy(&output.stderr);
            require(
                output.status.success()
                    || detail.contains("ALREADY_ENABLED")
                    || detail.contains("NOT_ENABLED"),
                "mesh-firewall-unavailable",
            )?;
        }
    }
    Ok(())
}

/// The provider's network identity for a listener on `interface`, if it is a tunnel
/// interface of a signed-in provider.
pub fn interface_identity(interface: &str) -> Option<String> {
    let provider = Provider::from_interface(interface)?;
    let status = status(provider).ok()?;
    Some(node_identity(provider, status.public_key.as_deref()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAILSCALE: &str = r#"{"BackendState":"Running","AuthURL":"","Self":{"HostName":"laptop","DNSName":"laptop.tail1a2b.ts.net.","TailscaleIPs":["100.101.102.103","fd7a:115c:a1e0::1"],"PublicKey":"nodekey:abc","KeyExpiry":"2031-03-14T10:00:00Z"},"Peer":{"a":{"Online":true},"b":{"Online":false},"c":{"Online":true}}}"#;

    #[test]
    fn tailscale_status_reads_the_node_and_its_peers() {
        let v = json::decode(TAILSCALE.as_bytes(), 4096).unwrap();
        let status = parse_tailscale(&v, "2030-06-01T00:00:00Z");
        assert_eq!(status.state, State::Connected, "running is connected");
        assert_eq!(status.dns_name.as_deref(), Some("laptop.tail1a2b.ts.net"));
        assert_eq!(status.addresses, ["100.101.102.103", "fd7a:115c:a1e0::1"]);
        assert_eq!((status.online, status.total), (2, 3), "peer counts");
        assert_eq!(
            status.login_url, None,
            "an empty AuthURL is no sign-in page"
        );
        let expired = parse_tailscale(&v, "2031-04-01T00:00:00Z");
        assert_eq!(
            expired.state,
            State::Expired,
            "a past key expiry is expired"
        );
    }

    #[test]
    fn tailscale_waiting_for_sign_in_shows_the_page_and_no_node() {
        let v = json::decode(
            br#"{"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/123","Self":{"HostName":"localhost","TailscaleIPs":null}}"#,
            4096,
        )
        .unwrap();
        let status = parse_tailscale(&v, "2030-06-01T00:00:00Z");
        assert_eq!(status.state, State::NeedsLogin, "needs login");
        assert_eq!(
            status.login_url.as_deref(),
            Some("https://login.tailscale.com/a/123")
        );
        assert!(
            status.name.is_none() && status.addresses.is_empty(),
            "no node yet"
        );
    }

    #[test]
    fn netbird_status_maps_daemon_states() {
        let v = json::decode(
            br#"{"daemonStatus":"Connected","fqdn":"laptop.netbird.selfhosted","netbirdIp":"100.92.1.7/16","publicKey":"k","management":{"url":"https://nb.example.org:443","connected":true},"peers":{"total":4,"connected":1}}"#,
            4096,
        )
        .unwrap();
        let status = parse_netbird(&v);
        assert_eq!(status.state, State::Connected, "connected");
        assert_eq!(status.name.as_deref(), Some("laptop"));
        assert_eq!(status.addresses, ["100.92.1.7"], "prefix dropped");
        assert_eq!((status.online, status.total), (1, 4), "peers");
        for (daemon, state) in [
            ("NeedsLogin", State::NeedsLogin),
            ("LoginFailed", State::NeedsLogin),
            ("SessionExpired", State::Expired),
            ("Idle", State::Stopped),
        ] {
            let v = value!({ "daemonStatus": daemon });
            assert_eq!(parse_netbird(&v).state, state, "{daemon}");
        }
    }

    #[test]
    fn login_page_is_the_first_https_token() {
        let printed = "Please do the SSO login in your browser. \nIf your browser didn't open automatically, use this URL to log in:\n\nhttps://idp.example.org/device?user_code=ABCD-EFGH \n";
        assert_eq!(
            login_url(printed).as_deref(),
            Some("https://idp.example.org/device?user_code=ABCD-EFGH")
        );
        assert_eq!(
            login_url("http://example.org/a"),
            None,
            "public plain http is ignored"
        );
        assert_eq!(
            login_url("go to http://192.168.1.4:8080/register/abc").as_deref(),
            Some("http://192.168.1.4:8080/register/abc"),
            "a private self-hosted server may use plain http"
        );
    }

    #[test]
    fn server_urls_must_be_https_or_private() {
        assert_eq!(
            server_url("https://headscale.example.org/").unwrap(),
            "https://headscale.example.org"
        );
        assert!(server_url("https://nb.example.org:33073").is_ok(), "port");
        assert!(
            server_url("http://192.168.1.4:8080").is_ok(),
            "private http"
        );
        assert!(server_url("http://example.org").is_err(), "public http");
        assert!(
            server_url("https://user:pw@example.org").is_err(),
            "userinfo"
        );
        assert!(server_url("ftp://example.org").is_err(), "scheme");
        assert!(server_url("https://exa mple.org").is_err(), "space");
    }

    #[test]
    fn keys_are_read_from_standard_input_never_from_arguments() {
        for provider in Provider::ALL {
            let args = up_args(
                provider,
                Method::Key,
                Some("https://s.example.org"),
                Some("laptop"),
            );
            assert!(
                args.iter().any(|arg| arg.contains("/dev/stdin")),
                "{} reads its key from stdin",
                provider.id()
            );
            assert!(
                !args
                    .iter()
                    .any(|arg| arg.contains("tskey") || arg == "--setup-key"),
                "no key on argv"
            );
        }
        let netbird = up_args(Provider::Netbird, Method::Browser, None, None);
        assert!(
            netbird.contains(&"--disable-firewall".to_owned()),
            "firewalld decides"
        );
        let tailscale = up_args(Provider::Tailscale, Method::Browser, None, None);
        assert!(
            tailscale.contains(&"--netfilter-mode=off".to_owned()),
            "firewalld decides"
        );
        assert!(
            tailscale.contains(&"--ssh=false".to_owned()),
            "no provider SSH"
        );
    }

    #[test]
    fn keys_and_hostnames_are_bounded() {
        assert_eq!(
            key(b"  tskey-auth-abc123\n").unwrap(),
            b"tskey-auth-abc123\n"
        );
        assert!(key(b"short").is_err(), "too short");
        assert!(key(b"two words here").is_err(), "whitespace inside");
        assert_eq!(hostname("Laptop-1").unwrap(), "laptop-1");
        assert!(
            hostname("-bad").is_err() && hostname("a.b").is_err(),
            "labels only"
        );
    }

    #[test]
    fn node_identity_names_the_provider_and_changes_with_the_key() {
        let a = node_identity(Provider::Tailscale, "nodekey:a");
        assert!(a.starts_with("mesh-tailscale-") && a.len() == 31, "{a}");
        assert_ne!(
            a,
            node_identity(Provider::Tailscale, "nodekey:b"),
            "new key"
        );
        assert_eq!(Provider::from_interface("wt0"), Some(Provider::Netbird));
        assert_eq!(Provider::from_interface("enp1s0"), None);
    }
}
