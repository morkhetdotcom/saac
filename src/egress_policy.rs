use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::PathBuf,
};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    pub fn needs_dns(&self) -> bool {
        self.host.parse::<std::net::IpAddr>().is_err()
    }

    pub fn canonical(&self) -> Result<Self> {
        ensure!(self.port != 0, "invalid egress port 0");
        Ok(Self {
            host: canonical_host(&self.host)?,
            port: self.port,
        })
    }
}

pub fn canonical_host(host: &str) -> Result<String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip.to_canonical().to_string());
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    ensure!(
        !runtime_alias(name),
        "protected infrastructure hostname: {host}"
    );
    ensure!(
        name.len() <= 253
            && name.contains('.')
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            && name
                .rsplit('.')
                .next()
                .is_some_and(|label| label.bytes().any(|b| b.is_ascii_alphabetic())),
        "expected an exact DNS hostname or IP address: {host}"
    );
    Ok(name.to_ascii_lowercase())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    Public,
    Private,
    Blocked,
}

pub fn address_class(address: IpAddr) -> AddressClass {
    use AddressClass::*;
    match address.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            if ip.is_private() {
                Private
            } else if a == 0
                || a == 127
                || a >= 224
                || ip.is_link_local()
                || ip.is_documentation()
                || a == 100 && (64..=127).contains(&b)
                || a == 192 && b == 0 && c == 0
                || a == 192 && b == 88 && c == 99
                || a == 198 && (b == 18 || b == 19)
            {
                Blocked
            } else {
                Public
            }
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            if a & 0xfe00 == 0xfc00 {
                Private
            } else if a & 0xe000 != 0x2000
                || a == 0x2002
                || a == 0x2001 && (b < 0x200 || b == 0xdb8)
                || a == 0x3fff && b < 0x1000
            {
                Blocked
            } else {
                Public
            }
        }
    }
}

pub fn address_allowed(
    address: IpAddr,
    port: u16,
    rules: &BTreeSet<Target>,
    infrastructure: &BTreeSet<IpAddr>,
) -> bool {
    let address = address.to_canonical();
    !infrastructure.contains(&address)
        && match address_class(address) {
            AddressClass::Public => true,
            AddressClass::Private => rules.contains(&Target {
                host: address.to_string(),
                port,
            }),
            AddressClass::Blocked => false,
        }
}

pub const GATEWAY_CONNECTIONS: usize = 128;
pub const DNS_BLOCKING_WORKERS: usize = 96;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct DnsLimits {
    pub max_concurrent_per_agent: std::num::NonZeroU16,
    pub max_concurrent_total: std::num::NonZeroU16,
}

impl Default for DnsLimits {
    fn default() -> Self {
        Self {
            max_concurrent_per_agent: std::num::NonZeroU16::new(10).unwrap(),
            max_concurrent_total: std::num::NonZeroU16::new(64).unwrap(),
        }
    }
}

pub const MAX_GATEWAY_CONFIG: u64 = 8 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
pub struct GatewayConfig {
    #[serde(default)]
    pub dns: DnsLimits,
    pub blocked_addresses: BTreeSet<IpAddr>,
    pub endpoints: BTreeMap<String, Endpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_sets: Vec<BTreeSet<Target>>,
}

#[derive(Deserialize, Serialize)]
pub struct Endpoint {
    pub socket: PathBuf,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub allow: BTreeSet<Target>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_set: Option<usize>,
    #[serde(default)]
    pub allow_plain_http: bool,
}

fn runtime_alias(name: &str) -> bool {
    [
        "host.docker.internal",
        "gateway.docker.internal",
        "host.containers.internal",
    ]
    .iter()
    .any(|alias| name.eq_ignore_ascii_case(alias))
}

#[cfg(target_os = "linux")]
pub fn infrastructure_addresses() -> Result<BTreeSet<IpAddr>> {
    use anyhow::Context;
    use serde_json::Value;
    use std::process::Command;

    fn ip_json(args: &[&str], deadline: std::time::Instant) -> Result<Vec<Value>> {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        ensure!(
            !remaining.is_zero(),
            "host network discovery exceeded its deadline"
        );
        let output = crate::process_output::read_command_output_filtered(
            Command::new("ip").arg("-j").args(args),
            remaining,
            Some(1024 * 1024),
            Some(64 * 1024),
            None,
        )
        .context("running iproute2 to identify protected addresses")?;
        ensure!(
            output.status.success(),
            "ip {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let addresses = ip_json(&["address", "show"], deadline)?;
    let mut protected = BTreeSet::new();
    for interface in addresses {
        if let Some(entries) = interface["addr_info"].as_array() {
            for entry in entries {
                if let Some(addr) = entry["local"].as_str() {
                    protected.insert(addr.parse::<IpAddr>()?.to_canonical());
                }
            }
        }
    }
    for family in ["-4", "-6"] {
        for route in ip_json(&[family, "route", "show", "default"], deadline)? {
            if let Some(gateway) = route["gateway"].as_str() {
                protected.insert(gateway.parse::<IpAddr>()?.to_canonical());
            }
        }
    }
    add_runtime_aliases(&mut protected)?;
    Ok(protected)
}

#[cfg(target_os = "macos")]
pub fn infrastructure_addresses() -> Result<BTreeSet<IpAddr>> {
    let mut protected = BTreeSet::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    for (command, args, markers) in [
        ("/sbin/ifconfig", &["-a"][..], &["inet", "inet6"][..]),
        ("/usr/sbin/netstat", &["-rn"][..], &["default"][..]),
    ] {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        ensure!(
            !remaining.is_zero(),
            "host network discovery exceeded its deadline"
        );
        let output = crate::process_output::read_command_output_filtered(
            std::process::Command::new(command).args(args),
            remaining,
            Some(1024 * 1024),
            Some(64 * 1024),
            None,
        )?;
        ensure!(
            output.status.success(),
            "could not discover host network addresses using {command}"
        );
        for line in std::str::from_utf8(&output.stdout)?.lines() {
            let mut fields = line.split_whitespace();
            if fields.next().is_some_and(|field| markers.contains(&field))
                && let Some(address) = fields.next()
                && let Ok(address) = address
                    .split('%')
                    .next()
                    .unwrap_or(address)
                    .parse::<IpAddr>()
            {
                protected.insert(address.to_canonical());
            }
        }
    }
    add_runtime_aliases(&mut protected)?;
    Ok(protected)
}

fn add_runtime_aliases(protected: &mut BTreeSet<IpAddr>) -> Result<()> {
    use anyhow::Context;
    let hosts =
        std::fs::read_to_string("/etc/hosts").context("reading protected runtime host aliases")?;
    for line in hosts.lines() {
        let mut fields = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace();
        if let Some(ip) = fields.next()
            && fields.any(runtime_alias)
        {
            protected.insert(ip.parse::<IpAddr>()?.to_canonical());
        }
    }
    // Slirp's default synthetic host and DNS addresses may be upstream of a container bridge.
    protected.extend(["10.0.2.2".parse::<IpAddr>()?, "10.0.2.3".parse::<IpAddr>()?]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_exact_names_and_ip_literals() {
        for (input, expected) in [
            ("Example.INVALID.", "example.invalid"),
            ("::ffff:192.168.1.10", "192.168.1.10"),
            ("2001:4860:0000::1", "2001:4860::1"),
        ] {
            assert_eq!(canonical_host(input).unwrap(), expected);
        }
        for input in [
            "",
            "localhost",
            "host.docker.internal",
            "HOST.CONTAINERS.INTERNAL.",
            "gateway.docker.internal",
            "example..invalid",
            "a.-invalid",
            "*.invalid",
            "example.invalid:443",
            "example.invalid\n",
            "127.000.000.001",
            "::1%lo",
        ] {
            assert!(canonical_host(input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn scopes_private_addresses_and_prioritizes_infrastructure() {
        let rules = BTreeSet::from([
            Target {
                host: "192.168.1.10".into(),
                port: 443,
            },
            Target {
                host: "fc00::10".into(),
                port: 443,
            },
            Target {
                host: "127.0.0.1".into(),
                port: 443,
            },
        ]);
        let infrastructure =
            BTreeSet::from(["192.168.1.10".parse().unwrap(), "8.8.8.8".parse().unwrap()]);
        for (host, port, expected) in [
            ("192.168.1.10", 443, false),
            ("::ffff:192.168.1.10", 443, false),
            ("8.8.8.8", 443, false),
            ("192.168.1.11", 443, false),
            ("fc00::10", 443, true),
            ("fc00::10", 80, false),
            ("127.0.0.1", 443, false),
            ("::1", 443, false),
            ("169.254.169.254", 443, false),
            ("100.64.0.1", 443, false),
            ("192.0.2.1", 443, false),
            ("224.0.0.1", 443, false),
            ("fe80::1", 443, false),
            ("2001:db8::1", 443, false),
            ("3fff::1", 443, false),
            ("1.1.1.1", 443, true),
            ("2606:4700::1111", 443, true),
        ] {
            assert_eq!(
                address_allowed(host.parse().unwrap(), port, &rules, &infrastructure),
                expected,
                "{host}:{port}"
            );
        }
    }

    #[test]
    fn generated_host_inputs_always_canonicalize_idempotently() {
        let mut state = 42_u32;
        for _ in 0..20_000 {
            let len = (state % 300) as usize;
            let mut input = String::with_capacity(len);
            for _ in 0..len {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let alphabet = b"azAZ09.-:@[]%\t\n/";
                input.push(alphabet[(state >> 24) as usize % alphabet.len()] as char);
            }
            if let Ok(canonical) = canonical_host(&input) {
                assert_eq!(canonical_host(&canonical).unwrap(), canonical);
            }
            state = state.wrapping_add(1);
        }
    }
}
