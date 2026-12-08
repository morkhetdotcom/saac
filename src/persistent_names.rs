//! Explicit encoding for existing Linux x86-64 and AArch64 resource names.
//! The byte stream matches SAAC's original 64-bit Linux names.

use std::{
    collections::BTreeSet,
    os::unix::ffi::OsStrExt,
    path::{Component, Path},
};

fn round(state: &mut [u64; 4]) {
    let [a, b, c, d] = state;
    *a = a.wrapping_add(*b);
    *b = b.rotate_left(13) ^ *a;
    *a = a.rotate_left(32);
    *c = c.wrapping_add(*d);
    *d = d.rotate_left(16) ^ *c;
    *a = a.wrapping_add(*d);
    *d = d.rotate_left(21) ^ *a;
    *c = c.wrapping_add(*b);
    *b = b.rotate_left(17) ^ *c;
    *c = c.rotate_left(32);
}

// SipHash-1-3 with zero keys preserves the original identifiers.
fn digest(bytes: &[u8]) -> u64 {
    let mut state = [
        0x736f_6d65_7073_6575,
        0x646f_7261_6e64_6f6d,
        0x6c79_6765_6e65_7261,
        0x7465_6462_7974_6573,
    ];
    let (words, remainder) = bytes.as_chunks::<8>();
    for &word in words {
        let word = u64::from_le_bytes(word);
        state[3] ^= word;
        round(&mut state);
        state[0] ^= word;
    }
    let mut tail = [0; 8];
    tail[..remainder.len()].copy_from_slice(remainder);
    tail[7] = bytes.len() as u8;
    let tail = u64::from_le_bytes(tail);
    state[3] ^= tail;
    round(&mut state);
    state[0] ^= tail;
    state[2] ^= 0xff;
    for _ in 0..3 {
        round(&mut state);
    }
    state.into_iter().fold(0, |result, word| result ^ word)
}

fn path_field(bytes: &mut Vec<u8>, path: &Path) {
    let mut lengths = 0_u64;
    for component in path.components() {
        if component != Component::RootDir {
            let value = component.as_os_str().as_bytes();
            bytes.extend_from_slice(value);
            lengths = lengths.wrapping_add(value.len() as u64).rotate_right(2);
        }
    }
    bytes.extend_from_slice(&lengths.to_le_bytes());
}

fn text_field(bytes: &mut Vec<u8>, value: &str) {
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(0xff);
}

pub fn resource_key(prefix: &str, file: &Path, fields: &[&str], project: Option<&Path>) -> String {
    let mut bytes = Vec::new();
    path_field(&mut bytes, file);
    for field in fields {
        text_field(&mut bytes, field);
    }
    if let Some(project) = project {
        path_field(&mut bytes, project);
    }
    format!("saac-{prefix}-{:016x}", digest(&bytes))
}

pub fn tool_image(base: &str, packages: &BTreeSet<String>) -> String {
    let mut bytes = Vec::new();
    text_field(&mut bytes, "debian-role-tools-v1");
    text_field(&mut bytes, base);
    bytes.extend_from_slice(&(packages.len() as u64).to_le_bytes());
    for package in packages {
        text_field(&mut bytes, package);
    }
    format!("localhost/saac-tools:{:016x}", digest(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_names_match_existing_64_bit_linux_names() {
        // Vectors captured from the previous implementation with Rust 1.100 on Linux x86-64.
        let file = Path::new("/workspace/café/saac.yaml");
        let project = Path::new("/workspace/project");
        assert_eq!(
            resource_key("project", file, &["developer", "work"], Some(project)),
            "saac-project-64736d5062d42558"
        );
        assert_eq!(
            resource_key(
                "home",
                file,
                &["project", "login", "codex", "chatgpt-device"],
                None
            ),
            "saac-home-6209857a1a74fdbe"
        );
        assert_eq!(
            resource_key("share", file, &["project", "shared"], None),
            "saac-share-c87448563a6a33d1"
        );
        assert_eq!(
            resource_key("egress", file, &["project"], None),
            "saac-egress-ba1389bae1a0a20d"
        );
        assert_eq!(
            tool_image("trusted-test-image", &BTreeSet::from(["jq".into()])),
            "localhost/saac-tools:36c123f96b0316d6"
        );
    }
}
