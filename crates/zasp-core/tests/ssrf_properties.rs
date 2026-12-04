//! Deterministic property tests for SSRF never-block invariants.

use zasp_core::{Action, Engine};

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }

    fn gen_public_ipv4(&mut self) -> [u8; 4] {
        loop {
            let a = self.next_u8();
            let b = self.next_u8();
            let c = self.next_u8();
            let d = self.next_u8();
            let is_private_or_special = a == 0
                || a == 10
                || a == 127
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 224;
            if !is_private_or_special {
                return [a, b, c, d];
            }
        }
    }

    fn gen_public_ipv6(&mut self) -> String {
        // Generate global unicast 2001:db8.. / 2606:.. excluding 2001:0000::/32 (Teredo) and 2002::/16 (6to4)
        let prefixes = [0x2606_u16, 0x2607, 0x2a00, 0x2404, 0x2800];
        let p = prefixes[(self.next_u64() as usize) % prefixes.len()];
        let s1 = 0x1000 + ((self.next_u64() as u16) & 0x0fff);
        let s2 = (self.next_u64() as u16) | 1;
        let s3 = (self.next_u64() as u16) | 1;
        format!("{p:x}:{s1:x}:{s2:x}::{s3:x}")
    }
}

#[test]
fn property_public_ipv4_and_ipv6_https_urls_never_block() {
    let engine = Engine::new();
    let mut rng = Rng(0x5a50_c0de_2301_0001);

    for _ in 0..2_000 {
        let [a, b, c, d] = rng.gen_public_ipv4();
        let ip = format!("{a}.{b}.{c}.{d}");
        let url = format!("https://{ip}/v1/items");
        assert_eq!(
            engine
                .check_ssrf(
                    &[url.as_str()],
                    Some("http"),
                    &url,
                    std::slice::from_ref(&ip)
                )
                .action,
            Action::Allow,
            "public IPv4 URL blocked: {url}"
        );

        let v6 = rng.gen_public_ipv6();
        let v6_url = format!("https://[{v6}]/api/data");
        assert_eq!(
            engine
                .check_ssrf(
                    &[v6_url.as_str()],
                    Some("http"),
                    &v6_url,
                    std::slice::from_ref(&v6),
                )
                .action,
            Action::Allow,
            "public IPv6 URL blocked: {v6_url}"
        );
    }
}

#[test]
fn property_non_user_controlled_internal_urls_never_block() {
    let engine = Engine::new();
    let internal_targets = [
        ("http://127.0.0.1:6379/ping", "127.0.0.1"),
        ("http://10.0.0.12:5432/health", "10.0.0.12"),
        (
            "http://169.254.169.254/latest/meta-data/",
            "169.254.169.254",
        ),
        ("http://[::1]:8080/metrics", "::1"),
        ("http://192.168.1.50/internal?id=order_9921", "192.168.1.50"),
    ];
    for (url, ip) in internal_targets {
        let ips = vec![ip.to_string()];
        // Empty user inputs never block
        assert_eq!(
            engine.check_ssrf(&[], Some("http"), url, &ips).action,
            Action::Allow
        );
        // Non-URL unrelated user input or query-only value never blocks
        assert_eq!(
            engine
                .check_ssrf(&["order_9921"], Some("http"), url, &ips)
                .action,
            Action::Allow
        );
    }
}
