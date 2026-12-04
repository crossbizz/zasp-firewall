//! Deterministic property tests for path_traversal never-block invariants.

use zasp_core::{Action, Engine, SinkKind};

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

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn gen_safe_filename(&mut self) -> String {
        const PARTS: &[&str] = &[
            "report",
            "invoice",
            "2026",
            "q1",
            "summary",
            "draft..v2",
            "notes...final",
            "..hidden",
            "alpha+001",
            "user_42",
            "check-circle",
            "résumé",
            "file (1)",
        ];
        const EXTS: &[&str] = &[".pdf", ".txt", ".json", ".csv", ".tar.gz", ".svg", ".md"];
        let segs = 1 + self.next_usize(3);
        let mut out = String::new();
        for idx in 0..segs {
            if idx > 0 {
                out.push('/');
            }
            out.push_str(PARTS[self.next_usize(PARTS.len())]);
        }
        out.push_str(EXTS[self.next_usize(EXTS.len())]);
        out
    }
}

#[test]
fn property_safe_filenames_under_base_dir_never_block() {
    let engine = Engine::new();
    let mut rng = Rng(0x5a50_c0de_2201_0001);

    for _ in 0..2_000 {
        let name = rng.gen_safe_filename();

        let posix_path = format!("/var/www/uploads/{name}");
        assert_eq!(
            engine
                .check(&[name.as_str()], SinkKind::Path, Some("posix"), &posix_path)
                .action,
            Action::Allow,
            "benign posix path blocked for {name:?}"
        );

        let win_name = name.replace('/', "\\");
        let win_path = format!(r"C:\srv\uploads\{win_name}");
        assert_eq!(
            engine
                .check(
                    &[win_name.as_str()],
                    SinkKind::Path,
                    Some("windows"),
                    &win_path
                )
                .action,
            Action::Allow,
            "benign windows path blocked for {win_name:?}"
        );
    }
}

#[test]
fn property_non_user_controlled_paths_never_block() {
    let engine = Engine::new();
    let paths = [
        ("posix", "/etc/passwd"),
        ("posix", "/srv/app/config/../defaults.toml"),
        ("posix", "/var/www/uploads/../../../etc/shadow"),
        ("windows", r"C:\Windows\System32\drivers\etc\hosts"),
        ("windows", r"\\server\share\config.ini"),
    ];
    for (dialect, path) in paths {
        // Empty inputs
        assert_eq!(
            engine
                .check(&[], SinkKind::Path, Some(dialect), path)
                .action,
            Action::Allow
        );
        // Unrelated benign input not matching path
        assert_eq!(
            engine
                .check(&["unrelated_param_99"], SinkKind::Path, Some(dialect), path)
                .action,
            Action::Allow
        );
    }
}
