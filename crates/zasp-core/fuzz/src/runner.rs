//! Deterministic mutation fuzzer runner with hang detection, panic capture, and JSON reporting.

use std::env;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process;
use std::time::{Duration, Instant};

use crate::seeds::{dictionary_tokens, load_seeds, TargetKind};

const MAX_INPUT_LEN: usize = 8192;
const HANG_THRESHOLD_MS: u128 = 500;
const CORPUS_CAP: usize = 512;

/// Fast, deterministic `xoshiro256**` PRNG requiring zero external dependencies.
struct Rng {
    s: [u64; 4],
}

impl Rng {
    fn from_seed(seed: u64) -> Self {
        let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut next_splitmix = || {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        Self {
            s: [
                next_splitmix(),
                next_splitmix(),
                next_splitmix(),
                next_splitmix(),
            ],
        }
    }

    fn next_u64(&mut self) -> u64 {
        let result = (self.s[1].wrapping_mul(5)).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

/// Summary produced at the end of a fuzz run.
#[derive(Debug)]
pub struct FuzzStats {
    pub target: &'static str,
    pub duration_secs: f64,
    pub executions: u64,
    pub panics: u64,
    pub hangs: u64,
    pub max_iter_us: u128,
    pub seed: u64,
}

impl FuzzStats {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"target\":\"{}\",\"duration_secs\":{:.3},\"executions\":{},\"panics\":{},\"hangs\":{},\"max_iter_us\":{},\"seed\":{}}}",
            self.target,
            self.duration_secs,
            self.executions,
            self.panics,
            self.hangs,
            self.max_iter_us,
            self.seed
        )
    }
}

struct CliOptions {
    max_total_time_secs: u64,
    max_iters: Option<u64>,
    seed: u64,
    report_path: Option<String>,
}

fn parse_cli(kind: TargetKind) -> CliOptions {
    let default_seed = match kind {
        TargetKind::Sql => 0x5a50_0001_u64,
        TargetKind::Shell => 0x5a50_0002_u64,
        TargetKind::Matcher => 0x5a50_0003_u64,
        TargetKind::Config => 0x5a50_0004_u64,
    };
    let mut opts = CliOptions {
        max_total_time_secs: 600,
        max_iters: None,
        seed: default_seed,
        report_path: None,
    };

    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--smoke" => {
                opts.max_total_time_secs = 5;
                opts.max_iters = Some(500);
            }
            "--max-total-time" => {
                if let Some(val) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                    opts.max_total_time_secs = val;
                    i += 1;
                }
            }
            "--max-iters" => {
                if let Some(val) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                    opts.max_iters = Some(val);
                    i += 1;
                }
            }
            "--seed" => {
                if let Some(val) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                    opts.seed = val;
                    i += 1;
                }
            }
            "--report" => {
                if let Some(val) = args.get(i + 1) {
                    opts.report_path = Some(val.clone());
                    i += 1;
                }
            }
            other if other.starts_with("-max_total_time=") => {
                if let Ok(val) = other.trim_start_matches("-max_total_time=").parse::<u64>() {
                    opts.max_total_time_secs = val;
                }
            }
            _ => {}
        }
        i += 1;
    }
    opts
}

fn mutate_buffer(buf: &mut Vec<u8>, corpus: &[Vec<u8>], dict: &[&[u8]], rng: &mut Rng) {
    let steps = 1 + rng.gen_range(5);
    for _ in 0..steps {
        match rng.gen_range(11) {
            0 => {
                // Bit flip
                if !buf.is_empty() {
                    let idx = rng.gen_range(buf.len());
                    buf[idx] ^= 1u8 << rng.gen_range(8);
                }
            }
            1 => {
                // Byte overwrite with interesting boundary byte
                let interesting: &[u8] = &[
                    0x00, 0x09, 0x0a, 0x0d, 0x20, b'\'', b'"', b'`', b'\\', b';', b'-', b'#', b'/',
                    b'*', b'$', b'%', b'.', b':', b'[', b']', b'{', b'}', b'(', b')', b'|', b'&',
                    b'<', b'>', 0x7f, 0x80, 0xc0, 0xe2, 0xff,
                ];
                let b = interesting[rng.gen_range(interesting.len())];
                if buf.is_empty() {
                    buf.push(b);
                } else {
                    let idx = rng.gen_range(buf.len());
                    buf[idx] = b;
                }
            }
            2 => {
                // Insert dictionary token
                if !dict.is_empty() && buf.len() < MAX_INPUT_LEN {
                    let tok = dict[rng.gen_range(dict.len())];
                    let pos = rng.gen_range(buf.len() + 1);
                    let room = MAX_INPUT_LEN.saturating_sub(buf.len());
                    let take = tok.len().min(room);
                    buf.splice(pos..pos, tok[..take].iter().copied());
                }
            }
            3 => {
                // Insert random bytes
                if buf.len() < MAX_INPUT_LEN {
                    let count = 1 + rng.gen_range(16);
                    let pos = rng.gen_range(buf.len() + 1);
                    let room = MAX_INPUT_LEN.saturating_sub(buf.len());
                    let take = count.min(room);
                    let mut extra = Vec::with_capacity(take);
                    for _ in 0..take {
                        extra.push(rng.next_u8());
                    }
                    buf.splice(pos..pos, extra);
                }
            }
            4 => {
                // Delete slice
                if !buf.is_empty() {
                    let start = rng.gen_range(buf.len());
                    let max_del = (buf.len() - start).min(64);
                    let len = 1 + rng.gen_range(max_del);
                    buf.drain(start..start + len);
                }
            }
            5 => {
                // Duplicate internal chunk (amplification / complexity stress)
                if !buf.is_empty() && buf.len() < MAX_INPUT_LEN {
                    let start = rng.gen_range(buf.len());
                    let chunk_len = (1 + rng.gen_range((buf.len() - start).min(64)))
                        .min(MAX_INPUT_LEN - buf.len());
                    let chunk = buf[start..start + chunk_len].to_vec();
                    let pos = rng.gen_range(buf.len() + 1);
                    buf.splice(pos..pos, chunk);
                }
            }
            6 => {
                // Crossover splice with another corpus entry
                if !corpus.is_empty() {
                    let other = &corpus[rng.gen_range(corpus.len())];
                    if !other.is_empty() {
                        let cut_a = rng.gen_range(buf.len() + 1);
                        let cut_b = rng.gen_range(other.len());
                        buf.truncate(cut_a);
                        let room = MAX_INPUT_LEN.saturating_sub(buf.len());
                        let take = (other.len() - cut_b).min(room);
                        buf.extend_from_slice(&other[cut_b..cut_b + take]);
                    }
                }
            }
            7 => {
                // Inject NUL separator to exercise multi-input splitting
                if buf.len() < MAX_INPUT_LEN {
                    let pos = rng.gen_range(buf.len() + 1);
                    buf.insert(pos, 0);
                }
            }
            8 => {
                // Repeat a dictionary token many times (quadratic / ReDoS guard testing)
                if !dict.is_empty() {
                    let tok = dict[rng.gen_range(dict.len())];
                    let reps = 4 + rng.gen_range(64);
                    buf.clear();
                    for _ in 0..reps {
                        if buf.len() + tok.len() > MAX_INPUT_LEN {
                            break;
                        }
                        buf.extend_from_slice(tok);
                    }
                }
            }
            9 => {
                // Multi-byte UTF-8 boundary injection
                let utf8_samples: &[&str] =
                    &["é", "ß", "中", "🔥", "\u{202e}", "\u{feff}", "\u{00a0}"];
                let s = utf8_samples[rng.gen_range(utf8_samples.len())].as_bytes();
                if buf.len() + s.len() <= MAX_INPUT_LEN {
                    let pos = rng.gen_range(buf.len() + 1);
                    buf.splice(pos..pos, s.iter().copied());
                }
            }
            _ => {
                // Replace entire buffer with fresh random bytes
                let len = rng.gen_range(256);
                buf.clear();
                for _ in 0..len {
                    buf.push(rng.next_u8());
                }
            }
        }
    }
}

/// Run a fuzz target from CLI arguments and exit non-zero on any panic or hang.
pub fn run_cli(kind: TargetKind, target_fn: fn(&[u8])) -> ! {
    let opts = parse_cli(kind);
    let stats = run_fuzzer(
        kind,
        target_fn,
        opts.max_total_time_secs,
        opts.max_iters,
        opts.seed,
    );
    let json = stats.to_json();
    if let Some(ref path) = opts.report_path {
        let _ = fs::write(path, format!("{json}\n"));
    }
    println!("{json}");
    if stats.panics > 0 || stats.hangs > 0 {
        process::exit(1);
    }
    process::exit(0);
}

/// Execute the deterministic mutation fuzzer for `max_total_time_secs` (or `max_iters`).
pub fn run_fuzzer(
    kind: TargetKind,
    target_fn: fn(&[u8]),
    max_total_time_secs: u64,
    max_iters: Option<u64>,
    seed: u64,
) -> FuzzStats {
    let mut corpus = load_seeds(kind);
    let dict = dictionary_tokens(kind);
    let mut rng = Rng::from_seed(seed);

    let start = Instant::now();
    let deadline = start + Duration::from_secs(max_total_time_secs);

    let mut executions: u64 = 0;
    let mut panics: u64 = 0;
    let mut hangs: u64 = 0;
    let mut max_iter_us: u128 = 0;

    // 1. Replay every initial seed first.
    for seed_bytes in &corpus {
        if let Some(limit) = max_iters {
            if executions >= limit {
                break;
            }
        }
        exec_one(
            kind,
            target_fn,
            seed_bytes,
            &mut executions,
            &mut panics,
            &mut hangs,
            &mut max_iter_us,
        );
    }

    // 2. Mutation loop until wall-clock deadline or iteration cap.
    let mut scratch = Vec::with_capacity(MAX_INPUT_LEN);
    while Instant::now() < deadline {
        if let Some(limit) = max_iters {
            if executions >= limit {
                break;
            }
        }
        scratch.clear();
        if !corpus.is_empty() {
            let base = &corpus[rng.gen_range(corpus.len())];
            scratch.extend_from_slice(base);
        }
        mutate_buffer(&mut scratch, &corpus, dict, &mut rng);

        exec_one(
            kind,
            target_fn,
            &scratch,
            &mut executions,
            &mut panics,
            &mut hangs,
            &mut max_iter_us,
        );

        // Periodically retain mutated inputs to evolve corpus diversity without unbounded growth.
        if (executions & 1023) == 0 && !scratch.is_empty() {
            if corpus.len() < CORPUS_CAP {
                corpus.push(scratch.clone());
            } else {
                let replace_idx = rng.gen_range(corpus.len());
                corpus[replace_idx] = scratch.clone();
            }
        }
    }

    FuzzStats {
        target: kind.name(),
        duration_secs: start.elapsed().as_secs_f64(),
        executions,
        panics,
        hangs,
        max_iter_us,
        seed,
    }
}

fn exec_one(
    kind: TargetKind,
    target_fn: fn(&[u8]),
    input: &[u8],
    executions: &mut u64,
    panics: &mut u64,
    hangs: &mut u64,
    max_iter_us: &mut u128,
) {
    let t0 = Instant::now();
    let res = catch_unwind(AssertUnwindSafe(|| target_fn(input)));
    let elapsed = t0.elapsed();
    let us = elapsed.as_micros();
    if us > *max_iter_us {
        *max_iter_us = us;
    }
    *executions += 1;

    if res.is_err() {
        *panics += 1;
        eprintln!(
            "[PANIC] target={} exec={} len={} lossy={:?}",
            kind.name(),
            *executions,
            input.len(),
            String::from_utf8_lossy(&input[..input.len().min(200)])
        );
    }
    if elapsed.as_millis() >= HANG_THRESHOLD_MS {
        *hangs += 1;
        eprintln!(
            "[HANG] target={} exec={} elapsed_ms={} len={}",
            kind.name(),
            *executions,
            elapsed.as_millis(),
            input.len()
        );
    }
}
