use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::ast::*;
use crate::cc;
use crate::checker::TypeInfo;
use crate::codegen_c;
use crate::diag::json_escape;

/// Configuration for running Isurus microbenchmarks (`isurus bench`).
#[derive(Debug, Clone)]
pub struct BenchConfig {
    /// Optional substring filter applied to discovered `bench_*` names.
    pub filter: Option<String>,
    /// Number of untimed warmup iterations executed before calibration.
    pub warmup_iters: u64,
    /// Number of timed samples collected per benchmark function.
    pub samples: usize,
    /// Target minimum duration per sample in milliseconds.
    pub min_time_ms: u64,
    /// Emit machine-readable JSON instead of the human table.
    pub json_output: bool,
    /// Write the resulting baseline report as JSON to this path.
    pub save_baseline: Option<PathBuf>,
    /// Compare results against a previously saved JSON baseline report.
    pub compare_baseline: Option<PathBuf>,
    /// Exit non-zero if any benchmark regresses by more than this percentage.
    pub fail_on_regression_pct: Option<f64>,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            filter: None,
            warmup_iters: 100,
            samples: 30,
            min_time_ms: 50,
            json_output: false,
            save_baseline: None,
            compare_baseline: None,
            fail_on_regression_pct: None,
        }
    }
}

/// Summary statistics for one benchmark's per-iteration timings (in nanoseconds).
#[derive(Debug, Clone, PartialEq)]
pub struct BenchStats {
    pub min_ns: f64,
    pub max_ns: f64,
    pub mean_ns: f64,
    pub median_ns: f64,
    pub stddev_ns: f64,
    pub p95_ns: f64,
    pub p99_ns: f64,
    pub ops_per_sec: f64,
    pub iters_per_sample: u64,
}

/// Recorded results for a single benchmark function.
#[derive(Debug, Clone, PartialEq)]
pub struct BenchResult {
    pub name: String,
    pub stats: BenchStats,
    pub samples_ns: Vec<f64>,
}

/// Serializable report containing all benchmark results in a run.
#[derive(Debug, Clone, PartialEq)]
pub struct BaselineReport {
    pub version: u32,
    pub benchmarks: Vec<BenchResult>,
}

/// Comparison delta between a current benchmark run and a saved baseline.
#[derive(Debug, Clone, PartialEq)]
pub struct BenchDelta {
    pub name: String,
    pub baseline_mean_ns: f64,
    pub current_mean_ns: f64,
    /// Percentage change in mean time: positive means slower (regression).
    pub pct_change: f64,
    /// `baseline_mean_ns / current_mean_ns`: > 1.0 means faster.
    pub speedup: f64,
    /// Welch's t-statistic comparing current vs baseline sample distributions.
    pub welch_t: f64,
    /// True if `pct_change` exceeds the configured regression threshold.
    pub regressed: bool,
}

/// Discovers zero-argument functions whose name starts with `bench_`.
pub fn discover_benchmarks(module: &Module) -> Vec<String> {
    module
        .functions
        .iter()
        .filter(|f| f.name.starts_with("bench_") && f.params.is_empty())
        .map(|f| f.name.clone())
        .collect()
}

/// Computes descriptive statistics for a slice of per-iteration timings (ns).
pub fn compute_stats(samples_ns: &[f64]) -> BenchStats {
    compute_stats_with_iters(samples_ns, 1)
}

/// Computes descriptive statistics for per-iteration timings (ns), recording `iters_per_sample`.
pub fn compute_stats_with_iters(samples_ns: &[f64], iters_per_sample: u64) -> BenchStats {
    if samples_ns.is_empty() {
        return BenchStats {
            min_ns: 0.0,
            max_ns: 0.0,
            mean_ns: 0.0,
            median_ns: 0.0,
            stddev_ns: 0.0,
            p95_ns: 0.0,
            p99_ns: 0.0,
            ops_per_sec: 0.0,
            iters_per_sample,
        };
    }

    let mut sorted = samples_ns.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let n = sorted.len();
    let min_ns = sorted[0];
    let max_ns = sorted[n - 1];
    let sum: f64 = sorted.iter().sum();
    let mean_ns = sum / (n as f64);

    let stddev_ns = if n >= 2 {
        let var_sum: f64 = sorted
            .iter()
            .map(|&x| {
                let d = x - mean_ns;
                d * d
            })
            .sum();
        (var_sum / ((n - 1) as f64)).sqrt()
    } else {
        0.0
    };

    let median_ns = percentile(&sorted, 0.50);
    let p95_ns = percentile(&sorted, 0.95);
    let p99_ns = percentile(&sorted, 0.99);
    let ops_per_sec = if median_ns > 0.0 {
        1_000_000_000.0 / median_ns
    } else {
        0.0
    };

    BenchStats {
        min_ns,
        max_ns,
        mean_ns,
        median_ns,
        stddev_ns,
        p95_ns,
        p99_ns,
        ops_per_sec,
        iters_per_sample,
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let idx = p.clamp(0.0, 1.0) * ((sorted.len() - 1) as f64);
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    let frac = idx - (lo as f64);
    sorted[lo] + frac * (sorted[hi] - sorted[lo])
}

/// Compares `current` against `baseline`, computing % change, speedup, and Welch's t-statistic.
pub fn compare_with_baseline(current: &BaselineReport, baseline: &BaselineReport) -> Vec<BenchDelta> {
    compare_with_baseline_threshold(current, baseline, 0.0)
}

/// Compares `current` against `baseline` flagging regressions above `threshold_pct`.
pub fn compare_with_baseline_threshold(
    current: &BaselineReport,
    baseline: &BaselineReport,
    threshold_pct: f64,
) -> Vec<BenchDelta> {
    let mut deltas = Vec::new();
    for cur in &current.benchmarks {
        let Some(base) = baseline.benchmarks.iter().find(|b| b.name == cur.name) else {
            continue;
        };
        let b_mean = base.stats.mean_ns;
        let c_mean = cur.stats.mean_ns;
        let pct_change = if b_mean > 0.0 {
            ((c_mean - b_mean) / b_mean) * 100.0
        } else {
            0.0
        };
        let speedup = if c_mean > 0.0 { b_mean / c_mean } else { 0.0 };

        let n_cur = cur.samples_ns.len().max(1) as f64;
        let n_base = base.samples_ns.len().max(1) as f64;
        let var_cur = cur.stats.stddev_ns * cur.stats.stddev_ns;
        let var_base = base.stats.stddev_ns * base.stats.stddev_ns;
        let denom = ((var_cur / n_cur) + (var_base / n_base)).sqrt();
        let welch_t = if denom > 0.0 {
            (c_mean - b_mean) / denom
        } else {
            0.0
        };
        let regressed = pct_change > threshold_pct;

        deltas.push(BenchDelta {
            name: cur.name.clone(),
            baseline_mean_ns: b_mean,
            current_mean_ns: c_mean,
            pct_change,
            speedup,
            welch_t,
            regressed,
        });
    }
    deltas
}

/// Formats benchmark comparison deltas as an aligned text table.
pub fn format_deltas(deltas: &[BenchDelta]) -> String {
    if deltas.is_empty() {
        return "No matching baseline benchmarks found.\n".to_string();
    }
    let name_w = deltas
        .iter()
        .map(|d| d.name.len())
        .max()
        .unwrap_or(9)
        .max(9);
    let mut out = String::new();
    out.push_str(&format!(
        "{:<width$}  {:>12}  {:>12}  {:>9}  {:>8}  {:>8}  {}\n",
        "Benchmark",
        "base mean",
        "curr mean",
        "change %",
        "speedup",
        "Welch t",
        "status",
        width = name_w
    ));
    for d in deltas {
        let status = if d.regressed {
            "REGRESSED"
        } else if d.pct_change < -1.0 {
            "faster"
        } else {
            "ok"
        };
        out.push_str(&format!(
            "{:<width$}  {:>10.2}ns  {:>10.2}ns  {:>+8.2}%  {:>7.2}x  {:>+8.2}  {}\n",
            d.name,
            d.baseline_mean_ns,
            d.current_mean_ns,
            d.pct_change,
            d.speedup,
            d.welch_t,
            status,
            width = name_w
        ));
    }
    out
}

impl BaselineReport {
    /// Formats results as an aligned human-readable summary table.
    pub fn format_table(&self) -> String {
        if self.benchmarks.is_empty() {
            return "No benchmarks found.\n".to_string();
        }
        let name_w = self
            .benchmarks
            .iter()
            .map(|b| b.name.len())
            .max()
            .unwrap_or(9)
            .max(9);
        let mut out = String::new();
        out.push_str(&format!(
            "{:<width$}  {:>11}  {:>11}  {:>11}  {:>11}  {:>11}  {:>12}  {:>10}\n",
            "Benchmark",
            "median",
            "mean",
            "min",
            "p95",
            "p99",
            "ops/s",
            "iters",
            width = name_w
        ));
        for b in &self.benchmarks {
            let s = &b.stats;
            out.push_str(&format!(
                "{:<width$}  {:>9.2}ns  {:>9.2}ns  {:>9.2}ns  {:>9.2}ns  {:>9.2}ns  {:>12.0}  {:>10}\n",
                b.name,
                s.median_ns,
                s.mean_ns,
                s.min_ns,
                s.p95_ns,
                s.p99_ns,
                s.ops_per_sec,
                s.iters_per_sample,
                width = name_w
            ));
        }
        out
    }

    /// Serializes the report to JSON with zero external crates.
    pub fn to_json(&self) -> String {
        let mut items = Vec::with_capacity(self.benchmarks.len());
        for b in &self.benchmarks {
            let s = &b.stats;
            let samples_str = b
                .samples_ns
                .iter()
                .map(|v| format!("{:.6}", v))
                .collect::<Vec<_>>()
                .join(",");
            items.push(format!(
                "{{\"name\":\"{}\",\"min_ns\":{:.6},\"max_ns\":{:.6},\"mean_ns\":{:.6},\"median_ns\":{:.6},\"stddev_ns\":{:.6},\"p95_ns\":{:.6},\"p99_ns\":{:.6},\"ops_per_sec\":{:.6},\"iters_per_sample\":{},\"samples_ns\":[{}]}}",
                json_escape(&b.name),
                s.min_ns,
                s.max_ns,
                s.mean_ns,
                s.median_ns,
                s.stddev_ns,
                s.p95_ns,
                s.p99_ns,
                s.ops_per_sec,
                s.iters_per_sample,
                samples_str
            ));
        }
        format!(
            "{{\"version\":{},\"benchmarks\":[{}]}}",
            self.version,
            items.join(",")
        )
    }

    /// Parses a baseline JSON report produced by `to_json()` with zero external crates.
    pub fn from_json(text: &str) -> Result<BaselineReport, String> {
        let mut parser = JsonParser::new(text);
        let root = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos < parser.bytes.len() {
            return Err("unexpected trailing characters in baseline JSON".to_string());
        }
        let JsonVal::Object(map) = root else {
            return Err("baseline JSON root must be an object".to_string());
        };
        let version = map
            .iter()
            .find(|(k, _)| k == "version")
            .and_then(|(_, v)| v.as_f64())
            .map(|n| n as u32)
            .unwrap_or(1);
        let arr = map
            .iter()
            .find(|(k, _)| k == "benchmarks")
            .and_then(|(_, v)| match v {
                JsonVal::Array(a) => Some(a),
                _ => None,
            })
            .ok_or_else(|| "missing 'benchmarks' array in baseline JSON".to_string())?;

        let mut benchmarks = Vec::with_capacity(arr.len());
        for entry in arr {
            let JsonVal::Object(fields) = entry else {
                return Err("benchmark entry must be a JSON object".to_string());
            };
            let name = get_str(fields, "name")
                .ok_or_else(|| "missing 'name' in benchmark entry".to_string())?;
            let iters_per_sample = get_num(fields, "iters_per_sample").unwrap_or(1.0) as u64;
            let samples_ns: Vec<f64> = fields
                .iter()
                .find(|(k, _)| k == "samples_ns")
                .and_then(|(_, v)| match v {
                    JsonVal::Array(a) => Some(
                        a.iter()
                            .filter_map(|item| item.as_f64())
                            .collect::<Vec<f64>>(),
                    ),
                    _ => None,
                })
                .unwrap_or_default();

            let stats = if !samples_ns.is_empty() {
                compute_stats_with_iters(&samples_ns, iters_per_sample)
            } else {
                BenchStats {
                    min_ns: get_num(fields, "min_ns").unwrap_or(0.0),
                    max_ns: get_num(fields, "max_ns").unwrap_or(0.0),
                    mean_ns: get_num(fields, "mean_ns").unwrap_or(0.0),
                    median_ns: get_num(fields, "median_ns").unwrap_or(0.0),
                    stddev_ns: get_num(fields, "stddev_ns").unwrap_or(0.0),
                    p95_ns: get_num(fields, "p95_ns").unwrap_or(0.0),
                    p99_ns: get_num(fields, "p99_ns").unwrap_or(0.0),
                    ops_per_sec: get_num(fields, "ops_per_sec").unwrap_or(0.0),
                    iters_per_sample,
                }
            };
            benchmarks.push(BenchResult {
                name,
                stats,
                samples_ns,
            });
        }
        Ok(BaselineReport {
            version,
            benchmarks,
        })
    }
}

/// Generates a strict ISO C99 benchmark driver (`-std=c99 -O2 -Wall -Wextra -Werror`, zero `-lm`).
///
/// Uses POSIX `clock_gettime(CLOCK_MONOTONIC)` on Unix and `QueryPerformanceCounter` on Windows.
/// Each entry in `bench_fns` is `(display_name, c_symbol_name)`.
/// Emits lines formatted as:
///   `ISURUS_BENCH_SAMPLE <name> <iters> <elapsed_ns>`
pub fn generate_c_bench_driver(
    bench_fns: &[(String, String)],
    warmup_iters: u64,
    samples: usize,
    min_time_ms: u64,
) -> String {
    let mut out = String::new();
    out.push_str(
        r#"
/* --- Isurus Wave 16 ISO C99 microbenchmark driver (zero -lm) --- */
#if defined(_WIN32)
#  include <windows.h>
static uint64_t isurus_bench_now_ns(void) {
    static LARGE_INTEGER freq = {0};
    LARGE_INTEGER counter;
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    QueryPerformanceCounter(&counter);
    return (uint64_t)((double)counter.QuadPart * (1000000000.0 / (double)freq.QuadPart));
}
#else
#  if !defined(_POSIX_C_SOURCE) || (_POSIX_C_SOURCE < 200809L)
#    undef _POSIX_C_SOURCE
#    define _POSIX_C_SOURCE 200809L
#  endif
#  include <time.h>
static uint64_t isurus_bench_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

static volatile uint64_t isurus_bench_sink = 0;

int main(void) {
"#,
    );
    out.push_str(&format!(
        "    const uint64_t warmup = {}ULL;\n    const size_t sample_count = {};\n    const uint64_t target_ns = {}ULL * 1000000ULL;\n",
        warmup_iters,
        samples.max(1),
        min_time_ms.max(1)
    ));

    for (name, c_sym) in bench_fns {
        out.push_str(&format!(
            r#"    {{
        uint64_t i;
        uint64_t iters = 1ULL;
        size_t s;
        for (i = 0ULL; i < warmup; ++i) {{
            {c_sym}();
            isurus_bench_sink += 1ULL;
        }}
        while (iters < 100000000ULL) {{
            uint64_t t0 = isurus_bench_now_ns();
            for (i = 0ULL; i < iters; ++i) {{
                {c_sym}();
                isurus_bench_sink += 1ULL;
            }}
            uint64_t dt = isurus_bench_now_ns() - t0;
            if (dt >= target_ns) {{
                break;
            }}
            if (dt == 0ULL) {{
                iters *= 10ULL;
            }} else {{
                uint64_t next = (iters * target_ns) / dt;
                if (next <= iters) {{
                    next = iters * 2ULL;
                }}
                if (next > iters * 16ULL) {{
                    next = iters * 16ULL;
                }}
                iters = next;
            }}
        }}
        for (s = 0; s < sample_count; ++s) {{
            uint64_t t0 = isurus_bench_now_ns();
            for (i = 0ULL; i < iters; ++i) {{
                {c_sym}();
                isurus_bench_sink += 1ULL;
            }}
            uint64_t elapsed = isurus_bench_now_ns() - t0;
            printf("ISURUS_BENCH_SAMPLE {name} %llu %llu\n",
                   (unsigned long long)iters,
                   (unsigned long long)elapsed);
        }}
        fflush(stdout);
    }}
"#,
            c_sym = c_sym,
            name = name
        ));
    }

    out.push_str("    return (isurus_bench_sink == 0ULL) ? 0 : 0;\n}\n");
    out
}

/// Compiles and executes all matching `bench_*` functions in `module` at `-O2`.
pub fn run_benchmarks(
    module: &Module,
    type_info: &TypeInfo,
    cfg: &BenchConfig,
) -> Result<BaselineReport, String> {
    let mut names = discover_benchmarks(module);
    if let Some(ref flt) = cfg.filter {
        names.retain(|n| n.contains(flt.as_str()));
    }
    if names.is_empty() {
        return Ok(BaselineReport {
            version: 1,
            benchmarks: Vec::new(),
        });
    }

    let mut stripped = module.clone();
    stripped.functions.retain(|f| f.name != "main");

    let bench_pairs: Vec<(String, String)> = names
        .iter()
        .map(|n| (n.clone(), format!("isurus_fn_{}", n)))
        .collect();

    let mut c_src = String::from(
        "#if !defined(_WIN32) && (!defined(_POSIX_C_SOURCE) || (_POSIX_C_SOURCE < 200809L))\n#  undef _POSIX_C_SOURCE\n#  define _POSIX_C_SOURCE 200809L\n#endif\n",
    );
    c_src.push_str(&codegen_c::emit_with_hook(&stripped, type_info, ""));
    c_src.push_str(&generate_c_bench_driver(
        &bench_pairs,
        cfg.warmup_iters,
        cfg.samples,
        cfg.min_time_ms,
    ));

    let pid = std::process::id();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_c = env::temp_dir().join(format!("isurus_bench_{}_{}.c", pid, ts));
    let tmp_bin = cc::exe_path(&env::temp_dir().join(format!("isurus_bench_{}_{}", pid, ts)));

    fs::write(&tmp_c, &c_src).map_err(|e| format!("failed to write bench harness: {}", e))?;

    let compile_res = cc::compile_c(&tmp_c, &tmp_bin, cc::OptLevel::O2);
    let _ = fs::remove_file(&tmp_c);
    if let Err(err) = compile_res {
        let _ = fs::remove_file(&tmp_bin);
        return Err(format!("bench harness C compilation failed:\n{}", err));
    }

    let run = Command::new(&tmp_bin)
        .output()
        .map_err(|e| format!("failed to execute bench harness: {}", e))?;
    let _ = fs::remove_file(&tmp_bin);

    if !run.status.success() {
        let stderr = String::from_utf8_lossy(&run.stderr);
        return Err(format!(
            "bench harness exited with {}: {}",
            run.status,
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&run.stdout);
    let benchmarks = parse_bench_output(&names, &stdout);
    Ok(BaselineReport {
        version: 1,
        benchmarks,
    })
}

/// Parses `ISURUS_BENCH_SAMPLE <name> <iters> <elapsed_ns>` lines emitted by the C driver.
pub fn parse_bench_output(expected_names: &[String], stdout: &str) -> Vec<BenchResult> {
    let mut results: Vec<BenchResult> = Vec::with_capacity(expected_names.len());
    for name in expected_names {
        let mut samples_ns: Vec<f64> = Vec::new();
        let mut last_iters: u64 = 1;
        for line in stdout.lines() {
            let Some(rest) = line.strip_prefix("ISURUS_BENCH_SAMPLE ") else {
                continue;
            };
            let mut parts = rest.split_whitespace();
            let Some(sample_name) = parts.next() else {
                continue;
            };
            if sample_name != name {
                continue;
            }
            let (Some(iters_s), Some(elapsed_s)) = (parts.next(), parts.next()) else {
                continue;
            };
            if let (Ok(iters), Ok(elapsed_ns)) = (iters_s.parse::<u64>(), elapsed_s.parse::<u64>()) {
                if iters > 0 {
                    last_iters = iters;
                    samples_ns.push((elapsed_ns as f64) / (iters as f64));
                }
            }
        }
        let stats = compute_stats_with_iters(&samples_ns, last_iters);
        results.push(BenchResult {
            name: name.clone(),
            stats,
            samples_ns,
        });
    }
    results
}

// --- Minimal zero-crate JSON parser for BaselineReport::from_json ---

#[derive(Debug, Clone)]
enum JsonVal {
    Object(Vec<(String, JsonVal)>),
    Array(Vec<JsonVal>),
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
}

impl JsonVal {
    fn as_f64(&self) -> Option<f64> {
        match self {
            JsonVal::Num(n) => Some(*n),
            _ => None,
        }
    }
}

fn get_str(fields: &[(String, JsonVal)], key: &str) -> Option<String> {
    fields.iter().find(|(k, _)| k == key).and_then(|(_, v)| match v {
        JsonVal::Str(s) => Some(s.clone()),
        _ => None,
    })
}

fn get_num(fields: &[(String, JsonVal)], key: &str) -> Option<f64> {
    fields.iter().find(|(k, _)| k == key).and_then(|(_, v)| v.as_f64())
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let &b = self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "unexpected end of JSON".to_string())?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonVal::Num),
            _ => Err(format!("unexpected JSON byte '{}'", b as char)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid JSON literal".to_string())
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut fields = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(fields));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err("expected ':' in JSON object".to_string());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            fields.push((key, val));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("expected ',' or '}' in JSON object".to_string()),
            }
        }
        Ok(JsonVal::Object(fields))
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
        Ok(JsonVal::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err("expected '\"' to start JSON string".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| "unterminated escape in JSON string".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| "short unicode escape".to_string())?;
                            let hex_s = std::str::from_utf8(hex)
                                .map_err(|_| "invalid unicode escape".to_string())?;
                            let code = u32::from_str_radix(hex_s, 16)
                                .map_err(|_| "invalid unicode hex".to_string())?;
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                            self.pos += 4;
                        }
                        _ => out.push(esc as char),
                    }
                }
                _ => out.push(b as char),
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<f64, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number".to_string())?;
        s.parse::<f64>()
            .map_err(|_| format!("invalid JSON number: {}", s))
    }
}

#[cfg(test)]
mod wave16_bench_tests {
    use super::*;
    use crate::lexer;
    use crate::parser;

    #[test]
    fn discovers_only_zero_arg_bench_functions() {
        let src = r#"mod t

fn bench_alpha() -> i64 {
    return 1
}

fn bench_with_arg(x: i64) -> i64 {
    return x
}

fn test_something() -> bool {
    return true
}

fn bench_beta() -> i64 {
    return 2
}
"#;
        let (tokens, _) = lexer::tokenize_with_comments("t.isr", src).expect("lex");
        let module = parser::parse_module("t.isr", &tokens).expect("parse");
        let found = discover_benchmarks(&module);
        assert_eq!(found, vec!["bench_alpha", "bench_beta"]);
    }

    #[test]
    fn computes_stats_accurately() {
        let samples = vec![10.0, 20.0, 30.0, 40.0, 50.0];
        let s = compute_stats_with_iters(&samples, 100);
        assert_eq!(s.min_ns, 10.0);
        assert_eq!(s.max_ns, 50.0);
        assert!((s.mean_ns - 30.0).abs() < 1e-6);
        assert!((s.median_ns - 30.0).abs() < 1e-6);
        assert!((s.stddev_ns - (250.0_f64).sqrt()).abs() < 1e-6);
        assert!(s.p95_ns >= 45.0 && s.p95_ns <= 50.0);
        assert!(s.p99_ns >= 48.0 && s.p99_ns <= 50.0);
        assert!((s.ops_per_sec - 1_000_000_000.0 / 30.0).abs() < 1.0);
        assert_eq!(s.iters_per_sample, 100);
    }

    #[test]
    fn baseline_json_round_trip_and_comparison() {
        let base = BaselineReport {
            version: 1,
            benchmarks: vec![BenchResult {
                name: "bench_fast".to_string(),
                stats: compute_stats_with_iters(&[100.0, 102.0, 98.0, 100.0], 50),
                samples_ns: vec![100.0, 102.0, 98.0, 100.0],
            }],
        };
        let json = base.to_json();
        let parsed = BaselineReport::from_json(&json).expect("parse baseline json");
        assert_eq!(parsed.benchmarks.len(), 1);
        assert_eq!(parsed.benchmarks[0].name, "bench_fast");
        assert!((parsed.benchmarks[0].stats.mean_ns - 100.0).abs() < 1e-5);

        let cur = BaselineReport {
            version: 1,
            benchmarks: vec![BenchResult {
                name: "bench_fast".to_string(),
                stats: compute_stats_with_iters(&[120.0, 122.0, 118.0, 120.0], 50),
                samples_ns: vec![120.0, 122.0, 118.0, 120.0],
            }],
        };
        let deltas = compare_with_baseline_threshold(&cur, &parsed, 5.0);
        assert_eq!(deltas.len(), 1);
        assert!((deltas[0].pct_change - 20.0).abs() < 1e-4);
        assert!((deltas[0].speedup - (100.0 / 120.0)).abs() < 1e-4);
        assert!(deltas[0].welch_t > 10.0);
        assert!(deltas[0].regressed);
    }

    #[test]
    fn generates_strict_c99_driver_and_parses_output() {
        let pairs = vec![("bench_add".to_string(), "isurus_fn_bench_add".to_string())];
        let c = generate_c_bench_driver(&pairs, 50, 5, 10);
        assert!(c.contains("clock_gettime(CLOCK_MONOTONIC"));
        assert!(c.contains("QueryPerformanceCounter"));
        assert!(c.contains("ISURUS_BENCH_SAMPLE bench_add %llu %llu"));
        assert!(c.contains("isurus_fn_bench_add();"));

        let fake_stdout = "\
ISURUS_BENCH_SAMPLE bench_add 1000 50000
ISURUS_BENCH_SAMPLE bench_add 1000 52000
ISURUS_BENCH_SAMPLE bench_add 1000 48000
";
        let res = parse_bench_output(&["bench_add".to_string()], fake_stdout);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].samples_ns.len(), 3);
        assert!((res[0].stats.mean_ns - 50.0).abs() < 1e-6);
    }
}
