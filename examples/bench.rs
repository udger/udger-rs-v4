//! Speed test: parses every line of a text file (one User-Agent or IP per line).
//!
//! cargo run --release --example bench -- <udgerdb_v4.dat> <ua|ip> <input.txt> <cache:0|1> [results.jsonl] [--memory]
//!
//! `--memory` loads the data file into memory (`Parser::new_in_memory`).

use std::io::Write;
use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let all: Vec<String> = std::env::args().collect();
    let in_memory = all.iter().any(|a| a == "--memory");
    let args: Vec<&String> = all.iter().filter(|a| *a != "--memory").collect();
    if args.len() < 5 || !matches!(args[2].as_str(), "ua" | "ip") {
        eprintln!("usage: bench <udgerdb_v4.dat> <ua|ip> <input.txt> <cache:0|1> [results.jsonl] [--memory]");
        std::process::exit(2);
    }
    let mode = args[2].as_str();
    let text = std::fs::read_to_string(args[3])?;
    let items: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();

    let t0 = Instant::now();
    let mut parser = if in_memory {
        udger::Parser::new_in_memory(args[1])?
    } else {
        udger::Parser::new(args[1])?
    };
    parser.set_cache_enable(args[4] == "1");
    let init = t0.elapsed();

    let mut results = Vec::with_capacity(items.len());
    let t1 = Instant::now();
    for item in &items {
        if mode == "ua" {
            parser.set_ua(*item);
        } else {
            parser.set_ip(*item);
        }
        results.push(parser.parse()?);
    }
    let total = t1.elapsed();

    let secs = total.as_secs_f64();
    println!(
        "rust {mode} cache={} memory={} n={} init={:.3}s parse={:.3}s avg={:.3}ms rate={:.0}/s",
        args[4],
        u8::from(in_memory),
        items.len(),
        init.as_secs_f64(),
        secs,
        secs * 1000.0 / items.len() as f64,
        items.len() as f64 / secs
    );

    if let Some(path) = args.get(5) {
        let mut out = std::io::BufWriter::new(std::fs::File::create(path)?);
        for r in &results {
            writeln!(out, "{}", serde_json::to_string(r)?)?;
        }
    }
    Ok(())
}
