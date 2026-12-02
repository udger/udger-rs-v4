use std::path::PathBuf;

/// Data file path: first CLI argument, else `<temp>/udgercache/udgerdb_v4.dat`.
pub fn data_file() -> PathBuf {
    std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("udgercache").join("udgerdb_v4.dat"))
}

pub fn print(ret: &udger::ParseResult) {
    println!("{}", serde_json::to_string_pretty(ret).expect("serialize"));
}
