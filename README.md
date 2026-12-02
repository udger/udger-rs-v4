# Udger client for Rust (data ver. 4)

Local parser is very fast and accurate useragent string detection solution. Enables developers to locally install and integrate a highly-scalable product.
We provide the detection of the devices (personal computer, tablet, Smart TV, Game console etc.), operating system, client SW type (browser, e-mail client etc.)
and devices market name (example: Sony Xperia Tablet S, Nokia Lumia 820 etc.).
It also provides information about IP addresses (Public proxies, VPN services, Tor exit nodes, Fake crawlers, Web scrapers, Datacenter name .. etc.)

- Processes Google User-Agent Client Hints
- Up to date data provided by https://udger.com/

### Requirements
- Rust (stable) and a C compiler (SQLite and PCRE2 are compiled from source and linked statically;
  on Windows use the MSVC toolchain with Visual Studio Build Tools)
- datafile v4 (`udgerdb_v4.dat` or `udgerdb_v4-noip.dat`) from https://data.udger.com/

### Features
- Fast
- LRU cache
- In memory database option
- Released under the MIT license

### Install

```toml
[dependencies]
udger-rs-v4 = { git = "https://github.com/udger/udger-rs-v4", tag = "v4.0.0" }
```

Releases: https://github.com/udger/udger-rs-v4/releases

### Changelog

#### v4.0.0
- First release of the Udger client for Rust (data ver. 4)
- User-Agent parsing: client, operating system, device class, device market name, crawlers
- Google User-Agent Client Hints (`Sec-CH-UA*`), set one by one or from raw HTTP headers
- IP address parsing: classification, crawlers, datacenter (IPv4 and IPv6)
- LRU cache (default size 3000, can be disabled)
- In memory database option (`Parser::new_in_memory`)
- Supports `udgerdb_v4-noip.dat` (no IP address information, smaller memory footprint)

### Usage

```rust
fn main() -> Result<(), udger::Error> {
    let mut parser = udger::Parser::new("udgerdb_v4.dat")?;

    // enable/disable LRU cache
    parser.set_cache_enable(false); // default is enabled
    // parser.set_cache_size(4000); // default size is 3000

    parser
        .set_sec_ch_ua(r#""Chromium";v="104", " Not A;Brand";v="99", "Google Chrome";v="104""#)
        .set_ua("Mozilla/5.0 (Linux; Android 11; CPH2001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/104.0.0.0 Mobile Safari/537.36")
        .set_sec_ch_ua_mobile("?1")
        .set_sec_ch_ua_full_version(r#""104.0.5112.97""#)
        .set_sec_ch_ua_platform(r#""Android""#)
        .set_sec_ch_ua_platform_version(r#""11.0.0""#)
        .set_sec_ch_ua_model(r#""CPH2001""#)
        .set_ip("66.249.76.243");

    let ret = parser.parse()?;
    println!("{:#?}", ret);
    Ok(())
}
```

`parse()` returns `ParseResult` with `user_agent` and `ip_address` (all values are `String`,
empty when unknown). Inputs are cleared after each `parse()`.

Inputs: `set_ua`, `set_ip`, `set_headers` (raw HTTP header block), `set_sec_ch_ua`,
`set_sec_ch_ua_full_version_list`, `set_sec_ch_ua_mobile`, `set_sec_ch_ua_full_version`,
`set_sec_ch_ua_platform`, `set_sec_ch_ua_platform_version`, `set_sec_ch_ua_model`.

### Data file without IP addresses

If you do not need IP address information, you can use the `udgerdb_v4-noip.dat` data file
(no IP address information) to save memory. It is about 22 MB instead of about 190 MB, which
matters especially with the in memory option. It is used the same way:

```rust
let mut parser = udger::Parser::new_in_memory("udgerdb_v4-noip.dat")?;
```

User-Agent and Client Hints results are the same as with the full data file. IP addresses
are not recognized: `ip_address` contains only `ip`, `ip_ver` and `ip_classification`
`Unrecognized`.

### In Memory feature

The parser can load the whole Udger SQLite database from the file into main memory and run
all queries against it. Use `Parser::new_in_memory` instead of `Parser::new`:

```rust
let mut parser = udger::Parser::new_in_memory("udgerdb_v4.dat")?;
```

Loading takes a moment (about 0.5 s for a 190 MB data file) and needs about as much RAM as
the data file size. Each parser instance has its own in-memory copy, so with several parsers
(e.g. one per thread) the memory is needed for each of them. The data file is not used
after loading, so it can be replaced by an update while the parser is running.

### Examples

```
cargo run --release --example parse_ua_ip -- /path/to/udgerdb_v4.dat
cargo run --release --example parse_sec_ch -- /path/to/udgerdb_v4.dat
cargo run --release --example parse_headers -- /path/to/udgerdb_v4.dat
```

### Automatic updates download
- for autoupdate data use Udger data updater (https://udger.com/support/documentation/?doc=62)

### Author
- The Udger.com Team (info@udger.com)

### License
MIT, see [LICENSE](LICENSE).
