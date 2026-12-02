//! Udger RS v4 - Udger local parser for data file v4.
//!
//! Detects client (browser, crawler, ...), operating system, device class and
//! device market name from a User-Agent string and/or User-Agent Client Hints,
//! and classifies IP addresses, using the local `udgerdb_v4.dat` SQLite file.
//!
//! ```no_run
//! let mut parser = udger::Parser::new("udgerdb_v4.dat")?;
//! parser
//!     .set_ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/104.0.0.0 Safari/537.36")
//!     .set_ip("66.249.76.243");
//! let ret = parser.parse()?;
//! println!("{} / {}", ret.user_agent.ua, ret.ip_address.ip_classification);
//! # Ok::<(), udger::Error>(())
//! ```

pub mod helper;
mod parser;
mod pattern;
mod result;

pub use parser::{Error, Parser};
pub use result::{IpAddress, ParseResult, UserAgent};
