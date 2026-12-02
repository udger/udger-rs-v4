//! Parsing a User-Agent string and an IP address.
//! cargo run --example parse_ua_ip -- <udgerdb_v4.dat>

mod common;

fn main() -> Result<(), udger::Error> {
    let mut parser = udger::Parser::new(common::data_file())?;

    // enable/disable LRU cache
    parser.set_cache_enable(false); // default is enabled
    // parser.set_cache_size(4000); // default size is 3000

    parser.set_ua("Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/48.0.2564.97 Safari/537.36");
    common::print(&parser.parse()?);

    parser
        .set_ua("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
        .set_ip("66.249.76.243");
    common::print(&parser.parse()?);

    parser.set_ip("66.249.76.243");
    common::print(&parser.parse()?);
    Ok(())
}
