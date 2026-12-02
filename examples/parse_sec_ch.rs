//! Parsing User-Agent Client Hints (Sec-CH-UA*).
//! cargo run --example parse_sec_ch -- <udgerdb_v4.dat>

mod common;

fn main() -> Result<(), udger::Error> {
    let mut parser = udger::Parser::new(common::data_file())?;
    parser.set_cache_enable(false);

    parser
        .set_sec_ch_ua_full_version_list(r#""Chromium";v="104.0.5112.102", " Not A;Brand";v="99.0.0.0", "Google Chrome";v="104.0.5112.102""#)
        .set_sec_ch_ua_mobile("?0")
        .set_sec_ch_ua_platform(r#""Windows""#)
        .set_sec_ch_ua_platform_version(r#""14.0.0""#);
    common::print(&parser.parse()?);

    parser
        .set_sec_ch_ua(r#"" Not;A Brand";v="99", "Google Chrome";v="97", "Chromium";v="97""#)
        .set_sec_ch_ua_mobile("?0")
        .set_sec_ch_ua_full_version(r#""97.0.4692.71""#);
    common::print(&parser.parse()?);

    parser
        .set_sec_ch_ua(r#""Chromium";v="104", " Not A;Brand";v="99", "Google Chrome";v="104""#)
        .set_ua("Mozilla/5.0 (Linux; Android 11; CPH2001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/104.0.0.0 Mobile Safari/537.36")
        .set_sec_ch_ua_mobile("?1")
        .set_sec_ch_ua_full_version(r#""104.0.5112.97""#)
        .set_sec_ch_ua_platform(r#""Android""#)
        .set_sec_ch_ua_platform_version(r#""11.0.0""#)
        .set_sec_ch_ua_model(r#""CPH2001""#);
    common::print(&parser.parse()?);
    Ok(())
}
