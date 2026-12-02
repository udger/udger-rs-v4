//! HTTP header helper.

/// Input data for parsing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RequestData {
    pub ua: String,
    pub sec_ch_ua: String,
    pub sec_ch_ua_full_version_list: String,
    pub sec_ch_ua_mobile: String,
    pub sec_ch_ua_full_version: String,
    pub sec_ch_ua_platform: String,
    pub sec_ch_ua_platform_version: String,
    pub sec_ch_ua_model: String,
}

/// Splits on `\r\n`, `\n` or `\r`.
fn split_lines(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\r' => {
                out.push(&s[start..i]);
                if i + 1 < b.len() && b[i + 1] == b'\n' {
                    i += 1;
                }
                start = i + 1;
            }
            b'\n' => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(&s[start..]);
    out
}

/// Reads the User-Agent and Sec-CH-UA* headers from a raw header block into `data`.
/// Headers not present keep their previous value.
pub fn parse_headers(headers: &str, data: &mut RequestData) {
    for line in split_lines(headers) {
        let mut parts = line.split(": ");
        let name = parts.next().unwrap_or("");
        // The value is only the part up to the next ": " (if any).
        let value = parts.next().unwrap_or("").to_string();

        match name.to_ascii_lowercase().as_str() {
            "sec-ch-ua" => data.sec_ch_ua = value,
            "sec-ch-ua-full-version-list" => data.sec_ch_ua_full_version_list = value,
            "sec-ch-ua-mobile" => data.sec_ch_ua_mobile = value,
            "sec-ch-ua-full-version" => data.sec_ch_ua_full_version = value,
            "sec-ch-ua-platform" => data.sec_ch_ua_platform = value,
            "sec-ch-ua-platform-version" => data.sec_ch_ua_platform_version = value,
            "sec-ch-ua-model" => data.sec_ch_ua_model = value,
            "user-agent" => data.ua = line.replace(&format!("{name}: "), ""),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_headers() {
        let h = "Host: udger.com\r\nSec-Ch-Ua: \"Chromium\";v=\"104\"\nsec-ch-ua-mobile: ?0\rSec-Ch-Ua-Platform: \"Windows\"\r\nUser-Agent: Mozilla/5.0 (X: y)\r\nAccept: */*";
        let mut d = RequestData {
            sec_ch_ua_model: "keep".into(),
            ..Default::default()
        };
        parse_headers(h, &mut d);
        assert_eq!(d.sec_ch_ua, "\"Chromium\";v=\"104\"");
        assert_eq!(d.sec_ch_ua_mobile, "?0");
        assert_eq!(d.sec_ch_ua_platform, "\"Windows\"");
        assert_eq!(d.ua, "Mozilla/5.0 (X: y)");
        assert_eq!(d.sec_ch_ua_model, "keep");
    }

    #[test]
    fn split() {
        assert_eq!(split_lines("a\r\nb\rc\nd"), vec!["a", "b", "c", "d"]);
        assert_eq!(split_lines("a\n\nb"), vec!["a", "", "b"]);
    }
}
