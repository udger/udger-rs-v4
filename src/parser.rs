//! The parser.

use std::collections::HashMap;
use std::fmt;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use lru::LruCache;
use pcre2::bytes::Regex;
use rusqlite::backup::Backup;
use rusqlite::types::ValueRef;
use rusqlite::{params, params_from_iter, Connection, OpenFlags, Row};

use crate::helper::header::{self, RequestData};
use crate::helper::ip::{self, IpVersion};
use crate::pattern;
use crate::result::{IpAddress, ParseResult, UserAgent};

const DEFAULT_CACHE_SIZE: usize = 3000;

const URL_BOT: &str = "https://udger.com/resources/ua-list/bot-detail?bot=";
const URL_BROWSER: &str = "https://udger.com/resources/ua-list/browser-detail?browser=";
const URL_OS: &str = "https://udger.com/resources/ua-list/os-detail?os=";
const URL_DEVICE: &str = "https://udger.com/resources/ua-list/device-detail?device=";
const URL_BRAND: &str = "https://udger.com/resources/ua-list/devices-brand-detail?brand=";

const SQL_CRAWLER: &str = "SELECT udger_crawler_list.id as botid,name,ver,ver_major,last_seen,respect_robotstxt,family,family_code,family_homepage,family_icon,vendor,vendor_code,vendor_homepage,crawler_classification,crawler_classification_code
    FROM udger_crawler_list
    LEFT JOIN udger_crawler_class ON udger_crawler_class.id=udger_crawler_list.class_id
    WHERE ua_string=?1";

const SQL_CLIENT: &str = "SELECT class_id,client_id,regstring,name,name_code,homepage,icon,icon_big,engine,vendor,vendor_code,vendor_homepage,uptodate_current_version,client_classification,client_classification_code
    FROM udger_client_regex
    JOIN udger_client_list ON udger_client_list.id=udger_client_regex.client_id
    JOIN udger_client_class ON udger_client_class.id=udger_client_list.class_id
    ORDER BY sequence ASC";

const SQL_OS: &str = "SELECT os_id,regstring,family,family_code,name,name_code,homepage,icon,icon_big,vendor,vendor_code,vendor_homepage
    FROM udger_os_regex
    JOIN udger_os_list ON udger_os_list.id=udger_os_regex.os_id
    ORDER BY sequence ASC";

const SQL_CLIENT_OS_RELATION: &str = "SELECT os_id,family,family_code,name,name_code,homepage,icon,icon_big,vendor,vendor_code,vendor_homepage
    FROM udger_client_os_relation
    JOIN udger_os_list ON udger_os_list.id=udger_client_os_relation.os_id
    WHERE client_id=?1";

const SQL_DEVICECLASS: &str = "SELECT deviceclass_id,regstring,name,name_code,icon,icon_big
    FROM udger_deviceclass_regex
    JOIN udger_deviceclass_list ON udger_deviceclass_list.id=udger_deviceclass_regex.deviceclass_id
    ORDER BY sequence ASC";

const SQL_DEVICECLASS_BY_CLIENT_CLASS: &str = "SELECT deviceclass_id,name,name_code,icon,icon_big
    FROM udger_deviceclass_list
    JOIN udger_client_class ON udger_client_class.deviceclass_id=udger_deviceclass_list.id
    WHERE udger_client_class.id=?1";

const SQL_DEVICENAME_REGEX: &str = "SELECT id,regstring FROM udger_devicename_regex WHERE
    ((os_family_code=?1 AND os_code='-all-') OR (os_family_code=?1 AND os_code=?2))
    order by sequence";

const SQL_DEVICENAME_UA: &str = "SELECT marketname,brand_code,brand,brand_url,icon,icon_big
    FROM udger_devicename_list
    JOIN udger_devicename_brand ON udger_devicename_brand.id=udger_devicename_list.brand_id
    WHERE regex_id=?1 and code = ?2 COLLATE NOCASE";

const SQL_CLIENT_CH: &str = "SELECT class_id,client_id,regstring,name,name_code,homepage,icon,icon_big,engine,vendor,vendor_code,vendor_homepage,uptodate_current_version,client_classification,client_classification_code
    FROM udger_client_ch_regex
    JOIN udger_client_list ON udger_client_list.id=udger_client_ch_regex.client_id
    JOIN udger_client_class ON udger_client_class.id=udger_client_list.class_id
    WHERE udger_client_ch_regex.mobile=?1
    ORDER BY sequence ASC";

const SQL_OS_CH: &str = "SELECT os_id,regstring,family,family_code,name,name_code,homepage,icon,icon_big,vendor,vendor_code,vendor_homepage
    FROM udger_os_ch_regex
    JOIN udger_os_list ON udger_os_list.id=udger_os_ch_regex.os_id
    WHERE (udger_os_ch_regex.version = ?1) OR (udger_os_ch_regex.version = '-all-')
    ORDER BY sequence ASC";

const SQL_DEVICENAME_REGEX_FIRST: &str = "SELECT id FROM udger_devicename_regex WHERE
    ((os_family_code=?1 AND os_code='-all-') OR (os_family_code=?1 AND os_code=?2))
    order by sequence
    LIMIT 0,1";

const SQL_DEVICENAME_CH: &str = "SELECT marketname,brand_code,brand,brand_url,icon,icon_big,deviceclass_id
    FROM udger_devicename_list
    JOIN udger_devicename_brand ON udger_devicename_brand.id=udger_devicename_list.brand_id
    WHERE regex_id=?1 and code = ?2";

const SQL_DEVICECLASS_BY_ID: &str = "SELECT name,name_code,icon,icon_big
    FROM udger_deviceclass_list
    WHERE id=?1";

const SQL_DEVICECLASS_CH: &str = "SELECT name,name_code,icon,icon_big
    FROM udger_deviceclass_list
    JOIN udger_deviceclass_ch ON udger_deviceclass_list.id=udger_deviceclass_ch.device_id
    WHERE udger_deviceclass_ch.mobile = ?1";

const SQL_IP: &str = "SELECT udger_crawler_list.id as botid,ip_last_seen,ip_hostname,ip_country,ip_city,ip_country_code,ip_classification,ip_classification_code,
    name,ver,ver_major,last_seen,respect_robotstxt,family,family_code,family_homepage,family_icon,vendor,vendor_code,vendor_homepage,crawler_classification,crawler_classification_code
    FROM udger_ip_list
    JOIN udger_ip_class ON udger_ip_class.id=udger_ip_list.class_id
    LEFT JOIN udger_crawler_list ON udger_crawler_list.id=udger_ip_list.crawler_id
    LEFT JOIN udger_crawler_class ON udger_crawler_class.id=udger_crawler_list.class_id
    WHERE ip=?1 ORDER BY sequence";

const SQL_DATACENTER4: &str = "select name,name_code,homepage
    FROM udger_datacenter_range
    JOIN udger_datacenter_list ON udger_datacenter_range.datacenter_id=udger_datacenter_list.id
    where iplong_from <= ?1 AND iplong_to >= ?1";

const SQL_DATACENTER6: &str = "select name,name_code,homepage
    FROM udger_datacenter_range6
    JOIN udger_datacenter_list ON udger_datacenter_range6.datacenter_id=udger_datacenter_list.id
    where
    iplong_from0 <= ?1 AND iplong_to0 >= ?1 AND
    iplong_from1 <= ?2 AND iplong_to1 >= ?2 AND
    iplong_from2 <= ?3 AND iplong_to2 >= ?3 AND
    iplong_from3 <= ?4 AND iplong_to3 >= ?4 AND
    iplong_from4 <= ?5 AND iplong_to4 >= ?5 AND
    iplong_from5 <= ?6 AND iplong_to5 >= ?6 AND
    iplong_from6 <= ?7 AND iplong_to6 >= ?7 AND
    iplong_from7 <= ?8 AND iplong_to7 >= ?8";

#[derive(Debug)]
pub enum Error {
    /// The data file does not exist.
    DataFileNotFound(PathBuf),
    Sqlite(rusqlite::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::DataFileNotFound(p) => write!(f, "{} does not exist", p.display()),
            Error::Sqlite(e) => write!(f, "sqlite error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Sqlite(e) => Some(e),
            Error::DataFileNotFound(_) => None,
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Sqlite(e)
    }
}

/// Udger local parser.
///
/// Set the inputs (`set_ua`, `set_ip`, `set_headers`, `set_sec_ch_*`), then call
/// [`Parser::parse`]. Inputs are cleared after each `parse`.
pub struct Parser {
    db: Connection,
    ip: String,
    data: RequestData,
    cache_enable: bool,
    cache_size: usize,
    cache_ua: LruCache<String, UserAgent>,
    cache_ch: LruCache<RequestData, UserAgent>,
    /// Compiled regexes from the data file (`None` = invalid pattern).
    regexes: HashMap<String, Option<Regex>>,
}

/// Whether an input/result value counts as set: "" and "0" do not.
fn truthy(s: &str) -> bool {
    !s.is_empty() && s != "0"
}

/// Trims spaces, tabs, line breaks, NUL and vertical tab from both ends.
fn trim_ws(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\0' | '\x0B'))
}

/// Column value as text (NULL / missing -> "").
fn col(r: &Row<'_>, name: &str) -> String {
    match r.get_ref(name) {
        Ok(ValueRef::Integer(i)) => i.to_string(),
        Ok(ValueRef::Real(f)) => f.to_string(),
        Ok(ValueRef::Text(t)) | Ok(ValueRef::Blob(t)) => String::from_utf8_lossy(t).into_owned(),
        Ok(ValueRef::Null) | Err(_) => String::new(),
    }
}

/// Column value as an integer (text is parsed, anything else -> 0).
fn col_i64(r: &Row<'_>, name: &str) -> i64 {
    match r.get_ref(name) {
        Ok(ValueRef::Integer(i)) => i,
        Ok(ValueRef::Real(f)) => f as i64,
        Ok(ValueRef::Text(t)) => std::str::from_utf8(t)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0),
        _ => 0,
    }
}

/// Outcome of matching a pattern from the data file.
enum Preg {
    /// Pattern failed to compile; the tracked group 1 is left unchanged.
    Invalid,
    /// No match (or match error); the tracked group 1 is cleared.
    NoMatch,
    /// Match; carries capture group 1 if present.
    Match(Option<String>),
}

impl Preg {
    /// Updates the tracked group 1 of the last match attempt.
    fn track(&self, last: &mut Option<String>) {
        match self {
            Preg::Invalid => {}
            Preg::NoMatch => *last = None,
            Preg::Match(g1) => *last = g1.clone(),
        }
    }
}

fn match_pattern(cache: &mut HashMap<String, Option<Regex>>, pat: &str, subject: &[u8]) -> Preg {
    let compiled = cache
        .entry(pat.to_owned())
        .or_insert_with(|| pattern::compile(pat));
    match compiled {
        None => Preg::Invalid,
        Some(re) => match pattern::match_group1(re, subject) {
            Some(g1) => Preg::Match(g1),
            None => Preg::NoMatch,
        },
    }
}

fn fill_client(out: &mut UserAgent, r: &Row<'_>) {
    let name = col(r, "name");
    out.ua_class = col(r, "client_classification");
    out.ua_class_code = col(r, "client_classification_code");
    out.ua_uptodate_current_version = col(r, "uptodate_current_version");
    out.ua_family_code = col(r, "name_code");
    out.ua_family_homepage = col(r, "homepage");
    out.ua_family_vendor = col(r, "vendor");
    out.ua_family_vendor_code = col(r, "vendor_code");
    out.ua_family_vendor_homepage = col(r, "vendor_homepage");
    out.ua_family_icon = col(r, "icon");
    out.ua_family_icon_big = col(r, "icon_big");
    out.ua_family_info_url = format!("{URL_BROWSER}{name}");
    out.ua_engine = col(r, "engine");
    out.ua_family = name;
}

fn fill_os(out: &mut UserAgent, r: &Row<'_>) {
    let name = col(r, "name");
    out.os_code = col(r, "name_code");
    out.os_homepage = col(r, "homepage");
    out.os_icon = col(r, "icon");
    out.os_icon_big = col(r, "icon_big");
    out.os_info_url = format!("{URL_OS}{name}");
    out.os_family = col(r, "family");
    out.os_family_code = col(r, "family_code");
    out.os_family_vendor = col(r, "vendor");
    out.os_family_vendor_code = col(r, "vendor_code");
    out.os_family_vendor_homepage = col(r, "vendor_homepage");
    out.os = name;
}

/// Device class from a row; `None` sets all fields empty (the URL keeps its prefix).
fn fill_device_class(out: &mut UserAgent, r: Option<&Row<'_>>) {
    let get = |n: &str| r.map(|r| col(r, n)).unwrap_or_default();
    let name = get("name");
    out.device_class_code = get("name_code");
    out.device_class_icon = get("icon");
    out.device_class_icon_big = get("icon_big");
    out.device_class_info_url = format!("{URL_DEVICE}{name}");
    out.device_class = name;
}

fn fill_brand(out: &mut UserAgent, r: &Row<'_>) {
    let brand_code = col(r, "brand_code");
    out.device_marketname = col(r, "marketname");
    out.device_brand = col(r, "brand");
    out.device_brand_homepage = col(r, "brand_url");
    out.device_brand_icon = col(r, "icon");
    out.device_brand_icon_big = col(r, "icon_big");
    out.device_brand_info_url = format!("{URL_BRAND}{brand_code}");
    out.device_brand_code = brand_code;
}

impl Parser {
    /// Opens the data file (`udgerdb_v4.dat`) read-only.
    pub fn new<P: AsRef<Path>>(data_file: P) -> Result<Self, Error> {
        Self::open(data_file.as_ref(), false)
    }

    /// Loads the whole data file into memory and parses from there (faster,
    /// needs about the size of the data file in RAM). Each parser gets its own
    /// in-memory copy; the file is not used after loading.
    pub fn new_in_memory<P: AsRef<Path>>(data_file: P) -> Result<Self, Error> {
        Self::open(data_file.as_ref(), true)
    }

    fn open(path: &Path, in_memory: bool) -> Result<Self, Error> {
        if !path.exists() {
            return Err(Error::DataFileNotFound(path.to_path_buf()));
        }
        let file = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let db = if in_memory {
            let mut mem = Connection::open_in_memory()?;
            // Copy all pages in one step.
            Backup::new(&file, &mut mem)?.run_to_completion(i32::MAX, Duration::ZERO, None)?;
            mem.pragma_update(None, "query_only", true)?;
            mem
        } else {
            file
        };
        let cap = NonZeroUsize::new(DEFAULT_CACHE_SIZE).expect("non-zero");
        Ok(Self {
            db,
            ip: String::new(),
            data: RequestData::default(),
            cache_enable: true,
            cache_size: DEFAULT_CACHE_SIZE,
            cache_ua: LruCache::new(cap),
            cache_ch: LruCache::new(cap),
            regexes: HashMap::new(),
        })
    }

    pub fn set_ua(&mut self, ua: impl Into<String>) -> &mut Self {
        self.data.ua = ua.into();
        self
    }

    pub fn set_ip(&mut self, ip: impl Into<String>) -> &mut Self {
        self.ip = ip.into();
        self
    }

    /// Reads User-Agent and Sec-CH-UA* values from a raw HTTP header block.
    pub fn set_headers(&mut self, headers: &str) -> &mut Self {
        header::parse_headers(headers, &mut self.data);
        self
    }

    pub fn set_sec_ch_ua(&mut self, s: impl Into<String>) -> &mut Self {
        self.data.sec_ch_ua = s.into();
        self
    }

    pub fn set_sec_ch_ua_full_version_list(&mut self, s: impl Into<String>) -> &mut Self {
        self.data.sec_ch_ua_full_version_list = s.into();
        self
    }

    pub fn set_sec_ch_ua_mobile(&mut self, s: impl Into<String>) -> &mut Self {
        self.data.sec_ch_ua_mobile = s.into();
        self
    }

    pub fn set_sec_ch_ua_full_version(&mut self, s: impl Into<String>) -> &mut Self {
        self.data.sec_ch_ua_full_version = s.into();
        self
    }

    pub fn set_sec_ch_ua_platform(&mut self, s: impl Into<String>) -> &mut Self {
        self.data.sec_ch_ua_platform = s.into();
        self
    }

    pub fn set_sec_ch_ua_platform_version(&mut self, s: impl Into<String>) -> &mut Self {
        self.data.sec_ch_ua_platform_version = s.into();
        self
    }

    pub fn set_sec_ch_ua_model(&mut self, s: impl Into<String>) -> &mut Self {
        self.data.sec_ch_ua_model = s.into();
        self
    }

    /// Enables/disables the LRU cache (enabled by default).
    pub fn set_cache_enable(&mut self, enable: bool) -> &mut Self {
        self.cache_enable = enable;
        self
    }

    /// Sets the LRU cache size (default 3000; 0 stores nothing).
    pub fn set_cache_size(&mut self, size: usize) -> &mut Self {
        self.cache_size = size;
        let cap = NonZeroUsize::new(size.max(1)).expect("non-zero");
        self.cache_ua.resize(cap);
        self.cache_ch.resize(cap);
        if size == 0 {
            self.clear_cache();
        }
        self
    }

    pub fn clear_cache(&mut self) -> &mut Self {
        self.cache_ua.clear();
        self.cache_ch.clear();
        self
    }

    /// Parses the inputs set since the last call, then clears them.
    pub fn parse(&mut self) -> Result<ParseResult, Error> {
        let data = std::mem::take(&mut self.data);
        let ip = std::mem::take(&mut self.ip);
        let use_cache = self.cache_enable && self.cache_size > 0;
        let mut ret = ParseResult::default();

        if truthy(&data.ua) {
            let cached = if use_cache {
                self.cache_ua.get(&data.ua).cloned()
            } else {
                None
            };
            match cached {
                Some(ua) => ret.user_agent = ua,
                None => {
                    let is_crawler = self.parse_ua(&data.ua, &mut ret.user_agent)?;
                    // Crawlers are not cached.
                    if use_cache && !is_crawler {
                        self.cache_ua.put(data.ua.clone(), ret.user_agent.clone());
                    }
                }
            }
        }

        if ret.user_agent.ua_class_code != "crawler" {
            let cached = if use_cache {
                self.cache_ch.get(&data).cloned()
            } else {
                None
            };
            match cached {
                Some(ua) => ret.user_agent = ua,
                None => {
                    self.parse_client_hints(&data, &mut ret.user_agent)?;
                    if use_cache {
                        self.cache_ch.put(data, ret.user_agent.clone());
                    }
                }
            }
        }

        self.parse_ip(&ip, &mut ret.ip_address)?;
        Ok(ret)
    }

    /// User-Agent string detection. Returns `true` for a crawler.
    fn parse_ua(&mut self, ua: &str, out: &mut UserAgent) -> Result<bool, Error> {
        let subject = ua.as_bytes();
        let mut client_id: i64 = 0;
        let mut client_class_id: i64 = -1;
        let mut os_id: i64 = 0;
        let mut deviceclass_id: i64 = 0;
        // Capture group 1 of the last match attempt, shared by all loops below.
        // The marketname loop reads it even when its own pattern failed to
        // compile (then it still holds the previous attempt's value).
        let mut last_g1: Option<String> = None;
        out.ua_string = ua.to_owned();
        out.ua_class = "Unrecognized".into();
        out.ua_class_code = "unrecognized".into();

        // crawler
        {
            let mut stmt = self.db.prepare_cached(SQL_CRAWLER)?;
            let mut rows = stmt.query([ua])?;
            if let Some(r) = rows.next()? {
                let family = col(r, "family");
                out.ua_class = "Crawler".into();
                out.ua_class_code = "crawler".into();
                out.ua = col(r, "name");
                out.ua_version = col(r, "ver");
                out.ua_version_major = col(r, "ver_major");
                out.ua_family_code = col(r, "family_code");
                out.ua_family_homepage = col(r, "family_homepage");
                out.ua_family_vendor = col(r, "vendor");
                out.ua_family_vendor_code = col(r, "vendor_code");
                out.ua_family_vendor_homepage = col(r, "vendor_homepage");
                out.ua_family_icon = col(r, "family_icon");
                out.ua_family_info_url = format!("{URL_BOT}{family}#id{}", col(r, "botid"));
                out.ua_family = family;
                out.crawler_last_seen = col(r, "last_seen");
                out.crawler_category = col(r, "crawler_classification");
                out.crawler_category_code = col(r, "crawler_classification_code");
                out.crawler_respect_robotstxt = col(r, "respect_robotstxt");
                return Ok(true);
            }
        }

        // client
        {
            let mut stmt = self.db.prepare_cached(SQL_CLIENT)?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let p = match_pattern(&mut self.regexes, &col(r, "regstring"), subject);
                p.track(&mut last_g1);
                let Preg::Match(g1) = p else {
                    continue;
                };
                client_id = col_i64(r, "client_id");
                client_class_id = col_i64(r, "class_id");
                fill_client(out, r);
                match g1 {
                    Some(ver) => {
                        out.ua = format!("{} {}", out.ua_family, ver);
                        out.ua_version_major = ver.split('.').next().unwrap_or("").to_owned();
                        out.ua_version = ver;
                    }
                    None => {
                        out.ua = out.ua_family.clone();
                        out.ua_version.clear();
                        out.ua_version_major.clear();
                    }
                }
                break;
            }
        }

        // os
        {
            let mut stmt = self.db.prepare_cached(SQL_OS)?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let p = match_pattern(&mut self.regexes, &col(r, "regstring"), subject);
                p.track(&mut last_g1);
                if let Preg::Match(_) = p {
                    os_id = col_i64(r, "os_id");
                    fill_os(out, r);
                    break;
                }
            }
        }

        // client_os_relation
        if os_id == 0 && client_id != 0 {
            let mut stmt = self.db.prepare_cached(SQL_CLIENT_OS_RELATION)?;
            let mut rows = stmt.query([client_id])?;
            if let Some(r) = rows.next()? {
                fill_os(out, r);
            }
        }

        // device
        {
            let mut stmt = self.db.prepare_cached(SQL_DEVICECLASS)?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let p = match_pattern(&mut self.regexes, &col(r, "regstring"), subject);
                p.track(&mut last_g1);
                if let Preg::Match(_) = p {
                    deviceclass_id = col_i64(r, "deviceclass_id");
                    fill_device_class(out, Some(r));
                    break;
                }
            }
        }
        if deviceclass_id == 0 && client_class_id != -1 {
            let mut stmt = self.db.prepare_cached(SQL_DEVICECLASS_BY_CLIENT_CLASS)?;
            let mut rows = stmt.query([client_class_id])?;
            if let Some(r) = rows.next()? {
                fill_device_class(out, Some(r));
            }
        }

        // device marketname
        if truthy(&out.os_family_code) {
            let family_code = out.os_family_code.clone();
            let os_code = out.os_code.clone();
            let mut stmt = self.db.prepare_cached(SQL_DEVICENAME_REGEX)?;
            let mut rows = stmt.query([&family_code, &os_code])?;
            while let Some(r) = rows.next()? {
                match_pattern(&mut self.regexes, &col(r, "regstring"), subject).track(&mut last_g1);
                let Some(code) = last_g1.clone() else {
                    continue;
                };
                let mut stmt_c = self.db.prepare_cached(SQL_DEVICENAME_UA)?;
                let mut rows_c = stmt_c.query(params![col_i64(r, "id"), trim_ws(&code)])?;
                if let Some(rc) = rows_c.next()? {
                    fill_brand(out, rc);
                    break;
                }
            }
        }

        Ok(false)
    }

    /// User-Agent Client Hints detection (runs for everything except UA crawlers).
    fn parse_client_hints(&mut self, d: &RequestData, out: &mut UserAgent) -> Result<(), Error> {
        out.sec_ch_ua = d.sec_ch_ua.clone();
        out.sec_ch_ua_full_version_list = d.sec_ch_ua_full_version_list.clone();
        out.sec_ch_ua_mobile = d.sec_ch_ua_mobile.clone();
        out.sec_ch_ua_full_version = d.sec_ch_ua_full_version.clone();
        out.sec_ch_ua_platform = d.sec_ch_ua_platform.clone();
        out.sec_ch_ua_platform_version = d.sec_ch_ua_platform_version.clone();
        out.sec_ch_ua_model = d.sec_ch_ua_model.clone();

        // Bound as the strings '0' / '1'.
        let mobile = if !truthy(&d.sec_ch_ua_mobile) || d.sec_ch_ua_mobile == "?0" {
            "0"
        } else {
            "1"
        };

        // client
        let has_fvl = truthy(&d.sec_ch_ua_full_version_list);
        if has_fvl || truthy(&d.sec_ch_ua) {
            let search = if has_fvl {
                &d.sec_ch_ua_full_version_list
            } else {
                &d.sec_ch_ua
            };
            let mut stmt = self.db.prepare_cached(SQL_CLIENT_CH)?;
            let mut rows = stmt.query([mobile])?;
            while let Some(r) = rows.next()? {
                let Preg::Match(g1) =
                    match_pattern(&mut self.regexes, &col(r, "regstring"), search.as_bytes())
                else {
                    continue;
                };
                let g1 = g1.unwrap_or_default();
                let (ver, ver_major) = if has_fvl {
                    (g1.clone(), g1.split('.').next().unwrap_or("").to_owned())
                } else if truthy(&d.sec_ch_ua_full_version) {
                    (d.sec_ch_ua_full_version.trim_matches('"').to_owned(), g1.clone())
                } else {
                    (g1.clone(), g1.clone())
                };
                fill_client(out, r);
                out.ua = format!("{} {}", out.ua_family, g1);
                out.ua_version = ver;
                out.ua_version_major = ver_major;
                break;
            }
        }

        // os
        {
            let mut stmt = self.db.prepare_cached(SQL_OS_CH)?;
            let mut rows = stmt.query([d.sec_ch_ua_platform_version.trim_matches('"')])?;
            while let Some(r) = rows.next()? {
                let pattern = col(r, "regstring");
                if let Preg::Match(_) =
                    match_pattern(&mut self.regexes, &pattern, d.sec_ch_ua_platform.as_bytes())
                {
                    fill_os(out, r);
                    break;
                }
            }
        }

        // device (from model)
        if truthy(&d.sec_ch_ua_model) && truthy(&out.os_family_code) {
            let regex_id = {
                let mut stmt = self.db.prepare_cached(SQL_DEVICENAME_REGEX_FIRST)?;
                let mut rows = stmt.query([&out.os_family_code, &out.os_code])?;
                rows.next()?.map(|r| col(r, "id"))
            };
            if let Some(regex_id) = regex_id {
                let mut stmt = self.db.prepare_cached(SQL_DEVICENAME_CH)?;
                let mut rows =
                    stmt.query([regex_id.as_str(), d.sec_ch_ua_model.trim_matches('"')])?;
                if let Some(rc) = rows.next()? {
                    fill_brand(out, rc);
                    let deviceclass_id = col(rc, "deviceclass_id");
                    let mut stmt_d = self.db.prepare_cached(SQL_DEVICECLASS_BY_ID)?;
                    let mut rows_d = stmt_d.query([deviceclass_id])?;
                    fill_device_class(out, rows_d.next()?);
                }
            }
        }

        // device class fallback by the mobile flag
        if !truthy(&out.device_class) && !out.ua_class_code.is_empty() {
            let mut stmt = self.db.prepare_cached(SQL_DEVICECLASS_CH)?;
            let mut rows = stmt.query([mobile])?;
            fill_device_class(out, rows.next()?);
        }

        Ok(())
    }

    /// IP address classification and datacenter lookup.
    fn parse_ip(&mut self, ip: &str, out: &mut IpAddress) -> Result<(), Error> {
        if !truthy(ip) {
            return Ok(());
        }
        out.ip = ip.to_owned();
        let Some(ver) = ip::ip_version(ip) else {
            return Ok(());
        };
        let lookup = match ver {
            IpVersion::V6 => ip::normalize_ipv6(ip).unwrap_or_else(|| ip.to_owned()),
            IpVersion::V4 => ip.to_owned(),
        };
        out.ip_ver = (ver as u8).to_string();

        {
            let mut stmt = self.db.prepare_cached(SQL_IP)?;
            let mut rows = stmt.query([&lookup])?;
            if let Some(r) = rows.next()? {
                out.ip_classification = col(r, "ip_classification");
                out.ip_classification_code = col(r, "ip_classification_code");
                out.ip_last_seen = col(r, "ip_last_seen");
                out.ip_hostname = col(r, "ip_hostname");
                out.ip_country = col(r, "ip_country");
                out.ip_country_code = col(r, "ip_country_code");
                out.ip_city = col(r, "ip_city");

                out.crawler_name = col(r, "name");
                out.crawler_ver = col(r, "ver");
                out.crawler_ver_major = col(r, "ver_major");
                out.crawler_family = col(r, "family");
                out.crawler_family_code = col(r, "family_code");
                out.crawler_family_homepage = col(r, "family_homepage");
                out.crawler_family_vendor = col(r, "vendor");
                out.crawler_family_vendor_code = col(r, "vendor_code");
                out.crawler_family_vendor_homepage = col(r, "vendor_homepage");
                out.crawler_family_icon = col(r, "family_icon");
                if out.ip_classification_code == "crawler" {
                    out.crawler_family_info_url =
                        format!("{URL_BOT}{}#id{}", out.crawler_family, col(r, "botid"));
                }
                out.crawler_last_seen = col(r, "last_seen");
                out.crawler_category = col(r, "crawler_classification");
                out.crawler_category_code = col(r, "crawler_classification_code");
                out.crawler_respect_robotstxt = col(r, "respect_robotstxt");
            } else {
                out.ip_classification = "Unrecognized".into();
                out.ip_classification_code = "unrecognized".into();
            }
        }

        let mut stmt;
        let mut rows = match ver {
            IpVersion::V4 => {
                let long = i64::from(ip::ip_long(ip).unwrap_or(0));
                stmt = self.db.prepare_cached(SQL_DATACENTER4)?;
                stmt.query([long])?
            }
            IpVersion::V6 => {
                let seg = ip::ip6_array(ip).unwrap_or_default();
                stmt = self.db.prepare_cached(SQL_DATACENTER6)?;
                stmt.query(params_from_iter(seg.iter().map(|&s| i64::from(s))))?
            }
        };
        if let Some(r) = rows.next()? {
            out.datacenter_name = col(r, "name");
            out.datacenter_name_code = col(r, "name_code");
            out.datacenter_homepage = col(r, "homepage");
        }
        Ok(())
    }
}
