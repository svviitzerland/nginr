//! The country of a client, from a database in the MMDB format.
//!
//! ```text
//! {
//!     geoip                       # DB-IP Lite, downloaded and renewed by itself
//!     geoip /srv/country.mmdb     # or a file, read again when it changes
//!     geoip https://host/x.mmdb   # or a URL, fetched once a day
//! }
//! example.com {
//!     deny country RU CN
//! }
//! ```

use crate::config::parser::Node;
use crate::util::{Cidr, IpSet};
use arc_swap::ArcSwapOption;
use bytes::Bytes;
use http::{Method, StatusCode};
use maxminddb::{Reader, path};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime};

type Db = Reader<Bytes>;

const DAY: Duration = Duration::from_secs(86400);
/// How often a file is looked at for changes.
const LOOK: Duration = Duration::from_secs(60);
const DOWNLOAD: Duration = Duration::from_secs(120);
/// The largest database that is unpacked. One with cities has about 130 MB.
const MAX: u64 = 512 << 20;

/// ISO 3166-1, and XK as the databases use it for Kosovo.
const COUNTRIES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW";

/// Where a client is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Country([u8; 2]),
    /// A public address that the database does not know.
    Unknown,
    /// A private address, or there is no database (yet). No rule about countries applies.
    Nowhere,
}

/// What `country` takes: codes such as `ID`, and `unknown`.
#[derive(Clone, Debug, Default)]
pub struct Countries {
    codes: Vec<[u8; 2]>,
    unknown: bool,
    /// Everywhere but there.
    others: bool,
}

impl Countries {
    pub fn parse(args: &[String], n: &Node) -> Result<Countries, String> {
        let mut out = Countries::default();
        for a in args {
            let up = a.to_ascii_uppercase();
            if up == "UNKNOWN" {
                out.unknown = true;
            } else if up.len() == 2 && COUNTRIES.split(' ').any(|c| c == up) {
                out.codes.push([up.as_bytes()[0], up.as_bytes()[1]]);
            } else {
                let hint = match up.as_str() {
                    "UK" => ". The United Kingdom is GB",
                    "EL" => ". Greece is GR",
                    _ => ". Use two letters such as ID or US, or `unknown`",
                };
                return Err(format!("{}: there is no country '{a}'{hint}", n.loc()));
            }
        }
        if args.is_empty() {
            return Err(format!("{}: country needs a code such as ID", n.loc()));
        }
        Ok(out)
    }

    /// Whether it is about any country at all.
    pub fn asks(&self) -> bool {
        self.unknown || !self.codes.is_empty()
    }

    /// `not country ID`: any other place. Still not who has none, so that nobody is locked
    /// out of a server at home, or of every server until there is a database.
    pub fn others(self) -> Countries {
        Countries {
            others: !self.others,
            ..self
        }
    }

    pub fn contain(&self, p: Place) -> bool {
        match p {
            Place::Country(c) => self.codes.contains(&c) != self.others,
            Place::Unknown => self.unknown != self.others,
            Place::Nowhere => false,
        }
    }
}

#[derive(Clone)]
enum Source {
    DbIp,
    Url(String),
    File(PathBuf),
}

pub struct Geo {
    source: Source,
    db: ArcSwapOption<Db>,
    /// When the file was written that `build` read.
    seen: Option<SystemTime>,
}

impl std::fmt::Debug for Geo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "geoip {}", self.name())
    }
}

impl Geo {
    /// `geoip [<file> | <url>]`. A file has to be there and readable. What is downloaded
    /// may still be on its way.
    pub fn build(n: &Node) -> Result<Geo, String> {
        let e = |m: String| format!("{}: {m}", n.loc());
        let source = match n.args.as_slice() {
            [] => Source::DbIp,
            [a] if a.starts_with("https://") => Source::Url(a.clone()),
            [a] if a.starts_with("http://") => {
                let host = a["http://".len()..].split('/').next().unwrap_or("");
                let host = crate::http::strip_port(host).trim_matches(['[', ']']);
                let here = host.parse::<IpAddr>().is_ok_and(|i| i.is_loopback());
                if host != "localhost" && !here {
                    return Err(e(
                        "geoip needs https, or anyone on the way could change who is let in".into(),
                    ));
                }
                Source::Url(a.clone())
            }
            [a] if !a.is_empty() => Source::File(a.into()),
            _ => return Err(e("usage: geoip [<file.mmdb> | <url>]".into())),
        };
        if n.block.is_some() {
            return Err(e("geoip has no options".into()));
        }
        // looked at first: a file that is replaced meanwhile is read again
        let (seen, db) = match &source {
            Source::File(p) => (changed(p), Some(Arc::new(read(p).map_err(e)?))),
            _ => (None, None),
        };
        Ok(Geo {
            source,
            db: ArcSwapOption::new(db),
            seen,
        })
    }

    /// Use what an earlier run has downloaded.
    pub fn load(&self, storage: &Path) {
        if let Some(p) = self.kept(storage)
            && p.exists()
        {
            match read(&p) {
                Ok(d) => self.db.store(Some(Arc::new(d))),
                Err(e) => tracing::warn!("geoip: {e}. It is downloaded again"),
            }
        }
    }

    fn name(&self) -> String {
        match &self.source {
            Source::DbIp => "DB-IP Lite".into(),
            Source::Url(u) => u.clone(),
            Source::File(p) => p.display().to_string(),
        }
    }

    /// Where a download is stored.
    fn kept(&self, storage: &Path) -> Option<PathBuf> {
        let name = match &self.source {
            Source::DbIp => "dbip-country".into(),
            Source::Url(u) => format!("{:08x}", crc32fast::hash(u.as_bytes())),
            Source::File(_) => return None,
        };
        Some(storage.join("geoip").join(name + ".mmdb"))
    }

    pub fn place(&self, ip: IpAddr) -> Place {
        static LOCAL: LazyLock<IpSet> = LazyLock::new(|| IpSet::new(&Cidr::private_ranges()));
        let ip = ip.to_canonical();
        let db = self.db.load();
        let Some(db) = db.as_ref() else {
            return Place::Nowhere;
        };
        if LOCAL.contains(ip) {
            return Place::Nowhere;
        }
        let found = db.lookup(ip).ok();
        match found.and_then(|r| code(&r)) {
            Some(c) => Place::Country(c),
            None => Place::Unknown,
        }
    }

    pub fn downloads(&self) -> bool {
        !matches!(self.source, Source::File(_))
    }

    /// When the database was made, in seconds since 1970.
    pub fn built(&self) -> Option<u64> {
        self.db.load().as_ref().map(|d| d.metadata().build_epoch)
    }

    /// Keep the database up to date. An old one stays in use until a new one is complete.
    pub async fn follow(self: Arc<Self>, storage: PathBuf) {
        match self.source.clone() {
            Source::File(p) => self.watch(p).await,
            _ => {
                let at = self.kept(&storage).expect("a download has a place");
                self.renew(at).await
            }
        }
    }

    async fn watch(&self, p: PathBuf) {
        let mut seen = self.seen;
        let mut told = None;
        loop {
            tokio::time::sleep(LOOK).await;
            let now = changed(&p);
            if now.is_none() || now == seen {
                continue;
            }
            let at = p.clone();
            match blocking(move || read(&at)).await {
                Ok(d) => {
                    seen = now;
                    self.db.store(Some(Arc::new(d)));
                    tracing::info!("geoip: {} was read again", p.display());
                }
                // tried again each time, in case only its permissions were wrong
                Err(e) if told != now => {
                    told = now;
                    tracing::error!("geoip: {e}. The database from before stays in use");
                }
                Err(_) => {}
            }
        }
    }

    async fn renew(&self, at: PathBuf) {
        let mut wait = Duration::from_secs(30);
        loop {
            if self.due(&at) {
                match self.download(&at).await {
                    Ok(true) => {
                        if matches!(self.source, Source::DbIp) {
                            tracing::info!("geoip: IP geolocation by DB-IP, https://db-ip.com");
                        }
                        tracing::info!("geoip: new database from {}", self.name());
                    }
                    Ok(false) => {}
                    Err(e) if self.db.load().is_some() => {
                        tracing::warn!("geoip: {}: {e}. The old one stays in use", self.name());
                    }
                    Err(e) => tracing::error!(
                        "geoip: {}: {e}. Until there is a database no client is in any country",
                        self.name()
                    ),
                }
            }
            if self.db.load().is_some() {
                tokio::time::sleep(DAY).await;
            } else {
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(3600));
            }
        }
    }

    fn due(&self, at: &Path) -> bool {
        let Some(built) = self.built() else {
            return true;
        };
        match self.source {
            // a new one comes out each month
            Source::DbIp => {
                let t = time::OffsetDateTime::from_unix_timestamp(built as i64);
                // it may be made in the last days of the month before
                t.map_or(true, |t| {
                    month(t + 3 * DAY) != month(time::OffsetDateTime::now_utc())
                })
            }
            _ => changed(at)
                .and_then(|t| t.elapsed().ok())
                .is_none_or(|age| age >= DAY),
        }
    }

    /// False if there is nothing newer yet.
    async fn download(&self, at: &Path) -> Result<bool, String> {
        let now = time::OffsetDateTime::now_utc();
        let mut urls = Vec::new();
        match &self.source {
            Source::Url(u) => urls.push(u.clone()),
            _ => {
                let of = |(y, m): (i32, u8)| {
                    format!("https://download.db-ip.com/free/dbip-country-lite-{y}-{m:02}.mmdb.gz")
                };
                let (y, m) = month(now);
                urls.push(of((y, m)));
                // on the first of a month it may not be out yet
                if self.db.load().is_none() {
                    urls.push(of(if m == 1 { (y - 1, 12) } else { (y, m - 1) }));
                }
            }
        }
        for u in &urls {
            let (status, body) = crate::fetch::fetch(Method::GET, u, &[], "", DOWNLOAD).await?;
            if status == StatusCode::NOT_FOUND && matches!(self.source, Source::DbIp) {
                continue;
            }
            if !status.is_success() {
                return Err(format!("answered {status}"));
            }
            let bytes = unpack(body).await?;
            let to = at.to_path_buf();
            let db = blocking(move || {
                let db = Reader::from_source(bytes.clone()).map_err(|e| e.to_string())?;
                // it came over the network: look at all of it before it decides anything
                db.verify().map_err(|e| e.to_string())?;
                useful(&db)?;
                // without a copy on disk it is downloaded again after a restart, no more
                let dir = to.parent().map_or(Ok(()), std::fs::create_dir_all);
                let kept =
                    dir.map_err(|e| format!("creating a directory for {}: {e}", to.display()));
                let kept =
                    kept.and_then(|_| crate::tls::internal::write_atomic(&to, &bytes, 0o644));
                if let Err(e) = kept {
                    tracing::warn!("geoip: {e}");
                }
                Ok(db)
            })
            .await?;
            self.db.store(Some(Arc::new(db)));
            return Ok(true);
        }
        match self.db.load().is_some() {
            true => Ok(false),
            false => Err("no database to download".into()),
        }
    }
}

fn month(t: time::OffsetDateTime) -> (i32, u8) {
    (t.year(), t.month() as u8)
}

fn changed(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let r = tokio::task::spawn_blocking(f).await;
    r.unwrap_or_else(|e| Err(e.to_string()))
}

fn read(p: &Path) -> Result<Db, String> {
    let bytes = std::fs::read(p).map_err(|e| format!("reading {}: {e}", p.display()))?;
    let db = Reader::from_source(Bytes::from(bytes));
    let db = db.map_err(|e| format!("{}: {e}", p.display()))?;
    useful(&db).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(db)
}

/// MaxMind and DB-IP say `country.iso_code`, IPinfo says `country_code`.
fn code(r: &maxminddb::LookupResult<Bytes>) -> Option<[u8; 2]> {
    let nested = r.decode_path::<&str>(&path!["country", "iso_code"]);
    let c = match nested {
        Ok(Some(c)) => c,
        _ => r.decode_path::<&str>(&path!["country_code"]).ok()??,
    };
    let c: [u8; 2] = c.as_bytes().try_into().ok()?;
    Some(c.map(|b| b.to_ascii_uppercase()))
}

/// A database of something else, such as networks, would silently match nobody.
fn useful(db: &Db) -> Result<(), String> {
    let some = db.networks(Default::default()).map_err(|e| e.to_string())?;
    match some.take(1000).flatten().any(|r| code(&r).is_some()) {
        true => Ok(()),
        false => Err(format!(
            "this database ({}) has no countries",
            db.metadata().database_type
        )),
    }
}

async fn unpack(b: Bytes) -> Result<Bytes, String> {
    if !b.starts_with(&[0x1f, 0x8b]) {
        return Ok(b);
    }
    use tokio::io::AsyncReadExt;
    let mut out = Vec::new();
    let r = async_compression::tokio::bufread::GzipDecoder::new(&b[..]);
    let n = r.take(MAX + 1).read_to_end(&mut out).await;
    if n.map_err(|e| e.to_string())? as u64 > MAX {
        return Err("the database is too large".into());
    }
    Ok(out.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, args: &[&str]) -> Node {
        Node {
            name: name.into(),
            args: args.iter().map(|a| a.to_string()).collect(),
            block: None,
            line: 1,
            file: "x".into(),
        }
    }

    #[test]
    fn countries() {
        let of = |a: &[&str]| {
            let n = node("deny", a);
            Countries::parse(&n.args, &n)
        };
        let c = of(&["id", "SG"]).unwrap();
        assert!(c.contain(Place::Country(*b"ID")) && c.contain(Place::Country(*b"SG")));
        assert!(!c.contain(Place::Country(*b"US")) && !c.contain(Place::Unknown));
        let c = of(&["unknown"]).unwrap();
        assert!(c.contain(Place::Unknown) && !c.contain(Place::Nowhere));
        let c = of(&["id"]).unwrap().others();
        assert!(c.contain(Place::Country(*b"US")) && c.contain(Place::Unknown));
        assert!(!c.contain(Place::Country(*b"ID")) && !c.contain(Place::Nowhere));
        assert!(of(&["UK"]).unwrap_err().contains("GB"));
        for bad in [&["Indonesia"][..], &["XX"], &["1.2.3.4"], &["I D"], &[]] {
            assert!(of(bad).is_err(), "{bad:?}");
        }
        assert_eq!(COUNTRIES.split(' ').count(), 250);
    }

    #[test]
    fn sources() {
        for ok in [&[][..], &["https://x.test/a"], &["http://localhost:1/a"]] {
            assert!(Geo::build(&node("geoip", ok)).is_ok(), "{ok:?}");
        }
        for bad in [
            &["http://x.test/a"][..],
            &["/not/there.mmdb"],
            &[""],
            &["a", "b"],
        ] {
            assert!(Geo::build(&node("geoip", bad)).is_err(), "{bad:?}");
        }
        // nothing downloaded yet
        let g = Geo::build(&node("geoip", &[])).unwrap();
        assert_eq!(g.place([8, 8, 8, 8].into()), Place::Nowhere);
        assert!(g.due(Path::new("x")));
    }
}
