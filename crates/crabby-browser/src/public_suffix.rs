//! Curated Public Suffix List subset (pure Rust, no new deps).
//!
//! Same-site and cookie `Domain=` decisions need the registrable
//! domain ("eTLD+1"): `a.example.co.uk` and `b.example.co.uk` are
//! the same site, `example.co.uk` and `other.co.uk` are not, and
//! no site may set a cookie for `Domain=co.uk`. The full PSL is
//! ~10k rules maintained upstream; this module carries the
//! multi-label suffixes real pages most often sit under (the
//! common second-level registries plus the big private suffixes
//! like `github.io`) and implements the PSL matching algorithm
//! (exact, wildcard `*.ck`, exception `!www.ck`) over them.
//!
//! Honest limit: this is a subset, labeled as such. A host under
//! a multi-label suffix that is not listed here falls back to
//! the last-two-labels rule, which errs stricter for SameSite
//! (sites that are really the same look different) but can let a
//! `Domain=` cookie be set one label too wide under an unlisted
//! registry. Refreshing the table from publicsuffix.org is owed
//! before claiming full PSL coverage; nothing here claims it.

/// Exact multi-label public suffixes (ICANN section, curated).
const EXACT: &[&str] = &[
    // United Kingdom / Ireland
    "ac.uk",
    "co.uk",
    "gov.uk",
    "ltd.uk",
    "me.uk",
    "mod.uk",
    "net.uk",
    "nhs.uk",
    "org.uk",
    "plc.uk",
    "police.uk",
    "sch.uk",
    // Australia / New Zealand
    "asn.au",
    "com.au",
    "edu.au",
    "gov.au",
    "id.au",
    "net.au",
    "org.au",
    "ac.nz",
    "co.nz",
    "geek.nz",
    "gen.nz",
    "govt.nz",
    "health.nz",
    "iwi.nz",
    "kiwi.nz",
    "maori.nz",
    "mil.nz",
    "net.nz",
    "org.nz",
    "parliament.nz",
    "school.nz",
    // Japan / Korea / China / Taiwan / Hong Kong / Singapore
    "ac.jp",
    "ad.jp",
    "co.jp",
    "ed.jp",
    "go.jp",
    "gr.jp",
    "lg.jp",
    "ne.jp",
    "or.jp",
    "ac.kr",
    "co.kr",
    "es.kr",
    "go.kr",
    "hs.kr",
    "kg.kr",
    "mil.kr",
    "ms.kr",
    "ne.kr",
    "or.kr",
    "pe.kr",
    "re.kr",
    "sc.kr",
    "ac.cn",
    "com.cn",
    "edu.cn",
    "gov.cn",
    "mil.cn",
    "net.cn",
    "org.cn",
    "com.tw",
    "edu.tw",
    "gov.tw",
    "idv.tw",
    "mil.tw",
    "net.tw",
    "org.tw",
    "com.hk",
    "edu.hk",
    "gov.hk",
    "idv.hk",
    "net.hk",
    "org.hk",
    "com.sg",
    "edu.sg",
    "gov.sg",
    "net.sg",
    "org.sg",
    "per.sg",
    // India / Pakistan / Bangladesh / Nepal / Sri Lanka
    "ac.in",
    "co.in",
    "edu.in",
    "firm.in",
    "gen.in",
    "gov.in",
    "ind.in",
    "mil.in",
    "net.in",
    "org.in",
    "res.in",
    "com.pk",
    "edu.pk",
    "gov.pk",
    "net.pk",
    "org.pk",
    "ac.bd",
    "com.bd",
    "edu.bd",
    "gov.bd",
    "net.bd",
    "org.bd",
    "com.np",
    "edu.np",
    "gov.np",
    "net.np",
    "org.np",
    "ac.lk",
    "com.lk",
    "edu.lk",
    "gov.lk",
    "net.lk",
    "org.lk",
    "sch.lk",
    "soc.lk",
    "web.lk",
    // Southeast Asia
    "ac.id",
    "biz.id",
    "co.id",
    "desa.id",
    "go.id",
    "mil.id",
    "my.id",
    "net.id",
    "or.id",
    "sch.id",
    "web.id",
    "ac.th",
    "co.th",
    "go.th",
    "in.th",
    "mi.th",
    "net.th",
    "or.th",
    "com.my",
    "edu.my",
    "gov.my",
    "mil.my",
    "name.my",
    "net.my",
    "org.my",
    "com.ph",
    "edu.ph",
    "gov.ph",
    "mil.ph",
    "net.ph",
    "org.ph",
    "biz.vn",
    "com.vn",
    "edu.vn",
    "gov.vn",
    "health.vn",
    "info.vn",
    "name.vn",
    "net.vn",
    "org.vn",
    "pro.vn",
    // Middle East
    "ac.il",
    "co.il",
    "gov.il",
    "idf.il",
    "k12.il",
    "muni.il",
    "net.il",
    "org.il",
    "com.eg",
    "edu.eg",
    "gov.eg",
    "mil.eg",
    "net.eg",
    "org.eg",
    "sci.eg",
    "com.sa",
    "edu.sa",
    "gov.sa",
    "med.sa",
    "net.sa",
    "org.sa",
    "pub.sa",
    "sch.sa",
    "ac.ae",
    "co.ae",
    "gov.ae",
    "mil.ae",
    "net.ae",
    "org.ae",
    "sch.ae",
    "com.qa",
    "edu.qa",
    "gov.qa",
    "mil.qa",
    "net.qa",
    "org.qa",
    "sch.qa",
    "com.kw",
    "edu.kw",
    "gov.kw",
    "net.kw",
    "org.kw",
    "ac.ir",
    "co.ir",
    "gov.ir",
    "id.ir",
    "net.ir",
    "org.ir",
    "sch.ir",
    "com.tr",
    "edu.tr",
    "gov.tr",
    "mil.tr",
    "net.tr",
    "org.tr",
    // Europe (multi-label registries)
    "ac.ru",
    "com.ru",
    "edu.ru",
    "gov.ru",
    "int.ru",
    "mil.ru",
    "net.ru",
    "org.ru",
    "pp.ru",
    "com.ua",
    "edu.ua",
    "gov.ua",
    "in.ua",
    "net.ua",
    "org.ua",
    "com.pl",
    "edu.pl",
    "gov.pl",
    "net.pl",
    "org.pl",
    "biz.pl",
    "info.pl",
    "co.hu",
    "info.hu",
    "org.hu",
    "priv.hu",
    "sport.hu",
    "tm.hu",
    "ac.at",
    "co.at",
    "gv.at",
    "or.at",
    "ac.be",
    "ac.cy",
    "com.cy",
    "gov.cy",
    "net.cy",
    "org.cy",
    "ac.gr",
    "com.gr",
    "edu.gr",
    "gov.gr",
    "net.gr",
    "org.gr",
    "com.pt",
    "edu.pt",
    "gov.pt",
    "int.pt",
    "net.pt",
    "nome.pt",
    "org.pt",
    "publ.pt",
    "com.es",
    "edu.es",
    "gob.es",
    "nom.es",
    "org.es",
    "com.ro",
    "info.ro",
    "nom.ro",
    "nt.ro",
    "org.ro",
    "tm.ro",
    "www.ro",
    "ac.rs",
    "co.rs",
    "edu.rs",
    "gov.rs",
    "in.rs",
    "org.rs",
    "com.hr",
    "iz.hr",
    "name.hr",
    "ac.bg",
    "com.bg",
    "edu.bg",
    "gov.bg",
    "net.bg",
    "org.bg",
    "ac.me",
    "co.me",
    "edu.me",
    "gov.me",
    "its.me",
    "net.me",
    "org.me",
    "priv.me",
    "ac.mk",
    "com.mk",
    "edu.mk",
    "gov.mk",
    "inf.mk",
    "name.mk",
    "net.mk",
    "org.mk",
    "com.al",
    "edu.al",
    "gov.al",
    "net.al",
    "org.al",
    "com.mt",
    "edu.mt",
    "gov.mt",
    "net.mt",
    "org.mt",
    "ac.ee",
    "com.ee",
    "edu.ee",
    "gov.ee",
    "lib.ee",
    "med.ee",
    "org.ee",
    "pri.ee",
    "riik.ee",
    "ac.lv",
    "asn.lv",
    "com.lv",
    "conf.lv",
    "edu.lv",
    "gov.lv",
    "id.lv",
    "mil.lv",
    "net.lv",
    "org.lv",
    "ac.lt",
    "gov.lt",
    "mil.lt",
    "net.lt",
    "org.lt",
    // Africa
    "ac.za",
    "co.za",
    "edu.za",
    "gov.za",
    "mil.za",
    "net.za",
    "org.za",
    "web.za",
    "com.ng",
    "edu.ng",
    "gov.ng",
    "name.ng",
    "net.ng",
    "org.ng",
    "sch.ng",
    "ac.ke",
    "co.ke",
    "go.ke",
    "info.ke",
    "me.ke",
    "mobi.ke",
    "ne.ke",
    "or.ke",
    "sc.ke",
    "com.gh",
    "edu.gh",
    "gov.gh",
    "mil.gh",
    "net.gh",
    "org.gh",
    "ac.ma",
    "co.ma",
    "gov.ma",
    "net.ma",
    "org.ma",
    "press.ma",
    "ac.tn",
    "com.tn",
    "defense.tn",
    "edunet.tn",
    "fin.tn",
    "gov.tn",
    "info.tn",
    "intl.tn",
    "mincom.tn",
    "nat.tn",
    "net.tn",
    "org.tn",
    "perso.tn",
    "tourism.tn",
    "ac.ug",
    "co.ug",
    "go.ug",
    "ne.ug",
    "or.ug",
    "sc.ug",
    "ac.tz",
    "co.tz",
    "go.tz",
    "hotel.tz",
    "info.tz",
    "me.tz",
    "mobi.tz",
    "ne.tz",
    "or.tz",
    "tv.tz",
    // Latin America
    "com.br",
    "edu.br",
    "gov.br",
    "mil.br",
    "net.br",
    "org.br",
    "com.mx",
    "edu.mx",
    "gob.mx",
    "net.mx",
    "org.mx",
    "com.ar",
    "edu.ar",
    "gob.ar",
    "int.ar",
    "mil.ar",
    "net.ar",
    "org.ar",
    "tur.ar",
    "com.co",
    "edu.co",
    "gov.co",
    "mil.co",
    "net.co",
    "nom.co",
    "org.co",
    "com.pe",
    "edu.pe",
    "gob.pe",
    "mil.pe",
    "net.pe",
    "nom.pe",
    "org.pe",
    "co.ve",
    "com.ve",
    "edu.ve",
    "gob.ve",
    "info.ve",
    "mil.ve",
    "net.ve",
    "org.ve",
    "web.ve",
    "gob.cl",
    "gov.cl",
    "mil.cl",
    "com.py",
    "edu.py",
    "gov.py",
    "mil.py",
    "net.py",
    "org.py",
    "com.uy",
    "edu.uy",
    "gub.uy",
    "mil.uy",
    "net.uy",
    "org.uy",
    "com.ec",
    "edu.ec",
    "gob.ec",
    "mil.ec",
    "net.ec",
    "org.ec",
    "pro.ec",
    "com.bo",
    "edu.bo",
    "gob.bo",
    "mil.bo",
    "net.bo",
    "org.bo",
    "com.gt",
    "edu.gt",
    "gob.gt",
    "ind.gt",
    "mil.gt",
    "net.gt",
    "org.gt",
    "com.do",
    "edu.do",
    "gob.do",
    "mil.do",
    "net.do",
    "org.do",
    "web.do",
    "com.cu",
    "edu.cu",
    "gov.cu",
    "inf.cu",
    "net.cu",
    "org.cu",
    "com.jm",
    "edu.jm",
    "gov.jm",
    "net.jm",
    "org.jm",
    "co.tt",
    "com.tt",
    "edu.tt",
    "gov.tt",
    "net.tt",
    "org.tt",
    "com.pa",
    "edu.pa",
    "gob.pa",
    "net.pa",
    "org.pa",
    "sld.pa",
    "com.sv",
    "edu.sv",
    "gob.sv",
    "net.sv",
    "org.sv",
    "red.sv",
    "com.ni",
    "edu.ni",
    "gob.ni",
    "net.ni",
    "nom.ni",
    "org.ni",
    "ac.cr",
    "co.cr",
    "ed.cr",
    "fi.cr",
    "go.cr",
    "or.cr",
    "sa.cr",
    // Oceania / Pacific
    "ac.fj",
    "com.fj",
    "edu.fj",
    "gov.fj",
    "net.fj",
    "org.fj",
    "school.fj",
    "ac.pg",
    "com.pg",
    "edu.pg",
    "gov.pg",
    "mil.pg",
    "net.pg",
    "org.pg",
    "com.sb",
    "edu.sb",
    "gov.sb",
    "net.sb",
    "org.sb",
    "com.vu",
    "edu.vu",
    "gov.vu",
    "net.vu",
    "org.vu",
];

/// Private-section suffixes: tenant subdomains are separate
/// sites, so cookies/SameSite must not span tenants.
const PRIVATE: &[&str] = &[
    "github.io",
    "gitlab.io",
    "bitbucket.io",
    "herokuapp.com",
    "netlify.app",
    "vercel.app",
    "appspot.com",
    "blogspot.com",
    "wordpress.com",
    "s3.amazonaws.com",
    "azurewebsites.net",
    "cloudfront.net",
    "firebaseapp.com",
    "web.app",
    "pages.dev",
    "workers.dev",
    "deno.dev",
    "fly.dev",
    "railway.app",
    "render.com",
    "glitch.me",
    "repl.co",
    "replit.app",
    "surge.sh",
    "gitbook.io",
    "readthedocs.io",
    "sourceforge.net",
    "r2.dev",
    "trycloudflare.com",
    "ngrok.io",
    "ngrok-free.app",
    "pythonanywhere.com",
    "repl.run",
    "stackblitz.io",
    "codesandbox.io",
    "hf.space",
    "streamlit.app",
    "shinyapps.io",
    "githubusercontent.com",
];

/// Wildcard rules: any single label under the parent is itself
/// a public suffix (`*.ck` makes `example.ck` a suffix).
const WILDCARD_PARENTS: &[&str] = &[
    "ck",
    "sch.uk",
    "kawasaki.jp",
    "kitakyushu.jp",
    "kobe.jp",
    "nagoya.jp",
    "sapporo.jp",
    "sendai.jp",
    "yokohama.jp",
];

/// Exception rules: the named host is registrable even though a
/// wildcard would make it a suffix; its public suffix is the
/// parent.
const EXCEPTIONS: &[&str] = &[
    "www.ck",
    "city.kawasaki.jp",
    "city.kitakyushu.jp",
    "city.kobe.jp",
    "city.nagoya.jp",
    "city.sapporo.jp",
    "city.sendai.jp",
    "city.yokohama.jp",
];

/// US state second-level domains (`k12.ca.us`, `state.ny.us`, ...)
/// are public suffixes in the PSL.
const US_STATES: &[&str] = &[
    "ak", "al", "ar", "az", "ca", "co", "ct", "dc", "de", "fl", "ga", "hi", "ia", "id", "il", "in",
    "ks", "ky", "la", "ma", "md", "me", "mi", "mn", "mo", "ms", "mt", "nc", "nd", "ne", "nh", "nj",
    "nm", "nv", "ny", "oh", "ok", "or", "pa", "ri", "sc", "sd", "tn", "tx", "ut", "va", "vt", "wa",
    "wi", "wv", "wy", "as", "gu", "mp", "pr", "vi",
];
const US_SECOND: &[&str] = &["k12", "cc", "lib", "state", "dst", "gen", "mus", "tec"];

fn labels(host: &str) -> Vec<String> {
    host.trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .split('.')
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect()
}

fn is_ip(labels: &[String]) -> bool {
    // IPv4 dotted quad, or anything containing ':' (IPv6 literal
    // already stripped of brackets by the URL parser).
    labels.len() == 4
        && labels.iter().all(|l| {
            l.len() <= 3 && l.bytes().all(|b| b.is_ascii_digit()) && l.parse::<u8>().is_ok()
        })
}

/// The public suffix of `host` per the curated table, or `None`
/// when the host is an IP/localhost/single label or no listed
/// rule matches (callers then apply the last-two-labels rule).
pub fn public_suffix(host: &str) -> Option<String> {
    if host.contains(':') {
        return None;
    }
    let labels = labels(host);
    if labels.len() < 2 || is_ip(&labels) || labels == ["localhost"] {
        return None;
    }
    // Exception rule wins over everything: when the host is the
    // exception or sits under it (`www.city.kobe.jp`), the suffix
    // is the exception rule minus its leftmost label.
    for exception in EXCEPTIONS {
        let n = exception.matches('.').count() + 1;
        if labels.len() >= n && labels[labels.len() - n..].join(".") == *exception {
            return Some(labels[labels.len() - n + 1..].join("."));
        }
    }
    // Longest exact/private match wins.
    let mut best: Option<usize> = None; // label count of suffix
    for rule in EXACT.iter().chain(PRIVATE.iter()) {
        let n = rule.matches('.').count() + 1;
        if labels.len() >= n && labels[labels.len() - n..].join(".") == *rule {
            best = Some(best.map_or(n, |b| b.max(n)));
        }
    }
    // US state second-level: <second>.<state>.us
    if labels.len() >= 3
        && labels[labels.len() - 1] == "us"
        && US_STATES.contains(&labels[labels.len() - 2].as_str())
        && US_SECOND.contains(&labels[labels.len() - 3].as_str())
    {
        best = Some(best.map_or(3, |b| b.max(3)));
    }
    // Wildcard: <anything>.<parent> is a suffix.
    for parent in WILDCARD_PARENTS {
        let n = parent.matches('.').count() + 1;
        if labels.len() >= n + 1 && labels[labels.len() - n..].join(".") == *parent {
            best = Some(best.map_or(n + 1, |b| b.max(n + 1)));
        }
    }
    best.map(|n| labels[labels.len() - n..].join("."))
}

/// True when `host` is itself a public suffix (no registrable
/// domain under it): `co.uk`, `github.io`, `example.ck`.
pub fn is_public_suffix(host: &str) -> bool {
    match public_suffix(host) {
        Some(suffix) => suffix == labels(host).join("."),
        None => false,
    }
}

/// Registrable domain (eTLD+1): one label above the public
/// suffix. `None` when the host *is* a public suffix, an IP, or
/// a single label (no registrable domain exists).
pub fn registrable_domain(host: &str) -> Option<String> {
    if host.contains(':') {
        return None;
    }
    let labels = labels(host);
    if labels.len() < 2 || is_ip(&labels) {
        return None;
    }
    if let Some(suffix) = public_suffix(host) {
        let n = suffix.matches('.').count() + 1;
        if labels.len() <= n {
            return None;
        }
        return Some(labels[labels.len() - n - 1..].join("."));
    }
    // Unlisted suffix: last two labels (the pre-PSL rule).
    Some(labels[labels.len() - 2..].join("."))
}

/// Site of a host for SameSite / third-party decisions: the
/// registrable domain when one exists, else the host itself
/// (IPs, localhost, single labels, bare public suffixes).
pub fn site_of_host(host: &str) -> String {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized == "localhost" || normalized.contains(':') {
        return normalized;
    }
    registrable_domain(&normalized).unwrap_or(normalized)
}

/// Same-site test between two hosts (schemeful site is the
/// caller's concern; this is the registrable-domain half).
pub fn same_site(a: &str, b: &str) -> bool {
    site_of_host(a) == site_of_host(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_label_suffixes() {
        assert_eq!(public_suffix("www.example.co.uk").as_deref(), Some("co.uk"));
        assert_eq!(
            registrable_domain("www.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(site_of_host("a.example.co.uk"), "example.co.uk");
        assert!(same_site("a.example.co.uk", "b.example.co.uk"));
        assert!(!same_site("example.co.uk", "other.co.uk"));
        assert!(is_public_suffix("co.uk"));
        assert_eq!(registrable_domain("co.uk"), None);
        assert_eq!(site_of_host("co.uk"), "co.uk");
    }

    #[test]
    fn private_suffix_tenants_are_separate_sites() {
        assert_eq!(site_of_host("alice.github.io"), "alice.github.io");
        assert!(!same_site("alice.github.io", "bob.github.io"));
        assert!(same_site("alice.github.io", "www.alice.github.io"));
        assert!(is_public_suffix("github.io"));
    }

    #[test]
    fn wildcard_and_exception() {
        assert!(is_public_suffix("example.ck"));
        assert_eq!(
            registrable_domain("www.example.ck").as_deref(),
            Some("www.example.ck")
        );
        assert_eq!(public_suffix("www.ck").as_deref(), Some("ck"));
        assert_eq!(registrable_domain("www.ck").as_deref(), Some("www.ck"));
        assert!(is_public_suffix("foo.kawasaki.jp"));
        assert_eq!(
            registrable_domain("city.kawasaki.jp").as_deref(),
            Some("city.kawasaki.jp")
        );
    }

    #[test]
    fn us_state_second_level() {
        assert_eq!(
            registrable_domain("www.lincoln.k12.ca.us").as_deref(),
            Some("lincoln.k12.ca.us")
        );
        assert!(!same_site("a.k12.ca.us", "b.k12.ca.us"));
        // Ordinary .us hosts keep the last-two rule.
        assert_eq!(site_of_host("www.example.us"), "example.us");
    }

    // Canonical Public Suffix List test vectors, embedded as data
    // (no network in tests). Source, public domain (CC0):
    // https://raw.githubusercontent.com/publicsuffix/list/master/tests/test_psl.txt
    // Each pair is `checkPublicSuffix(host, expected)`: `expected`
    // is the registrable domain, `None` when there is none. The
    // upstream `null` input maps to the empty string. Vectors that
    // depend on rules this curated subset does not ship are kept
    // in `CANONICAL_KNOWN_GAPS` below instead of being faked here.
    const CANONICAL: &[(&str, Option<&str>)] = &[
        // null input.
        ("", None),
        // Mixed case.
        ("COM", None),
        ("example.COM", Some("example.com")),
        ("WwW.example.COM", Some("example.com")),
        // Leading dot (only the vectors whose answer is null).
        (".com", None),
        (".example", None),
        // Unlisted TLD.
        ("example", None),
        ("example.example", Some("example.example")),
        ("b.example.example", Some("example.example")),
        ("a.b.example.example", Some("example.example")),
        // TLD with only 1 rule.
        ("biz", None),
        ("domain.biz", Some("domain.biz")),
        ("b.domain.biz", Some("domain.biz")),
        ("a.b.domain.biz", Some("domain.biz")),
        // TLD with some 2-level rules.
        ("com", None),
        ("example.com", Some("example.com")),
        ("b.example.com", Some("example.com")),
        ("a.b.example.com", Some("example.com")),
        ("test.ac", Some("test.ac")),
        // TLD with only 1 (wildcard) rule.
        ("mm", None),
        // More complex TLD.
        ("jp", None),
        ("test.jp", Some("test.jp")),
        ("www.test.jp", Some("test.jp")),
        ("ac.jp", None),
        ("test.ac.jp", Some("test.ac.jp")),
        ("www.test.ac.jp", Some("test.ac.jp")),
        ("c.kobe.jp", None),
        ("b.c.kobe.jp", Some("b.c.kobe.jp")),
        ("a.b.c.kobe.jp", Some("b.c.kobe.jp")),
        ("city.kobe.jp", Some("city.kobe.jp")),
        ("www.city.kobe.jp", Some("city.kobe.jp")),
        // TLD with a wildcard rule and exceptions.
        ("ck", None),
        ("test.ck", None),
        ("b.test.ck", Some("b.test.ck")),
        ("a.b.test.ck", Some("b.test.ck")),
        ("www.ck", Some("www.ck")),
        ("www.www.ck", Some("www.ck")),
        // US K12.
        ("us", None),
        ("test.us", Some("test.us")),
        ("www.test.us", Some("test.us")),
        ("k12.ak.us", None),
        ("test.k12.ak.us", Some("test.k12.ak.us")),
        ("www.test.k12.ak.us", Some("test.k12.ak.us")),
        // IDN labels.
        ("食狮.com.cn", Some("食狮.com.cn")),
        ("食狮.中国", Some("食狮.中国")),
        ("www.食狮.中国", Some("食狮.中国")),
        ("shishi.中国", Some("shishi.中国")),
        ("中国", None),
        // Same as above, but punycoded.
        ("xn--85x722f.com.cn", Some("xn--85x722f.com.cn")),
        ("xn--85x722f.xn--fiqs8s", Some("xn--85x722f.xn--fiqs8s")),
        ("www.xn--85x722f.xn--fiqs8s", Some("xn--85x722f.xn--fiqs8s")),
        ("shishi.xn--fiqs8s", Some("shishi.xn--fiqs8s")),
        ("xn--fiqs8s", None),
    ];

    // Canonical vectors this module knowingly does not satisfy,
    // with the reason. Asserted to still differ, so that growing
    // the table turns a stale entry into a test failure telling
    // you to move it into `CANONICAL`.
    const CANONICAL_KNOWN_GAPS: &[(&str, Option<&str>, &str)] = &[
        (
            ".example.com",
            None,
            "empty labels are dropped leniently (callers pass cookie Domain= values)",
        ),
        (
            ".example.example",
            None,
            "empty labels are dropped leniently (callers pass cookie Domain= values)",
        ),
        ("uk.com", None, "private-section rule uk.com not shipped"),
        (
            "example.uk.com",
            Some("example.uk.com"),
            "uk.com not shipped",
        ),
        (
            "b.example.uk.com",
            Some("example.uk.com"),
            "uk.com not shipped",
        ),
        (
            "a.b.example.uk.com",
            Some("example.uk.com"),
            "uk.com not shipped",
        ),
        ("c.mm", None, "wildcard rule *.mm not shipped"),
        ("b.c.mm", Some("b.c.mm"), "wildcard rule *.mm not shipped"),
        ("a.b.c.mm", Some("b.c.mm"), "wildcard rule *.mm not shipped"),
        ("kyoto.jp", None, "kyoto.jp prefecture rule not shipped"),
        (
            "test.kyoto.jp",
            Some("test.kyoto.jp"),
            "kyoto.jp not shipped",
        ),
        ("ide.kyoto.jp", None, "ide.kyoto.jp not shipped"),
        (
            "b.ide.kyoto.jp",
            Some("b.ide.kyoto.jp"),
            "ide.kyoto.jp not shipped",
        ),
        (
            "a.b.ide.kyoto.jp",
            Some("b.ide.kyoto.jp"),
            "ide.kyoto.jp not shipped",
        ),
        (
            "ak.us",
            None,
            "bare <state>.us rules not shipped (only <second>.<state>.us)",
        ),
        (
            "test.ak.us",
            Some("test.ak.us"),
            "bare <state>.us rules not shipped",
        ),
        (
            "www.test.ak.us",
            Some("test.ak.us"),
            "bare <state>.us rules not shipped",
        ),
        (
            "食狮.公司.cn",
            Some("食狮.公司.cn"),
            "IDN rule 公司.cn not shipped",
        ),
        (
            "www.食狮.公司.cn",
            Some("食狮.公司.cn"),
            "IDN rule 公司.cn not shipped",
        ),
        (
            "shishi.公司.cn",
            Some("shishi.公司.cn"),
            "IDN rule 公司.cn not shipped",
        ),
        ("公司.cn", None, "IDN rule 公司.cn not shipped"),
        (
            "xn--85x722f.xn--55qx5d.cn",
            Some("xn--85x722f.xn--55qx5d.cn"),
            "punycode rule xn--55qx5d.cn (公司.cn) not shipped",
        ),
        (
            "www.xn--85x722f.xn--55qx5d.cn",
            Some("xn--85x722f.xn--55qx5d.cn"),
            "punycode rule xn--55qx5d.cn not shipped",
        ),
        (
            "shishi.xn--55qx5d.cn",
            Some("shishi.xn--55qx5d.cn"),
            "punycode rule xn--55qx5d.cn not shipped",
        ),
        (
            "xn--55qx5d.cn",
            None,
            "punycode rule xn--55qx5d.cn not shipped",
        ),
    ];

    /// Crate-specific vectors the canonical file does not cover:
    /// trailing dot, IP literals, claimed private suffixes.
    const EXTRA: &[(&str, Option<&str>)] = &[
        ("www.example.co.uk.", Some("example.co.uk")),
        ("example.com.", Some("example.com")),
        ("co.uk.", None),
        ("192.168.0.1", None),
        ("127.0.0.1", None),
        ("::1", None),
        ("[::1]", None),
        ("2001:db8::1", None),
        ("localhost", None),
        ("github.io", None),
        ("alice.github.io", Some("alice.github.io")),
        ("www.alice.github.io", Some("alice.github.io")),
        ("x.y.vercel.app", Some("y.vercel.app")),
        ("s3.amazonaws.com", None),
        ("bucket.s3.amazonaws.com", Some("bucket.s3.amazonaws.com")),
        ("amazonaws.com", Some("amazonaws.com")),
    ];

    #[test]
    fn public_suffix_canonical_vectors() {
        for &(host, want) in CANONICAL.iter().chain(EXTRA.iter()) {
            assert_eq!(
                registrable_domain(host).as_deref(),
                want,
                "registrable_domain({host:?})"
            );
            if let Some(rd) = want {
                // A registrable domain is never itself a suffix,
                // and the host is same-site with it.
                assert!(!is_public_suffix(rd), "{rd:?} must not be a suffix");
                assert_eq!(site_of_host(host), rd, "site_of_host({host:?})");
                assert!(same_site(host, rd), "same_site({host:?}, {rd:?})");
            }
        }
        assert!(CANONICAL.len() + EXTRA.len() >= 40);
    }

    #[test]
    fn public_suffix_canonical_known_gaps_still_differ() {
        for &(host, want, why) in CANONICAL_KNOWN_GAPS {
            assert_ne!(
                registrable_domain(host).as_deref(),
                want,
                "{host:?} now matches upstream ({why}); move it into CANONICAL"
            );
        }
    }

    #[test]
    fn public_suffix_same_site_is_symmetric_and_reflexive() {
        let hosts: Vec<&str> = CANONICAL
            .iter()
            .chain(EXTRA.iter())
            .map(|&(h, _)| h)
            .chain(CANONICAL_KNOWN_GAPS.iter().map(|&(h, _, _)| h))
            .collect();
        for &a in &hosts {
            assert!(same_site(a, a), "same_site({a:?}, {a:?})");
            for &b in &hosts {
                assert_eq!(
                    same_site(a, b),
                    same_site(b, a),
                    "same_site not symmetric for {a:?} / {b:?}"
                );
            }
        }
        // Spot checks across rule kinds, both orders.
        for (a, b, want) in [
            ("a.example.co.uk", "b.example.co.uk", true),
            ("example.co.uk", "other.co.uk", false),
            ("alice.github.io", "bob.github.io", false),
            ("www.city.kobe.jp", "city.kobe.jp", true),
            ("www.www.ck", "www.ck", true),
            ("b.c.kobe.jp", "d.c.kobe.jp", false),
            ("www.食狮.中国", "食狮.中国", true),
            ("127.0.0.1", "127.0.0.2", false),
            ("example.com.", "WWW.EXAMPLE.COM", true),
        ] {
            assert_eq!(same_site(a, b), want, "same_site({a:?}, {b:?})");
            assert_eq!(same_site(b, a), want, "same_site({b:?}, {a:?})");
        }
    }

    #[test]
    fn fallbacks_ips_localhost_unlisted() {
        assert_eq!(site_of_host("127.0.0.1"), "127.0.0.1");
        assert_eq!(site_of_host("::1"), "::1");
        assert_eq!(site_of_host("localhost"), "localhost");
        assert_eq!(site_of_host("intranet"), "intranet");
        assert_eq!(site_of_host("www.example.com"), "example.com");
        assert_eq!(site_of_host("WWW.Example.COM."), "example.com");
        assert_eq!(public_suffix("www.example.com"), None);
        assert!(!is_public_suffix("example.com"));
    }
}
