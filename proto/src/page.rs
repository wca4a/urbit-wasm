//! The rules an app's web page must follow. A page's files travel in the agent's module, in a
//! custom section named `ship.page.v1`: a protobuf `Page` holding one `PageFile` for each file.
//!
//! Two programs read and write pages and must agree on what one may be: the build helper in
//! `ship-sdk-build`, which packs a directory into a section, and the runtime, which checks the
//! section when an agent is installed and serves its files. Both call the functions here, so
//! the rules are one piece of code.
//!
//! Built only with the `page` feature, so the kernel and the agents, which never read a page,
//! do not carry any of it.

use std::collections::HashSet;
use std::fmt;

use prost::Message;

/// The custom section a module carries its page in.
pub const SECTION: &str = "ship.page.v1";

/// The most files one page may hold.
pub const MOST_FILES: usize = 2000;

/// The most parts a file's path may have.
pub const MOST_PARTS: usize = 8;

/// The most bytes one part of a path may have.
pub const MOST_PART_BYTES: usize = 64;

/// The largest page a runtime ever takes: what `Config::max_page_bytes` defaults to, and the
/// most the build helper packs without saying so.
pub const DEFAULT_MAX_PAGE_BYTES: usize = 4 << 20;

/// The file a page must have, served for its address's root.
pub const INDEX: &str = "index.html";

/// The first part of a path no file may have: the addresses under it are the ship's.
pub const RESERVED: &str = "_ship";

/// A page: its files.
#[derive(Clone, PartialEq, Message)]
pub struct Page {
    #[prost(message, repeated, tag = "1")]
    pub files: Vec<PageFile>,
}

/// One file of a page: where it is, what it is, and its bytes.
#[derive(Clone, PartialEq, Message)]
pub struct PageFile {
    #[prost(string, tag = "1")]
    pub path: String,
    #[prost(string, tag = "2")]
    pub media_type: String,
    #[prost(bytes = "vec", tag = "3")]
    pub body: Vec<u8>,
}

/// The media types a page's files may have: what a section says (exactly one of these), and
/// what the runtime sends in `Content-Type` for it. What is sent is always this table's own
/// text, never the section's.
pub const MEDIA_TYPES: &[(&str, &str)] = &[
    ("text/html", "text/html; charset=utf-8"),
    ("text/css", "text/css; charset=utf-8"),
    ("text/javascript", "text/javascript; charset=utf-8"),
    ("application/json", "application/json"),
    ("application/wasm", "application/wasm"),
    ("image/svg+xml", "image/svg+xml"),
    ("image/png", "image/png"),
    ("image/jpeg", "image/jpeg"),
    ("image/webp", "image/webp"),
    ("image/avif", "image/avif"),
    ("image/gif", "image/gif"),
    ("image/x-icon", "image/x-icon"),
    ("font/woff2", "font/woff2"),
    ("text/plain", "text/plain; charset=utf-8"),
    ("application/manifest+json", "application/manifest+json"),
];

/// Where a media type is in `MEDIA_TYPES`, if it is one, compared byte for byte.
pub fn media_type_index(named: &str) -> Option<usize> {
    MEDIA_TYPES.iter().position(|(listed, _)| *listed == named)
}

/// The media type the build helper gives a file, by the end of its name (compared without
/// regard to case): `None` for one not in the list.
pub fn media_type_of_name(name: &str) -> Option<&'static str> {
    let extension = name.rsplit_once('.')?.1.to_ascii_lowercase();
    let named = match extension.as_str() {
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "json" => "application/json",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain",
        "webmanifest" => "application/manifest+json",
        _ => return None,
    };
    Some(named)
}

/// Whether a path is one a page's file may have: relative, `/`-separated, 1 to `MOST_PARTS`
/// parts, each 1 to `MOST_PART_BYTES` bytes of `[A-Za-z0-9._-]` not starting with `.`.
pub fn path_ok(path: &str) -> bool {
    let mut parts = 0;
    for part in path.split('/') {
        parts += 1;
        let fine = !part.is_empty()
            && part.len() <= MOST_PART_BYTES
            && !part.starts_with('.')
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
        if !fine || parts > MOST_PARTS {
            return false;
        }
    }
    true
}

/// Whether a path is under the reserved `_ship/`, its first part compared without regard to case.
pub fn reserved(path: &str) -> bool {
    path.split('/').next().is_some_and(|first| first.eq_ignore_ascii_case(RESERVED))
}

/// Text from a section as a sentence shows it, cut to its first 100 characters when it is made, so
/// that only what is shown is ever kept: whether it was cut, and those characters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Excerpt {
    text: String,
    cut: bool,
}

impl From<&str> for Excerpt {
    fn from(text: &str) -> Self {
        let kept: String = text.chars().take(100).collect();
        let cut = kept.len() < text.len();
        Excerpt { text: kept, cut }
    }
}

impl fmt::Display for Excerpt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}{}", self.text, if self.cut { "..." } else { "" })
    }
}

/// How a page breaks the rules. Its `Display` is the sentence both readers use; a path from the
/// section is shown cut to 100 characters, in quotes, with anything odd escaped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Broken {
    /// It is larger than the reader takes.
    TooLarge { bytes: usize, limit: usize },
    /// It is not a `Page`: a field other than its files, or the decoder's words.
    NotAPage(String),
    /// It holds more files than `MOST_FILES`.
    TooManyFiles(usize),
    /// A file's path breaks the rule (`path_ok`).
    BadPath(usize, Excerpt),
    /// A file's path is under `_ship/`.
    Reserved(usize, Excerpt),
    /// A file's media type is not in `MEDIA_TYPES`.
    BadMediaType(usize, Excerpt),
    /// Two files have the same path, compared without regard to case: the later one.
    SamePath(usize, Excerpt),
    /// There is no `index.html`.
    NoIndex,
}

impl fmt::Display for Broken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Broken::TooLarge { bytes, limit } => write!(f, "the page is {bytes} bytes, and this runtime takes at most {limit} (max_page_bytes)"),
            Broken::NotAPage(why) => write!(f, "the section is not a page: {why}"),
            Broken::TooManyFiles(count) => write!(f, "the page holds {count} files or more, and a page may hold at most {MOST_FILES}"),
            Broken::BadPath(at, path) => write!(
                f,
                "file {at}'s path {} is not 1 to {MOST_PARTS} parts separated by /, each 1 to {MOST_PART_BYTES} letters, digits, dots, dashes or underscores, not starting with a dot",
                path
            ),
            Broken::Reserved(at, path) => write!(f, "file {at}'s path {} is under {RESERVED}/, which is the ship's", path),
            Broken::BadMediaType(at, named) => write!(f, "file {at}'s media type {} is not one a page may have", named),
            Broken::SamePath(at, path) => write!(f, "file {at}'s path {} is another file's too (paths are compared without regard to case)", path),
            Broken::NoIndex => write!(f, "the page has no {INDEX}"),
        }
    }
}

impl std::error::Error for Broken {}

/// How many files a section holds, counted from its top-level fields before anything of it is
/// decoded or kept: `Err` with words for a section whose fields are not a `Page`'s files (a
/// field other than 1, field 1 not length-delimited, a length past the end, a malformed key).
/// Counting stops one past `MOST_FILES`.
fn count_files(mut bytes: &[u8]) -> Result<usize, String> {
    use prost::encoding::{decode_key, decode_varint, WireType};
    let mut count = 0usize;
    while !bytes.is_empty() {
        let (tag, wire) = decode_key(&mut bytes).map_err(|e| e.to_string())?;
        if tag != 1 || wire != WireType::LengthDelimited {
            return Err(format!("it holds field {tag}, and a page holds only its files (field 1)"));
        }
        let length = usize::try_from(decode_varint(&mut bytes).map_err(|e| e.to_string())?).map_err(|_| "a length is too large".to_string())?;
        bytes = bytes.get(length..).ok_or_else(|| "a file runs past the end of the section".to_string())?;
        count += 1;
        if count > MOST_FILES {
            break;
        }
    }
    Ok(count)
}

/// Check a page section against the rules, and give back its files as they passed: at most
/// `limit` bytes (checked first); its top-level fields only files, at most `MOST_FILES` of them
/// (counted before anything is decoded); it decodes (prost's own decoder, with its limit on
/// nesting); every path is one `path_ok` takes and is not under `_ship/`; every media type is in
/// `MEDIA_TYPES`; no two paths are the same without regard to case; and there is an
/// `index.html`. The first rule broken, in that order, file by file, is the answer.
pub fn check(bytes: &[u8], limit: usize) -> Result<Page, Broken> {
    if bytes.len() > limit {
        return Err(Broken::TooLarge { bytes: bytes.len(), limit });
    }
    let count = count_files(bytes).map_err(Broken::NotAPage)?;
    if count > MOST_FILES {
        return Err(Broken::TooManyFiles(count));
    }
    let page = Page::decode(bytes).map_err(|e| Broken::NotAPage(e.to_string()))?;
    let mut seen: HashSet<String> = HashSet::with_capacity(page.files.len());
    for (at, file) in page.files.iter().enumerate() {
        if !path_ok(&file.path) {
            return Err(Broken::BadPath(at, file.path.as_str().into()));
        }
        if reserved(&file.path) {
            return Err(Broken::Reserved(at, file.path.as_str().into()));
        }
        if media_type_index(&file.media_type).is_none() {
            return Err(Broken::BadMediaType(at, file.media_type.as_str().into()));
        }
        if !seen.insert(file.path.to_ascii_lowercase()) {
            return Err(Broken::SamePath(at, file.path.as_str().into()));
        }
    }
    if !page.files.iter().any(|file| file.path == INDEX) {
        return Err(Broken::NoIndex);
    }
    Ok(page)
}

/// A page's section as the build helper writes it: the files sorted by path, nothing else in
/// it, so that the same files always make the same bytes.
pub fn encode(mut files: Vec<PageFile>) -> Vec<u8> {
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Page { files }.encode_to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, media_type: &str) -> PageFile {
        PageFile { path: path.into(), media_type: media_type.into(), body: b"x".to_vec() }
    }

    fn page(files: Vec<PageFile>) -> Vec<u8> {
        Page { files }.encode_to_vec()
    }

    #[test]
    fn paths_are_held_to_one_rule() {
        for good in ["index.html", "a/b/c.js", "A-b_c.9", &"a".repeat(64), "1/2/3/4/5/6/7/8"] {
            assert!(path_ok(good), "{good}");
        }
        for bad in ["", "/a", "a/", "a//b", ".hidden", "a/.b", "..", "a/../b", "a b", "a\\b", "caf\u{e9}", &"a".repeat(65), "1/2/3/4/5/6/7/8/9", "a?b", "a%2fb"] {
            assert!(!path_ok(bad), "{bad}");
        }
        assert!(reserved("_ship/x.js") && reserved("_SHIP") && reserved("_Ship/a") && !reserved("x/_ship") && !reserved("_ships"));
    }

    #[test]
    fn each_rule_refuses_with_its_words() {
        let index = || file("index.html", "text/html");
        assert_eq!(check(&page(vec![index()]), 1 << 20).map(|page| page.files.len()), Ok(1));
        let cases: Vec<(Vec<u8>, Broken)> = vec![
            (page(vec![file("a.js", "text/javascript")]), Broken::NoIndex),
            (page(vec![index(), file("/a.js", "text/javascript")]), Broken::BadPath(1, "/a.js".into())),
            (page(vec![index(), file("_ship/a.js", "text/javascript")]), Broken::Reserved(1, "_ship/a.js".into())),
            (page(vec![index(), file("a.js", "text/javascript; charset=utf-8")]), Broken::BadMediaType(1, "text/javascript; charset=utf-8".into())),
            (page(vec![index(), file("a.js", "TEXT/JAVASCRIPT")]), Broken::BadMediaType(1, "TEXT/JAVASCRIPT".into())),
            (page(vec![index(), file("A.js", "text/javascript"), file("a.JS", "text/javascript")]), Broken::SamePath(2, "a.JS".into())),
            (page(vec![index(), file("Index.html", "text/html")]), Broken::SamePath(1, "Index.html".into())),
        ];
        for (bytes, broken) in cases {
            assert_eq!(check(&bytes, 1 << 20), Err(broken));
        }
        let bytes = page(vec![index()]);
        assert_eq!(check(&bytes, bytes.len() - 1), Err(Broken::TooLarge { bytes: bytes.len(), limit: bytes.len() - 1 }));
        assert!(matches!(check(&[0x10, 0x01], 1 << 20), Err(Broken::NotAPage(_))));
        // A field other than the files is refused, though prost would skip it.
        let mut other = page(vec![index()]);
        other.extend_from_slice(&[0x12, 0x00]);
        assert_eq!(check(&other, 1 << 20), Err(Broken::NotAPage("it holds field 2, and a page holds only its files (field 1)".into())));
        assert!(matches!(check(&[0x0a, 0x05, 0x00], 1 << 20), Err(Broken::NotAPage(_))));
        assert!(matches!(check(&[0x0a, 0x02, 0xff, 0xff], 1 << 20), Err(Broken::NotAPage(_))));
    }

    #[test]
    fn the_count_is_refused_before_the_decoder_could_refuse_anything() {
        // 2,001 well-framed files, the first of which holds what does not decode: the count's
        // refusal comes first, so nothing was decoded.
        let mut bytes = vec![0x0a, 0x02, 0xff, 0xff];
        bytes.extend(vec![0x0a, 0x00].repeat(2000));
        assert!(Page::decode(&*bytes).is_err());
        assert_eq!(check(&bytes, usize::MAX), Err(Broken::TooManyFiles(2001)));
        // And at 2,000, the decoder refuses it.
        assert!(matches!(check(&bytes[..bytes.len() - 2], usize::MAX), Err(Broken::NotAPage(_))));
    }

    #[test]
    fn files_are_counted_before_anything_is_decoded() {
        // Empty files are two bytes each: thousands fit in a few kilobytes, and are refused by
        // their count alone, however many there are.
        let many = vec![0x0a, 0x00].repeat(1_000_000);
        assert_eq!(check(&many, usize::MAX), Err(Broken::TooManyFiles(MOST_FILES + 1)));
        let most: Vec<PageFile> = (0..MOST_FILES).map(|n| if n == 0 { file("index.html", "text/html") } else { file(&format!("f{n}.txt"), "text/plain") }).collect();
        assert_eq!(check(&page(most), usize::MAX).map(|page| page.files.len()), Ok(MOST_FILES));
    }

    #[test]
    fn a_long_path_is_shown_cut_short() {
        let long = format!("{}\n", "p".repeat(500));
        let words = Broken::BadPath(3, long.as_str().into()).to_string();
        assert!(words.contains(&format!("\"{}\"...", "p".repeat(100))), "{words}");
        assert!(!words.contains('\n'), "{words}");
        // What `check` keeps of a real bad path from a section is the cut part alone.
        let section = page(vec![file("index.html", "text/html"), file(&format!("{}\n.txt", "q".repeat(5000)), "text/plain")]);
        match check(&section, usize::MAX) {
            Err(Broken::BadPath(_, kept)) => assert_eq!((kept.text.len(), kept.cut), (100, true)),
            other => panic!("not a bad path: {other:?}"),
        }
    }

    #[test]
    fn the_same_files_make_the_same_bytes() {
        let one = encode(vec![file("b.css", "text/css"), file("index.html", "text/html"), file("a.js", "text/javascript")]);
        let two = encode(vec![file("index.html", "text/html"), file("a.js", "text/javascript"), file("b.css", "text/css")]);
        assert_eq!(one, two);
        let decoded = Page::decode(&*one).unwrap();
        assert_eq!(decoded.files.iter().map(|file| file.path.as_str()).collect::<Vec<_>>(), ["a.js", "b.css", "index.html"]);
    }

    #[test]
    fn media_types_come_from_the_list_by_name() {
        assert_eq!(media_type_of_name("app.JS"), Some("text/javascript"));
        assert_eq!(media_type_of_name("x.webmanifest"), Some("application/manifest+json"));
        assert_eq!(media_type_of_name("x.exe"), None);
        assert_eq!(media_type_of_name("noextension"), None);
        for (named, served) in MEDIA_TYPES {
            assert!(served.starts_with(named), "{named} {served}");
        }
    }
}
