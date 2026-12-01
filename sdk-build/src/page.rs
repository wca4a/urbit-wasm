//! Packs a directory of web files into an app's page, for `ship_sdk::include_page!` to embed in
//! the module as the custom section `ship.page.v1`. The rules a page must follow are
//! `ship_proto::page`, the same code the runtime checks a page with at install.

use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use ship_proto::page::{self as rules, PageFile};

/// A page to pack: the directory its files are in.
#[derive(Clone, Debug)]
pub struct Page {
    dir: PathBuf,
    out_dir: Option<PathBuf>,
}

fn invalid(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

impl Page {
    /// The page made of every file under `dir`, each at its path relative to `dir`.
    pub fn new(dir: impl AsRef<Path>) -> Page {
        Page { dir: dir.as_ref().to_path_buf(), out_dir: None }
    }

    /// Where the packed page goes, in place of `OUT_DIR`.
    pub fn out_dir(mut self, dir: impl AsRef<Path>) -> Page {
        self.out_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    /// Read every file under the directory, check the page against the rules, and give back the
    /// section's bytes. Paths are sorted and nothing about the files but their paths and bytes
    /// goes in (no times, no permissions), so the same files always make the same bytes. Each
    /// file's media type comes from the end of its name (`ship_proto::page::media_type_of_name`);
    /// a name with none in the list is an error naming it, as is a link (the page's directory
    /// itself included, however it is spelled), a path the rules refuse, and a page with no
    /// `index.html`. The bounds are held as it reads: the directories are read as a stream, and it
    /// stops at file 2,001, and at the first file that would take the encoded section past 4 MiB
    /// (`DEFAULT_MAX_PAGE_BYTES`) before reading it, each read bounded by what is left. The
    /// section is then checked as the runtime checks it, under that same limit.
    pub fn pack(&self) -> io::Result<Vec<u8>> {
        pack_from(&Files, &self.dir)
    }

    /// `pack`, written to `ship_page.bin` in `OUT_DIR` (or the directory given), and as the custom
    /// section of an object file in the static library `libship_page.a` there, which
    /// `ship_sdk::include_page!` links in; telling cargo where to find it, and to build again
    /// when anything under the directory changes.
    pub fn compile(&self) -> io::Result<()> {
        let out = match &self.out_dir {
            Some(dir) => dir.clone(),
            None => PathBuf::from(std::env::var_os("OUT_DIR").ok_or_else(|| invalid("OUT_DIR is not set: compile is for a build script".into()))?),
        };
        let bytes = self.pack()?;
        println!("cargo:rerun-if-changed={}", self.dir.display());
        let mut dirs = Vec::new();
        list_dirs(&checked_dir(&self.dir), &mut dirs)?;
        for dir in dirs {
            println!("cargo:rerun-if-changed={}", dir.display());
        }
        std::fs::write(out.join("ship_page.bin"), &bytes)?;
        // The section goes to the linker in an object file of its own, in an archive that
        // `include_page!` names: the linker copies a custom section of an object file into the
        // module as it is, so the page is in the module once, in its section, and never in the
        // module's data (a `#[link_section]` static would be in both, and copied into the
        // agent's memory at every start).
        std::fs::write(out.join("libship_page.a"), archive("ship_page.o", &object(rules::SECTION, &bytes)))?;
        println!("cargo:rustc-link-search=native={}", out.display());
        Ok(())
    }
}

/// `n` as an unsigned LEB128, as WebAssembly writes a length.
fn leb(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// A WebAssembly object file (one the linker takes as input) holding nothing but a custom section
/// named `name` with `data`: the module header, the `linking` section every object file has
/// (version 2, nothing in it), and the section.
fn object(name: &str, data: &[u8]) -> Vec<u8> {
    let custom = |name: &str, data: &[u8], out: &mut Vec<u8>| {
        let mut body = Vec::new();
        leb(name.len(), &mut body);
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(data);
        out.push(0);
        leb(body.len(), out);
        out.extend_from_slice(&body);
    };
    let mut out = b"\0asm\x01\0\0\0".to_vec();
    custom("linking", &[2], &mut out);
    custom(name, data, &mut out);
    out
}

/// An `ar` archive holding one member, `name`, with `data`: what a static library is. Every field
/// is fixed (no time, no owner), so the same data makes the same bytes.
fn archive(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    out.extend_from_slice(format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", format!("{name}/"), "0", "0", "0", "644", data.len()).as_bytes());
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

/// The page's directory as it is walked: spelled without a trailing separator or `.`, so that its
/// last component is the one looked at (a trailing `/` would make the system follow a link).
fn checked_dir(dir: &Path) -> PathBuf {
    dir.components().collect()
}

/// What a directory holds, as the packer is told of it: a name, what it is (not following a
/// link), and its length.
struct Entry {
    name: OsString,
    kind: Kind,
    len: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dir,
    File,
    Other,
}

/// Where the packer reads a page from: the file system (`Files`), or in the tests something that
/// counts what is asked of it.
trait Source {
    /// Whether `dir` is a directory, its last component not followed if it is a link.
    fn is_dir(&self, dir: &Path) -> io::Result<bool>;
    /// The entries of `dir`, one at a time, as they are read.
    fn entries(&self, dir: &Path) -> io::Result<Box<dyn Iterator<Item = io::Result<Entry>>>>;
    /// The bytes of the file at `path`, at most `most` of them: more is an error.
    fn read(&self, path: &Path, most: u64) -> io::Result<Vec<u8>>;
}

/// The file system.
struct Files;

impl Source for Files {
    fn is_dir(&self, dir: &Path) -> io::Result<bool> {
        Ok(std::fs::symlink_metadata(dir)?.is_dir())
    }

    fn entries(&self, dir: &Path) -> io::Result<Box<dyn Iterator<Item = io::Result<Entry>>>> {
        Ok(Box::new(std::fs::read_dir(dir)?.map(|entry| {
            let entry = entry?;
            let kind = entry.file_type()?;
            let kind = if kind.is_dir() { Kind::Dir } else if kind.is_file() { Kind::File } else { Kind::Other };
            let len = if kind == Kind::File { entry.metadata()?.len() } else { 0 };
            Ok(Entry { name: entry.file_name(), kind, len })
        })))
    }

    fn read(&self, path: &Path, most: u64) -> io::Result<Vec<u8>> {
        read_at_most(std::fs::File::open(path)?, most, path)
    }
}

/// At most `most` bytes from `reader`, taking no more than one byte past them to know there was
/// more, which is an error.
fn read_at_most(reader: impl Read, most: u64, path: &Path) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    reader.take(most.saturating_add(1)).read_to_end(&mut body)?;
    if body.len() as u64 > most {
        return Err(invalid(format!("{} grew while it was read, past what the page has room for", path.display())));
    }
    Ok(body)
}

/// How many bytes `n` takes as a protobuf varint.
fn varint_len(n: u64) -> u64 {
    u64::from((64 - n.max(1).leading_zeros()).div_ceil(7))
}

/// What one file takes in the encoded section: its field (tag and length) holding its path, its
/// media type and its body (left out when empty, as protobuf leaves out an empty field).
fn framed_len(path: &str, media_type: &str, body: u64) -> u64 {
    let field = |len: u64| 1 + varint_len(len) + len;
    let inner = field(path.len() as u64) + field(media_type.len() as u64) + if body == 0 { 0 } else { field(body) };
    field(inner)
}

/// `pack`, reading from `source`.
fn pack_from(source: &dyn Source, dir: &Path) -> io::Result<Vec<u8>> {
    let dir = checked_dir(dir);
    // The directory itself is not followed if it is a link, as nothing under it is.
    if !source.is_dir(&dir)? {
        return Err(invalid(format!("{} is not a directory (a link is not followed)", dir.display())));
    }
    let mut files = Vec::new();
    let mut encoded = 0u64;
    walk(source, &dir, "", 0, &mut files, &mut encoded)?;
    let bytes = rules::encode(files);
    // The runtime's own check, under the default limit.
    rules::check(&bytes, rules::DEFAULT_MAX_PAGE_BYTES).map_err(|broken| invalid(format!("the page in {}: {broken}", dir.display())))?;
    Ok(bytes)
}

/// Every file under `dir`, at `prefix` and its name; links and anything that is not a file or a
/// directory are refused, and the walk goes no deeper than a path may. `encoded` is what the
/// files read so far take in the section.
fn walk(source: &dyn Source, dir: &Path, prefix: &str, depth: usize, files: &mut Vec<PageFile>, encoded: &mut u64) -> io::Result<()> {
    let most = rules::DEFAULT_MAX_PAGE_BYTES as u64;
    for entry in source.entries(dir)? {
        let entry = entry?;
        let name = entry.name.into_string().map_err(|name| invalid(format!("{} in {} is not a name a page's file may have", name.to_string_lossy(), dir.display())))?;
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        let at = dir.join(&name);
        match entry.kind {
            Kind::Dir => {
                if depth + 1 >= rules::MOST_PARTS {
                    return Err(invalid(format!("{} is deeper than a page's path may go ({} parts)", at.display(), rules::MOST_PARTS)));
                }
                walk(source, &at, &path, depth + 1, files, encoded)?;
            }
            Kind::File => {
                if !rules::path_ok(&path) {
                    return Err(invalid(format!("{path} is not a path a page's file may have: 1 to {} parts, each 1 to {} letters, digits, dots, dashes or underscores, not starting with a dot", rules::MOST_PARTS, rules::MOST_PART_BYTES)));
                }
                if files.len() >= rules::MOST_FILES {
                    return Err(invalid(format!("the page holds more than {} files, the most a page may hold ({path} is one too many)", rules::MOST_FILES)));
                }
                let media_type = rules::media_type_of_name(&name).ok_or_else(|| invalid(format!("{path}: a page's file is named for what it is, and the end of this name is none of html, css, js, json, wasm, svg, png, jpg, webp, avif, gif, ico, woff2, txt or webmanifest")))?;
                let takes = framed_len(&path, media_type, entry.len);
                if encoded.saturating_add(takes) > most {
                    return Err(invalid(format!("the page's section comes to more than {most} bytes at {path}, more than a page may be by default (max_page_bytes)")));
                }
                // Read no more than the file said it held: what is left of the room is not more.
                let body = source.read(&at, entry.len)?;
                *encoded += framed_len(&path, media_type, body.len() as u64);
                files.push(PageFile { path, media_type: media_type.to_string(), body });
            }
            Kind::Other => return Err(invalid(format!("{} is neither a file nor a directory (a link is not followed)", at.display()))),
        }
    }
    Ok(())
}

/// `dir` and every directory under it.
fn list_dirs(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            out.push(entry.path());
            list_dirs(&entry.path(), out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ship_proto::page::Page as Archive;
    use ship_proto::Message;

    struct Dir(PathBuf);

    impl Dir {
        fn new(label: &str) -> Dir {
            let path = std::env::temp_dir().join(format!("ship-sdk-build-page-{}-{label}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Dir(path)
        }

        fn put(&self, path: &str, body: &[u8]) {
            let at = self.0.join(path);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, body).unwrap();
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_directory_packs_sorted_with_types_by_name() {
        let dir = Dir::new("packs");
        dir.put("index.html", b"<p>hi</p>");
        dir.put("js/app.js", b"1");
        dir.put("style.css", b"p{}");
        let bytes = Page::new(&dir.0).pack().unwrap();
        let page = Archive::decode(&*bytes).unwrap();
        let listed: Vec<(&str, &str)> = page.files.iter().map(|file| (file.path.as_str(), file.media_type.as_str())).collect();
        assert_eq!(listed, [("index.html", "text/html"), ("js/app.js", "text/javascript"), ("style.css", "text/css")]);
        // The same files again, written in another order: the same bytes.
        let again = Dir::new("packs-again");
        again.put("style.css", b"p{}");
        again.put("js/app.js", b"1");
        again.put("index.html", b"<p>hi</p>");
        assert_eq!(Page::new(&again.0).pack().unwrap(), bytes);
    }

    /// A source that makes up a flat directory of `count` files as it is asked for them, each
    /// `len` bytes long (the first one `index.html`), and counts the entries taken and the files
    /// read.
    struct Counted {
        count: usize,
        len: u64,
        first_len: u64,
        taken: std::rc::Rc<std::cell::Cell<usize>>,
        read: std::cell::RefCell<Vec<String>>,
    }

    impl Source for Counted {
        fn is_dir(&self, _: &Path) -> io::Result<bool> {
            Ok(true)
        }

        fn entries(&self, _: &Path) -> io::Result<Box<dyn Iterator<Item = io::Result<Entry>>>> {
            let (taken, len, first_len) = (self.taken.clone(), self.len, self.first_len);
            Ok(Box::new((0..self.count).map(move |n| {
                taken.set(taken.get() + 1);
                let name = if n == 0 { "index.html".to_string() } else { format!("f{n:06}.txt") };
                Ok(Entry { name: name.into(), kind: Kind::File, len: if n == 0 { first_len } else { len } })
            })))
        }

        fn read(&self, path: &Path, most: u64) -> io::Result<Vec<u8>> {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            self.read.borrow_mut().push(name.clone());
            Ok(vec![b'a'; most as usize])
        }
    }

    fn counted(count: usize, first_len: u64, len: u64) -> Counted {
        Counted { count, len, first_len, taken: Default::default(), read: Default::default() }
    }

    #[test]
    fn the_count_is_held_as_the_directory_is_read() {
        // A directory of 100,000 files: read as a stream, it stops at the 2,001st entry, having
        // read 2,000 files and opened none after.
        let source = counted(100_000, 1, 1);
        let refused = pack_from(&source, Path::new("page")).unwrap_err().to_string();
        assert!(refused.contains("more than 2000 files"), "{refused}");
        assert_eq!(source.taken.get(), 2001);
        assert_eq!(source.read.borrow().len(), 2000);
        // On the file system too.
        let many = Dir::new("many");
        many.put("index.html", b"");
        for n in 0..2000 {
            many.put(&format!("f{n:04}.txt"), b"");
        }
        assert!(Page::new(&many.0).pack().unwrap_err().to_string().contains("more than 2000 files"));
    }

    #[test]
    fn the_size_is_held_by_the_encoded_section_before_a_body_is_read() {
        // One file of exactly the size whose section is 4 MiB passes; one byte more is refused,
        // before its body is read.
        let most = rules::DEFAULT_MAX_PAGE_BYTES as u64;
        let fits = (most - 64..most).filter(|body| framed_len("index.html", "text/html", *body) <= most).max().unwrap();
        assert_eq!(framed_len("index.html", "text/html", fits), most);
        let exact = Dir::new("exact");
        exact.put("index.html", &vec![b'a'; fits as usize]);
        let bytes = Page::new(&exact.0).pack().unwrap();
        assert_eq!(bytes.len() as u64, most);
        assert!(rules::check(&bytes, rules::DEFAULT_MAX_PAGE_BYTES).is_ok());
        let over = Dir::new("over");
        over.put("index.html", &vec![b'a'; fits as usize + 1]);
        let refused = Page::new(&over.0).pack().unwrap_err().to_string();
        assert!(refused.contains("more than 4194304 bytes at index.html"), "{refused}");
        // A second file that would take the section past the line is never read.
        let source = counted(2, 3 << 20, 2 << 20);
        let refused = pack_from(&source, Path::new("page")).unwrap_err().to_string();
        assert!(refused.contains("at f000001.txt"), "{refused}");
        assert_eq!(*source.read.borrow(), ["index.html"]);
    }

    #[test]
    fn a_read_takes_no_more_than_the_file_said_it_held() {
        let dir = Dir::new("grew");
        dir.put("index.html", b"0123456789");
        assert_eq!(Files.read(&dir.0.join("index.html"), 10).unwrap(), b"0123456789");
        let refused = Files.read(&dir.0.join("index.html"), 5).unwrap_err().to_string();
        assert!(refused.contains("grew while it was read"), "{refused}");
        // A file said to hold five bytes is read no further than the sixth.
        struct Counting<'a>(&'a std::cell::Cell<usize>);
        impl Read for Counting<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = buf.len().min(1000 - self.0.get());
                buf[..n].fill(b'a');
                self.0.set(self.0.get() + n);
                Ok(n)
            }
        }
        let consumed = std::cell::Cell::new(0);
        assert!(read_at_most(Counting(&consumed), 5, Path::new("index.html")).is_err());
        assert!(consumed.get() <= 6, "{}", consumed.get());
    }

    #[test]
    fn a_page_directory_that_is_a_link_is_refused_however_it_is_spelled() {
        let real = Dir::new("real");
        real.put("index.html", b"");
        assert!(Page::new(&real.0).pack().is_ok());
        let link = std::env::temp_dir().join(format!("ship-sdk-build-page-{}-link", std::process::id()));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&real.0, &link).unwrap();
        let spellings = [link.clone(), PathBuf::from(format!("{}/", link.display())), PathBuf::from(format!("{}/.", link.display())), PathBuf::from(format!("{}//./", link.display()))];
        let refused: Vec<String> = spellings.iter().map(|at| Page::new(at).pack().map(|_| "taken".to_string()).unwrap_or_else(|e| e.to_string())).collect();
        let _ = std::fs::remove_file(&link);
        for (at, words) in spellings.iter().zip(refused) {
            assert!(words.contains("a link is not followed"), "{}: {words}", at.display());
        }
    }

    #[test]
    fn what_the_rules_refuse_is_refused_at_build_time() {
        let no_index = Dir::new("no-index");
        no_index.put("app.js", b"1");
        assert!(Page::new(&no_index.0).pack().unwrap_err().to_string().contains("has no index.html"));
        let unknown = Dir::new("unknown");
        unknown.put("index.html", b"");
        unknown.put("tool.exe", b"");
        assert!(Page::new(&unknown.0).pack().unwrap_err().to_string().contains("tool.exe"));
        let reserved = Dir::new("reserved");
        reserved.put("index.html", b"");
        reserved.put("_ship/x.js", b"");
        assert!(Page::new(&reserved.0).pack().unwrap_err().to_string().contains("which is the ship's"));
        let hidden = Dir::new("hidden");
        hidden.put("index.html", b"");
        hidden.put(".secret.txt", b"");
        assert!(Page::new(&hidden.0).pack().unwrap_err().to_string().contains(".secret.txt"));
    }
}
