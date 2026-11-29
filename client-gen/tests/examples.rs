//! The generator over the real agents' modules: the checked-in examples in `clients/ts/generated`
//! are what it writes now, the same bytes come out each time and from a module or its section
//! alike, and the command line writes, checks and refuses as it says.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use ship_client_gen::{description_of, generate, RUNTIME_HALF};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

/// Build the kernel and the agents once per test run, and return the path of one of them.
fn module(name: &str) -> PathBuf {
    static BUILT: OnceLock<()> = OnceLock::new();
    BUILT.get_or_init(|| {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let status = Command::new(cargo)
            .current_dir(workspace())
            .args(["build", "-p", "kernel", "-p", "counter", "-p", "tally", "-p", "guestbook", "-p", "kit", "--release"])
            .args(["--target", "wasm32-unknown-unknown", "--target-dir", "target/wasm"])
            .status()
            .expect("run cargo");
        assert!(status.success(), "building the kernel and agents failed");
    });
    workspace().join(format!("target/wasm/wasm32-unknown-unknown/release/{name}.wasm"))
}

fn client(agent: &str) -> String {
    let module = fs::read(module(agent)).unwrap();
    generate(description_of(&module).unwrap(), agent).unwrap()
}

#[test]
fn the_checked_in_examples_are_what_the_generator_writes() {
    for agent in ["guestbook", "kit"] {
        let path = workspace().join(format!("clients/ts/generated/{agent}.ts"));
        let on_disk = fs::read_to_string(&path).unwrap();
        assert!(on_disk == client(agent), "{} differs from a fresh run: run `cargo run -p ship-client-gen -- target/wasm/wasm32-unknown-unknown/release/{agent}.wasm --out <dir>` and copy {agent}.ts in", path.display());
    }
    assert_eq!(RUNTIME_HALF, fs::read_to_string(workspace().join("clients/ts/ship.ts")).unwrap());
}

#[test]
fn a_module_and_its_section_give_the_same_bytes_every_time() {
    for agent in ["guestbook", "kit"] {
        let module = fs::read(module(agent)).unwrap();
        let section = description_of(&module).unwrap().to_vec();
        let first = generate(&section, agent).unwrap();
        for _ in 0..3 {
            assert_eq!(generate(&section, agent).unwrap(), first);
            assert_eq!(generate(description_of(&module).unwrap(), agent).unwrap(), first);
        }
        // No absolute path, and nothing of the machine it ran on.
        assert!(!first.contains(&*workspace().to_string_lossy()));
        assert!(first.is_ascii());
    }
}

#[test]
fn the_generated_code_has_no_any() {
    for agent in ["guestbook", "kit"] {
        let text = client(agent);
        for line in text.lines() {
            let code = line.trim_start();
            if code.starts_with("//") || code.starts_with("/**") || code.starts_with('*') {
                continue;
            }
            // A property may be named `any` (the kit's field); only what comes after its name is a type.
            let types = code.split_once(": ").map_or(code, |(_, types)| types);
            let words: Vec<&str> = types.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').collect();
            assert!(!words.contains(&"any"), "{agent}: {line}");
            assert!(!code.starts_with("import") && !code.contains("require("), "{agent}: {line}");
        }
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let path = std::env::temp_dir().join(format!("urbit-wasm-{}-client-gen-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The command line, run: its exit code and what it said.
fn cli(args: &[&std::ffi::OsStr]) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_ship-client-gen")).args(args).output().unwrap();
    (output.status.code().unwrap(), String::from_utf8_lossy(&output.stderr).into_owned())
}

#[test]
fn the_command_line_writes_both_files_checks_them_and_refuses() {
    let dir = TempDir::new("cli");
    let out = dir.0.join("out");
    let guestbook = module("guestbook");
    let (code, said) = cli(&[guestbook.as_os_str(), "--out".as_ref(), out.as_os_str()]);
    assert_eq!((code, said.as_str()), (0, ""));
    assert_eq!(fs::read_to_string(out.join("guestbook.ts")).unwrap(), client("guestbook"));
    assert_eq!(fs::read_to_string(out.join("ship.ts")).unwrap(), RUNTIME_HALF);
    // The description's bytes, as a ship serves them, under a name given.
    let section = dir.0.join("Described.bin");
    fs::write(&section, description_of(&fs::read(&guestbook).unwrap()).unwrap()).unwrap();
    let (code, _) = cli(&[section.as_os_str(), "--out".as_ref(), out.as_os_str(), "--name".as_ref(), "guestbook".as_ref(), "--check".as_ref()]);
    assert_eq!(code, 0);
    // --check writes nothing and says what differs.
    fs::write(out.join("ship.ts"), "changed").unwrap();
    let (code, said) = cli(&[guestbook.as_os_str(), "--out".as_ref(), out.as_os_str(), "--check".as_ref()]);
    assert_eq!(code, 1);
    assert!(said.contains("ship.ts differs from what the generator writes"), "{said}");
    assert_eq!(fs::read_to_string(out.join("ship.ts")).unwrap(), "changed");
    fs::remove_file(out.join("guestbook.ts")).unwrap();
    let (code, said) = cli(&[guestbook.as_os_str(), "--out".as_ref(), out.as_os_str(), "--check".as_ref()]);
    assert_eq!(code, 1);
    assert!(said.contains("guestbook.ts differs"), "{said}");
    // Refusals: exit 2, with why.
    let (code, said) = cli(&[section.as_os_str(), "--out".as_ref(), out.as_os_str()]);
    assert_eq!(code, 2);
    assert_eq!(said, "ship-client-gen: \"Described\" is not an agent's name: 1 to 64 lower-case letters, digits and '-', starting with a letter (it is the input's file name: give one with --name)\n");
    let (code, said) = cli(&[module("counter").as_os_str(), "--out".as_ref(), out.as_os_str()]);
    assert_eq!((code, said.as_str()), (2, "ship-client-gen: the module has no ship.api.v1 section: its agent does not describe its interfaces\n"));
    let huge = dir.0.join("huge.wasm");
    fs::write(&huge, vec![0u8; ship_client_gen::MOST_MODULE_BYTES + 1]).unwrap();
    let (code, said) = cli(&[huge.as_os_str(), "--out".as_ref(), out.as_os_str()]);
    assert_eq!((code, said), (2, format!("ship-client-gen: {} is larger than {} bytes, more than the generator reads\n", huge.display(), ship_client_gen::MOST_MODULE_BYTES)));
    let (code, said) = cli(&[guestbook.as_os_str()]);
    assert_eq!((code, said.as_str()), (2, "ship-client-gen: usage: ship-client-gen <module.wasm | description> --out <dir> [--name <agent>] [--check] [--no-runtime]\n"));
    let (code, said) = cli(&[guestbook.as_os_str(), guestbook.as_os_str(), "--out".as_ref(), out.as_os_str()]);
    assert_eq!(code, 2);
    assert!(said.starts_with("ship-client-gen: one input at a time"), "{said}");
    let (code, said) = cli(&[guestbook.as_os_str(), "--out".as_ref(), out.as_os_str(), "--force".as_ref()]);
    assert_eq!(code, 2);
    assert!(said.starts_with("ship-client-gen: \"--force\" is not a flag this takes"), "{said}");
    let missing = dir.0.join("missing.wasm");
    let (code, said) = cli(&[missing.as_os_str(), "--out".as_ref(), out.as_os_str()]);
    assert_eq!(code, 2);
    assert!(said.starts_with(&format!("ship-client-gen: cannot read {}: ", missing.display())), "{said}");
}

#[test]
fn the_checked_in_examples_pass_the_command_lines_own_check() {
    // As the README shows it: only the agents' files, since the runtime half is clients/ts/ship.ts.
    let out = workspace().join("clients/ts/generated");
    for agent in ["guestbook", "kit"] {
        let (code, said) = cli(&[module(agent).as_os_str(), "--out".as_ref(), out.as_os_str(), "--check".as_ref(), "--no-runtime".as_ref()]);
        assert_eq!((code, said.as_str()), (0, ""), "{agent}");
    }
}

#[test]
fn the_command_line_writes_only_the_agents_file_when_told_and_never_two_files_of_one_name() {
    let dir = TempDir::new("cli-names");
    let out = dir.0.join("out");
    let guestbook = module("guestbook");
    let (code, _) = cli(&[guestbook.as_os_str(), "--out".as_ref(), out.as_os_str(), "--no-runtime".as_ref()]);
    assert_eq!(code, 0);
    assert!(out.join("guestbook.ts").exists());
    assert!(!out.join("ship.ts").exists());
    // An agent named ship would make its file the runtime half's: refused before anything is written.
    let named_ship = dir.0.join("ship.wasm");
    fs::copy(&guestbook, &named_ship).unwrap();
    let elsewhere = dir.0.join("elsewhere");
    for args in [vec![named_ship.as_os_str(), "--out".as_ref(), elsewhere.as_os_str()], vec![guestbook.as_os_str(), "--out".as_ref(), elsewhere.as_os_str(), "--name".as_ref(), "ship".as_ref()]] {
        let (code, said) = cli(&args);
        assert_eq!((code, said.as_str()), (2, "ship-client-gen: the agent's file would be ship.ts, which is the runtime half's name: give another with --name\n"));
        assert!(!elsewhere.exists());
    }
}

#[cfg(unix)]
#[test]
fn the_command_line_replaces_a_link_instead_of_writing_through_it_and_says_when_it_cannot_read() {
    let dir = TempDir::new("cli-links");
    let out = dir.0.join("out");
    fs::create_dir_all(&out).unwrap();
    let target = dir.0.join("outside.txt");
    fs::write(&target, "keep me").unwrap();
    std::os::unix::fs::symlink(&target, out.join("guestbook.ts")).unwrap();
    std::os::unix::fs::symlink(&target, out.join("ship.ts")).unwrap();
    let guestbook = module("guestbook");
    let (code, _) = cli(&[guestbook.as_os_str(), "--out".as_ref(), out.as_os_str()]);
    assert_eq!(code, 0);
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep me");
    assert!(!fs::symlink_metadata(out.join("guestbook.ts")).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_to_string(out.join("guestbook.ts")).unwrap(), client("guestbook"));
    assert_eq!(fs::read_to_string(out.join("ship.ts")).unwrap(), RUNTIME_HALF);
    assert!(fs::read_dir(&out).unwrap().all(|entry| !entry.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
    // --check: a file longer than what is expected differs, a file that cannot be read is an error.
    let mut longer = RUNTIME_HALF.to_string();
    longer.push_str("more");
    fs::write(out.join("ship.ts"), &longer).unwrap();
    let (code, said) = cli(&[guestbook.as_os_str(), "--out".as_ref(), out.as_os_str(), "--check".as_ref()]);
    assert_eq!(code, 1, "{said}");
    fs::remove_file(out.join("ship.ts")).unwrap();
    fs::create_dir(out.join("ship.ts")).unwrap();
    let (code, said) = cli(&[guestbook.as_os_str(), "--out".as_ref(), out.as_os_str(), "--check".as_ref()]);
    assert_eq!(code, 2, "{said}");
    assert!(said.starts_with(&format!("ship-client-gen: cannot read {}: ", out.join("ship.ts").display())), "{said}");
    // Writing over a directory cannot be done either.
    let (code, said) = cli(&[guestbook.as_os_str(), "--out".as_ref(), out.as_os_str()]);
    assert_eq!(code, 2, "{said}");
    assert!(said.starts_with(&format!("ship-client-gen: cannot write {}: ", out.join("ship.ts").display())), "{said}");
}
