//! `ship-client-gen <module.wasm | description> --out <dir> [--name <agent>] [--check] [--no-runtime]`
//!
//! Writes `<dir>/<agent>.ts`, the TypeScript client for the agent whose description is given (a
//! built module, whose `ship.api.v1` section is read, or the description's bytes, as a ship
//! serves them at `GET /agents/<agent>/api`), and `<dir>/ship.ts`, the runtime half it takes
//! (left out with `--no-runtime`). The agent's name is `--name`, or else the input's file name
//! without its extension. Each file is written to a fresh file in `<dir>` and renamed into
//! place, so a link already at its name is replaced, not followed. With `--check` it writes
//! nothing, and exits 1 if a file on disk differs from what it would write. It exits 2 when it
//! cannot do what it was asked, saying why.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ship_client_gen::{check_agent_name, description_of, generate, Refused, MOST_MODULE_BYTES, RUNTIME_HALF, RUNTIME_HALF_FILE};

const USAGE: &str = "usage: ship-client-gen <module.wasm | description> --out <dir> [--name <agent>] [--check] [--no-runtime]";

struct Args {
    input: PathBuf,
    out: PathBuf,
    name: Option<String>,
    check: bool,
    runtime: bool,
}

fn args() -> Result<Args, String> {
    let mut input = None;
    let mut out = None;
    let mut name = None;
    let mut check = false;
    let mut runtime = true;
    let mut given = std::env::args_os().skip(1);
    while let Some(arg) = given.next() {
        match arg.to_str() {
            Some("--out") => out = Some(PathBuf::from(given.next().ok_or("--out needs a directory")?)),
            Some("--name") => name = Some(given.next().and_then(|name| name.into_string().ok()).ok_or("--name needs an agent's name")?),
            Some("--check") => check = true,
            Some("--no-runtime") => runtime = false,
            Some("--help" | "-h") => return Err(USAGE.into()),
            Some(flag) if flag.starts_with("--") => return Err(format!("{flag:?} is not a flag this takes\n{USAGE}")),
            _ if input.is_none() => input = Some(PathBuf::from(arg)),
            _ => return Err(format!("one input at a time\n{USAGE}")),
        }
    }
    Ok(Args { input: input.ok_or(USAGE)?, out: out.ok_or(USAGE)?, name, check, runtime })
}

/// The input, read whole, refusing one larger than any module the generator reads.
fn read(path: &Path) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MOST_MODULE_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() > MOST_MODULE_BYTES {
        return Err(format!("{} is larger than {MOST_MODULE_BYTES} bytes, more than the generator reads", path.display()));
    }
    Ok(bytes)
}

/// Whether the file at `path` holds exactly `text`, reading at most one byte more than it. A
/// file that is not there differs; any other trouble reading it is an error.
fn same(path: &Path, text: &str) -> Result<bool, String> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let mut bytes = Vec::new();
    file.take(text.len() as u64 + 1).read_to_end(&mut bytes).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(bytes == text.as_bytes())
}

/// Write `text` to a fresh file beside `path` and rename it into place: a link at `path` is
/// replaced, never followed, and no half-written file is left at `path`.
fn replace(path: &Path, text: &str) -> Result<(), String> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let stem = path.file_name().and_then(|name| name.to_str()).unwrap_or("out");
    for attempt in 0..100u32 {
        let fresh = dir.join(format!(".{stem}.{}.{attempt}.tmp", std::process::id()));
        let file = std::fs::OpenOptions::new().write(true).create_new(true).open(&fresh);
        let mut file = match file {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot write {}: {e}", fresh.display())),
        };
        let written = std::io::Write::write_all(&mut file, text.as_bytes()).and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = written.and_then(|()| std::fs::rename(&fresh, path)) {
            let _ = std::fs::remove_file(&fresh);
            return Err(format!("cannot write {}: {e}", path.display()));
        }
        return Ok(());
    }
    Err(format!("cannot find a fresh name to write {} through", path.display()))
}

fn run() -> Result<ExitCode, String> {
    let args = args()?;
    let name = match &args.name {
        Some(name) => name.clone(),
        None => args.input.file_stem().and_then(|stem| stem.to_str()).unwrap_or_default().to_string(),
    };
    check_agent_name(&name).map_err(|Refused(why)| if args.name.is_none() { format!("{why} (it is the input's file name: give one with --name)") } else { why })?;
    // The runtime half is ship.ts: an agent's file of that name would be the runtime half's.
    if format!("{name}.ts") == RUNTIME_HALF_FILE {
        return Err(format!("the agent's file would be {RUNTIME_HALF_FILE}, which is the runtime half's name: give another with --name"));
    }
    let input = read(&args.input)?;
    let description = description_of(&input).map_err(|Refused(why)| why)?;
    let client = generate(description, &name).map_err(|Refused(why)| why)?;
    let mut files = vec![(args.out.join(format!("{name}.ts")), client.as_str())];
    if args.runtime {
        files.push((args.out.join(RUNTIME_HALF_FILE), RUNTIME_HALF));
    }
    if args.check {
        let mut differ = false;
        for (path, text) in &files {
            if !same(path, text)? {
                eprintln!("ship-client-gen: {} differs from what the generator writes", path.display());
                differ = true;
            }
        }
        return Ok(if differ { ExitCode::from(1) } else { ExitCode::SUCCESS });
    }
    std::fs::create_dir_all(&args.out).map_err(|e| format!("cannot make {}: {e}", args.out.display()))?;
    for (path, text) in &files {
        replace(path, text)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(why) => {
            eprintln!("ship-client-gen: {why}");
            ExitCode::from(2)
        }
    }
}
