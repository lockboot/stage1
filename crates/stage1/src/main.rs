// SPDX-License-Identifier: MIT OR Apache-2.0

use anyhow::{anyhow, Context, Result};
use lockboot_http::net::{SystemClock, TcpConnector};
use lockboot_http::{Client, Error as HttpError, Sink};
use lockboot_metadata::{admit, resolve, Arch, Fetch, Stage, UserData};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
mod bootdisk;

use vaportpm_attest as tpm;
use vaportpm_attest::{PcrOps, Tpm};

const TMP_DIR: &str = "/tmp";

// stage1 measures only loaded code: PCR 14 = SHA-256 of the stage2 binary, nothing else.
// Config (and the admission pin/key) is left for the app to measure if it cares.
const PCR_BINARY: u8 = 14;

fn main() {
    // Single failure path: any error OR panic converges on `poweroff()`. As PID 1 an
    // unhandled panic aborts into a kernel panic and skips the log-drain wait; route it
    // through the same shutdown so it fails closed and its logs reach the serial console.
    std::panic::set_hook(Box::new(|info| {
        eprintln!("stage1: PANIC: {info}");
        let _ = io::stderr().flush();
        poweroff();
    }));

    let result = main_inner();

    // Flush output before exiting (especially important when running as PID 1)
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();

    // Handle errors explicitly to ensure stderr is flushed before exit
    if let Err(e) = result {
        eprintln!("Error: {:#}", e);
        let _ = io::stderr().flush();
        poweroff();
    }
}

fn main_inner() -> Result<()> {
    // A user-data document piped on stdin wins over everything (the Unix way): stage0
    // passes no args to stage1, and stage1 takes no config flags -- pipe whatever you
    // want in (`stage1 < user-data.json`). In production, PID 1's stdin is the console
    // (a tty), so this is skipped and the cloud metadata service is used instead.
    if let Some(bytes) = stdin_config()? {
        return stage2(parse_json_to_config(bytes)?);
    }

    // --attest is a standalone diagnostic (print a TPM attestation and exit).
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--attest") {
        let nonce = if args.len() > 2 {
            args[2].as_bytes().to_vec()
        } else {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("System time before UNIX epoch")
                .as_secs()
                .to_string()
                .into_bytes()
        };
        println!("{}", tpm::attest(&nonce, &bootdisk::boot_disk()?)?);
        return Ok(());
    }

    // Default (and the PID-1 boot path): fetch the user-data doc from cloud metadata.
    stage2(fetch_cloud_metadata()?)
}

/// A user-data document piped on stdin, or `None` when nothing is piped. Only reads when
/// fd 0 is a pipe or a regular file -- never a tty/char device (the PID-1 console) -- so
/// it can never block waiting for input that will not come.
fn stdin_config() -> Result<Option<Vec<u8>>> {
    let fd = io::stdin().as_raw_fd();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Ok(None);
    }
    let kind = st.st_mode & libc::S_IFMT;
    if kind != libc::S_IFREG && kind != libc::S_IFIFO {
        return Ok(None); // tty / char device / socket -> not a piped config
    }
    let mut buf = Vec::new();
    io::stdin()
        .read_to_end(&mut buf)
        .context("read config from stdin")?;
    if buf.is_empty() {
        return Ok(None);
    }
    log_hash("stdin", &buf);
    Ok(Some(buf))
}

/// Get kernel-style timestamp string: [    2.231397]
/// Uses clock_gettime with CLOCK_BOOTTIME for accurate system uptime
fn kts() -> String {
    unsafe {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // CLOCK_BOOTTIME = time since boot including suspend time
        if libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) == 0 {
            let secs = ts.tv_sec as u64;
            let micros = (ts.tv_nsec / 1000) as u32;
            return format!("[{:>5}.{:06}]", secs, micros);
        }
    }
    // Fallback if clock_gettime fails
    "[    ?.??????]".to_string()
}

/// Macro for eprintln with kernel-style timestamp
macro_rules! ktseprintln {
    ($($arg:tt)*) => {
        eprintln!("{} stage1: {}", kts(), format_args!($($arg)*))
    };
}

/// Compute SHA256 hash of one or more byte slices
macro_rules! sha256 {
    ($($item:expr),+ $(,)?) => {{
        let mut hasher = Sha256::new();
        $(hasher.update($item);)+
        <[u8; 32]>::from(hasher.finalize())
    }};
}

/// Check if running as root (UID == 0)
fn is_root() -> bool {
    unsafe { libc::getuid() == 0 }
}

fn is_pid1() -> bool {
    std::process::id() == 1
}

fn poweroff() {
    if is_pid1() {
        unsafe {
            libc::sync();
            thread::sleep(Duration::from_secs(60));
            libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
        }
    } else {
        std::process::exit(1);
    }
}

struct ParsedData {
    raw_json: Vec<u8>,
}

fn parse_json_to_config(data: Vec<u8>) -> Result<ParsedData> {
    // Validate it is a well-formed user-data document up front (clear early error), then keep the
    // raw bytes: resolution works on a `serde_json::Value` so it can deep-merge signed manifests.
    let _: UserData = serde_json::from_slice(&data).context("Failed to parse JSON")?;
    Ok(ParsedData { raw_json: data })
}

/// Quote the pre-exec PCR state, binding the about-to-run binary via extra_data (PCR 14
/// does not yet contain it). Code only — config is deliberately not bound.
fn generate_pre_execution_attestation(binary_sha256: &[u8; 32]) -> Result<()> {
    let path = format!("{}/stage1.attest", TMP_DIR);
    let contents = tpm::attest(binary_sha256, &bootdisk::boot_disk()?)?;
    fs::write(&path, contents).context(format!("Failed to write attestation to {}", &path))?;
    Ok(())
}

/// Extend PCR 14 with the stage2 binary hash — the only thing stage1 measures.
fn extend_pcrs(binary_sha256: &[u8; 32]) -> Result<()> {
    let mut tpm = Tpm::open()?;
    tpm.pcr_extend(PCR_BINARY, binary_sha256)?;
    Ok(())
}

fn stage2(parsed: ParsedData) -> Result<()> {
    let (staged, args, stdin_config) = resolve_payload(&parsed.raw_json)?;

    if is_root() {
        generate_pre_execution_attestation(&staged.sha256)?;
        extend_pcrs(&staged.sha256)?;
    }

    execute_binary(&staged.fd, &args, &stdin_config)?;
    Ok(())
}

/// The resolver's network and log. Errors are strings so a cause chain is logged whole.
struct Net;

impl Fetch for Net {
    type Error = String;
    fn fetch(&mut self, url: &str) -> Result<Vec<u8>, String> {
        download_binary(url).map_err(|e| format!("{e:#}"))
    }
    fn log(&mut self, msg: std::fmt::Arguments<'_>) {
        ktseprintln!("{msg}");
    }
}

/// Resolve `_stage2.<arch>` to a concrete payload (following signed manifests) and admit it, both in
/// lockboot-metadata. The payload is streamed into a sealed memfd and admitted by the digest of what
/// that holds. Returns the payload, its argv, and the JSON handed to stage2 on stdin (the merged
/// doc, or, when no manifest was resolved, the received bytes unchanged).
fn resolve_payload(raw_json: &[u8]) -> Result<(Staged, Vec<String>, Vec<u8>)> {
    let arch = Arch::current().ok_or_else(|| anyhow!("unsupported architecture"))?;
    let r =
        resolve(raw_json, Stage::Stage2, arch, &mut Net).map_err(|e| anyhow!("_stage2: {e}"))?;
    let admitted = admit(&r, Stage::Stage2, &mut Net, |_, url| {
        let staged = download_to_memfd(url).map_err(|e| format!("{e:#}"))?;
        let sha256 = staged.sha256;
        Ok((staged, sha256))
    })
    .map_err(|e| anyhow!("_stage2: {e}"))?;
    // Signed args are a JSON array of strings, and override inline ones.
    let args = match admitted.signed_args {
        Some(bytes) => {
            serde_json::from_slice(&bytes).context("signed args must be a JSON array of strings")?
        }
        None => r.payload.args.unwrap_or_default(),
    };
    Ok((admitted.payload, args, r.document))
}

fn log_hash(label: &str, data: &[u8]) {
    ktseprintln!("{} sha256={}", label, hex::encode(sha256!(data)));
}

/// Each connect, send and receive: a metadata service or mirror that stops answering fails the
/// request instead of hanging the boot (stage0 uses the same per-operation budget).
const NET: TcpConnector = TcpConnector {
    timeout: Duration::from_secs(10),
};

fn http_err(e: HttpError) -> anyhow::Error {
    anyhow!("{e}")
}

/// The shared HTTP/1.1 + TLS 1.3 client (lockboot-http, the same code stage0 runs).
fn http_client() -> Result<Client> {
    Client::new("stage1", Arc::new(SystemClock)).map_err(http_err)
}

/// The user-data document from this cloud's metadata service.
fn fetch_cloud_metadata() -> Result<ParsedData> {
    let (provider, data) =
        lockboot_userdata::fetch(&http_client()?, &mut NET.clone()).map_err(|e| anyhow!(e))?;
    log_hash(&format!("user-data from {}", provider.name()), &data);
    parse_json_to_config(data)
}

/// GET `url` (following redirects) and require a 2xx response. Any host may serve the bytes:
/// they are admitted by pin or signature afterwards.
fn download_binary(url: &str) -> Result<Vec<u8>> {
    let binary_data = http_client()?
        .get(&mut NET.clone(), url)
        .map_err(http_err)
        .context("Failed to download binary")?;
    log_hash(url, &binary_data);
    Ok(binary_data)
}

/// An admitted-or-candidate stage2 payload: a sealed executable memfd and the sha256 of exactly
/// the bytes in it.
struct Staged {
    fd: OwnedFd,
    sha256: [u8; 32],
}

/// Body sink that writes into a memfd and hashes the same bytes as it goes. Only this process
/// holds the fd until it is sealed, so the digest is of exactly what the memfd contains.
struct MemfdSink {
    fd: RawFd,
    hasher: Sha256,
}

impl Sink for MemfdSink {
    fn write(&mut self, data: &[u8]) -> Result<(), HttpError> {
        write_all_fd(self.fd, data).map_err(|e| HttpError::Sink(format!("memfd: {e}")))?;
        self.hasher.update(data);
        Ok(())
    }
}

/// Stream `url` straight into a new executable memfd (no intermediate buffer), then seal it.
/// The payload is held in memory once, as the file stage2 is exec'd from.
fn download_to_memfd(url: &str) -> Result<Staged> {
    let fd = create_memfd("stage2", /*exec=*/ true)?;
    let mut sink = MemfdSink {
        fd: fd.as_raw_fd(),
        hasher: Sha256::new(),
    };
    http_client()?
        .get_into(&mut NET.clone(), url, &mut sink)
        .map_err(http_err)
        .context("Failed to download binary")?;
    let sha256 = <[u8; 32]>::from(sink.hasher.finalize());
    seal_memfd(&fd)?;
    ktseprintln!("{url} sha256={}", hex::encode(sha256));
    Ok(Staged { fd, sha256 })
}

// Linux 6.3+: ask for an executable memfd explicitly (hardened kernels default new
// memfds to non-executable). Older kernels reject the flag with EINVAL, so we retry
// without it. Kept local because older libc releases don't export the constant.
const MFD_EXEC: libc::c_uint = 0x0010;

/// A new anonymous in-memory file (never a named path), sealable; executable when `exec`.
fn create_memfd(name: &str, exec: bool) -> Result<OwnedFd> {
    let cname = CString::new(name).expect("memfd name has no interior NUL");
    let base: libc::c_uint = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    let mut raw =
        unsafe { libc::memfd_create(cname.as_ptr(), base | if exec { MFD_EXEC } else { 0 }) };
    if raw < 0 && exec && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
        // Pre-6.3 kernel: no MFD_EXEC. New memfds are executable by default there.
        raw = unsafe { libc::memfd_create(cname.as_ptr(), base) };
    }
    if raw < 0 {
        return Err(io::Error::last_os_error()).context("memfd_create");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Write all of `data` to `fd`.
fn write_all_fd(fd: RawFd, data: &[u8]) -> io::Result<()> {
    let mut rest = data;
    while !rest.is_empty() {
        let n = unsafe { libc::write(fd, rest.as_ptr() as *const libc::c_void, rest.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        rest = &rest[n as usize..];
    }
    Ok(())
}

/// Make the memfd's contents immutable: no writable mmap is outstanding (it is only written via
/// write(2)), so F_SEAL_WRITE takes. SHRINK/GROW/SEAL lock the size and the seal set itself.
fn seal_memfd(fd: &OwnedFd) -> Result<()> {
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error()).context("F_ADD_SEALS on payload");
    }
    Ok(())
}

/// Build a NULL-terminated C array from owned CStrings (the CStrings must outlive it).
fn null_terminated(v: &[CString]) -> Vec<*const libc::c_char> {
    v.iter()
        .map(|c| c.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect()
}

/// Exec the stage2 payload from a sealed, anonymous memfd (nothing on any named path):
/// the bytes measured into PCR 14 are sealed immutable and are exactly what runs. Config
/// (the raw user-data JSON) is delivered on stdin from a second memfd -- a universal
/// channel that needs no extra-fd convention (which trips up runtimes like Bun/Node
/// single-file executables) and, being an in-memory file, has no pipe-size limit.
fn execute_binary(exe: &OwnedFd, args: &[String], json_config: &[u8]) -> Result<()> {
    let cfg = create_memfd("stage2-config", /*exec=*/ false)?;
    write_all_fd(cfg.as_raw_fd(), json_config).context("write config memfd")?;
    if unsafe { libc::lseek(cfg.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
        return Err(io::Error::last_os_error()).context("rewind config memfd");
    }
    if unsafe { libc::dup2(cfg.as_raw_fd(), 0) } < 0 {
        return Err(io::Error::last_os_error()).context("wire config memfd to stdin");
    }

    // argv[0] = "stage2", then the (signed or inline) args; envp = inherited environment.
    let argv_owned: Vec<CString> = std::iter::once("stage2".to_string())
        .chain(args.iter().cloned())
        .map(|s| CString::new(s).map_err(|_| anyhow!("stage2 argument has an interior NUL")))
        .collect::<Result<_>>()?;
    let envp_owned: Vec<CString> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let mut kv = k;
            kv.push("=");
            kv.push(v);
            CString::new(kv.into_vec()).ok()
        })
        .collect();
    let argv = null_terminated(&argv_owned);
    let envp = null_terminated(&envp_owned);
    let empty = CString::new("").unwrap();

    ktseprintln!("exec stage2 (sealed memfd, config on stdin): {:?}", args);

    // execveat(fd, "", ..., AT_EMPTY_PATH) execs the fd directly -- no /proc dependency,
    // unlike glibc's fexecve fallback. Only returns on failure.
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            exe.as_raw_fd(),
            empty.as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
            libc::AT_EMPTY_PATH,
        );
    }
    Err(anyhow!(
        "execveat stage2 failed: {}",
        io::Error::last_os_error()
    ))
}
