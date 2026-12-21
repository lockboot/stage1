// SPDX-License-Identifier: MIT OR Apache-2.0

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use lockboot_http::net::{SystemClock, TcpConnector};
use lockboot_http::{Client, Error as HttpError, Method, Sink};
use lockboot_metadata::{resolve, substitute, Admit, Arch, Fetch, Stage, UrlList, UserData};
use lockboot_sign::{verify, verify_digest, Domain};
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

const EC2_TOKEN_URL: &str = "http://169.254.169.254/latest/api/token";
const EC2_METADATA_URL: &str = "http://169.254.169.254/latest/user-data";
const GCP_METADATA_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/attributes/user-data";
const AZURE_METADATA_URL: &str =
    "http://169.254.169.254/metadata/instance/compute/userData?api-version=2021-02-01&format=text";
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

/// Download the first URL that responds (fallback across mirrors for resiliency).
fn download_first(urls: &[String]) -> Result<Vec<u8>> {
    let mut last: Option<anyhow::Error> = None;
    for url in urls {
        match download_binary(url) {
            Ok(bytes) => return Ok(bytes),
            Err(e) => {
                ktseprintln!("url unavailable: {url} ({e:#})");
                last = Some(e);
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("no url provided")))
}

/// Fetch + verify signed remote args (a JSON string array) against `pubkey`, returning
/// argv that overrides inline args. Signature from `args_sig_url`, else `<args_url>.sig`.
fn fetch_signed_args(
    args_url: &UrlList,
    args_sig_url: Option<&UrlList>,
    pubkey: &str,
    payload_hash: &str,
) -> Result<Vec<String>> {
    let args_urls = substitute(args_url, payload_hash);
    let args_sig_urls = match args_sig_url {
        Some(u) => substitute(u, payload_hash),
        None => args_urls.iter().map(|u| format!("{u}.sig")).collect(),
    };
    let args_bytes = download_first(&args_urls)?;
    let signature = download_first(&args_sig_urls)?;
    verify(pubkey, Domain::Stage2Args, &args_bytes, &signature)
        .map_err(|m| anyhow!("signed args verification failed: {m}"))?;
    let args: Vec<String> = serde_json::from_slice(&args_bytes)
        .context("signed args must be a JSON array of strings")?;
    ktseprintln!("args: {} signed (ed25519)", args.len());
    Ok(args)
}

/// Try each payload URL until one downloads and admits (mirrors are safe — every
/// candidate must still pass the same pin/signature).
fn admit_payload(urls: &[String], mode: &Admit) -> Result<(Staged, Option<Vec<String>>)> {
    let mut last: Option<anyhow::Error> = None;
    for url in urls {
        match admit_from(url, mode) {
            Ok(result) => return Ok(result),
            Err(e) => {
                ktseprintln!("payload url rejected: {url} ({e:#})");
                last = Some(e);
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("no payload url provided")))
}

/// Download one payload candidate into a sealed memfd and run admission control on its digest
/// (a GATE — never measured).
fn admit_from(url: &str, mode: &Admit) -> Result<(Staged, Option<Vec<String>>)> {
    let staged = download_to_memfd(url)?;
    let hash = hex::encode(staged.sha256);
    let mut signed_args = None;
    match mode {
        Admit::Sha256(expected) => {
            if !hash.eq_ignore_ascii_case(expected) {
                return Err(anyhow!(
                    "SHA256 checksum mismatch!\nExpected: {expected}\nActual:   {hash}"
                ));
            }
            ktseprintln!("verified: sha256:{hash} (sha256 pin)");
        }
        Admit::Ed25519 {
            pubkey,
            sig_url,
            args_url,
            args_sig_url,
        } => {
            let sig_urls = match sig_url {
                Some(u) => substitute(u, &hash),
                None => vec![format!("{url}.sig")],
            };
            let signature = download_first(&sig_urls)?;
            verify_digest(pubkey, Domain::Stage2Payload, &staged.sha256, &signature)
                .map_err(|m| anyhow!("ed25519 verification failed: {m}"))?;
            ktseprintln!("verified: sha256:{hash} (ed25519 key:{pubkey})");
            if let Some(au) = args_url {
                signed_args = Some(fetch_signed_args(au, args_sig_url.as_ref(), pubkey, &hash)?);
            }
        }
    }
    Ok((staged, signed_args))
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

/// Resolve `_stage2.<arch>` to a concrete payload (following signed manifests, see
/// lockboot-metadata) and admit it. Returns the payload, its argv, and the JSON handed to stage2 on
/// stdin (the merged doc, or, when no manifest was resolved, the received bytes unchanged).
fn resolve_payload(raw_json: &[u8]) -> Result<(Staged, Vec<String>, Vec<u8>)> {
    let arch = Arch::current().ok_or_else(|| anyhow!("unsupported architecture"))?;
    let r =
        resolve(raw_json, Stage::Stage2, arch, &mut Net).map_err(|e| anyhow!("_stage2: {e}"))?;
    let (binary, signed_args) = admit_payload(&r.payload.url.0, &r.admit)?;
    let args = signed_args.or(r.payload.args).unwrap_or_default();
    Ok((binary, args, r.document))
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

/// One request; the response body whatever the status (the metadata services).
fn request(
    client: &Client,
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
) -> Result<Vec<u8>> {
    Ok(client
        .request(&mut NET.clone(), method, url, headers)
        .map_err(http_err)?
        .body)
}

/// Try to fetch user-data from AWS EC2 IMDSv2
fn try_fetch_ec2(client: &Client) -> Result<ParsedData> {
    // IMDSv2: First, obtain a session token
    let token = request(
        client,
        Method::Put,
        EC2_TOKEN_URL,
        &[("X-aws-ec2-metadata-token-ttl-seconds", "21600")], // 6 hours
    )
    .context("Failed to obtain IMDSv2 session token")?;
    let token = String::from_utf8_lossy(&token).into_owned();
    // IMDSv2: Use the token to fetch user-data
    let body = request(
        client,
        Method::Get,
        EC2_METADATA_URL,
        &[("X-aws-ec2-metadata-token", &token)],
    )
    .context("Failed to fetch EC2 user-data")?;
    log_hash(EC2_METADATA_URL, &body);
    parse_json_to_config(body)
}

/// Try to fetch user-data from GCP metadata service
/// See: https://cloud.google.com/compute/docs/storing-retrieving-metadata
fn try_fetch_gcp(client: &Client) -> Result<ParsedData> {
    let body = request(
        client,
        Method::Get,
        GCP_METADATA_URL,
        &[("Metadata-Flavor", "Google")],
    )
    .context("Failed to fetch GCP user-data")?;
    log_hash(GCP_METADATA_URL, &body);
    parse_json_to_config(body)
}

/// Try to fetch user-data from Azure IMDS
/// See: https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service?tabs=linux#get-user-data
/// See: https://learn.microsoft.com/en-us/azure/virtual-machines/user-data
fn try_fetch_azure(client: &Client) -> Result<ParsedData> {
    let body = request(
        client,
        Method::Get,
        AZURE_METADATA_URL,
        &[("Metadata", "true")],
    )
    .context("Failed to fetch Azure user-data")?;
    let body = String::from_utf8_lossy(&body);
    // Azure returns base64-encoded data, so decode it
    let decoded = STANDARD
        .decode(body.as_bytes())
        .context("Failed to decode base64-encoded Azure user-data")?;
    log_hash(AZURE_METADATA_URL, &decoded);
    let parsed = parse_json_to_config(decoded)?;
    Ok(parsed)
}

/// Try to fetch metadata from all cloud providers
fn fetch_cloud_metadata() -> Result<ParsedData> {
    let client = http_client()?;
    try_fetch_ec2(&client)
        .or_else(|_| try_fetch_gcp(&client))
        .or_else(|_| try_fetch_azure(&client))
        .context("Failed to fetch metadata from any cloud provider (tried EC2, GCP, Azure)")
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
