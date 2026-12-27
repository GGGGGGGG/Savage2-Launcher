use futures_util::StreamExt;
use reqwest;
use reqwest::header;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{fs::File, io::{Seek, Write}};
use tauri::{AppHandle, Manager};

use crate::app_profile::ProgressPayload;

/// A shared cancel token that can be checked during long-running operations.
#[derive(Clone)]
pub struct CancelToken(pub Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        CancelToken(Arc::new(AtomicBool::new(false)))
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    pub fn reset(&self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Enrich a generic I/O error message with Windows-specific guidance when the
/// underlying error indicates a permissions problem (access denied, sharing
/// violation, etc.).  On non-Windows this just returns the base message.
/// Format an IO error for user display.
/// Uses `Display` format (e.g. "The process cannot access the file because it is being
/// used by another process. (os error 32)") instead of `Debug` which dumps raw struct internals.
fn friendly_io_error(err: &std::io::Error) -> String {
    err.to_string()
}

pub fn enrich_io_error(base_msg: &str, err: &std::io::Error) -> String {
    #[cfg(target_os = "windows")]
    {
        // 5 = ERROR_ACCESS_DENIED, 32 = ERROR_SHARING_VIOLATION
        let raw = err.raw_os_error().unwrap_or(0);
        if raw == 5 || raw == 32 {
            return format!(
                "{}\n\n{}\n\n\
                Possible causes:\n\
                • Windows Controlled Folder Access (ransomware protection) is blocking writes\n\
                • The folder is in a protected location (e.g. Program Files)\n\
                • Another program has the file locked\n\n\
                Try adding the Savage 2 Launcher to the Controlled Folder Access allow-list \
                in Windows Security, or choose an install location under your user directory.",
                base_msg, friendly_io_error(err)
            );
        }
    }
    format!("{}\n{}", base_msg, friendly_io_error(err))
}

// Query the volume holding this file, which may differ from the game or
// launcher volume. The subsequent writes remain authoritative if space changes.
#[cfg(windows)]
pub fn check_space(folder: &Path, required: u64) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(path: *const u16, available: *mut u64, total: *mut u64, free: *mut u64) -> i32;
    }
    if required == 0 { return Ok(()); }
    let path: Vec<u16> = folder.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut available = 0u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(path.as_ptr(), &mut available, std::ptr::null_mut(), std::ptr::null_mut())
    };
    if ok != 0 && available < required {
        return Err(format!("Not enough space in {}. This file needs {} MiB, but only {} MiB is available.",
            folder.display(), required.div_ceil(1 << 20), available >> 20));
    }
    Ok(())
}

/// Run `work` without making Cancel wait for it. Dropping it closes its connections.
async fn until_cancelled<T>(cancel: Option<&CancelToken>, work: impl std::future::Future<Output = T>) -> Result<T, String> {
    use futures_util::future::{select, Either};
    if cancel.is_some_and(CancelToken::is_cancelled) { return Err("CANCELLED".into()); }
    let result = if let Some(cancel) = cancel {
        let wait = async {
            while !cancel.is_cancelled() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        match select(Box::pin(work), Box::pin(wait)).await {
            Either::Left((result, _)) => result,
            Either::Right(_) => return Err("CANCELLED".into()),
        }
    } else {
        work.await
    };
    if cancel.is_some_and(CancelToken::is_cancelled) { return Err("CANCELLED".into()); }
    Ok(result)
}

fn interrupted(e: reqwest::Error) -> String {
    format!("Download interrupted. Check your connection and retry. {e}")
}

/// Await network I/O without making Cancel wait for the next packet.
pub async fn download_read<T>(
    cancel: Option<&CancelToken>,
    work: impl std::future::Future<Output = Result<T, reqwest::Error>>,
) -> Result<T, String> {
    until_cancelled(cancel, work).await?.map_err(interrupted)
}

/// How many parts of a large file to download at once. 1 uses a single connection.
const DOWNLOAD_PARTS: usize = 4;
/// Each part waits in memory until the parts before it are written.
const PART_SIZE: u64 = 16 << 20;
/// Smaller files always use a single connection.
const PARALLEL_FROM: u64 = 50 << 20;
const PART_ATTEMPTS: u32 = 5;
/// A server that keeps giving wrong answers will not improve, so give up sooner.
const WRONG_ANSWERS: u32 = 3;

/// Counts received bytes and passes them on at most every 150 ms.
struct Progress<'a> {
    report: &'a (dyn Fn(u64) + Sync),
    received: AtomicU64,
    last: Mutex<Instant>,
}

impl Progress<'_> {
    fn add(&self, bytes: usize) {
        let received = self.received.fetch_add(bytes as u64, Ordering::Relaxed) + bytes as u64;
        let mut last = self.last.lock().unwrap();
        if last.elapsed() >= Duration::from_millis(150) {
            (self.report)(received);
            *last = Instant::now();
        }
    }
}

/// One exact version of a file on a server that offers ranges.
struct RangeSource {
    url: reqwest::Url,
    size: u64,
    version: header::HeaderValue,
}

enum PartError {
    /// The server did not answer with the requested part of the same file.
    NotServed,
    Network(reqwest::Error),
}

impl RangeSource {
    fn new(response: &reqwest::Response) -> Option<Self> {
        let headers = response.headers();
        let ranges = headers.get(header::ACCEPT_RANGES).is_some_and(|v| v == "bytes");
        if response.status() != reqwest::StatusCode::OK || !ranges || headers.contains_key(header::CONTENT_ENCODING) {
            return None;
        }
        // If-Range needs a strong ETag or a date.
        let version = headers.get(header::ETAG).filter(|v| !v.as_bytes().starts_with(b"W/"))
            .or_else(|| headers.get(header::LAST_MODIFIED))?.clone();
        Some(Self { url: response.url().clone(), size: response.content_length()?, version })
    }

    /// Append `start + data.len()..end` to `data`, so that a retry continues where it stopped.
    async fn read(&self, client: &reqwest::Client, start: u64, end: u64, data: &mut Vec<u8>, progress: &Progress<'_>) -> Result<(), PartError> {
        let first = start + data.len() as u64;
        let mut response = client.get(self.url.clone())
            .header(header::RANGE, format!("bytes={first}-{}", end - 1))
            .header(header::IF_RANGE, &self.version)
            .header(header::ACCEPT_ENCODING, "identity")
            .send().await.map_err(PartError::Network)?;
        let expected = format!("bytes {first}-{}/{}", end - 1, self.size);
        if response.status() != reqwest::StatusCode::PARTIAL_CONTENT
            || !response.headers().get(header::CONTENT_RANGE).is_some_and(|v| v == expected.as_str())
            || response.headers().contains_key(header::CONTENT_ENCODING)
        {
            return Err(PartError::NotServed);
        }
        while let Some(chunk) = response.chunk().await.map_err(PartError::Network)? {
            if (data.len() + chunk.len()) as u64 > end - start { return Err(PartError::NotServed); }
            data.extend_from_slice(&chunk);
            progress.add(chunk.len());
        }
        if data.len() as u64 == end - start { Ok(()) } else { Err(PartError::NotServed) }
    }

    async fn part(&self, client: &reqwest::Client, start: u64, progress: &Progress<'_>) -> Result<Vec<u8>, PartError> {
        let end = (start + PART_SIZE).min(self.size);
        let mut data = Vec::with_capacity((end - start) as usize);
        let mut attempt = 1;
        loop {
            match self.read(client, start, end, &mut data, progress).await {
                Ok(()) => return Ok(data),
                Err(PartError::NotServed) if attempt >= WRONG_ANSWERS => return Err(PartError::NotServed),
                Err(e) if attempt == PART_ATTEMPTS => return Err(e),
                Err(_) => tokio::time::sleep(Duration::from_millis(250 << attempt)).await,
            }
            attempt += 1;
        }
    }
}

/// Write the body of a successful response to an empty file and return its size.
/// Large files arrive in several parts at once, but are written in order. If the
/// server stops serving matching parts, start over with a single connection.
pub async fn save_body(
    client: &reqwest::Client,
    response: reqwest::Response,
    file: &mut File,
    cancel: Option<&CancelToken>,
    report: &(dyn Fn(u64) + Sync),
) -> Result<u64, String> {
    save_body_in_parts(DOWNLOAD_PARTS, client, response, file, cancel, report).await
}

async fn save_body_in_parts(
    parts: usize,
    client: &reqwest::Client,
    mut response: reqwest::Response,
    file: &mut File,
    cancel: Option<&CancelToken>,
    report: &(dyn Fn(u64) + Sync),
) -> Result<u64, String> {
    let write_error = |e: std::io::Error| enrich_io_error("Cannot write the download. Check the drive and free space.", &e);
    let progress = Progress { report, received: AtomicU64::new(0), last: Mutex::new(Instant::now()) };

    let source = RangeSource::new(&response).filter(|s| parts > 1 && s.size >= PARALLEL_FROM);
    if let Some(source) = source {
        drop(response);
        let mut pending = futures_util::stream::iter((0..source.size).step_by(PART_SIZE as usize))
            .map(|start| source.part(client, start, &progress))
            .buffered(parts);
        loop {
            match until_cancelled(cancel, pending.next()).await? {
                None => return Ok(source.size),
                Some(Ok(data)) => file.write_all(&data).map_err(write_error)?,
                Some(Err(PartError::Network(e))) => return Err(interrupted(e)),
                Some(Err(PartError::NotServed)) => break,
            }
        }
        drop(pending);
        file.set_len(0).and_then(|_| file.rewind()).map_err(write_error)?;
        progress.received.store(0, Ordering::Relaxed);
        response = download_read(cancel, async {
            client.get(source.url.clone()).send().await?.error_for_status()
        }).await?;
    }

    let expected = response.content_length();
    while let Some(chunk) = download_read(cancel, response.chunk()).await? {
        file.write_all(&chunk).map_err(write_error)?;
        progress.add(chunk.len());
    }
    let received = progress.received.into_inner();
    if expected.is_some_and(|size| size != received) {
        return Err("The response ended before the file was downloaded.".into());
    }
    Ok(received)
}

pub async fn download(
    app: Option<&AppHandle>,
    url: &str,
    output_path: &Path,
    cancel_token: Option<&CancelToken>,
) -> Result<(), String> {
    let phase = if output_path.file_name().is_some_and(|name| name.eq_ignore_ascii_case("Savage2CEInstall.exe")) {
        "downloading_setup"
    } else {
        "downloading"
    };
    let report = |current, total| {
        if let Some(app) = app {
            let _ = app.emit_all("progress_info", ProgressPayload {
                state: phase.into(), current, total,
            });
        }
    };
    report(0, 0);
    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(15))
        .read_timeout(std::time::Duration::from_secs(30))
        .build().map_err(|e| e.to_string())?;
    let download = download_read(cancel_token, client.get(url).send()).await?;
    let status = download.status();
    if !status.is_success() {
        return Err(format!("Download failed with HTTP status {} for `{}`.", status.as_u16(), url));
    }
    let total = download.content_length().unwrap_or(0);
    report(0, total);
    #[cfg(windows)]
    if let Some(parent) = output_path.parent() { check_space(parent, total)?; }

    // Only a complete file may get its final name.
    let mut partial = output_path.as_os_str().to_owned();
    partial.push(".part");
    let partial = Path::new(&partial);
    let mut file = File::create(partial).map_err(|e| {
        enrich_io_error(&format!("Failed to create file `{}`.", partial.display()), &e)
    })?;
    let result = async {
        let received = save_body(&client, download, &mut file, cancel_token, &|current| report(current, total)).await?;
        if received == 0 {
            return Err(format!("The response from `{}` was empty or incomplete.", url));
        }
        file.flush().map_err(|e| format!("Failed to flush downloaded file. {e}"))?;
        report(received, total);
        Ok::<(), String>(())
    }.await;
    drop(file);
    let result = result.and_then(|_| std::fs::rename(partial, output_path)
        .map_err(|e| enrich_io_error(&format!("Failed to save `{}`.", output_path.display()), &e)));
    if result.is_err() {
        let _ = std::fs::remove_file(partial);
    }
    result
}

pub fn extract(from: &Path, to: &Path) -> Result<(), String> {
    // The install directory may already contain mods, settings and the archive.
    std::fs::create_dir_all(to).map_err(|e| format!("Cannot create {}: {e}", to.display()))?;

    let from_str = from.to_string_lossy().to_lowercase();

    if from_str.ends_with(".tar.gz") || from_str.ends_with(".tgz") {
        // tar.gz extraction
        let file = File::open(from).map_err(|e| format!("Error while opening file.\n{:?}", e))?;
        let decompressed = flate2::read::GzDecoder::new(file);
        let mut archive = tar::Archive::new(decompressed);
        archive.unpack(to)
            .map_err(|e| format!("Error while extracting tar.gz.\n{:?}", e))?;
    } else {
        // zip extraction
        let file = File::open(from).map_err(|e| format!("Error while opening file.\n{:?}", e))?;
        zip_extract::extract(file, to, false)
            .map_err(|e| format!("Error while extracting zip.\n{:?}", e))?;
    }

    // Set execute permissions on Linux/macOS binaries
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fn set_executable_recursive(dir: &Path) {
            let entries = match std::fs::read_dir(dir) {
                Ok(e) => e,
                Err(_) => return,
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_symlink() { continue; }
                if path.is_dir() {
                    set_executable_recursive(&path);
                    continue;
                }
                let name = path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                if name == "savage2" || name == "savage2.x86_64"
                    || name.ends_with(".sh")
                    || name.ends_with(".so")
                {
                    if let Ok(metadata) = std::fs::metadata(&path) {
                        let mut perms = metadata.permissions();
                        perms.set_mode(perms.mode() | 0o755);
                        let _ = std::fs::set_permissions(&path, perms);
                    }
                }
            }
        }

        set_executable_recursive(to);
    }

    Ok(())
}

#[cfg(test)]
mod download_tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    #[cfg(windows)]
    fn checks_space_on_the_staging_volume_without_filling_it() {
        let dir = tempfile::tempdir().unwrap();
        check_space(dir.path(), 1).unwrap();
        let msg = check_space(dir.path(), u64::MAX).unwrap_err();
        assert!(msg.contains(dir.path().to_str().unwrap()));
    }

    #[test]
    fn extracting_from_the_destination_keeps_existing_content() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("Games é");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("my mod"), b"mine").unwrap();
        let archive = root.join("update.tar.gz");
        let out = flate2::write::GzEncoder::new(File::create(&archive).unwrap(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(out);
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o755);
        header.set_cksum();
        builder.append_data(&mut header, "game/file", &b"game"[..]).unwrap();
        builder.into_inner().unwrap().finish().unwrap();
        extract(&archive, &root).unwrap();
        assert_eq!(std::fs::read(root.join("game/file")).unwrap(), b"game");
        assert_eq!(std::fs::read(root.join("my mod")).unwrap(), b"mine");
        assert!(archive.exists());
    }

    #[test]
    fn delayed_http_download_can_cancel_before_next_chunk_and_retry() {
        let fake = |body: &'static [u8], stall: bool| {
            let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/game", server.local_addr().unwrap());
            let (started, wait) = std::sync::mpsc::channel();
            let (release, released) = std::sync::mpsc::channel::<()>();
            let thread = std::thread::spawn(move || {
                let (mut stream, _) = server.accept().unwrap();
                let mut req = [0; 4096];
                stream.read(&mut req).unwrap();
                stream.write_all(body).unwrap();
                if stall {
                    started.send(()).unwrap();
                    let _ = released.recv_timeout(std::time::Duration::from_secs(5));
                }
            });
            (url, wait, release, thread)
        };
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("game");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let token = CancelToken::new();
        let (url, wait, release, first) = fake(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n12",
            true,
        );
        let t = token.clone();
        let trigger = std::thread::spawn(move || {
            wait.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
            t.cancel();
        });
        let result = rt.block_on(download(None, &url, &file, Some(&token)));
        assert_eq!(result.unwrap_err(), "CANCELLED");
        assert!(!file.exists());
        trigger.join().unwrap();
        release.send(()).unwrap();
        first.join().unwrap();

        let (url, _, _, second) = fake(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\ngame\r\n0\r\n\r\n",
            false,
        );
        token.reset();
        rt.block_on(download(None, &url, &file, Some(&token))).unwrap();
        second.join().unwrap();
        assert_eq!(std::fs::read(file).unwrap(), b"game");
    }
}

#[cfg(test)]
mod parallel_download_tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::AtomicUsize;

    const SIZE: usize = (PARALLEL_FROM + PART_SIZE / 2) as usize;
    const PART: usize = PART_SIZE as usize;

    fn body(seed: usize) -> Vec<u8> {
        (0..SIZE).map(|i| (i.wrapping_mul(31) >> 8) as u8 ^ (i + seed) as u8).collect()
    }

    struct Request { range: Option<(usize, usize)>, if_range: Option<String>, number: usize }

    /// Counts requests and serves each with `handle` on its own thread.
    struct Server { url: String, ranges: Arc<Mutex<Vec<(usize, usize)>>>, most_at_once: Arc<AtomicUsize> }

    fn serve(handle: impl Fn(&Request, &mut TcpStream) -> std::io::Result<()> + Send + Sync + 'static) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/game", listener.local_addr().unwrap());
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let most_at_once = Arc::new(AtomicUsize::new(0));
        let (seen, most) = (ranges.clone(), most_at_once.clone());
        let (handle, active) = (Arc::new(handle), Arc::new(AtomicUsize::new(0)));
        std::thread::spawn(move || for stream in listener.incoming() {
            let (mut stream, handle, active) = (stream.unwrap(), handle.clone(), active.clone());
            let (seen, most) = (seen.clone(), most.clone());
            std::thread::spawn(move || {
                let (mut range, mut if_range) = (None, None);
                for line in BufReader::new(stream.try_clone().unwrap()).lines() {
                    let Ok(line) = line else { return };
                    if line.is_empty() { break; }
                    let Some((name, value)) = line.split_once(": ") else { continue };
                    match name.to_ascii_lowercase().as_str() {
                        "range" => {
                            let (a, b) = value.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                            range = Some((a.parse().unwrap(), b.parse::<usize>().unwrap() + 1));
                        }
                        "if-range" => if_range = Some(value.to_owned()),
                        _ => {}
                    }
                }
                let number = { let mut seen = seen.lock().unwrap(); seen.extend(range); seen.len() };
                most.fetch_max(active.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                let _ = handle(&Request { range, if_range, number }, &mut stream);
                active.fetch_sub(1, Ordering::SeqCst);
            });
        });
        Server { url, ranges, most_at_once }
    }

    fn whole(stream: &mut TcpStream, body: &[u8], etag: &str) -> std::io::Result<()> {
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nConnection: close\r\n\r\n", body.len())?;
        stream.write_all(body)
    }

    fn part(stream: &mut TcpStream, body: &[u8], (a, b): (usize, usize), send: usize) -> std::io::Result<()> {
        write!(stream, "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {a}-{}/{}\r\nConnection: close\r\n\r\n",
            b - a, b - 1, body.len())?;
        stream.write_all(&body[a..a + send.min(b - a)])
    }

    fn run<T>(work: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(work)
    }

    /// Download with a short read timeout and return the saved bytes.
    fn save(server: &Server, parts: usize) -> Result<Vec<u8>, String> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("game");
        let mut file = File::create(&path).unwrap();
        let reports = Mutex::new(Vec::new());
        let size = run(async {
            let client = reqwest::Client::builder().read_timeout(Duration::from_secs(2)).build().unwrap();
            let response = client.get(&server.url).send().await.unwrap();
            save_body_in_parts(parts, &client, response, &mut file, None, &|n| reports.lock().unwrap().push(n)).await
        })?;
        let saved = std::fs::read(path).unwrap();
        assert_eq!(size, saved.len() as u64);
        assert!(reports.into_inner().unwrap().iter().all(|n| *n <= size));
        Ok(saved)
    }

    #[test]
    fn downloads_parts_at_once_and_writes_them_in_order() {
        let data = Arc::new(body(0));
        let sent = data.clone();
        let server = serve(move |r, s| match r.range {
            // Answer the first parts last.
            Some(range) => {
                std::thread::sleep(Duration::from_millis(300 - 60 * (range.0 / PART) as u64));
                assert_eq!(r.if_range.as_deref(), Some("\"v1\""));
                part(s, &sent, range, usize::MAX)
            }
            None => whole(s, &sent, "\"v1\""),
        });
        assert!(save(&server, DOWNLOAD_PARTS).unwrap() == *data);
        assert_eq!(server.ranges.lock().unwrap().len(), SIZE.div_ceil(PART));
        assert!(server.most_at_once.load(Ordering::SeqCst) > 1);

        server.ranges.lock().unwrap().clear();
        assert!(save(&server, 1).unwrap() == *data);
        assert!(server.ranges.lock().unwrap().is_empty());
    }

    #[test]
    fn retries_only_the_rest_of_a_cut_stalled_or_refused_part() {
        let data = Arc::new(body(0));
        let sent = data.clone();
        let server = serve(move |r, s| match r.range {
            Some(range) if range.0 == 0 => part(s, &sent, range, 1 << 20),
            Some(range) if range.0 == PART => {
                part(s, &sent, range, 2 << 20)?;
                std::thread::sleep(Duration::from_secs(4));
                Ok(())
            }
            // One answer with the whole file, as seen on the live server.
            Some(range) if range.0 == 2 * PART && r.number <= 4 => whole(s, &sent, "\"v1\""),
            Some(range) => part(s, &sent, range, usize::MAX),
            None => whole(s, &sent, "\"v1\""),
        });
        assert!(save(&server, DOWNLOAD_PARTS).unwrap() == *data);
        let ranges = server.ranges.lock().unwrap();
        assert!(ranges.contains(&(1 << 20, PART)), "{ranges:?}");
        assert!(ranges.contains(&(PART + (2 << 20), 2 * PART)), "{ranges:?}");
        assert_eq!(ranges.iter().filter(|r| r.0 == 2 * PART).count(), 2, "{ranges:?}");
        assert_eq!(ranges.len(), SIZE.div_ceil(PART) + 3, "{ranges:?}");
    }

    #[test]
    fn falls_back_to_one_connection_without_matching_ranges() {
        let data = Arc::new(body(0));
        for answer in ["whole", "missing", "wrong", "other size", "too long"] {
            let sent = data.clone();
            let server = serve(move |r, s| match r.range {
                Some((a, b)) if answer != "whole" => {
                    let range = match answer {
                        "missing" => String::new(),
                        "wrong" => format!("Content-Range: bytes {}-{}/{SIZE}\r\n", a + 1, b),
                        "other size" => format!("Content-Range: bytes {a}-{}/{}\r\n", b - 1, SIZE + 1),
                        _ => format!("Content-Range: bytes {a}-{}/{SIZE}\r\n", b - 1),
                    };
                    write!(s, "HTTP/1.1 206 Partial Content\r\n{range}Connection: close\r\n\r\n")?;
                    s.write_all(&vec![0; b - a + 1])
                }
                _ => whole(s, &sent, "\"v1\""),
            });
            assert!(save(&server, DOWNLOAD_PARTS).unwrap() == *data, "{answer}");
        }
    }

    #[test]
    fn never_asks_for_ranges_the_server_does_not_offer() {
        let data = Arc::new(body(0));
        for headers in ["ETag: \"v1\"\r\n", "Accept-Ranges: bytes\r\nETag: W/\"v1\"\r\n"] {
            let sent = data.clone();
            let server = serve(move |_, s| {
                write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n{headers}Connection: close\r\n\r\n")?;
                s.write_all(&sent)
            });
            assert!(save(&server, DOWNLOAD_PARTS).unwrap() == *data);
            assert!(server.ranges.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn never_mixes_two_versions_of_a_file() {
        let (old, new) = (Arc::new(body(0)), Arc::new(body(1)));
        let (first, second) = (old.clone(), new.clone());
        let changed = AtomicBool::new(false);
        let server = serve(move |r, s| match r.range {
            Some(range) if range.0 == 0 => {
                part(s, &first, range, usize::MAX)?;
                changed.store(true, Ordering::SeqCst);
                Ok(())
            }
            // The file is replaced: If-Range no longer matches.
            Some(_) => {
                while !changed.load(Ordering::SeqCst) { std::thread::sleep(Duration::from_millis(5)); }
                assert_eq!(r.if_range.as_deref(), Some("\"v1\""));
                whole(s, &second, "\"v2\"")
            }
            None if changed.load(Ordering::SeqCst) => whole(s, &second, "\"v2\""),
            None => whole(s, &first, "\"v1\""),
        });
        assert!(save(&server, DOWNLOAD_PARTS).unwrap() == *new);
    }

    #[test]
    fn a_failed_or_cancelled_download_keeps_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("game");
        std::fs::write(&path, b"old").unwrap();
        let only_old = || {
            assert_eq!(std::fs::read(&path).unwrap(), b"old");
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        };
        let data = Arc::new(body(0));

        let sent = data.clone();
        let server = serve(move |r, s| match r.range {
            Some(range) if range.0 == PART => Ok(()), // Closed without an answer.
            Some(range) => part(s, &sent, range, usize::MAX),
            None => whole(s, &sent, "\"v1\""),
        });
        let error = run(download(None, &server.url, &path, Some(&CancelToken::new()))).unwrap_err();
        assert!(error.starts_with("Download interrupted."), "{error}");
        assert_eq!(server.ranges.lock().unwrap().iter().filter(|r| r.0 == PART).count(), PART_ATTEMPTS as usize);
        only_old();

        let token = CancelToken::new();
        let (sent, cancel) = (data, token.clone());
        let server = serve(move |r, s| match r.range {
            Some(range) => {
                part(s, &sent, range, 1 << 20)?;
                cancel.cancel();
                std::thread::sleep(Duration::from_secs(3));
                Ok(())
            }
            None => whole(s, &sent, "\"v1\""),
        });
        let started = Instant::now();
        assert_eq!(run(download(None, &server.url, &path, Some(&token))).unwrap_err(), "CANCELLED");
        assert!(started.elapsed() < Duration::from_secs(2));
        only_old();
    }

    #[test]
    fn a_write_error_ends_the_download() {
        let data = Arc::new(body(0));
        let server = serve(move |r, s| match r.range {
            Some(range) => part(s, &data, range, usize::MAX),
            None => whole(s, &data, "\"v1\""),
        });
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("game");
        std::fs::write(&path, b"").unwrap();
        let error = run(async {
            let client = reqwest::Client::new();
            let response = client.get(&server.url).send().await.unwrap();
            save_body(&client, response, &mut File::open(&path).unwrap(), None, &|_| {}).await
        }).unwrap_err();
        assert!(error.starts_with("Cannot write the download."), "{error}");
    }
}
