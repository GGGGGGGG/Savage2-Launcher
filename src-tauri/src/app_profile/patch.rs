//! Downloads the changed files of an update. Small files mostly wait for the
//! server to answer, so several of them share that time. A large file already
//! fills the connection and is downloaded alone.
use super::{inventory, s2::S2AppProfile, Manifest, PatchResult};
use crate::utils::CancelToken;
use futures_util::StreamExt;
use std::{
    path::Path,
    sync::{atomic::{AtomicU64, Ordering}, Mutex},
    time::{Duration, Instant},
};

/// How many small files to download at once. 1 downloads them one by one.
const FILES_AT_ONCE: usize = 8;
const LARGE_FILE: u64 = 5_000_000;

/// Adds up the bytes of all running files and reports them at most every 150 ms.
pub(super) struct Progress<'a> {
    report: &'a (dyn Fn(u64) + Sync),
    received: AtomicU64,
    last: Mutex<Instant>,
}

impl<'a> Progress<'a> {
    pub(super) fn new(report: &'a (dyn Fn(u64) + Sync)) -> Self {
        report(0);
        Self { report, received: AtomicU64::new(0), last: Mutex::new(Instant::now()) }
    }

    pub(super) fn add(&self, bytes: u64) {
        self.received.fetch_add(bytes, Ordering::Relaxed);
        let mut last = self.last.lock().unwrap();
        if last.elapsed() >= Duration::from_millis(150) {
            (self.report)(self.received.load(Ordering::Relaxed));
            *last = Instant::now();
        }
    }

    fn finish(&self) {
        (self.report)(self.received.load(Ordering::Relaxed));
    }
}

pub(super) struct Patch<'a> {
    pub client: &'a reqwest::Client,
    pub game_folder: &'a Path,
    /// Ends with a slash.
    pub base_url: &'a str,
    pub manifest: &'a Manifest,
    /// A sealed publication promises that every manifest entry is available.
    pub pinned: bool,
    pub cancel: &'a CancelToken,
}

impl Patch<'_> {
    pub(super) async fn download(&self, files: Vec<(String, u64)>, progress: &Progress<'_>) -> Result<PatchResult, String> {
        self.download_at_once(FILES_AT_ONCE, files, progress).await
    }

    async fn download_at_once(&self, at_once: usize, files: Vec<(String, u64)>, progress: &Progress<'_>) -> Result<PatchResult, String> {
        let mut result = PatchResult::default();
        let (large, small): (Vec<_>, Vec<_>) = files.into_iter().partition(|(_, size)| *size >= LARGE_FILE);
        for (files, at_once) in [(small, at_once), (large, 1)] {
            let mut running = futures_util::stream::iter(files)
                .map(|(rel_path, size)| async move {
                    let updated = self.file(&rel_path, size, progress).await?;
                    Ok::<_, String>((rel_path, updated))
                })
                .buffer_unordered(at_once);
            // The first error also drops the other running files with their staged copies.
            while let Some(done) = running.next().await {
                let (rel_path, updated) = done?;
                if updated { result.repaired.push(rel_path) } else { result.skipped.push(rel_path) }
            }
        }
        progress.finish();
        Ok(result)
    }

    /// Download, verify and replace one file. Returns false if it was skipped.
    async fn file(&self, rel_path: &str, size: u64, progress: &Progress<'_>) -> Result<bool, String> {
        if self.cancel.is_cancelled() { return Err("CANCELLED".into()); }
        let file_url = format!("{}{}", self.base_url, rel_path.replace('\\', "/"));
        let target_path = inventory::file(self.game_folder, rel_path)?;
        let temp_file = S2AppProfile::stage_patch(&target_path)?;
        #[cfg(windows)]
        if let Some(parent) = target_path.parent() { crate::utils::check_space(parent, size)?; }

        // Skip gracefully if the file is listed in the manifest but
        // missing/inaccessible on the server.
        match S2AppProfile::download_file_with_progress(self.client, &file_url, &temp_file, progress, self.cancel).await {
            Ok(()) => {}
            Err(e) if !self.pinned && e.starts_with("FILE_UNAVAILABLE:") => {
                eprintln!("[patch_update] Skipping `{}` — file not available on server ({})", rel_path, e);
                progress.add(size);
                return Ok(false);
            }
            Err(e) => return Err(e),
        }

        let actual_hash = S2AppProfile::sha256_file(&temp_file)?;
        let expected_hash = &self.manifest.files[rel_path].sha256;
        if &actual_hash != expected_hash {
            if self.pinned {
                return Err(format!("Snapshot file failed SHA-256 verification: {}", rel_path));
            }
            // Hash mismatch — the server copy may be stale/corrupt.
            // Skip rather than aborting the entire update.
            eprintln!(
                "[patch_update] Hash mismatch for `{}` (expected {}, got {}). Skipping.",
                rel_path, expected_hash, actual_hash
            );
            return Ok(false);
        }

        if self.cancel.is_cancelled() { return Err("CANCELLED".into()); }
        S2AppProfile::commit_patch(temp_file, &target_path)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{
        collections::HashMap,
        fs,
        io::{BufRead, BufReader, Write},
        net::{TcpListener, TcpStream},
        sync::{atomic::AtomicUsize, Arc},
    };

    /// What the server does with one file instead of sending it correctly.
    #[derive(Clone, Copy, PartialEq)]
    enum Fault { Missing, WrongBytes, CutOff, Stall }

    #[derive(Default)]
    struct Seen { connections: AtomicUsize, requests: AtomicUsize, running: AtomicUsize, most: AtomicUsize, beside_large: AtomicUsize }

    struct Fixture { dir: tempfile::TempDir, files: Arc<HashMap<String, Vec<u8>>>, manifest: Manifest, url: String, seen: Arc<Seen> }

    impl Fixture {
        /// 60 small files and 2 large ones, on a server that keeps connections open.
        fn new(delay: u64, fault: Option<(&'static str, Fault)>) -> Self {
            let mut files: HashMap<_, _> = (0..60)
                .map(|i| (format!("game/folder {}/file{i}.dds", i % 7), vec![i as u8; 1000 + i * 700])).collect();
            for i in 1..3u8 { files.insert(format!("game/large{i}.s2z"), vec![i; LARGE_FILE as usize + 9]); }
            let json: serde_json::Map<_, _> = files.iter().map(|(name, data)| (name.clone(), serde_json::json!({
                "size": data.len(), "sha256": hex::encode(Sha256::digest(data)),
            }))).collect();
            let manifest = serde_json::from_value(serde_json::json!({ "version": "2.2.6.0", "files": json })).unwrap();
            let (files, seen) = (Arc::new(files), Arc::new(Seen::default()));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/files/", listener.local_addr().unwrap());
            let (served, counts) = (files.clone(), seen.clone());
            std::thread::spawn(move || for stream in listener.incoming() {
                let (stream, served, counts) = (stream.unwrap(), served.clone(), counts.clone());
                counts.connections.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || while serve(&stream, &served, &counts, delay, fault).is_some() {});
            });
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir(dir.path().join("game")).unwrap();
            fs::write(dir.path().join("game/large1.s2z"), b"old").unwrap();
            Self { dir, files, manifest, url, seen }
        }

        fn run(&self, at_once: usize, pinned: bool, cancel: &CancelToken) -> (Result<PatchResult, String>, Vec<u64>) {
            let reports = Mutex::new(Vec::new());
            let report = |current| reports.lock().unwrap().push(current);
            let client = reqwest::Client::builder().read_timeout(Duration::from_secs(2)).build().unwrap();
            let patch = Patch {
                client: &client, game_folder: self.dir.path(), base_url: &self.url, manifest: &self.manifest, pinned, cancel,
            };
            let list = self.manifest.files.iter().map(|(name, f)| (name.clone(), f.size)).collect();
            let progress = Progress::new(&report);
            let result = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
                .block_on(patch.download_at_once(at_once, list, &progress));
            (result, reports.into_inner().unwrap())
        }

        /// Every file on disk is complete, except for the old one. No staged copies are left.
        fn installed(&self) -> usize {
            fn walk(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
                for entry in fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() { walk(&path, found) } else { found.push(path) }
                }
            }
            let mut found = Vec::new();
            walk(self.dir.path(), &mut found);
            found.iter().filter(|path| {
                let name = path.strip_prefix(self.dir.path()).unwrap().to_str().unwrap().replace('\\', "/");
                let data = fs::read(path).unwrap();
                assert!(self.files.get(&name).is_some_and(|f| *f == data) || data == b"old", "{name}");
                data != b"old"
            }).count()
        }
    }

    fn serve(mut stream: &TcpStream, files: &HashMap<String, Vec<u8>>, seen: &Seen, delay: u64, fault: Option<(&str, Fault)>) -> Option<()> {
        let mut lines = BufReader::new(stream).lines();
        let first = lines.next()?.ok()?;
        while !lines.next()?.ok()?.is_empty() {}
        let name = first.split(' ').nth(1)?.strip_prefix("/files/")?.replace("%20", " ");
        seen.requests.fetch_add(1, Ordering::SeqCst);
        let running = seen.running.fetch_add(1, Ordering::SeqCst) + 1;
        seen.most.fetch_max(running, Ordering::SeqCst);
        if name.contains("large") { seen.beside_large.fetch_max(running - 1, Ordering::SeqCst); }
        std::thread::sleep(Duration::from_millis(delay));
        seen.running.fetch_sub(1, Ordering::SeqCst);
        let fault = fault.filter(|(file, _)| *file == name).map(|(_, fault)| fault);
        if fault == Some(Fault::Missing) {
            return stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").ok();
        }
        let mut data = files[&name].clone();
        if fault == Some(Fault::WrongBytes) { data[10] ^= 1; }
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", data.len()).ok()?;
        if matches!(fault, Some(Fault::CutOff | Fault::Stall)) {
            stream.write_all(&data[..500]).ok()?;
            if fault == Some(Fault::Stall) { std::thread::sleep(Duration::from_secs(4)); }
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return None;
        }
        stream.write_all(&data).ok()
    }

    const FILE: &str = "game/folder 3/file31.dds";

    #[test]
    fn several_at_once_give_the_same_result_as_one_by_one() {
        let total = |f: &Fixture| f.files.values().map(|d| d.len() as u64).sum::<u64>();
        let mut results = Vec::new();
        for at_once in [1, FILES_AT_ONCE] {
            let f = Fixture::new(15, None);
            let (result, reports) = f.run(at_once, true, &CancelToken::new());
            let mut result = result.unwrap();
            assert_eq!(f.installed(), 62);
            assert!(reports.windows(2).all(|w| w[0] <= w[1]), "{reports:?}");
            assert_eq!((reports[0], *reports.last().unwrap()), (0, total(&f)));
            // One request per file, on connections that are used again.
            assert_eq!(f.seen.requests.load(Ordering::SeqCst), 62);
            assert!(f.seen.connections.load(Ordering::SeqCst) <= at_once);
            assert_eq!(f.seen.most.load(Ordering::SeqCst), at_once);
            assert_eq!(f.seen.beside_large.load(Ordering::SeqCst), 0);
            result.repaired.sort();
            results.push((result.repaired, result.skipped));
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].0.len(), 62);
    }

    #[test]
    fn one_bad_file_stops_a_pinned_release_and_leaves_no_half_files() {
        for (fault, message) in [
            (Fault::Missing, "FILE_UNAVAILABLE:404:"),
            (Fault::WrongBytes, "Snapshot file failed SHA-256 verification: game/folder 3/file31.dds"),
            (Fault::CutOff, "Download interrupted."),
            (Fault::Stall, "Download interrupted."),
        ] {
            let f = Fixture::new(5, Some((FILE, fault)));
            let error = f.run(FILES_AT_ONCE, true, &CancelToken::new()).0.err().unwrap();
            assert!(error.starts_with(message), "{error}");
            assert!(f.installed() < 62);
            assert!(!f.dir.path().join(FILE).exists());
        }
    }

    #[test]
    fn an_unpinned_release_skips_a_bad_file_and_finishes_the_others() {
        for fault in [Fault::Missing, Fault::WrongBytes] {
            let f = Fixture::new(0, Some((FILE, fault)));
            let (result, reports) = f.run(FILES_AT_ONCE, false, &CancelToken::new());
            assert_eq!(result.unwrap().skipped, [FILE]);
            assert_eq!(f.installed(), 61);
            assert_eq!(*reports.last().unwrap(), f.files.values().map(|d| d.len() as u64).sum::<u64>());
        }
    }

    #[test]
    fn cancel_stops_all_running_files_and_the_next_try_completes() {
        let f = Fixture::new(150, None);
        let cancel = CancelToken::new();
        let token = cancel.clone();
        let timer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            token.cancel();
            Instant::now()
        });
        assert_eq!(f.run(FILES_AT_ONCE, true, &cancel).0.err().unwrap(), "CANCELLED");
        assert!(timer.join().unwrap().elapsed() < Duration::from_secs(1));
        let installed = f.installed();
        assert!(installed > 0 && installed < 60, "{installed}");
        assert_eq!(fs::read(f.dir.path().join("game/large1.s2z")).unwrap(), b"old");
        cancel.reset();
        f.run(FILES_AT_ONCE, true, &cancel).0.unwrap();
        assert_eq!(f.installed(), 62);
    }
}
