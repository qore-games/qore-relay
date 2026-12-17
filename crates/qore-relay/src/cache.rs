//! Files fetched with `sha1=`, kept by content up to a size, least recently used first out (docs/protocol.md §1.3).
//! A download from a host fills a temporary file that every guest asking for the same file of the same share reads
//! at its own pace.

use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::sync::{Notify, watch};
use tracing::debug;

/// Downloads into the cache under way at once, in all and per share; further guests are piped without caching.
const MAX_DOWNLOADS: usize = 32;
const MAX_DOWNLOADS_PER_SHARE: usize = 4;

pub(crate) struct Cache {
    dir: PathBuf,
    tmp: PathBuf,
    max: u64,
    index: Mutex<Index>,
    flights: Mutex<Flights>,
    temps: AtomicU64,
}

#[derive(Default)]
struct Index {
    entries: HashMap<String, Entry>,
    total: u64,
    /// Room held for the downloads under way (their files are in `tmp`).
    reserved: u64,
    tick: u64,
}

#[derive(Default)]
struct Flights {
    by_key: HashMap<String, Watch>,
    by_share: HashMap<String, usize>,
}

#[derive(Clone)]
struct Watch {
    progress: watch::Receiver<Progress>,
    readers: Arc<Readers>,
}

/// The guests reading a download.
#[derive(Default)]
struct Readers {
    count: AtomicUsize,
    none_left: Notify,
}

struct Entry {
    len: u64,
    used: u64,
}

/// A download into the cache, as others see it.
#[derive(Clone, Debug)]
pub(crate) struct Progress {
    pub stage: Stage,
    pub path: PathBuf,
    pub len: u64,
    pub content_type: Option<String>,
    /// Bytes in the temporary file so far.
    pub written: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// No response yet.
    Waiting,
    Streaming,
    /// Complete and verified: in the cache.
    Done,
    Failed,
    /// The response can't be cached (not a 200 with a length…).
    Plain,
}

pub(crate) enum Flight {
    Lead(Lead),
    Follow(Follower),
    /// Too many downloads under way.
    Busy,
}

/// A download others follow; marks itself failed when dropped unfinished.
pub(crate) struct Lead {
    cache: Arc<Cache>,
    key: String,
    share: String,
    sha1: String,
    tx: watch::Sender<Progress>,
    readers: Arc<Readers>,
    reserved: u64,
}

pub(crate) struct Follower {
    pub progress: watch::Receiver<Progress>,
    pub reader: Reader,
}

/// A guest reading a download: the download stops when none is left.
pub(crate) struct Reader(Arc<Readers>);

impl Reader {
    fn new(readers: &Arc<Readers>) -> Reader {
        readers.count.fetch_add(1, Ordering::SeqCst);
        Reader(readers.clone())
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.none_left.notify_waiters();
        }
    }
}

impl Cache {
    pub fn open(dir: PathBuf, max: u64) -> io::Result<Cache> {
        let tmp = dir.join("tmp");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp)?;
        let mut found = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            let meta = entry.metadata()?;
            if is_sha1(&name) && meta.is_file() {
                found.push((meta.modified().unwrap_or(UNIX_EPOCH), name, meta.len()));
            }
        }
        found.sort();
        let mut index = Index::default();
        for (_, name, len) in found {
            index.tick += 1;
            index.total += len;
            index.entries.insert(name, Entry { len, used: index.tick });
        }
        let cache = Cache {
            dir,
            tmp,
            max,
            index: Mutex::new(Index::default()),
            flights: Mutex::default(),
            temps: AtomicU64::new(0),
        };
        cache.evict(&mut index, None);
        *cache.index.lock().unwrap() = index;
        Ok(cache)
    }

    pub fn enabled(&self) -> bool {
        self.max > 0
    }

    /// A cached file and its length.
    pub fn get(&self, sha1: &str) -> Option<(PathBuf, u64)> {
        let mut index = self.index.lock().unwrap();
        index.tick += 1;
        let tick = index.tick;
        let entry = index.entries.get_mut(sha1)?;
        entry.used = tick;
        let path = self.dir.join(sha1);
        // So the order survives a restart.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let touched = path.clone();
            runtime.spawn_blocking(move || {
                if let Ok(file) = std::fs::File::options().write(true).open(touched) {
                    let _ = file.set_modified(SystemTime::now());
                }
            });
        }
        Some((path, entry.len))
    }

    /// Follows the download under way for `key` (a share's file asked for by its SHA-1), else leads a new one when
    /// the caps allow it.
    pub fn flight(self: &Arc<Self>, key: &str, share: &str, sha1: &str) -> Flight {
        let mut flights = self.flights.lock().unwrap();
        if let Some(w) = flights.by_key.get(key) {
            return Flight::Follow(Follower { progress: w.progress.clone(), reader: Reader::new(&w.readers) });
        }
        let of_share = flights.by_share.get(share).copied().unwrap_or(0);
        if flights.by_key.len() >= MAX_DOWNLOADS || of_share >= MAX_DOWNLOADS_PER_SHARE {
            return Flight::Busy;
        }
        let (tx, rx) = watch::channel(Progress {
            stage: Stage::Waiting,
            path: PathBuf::new(),
            len: 0,
            content_type: None,
            written: 0,
        });
        let readers = Arc::<Readers>::default();
        flights.by_key.insert(key.to_string(), Watch { progress: rx, readers: readers.clone() });
        flights.by_share.insert(share.to_string(), of_share + 1);
        Flight::Lead(Lead {
            cache: self.clone(),
            key: key.to_string(),
            share: share.to_string(),
            sha1: sha1.to_string(),
            tx,
            readers,
            reserved: 0,
        })
    }

    /// Holds room for a file of `len` bytes, evicting what it must; false when downloads under way hold it already.
    fn reserve(&self, len: u64) -> bool {
        let mut index = self.index.lock().unwrap();
        if index.reserved + len > self.max {
            return false;
        }
        index.reserved += len;
        self.evict(&mut index, None);
        true
    }

    fn release(&self, len: u64) {
        self.index.lock().unwrap().reserved -= len;
    }

    fn temp(&self, sha1: &str) -> PathBuf {
        self.tmp.join(format!("{sha1}.{}", self.temps.fetch_add(1, Ordering::Relaxed)))
    }

    /// Moves a complete file into the cache, in place of the room `reserved` for it.
    fn insert(&self, sha1: &str, temp: &Path, len: u64, reserved: u64) -> io::Result<()> {
        let renamed = std::fs::rename(temp, self.dir.join(sha1));
        let mut index = self.index.lock().unwrap();
        index.reserved -= reserved;
        renamed?;
        index.tick += 1;
        let used = index.tick;
        if let Some(old) = index.entries.insert(sha1.to_string(), Entry { len, used }) {
            index.total -= old.len;
        }
        index.total += len;
        self.evict(&mut index, Some(sha1));
        Ok(())
    }

    fn evict(&self, index: &mut Index, keep: Option<&str>) {
        while index.total + index.reserved > self.max {
            let victim = index
                .entries
                .iter()
                .filter(|(sha1, _)| Some(sha1.as_str()) != keep)
                .min_by_key(|(_, entry)| entry.used)
                .map(|(sha1, _)| sha1.clone());
            let Some(victim) = victim else { break };
            let entry = index.entries.remove(&victim).unwrap();
            index.total -= entry.len;
            let _ = std::fs::remove_file(self.dir.join(&victim));
            debug!(sha1 = %victim, "evicted from the cache");
        }
    }
}

impl Lead {
    pub fn max(&self) -> u64 {
        self.cache.max
    }

    /// Starts writing the body: room held for it, the temporary file to fill, created and announced to followers.
    pub async fn stream(&mut self, len: u64, content_type: Option<String>) -> io::Result<(PathBuf, tokio::fs::File)> {
        if !self.cache.reserve(len) {
            return Err(io::Error::other("no room left in the cache"));
        }
        self.reserved = len;
        let path = self.cache.temp(&self.sha1);
        let file = tokio::fs::File::create(&path).await?;
        self.tx.send_modify(|p| {
            p.stage = Stage::Streaming;
            p.path = path.clone();
            p.len = len;
            p.content_type = content_type;
        });
        Ok((path, file))
    }

    pub fn progress(&self, written: u64) {
        self.tx.send_modify(|p| p.written = written);
    }

    /// The download as followers see it.
    pub fn watch(&self) -> watch::Receiver<Progress> {
        self.tx.subscribe()
    }

    /// Counts a guest among those reading the download.
    pub fn reader(&self) -> Reader {
        Reader::new(&self.readers)
    }

    /// Whether any guest still reads the download.
    pub fn has_readers(&self) -> bool {
        self.readers.count.load(Ordering::SeqCst) > 0
    }

    /// Resolves once no guest reads the download.
    pub async fn unread(&self) {
        loop {
            let notified = self.readers.none_left.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.has_readers() {
                return;
            }
            notified.await;
        }
    }

    pub fn plain(&self) {
        self.tx.send_modify(|p| p.stage = Stage::Plain);
    }

    /// The whole body was written to `path`: kept when its SHA-1 is the one asked for.
    pub fn finish(&mut self, path: &Path, len: u64, sha1_of_body: &str) -> bool {
        let reserved = std::mem::take(&mut self.reserved);
        let kept = if sha1_of_body == self.sha1 {
            self.cache.insert(&self.sha1, path, len, reserved).is_ok()
        } else {
            self.cache.release(reserved);
            false
        };
        if !kept {
            let _ = std::fs::remove_file(path);
        }
        self.tx.send_modify(|p| p.stage = if kept { Stage::Done } else { Stage::Failed });
        kept
    }
}

impl Drop for Lead {
    fn drop(&mut self) {
        self.tx.send_if_modified(|p| {
            let unfinished = matches!(p.stage, Stage::Waiting | Stage::Streaming);
            if unfinished {
                p.stage = Stage::Failed;
                if !p.path.as_os_str().is_empty() {
                    let _ = std::fs::remove_file(&p.path);
                }
            }
            unfinished
        });
        if self.reserved > 0 {
            self.cache.release(self.reserved);
        }
        let mut flights = self.cache.flights.lock().unwrap();
        flights.by_key.remove(&self.key);
        if let Some(n) = flights.by_share.get_mut(&self.share) {
            *n -= 1;
            if *n == 0 {
                flights.by_share.remove(&self.share);
            }
        }
    }
}

pub(crate) fn is_sha1(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn least_recently_used_goes_first() {
        let dir = std::env::temp_dir().join(format!("qore-relay-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = Cache::open(dir.clone(), 10).unwrap();
        let put = |name: &str, len: usize| {
            let temp = cache.temp(name);
            std::fs::write(&temp, vec![0u8; len]).unwrap();
            cache.insert(name, &temp, len as u64, 0).unwrap();
        };
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let c = "c".repeat(40);
        put(&a, 4);
        put(&b, 4);
        assert!(cache.get(&a).is_some());
        put(&c, 4);
        assert!(cache.get(&b).is_none());
        assert!(cache.get(&a).is_some() && cache.get(&c).is_some());
        let reopened = Cache::open(dir.clone(), 10).unwrap();
        assert_eq!(reopened.index.lock().unwrap().total, 8);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn downloads_hold_their_room_and_are_capped() {
        let dir = std::env::temp_dir().join(format!("qore-relay-cache-room-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = Arc::new(Cache::open(dir.clone(), 10).unwrap());
        let sha1 = "d".repeat(40);
        let Flight::Lead(mut first) = cache.flight("s1 7270/a.zip d", "s1", &sha1) else { panic!("no lead") };
        assert!(matches!(cache.flight("s1 7270/a.zip d", "s1", &sha1), Flight::Follow(_)));
        let (path, _) = first.stream(6, None).await.unwrap();
        // The same SHA-1 asked for another path is another download, which finds no room left.
        let Flight::Lead(mut second) = cache.flight("s1 7270/b.zip d", "s1", &sha1) else { panic!("no lead") };
        assert!(second.stream(6, None).await.is_err());
        drop(second);
        drop(first);
        assert!(!path.exists());
        assert_eq!(cache.index.lock().unwrap().reserved, 0);

        let leads: Vec<Flight> = (0..MAX_DOWNLOADS_PER_SHARE).map(|i| cache.flight(&format!("s1 {i}"), "s1", &sha1)).collect();
        assert!(leads.iter().all(|f| matches!(f, Flight::Lead(_))));
        assert!(matches!(cache.flight("s1 more", "s1", &sha1), Flight::Busy));
        assert!(matches!(cache.flight("s2 other", "s2", &sha1), Flight::Lead(_)));
        drop(leads);
        assert!(matches!(cache.flight("s1 more", "s1", &sha1), Flight::Lead(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
