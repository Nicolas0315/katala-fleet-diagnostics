//! fleetdu: 並列ディレクトリ走査で容量を集計し、JSON と HDGraph 風の同心円 HTML を出す。
//!
//! `scan` は 1 台分を走査して JSON を書く。`report` は複数台の JSON を 1 枚の HTML にまとめる。

use clap::{Parser, Subcommand};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime};

#[derive(Parser)]
#[command(
    version,
    about = "Fast parallel disk usage scanner with HDGraph-style report"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 1 つ以上のルートを走査して JSON を出力する
    Scan {
        /// 走査するルート (複数可)
        roots: Vec<PathBuf>,
        /// 出力 JSON (省略時は stdout)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// ホスト名・パスを含まない容量サマリーを出力する
        #[arg(long, conflicts_with = "html")]
        summary: bool,
        /// 同時に HTML も書く
        #[arg(long)]
        html: Option<PathBuf>,
        /// レポートに出すホスト名
        #[arg(long)]
        host: Option<String>,
        /// 全体に対してこの割合未満のディレクトリは "(other)" にまとめる
        #[arg(long, default_value_t = 0.0002)]
        min_frac: f64,
        /// ツリーに残す最大深さ
        #[arg(long, default_value_t = 14)]
        depth: usize,
        /// 大きいファイルの上位件数
        #[arg(long, default_value_t = 200)]
        top: usize,
        /// 走査スレッド数 (0 = 論理コア数の 2 倍)
        #[arg(short = 'j', long, default_value_t = 0)]
        threads: usize,
        /// ファイルシステムの境界をまたぐ
        #[arg(long)]
        cross_fs: bool,
        /// Windows: ハードリンク判定を \\Windows 配下だけに絞って速くする (uv キャッシュ等を重複して数える)
        #[arg(long)]
        approx_links: bool,
        /// 除外するパス (前方一致、複数可)
        #[arg(long)]
        exclude: Vec<PathBuf>,
    },
    /// 複数の scan JSON を 1 枚の HTML にまとめる
    Report {
        inputs: Vec<PathBuf>,
        #[arg(short, long)]
        out: PathBuf,
    },
}

/// 走査中に保持するディレクトリ。ファイルは個別に持たず合計だけ持つ。
struct Dir {
    name: String,
    size: u64,
    files: u64,
    dirs: u64,
    own_files: u64,
    cachedir_tag: bool,
    errors: u64,
    children: Vec<Dir>,
}

impl Dir {
    fn new(name: String) -> Self {
        Dir {
            name,
            size: 0,
            files: 0,
            dirs: 0,
            own_files: 0,
            cachedir_tag: false,
            errors: 0,
            children: Vec::new(),
        }
    }

    /// 子の合計を自分に足し込む。size は own_files を起点にする。
    fn add_children_totals(&mut self) {
        self.size = self.own_files;
        for c in &self.children {
            self.size += c.size;
            self.files += c.files;
            self.dirs += c.dirs + 1;
            self.errors += c.errors;
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct OutNode {
    n: String,
    s: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    f: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    c: Vec<OutNode>,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

#[derive(Serialize, Deserialize)]
struct Category {
    name: String,
    bytes: u64,
    count: u64,
    top: Vec<(String, u64)>,
}

#[derive(Serialize)]
struct StorageSummary {
    schema: &'static str,
    observed_at_ms: u128,
    allocated_bytes: u64,
    files: u64,
    directories: u64,
    errors: u64,
    categories: Vec<SummaryCategory>,
}

#[derive(Serialize)]
struct SummaryCategory {
    kind: &'static str,
    allocated_bytes: u64,
    directories: u64,
}

#[derive(Serialize)]
#[serde(untagged)]
enum ScanOutput {
    Full(Box<Report>),
    Summary(StorageSummary),
}

#[derive(Serialize, Deserialize)]
struct Report {
    host: String,
    os: String,
    scanned_at: String,
    elapsed_ms: u128,
    threads: usize,
    roots: Vec<String>,
    total_bytes: u64,
    files: u64,
    dirs: u64,
    errors: u64,
    volumes: Vec<Volume>,
    tree: OutNode,
    top_files: Vec<(String, u64, u64)>,
    extensions: Vec<(String, u64, u64)>,
    age_buckets: Vec<(String, u64, u64)>,
    categories: Vec<Category>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Volume {
    mount: String,
    total: u64,
    free: u64,
}

/// スレッドごとの統計。各スレッドは自分の Mutex しか触らないので競合しない。
#[derive(Default)]
struct Stats {
    ext: HashMap<String, (u64, u64)>,
    top: BinaryHeap<Reverse<(u64, String, u64)>>,
    age: [(u64, u64); AGE_LABELS.len()],
}

const AGE_LABELS: [&str; 6] = ["<30d", "30-90d", "90d-1y", "1-2y", "2-5y", ">5y"];
const AGE_LIMITS_DAYS: [u64; 5] = [30, 90, 365, 730, 1825];

struct Ctx {
    summary: bool,
    top_n: usize,
    now: SystemTime,
    root_dev: Option<u64>,
    cross_fs: bool,
    exclude: Vec<PathBuf>,
    registry: Mutex<Vec<Arc<Mutex<Stats>>>>,
    inodes: Mutex<HashSet<(u64, u64)>>,
}

impl Stats {
    /// other の集計を自分へ足し込む。ext と top は other から取り出す (age は残る)。
    fn absorb(&mut self, other: &mut Stats) {
        for (k, v) in other.ext.drain() {
            let e = self.ext.entry(k).or_default();
            e.0 += v.0;
            e.1 += v.1;
        }
        for (mine, theirs) in self.age.iter_mut().zip(other.age.iter()) {
            mine.0 += theirs.0;
            mine.1 += theirs.1;
        }
        self.top.extend(other.top.drain());
    }
}

thread_local! {
    static LOCAL: OnceLock<Arc<Mutex<Stats>>> = const { OnceLock::new() };
}

impl Ctx {
    fn with_stats(&self, f: impl FnOnce(&mut Stats)) {
        LOCAL.with(|cell| {
            let s = cell.get_or_init(|| {
                let s = Arc::new(Mutex::new(Stats::default()));
                self.registry.lock().unwrap().push(s.clone());
                s
            });
            f(&mut s.lock().unwrap());
        });
    }
}

#[cfg(unix)]
fn dev_of(md: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(md.dev())
}
#[cfg(not(unix))]
fn dev_of(_md: &fs::Metadata) -> Option<u64> {
    None
}

enum Kind {
    Dir,
    File,
    Other,
}

/// 1 エントリ分の属性。size はディスク上の実使用量 (割り当て済みバイト)。
struct Entry {
    name: String,
    kind: Kind,
    size: u64,
    mtime: i64,
    dev: u64,
    ino: u64,
    nlink: u32,
}

/// 汎用経路: read_dir + エントリごとの lstat。Windows では属性が列挙時に取れるので追加の syscall はない。
#[cfg(not(target_os = "macos"))]
fn list_dir(path: &Path, errors: &mut u64) -> std::io::Result<Vec<Entry>> {
    let mut v = Vec::new();
    // Windows のハードリンクは主に \Windows 配下 (WinSxS ⇔ System32) にあるので、そこだけハンドルを開いて ID を取る
    #[cfg(windows)]
    let in_windows_dir = {
        let l = path.to_string_lossy().to_ascii_lowercase();
        EXACT_LINKS.get().copied().unwrap_or(false)
            || l.contains("\\windows\\")
            || l.ends_with("\\windows")
    };
    for ent in fs::read_dir(path)? {
        let Ok(ent) = ent else {
            *errors += 1;
            continue;
        };
        let Ok(md) = ent.metadata() else {
            *errors += 1;
            continue;
        };
        let ft = md.file_type();
        let kind = if ft.is_symlink() {
            Kind::Other
        } else if ft.is_dir() {
            Kind::Dir
        } else if ft.is_file() {
            Kind::File
        } else {
            Kind::Other
        };
        let mtime = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        #[cfg(unix)]
        let (size, dev, ino, nlink) = {
            use std::os::unix::fs::MetadataExt;
            (md.blocks() * 512, md.dev(), md.ino(), md.nlink() as u32)
        };
        #[cfg(windows)]
        let (size, dev, ino, nlink) = {
            use std::os::windows::fs::MetadataExt;
            // クラウド上にしか実体がないファイル (OneDrive のプレースホルダ等) は 0 とする
            const OFFLINE: u32 = 0x1000;
            const RECALL_ON_OPEN: u32 = 0x40000;
            const RECALL_ON_DATA_ACCESS: u32 = 0x400000;
            const SPARSE: u32 = 0x200;
            const COMPRESSED: u32 = 0x800;
            // CompactOS / WOF 圧縮のファイルは reparse point 属性を持つ (シンボリックリンクではない)
            const REPARSE_POINT: u32 = 0x400;
            let attrs = md.file_attributes();
            let size = if attrs & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0 {
                0
            } else if ft.is_file() && attrs & (SPARSE | COMPRESSED | REPARSE_POINT) != 0 {
                win::allocated_size(&ent.path()).unwrap_or(md.len())
            } else {
                md.len()
            };
            match (ft.is_file() && in_windows_dir)
                .then(|| win::file_id(&ent.path()))
                .flatten()
            {
                Some((vol, idx, links)) => (size, vol, idx, links),
                None => (size, 0, 0, 1),
            }
        };
        #[cfg(not(any(unix, windows)))]
        let (size, dev, ino, nlink) = (md.len(), 0, 0, 1);
        v.push(Entry {
            name: ent.file_name().to_string_lossy().into_owned(),
            kind,
            size,
            mtime,
            dev,
            ino,
            nlink,
        });
    }
    Ok(v)
}

#[cfg(windows)]
mod win {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        GetCompressedFileSizeW, GetFileInformationByHandle, INVALID_FILE_SIZE,
    };

    /// 疎ファイル・圧縮ファイルの実割り当てサイズ
    pub fn allocated_size(p: &Path) -> Option<u64> {
        let w: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut high = 0u32;
        let low = unsafe { GetCompressedFileSizeW(w.as_ptr(), &mut high) };
        if low == INVALID_FILE_SIZE && std::io::Error::last_os_error().raw_os_error() != Some(0) {
            return None;
        }
        Some(((high as u64) << 32) | low as u64)
    }

    /// (ボリュームシリアル, ファイルインデックス, リンク数)
    pub fn file_id(p: &Path) -> Option<(u64, u64, u32)> {
        let f = std::fs::OpenOptions::new()
            .access_mode(0x80) // FILE_READ_ATTRIBUTES
            .share_mode(7)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(p)
            .ok()?;
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) } == 0 {
            return None;
        }
        Some((
            info.dwVolumeSerialNumber as u64 | 1 << 40,
            ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
            info.nNumberOfLinks,
        ))
    }
}

/// macOS 経路: getattrlistbulk でディレクトリ内の全エントリの属性を数回の syscall でまとめて取る。
#[cfg(target_os = "macos")]
fn list_dir(path: &Path, errors: &mut u64) -> std::io::Result<Vec<Entry>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    const ATTR_CMN_NAME: u32 = 0x0000_0001;
    const ATTR_CMN_DEVID: u32 = 0x0000_0002;
    const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
    const ATTR_CMN_MODTIME: u32 = 0x0000_0400;
    const ATTR_CMN_FILEID: u32 = 0x0200_0000;
    const ATTR_CMN_ERROR: u32 = 0x2000_0000;
    const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
    const ATTR_FILE_LINKCOUNT: u32 = 0x0000_0001;
    const ATTR_FILE_ALLOCSIZE: u32 = 0x0000_0004;
    const VREG: u32 = 1;
    const VDIR: u32 = 2;

    #[repr(C)]
    struct AttrList {
        bitmapcount: u16,
        reserved: u16,
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }
    unsafe extern "C" {
        fn getattrlistbulk(fd: i32, al: *mut AttrList, buf: *mut u8, size: usize, opts: u64)
        -> i32;
    }
    let mut al = AttrList {
        bitmapcount: 5,
        reserved: 0,
        commonattr: ATTR_CMN_RETURNED_ATTRS
            | ATTR_CMN_ERROR
            | ATTR_CMN_NAME
            | ATTR_CMN_DEVID
            | ATTR_CMN_OBJTYPE
            | ATTR_CMN_MODTIME
            | ATTR_CMN_FILEID,
        volattr: 0,
        dirattr: 0,
        fileattr: ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE,
        forkattr: 0,
    };
    let c =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    struct Fd(i32);
    impl Drop for Fd {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }
    let _guard = Fd(fd);
    let mut buf = vec![0u8; 256 * 1024];
    let mut v = Vec::new();
    let rd_u32 = |b: &[u8], o: usize| u32::from_ne_bytes(b[o..o + 4].try_into().unwrap());
    let rd_i64 = |b: &[u8], o: usize| i64::from_ne_bytes(b[o..o + 8].try_into().unwrap());
    loop {
        let n = unsafe { getattrlistbulk(fd, &mut al, buf.as_mut_ptr(), buf.len(), 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if n == 0 {
            break;
        }
        let mut off = 0usize;
        for _ in 0..n {
            let b = &buf[off..];
            let len = rd_u32(b, 0) as usize;
            let common = rd_u32(b, 4);
            let fileattr = rd_u32(b, 16);
            let mut p = 24; // length + attribute_set_t (5 x u32)
            if common & ATTR_CMN_ERROR != 0 {
                let err = rd_u32(b, p);
                p += 4;
                if err != 0 {
                    *errors += 1;
                    off += len;
                    continue;
                }
            }
            let mut name = String::new();
            if common & ATTR_CMN_NAME != 0 {
                let rel = i32::from_ne_bytes(b[p..p + 4].try_into().unwrap()) as isize;
                let nlen = rd_u32(b, p + 4) as usize;
                let start = (p as isize + rel) as usize;
                let raw = &b[start..start + nlen.saturating_sub(1)];
                name = String::from_utf8_lossy(raw).into_owned();
                p += 8;
            }
            let mut dev = 0;
            if common & ATTR_CMN_DEVID != 0 {
                dev = rd_u32(b, p) as u64;
                p += 4;
            }
            let mut objtype = 0;
            if common & ATTR_CMN_OBJTYPE != 0 {
                objtype = rd_u32(b, p);
                p += 4;
            }
            let mut mtime = 0;
            if common & ATTR_CMN_MODTIME != 0 {
                mtime = rd_i64(b, p);
                p += 16;
            }
            let mut ino = 0;
            if common & ATTR_CMN_FILEID != 0 {
                ino = rd_i64(b, p) as u64;
                p += 8;
            }
            let mut nlink = 1;
            if fileattr & ATTR_FILE_LINKCOUNT != 0 {
                nlink = rd_u32(b, p);
                p += 4;
            }
            let mut size = 0;
            if fileattr & ATTR_FILE_ALLOCSIZE != 0 {
                size = rd_i64(b, p).max(0) as u64;
            }
            let kind = match objtype {
                VDIR => Kind::Dir,
                VREG => Kind::File,
                _ => Kind::Other,
            };
            v.push(Entry {
                name,
                kind,
                size,
                mtime,
                dev,
                ino,
                nlink,
            });
            off += len;
        }
    }
    Ok(v)
}

fn walk(path: &Path, name: String, ctx: &Ctx) -> Dir {
    let mut d = Dir::new(name);
    let entries = match list_dir(path, &mut d.errors) {
        Ok(v) => v,
        Err(_) => {
            d.errors += 1;
            return d;
        }
    };
    let now = ctx
        .now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut subdirs: Vec<(PathBuf, String)> = Vec::new();
    let mut file_rows: Vec<(u64, String, u64, String)> = Vec::new();
    for e in entries {
        match e.kind {
            Kind::Other => continue,
            Kind::Dir => {
                let p = path.join(&e.name);
                if ctx.exclude.iter().any(|x| p.starts_with(x)) {
                    continue;
                }
                // Windows は dev を持たないので境界判定はしない (reparse point は Other として除外済み)
                if !ctx.cross_fs && e.dev != 0 && ctx.root_dev.is_some_and(|r| r != e.dev) {
                    continue;
                }
                subdirs.push((p, e.name));
            }
            Kind::File => {
                if e.name == "CACHEDIR.TAG" {
                    d.cachedir_tag = true;
                }
                let sz = if e.nlink > 1 && !ctx.inodes.lock().unwrap().insert((e.dev, e.ino)) {
                    0
                } else {
                    e.size
                };
                d.own_files += sz;
                d.files += 1;
                if ctx.summary {
                    continue;
                }
                let age_days = ((now - e.mtime).max(0) / 86400) as u64;
                let ext = Path::new(&e.name)
                    .extension()
                    .map(|x| x.to_string_lossy().to_lowercase())
                    .filter(|x| x.len() <= 12)
                    .unwrap_or_else(|| "(none)".into());
                file_rows.push((sz, ext, age_days, e.name));
            }
        }
    }
    if !file_rows.is_empty() {
        ctx.with_stats(|st| {
            for (sz, ext, age, fname) in file_rows {
                let e = st.ext.entry(ext).or_default();
                e.0 += sz;
                e.1 += 1;
                let bucket = AGE_LIMITS_DAYS
                    .iter()
                    .position(|&l| age < l)
                    .unwrap_or(AGE_LIMITS_DAYS.len());
                st.age[bucket].0 += sz;
                st.age[bucket].1 += 1;
                let min_top = st.top.peek().map(|r| r.0.0).unwrap_or(0);
                if st.top.len() < ctx.top_n || sz > min_top {
                    st.top.push(Reverse((
                        sz,
                        path.join(&fname).to_string_lossy().into_owned(),
                        age,
                    )));
                    if st.top.len() > ctx.top_n {
                        st.top.pop();
                    }
                }
            }
        });
    }
    d.children = subdirs
        .into_par_iter()
        .map(|(p, n)| walk(&p, n, ctx))
        .collect();
    d.add_children_totals();
    d.children.sort_unstable_by_key(|c| Reverse(c.size));
    d
}

fn prune(d: &Dir, min: u64, depth: usize) -> OutNode {
    let mut c = Vec::new();
    if depth > 0 {
        let mut rest = 0u64;
        let mut rest_n = 0u64;
        for ch in &d.children {
            if ch.size >= min {
                c.push(prune(ch, min, depth - 1));
            } else {
                rest += ch.size;
                rest_n += 1;
            }
        }
        if rest > 0 {
            c.push(OutNode {
                n: format!("({rest_n} small dirs)"),
                s: rest,
                f: 0,
                c: vec![],
            });
        }
    }
    OutNode {
        n: d.name.clone(),
        s: d.size,
        f: d.files,
        c,
    }
}

/// 再生成できる・消しても困らない可能性が高いディレクトリの分類。
fn classify(name: &str, parent: &str, cachedir_tag: bool) -> Option<(&'static str, &'static str)> {
    let lower = name.to_ascii_lowercase();
    Some(match lower.as_str() {
        "node_modules" => ("node_modules", "node_modules"),
        ".venv" | "venv" => ("python_venv", "Python venv"),
        "__pycache__" | ".pytest_cache" | ".mypy_cache" | ".ruff_cache" => {
            ("python_cache", "Python cache")
        }
        "target" if cachedir_tag => ("rust_target", "Rust target"),
        "deriveddata" => ("xcode_derived_data", "Xcode DerivedData"),
        ".next" | ".nuxt" | ".turbo" | ".parcel-cache" | ".svelte-kit" => {
            ("js_build_cache", "JS build cache")
        }
        ".gradle" => ("gradle", "Gradle"),
        ".npm" | ".pnpm-store" | ".yarn" => ("js_package_cache", "JS package cache"),
        "bun" if parent == ".cache" => ("js_package_cache", "JS package cache"),
        "huggingface" => ("huggingface_models", "HuggingFace models"),
        ".ollama" | "ollama" => ("ollama_models", "Ollama models"),
        "caches" | ".cache" | "cache" | "inetcache" | "temp" | "tmp" => {
            ("caches_temp", "Caches/Temp")
        }
        "coresimulator" => ("ios_simulator", "iOS Simulator"),
        "docker" | "com.docker.docker" => ("docker", "Docker"),
        ".git" => ("git_objects", ".git objects"),
        "$recycle.bin" | ".trash" => ("trash", "Trash"),
        "windows.old" => ("windows_old", "Windows.old"),
        _ if cachedir_tag => ("cachedir_tag", "CACHEDIR.TAG dirs"),
        _ => return None,
    })
}

fn collect_categories(
    d: &Dir,
    path: Option<&Path>,
    parent: &str,
    out: &mut HashMap<&'static str, Category>,
) {
    if let Some((kind, label)) = classify(&d.name, parent, d.cachedir_tag) {
        if d.size > 0 {
            let e = out.entry(kind).or_insert_with(|| Category {
                name: label.into(),
                bytes: 0,
                count: 0,
                top: vec![],
            });
            e.bytes += d.size;
            e.count += 1;
            if let Some(path) = path {
                e.top.push((path.to_string_lossy().into_owned(), d.size));
            }
        }
        return;
    }
    for c in &d.children {
        collect_categories(
            c,
            path.map(|p| p.join(&c.name)).as_deref(),
            &d.name.to_ascii_lowercase(),
            out,
        );
    }
}

fn volumes() -> Vec<Volume> {
    let mut v = Vec::new();
    #[cfg(unix)]
    {
        if let Ok(o) = std::process::Command::new("df").arg("-kP").output() {
            for line in String::from_utf8_lossy(&o.stdout).lines().skip(1) {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() >= 6 && f[0].starts_with("/dev/") {
                    let total = f[1].parse::<u64>().unwrap_or(0) * 1024;
                    let free = f[3].parse::<u64>().unwrap_or(0) * 1024;
                    v.push(Volume {
                        mount: f[5..].join(" "),
                        total,
                        free,
                    });
                }
            }
        }
    }
    #[cfg(windows)]
    {
        let ps = "Get-Volume | ?{$_.DriveLetter -and $_.Size -gt 0} | %{ \"$($_.DriveLetter):\\`t$($_.Size)`t$($_.SizeRemaining)\" }";
        if let Ok(o) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", ps])
            .output()
        {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let f: Vec<&str> = line.trim().split('\t').collect();
                if f.len() == 3 {
                    v.push(Volume {
                        mount: f[0].into(),
                        total: f[1].parse().unwrap_or(0),
                        free: f[2].parse().unwrap_or(0),
                    });
                }
            }
        }
    }
    v
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .or_else(|| {
            std::process::Command::new("hostname")
                .arg("-s")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .unwrap_or_else(|| "unknown".into())
}

fn now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // UTC の ISO 8601 (外部 crate を使わず日付を計算する)
    let days = secs / 86400;
    let (h, m, s) = ((secs % 86400) / 3600, (secs % 3600) / 60, secs % 60);
    let z = days as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dd = doy - (153 * mp + 2) / 5 + 1;
    let mm = if mp < 10 { mp + 3 } else { mp - 9 };
    let yy = yoe + era * 400 + if mm <= 2 { 1 } else { 0 };
    format!("{yy:04}-{mm:02}-{dd:02}T{h:02}:{m:02}:{s:02}Z")
}

#[allow(clippy::too_many_arguments)]
fn scan(
    summary: bool,
    roots: Vec<PathBuf>,
    host: Option<String>,
    min_frac: f64,
    depth: usize,
    top: usize,
    threads: usize,
    cross_fs: bool,
    exclude: Vec<PathBuf>,
) -> Result<ScanOutput, std::time::SystemTimeError> {
    let threads = if threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get() * 2)
            .unwrap_or(8)
    } else {
        threads
    };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .stack_size(32 << 20)
        .build()
        .expect("thread pool");
    let started = Instant::now();
    let mut tops: Vec<Dir> = Vec::new();
    let mut all_stats = Stats::default();
    for root in &roots {
        let ctx = Ctx {
            summary,
            top_n: top,
            now: SystemTime::now(),
            root_dev: fs::metadata(root).ok().and_then(|m| dev_of(&m)),
            cross_fs,
            exclude: exclude.clone(),
            registry: Mutex::new(Vec::new()),
            inodes: Mutex::new(HashSet::new()),
        };
        let d = pool.install(|| walk(root, root.to_string_lossy().into_owned(), &ctx));
        for s in ctx.registry.lock().unwrap().iter() {
            all_stats.absorb(&mut s.lock().unwrap());
        }
        tops.push(d);
    }
    let elapsed_ms = started.elapsed().as_millis();

    let mut cats: HashMap<&'static str, Category> = HashMap::new();
    for d in &tops {
        for c in &d.children {
            collect_categories(
                c,
                (!summary)
                    .then(|| Path::new(&d.name).join(&c.name))
                    .as_deref(),
                "",
                &mut cats,
            );
        }
    }
    let root_dir = if tops.len() == 1 {
        tops.pop().unwrap()
    } else {
        let mut r = Dir::new("/".into());
        r.children = tops;
        r.add_children_totals();
        r
    };
    if summary {
        let mut categories: Vec<_> = cats
            .into_iter()
            .map(|(kind, cat)| SummaryCategory {
                kind,
                allocated_bytes: cat.bytes,
                directories: cat.count,
            })
            .collect();
        categories.sort_unstable_by_key(|c| (Reverse(c.allocated_bytes), c.kind));
        return Ok(ScanOutput::Summary(StorageSummary {
            schema: "fleetdu.storage-summary.v1",
            observed_at_ms: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_millis(),
            allocated_bytes: root_dir.size,
            files: root_dir.files,
            directories: root_dir.dirs,
            errors: root_dir.errors,
            categories,
        }));
    }

    let mut categories: Vec<Category> = cats.into_values().collect();
    for c in &mut categories {
        c.top.sort_unstable_by_key(|t| Reverse(t.1));
        c.top.truncate(15);
    }
    categories.sort_unstable_by_key(|c| Reverse(c.bytes));

    let min = ((root_dir.size as f64) * min_frac) as u64;

    let mut top_files: Vec<(String, u64, u64)> = all_stats
        .top
        .into_iter()
        .map(|Reverse((s, p, a))| (p, s, a))
        .collect();
    top_files.sort_unstable_by_key(|t| Reverse(t.1));
    top_files.truncate(top);
    let mut extensions: Vec<(String, u64, u64)> = all_stats
        .ext
        .into_iter()
        .map(|(k, (b, n))| (k, b, n))
        .collect();
    extensions.sort_unstable_by_key(|e| Reverse(e.1));
    extensions.truncate(60);

    Ok(ScanOutput::Full(Box::new(Report {
        host: host.unwrap_or_else(hostname),
        os: std::env::consts::OS.into(),
        scanned_at: now_iso(),
        elapsed_ms,
        threads,
        roots: roots
            .iter()
            .map(|r| r.to_string_lossy().into_owned())
            .collect(),
        total_bytes: root_dir.size,
        files: root_dir.files,
        dirs: root_dir.dirs,
        errors: root_dir.errors,
        volumes: volumes(),
        tree: prune(&root_dir, min.max(1), depth),
        top_files,
        extensions,
        age_buckets: AGE_LABELS
            .iter()
            .zip(all_stats.age.iter())
            .map(|(l, a)| (l.to_string(), a.0, a.1))
            .collect(),
        categories,
    })))
}

/// Windows で全ファイルのハードリンクを確認するか (既定。--approx-links で無効)
static EXACT_LINKS: OnceLock<bool> = OnceLock::new();

const TEMPLATE: &str = include_str!("report.html");

fn write_html(reports: &[Report], out: &Path) -> std::io::Result<()> {
    // </script> を含むパス名でもスクリプトが閉じないように < をエスケープする
    let json = serde_json::to_string(reports)?.replace('<', "\\u003c");
    fs::write(out, TEMPLATE.replace("/*__DATA__*/[]", &json))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().cmd {
        Cmd::Scan {
            summary,
            roots,
            out,
            html,
            host,
            min_frac,
            depth,
            top,
            threads,
            cross_fs,
            approx_links,
            exclude,
        } => {
            let _ = EXACT_LINKS.set(!approx_links);
            let roots = if roots.is_empty() {
                vec![PathBuf::from(".")]
            } else {
                roots
            };
            let output = scan(
                summary, roots, host, min_frac, depth, top, threads, cross_fs, exclude,
            )?;
            if let ScanOutput::Full(r) = &output {
                eprintln!(
                    "{}: {:.1} GiB, {} files, {} dirs, {} errors in {:.1}s ({} threads)",
                    r.host,
                    r.total_bytes as f64 / (1u64 << 30) as f64,
                    r.files,
                    r.dirs,
                    r.errors,
                    r.elapsed_ms as f64 / 1000.0,
                    r.threads
                );
            }
            let json = serde_json::to_string(&output)?;
            match out {
                Some(p) => fs::write(p, &json)?,
                None => println!("{json}"),
            }
            if let (Some(h), ScanOutput::Full(r)) = (html, output) {
                write_html(std::slice::from_ref(&r), &h)?;
            }
        }
        Cmd::Report { inputs, out } => {
            let mut reports = Vec::new();
            for p in inputs {
                let bytes = fs::read(&p)?;
                let r: Report =
                    serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", p.display()))?;
                reports.push(r);
            }
            write_html(&reports, &out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str, own: u64, files: u64, children: Vec<Dir>) -> Dir {
        let mut d = Dir::new(name.into());
        d.own_files = own;
        d.files = files;
        d.children = children;
        d.add_children_totals();
        d
    }

    #[test]
    fn add_children_totals_sums_sizes_files_dirs_and_errors() {
        let mut leaf = dir("leaf", 10, 1, vec![]);
        leaf.errors = 2;
        let mid = dir("mid", 5, 1, vec![leaf]);
        let root = dir("root", 1, 1, vec![mid, dir("empty", 0, 0, vec![])]);
        assert_eq!(root.size, 16);
        assert_eq!(root.files, 3);
        assert_eq!(root.dirs, 3);
        assert_eq!(root.errors, 2);
    }

    #[test]
    fn stats_absorb_moves_everything_and_empties_source() {
        let mut a = Stats::default();
        a.ext.insert("rs".into(), (10, 1));
        a.age[0] = (10, 1);
        let mut b = Stats::default();
        b.ext.insert("rs".into(), (5, 2));
        b.ext.insert("md".into(), (3, 1));
        b.age[0] = (5, 2);
        b.age[5] = (3, 1);
        b.top.push(Reverse((5, "x.rs".into(), 0)));
        a.absorb(&mut b);
        assert_eq!(a.ext["rs"], (15, 3));
        assert_eq!(a.ext["md"], (3, 1));
        assert_eq!(a.age[0], (15, 3));
        assert_eq!(a.age[5], (3, 1));
        assert_eq!(a.top.len(), 1);
        assert!(b.ext.is_empty() && b.top.is_empty());
    }
}
