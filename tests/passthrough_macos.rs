// In-process integration tests that drive the `PassthroughFs` FUSE `FileSystem`
// implementation directly against a real macOS temp directory.
//
// There is NO VM, NO daemon, NO vhost-user socket here: we construct a
// `PassthroughFs` rooted at a `tempfile::TempDir`, call `init()` once, and then
// invoke the `FileSystem` trait methods exactly as `server.rs` would, but purely
// in-process. This exercises the macOS-specific passthrough code paths
// (getdirentries64 paging, O_SYMLINK, xattr syscalls, ...) without a guest.
//
// The whole file is gated to macOS: it asserts macOS-native behaviour (e.g. the
// raw errno returned by the xattr syscalls) and is meaningless on Linux.
#![cfg(target_os = "macos")]

use std::ffi::CString;
use std::fs;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

use tempfile::TempDir;

use virtiofsd::filesystem::{
    Context, DirectoryIterator, Extensions, FileSystem, GetxattrReply, ListxattrReply,
    SetxattrFlags, ZeroCopyReader, ZeroCopyWriter,
};
use virtiofsd::fuse::{FsOptions, ROOT_ID};
use virtiofsd::oslib::{ReadvFlags, WritevFlags};
use virtiofsd::passthrough::open_flags::GuestArch;
use virtiofsd::passthrough::read_only::PassthroughFsRo;
use virtiofsd::passthrough::{Config, InodeFileHandlesMode, PassthroughFs};
use virtiofsd::soft_idmap::{GuestGid, GuestUid};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Build a `Context` whose uid/gid match the current process's *effective*
/// uid/gid. This is mandatory: `PassthroughFs` impersonates the guest via
/// seteuid/setegid per request, and as a non-root test process that only works
/// (as a no-op) when the requested ids already equal our effective ids.
fn current_ctx() -> Context {
    // Safe: geteuid/getegid never fail.
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    Context {
        uid: GuestUid::from(uid),
        gid: GuestGid::from(gid),
        pid: 0,
    }
}

/// Create a fixture temp dir, build a `PassthroughFs` rooted at it, run `init()`
/// once, and return both. `xattr` is enabled so the xattr tests work; it is
/// harmless for the others.
fn setup() -> (TempDir, PassthroughFs) {
    let dir = TempDir::new().expect("create temp dir");
    let root = dir.path().to_str().expect("temp path is utf-8").to_string();

    let cfg = Config {
        root_dir: root,
        inode_file_handles: InodeFileHandlesMode::Never,
        xattr: true,
        ..Default::default()
    };

    let fs = PassthroughFs::new(cfg).expect("PassthroughFs::new");
    fs.init(FsOptions::empty()).expect("fs.init");
    (dir, fs)
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("no interior nul")
}

/// Look up `name` under `parent`, returning the resulting inode.
fn lookup_inode(fs: &PassthroughFs, parent: u64, name: &str) -> u64 {
    let entry = fs
        .lookup(current_ctx(), parent, cstr(name).as_c_str())
        .unwrap_or_else(|e| panic!("lookup {:?} failed: {}", name, e));
    entry.inode
}

// ---------------------------------------------------------------------------
// In-memory ZeroCopy shims for the read/write path.
//
// `PassthroughFs::write` calls `ZeroCopyReader::write_to_file_at` (guest -> file)
// and `PassthroughFs::read` calls `ZeroCopyWriter::read_from_file_at`
// (file -> guest). Both use `pwrite`/`pread` under the hood so the fd offset is
// untouched. We pass `&mut shim` to `fs.read`/`fs.write` (the blanket
// `impl ZeroCopy* for &mut T` in filesystem.rs makes that a valid `W`/`R`),
// so the shim is only borrowed and its buffer/cursor remain inspectable after
// the call.
// ---------------------------------------------------------------------------

/// Source of bytes copied into a file (models the guest payload of a write).
struct VecReader {
    data: Vec<u8>,
    pos: usize,
}

impl ZeroCopyReader for VecReader {
    fn write_to_file_at(
        &mut self,
        f: &File,
        count: usize,
        off: u64,
        _flags: Option<WritevFlags>,
    ) -> io::Result<usize> {
        let n = count.min(self.data.len() - self.pos);
        // Safe: writing `n` bytes from an owned buffer to a valid fd.
        let w = unsafe {
            libc::pwrite(
                f.as_raw_fd(),
                self.data[self.pos..].as_ptr() as *const libc::c_void,
                n,
                off as libc::off_t,
            )
        };
        if w < 0 {
            return Err(io::Error::last_os_error());
        }
        self.pos += w as usize;
        Ok(w as usize)
    }
}

/// Sink of bytes copied out of a file (models the guest buffer of a read).
struct VecWriter {
    data: Vec<u8>,
}

impl ZeroCopyWriter for VecWriter {
    fn read_from_file_at(
        &mut self,
        f: &File,
        count: usize,
        off: u64,
        _flags: Option<ReadvFlags>,
    ) -> io::Result<usize> {
        let mut buf = vec![0u8; count];
        // Safe: reading up to `count` bytes from a valid fd into an owned buffer.
        let r = unsafe {
            libc::pread(
                f.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                count,
                off as libc::off_t,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        self.data.extend_from_slice(&buf[..r as usize]);
        Ok(r as usize)
    }
}

/// Look up (creating first via host `std::fs` if needed) and open a file for
/// read/write, returning `(inode, handle)`.
fn open_rdwr(fs: &PassthroughFs, name: &str) -> (u64, u64) {
    let inode = lookup_inode(fs, ROOT_ID, name);
    let (handle_opt, _opts) = fs
        .open(current_ctx(), inode, false, libc::O_RDWR as u32)
        .expect("open O_RDWR");
    let handle = handle_opt.expect("open returned a handle");
    (inode, handle)
}

/// Page through an entire directory the way the FUSE server does: repeatedly
/// call `readdir`, consuming at most `PAGE` entries per call, tracking the last
/// entry offset, and re-calling `readdir` with that offset until a call yields
/// no entries. Returns every entry name seen (including "." / "..").
fn read_all_dir_names(fs: &PassthroughFs, inode: u64) -> Vec<CString> {
    // Cap entries consumed per readdir call so that the skip/offset logic is
    // actually exercised across multiple pages. 137 is
    // deliberately not a divisor of 500 so partial final pages are hit.
    const PAGE: usize = 137;

    let ctx = current_ctx();
    let (handle_opt, _opts) = fs.opendir(ctx, inode, 0).expect("opendir");
    let handle = handle_opt.expect("opendir returned a handle");

    let mut names = Vec::new();
    let mut offset: u64 = 0;
    loop {
        let mut rd = fs
            .readdir(ctx, inode, handle, 4096, offset)
            .expect("readdir");
        let mut got_any = false;
        let mut n = 0;
        while n < PAGE {
            match DirectoryIterator::next(&mut rd) {
                Some(entry) => {
                    got_any = true;
                    offset = entry.offset;
                    names.push(entry.name.to_owned());
                    n += 1;
                }
                None => break,
            }
        }
        if !got_any {
            break;
        }
    }

    fs.releasedir(ctx, inode, 0, handle).expect("releasedir");
    names
}

// ---------------------------------------------------------------------------
// Test 1: construction succeeds
// ---------------------------------------------------------------------------

#[test]
fn new_succeeds_against_temp_root() {
    // Would have caught the ENOSYS-at-startup regression: `PassthroughFs::new`
    // probes file-handle support, which must be forced off on macOS.
    let dir = TempDir::new().expect("temp dir");
    let cfg = Config {
        root_dir: dir.path().to_str().unwrap().to_string(),
        inode_file_handles: InodeFileHandlesMode::Never,
        ..Default::default()
    };
    let fs = PassthroughFs::new(cfg).expect("PassthroughFs::new must succeed on macOS");
    fs.init(FsOptions::empty())
        .expect("init must succeed on macOS");
}

// ---------------------------------------------------------------------------
// Test 2: lookup hit and miss
// ---------------------------------------------------------------------------

#[test]
fn lookup_hit_and_miss() {
    let (dir, fs) = setup();
    fs::write(dir.path().join("present.txt"), b"hi").unwrap();

    let entry = fs
        .lookup(current_ctx(), ROOT_ID, cstr("present.txt").as_c_str())
        .expect("lookup of existing file");
    assert_ne!(entry.inode, 0, "existing file must have a non-zero inode");

    let miss = fs.lookup(current_ctx(), ROOT_ID, cstr("nope.txt").as_c_str());
    // `Entry` does not implement `Debug`, so use `.err()` rather than `expect_err`.
    let err = miss.err().expect("lookup of missing file must fail");
    assert_eq!(
        err.raw_os_error(),
        Some(libc::ENOENT),
        "missing lookup must be ENOENT, got {err}"
    );
}

// ---------------------------------------------------------------------------
// Test 3: getattr reports the correct size
// ---------------------------------------------------------------------------

#[test]
fn getattr_reports_size() {
    let (dir, fs) = setup();
    let contents = b"hello world!"; // 12 bytes
    fs::write(dir.path().join("sized.txt"), contents).unwrap();

    let inode = lookup_inode(&fs, ROOT_ID, "sized.txt");
    let (attr, _timeout) = fs
        .getattr(current_ctx(), inode, None)
        .expect("getattr on file");
    assert_eq!(
        attr.size,
        contents.len() as u64,
        "getattr size must match bytes written"
    );
}

// ---------------------------------------------------------------------------
// Test 4: readdir returns all ~500 entries with no dupes / truncation
// ---------------------------------------------------------------------------

#[test]
fn readdir_returns_all_500_entries() {
    let (dir, fs) = setup();

    let big = dir.path().join("bigdir");
    fs::create_dir(&big).unwrap();
    const N: usize = 500;
    let mut expected: Vec<String> = Vec::with_capacity(N);
    for i in 0..N {
        let name = format!("file_{i:04}");
        fs::write(big.join(&name), b"").unwrap();
        expected.push(name);
    }

    let inode = lookup_inode(&fs, ROOT_ID, "bigdir");
    let raw = read_all_dir_names(&fs, inode);

    // Drop "." and ".." and convert to owned Strings.
    let mut got: Vec<String> = raw
        .iter()
        .filter_map(|c| c.to_str().ok())
        .filter(|n| *n != "." && *n != "..")
        .map(|n| n.to_string())
        .collect();

    // No duplicates.
    let mut deduped = got.clone();
    deduped.sort();
    deduped.dedup();
    assert_eq!(
        deduped.len(),
        got.len(),
        "readdir returned duplicate entries ({} raw vs {} unique)",
        got.len(),
        deduped.len()
    );

    // Exactly the 500 files we created, no truncation.
    got.sort();
    expected.sort();
    assert_eq!(
        got.len(),
        N,
        "expected {N} entries, got {} (truncation/paging bug)",
        got.len()
    );
    assert_eq!(got, expected, "readdir entry set mismatch");
}

// ---------------------------------------------------------------------------
// Test 5: xattr set/get roundtrip + missing-xattr errno
// ---------------------------------------------------------------------------

#[test]
fn setxattr_getxattr_roundtrip_and_missing_errno() {
    let (dir, fs) = setup();
    fs::write(dir.path().join("xattr.txt"), b"body").unwrap();
    let inode = lookup_inode(&fs, ROOT_ID, "xattr.txt");
    let ctx = current_ctx();

    let name = cstr("user.testattr");
    let value = b"the-value";

    fs.setxattr(
        ctx,
        inode,
        name.as_c_str(),
        value,
        0,
        SetxattrFlags::empty(),
    )
    .expect("setxattr");

    // Read it back: pass a generous size so we get the Value variant.
    let reply = fs
        .getxattr(ctx, inode, name.as_c_str(), 256)
        .expect("getxattr");
    match reply {
        GetxattrReply::Value(v) => assert_eq!(v, value, "xattr value roundtrip mismatch"),
        GetxattrReply::Count(c) => panic!("expected Value, got Count({})", c),
    }

    // Missing xattr. Driving `PassthroughFs` directly returns the *native*
    // macOS errno straight from `fgetxattr`, i.e. ENOATTR (93). The
    // Linux-facing translation to ENODATA (61) that the task references lives
    // in `server.rs::errno_to_linux` and is applied only when the reply is
    // marshalled back to the guest -- it is NOT part of `PassthroughFs`, so it
    // cannot be observed in-process. See the test report for details.
    let missing = fs.getxattr(ctx, inode, cstr("user.does_not_exist").as_c_str(), 256);
    // `GetxattrReply` does not implement `Debug`; use `.err()`.
    let err = missing.err().expect("getxattr of missing attr must fail");
    assert_eq!(
        err.raw_os_error(),
        Some(libc::ENOATTR),
        "missing xattr should surface native macOS ENOATTR (93) at the \
         PassthroughFs layer; server.rs::errno_to_linux later maps 93 -> 61 \
         (Linux ENODATA) before it reaches the guest. Got {err}"
    );
    // Guard the specific numbers the task cares about so the intent is explicit.
    assert_eq!(libc::ENOATTR, 93, "macOS ENOATTR is 93");
    assert_ne!(
        err.raw_os_error(),
        Some(61),
        "not yet translated in-process"
    );
}

// ---------------------------------------------------------------------------
// Test 6: listxattr sees the attribute we set
// ---------------------------------------------------------------------------

#[test]
fn listxattr_lists_set_attr() {
    let (dir, fs) = setup();
    fs::write(dir.path().join("listed.txt"), b"body").unwrap();
    let inode = lookup_inode(&fs, ROOT_ID, "listed.txt");
    let ctx = current_ctx();

    let name = cstr("user.listme");
    fs.setxattr(ctx, inode, name.as_c_str(), b"v", 0, SetxattrFlags::empty())
        .expect("setxattr");

    let reply = fs.listxattr(ctx, inode, 4096).expect("listxattr");
    let names: Vec<String> = match reply {
        ListxattrReply::Names(buf) => buf
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect(),
        ListxattrReply::Count(c) => panic!("expected Names, got Count({})", c),
    };
    assert!(
        names.iter().any(|n| n == "user.listme"),
        "listxattr must include the attr we set; got {:?}",
        names
    );
}

// ---------------------------------------------------------------------------
// Test 7: symlink + readlink roundtrip; attr shows S_IFLNK
// ---------------------------------------------------------------------------

#[test]
fn symlink_readlink_roundtrip() {
    let (dir, fs) = setup();
    // Create the target so the link is not dangling (not strictly required).
    fs::write(dir.path().join("target.txt"), b"target body").unwrap();
    let ctx = current_ctx();

    let target = cstr("target.txt");
    let linkname = cstr("mylink");
    let entry = fs
        .symlink(
            ctx,
            target.as_c_str(),
            ROOT_ID,
            linkname.as_c_str(),
            Extensions::default(),
        )
        .expect("symlink");

    // The Entry returned by symlink() must already describe a symlink.
    assert_eq!(
        entry.attr.mode & (libc::S_IFMT as u32),
        libc::S_IFLNK as u32,
        "symlink entry attr must be S_IFLNK"
    );

    // readlink must round-trip the target.
    let got = fs.readlink(ctx, entry.inode).expect("readlink");
    assert_eq!(
        got,
        target.as_bytes(),
        "readlink target mismatch: {:?}",
        String::from_utf8_lossy(&got)
    );

    // A fresh lookup of the symlink must also report S_IFLNK (i.e. we did not
    // follow the link).
    let looked = fs
        .lookup(ctx, ROOT_ID, linkname.as_c_str())
        .expect("lookup symlink");
    assert_eq!(
        looked.attr.mode & (libc::S_IFMT as u32),
        libc::S_IFLNK as u32,
        "lookup of symlink must report S_IFLNK"
    );
}

// ---------------------------------------------------------------------------
// Test 8: mkdir / rename / unlink lifecycle
// ---------------------------------------------------------------------------

#[test]
fn readdir_keeps_its_place_when_the_directory_changes() {
    let (dir, fs) = setup();
    for i in 0..300 {
        fs::write(dir.path().join(format!("file_{i:04}")), b"").unwrap();
    }
    let ctx = current_ctx();
    let handle = fs.opendir(ctx, ROOT_ID, 0).unwrap().0.unwrap();
    let names = |offset: u64, limit: usize| {
        let mut rd = fs.readdir(ctx, ROOT_ID, handle, 4096, offset).unwrap();
        let mut names = Vec::new();
        while let Some(entry) = (names.len() < limit).then(|| rd.next()).flatten() {
            names.push(entry.name.to_str().unwrap().to_owned());
        }
        names
    };

    let first = names(0, 100);
    for name in first.iter().filter(|name| name.starts_with("file_")) {
        fs::remove_file(dir.path().join(name)).unwrap();
    }
    let rest = names(100, usize::MAX);

    // What the first page named is gone; nothing after it is skipped for that.
    assert_eq!(first.len() + rest.len(), 302);
    assert!(rest.iter().all(|name| !first.contains(name)));
    // From the start again, the listing is a new one.
    assert_eq!(names(0, usize::MAX).len(), rest.len() + 2);
}

#[test]
fn mkdir_rename_unlink_lifecycle() {
    let (dir, fs) = setup();
    fs::write(dir.path().join("a.txt"), b"a").unwrap();
    fs::write(dir.path().join("b.txt"), b"b").unwrap();
    let ctx = current_ctx();

    // mkdir + lookup confirms the new directory.
    let mkdir_entry = fs
        .mkdir(
            ctx,
            ROOT_ID,
            cstr("newdir").as_c_str(),
            0o755,
            0,
            Extensions::default(),
        )
        .expect("mkdir");
    assert_eq!(
        mkdir_entry.attr.mode & (libc::S_IFMT as u32),
        libc::S_IFDIR as u32,
        "mkdir entry must be a directory"
    );
    let looked = fs
        .lookup(ctx, ROOT_ID, cstr("newdir").as_c_str())
        .expect("lookup newdir");
    assert_eq!(
        looked.attr.mode & (libc::S_IFMT as u32),
        libc::S_IFDIR as u32,
        "looked-up newdir must be a directory"
    );

    // rename a.txt -> a2.txt.
    fs.rename(
        ctx,
        ROOT_ID,
        cstr("a.txt").as_c_str(),
        ROOT_ID,
        cstr("a2.txt").as_c_str(),
        0,
    )
    .expect("rename");
    fs.lookup(ctx, ROOT_ID, cstr("a2.txt").as_c_str())
        .expect("renamed target must exist");
    let old = fs.lookup(ctx, ROOT_ID, cstr("a.txt").as_c_str());
    assert_eq!(
        old.err().expect("old name must be gone").raw_os_error(),
        Some(libc::ENOENT),
        "lookup of renamed-away name must be ENOENT"
    );

    // unlink b.txt, then confirm it's gone.
    fs.unlink(ctx, ROOT_ID, cstr("b.txt").as_c_str())
        .expect("unlink");
    let gone = fs.lookup(ctx, ROOT_ID, cstr("b.txt").as_c_str());
    assert_eq!(
        gone.err()
            .expect("unlinked file must be gone")
            .raw_os_error(),
        Some(libc::ENOENT),
        "lookup of unlinked file must be ENOENT"
    );
}

// ---------------------------------------------------------------------------
// Test 9: write then read roundtrip through the real pwrite/pread path
// ---------------------------------------------------------------------------

#[test]
fn write_then_read_roundtrip() {
    let (dir, fs) = setup();
    let path = dir.path().join("rw.txt");
    fs::write(&path, b"").unwrap(); // create empty file
    let ctx = current_ctx();
    let (inode, handle) = open_rdwr(&fs, "rw.txt");

    let payload = b"hello virtiofs\n";
    let mut reader = VecReader {
        data: payload.to_vec(),
        pos: 0,
    };
    let written = fs
        .write(
            ctx,
            inode,
            handle,
            &mut reader,
            payload.len() as u32,
            0,
            None,
            false,
            false,
            0,
        )
        .expect("write");
    assert_eq!(written, payload.len(), "write must report full length");

    // (a) Verify via the real host file.
    let on_disk = fs::read(&path).expect("read back from host");
    assert_eq!(on_disk, payload, "on-disk bytes must match what we wrote");

    // (b) Verify via fs.read into a VecWriter.
    let mut writer = VecWriter { data: Vec::new() };
    let got = fs
        .read(
            ctx,
            inode,
            handle,
            &mut writer,
            payload.len() as u32,
            0,
            None,
            0,
        )
        .expect("read");
    assert_eq!(got, payload.len(), "read must report full length");
    assert_eq!(
        writer.data, payload,
        "fs.read bytes must match what we wrote"
    );

    fs.release(ctx, inode, 0, handle, false, false, None).ok();
}

// ---------------------------------------------------------------------------
// Test 10: write at a non-zero offset leaves a zero hole before it
// ---------------------------------------------------------------------------

#[test]
fn write_at_nonzero_offset() {
    let (dir, fs) = setup();
    let path = dir.path().join("hole.txt");
    fs::write(&path, b"").unwrap();
    let ctx = current_ctx();
    let (inode, handle) = open_rdwr(&fs, "hole.txt");

    const OFF: u64 = 8;
    let payload = b"XYZW"; // 4 bytes at offset 8
    let mut reader = VecReader {
        data: payload.to_vec(),
        pos: 0,
    };
    let written = fs
        .write(
            ctx,
            inode,
            handle,
            &mut reader,
            payload.len() as u32,
            OFF,
            None,
            false,
            false,
            0,
        )
        .expect("write at offset");
    assert_eq!(written, payload.len());

    // File must now be OFF + payload.len() bytes long.
    let on_disk = fs::read(&path).expect("read back");
    assert_eq!(
        on_disk.len() as u64,
        OFF + payload.len() as u64,
        "file size must be offset + written length"
    );
    // A hole of zeros precedes the data.
    assert_eq!(
        &on_disk[..OFF as usize],
        &[0u8; OFF as usize],
        "hole must be zeros"
    );
    // The payload lands exactly at OFF.
    assert_eq!(
        &on_disk[OFF as usize..],
        payload,
        "payload must land at offset"
    );

    // Confirm the same via fs.read at the offset.
    let mut writer = VecWriter { data: Vec::new() };
    let got = fs
        .read(
            ctx,
            inode,
            handle,
            &mut writer,
            payload.len() as u32,
            OFF,
            None,
            0,
        )
        .expect("read at offset");
    assert_eq!(got, payload.len());
    assert_eq!(
        writer.data, payload,
        "fs.read at offset must return payload"
    );

    fs.release(ctx, inode, 0, handle, false, false, None).ok();
}

// ---------------------------------------------------------------------------
// Test 11: large (128 KiB) write + read, exercising the short-copy loop
// ---------------------------------------------------------------------------

#[test]
fn large_write_read_128k() {
    let (dir, fs) = setup();
    let path = dir.path().join("big.bin");
    fs::write(&path, b"").unwrap();
    let ctx = current_ctx();
    let (inode, handle) = open_rdwr(&fs, "big.bin");

    const LEN: usize = 128 * 1024;
    // Known, non-trivial pattern so any misplacement is caught.
    let pattern: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();

    // Write, looping in case a single write_to_file_at reports a short count.
    // `&mut reader` persists `pos` across calls; we advance the file offset in
    // lockstep.
    let mut reader = VecReader {
        data: pattern.clone(),
        pos: 0,
    };
    let mut off: u64 = 0;
    while reader.pos < reader.data.len() {
        let remaining = (reader.data.len() - reader.pos) as u32;
        let n = fs
            .write(
                ctx,
                inode,
                handle,
                &mut reader,
                remaining,
                off,
                None,
                false,
                false,
                0,
            )
            .expect("large write");
        assert!(n > 0, "write made no progress");
        off += n as u64;
    }
    assert_eq!(off as usize, LEN, "total bytes written must equal LEN");

    // Read back, looping on short reads.
    let mut writer = VecWriter { data: Vec::new() };
    let mut roff: u64 = 0;
    while writer.data.len() < LEN {
        let remaining = (LEN - writer.data.len()) as u32;
        let n = fs
            .read(ctx, inode, handle, &mut writer, remaining, roff, None, 0)
            .expect("large read");
        if n == 0 {
            break; // EOF
        }
        roff += n as u64;
    }
    assert_eq!(writer.data.len(), LEN, "read-back length must equal LEN");
    assert_eq!(writer.data, pattern, "128k roundtrip must be byte-exact");

    fs.release(ctx, inode, 0, handle, false, false, None).ok();
}

// ---------------------------------------------------------------------------
// Guest open flags are decoded with the guest architecture's Linux values
// ---------------------------------------------------------------------------

// Open flags common to every Linux architecture.
const LINUX_O_CREAT: u32 = 0o100;
const LINUX_O_EXCL: u32 = 0o200;

/// The values of `O_DIRECT`, `O_LARGEFILE` and `O_DIRECTORY` a guest of `arch`
/// sends (`arch/arm64/include/uapi/asm/fcntl.h`, `asm-generic/fcntl.h`). A 64-bit
/// guest kernel adds `O_LARGEFILE` to every open.
fn guest_flags(arch: GuestArch) -> (u32, u32, u32) {
    match arch {
        GuestArch::X86_64 => (0o40000, 0o100000, 0o200000),
        GuestArch::Aarch64 => (0o200000, 0o400000, 0o40000),
    }
}

const GUEST_ARCHES: [GuestArch; 2] = [GuestArch::X86_64, GuestArch::Aarch64];

fn setup_guest(guest_arch: GuestArch, allow_direct_io: bool) -> (TempDir, PassthroughFs) {
    let dir = TempDir::new().expect("create temp dir");
    let cfg = Config {
        root_dir: dir.path().to_str().expect("temp path is utf-8").to_string(),
        inode_file_handles: InodeFileHandlesMode::Never,
        guest_arch,
        allow_direct_io,
        ..Default::default()
    };
    let fs = PassthroughFs::new(cfg).expect("PassthroughFs::new");
    fs.init(FsOptions::empty()).expect("fs.init");
    (dir, fs)
}

/// The open `xfs_repair -n` makes. An arm64 guest's `O_DIRECT` is x86_64's
/// `O_DIRECTORY`, and decoding it as such failed this open with `ENOTDIR`.
#[test]
fn a_guest_opens_a_regular_file_with_o_direct() {
    for arch in GUEST_ARCHES {
        let (direct, largefile, _) = guest_flags(arch);
        for allow_direct_io in [false, true] {
            let what = format!("{arch} guest, allow_direct_io={allow_direct_io}");
            let (dir, fs) = setup_guest(arch, allow_direct_io);
            fs::write(dir.path().join("x.img"), b"image").unwrap();
            let ctx = current_ctx();
            let inode = lookup_inode(&fs, ROOT_ID, "x.img");

            let (handle, _) = fs
                .open(
                    ctx,
                    inode,
                    false,
                    libc::O_RDONLY as u32 | direct | largefile,
                )
                .unwrap_or_else(|e| panic!("{}: O_RDONLY|O_DIRECT open failed: {}", what, e));
            let handle = handle.expect("open returned a handle");

            let mut writer = VecWriter { data: Vec::new() };
            fs.read(ctx, inode, handle, &mut writer, 4096, 0, None, 0)
                .unwrap_or_else(|e| panic!("{}: read failed: {}", what, e));
            assert_eq!(writer.data, b"image", "{what}");
            fs.release(ctx, inode, 0, handle, false, false, None).ok();
        }
    }
}

/// The guest's own `O_DIRECTORY` is honoured: a directory opens, and a regular
/// file is refused with `ENOTDIR`.
#[test]
fn a_guest_o_directory_is_decoded() {
    for arch in GUEST_ARCHES {
        let (_, largefile, directory) = guest_flags(arch);
        let (dir, fs) = setup_guest(arch, false);
        fs::create_dir(dir.path().join("d")).unwrap();
        fs::write(dir.path().join("f"), b"").unwrap();
        let ctx = current_ctx();

        let d = lookup_inode(&fs, ROOT_ID, "d");
        let (handle, _) = fs
            .opendir(ctx, d, directory | largefile)
            .unwrap_or_else(|e| panic!("{} guest: opendir failed: {}", arch, e));
        fs.releasedir(ctx, d, 0, handle.expect("opendir returned a handle"))
            .unwrap();

        let f = lookup_inode(&fs, ROOT_ID, "f");
        let err = fs
            .open(ctx, f, false, directory | largefile)
            .err()
            .unwrap_or_else(|| panic!("{} guest: O_DIRECTORY open of a file succeeded", arch));
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ENOTDIR),
            "{arch} guest: {err}"
        );
    }
}

#[test]
fn a_guest_creates_a_file_with_o_direct() {
    for arch in GUEST_ARCHES {
        let (direct, largefile, _) = guest_flags(arch);
        let (dir, fs) = setup_guest(arch, true);
        let ctx = current_ctx();
        let flags = libc::O_RDWR as u32 | LINUX_O_CREAT | direct | largefile;

        let (entry, handle, _) = fs
            .create(
                ctx,
                ROOT_ID,
                cstr("new.img").as_c_str(),
                0o644,
                false,
                flags,
                0,
                Extensions::default(),
            )
            .unwrap_or_else(|e| panic!("{} guest: create failed: {}", arch, e));
        assert!(dir.path().join("new.img").is_file(), "{} guest", arch);
        let handle = handle.expect("create returned a handle");
        fs.release(ctx, entry.inode, 0, handle, false, false, None)
            .ok();
    }
}

/// `create` used to test `O_EXCL` in the guest's raw flags with Darwin's value,
/// which is Linux's `O_NONBLOCK`, and so missed it. The reopen that followed
/// still carried `O_CREAT | O_EXCL` and failed with `EEXIST`, so the answer was
/// right by accident. Now that the check reads the host's flags, this keeps the
/// answer right on purpose.
#[test]
fn create_with_o_excl_refuses_an_existing_file() {
    for arch in GUEST_ARCHES {
        let (dir, fs) = setup_guest(arch, false);
        fs::write(dir.path().join("exists"), b"").unwrap();
        let flags = libc::O_RDWR as u32 | LINUX_O_CREAT | LINUX_O_EXCL;

        let err = fs
            .create(
                current_ctx(),
                ROOT_ID,
                cstr("exists").as_c_str(),
                0o644,
                false,
                flags,
                0,
                Extensions::default(),
            )
            .err()
            .unwrap_or_else(|| {
                panic!(
                    "{} guest: O_EXCL create of an existing file succeeded",
                    arch
                )
            });
        assert_eq!(
            err.raw_os_error(),
            Some(libc::EEXIST),
            "{arch} guest: {err}"
        );
    }
}

// ---------------------------------------------------------------------------
// --readonly checks the guest's open flags with Linux values
// ---------------------------------------------------------------------------

// Open flags common to every Linux architecture (`asm-generic/fcntl.h`).
const LINUX_O_WRONLY: u32 = 0o1;
const LINUX_O_RDWR: u32 = 0o2;
const LINUX_O_TRUNC: u32 = 0o1000;
const LINUX_O_APPEND: u32 = 0o2000;
const LINUX_O_NONBLOCK: u32 = 0o4000;

/// A `--readonly` share of a temp dir holding `file` with `CONTENT`, for a guest of `arch`.
fn setup_read_only(guest_arch: GuestArch) -> (TempDir, PassthroughFsRo) {
    let dir = TempDir::new().expect("create temp dir");
    fs::write(dir.path().join("file"), CONTENT).unwrap();
    let cfg = Config {
        root_dir: dir.path().to_str().expect("temp path is utf-8").to_string(),
        inode_file_handles: InodeFileHandlesMode::Never,
        guest_arch,
        ..Default::default()
    };
    let fs = PassthroughFsRo::new(cfg).expect("PassthroughFsRo::new");
    fs.init(FsOptions::empty()).expect("fs.init");
    (dir, fs)
}

const CONTENT: &[u8] = b"read-only content";

fn lookup_ro(fs: &PassthroughFsRo, name: &str) -> u64 {
    fs.lookup(current_ctx(), ROOT_ID, cstr(name).as_c_str())
        .unwrap_or_else(|e| panic!("lookup {:?} failed: {}", name, e))
        .inode
}

/// Every open on a `--readonly` share failed with `EINVAL`: `O_TMPFILE` is a stand-in defined as
/// 0 on macOS, and `flags & 0 == 0` held for any flags. The guest's `O_NONBLOCK` is Darwin's
/// `O_EXCL`, and its `O_APPEND` Darwin's `O_TRUNC`, so these were refused even past that.
#[test]
fn a_read_only_share_opens_an_existing_file() {
    for arch in GUEST_ARCHES {
        let (direct, largefile, directory) = guest_flags(arch);
        let (_dir, fs) = setup_read_only(arch);
        let ctx = current_ctx();
        let inode = lookup_ro(&fs, "file");

        for extra in [0, LINUX_O_NONBLOCK, LINUX_O_APPEND, direct] {
            let flags = libc::O_RDONLY as u32 | largefile | extra;
            let (handle, _) = fs
                .open(ctx, inode, false, flags)
                .unwrap_or_else(|e| panic!("{} guest: open {:#o} failed: {}", arch, flags, e));
            let handle = handle.expect("open returned a handle");
            let mut writer = VecWriter { data: Vec::new() };
            fs.read(ctx, inode, handle, &mut writer, 4096, 0, None, 0)
                .unwrap_or_else(|e| panic!("{} guest: read failed: {}", arch, e));
            assert_eq!(writer.data, CONTENT, "{arch} guest: {flags:#o}");
            fs.release(ctx, inode, 0, handle, false, false, None).ok();
        }

        let (handle, _) = fs
            .opendir(ctx, ROOT_ID, directory | largefile)
            .unwrap_or_else(|e| panic!("{} guest: opendir failed: {}", arch, e));
        fs.releasedir(ctx, ROOT_ID, 0, handle.expect("opendir returned a handle"))
            .unwrap();
    }
}

/// The guest's `O_TRUNC` is Darwin's `O_CREAT`. Read with Darwin's values, a read-only open with
/// it would have been let through, and the host's open would have truncated the file.
#[test]
fn a_read_only_share_refuses_writes_and_truncation() {
    for arch in GUEST_ARCHES {
        let (_, largefile, _) = guest_flags(arch);
        let (dir, fs) = setup_read_only(arch);
        let ctx = current_ctx();
        let inode = lookup_ro(&fs, "file");

        let cases = [
            (LINUX_O_WRONLY, libc::EROFS),
            (LINUX_O_RDWR, libc::EROFS),
            (LINUX_O_EXCL, libc::EROFS),
            (LINUX_O_TRUNC, libc::EINVAL),
        ];
        for (flags, expected) in cases {
            let err = fs
                .open(ctx, inode, false, flags | largefile)
                .err()
                .unwrap_or_else(|| panic!("{} guest: open {:#o} succeeded", arch, flags));
            assert_eq!(
                err.raw_os_error(),
                Some(expected),
                "{arch} guest: {flags:#o}"
            );
        }
        assert_eq!(
            fs::read(dir.path().join("file")).unwrap(),
            CONTENT,
            "{arch} guest"
        );
    }
}

/// `create` opens a file that exists and refuses one that does not, without creating it.
#[test]
fn a_read_only_share_creates_nothing() {
    for arch in GUEST_ARCHES {
        let (_, largefile, _) = guest_flags(arch);
        let (dir, fs) = setup_read_only(arch);
        let ctx = current_ctx();
        let flags = libc::O_RDONLY as u32 | LINUX_O_CREAT | largefile;
        let create = |name: &str| {
            fs.create(
                ctx,
                ROOT_ID,
                cstr(name).as_c_str(),
                0o644,
                false,
                flags,
                0,
                Extensions::default(),
            )
        };

        let (entry, handle, _) = create("file")
            .unwrap_or_else(|e| panic!("{} guest: create of an existing file: {}", arch, e));
        fs.release(
            ctx,
            entry.inode,
            0,
            handle.expect("a handle"),
            false,
            false,
            None,
        )
        .ok();

        let err = create("missing")
            .err()
            .unwrap_or_else(|| panic!("{} guest: create of a missing file succeeded", arch));
        assert_eq!(err.raw_os_error(), Some(libc::EROFS), "{arch} guest: {err}");
        assert!(!dir.path().join("missing").exists(), "{arch} guest");
    }
}

// ---------------------------------------------------------------------------
// A hard-linked file opens under its remaining name (christhomas/virtiofsd#9)
//
// The inode's fd is opened through the name the guest first looked it up by.
// Opening the inode reopens that fd by path; once that name is gone, or names
// another file, the path no longer leads to this inode although it still
// exists under its other link.
// ---------------------------------------------------------------------------

/// Read up to 64 bytes from `inode` through a fresh read-only open.
fn open_and_read(fs: &PassthroughFs, inode: u64) -> io::Result<Vec<u8>> {
    let ctx = current_ctx();
    let (handle_opt, _opts) = fs.open(ctx, inode, false, libc::O_RDONLY as u32)?;
    let handle = handle_opt.expect("open returned a handle");
    let mut writer = VecWriter { data: Vec::new() };
    let read = fs.read(ctx, inode, handle, &mut writer, 64, 0, None, 0);
    fs.release(ctx, inode, 0, handle, false, false, None).ok();
    read?;
    Ok(writer.data)
}

/// Look up `a`, hard-link it as `b`, and return the inode both names share.
fn link_a_as_b(fs: &PassthroughFs) -> u64 {
    let ctx = current_ctx();
    let inode = lookup_inode(fs, ROOT_ID, "a");
    let entry = fs
        .link(ctx, inode, ROOT_ID, cstr("b").as_c_str())
        .expect("link a b");
    assert_eq!(entry.inode, inode, "a and b must share one inode");
    let b = lookup_inode(fs, ROOT_ID, "b");
    assert_eq!(b, inode, "lookup of b must return the inode of a");
    inode
}

#[test]
fn a_hard_link_opens_after_the_first_name_is_unlinked() {
    let (dir, fs) = setup();
    fs::write(dir.path().join("a"), [0u8; 6]).unwrap();
    let inode = link_a_as_b(&fs);

    fs.unlink(current_ctx(), ROOT_ID, cstr("a").as_c_str())
        .expect("unlink a");

    let data = open_and_read(&fs, inode).expect("open b after a is unlinked");
    assert_eq!(data, [0u8; 6], "b must read the 6 bytes written to a");
}

#[test]
fn a_hard_link_opens_its_own_file_after_another_is_renamed_over_the_first_name() {
    let (dir, fs) = setup();
    fs::write(dir.path().join("a"), b"linked").unwrap();
    fs::write(dir.path().join("c"), b"other file").unwrap();
    let inode = link_a_as_b(&fs);

    fs.rename(
        current_ctx(),
        ROOT_ID,
        cstr("c").as_c_str(),
        ROOT_ID,
        cstr("a").as_c_str(),
        0,
    )
    .expect("rename c over a");

    let data = open_and_read(&fs, inode).expect("open b after c replaces a");
    assert_eq!(
        String::from_utf8_lossy(&data),
        "linked",
        "b must read its own file, not the one now named a"
    );
}

/// The reopen applies a guest's `O_TRUNC` only once it has checked the file, so
/// it must still truncate, through the name the inode was first opened by and
/// through its other link, and under `O_RDONLY` as open(2) does.
#[test]
fn an_open_with_o_trunc_truncates_the_file_it_opens() {
    for (access, name) in [(libc::O_WRONLY as u32, "O_WRONLY"), (0, "O_RDONLY")] {
        let (dir, fs) = setup();
        let ctx = current_ctx();
        fs::write(dir.path().join("a"), b"before").unwrap();
        fs::write(dir.path().join("keep"), b"kept").unwrap();

        let inode = lookup_inode(&fs, ROOT_ID, "a");
        let (handle, _) = fs
            .open(ctx, inode, false, access | LINUX_O_TRUNC)
            .unwrap_or_else(|e| panic!("{name}|O_TRUNC open of a: {e}"));
        fs.release(ctx, inode, 0, handle.unwrap(), false, false, None)
            .ok();
        assert_eq!(fs::read(dir.path().join("a")).unwrap(), b"", "{name}: a");

        fs::write(dir.path().join("a"), b"before").unwrap();
        link_a_as_b(&fs);
        fs.unlink(ctx, ROOT_ID, cstr("a").as_c_str()).unwrap();
        let (handle, _) = fs
            .open(ctx, inode, false, access | LINUX_O_TRUNC)
            .unwrap_or_else(|e| panic!("{name}|O_TRUNC open of b: {e}"));
        fs.release(ctx, inode, 0, handle.unwrap(), false, false, None)
            .ok();
        assert_eq!(fs::read(dir.path().join("b")).unwrap(), b"", "{name}: b");
        assert_eq!(
            fs::read(dir.path().join("keep")).unwrap(),
            b"kept",
            "{name}: no other file is touched"
        );
    }
}
