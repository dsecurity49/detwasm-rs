use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

#[allow(deprecated)]
fn create_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    std::fs::soft_link(target, link)
}

fn main() {
    let root = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "/".to_string()));

    let dir_a = root.join("alpha");
    let dir_b = root.join("beta");
    fs::create_dir(&dir_a).expect("create alpha");
    fs::create_dir(&dir_b).expect("create beta");

    // Edge case 1: creating an existing directory must fail with AlreadyExists.
    let dup_dir_err = fs::create_dir(&dir_a).unwrap_err().kind() == ErrorKind::AlreadyExists;

    let file1 = dir_a.join("log.txt");
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&file1)
            .expect("create_new log.txt");
        f.write_all(b"line1\nline2\n").expect("write");
        f.sync_all().expect("sync_all");
    }

    // Edge case 2: create_new on an existing file must fail with AlreadyExists.
    let dup_file_err = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&file1)
        .unwrap_err()
        .kind()
        == ErrorKind::AlreadyExists;

    // Edge case 3: remove_dir on a non-empty directory must fail.
    let rmdir_nonempty_err = fs::remove_dir(&dir_a).is_err();

    // Append mode
    {
        let mut f = OpenOptions::new().append(true).open(&file1).expect("append");
        f.write_all(b"line3\n").expect("append write");
    }

    // Seek + partial overwrite
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&file1)
            .expect("rw open");
        f.seek(SeekFrom::Start(6)).expect("seek");
        f.write_all(b"LINE2").expect("overwrite");
    }

    // Read full contents + metadata length
    let mut content = String::new();
    File::open(&file1)
        .expect("reopen")
        .read_to_string(&mut content)
        .expect("read");
    let len1 = fs::metadata(&file1).expect("metadata").len();

    // Truncate via set_len + explicit set_modified timestamp check
    let fixed_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_123);
    {
        let f = OpenOptions::new().write(true).open(&file1).expect("open for set_len");
        f.set_len(11).expect("set_len");
        f.set_modified(fixed_mtime).expect("set_modified");
    }
    let meta2 = fs::metadata(&file1).expect("metadata2");
    let len2 = meta2.len();
    let mtime_secs = meta2
        .modified()
        .expect("modified")
        .duration_since(UNIX_EPOCH)
        .expect("since epoch")
        .as_secs();

    // Symlink creation, read_link, symlink_metadata vs metadata, and reading through link
    let sym = dir_b.join("log_link.txt");
    let sym_target = if cfg!(windows) {
        Path::new("..\\alpha\\log.txt")
    } else {
        Path::new("../alpha/log.txt")
    };
    create_symlink(sym_target, &sym).expect("symlink");
    let link_target = fs::read_link(&sym)
        .expect("read_link")
        .to_string_lossy()
        .replace('\\', "/");
    let sym_is_symlink = fs::symlink_metadata(&sym)
        .expect("symlink_metadata")
        .file_type()
        .is_symlink();
    let sym_follows_file = fs::metadata(&sym).expect("follow metadata").is_file();
    let sym_content = fs::read_to_string(&sym).expect("read via symlink");
    fs::remove_file(&sym).expect("remove symlink");

    // Edge case 4: rename overwriting an existing destination file atomically.
    let file2 = dir_b.join("moved.txt");
    fs::write(&file2, b"old-target-data").expect("seed overwrite target");
    fs::rename(&file1, &file2).expect("rename overwrite");
    let exists_old = file1.exists();
    let exists_new = file2.exists();
    let moved_content = fs::read_to_string(&file2).expect("read moved");

    // Edge case 4b: hard_link shares inode data, rejects existing dest, and survives original unlink.
    let hard_copy = dir_a.join("hard_copy.txt");
    fs::hard_link(&file2, &hard_copy).expect("hard_link");
    let dup_hardlink_err = fs::hard_link(&file2, &hard_copy).unwrap_err().kind() == ErrorKind::AlreadyExists;
    {
        let mut f = OpenOptions::new().append(true).open(&file2).expect("append via original");
        f.write_all(b"+hl").expect("append hardlink data");
    }
    let hard_via_alias = fs::read_to_string(&hard_copy).expect("read via hard_copy");
    fs::remove_file(&file2).expect("remove original after hard_link");
    let hard_after_unlink = fs::read_to_string(&hard_copy).expect("read after unlink");
    fs::rename(&hard_copy, &file2).expect("restore file2 for downstream checks");

    // Edge case 5: remove_file on a directory must fail.
    let unlink_dir_err = fs::remove_file(&dir_b).is_err();

    // Sorted directory listing of root and beta
    let mut root_entries: Vec<String> = fs::read_dir(&root)
        .expect("read_dir root")
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    root_entries.sort();

    let mut beta_entries: Vec<String> = fs::read_dir(&dir_b)
        .expect("read_dir beta")
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    beta_entries.sort();

    // Cleanup: remove file + rmdir
    fs::remove_file(&file2).expect("remove_file");
    fs::remove_dir(&dir_a).expect("remove_dir alpha");
    fs::remove_dir(&dir_b).expect("remove_dir beta");
    let final_count = fs::read_dir(&root).expect("final read_dir").count();

    println!("CONTENT={:?} MOVED={:?}", content, moved_content);
    println!("LEN1={len1} LEN2={len2} MTIME={mtime_secs} OLD={exists_old} NEW={exists_new}");
    println!(
        "SYM target={:?} is_sym={sym_is_symlink} follows={sym_follows_file} data={:?}",
        link_target, sym_content
    );
    println!(
        "ERRS dup_dir={dup_dir_err} dup_file={dup_file_err} dup_hl={dup_hardlink_err} rmdir_ne={rmdir_nonempty_err} unlink_dir={unlink_dir_err}"
    );
    println!("HARDLINK alias={:?} after_unlink={:?}", hard_via_alias, hard_after_unlink);
    println!(
        "ROOT={:?} BETA={:?} FINAL={final_count}",
        root_entries, beta_entries
    );
}
