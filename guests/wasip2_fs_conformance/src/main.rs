use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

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

    // Truncate via set_len
    {
        let f = OpenOptions::new().write(true).open(&file1).expect("open for set_len");
        f.set_len(11).expect("set_len");
    }
    let len2 = fs::metadata(&file1).expect("metadata2").len();

    // Edge case 4: rename overwriting an existing destination file atomically.
    let file2 = dir_b.join("moved.txt");
    fs::write(&file2, b"old-target-data").expect("seed overwrite target");
    fs::rename(&file1, &file2).expect("rename overwrite");
    let exists_old = file1.exists();
    let exists_new = file2.exists();
    let moved_content = fs::read_to_string(&file2).expect("read moved");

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
    println!("LEN1={len1} LEN2={len2} OLD={exists_old} NEW={exists_new}");
    println!(
        "ERRS dup_dir={dup_dir_err} dup_file={dup_file_err} rmdir_ne={rmdir_nonempty_err} unlink_dir={unlink_dir_err}"
    );
    println!(
        "ROOT={:?} BETA={:?} FINAL={final_count}",
        root_entries, beta_entries
    );
}
