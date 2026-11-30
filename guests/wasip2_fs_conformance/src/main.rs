use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

fn main() {
    let root = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "/".to_string()));

    let dir_a = root.join("alpha");
    let dir_b = root.join("beta");
    fs::create_dir(&dir_a).expect("create alpha");
    fs::create_dir(&dir_b).expect("create beta");

    let file1 = dir_a.join("log.txt");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&file1)
            .expect("create log.txt");
        f.write_all(b"line1\nline2\n").expect("write");
        f.sync_all().expect("sync_all");
    }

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

    // Rename across directories
    let file2 = dir_b.join("moved.txt");
    fs::rename(&file1, &file2).expect("rename");
    let exists_old = file1.exists();
    let exists_new = file2.exists();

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

    println!("CONTENT={:?}", content);
    println!("LEN1={len1} LEN2={len2} OLD={exists_old} NEW={exists_new}");
    println!("ROOT={:?} BETA={:?} FINAL={final_count}", root_entries, beta_entries);
}
