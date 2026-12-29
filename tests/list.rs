use sha1::{Digest, Sha1};
use std::fs;
use std::io::Write;
use std::process::Command;

#[test]
fn list_files_by_status() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("list-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();

    // Each piece is four bytes. Padding 'missing' with zeros would make
    // 'part' look valid. 'tail' shares the last piece of a file whose
    // first piece is corrupt.
    let mut torrent = b"d4:infod5:filesl".to_vec();
    let mut expected = Vec::new();
    for (name, contents, actual) in [
        ("missing", "\0\0\0\0\0", None),
        ("part", "bcd", Some("bcd")),
        ("good file", "efgh", Some("efgh")),
        ("short", "ijkl", Some("ijk")),
        ("bad", "mnop", Some("mXop")),
        ("bad start", "qrstuvwxyz", Some("Xrstuvwxyz")),
        ("tail", "AB", Some("AB")),
        ("empty", "", Some("")),
        ("absent", "", None),
        ("end", "C", Some("C")),
    ] {
        if let Some(data) = actual {
            fs::write(dir.join(name), data).unwrap();
        }
        write!(
            torrent,
            "d6:lengthi{}e4:pathl{}:{}ee",
            contents.len(),
            name.len(),
            name
        )
        .unwrap();
        expected.extend_from_slice(contents.as_bytes());
    }
    write!(
        torrent,
        "e4:name0:12:piece lengthi4e6:pieces{}:",
        expected.chunks(4).len() * 20
    )
    .unwrap();
    for piece in expected.chunks(4) {
        torrent.extend_from_slice(&Sha1::digest(piece));
    }
    torrent.extend_from_slice(b"ee");
    fs::write(dir.join("test.torrent"), torrent).unwrap();

    for (kind, names) in [
        ("notfound", "missing\nabsent\n"),
        ("bad", "short\nbad\nbad start\n"),
        ("unverified", "part\n"),
        ("ok", "good file\ntail\nempty\nend\n"),
    ] {
        for (flag, separator) in [("--list", "\n"), ("--list0", "\0")] {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_verify-torrent"));
            cmd.current_dir(&dir)
                .args(["-f", "test.torrent", flag, kind]);
            if kind == "ok" {
                cmd.arg("-q");
            }
            let expected = names.replace('\n', separator);
            let output = cmd.output().unwrap();
            assert!(output.status.success(), "{:?}", output);
            assert_eq!(output.stdout, expected.as_bytes(), "{} {}", flag, kind);
        }
    }
    let conflict = Command::new(env!("CARGO_BIN_EXE_verify-torrent"))
        .current_dir(&dir)
        .args(["-f", "test.torrent", "--list", "ok", "--list0", "bad"])
        .output()
        .unwrap();
    assert!(!conflict.status.success());
    assert!(conflict.stdout.is_empty());

    fs::remove_dir_all(dir).unwrap();
}
