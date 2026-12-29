extern crate serde;
extern crate serde_bencode;
extern crate sha1;
#[macro_use]
extern crate serde_derive;
extern crate clap;
extern crate serde_bytes;
use clap::{Command, Arg};

use serde_bencode::de;
use serde_bytes::ByteBuf;
use sha1::{Digest};
use std::convert::TryFrom;
use std::fs;
use std::fs::File;
use std::io::prelude::*;
use std::io::SeekFrom;
use std::io::{self, ErrorKind};
use std::path::PathBuf;
use std::str;


use log::{debug, error, info, trace};
use log::LevelFilter;
use log4rs::append::console::{ConsoleAppender, Target};
use log4rs::config::{Appender, Logger, Root};
use log4rs::encode::pattern::PatternEncoder;
use log4rs::Handle;


#[derive(Debug, Deserialize)]
struct Node(String, u64);

#[derive(Debug, Deserialize)]
struct TorrentFile {
    path: Vec<String>,
    #[serde(rename = "length")]
    size: u64,
    #[serde(default)]
    md5sum: Option<String>,
}
impl Eq for TorrentFile {}
impl PartialEq for TorrentFile {
    fn eq(&self, other: &Self) -> bool {
        let self_path = self.path.join("/");
        let other_path = other.path.join("/");
        self.size == other.size && self_path == other_path
    }
}
impl Clone for TorrentFile {
    fn clone(&self) -> Self {
        let mut md5sum = None;
        if self.md5sum.is_some() {
            let md5sum_str = self.md5sum.as_ref();
            md5sum = Some(String::from(md5sum_str.unwrap()));
        }
        Self {
            path: self.path.clone(),
            size: self.size,
            md5sum,
        }
    }
}

#[derive(Debug, Deserialize)]
struct Info {
    name: String,
    pieces: ByteBuf,
    #[serde(rename = "piece length")]
    piece_length: u64,
    #[serde(default)]
    md5sum: Option<String>,
    #[serde(default)]
    length: Option<u64>,
    #[serde(default)]
    files: Option<Vec<TorrentFile>>,
    #[serde(default)]
    private: Option<u8>,
    #[serde(default)]
    path: Option<Vec<String>>,
    #[serde(default)]
    #[serde(rename = "root hash")]
    root_hash: Option<String>,
    #[serde(rename = "meta version")]
    version: Option<u8>
}

#[derive(Debug, Deserialize)]
struct Torrent {
    info: Info,
    #[serde(default)]
    announce: Option<String>,
    #[serde(default)]
    nodes: Option<Vec<Node>>,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    httpseeds: Option<Vec<String>>,
    #[serde(default)]
    #[serde(rename = "announce-list")]
    announce_list: Option<Vec<Vec<String>>>,
    #[serde(default)]
    #[serde(rename = "creation date")]
    creation_date: Option<u64>,
    #[serde(rename = "comment")]
    comment: Option<String>,
    #[serde(default)]
    #[serde(rename = "created by")]
    created_by: Option<String>,
}

fn main() -> io::Result<()> {
    let types = [
        FileStatus::NotFound,
        FileStatus::Bad,
        FileStatus::Ok,
        FileStatus::Unverified,
    ]
    .map(FileStatus::as_str);
    let matches = Command::new("torrent-verify")
        .arg(
            Arg::new("file")
                .short('f')
                .long("config")
                .help("Path to the torrent file to verify")
                .required(true),
        )
        .arg(
            Arg::new("quiet")
                .long("quiet")
                .short('q')
                .help("Quiet mode. Don't show progress.")
                .action(clap::ArgAction::SetTrue)
        )
        .arg(
            Arg::new("list")
                .long("list")
                .conflicts_with("list0")
                .help("List matching files, one per line")
                .value_name("TYPE")
                .value_parser(types),
        )
        .arg(
            Arg::new("list0")
                .long("list0")
                .help("List matching files separated by nulls (for xargs -0)")
                .value_name("TYPE")
                .value_parser(types),
        )
        .get_matches();

    if let Some(torrent_file) = matches.get_one::<String>("file") {
        let mut file = File::open(torrent_file).unwrap_or_else(|_| {
            panic!("Couldn't open torrent");
        });

        let quiet_mode = matches.get_flag("quiet");
        let list = matches
            .get_one::<String>("list")
            .map(|kind| (kind.as_str(), '\n'))
            .or_else(|| {
                matches
                    .get_one::<String>("list0")
                    .map(|kind| (kind.as_str(), '\0'))
            });
        bootstrap_logger(quiet_mode, list.is_some());
        info!("Quiet mode is set to {:?}", quiet_mode);

        info!("{}", format!("Checking torrent {:?}", torrent_file));
        let mut buffer = Vec::new();
        match file.read_to_end(&mut buffer) {
            Ok(_) => match de::from_bytes::<Torrent>(&buffer) {
                Ok(t) => verify_torrent(&t, list)?,
                Err(e) => error!("ERROR: {:?}", e),
            },
            Err(e) => error!("ERROR: {:?}", e),
        }
    }
    Ok(())
}

fn verify_torrent(torrent: &Torrent, list: Option<(&str, char)>) -> io::Result<()> {
    let file_list = get_file_list(torrent);
    let piece_size = get_piece_size(torrent);
    let size = file_list
        .iter()
        .try_fold(0u64, |size, file| size.checked_add(file.size))
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "Invalid torrent size"))?;
    if piece_size == 0
        || size.div_ceil(piece_size).checked_mul(20) != Some(torrent.info.pieces.len() as u64)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "Piece count does not match torrent size",
        ));
    }
    let piece_hashes = get_piece_hashes(torrent);

    debug!(
        "{} files, piece size {} bytes, {} pieces",
        file_list.len(),
        piece_size,
        piece_hashes.len()
    );
    let statuses = check_files(&file_list, piece_size, &piece_hashes);
    let mut valid = 0;
    let mut output = io::stdout();
    for (file, status) in file_list.iter().zip(statuses) {
        if status == FileStatus::Ok {
            valid += 1;
        }
        if let Some((kind, separator)) = list {
            if status.as_str() == kind {
                write!(output, "{}{}", file.path.display(), separator)?;
            }
        } else if status == FileStatus::Ok {
            info!("{:?}", file.path);
        } else {
            println!("{:?} is not valid", file.path);
        }
    }
    output.flush()?;
    info!("{} ok, {} not ok", valid, file_list.len() - valid);
    Ok(())
}

#[derive(Debug)]
pub struct TorrentDataFile {
    path: PathBuf,
    size: u64,
    md5sum: Option<String>,
}
fn get_file_list(torrent: &Torrent) -> Vec<TorrentDataFile> {
    let mut files = Vec::new();

    if let Some(file_list) = &torrent.info.files {
        for file in file_list {
            let mut path = PathBuf::new();
            if !torrent.info.name.is_empty() {
                path.push(&torrent.info.name);
            }
            for part in &file.path {
                path.push(part);
            }

            let mut md5sum = None;
            if file.md5sum.is_some() {
                let sum_string = file.md5sum.as_ref().unwrap();
                md5sum = Some(String::from(sum_string));
            }
            let torrent_file = TorrentDataFile {
                path,
                size: file.size,
                md5sum,
            };
            files.push(torrent_file);
        }
    } else {
        let mut path = PathBuf::new();
        path.push(&torrent.info.name);
        let mut md5sum = None;
        if torrent.info.md5sum.is_some() {
            let sum_string = torrent.info.md5sum.as_ref().unwrap();
            md5sum = Some(String::from(sum_string));
        }
        let torrent_file = TorrentDataFile {
            path,
            size: torrent.info.length.unwrap() as u64,
            md5sum,
        };
        files.push(torrent_file);
    }
    files
}

fn get_piece_size(torrent: &Torrent) -> u64 {
    torrent.info.piece_length
}
fn get_piece_hashes(torrent: &Torrent) -> Vec<String> {
    let mut hashes = Vec::new();
    for x in (0..torrent.info.pieces.len()).step_by(20) {
        let slice = &torrent.info.pieces[x..x + 20];
        let hash = slice
            .iter()
            .map(|x| format!("{:02x}", x))
            .collect::<String>();
        hashes.push(hash);
    }

    hashes
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileStatus {
    Ok,
    Bad,
    NotFound,
    Unverified,
}

impl FileStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Bad => "bad",
            Self::NotFound => "notfound",
            Self::Unverified => "unverified",
        }
    }
}

fn check_files(files: &[TorrentDataFile], piece_size: u64, hashes: &[String]) -> Vec<FileStatus> {
    let mut statuses = Vec::with_capacity(files.len());
    // A piece can span several files. None means we couldn't read all of it.
    let mut pieces = vec![None; hashes.len()];
    let mut buffer = Vec::new();
    let mut offset = 0;
    for file in files {
        let status = match read_file(file, offset, piece_size, &mut buffer, hashes, &mut pieces) {
            Ok(status) => status,
            Err(e) if e.kind() == ErrorKind::NotFound => FileStatus::NotFound,
            Err(e) => {
                debug!("Couldn't read {:?}: {}", file.path, e);
                FileStatus::Unverified
            }
        };
        if status != FileStatus::Ok && file.size > 0 {
            buffer.clear();
        }
        statuses.push(status);
        offset += file.size;
    }
    if !buffer.is_empty() {
        let index = usize::try_from(offset / piece_size).unwrap();
        pieces[index] = Some(hash_bytes(&buffer) == hashes[index]);
    }

    // Only now do we know the result of each file's last (possibly shared) piece.
    offset = 0;
    for (file, status) in files.iter().zip(&mut statuses) {
        let start = usize::try_from(offset / piece_size).unwrap();
        offset += file.size;
        if *status != FileStatus::Ok || file.size == 0 {
            continue;
        }
        let end = usize::try_from(offset.div_ceil(piece_size)).unwrap();
        let covered = &pieces[start..end];
        if covered.contains(&Some(false)) {
            *status = FileStatus::Bad;
        } else if covered.contains(&None) {
            *status = FileStatus::Unverified;
        }
    }
    statuses
}

fn read_file(
    file: &TorrentDataFile,
    start: u64,
    piece_size: u64,
    buffer: &mut Vec<u8>,
    hashes: &[String],
    pieces: &mut [Option<bool>],
) -> io::Result<FileStatus> {
    let metadata = fs::metadata(&file.path)?;
    if !metadata.is_file() || metadata.len() != file.size {
        debug!(
            "Expected file size {} - actual file size {}",
            file.size,
            metadata.len()
        );
        return Ok(FileStatus::Bad);
    }

    let mut input = File::open(&file.path)?;
    let end = start + file.size;
    let mut pos = start;
    let offset = start % piece_size;
    if buffer.is_empty() && offset != 0 {
        // An earlier file was unavailable. Resume at the next piece boundary.
        pos += (piece_size - offset).min(file.size);
        input.seek(SeekFrom::Start(pos - start))?;
    }
    while pos < end {
        let piece = pos / piece_size;
        let used = buffer.len();
        let count = (piece_size - used as u64).min(end - pos);
        buffer.resize(used + usize::try_from(count).unwrap(), 0);
        input.read_exact(&mut buffer[used..])?;
        pos += count;

        if buffer.len() as u64 == piece_size {
            let index = usize::try_from(piece).unwrap();
            let matches = hash_bytes(buffer) == hashes[index];
            pieces[index] = Some(matches);
            buffer.clear();
            if !matches && piece == start / piece_size {
                // Skip whole pieces after a bad first piece, but keep the tail
                // so the next file can still be checked.
                pos = end - end % piece_size;
                if pos < end {
                    input.seek(SeekFrom::Start(pos - start))?;
                }
            }
        }
    }
    Ok(FileStatus::Ok)
}

fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = sha1::Sha1::new();
    trace!("Hashing {} bytes", bytes.len());
    hasher.update(bytes);

    let hash = hasher.finalize();
    let mut owned_string: String = Default::default();

    // used to do this, which did the conversion in one go
    //format!("{:X}", hash).to_lowercase()
    for decimal in hash.iter() {
        owned_string.push_str(&format!("{:02X}", decimal).to_lowercase());
    }

    owned_string
}

fn bootstrap_logger(quiet_mode: bool, list_mode: bool) -> Handle {

    let level = if quiet_mode {
        LevelFilter::Off
    }
    else {
        LevelFilter::Info
    };
    let console = ConsoleAppender::builder()
        .target(if list_mode {
            Target::Stderr
        } else {
            Target::Stdout
        })
        .encoder(Box::new(PatternEncoder::new(
            "[{d(%Y-%m-%d %H:%M:%S)}][{h({l})}] {m}{n}",
        )))
        .build();

    let stdout_appender = Appender::builder().build("stdout", Box::new(console));
    let config = log4rs::config::Config::builder()
        .appender(stdout_appender)
        .logger(
            Logger::builder()
                .appender("stdout")
                .additive(false)
                .build("stdout_log", LevelFilter::Trace),
        )
        .build(Root::builder().appender("stdout").build(level))
        .unwrap();

    log4rs::init_config(config).unwrap()
}

#[cfg(test)]
mod tests {
    use crate::hash_bytes;
    use hex_literal::hex;
    use sha1::{Sha1, Digest};

    #[test]
    fn hash_and_encoding() {
        let bytes = b"Nobody inspects the spammish repetition";

       let mut hasher = Sha1::new();
        hasher.update(bytes);
        let result = hasher.finalize();
        assert_eq!(result.as_slice(), hex!("531b07a0f5b66477a21742d2827176264f4bbfe2"));
        assert_eq!(hash_bytes(bytes), "531b07a0f5b66477a21742d2827176264f4bbfe2");
    }        
}
