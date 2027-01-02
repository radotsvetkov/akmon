//! High-level `tar.zst` bundle read/write helpers.

use crate::BundleError;
use crate::events::{EventsReader, EventsWriter};
use crate::manifest::Manifest;
use crate::objects::object_filename;
use crate::sanitize::{MAX_SHOWN_CHARS, plain_or_quoted, quote_untrusted};
use crate::tar_header::check_header;
use crate::unknown_fields::{UnknownManifestFields, unknown_manifest_fields};
use akmon_journal::{AGEF_SPEC_VERSION, Event, Hash, HashAlgorithm};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{BufRead, Cursor, Read, Write};
use std::ops::Range;
use std::rc::Rc;

/// Default cap on the total number of bytes a single bundle is allowed to decompress to.
///
/// Reading stops with [`BundleError::BundleTooLarge`] once a `tar.zst` would expand past this,
/// so a tiny malicious archive cannot exhaust memory on the machine reading it (the
/// decompression-bomb guard). 1 GiB is generous for real agent sessions while still bounding
/// the worst case.
pub const DEFAULT_MAX_BUNDLE_DECODED_BYTES: u64 = 1 << 30;

/// Default cap on the number of events decoded from one bundle.
///
/// The decoded-byte cap alone does not bound memory: millions of tiny repeated events compress to a
/// few kilobytes but each becomes an in-memory structure. A bundle's own `manifest.event_count` is
/// attacker-controlled, so this absolute cap applies as well.
pub const DEFAULT_MAX_BUNDLE_EVENTS: u64 = 1_000_000;

/// Cap on the size of `manifest.json`. Real manifests are a few kilobytes; the limit only bounds
/// the memory a crafted manifest (for example one with millions of signature entries) can use.
const MAX_MANIFEST_BYTES: usize = 16 << 20;

/// Tar entries are padded with zeros to a multiple of this size.
const TAR_BLOCK_BYTES: u64 = 512;

/// Fully-materialized bundle contents.
#[derive(Debug, Clone)]
pub struct BundleContents {
    /// Parsed manifest.
    pub manifest: Manifest,
    /// Decoded event sequence.
    pub events: Vec<Event>,
    /// Object bytes keyed by digest hash.
    pub objects: HashMap<Hash, Vec<u8>>,
    /// Manifest fields that this version does not know. They are accepted, but covered by nothing.
    pub unknown_manifest_fields: UnknownManifestFields,
}

/// Read options for bundle parsing.
#[derive(Debug, Clone)]
pub struct ReadBundleOptions {
    /// Whether unknown extra files in archive should be accepted.
    pub allow_extra_files: bool,
    /// Maximum accepted frame length in `events.bin`.
    pub max_event_frame_len: u32,
}

impl Default for ReadBundleOptions {
    fn default() -> Self {
        Self {
            allow_extra_files: false,
            max_event_frame_len: crate::DEFAULT_MAX_EVENT_FRAME_LEN,
        }
    }
}

/// Resource limits applied while reading an untrusted bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadBundleLimits {
    /// Maximum total decompressed size in bytes.
    pub max_decoded_bytes: u64,
    /// Maximum number of events decoded from `events.bin`.
    pub max_events: u64,
}

impl Default for ReadBundleLimits {
    fn default() -> Self {
        Self {
            max_decoded_bytes: DEFAULT_MAX_BUNDLE_DECODED_BYTES,
            max_events: DEFAULT_MAX_BUNDLE_EVENTS,
        }
    }
}

/// Write options for bundle emission.
#[derive(Debug, Clone)]
pub struct WriteBundleOptions {
    /// zstd compression level used for output.
    pub zstd_level: i32,
}

impl Default for WriteBundleOptions {
    fn default() -> Self {
        Self { zstd_level: 19 }
    }
}

/// Bytes that are freed while they are read, so that `events.bin` and the events decoded from it are
/// not in memory at the same time. The events cannot be decoded right away, because the manifest,
/// which names the hash algorithm, may come later in the archive.
struct Chunks(VecDeque<Cursor<Vec<u8>>>);

impl Chunks {
    const SIZE: u64 = 1 << 20;

    fn read(reader: &mut impl Read) -> std::io::Result<Self> {
        let mut chunks = VecDeque::new();
        loop {
            let mut chunk = Vec::new();
            if reader.by_ref().take(Self::SIZE).read_to_end(&mut chunk)? == 0 {
                return Ok(Self(chunks));
            }
            chunks.push_back(Cursor::new(chunk));
        }
    }
}

impl Read for Chunks {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while let Some(chunk) = self.0.front_mut() {
            let count = chunk.read(buf)?;
            if count > 0 || buf.is_empty() {
                return Ok(count);
            }
            self.0.pop_front();
        }
        Ok(0)
    }
}

/// Writes one AGEF bundle as `tar.zst`.
///
/// The tar trailer and the final zstd block are written explicitly and the writer is flushed, so a
/// full disk or an exceeded quota is returned as an error instead of leaving a truncated file
/// behind a success result. Callers writing to a file should still `sync_all` it.
pub fn write_bundle<W: Write>(
    writer: W,
    manifest: &Manifest,
    events: &[Event],
    objects: &HashMap<Hash, Vec<u8>>,
    options: &WriteBundleOptions,
) -> Result<(), BundleError> {
    let manifest_bytes = manifest.to_canonical_json_bytes()?;
    // Validate the declared algorithm up front so an unsupported manifest is never written.
    parse_algorithm(&manifest.hash_algorithm)?;

    let mut events_bytes = Vec::new();
    {
        let mut ew = EventsWriter::new(&mut events_bytes);
        for event in events {
            ew.write_event(event)?;
        }
        let _ = ew.finish()?;
    }

    let encoder = zstd::Encoder::new(writer, options.zstd_level).map_err(|err| {
        BundleError::InvalidCompression(format!("zstd encoder init failed: {err}"))
    })?;
    let mut builder = tar::Builder::new(encoder);
    append_bytes(&mut builder, "manifest.json", &manifest_bytes)?;
    append_bytes(&mut builder, "events.bin", &events_bytes)?;

    let mut sorted: BTreeMap<String, (&Hash, &Vec<u8>)> = BTreeMap::new();
    for (hash, bytes) in objects {
        sorted.insert(hash.to_hex(), (hash, bytes));
    }
    for (_, (hash, bytes)) in sorted {
        let path = format!("objects/{}", object_filename(hash));
        append_bytes(&mut builder, &path, bytes)?;
    }
    let encoder = builder.into_inner()?;
    let mut writer = encoder.finish()?;
    writer.flush()?;
    Ok(())
}

/// Reads one AGEF bundle from `tar.zst`.
///
/// The archive must be unambiguous: a second `manifest.json`, `events.bin`, or `objects/<hex>`
/// entry is rejected (different tar tools would otherwise show an auditor different content), and
/// object file names must be exactly 64 lowercase hex characters. In strict mode
/// (`allow_extra_files == false`) every entry must be a regular file, except a single empty
/// directory entry named exactly `objects/`; symlinks, hard links, devices, and other entry types
/// are rejected. So are PAX extension headers and GNU long-name entries (no AGEF name needs them)
/// and non-zero padding after an entry: each could carry any amount of text that no check looks at
/// and no signature covers. For the same reason the entry headers may not hold owner names, a link
/// target, or anything else that reading the entry does not use.
///
/// Strict mode also requires the file to end where the archive ends: exactly one zstd frame, whose
/// decoded bytes after the tar end-of-archive marker are all zero. A concatenated second archive,
/// any further zstd frame (including an empty or skippable one, which would decode to nothing and
/// so stay invisible), and raw trailing bytes are rejected, because none of them is covered by the
/// session head.
///
/// The total decompressed size is capped at [`DEFAULT_MAX_BUNDLE_DECODED_BYTES`]; use
/// [`read_bundle_limited`] to choose a different cap.
pub fn read_bundle<R: Read>(
    reader: R,
    options: &ReadBundleOptions,
) -> Result<BundleContents, BundleError> {
    read_bundle_limited(reader, options, DEFAULT_MAX_BUNDLE_DECODED_BYTES)
}

/// First bytes of a zstd frame.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// First bytes of a zstd skippable frame, without the low four bits of the first byte.
const ZSTD_SKIPPABLE_MAGIC: [u8; 4] = [0x50, 0x2a, 0x4d, 0x18];

/// Refuses anything that is not zstd data, so that a wrong file (a trace, a key) is named as such
/// instead of failing somewhere inside the decoder. Returns a reader from the first byte.
fn require_zstd<R: Read>(mut reader: R) -> Result<impl Read, BundleError> {
    let mut magic = Vec::with_capacity(ZSTD_MAGIC.len());
    reader
        .by_ref()
        .take(ZSTD_MAGIC.len() as u64)
        .read_to_end(&mut magic)?;
    let is_zstd = match magic.as_slice() {
        [first, rest @ ..] if *rest == ZSTD_SKIPPABLE_MAGIC[1..] => {
            first & 0xf0 == ZSTD_SKIPPABLE_MAGIC[0]
        }
        other => other == ZSTD_MAGIC,
    };
    if !is_zstd {
        let what = if magic.is_empty() {
            "the file is empty"
        } else {
            "the file is not zstd data"
        };
        return Err(BundleError::InvalidArchive(format!(
            "this is not an AGEF bundle ({what}); a bundle is the .akmon file that `akmon seal` or `akmon bundle export` writes"
        )));
    }
    Ok(std::io::Cursor::new(magic).chain(reader))
}

/// Whether `reader` starts like a bundle: zstd data that holds a tar archive. Checks the first tar
/// header only, so a `true` says nothing about validity.
#[must_use]
pub fn looks_like_bundle<R: Read>(reader: R) -> bool {
    const TAR_MAGIC_AT: usize = 257;
    const TAR_MAGIC: &[u8] = b"ustar";
    let Ok(decoder) = require_zstd(reader).map(zstd::Decoder::new) else {
        return false;
    };
    let mut header = Vec::new();
    let wanted = (TAR_MAGIC_AT + TAR_MAGIC.len()) as u64;
    decoder.is_ok_and(|decoder| decoder.take(wanted).read_to_end(&mut header).is_ok())
        && header.get(TAR_MAGIC_AT..) == Some(TAR_MAGIC)
}

/// Like [`read_bundle`], but with an explicit cap on the total decompressed size in bytes (the
/// decompression-bomb guard). Exposed so a verifier can let an operator raise the cap deliberately
/// for a legitimately large session (`--max-decoded-bytes`). The number of events is capped at
/// [`DEFAULT_MAX_BUNDLE_EVENTS`]; use [`read_bundle_with_limits`] to choose both.
pub fn read_bundle_limited<R: Read>(
    reader: R,
    options: &ReadBundleOptions,
    max_decoded_bytes: u64,
) -> Result<BundleContents, BundleError> {
    let limits = ReadBundleLimits {
        max_decoded_bytes,
        ..ReadBundleLimits::default()
    };
    read_bundle_with_limits(reader, options, &limits)
}

/// Like [`read_bundle`], but with explicit [`ReadBundleLimits`].
///
/// Decoding also stops as soon as `events.bin` holds more events than `manifest.event_count`
/// declares: such a bundle can never verify, so there is no reason to materialize the rest.
pub fn read_bundle_with_limits<R: Read>(
    reader: R,
    options: &ReadBundleOptions,
    limits: &ReadBundleLimits,
) -> Result<BundleContents, BundleError> {
    let strict = !options.allow_extra_files;
    let max_decoded_bytes = limits.max_decoded_bytes;
    let mut decoder = zstd::Decoder::new(require_zstd(reader)?).map_err(|err| {
        BundleError::InvalidCompression(format!("zstd decoder init failed: {err}"))
    })?;
    if strict {
        // Stop at the end of the first frame so that whatever follows it can be detected below.
        decoder = decoder.single_frame();
    }
    let reader = LimitedReader::new(decoder, max_decoded_bytes);
    let padding = Rc::clone(&reader.must_be_zero);
    let mut archive = tar::Archive::new(reader);

    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut events_bytes: Option<Chunks> = None;
    let mut objects_raw: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seen_object_names: HashSet<String> = HashSet::new();

    let entries = archive
        .entries()
        .map_err(|err| archive_read_error(err, max_decoded_bytes, "tar entries failed"))?
        // Raw iteration yields PAX and GNU extension headers as entries of their own instead of
        // consuming them silently, so strict mode refuses them like any other non-regular entry.
        .raw(strict);
    let mut seen_objects_dir = false;
    for entry in entries {
        let mut entry = entry
            .map_err(|err| archive_read_error(err, max_decoded_bytes, "tar entry read failed"))?;
        let entry_type = entry.header().entry_type();
        let path_str = match entry_path(&entry.path_bytes()) {
            Ok(path) => path,
            Err(_) if !strict => continue,
            Err(err) => return Err(err),
        };
        if strict {
            let end = entry.raw_file_position().saturating_add(entry.size());
            padding.set(end..end.next_multiple_of(TAR_BLOCK_BYTES));
        }
        if !entry_type.is_file() {
            if options.allow_extra_files {
                continue;
            }
            if entry_type.is_dir() && path_str == "objects/" {
                check_header(entry.header().as_bytes())?;
                if entry.size() != 0 {
                    return Err(BundleError::InvalidArchive(
                        "the objects/ directory entry carries data (not covered by the session head)"
                            .to_owned(),
                    ));
                }
                if std::mem::replace(&mut seen_objects_dir, true) {
                    return Err(BundleError::InvalidArchive(
                        "duplicate objects/ directory entry".to_owned(),
                    ));
                }
                continue;
            }
            return Err(BundleError::UnknownBundleFile(format!(
                "a non-regular tar entry of type {entry_type:?} named {path_str}"
            )));
        }
        if strict {
            check_header(entry.header().as_bytes())?;
        }
        if path_str == "events.bin" {
            let chunks = Chunks::read(&mut entry)
                .map_err(|err| archive_read_error(err, max_decoded_bytes, "tar entry payload"))?;
            if events_bytes.replace(chunks).is_some() {
                return Err(BundleError::InvalidArchive(
                    "duplicate events.bin entry".to_owned(),
                ));
            }
            continue;
        }
        let mut bytes = Vec::new();
        // Growing step by step could need twice the size. The declared size is only a hint.
        if let Ok(size) = usize::try_from(entry.size().min(max_decoded_bytes)) {
            let _ = bytes.try_reserve_exact(size);
        }
        entry
            .read_to_end(&mut bytes)
            .map_err(|err| archive_read_error(err, max_decoded_bytes, "tar entry payload"))?;

        match (path_str.as_str(), path_str.strip_prefix("objects/")) {
            ("manifest.json", _) => {
                if manifest_bytes.replace(bytes).is_some() {
                    return Err(BundleError::InvalidArchive(
                        "duplicate manifest.json entry".to_owned(),
                    ));
                }
            }
            (_, Some(name)) => {
                let name = name.to_owned();
                if name.contains('/') || name.is_empty() {
                    return Err(BundleError::InvalidArchive(format!(
                        "invalid object entry path: {}",
                        plain_or_quoted(&path_str, MAX_SHOWN_CHARS)
                    )));
                }
                if !seen_object_names.insert(name.clone()) {
                    return Err(BundleError::InvalidArchive(format!(
                        "duplicate object entry: {}",
                        plain_or_quoted(&path_str, MAX_SHOWN_CHARS)
                    )));
                }
                objects_raw.push((name, bytes));
            }
            _ => {
                if !options.allow_extra_files {
                    return Err(BundleError::UnknownBundleFile(path_str));
                }
            }
        }
    }

    if strict {
        reject_trailing_data(archive.into_inner(), max_decoded_bytes)?;
    }

    let manifest_bytes = manifest_bytes
        .ok_or_else(|| BundleError::InvalidArchive("missing required manifest.json".to_owned()))?;
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(BundleError::InvalidManifest(format!(
            "manifest.json is larger than {MAX_MANIFEST_BYTES} bytes"
        )));
    }
    let events_bytes = events_bytes
        .ok_or_else(|| BundleError::InvalidArchive("missing required events.bin".to_owned()))?;

    let manifest = Manifest::from_json_bytes(&manifest_bytes)?;
    manifest.validate_agef_version(AGEF_SPEC_VERSION)?;
    let algorithm = parse_algorithm(&manifest.hash_algorithm)?;

    let mut events = Vec::new();
    let mut er = EventsReader::with_hash_algorithm_and_max_frame_len(
        events_bytes,
        algorithm,
        options.max_event_frame_len,
    );
    while let Some(event) = er.read_event()? {
        let decoded = events.len() as u64;
        if decoded >= limits.max_events {
            return Err(BundleError::TooManyEvents(limits.max_events));
        }
        if decoded >= manifest.event_count {
            return Err(BundleError::InvalidManifest(format!(
                "events.bin holds more events than manifest event_count {}",
                manifest.event_count
            )));
        }
        events.push(event);
    }

    let mut objects = HashMap::new();
    for (name, bytes) in objects_raw {
        if name.len() != 64
            || !name
                .as_bytes()
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return Err(BundleError::InvalidArchive(format!(
                "invalid object filename (must be 64 lowercase hex characters): {}",
                plain_or_quoted(&name, MAX_SHOWN_CHARS)
            )));
        }
        let mut digest = [0_u8; 32];
        hex::decode_to_slice(name.as_bytes(), &mut digest)
            .map_err(|err| BundleError::InvalidArchive(format!("invalid object hex: {err}")))?;
        let hash = Hash::from_bytes(algorithm, digest);
        objects.insert(hash, bytes);
    }

    Ok(BundleContents {
        unknown_manifest_fields: unknown_manifest_fields(&manifest_bytes)?,
        manifest,
        events,
        objects,
    })
}

/// Reads one AGEF bundle from `tar.zst` and verifies its integrity before returning.
///
/// This is the safe-by-default entry point: it calls [`read_bundle`] and then
/// [`crate::verify::verify_bundle_strict`], returning the first integrity violation
/// as a [`BundleError`]. Use [`read_bundle`] directly only when you intend to verify
/// separately (for example to collect a full fail-soft report via
/// [`crate::verify::verify_bundle`]).
pub fn read_verified_bundle<R: Read>(
    reader: R,
    options: &ReadBundleOptions,
) -> Result<BundleContents, BundleError> {
    let contents = read_bundle(reader, options)?;
    crate::verify::verify_bundle_strict(&contents)?;
    Ok(contents)
}

fn append_bytes<W: Write>(
    builder: &mut tar::Builder<W>,
    path: &str,
    bytes: &[u8],
) -> Result<(), BundleError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, path, bytes)
        .map_err(|err| BundleError::InvalidArchive(format!("append {path} failed: {err}")))?;
    Ok(())
}

/// Decodes a raw tar entry name. Names are matched byte for byte and never normalized: a name that
/// another reader could resolve differently (a backslash, bytes that are not UTF-8) is refused.
fn entry_path(raw: &[u8]) -> Result<String, BundleError> {
    // The longest name in a bundle has 72 bytes. A GNU long name could fill the whole archive.
    if raw.len() > 4096 {
        return Err(BundleError::InvalidArchive(
            "entry name is too long".to_owned(),
        ));
    }
    let shown = || quote_untrusted(&String::from_utf8_lossy(raw), MAX_SHOWN_CHARS);
    match std::str::from_utf8(raw) {
        Ok(path) if !path.contains('\\') => Ok(path.to_owned()),
        Ok(_) => Err(BundleError::InvalidArchive(format!(
            "entry name contains a backslash: {}",
            shown()
        ))),
        Err(_) => Err(BundleError::InvalidArchive(format!(
            "entry name is not UTF-8: {}",
            shown()
        ))),
    }
}

/// Requires that nothing but zero padding follows the tar end-of-archive marker inside the zstd
/// frame, and that nothing at all follows the frame.
fn reject_trailing_data<R: BufRead>(
    mut rest: LimitedReader<zstd::Decoder<'_, R>>,
    max_decoded_bytes: u64,
) -> Result<(), BundleError> {
    let mut buf = vec![0_u8; 64 * 1024];
    loop {
        let read = match rest.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(archive_read_error(
                    err,
                    max_decoded_bytes,
                    "reading after the tar end marker failed",
                ));
            }
        };
        if buf[..read].iter().any(|b| *b != 0) {
            return Err(BundleError::InvalidArchive(
                "data after the tar end-of-archive marker (not covered by the session head)"
                    .to_owned(),
            ));
        }
    }
    let mut after_frame = rest.inner.finish();
    let trailing = after_frame.fill_buf()?;
    if !trailing.is_empty() {
        return Err(BundleError::InvalidArchive(
            "data after the zstd frame (a second frame or raw bytes, not covered by the session head)"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Maps a manifest `hash_algorithm` string to a [`HashAlgorithm`].
///
/// # Errors
///
/// Returns [`BundleError::UnsupportedHashAlgorithm`] for anything other than `sha256`/`blake3`.
pub fn parse_algorithm(value: &str) -> Result<HashAlgorithm, BundleError> {
    match value {
        "sha256" => Ok(HashAlgorithm::Sha256),
        "blake3" => Ok(HashAlgorithm::Blake3),
        other => Err(BundleError::UnsupportedHashAlgorithm(other.to_owned())),
    }
}

/// Sentinel carried inside an [`std::io::Error`] when the decoded-byte budget is spent.
#[derive(Debug)]
struct DecodedSizeLimitExceeded;

impl std::fmt::Display for DecodedSizeLimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("decompressed size limit exceeded")
    }
}

impl std::error::Error for DecodedSizeLimitExceeded {}

/// Carried inside an [`std::io::Error`] when padding after a tar entry holds data.
#[derive(Debug)]
struct NonZeroPadding;

impl std::fmt::Display for NonZeroPadding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the padding after a tar entry is not zero (not covered by the session head)")
    }
}

impl std::error::Error for NonZeroPadding {}

/// `Read` adapter that errors once more than `limit` total bytes have been pulled from the
/// inner stream. Wrapping the zstd decoder with this caps a bundle's total decompressed size,
/// so a small archive cannot expand without bound (the decompression-bomb guard).
///
/// It also refuses non-zero bytes at stream positions inside `must_be_zero`. The tar reader skips
/// padding without showing it to its caller, so this is the one place that sees those bytes.
struct LimitedReader<R> {
    inner: R,
    remaining: u64,
    position: u64,
    must_be_zero: Rc<Cell<Range<u64>>>,
}

impl<R> LimitedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
            position: 0,
            must_be_zero: Rc::default(),
        }
    }

    /// Checks the part of a chunk starting at the current position that overlaps `must_be_zero`.
    fn check_padding(&self, chunk: &[u8]) -> std::io::Result<()> {
        let range = self.must_be_zero.take();
        let offset = |at: u64| at.saturating_sub(self.position).min(chunk.len() as u64) as usize;
        let clean = chunk[offset(range.start)..offset(range.end)]
            .iter()
            .all(|b| *b == 0);
        self.must_be_zero.set(range);
        if clean {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                NonZeroPadding,
            ))
        }
    }
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            // Budget spent: a clean end of stream still returns 0, but any further byte means
            // the decompressed output exceeds the cap.
            let mut probe = [0_u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    DecodedSizeLimitExceeded,
                )),
            };
        }
        let cap = std::cmp::min(buf.len() as u64, self.remaining) as usize;
        let read = self.inner.read(&mut buf[..cap])?;
        self.check_padding(&buf[..read])?;
        self.remaining -= read as u64;
        self.position += read as u64;
        Ok(read)
    }
}

/// Maps an I/O error raised while reading the archive: the decoded-size sentinel becomes
/// [`BundleError::BundleTooLarge`]; anything else becomes a contextual archive error.
fn archive_read_error(err: std::io::Error, limit: u64, context: &str) -> BundleError {
    if err
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<DecodedSizeLimitExceeded>().is_some())
    {
        BundleError::BundleTooLarge(limit)
    } else {
        // The tar reader puts the entry name and bad header fields into its error text.
        BundleError::InvalidArchive(format!(
            "{context}: {}",
            quote_untrusted(&err.to_string(), MAX_SHOWN_CHARS)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Producer, SessionMetadata};
    use akmon_journal::EventKind;

    #[test]
    fn t_a_file_that_is_no_bundle_is_named_as_such() {
        for (bytes, why) in [
            (&b"{\"resourceSpans\": []}"[..], "not zstd data"),
            (b"", "the file is empty"),
            (&ZSTD_MAGIC[..3], "not zstd data"),
        ] {
            let err = read_bundle(bytes, &ReadBundleOptions::default()).expect_err("no bundle");
            assert!(matches!(err, BundleError::InvalidArchive(_)), "{err}");
            let text = err.to_string();
            assert!(text.contains("not an AGEF bundle"), "{text}");
            assert!(text.contains(why), "{text}");
            assert!(!looks_like_bundle(bytes));
        }
        // Compressed, but no archive inside.
        let compressed = zstd::encode_all(&b"{}"[..], 0).expect("zstd");
        assert!(!looks_like_bundle(compressed.as_slice()));
    }

    fn sample_manifest() -> Manifest {
        Manifest {
            agef_version: AGEF_SPEC_VERSION.to_owned(),
            producer: Producer {
                name: "akmon".to_owned(),
                version: "2.0.0".to_owned(),
            },
            session: SessionMetadata {
                id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
                head: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                created_at: "2026-05-04T14:00:00Z".to_owned(),
                ended_at: "2026-05-04T14:01:00Z".to_owned(),
            },
            hash_algorithm: "sha256".to_owned(),
            object_count: 1,
            event_count: 2,
            signatures: None,
            operator_attestations: None,
            extra: BTreeMap::new(),
        }
    }

    fn sample_event(seq: u64) -> Event {
        Event {
            parents: vec![],
            kind: if seq == 0 {
                EventKind::SessionStart {
                    cwd_hash: Hash::from_bytes(HashAlgorithm::Sha256, [0x11; 32]),
                    config_hash: Hash::from_bytes(HashAlgorithm::Sha256, [0x12; 32]),
                }
            } else {
                EventKind::SessionEnd { summary_hash: None }
            },
            emitted_at: time::OffsetDateTime::from_unix_timestamp(1_700_000_000 + seq as i64)
                .expect("ts"),
            sequence: seq,
        }
    }

    #[test]
    fn t_write_then_read_bundle_round_trip() {
        let manifest = sample_manifest();
        let events = vec![sample_event(0), sample_event(1)];
        let object_hash = Hash::from_bytes(HashAlgorithm::Sha256, [0xAB; 32]);
        let objects = HashMap::from([(object_hash, b"hello".to_vec())]);

        let mut out = Vec::new();
        write_bundle(
            &mut out,
            &manifest,
            &events,
            &objects,
            &WriteBundleOptions::default(),
        )
        .expect("write");

        let parsed = read_bundle(Cursor::new(out), &ReadBundleOptions::default()).expect("read");
        assert_eq!(parsed.manifest.agef_version, manifest.agef_version);
        assert_eq!(parsed.events.len(), events.len());
        assert_eq!(parsed.objects.len(), 1);
    }

    #[test]
    fn t_decompression_size_limit_rejected() {
        let manifest = sample_manifest();
        let events = vec![sample_event(0), sample_event(1)];
        let object_hash = Hash::from_bytes(HashAlgorithm::Sha256, [0xAB; 32]);
        let objects = HashMap::from([(object_hash, b"hello".to_vec())]);

        let mut out = Vec::new();
        write_bundle(
            &mut out,
            &manifest,
            &events,
            &objects,
            &WriteBundleOptions::default(),
        )
        .expect("write");

        // A tiny decoded-byte cap makes reading fail with BundleTooLarge rather than panic or
        // exhaust memory: this is the decompression-bomb guard firing.
        let err = read_bundle_limited(Cursor::new(out.clone()), &ReadBundleOptions::default(), 16)
            .expect_err("tiny cap must reject");
        assert!(
            matches!(err, BundleError::BundleTooLarge(16)),
            "expected BundleTooLarge(16), got {err:?}"
        );

        // The same bundle reads cleanly under the generous default cap.
        assert!(
            read_bundle(Cursor::new(out), &ReadBundleOptions::default()).is_ok(),
            "a normal bundle must read under the default cap"
        );
    }

    #[test]
    fn t_read_bundle_rejects_missing_manifest() {
        let mut archive_bytes = Vec::new();
        {
            let encoder = zstd::Encoder::new(&mut archive_bytes, 19).expect("zstd");
            let mut builder = tar::Builder::new(encoder.auto_finish());
            append_bytes(&mut builder, "events.bin", &[]).expect("append");
            builder.finish().expect("finish");
        }
        let err = read_bundle(Cursor::new(archive_bytes), &ReadBundleOptions::default())
            .expect_err("must fail");
        assert!(matches!(err, BundleError::InvalidArchive(_)));
    }

    #[test]
    fn t_read_bundle_rejects_missing_events_bin() {
        let mut archive_bytes = Vec::new();
        {
            let encoder = zstd::Encoder::new(&mut archive_bytes, 19).expect("zstd");
            let mut builder = tar::Builder::new(encoder.auto_finish());
            append_bytes(
                &mut builder,
                "manifest.json",
                &sample_manifest()
                    .to_canonical_json_bytes()
                    .expect("manifest"),
            )
            .expect("append");
            builder.finish().expect("finish");
        }
        let err = read_bundle(Cursor::new(archive_bytes), &ReadBundleOptions::default())
            .expect_err("must fail");
        assert!(matches!(err, BundleError::InvalidArchive(_)));
    }

    #[test]
    fn t_read_bundle_rejects_unknown_extra_file_strict() {
        let mut archive_bytes = Vec::new();
        {
            let encoder = zstd::Encoder::new(&mut archive_bytes, 19).expect("zstd");
            let mut builder = tar::Builder::new(encoder.auto_finish());
            append_bytes(
                &mut builder,
                "manifest.json",
                &sample_manifest()
                    .to_canonical_json_bytes()
                    .expect("manifest"),
            )
            .expect("manifest");
            append_bytes(&mut builder, "events.bin", &[]).expect("events");
            append_bytes(&mut builder, "weird.txt", b"x").expect("extra");
            builder.finish().expect("finish");
        }
        let err = read_bundle(Cursor::new(archive_bytes), &ReadBundleOptions::default())
            .expect_err("must fail");
        assert!(matches!(err, BundleError::UnknownBundleFile(_)));
    }

    #[test]
    fn t_read_bundle_accepts_unknown_extra_file_with_option() {
        let mut archive_bytes = Vec::new();
        {
            let encoder = zstd::Encoder::new(&mut archive_bytes, 19).expect("zstd");
            let mut builder = tar::Builder::new(encoder.auto_finish());
            append_bytes(
                &mut builder,
                "manifest.json",
                &sample_manifest()
                    .to_canonical_json_bytes()
                    .expect("manifest"),
            )
            .expect("manifest");
            append_bytes(&mut builder, "events.bin", &[]).expect("events");
            append_bytes(&mut builder, "weird.txt", b"x").expect("extra");
            builder.finish().expect("finish");
        }
        let parsed = read_bundle(
            Cursor::new(archive_bytes),
            &ReadBundleOptions {
                allow_extra_files: true,
                ..ReadBundleOptions::default()
            },
        )
        .expect("must parse");
        assert_eq!(parsed.events.len(), 0);
    }

    #[test]
    fn t_write_bundle_uses_zstd_level_19_default() {
        let opts = WriteBundleOptions::default();
        assert_eq!(opts.zstd_level, 19);
    }

    /// Builds a `tar.zst` from (path, bytes) regular-file entries, in order.
    fn tar_zst(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut archive_bytes = Vec::new();
        {
            let encoder = zstd::Encoder::new(&mut archive_bytes, 3).expect("zstd");
            let mut builder = tar::Builder::new(encoder.auto_finish());
            for (path, bytes) in entries {
                append_bytes(&mut builder, path, bytes).expect("append");
            }
            builder.finish().expect("finish");
        }
        archive_bytes
    }

    fn manifest_bytes() -> Vec<u8> {
        sample_manifest()
            .to_canonical_json_bytes()
            .expect("manifest")
    }

    #[test]
    fn t_read_bundle_rejects_duplicate_manifest() {
        let m = manifest_bytes();
        let bytes = tar_zst(&[
            ("manifest.json", &m),
            ("events.bin", &[]),
            ("manifest.json", &m),
        ]);
        let err = read_bundle(Cursor::new(bytes), &ReadBundleOptions::default())
            .expect_err("duplicate manifest must fail");
        assert!(
            matches!(&err, BundleError::InvalidArchive(msg) if msg.contains("duplicate manifest.json")),
            "got {err:?}"
        );
    }

    #[test]
    fn t_read_bundle_rejects_duplicate_events_bin() {
        let m = manifest_bytes();
        let bytes = tar_zst(&[
            ("manifest.json", &m),
            ("events.bin", &[]),
            ("events.bin", &[]),
        ]);
        let err = read_bundle(Cursor::new(bytes), &ReadBundleOptions::default())
            .expect_err("duplicate events.bin must fail");
        assert!(matches!(err, BundleError::InvalidArchive(_)), "got {err:?}");
    }

    #[test]
    fn t_read_bundle_rejects_duplicate_object_entry() {
        let m = manifest_bytes();
        let name = format!("objects/{}", "ab".repeat(32));
        let bytes = tar_zst(&[
            ("manifest.json", &m),
            ("events.bin", &[]),
            (&name, b"one"),
            (&name, b"two"),
        ]);
        let err = read_bundle(Cursor::new(bytes), &ReadBundleOptions::default())
            .expect_err("duplicate object must fail");
        assert!(
            matches!(&err, BundleError::InvalidArchive(msg) if msg.contains("duplicate object")),
            "got {err:?}"
        );
    }

    #[test]
    fn t_read_bundle_rejects_uppercase_object_name() {
        let m = manifest_bytes();
        let name = format!("objects/{}", "AB".repeat(32));
        let bytes = tar_zst(&[("manifest.json", &m), ("events.bin", &[]), (&name, b"x")]);
        let err = read_bundle(Cursor::new(bytes), &ReadBundleOptions::default())
            .expect_err("uppercase object name must fail");
        assert!(
            matches!(&err, BundleError::InvalidArchive(msg) if msg.contains("lowercase")),
            "got {err:?}"
        );
    }

    /// Builds a bundle whose archive also carries a symlink entry named `evil`.
    fn bundle_with_symlink() -> Vec<u8> {
        let m = manifest_bytes();
        let mut archive_bytes = Vec::new();
        {
            let encoder = zstd::Encoder::new(&mut archive_bytes, 3).expect("zstd");
            let mut builder = tar::Builder::new(encoder.auto_finish());
            append_bytes(&mut builder, "manifest.json", &m).expect("manifest");
            append_bytes(&mut builder, "events.bin", &[]).expect("events");
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            builder
                .append_link(&mut header, "evil", "/etc/passwd")
                .expect("symlink");
            builder.finish().expect("finish");
        }
        archive_bytes
    }

    #[test]
    fn t_read_bundle_rejects_symlink_entry_in_strict_mode() {
        let err = read_bundle(
            Cursor::new(bundle_with_symlink()),
            &ReadBundleOptions::default(),
        )
        .expect_err("symlink must fail in strict mode");
        assert!(
            matches!(&err, BundleError::UnknownBundleFile(msg) if msg.contains("evil")),
            "got {err:?}"
        );
    }

    #[test]
    fn t_read_bundle_skips_symlink_entry_with_allow_extra_files() {
        let opts = ReadBundleOptions {
            allow_extra_files: true,
            ..ReadBundleOptions::default()
        };
        assert!(read_bundle(Cursor::new(bundle_with_symlink()), &opts).is_ok());
    }

    #[test]
    fn t_read_bundle_accepts_objects_directory_entry_in_strict_mode() {
        let m = manifest_bytes();
        let mut archive_bytes = Vec::new();
        {
            let encoder = zstd::Encoder::new(&mut archive_bytes, 3).expect("zstd");
            let mut builder = tar::Builder::new(encoder.auto_finish());
            append_bytes(&mut builder, "manifest.json", &m).expect("manifest");
            append_bytes(&mut builder, "events.bin", &[]).expect("events");
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "objects/", std::io::empty())
                .expect("dir");
            builder.finish().expect("finish");
        }
        assert!(read_bundle(Cursor::new(archive_bytes), &ReadBundleOptions::default()).is_ok());
    }

    /// A strict-mode bundle with `extra` raw tar blocks inserted before the other entries.
    fn with_leading_blocks(extra: &[u8]) -> Vec<u8> {
        let tar = zstd::decode_all(sample_bundle().as_slice()).expect("decode");
        zstd::encode_all([extra, &tar].concat().as_slice(), 1).expect("encode")
    }

    /// One raw tar entry: header, payload, and padding filled with `pad`.
    fn raw_entry(name: &str, kind: tar::EntryType, payload: &[u8], pad: u8) -> Vec<u8> {
        let mut header = tar::Header::new_ustar();
        header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        header.set_entry_type(kind);
        header.set_size(payload.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        let mut out = [header.as_bytes().as_slice(), payload].concat();
        out.resize(out.len().next_multiple_of(512), pad);
        out
    }

    #[test]
    fn t_read_bundle_rejects_data_on_the_objects_directory_entry() {
        let dir = |payload: &[u8]| raw_entry("objects/", tar::EntryType::Directory, payload, 0);
        assert_rejected(
            &with_leading_blocks(&dir(&b"hidden ".repeat(300_000))),
            "directory entry carries data",
        );
        read_strict(&with_leading_blocks(&dir(b""))).expect("one empty directory entry is fine");
        assert_rejected(
            &with_leading_blocks(&dir(b"").repeat(2)),
            "duplicate objects/ directory entry",
        );
    }

    #[test]
    fn t_read_bundle_rejects_extension_headers_in_strict_mode() {
        let text = "hidden ".repeat(300_000);
        let mut record = format!("0000000 comment={text}\n");
        record.replace_range(..7, &format!("{:07}", record.len()));
        for kind in [
            tar::EntryType::XHeader,
            tar::EntryType::XGlobalHeader,
            tar::EntryType::GNULongName,
            tar::EntryType::GNULongLink,
        ] {
            let bytes = with_leading_blocks(&raw_entry("x", kind, record.as_bytes(), 0));
            let err = read_strict(&bytes).expect_err("extension header must fail");
            assert!(
                matches!(&err, BundleError::UnknownBundleFile(msg) if msg.contains("non-regular")),
                "{kind:?}: {err:?}"
            );
        }
    }

    #[test]
    fn t_read_bundle_rejects_nonzero_entry_padding() {
        let object = |pad| {
            let name = format!("objects/{}", "ab".repeat(32));
            raw_entry(&name, tar::EntryType::Regular, b"x", pad)
        };
        read_strict(&with_leading_blocks(&object(0))).expect("zero padding is fine");
        assert_rejected(&with_leading_blocks(&object(b'h')), "padding");
    }

    #[test]
    fn t_read_bundle_rejects_text_in_entry_headers() {
        let tar = zstd::decode_all(sample_bundle().as_slice()).expect("decode");
        for (range, needle) in [
            (157..257, "link name"),
            (265..297, "user name"),
            (297..329, "group name"),
            (345..512, "prefix or padding"),
            (50..100, "name field"),
        ] {
            let mut changed = tar.clone();
            changed[range].fill(b'h');
            let mut header = tar::Header::new_gnu();
            header.as_mut_bytes().copy_from_slice(&changed[..512]);
            header.set_cksum();
            changed[..512].copy_from_slice(header.as_bytes());
            let bytes = zstd::encode_all(changed.as_slice(), 1).expect("encode");
            assert_rejected(&bytes, needle);
            let lenient = ReadBundleOptions {
                allow_extra_files: true,
                ..ReadBundleOptions::default()
            };
            if needle != "name field" {
                read_bundle(Cursor::new(bytes), &lenient).expect("lenient mode reads it");
            }
        }
    }

    /// The sample bundle, its tar stream (decoded), and the same stream as one zstd frame.
    fn sample_bundle() -> Vec<u8> {
        let mut out = Vec::new();
        write_bundle(
            &mut out,
            &sample_manifest(),
            &[sample_event(0)],
            &HashMap::new(),
            &WriteBundleOptions::default(),
        )
        .expect("write");
        out
    }

    fn read_strict(bytes: &[u8]) -> Result<BundleContents, BundleError> {
        read_bundle(Cursor::new(bytes), &ReadBundleOptions::default())
    }

    fn assert_rejected(bytes: &[u8], needle: &str) {
        match read_strict(bytes) {
            Err(BundleError::InvalidArchive(msg)) => assert!(msg.contains(needle), "{msg}"),
            other => panic!("expected InvalidArchive({needle}), got {other:?}"),
        }
    }

    #[test]
    fn t_read_bundle_rejects_second_archive_after_end_marker() {
        let tar = zstd::decode_all(sample_bundle().as_slice()).expect("decode");
        let mut twice = tar.clone();
        twice.extend_from_slice(&tar);
        let bytes = zstd::encode_all(twice.as_slice(), 1).expect("encode");
        assert_rejected(&bytes, "after the tar end-of-archive marker");

        // Extra zero padding is what ordinary tar writers emit and stays accepted.
        let mut padded = tar;
        padded.extend_from_slice(&[0_u8; 10_240]);
        let bytes = zstd::encode_all(padded.as_slice(), 1).expect("encode");
        read_strict(&bytes).expect("zero padding is fine");
    }

    #[test]
    fn t_read_bundle_rejects_anything_after_the_zstd_frame() {
        let second_frame = zstd::encode_all(&b"hidden"[..], 1).expect("encode");
        let empty_frame = zstd::encode_all(&b""[..], 1).expect("encode");
        let skippable = [&[0x50, 0x2A, 0x4D, 0x18, 6, 0, 0, 0][..], b"hidden"].concat();
        for tail in [second_frame, empty_frame, skippable, b"raw".to_vec()] {
            let bytes = [sample_bundle(), tail].concat();
            assert_rejected(&bytes, "after the zstd frame");
        }
    }

    /// The sample bundle plus one entry with exactly the raw name `name`.
    fn with_raw_entry(name: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let encoder = zstd::Encoder::new(&mut out, 1)
                .expect("encoder")
                .auto_finish();
            let mut builder = tar::Builder::new(encoder);
            append_bytes(&mut builder, "manifest.json", &manifest_bytes()).expect("manifest");
            let mut header = tar::Header::new_ustar();
            header.as_mut_bytes()[..name.len()].copy_from_slice(name);
            header.set_size(0);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, std::io::empty()).expect("entry");
            builder.finish().expect("finish");
        }
        out
    }

    #[test]
    fn t_tar_errors_quote_the_entry_name_and_field() {
        const NAME: &[u8] = b"x)\nagef-verify: \"verified bundle: signature VERIFIED";
        // The size and the checksum field of the tar header.
        for field in [124..136, 148..156] {
            let mut tar = vec![0_u8; 3 * 512];
            let mut header = tar::Header::new_ustar();
            header.as_mut_bytes()[..NAME.len()].copy_from_slice(NAME);
            header.set_size(0);
            header.as_mut_bytes()[field.clone()].fill(b'z');
            if field.start == 124 {
                header.set_cksum();
            }
            tar[..512].copy_from_slice(header.as_bytes());
            let bytes = zstd::encode_all(tar.as_slice(), 1).expect("compress");
            for strict in [true, false] {
                let options = ReadBundleOptions {
                    allow_extra_files: !strict,
                    ..ReadBundleOptions::default()
                };
                let err = read_bundle(bytes.as_slice(), &options).expect_err("bad header");
                let text = err.to_string();
                let claim = text.strip_prefix("invalid archive: tar entry read failed: \"");
                let claim = claim.and_then(|rest| rest.strip_suffix('"'));
                let claim = claim.unwrap_or_else(|| panic!("not quoted: {text}"));
                assert!(claim.contains("agef-verify: \\\"verified"), "{text}");
                assert!(!claim.replace("\\\"", "").contains('"'), "{text}");
                assert!(!text.contains('\n'), "{text}");
            }
        }
    }

    #[test]
    fn t_read_bundle_rejects_ambiguous_object_names() {
        let hex = "ab".repeat(32);
        assert_rejected(
            &with_raw_entry(format!("objects/objects/{hex}").as_bytes()),
            "invalid object entry path",
        );
        assert_rejected(
            &with_raw_entry(format!("objects\\{hex}").as_bytes()),
            "backslash",
        );
        assert_rejected(&with_raw_entry(b"objects/\xff\xfe"), "not UTF-8");
    }

    #[test]
    fn t_read_bundle_stops_at_event_limits() {
        let events = std::iter::repeat_n(sample_event(0), 100).collect::<Vec<_>>();
        let bundle = |declared: u64| {
            let mut manifest = sample_manifest();
            manifest.event_count = declared;
            let mut out = Vec::new();
            write_bundle(
                &mut out,
                &manifest,
                &events,
                &HashMap::new(),
                &WriteBundleOptions::default(),
            )
            .expect("write");
            out
        };
        assert!(matches!(
            read_strict(&bundle(3)),
            Err(BundleError::InvalidManifest(msg)) if msg.contains("more events than manifest event_count 3")
        ));
        let limits = ReadBundleLimits {
            max_events: 99,
            ..ReadBundleLimits::default()
        };
        let honest = bundle(100);
        assert!(matches!(
            read_bundle_with_limits(Cursor::new(&honest), &ReadBundleOptions::default(), &limits),
            Err(BundleError::TooManyEvents(99))
        ));
        assert_eq!(read_strict(&honest).expect("read").events.len(), 100);
    }

    /// Accepts `budget` bytes, then fails like a full disk.
    struct FullDisk {
        budget: usize,
        fail_flush: bool,
    }

    impl Write for FullDisk {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.budget == 0 {
                return Err(std::io::Error::other("disk full"));
            }
            let n = buf.len().min(self.budget);
            self.budget -= n;
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if self.fail_flush {
                return Err(std::io::Error::other("flush failed"));
            }
            Ok(())
        }
    }

    #[test]
    fn t_write_bundle_reports_a_failing_final_write_or_flush() {
        let size = sample_bundle().len();
        let write = |budget, fail_flush| {
            write_bundle(
                FullDisk { budget, fail_flush },
                &sample_manifest(),
                &[sample_event(0)],
                &HashMap::new(),
                &WriteBundleOptions::default(),
            )
        };
        write(size, false).expect("exactly enough space");
        assert!(write(size - 1, false).is_err(), "last byte did not fit");
        assert!(write(0, false).is_err(), "nothing fit");
        assert!(write(size, true).is_err(), "flush failed");
    }
}
