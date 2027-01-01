//! Tolerance for streams recorded without token counts.
//!
//! Releases up to 3.0.0 recorded that a provider reported usage but not the numbers. Playback can
//! only report zeros for such an event, so the replayed stream hash differs from the recorded one
//! although nothing else does. This module recognises exactly that difference and no other.

use akmon_journal::{Event, EventKind, Hash, ObjectStore, digest_bytes};
use akmon_models::stream_record::StreamChunkRecord;

/// Returns `source` with each stream hash that differs from `replay` only by missing usage values
/// replaced by the replayed hash. Everything else is returned unchanged.
pub(crate) fn accept_missing_usage<S: ObjectStore>(
    source: &[(Hash, Event)],
    replay: &[(Hash, Event)],
    store: &S,
) -> Vec<(Hash, Event)> {
    let mut out = source.to_vec();
    for ((_, src), (_, rep)) in out.iter_mut().zip(replay) {
        let (
            EventKind::ProviderCall {
                attempts: src_attempts,
                stream_hash: src_stream,
                ..
            },
            EventKind::ProviderCall {
                attempts: rep_attempts,
                stream_hash: rep_stream,
                ..
            },
        ) = (&mut src.kind, &rep.kind)
        else {
            continue;
        };
        accept(src_stream, rep_stream, store);
        for (src_attempt, rep_attempt) in src_attempts.iter_mut().zip(rep_attempts) {
            accept(
                &mut src_attempt.stream_hash,
                &rep_attempt.stream_hash,
                store,
            );
        }
    }
    out
}

fn accept<S: ObjectStore>(source: &mut Option<Hash>, replay: &Option<Hash>, store: &S) {
    if let (Some(src), Some(rep)) = (source.as_ref(), replay.as_ref())
        && src != rep
        && hash_with_zero_usage(src, store).as_ref() == Some(rep)
    {
        *source = Some(rep.clone());
    }
}

/// Hash the stream `stream_hash` refers to would have if its missing usage values were zeros.
/// `None` when no value is missing or the stream cannot be read.
fn hash_with_zero_usage<S: ObjectStore>(stream_hash: &Hash, store: &S) -> Option<Hash> {
    let list = store.get(stream_hash).ok()??;
    let mut chunks: Vec<Hash> = ciborium::de::from_reader(list.as_ref()).ok()?;
    let mut filled = false;
    for hash in &mut chunks {
        let bytes = store.get(hash).ok()??;
        let chunk: StreamChunkRecord = ciborium::de::from_reader(bytes.as_ref()).ok()?;
        if chunk.is_usage_without_value() {
            *hash = digest(&StreamChunkRecord::from(&chunk.into_stream_event()), store)?;
            filled = true;
        }
    }
    if filled { digest(&chunks, store) } else { None }
}

fn digest<S: ObjectStore, T: serde::Serialize>(value: &T, store: &S) -> Option<Hash> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes).ok()?;
    Some(digest_bytes(store.algorithm(), &bytes))
}
