//! The rollup node's batcher, the write side: the node posts what it is given
//! to the rollup's L1 inbox on its own schedule.

use super::Client;
use crate::error::Error;

/// The injection's `drop_duplicate` query argument, always sent as `false`:
/// the batcher queues a message again even when its bytes equal an earlier
/// one's. `false` is also Octez's default (since 21.0); it is sent so the
/// injection does not depend on that default staying as it is. A session's
/// second `EndSession` can have the bytes of its first (ADR 0046), and the
/// kernel never sees a copy the batcher dropped.
const KEEP_DUPLICATES: (&str, &str) = ("drop_duplicate", "false");

impl<P> Client<P> {
    /// `POST /local/batcher/injection?drop_duplicate=false` of `messages`
    /// (each sent as hex); the answer is one batcher message id per message,
    /// in order, which [`Client::batcher_queue`] takes.
    ///
    /// A non-success status means nothing was queued. An [`Error::Decode`]
    /// means the node accepted the batch but its answer did not read as a
    /// list of ids: the messages are queued and only their ids are unknown.
    pub async fn batcher_injection(&self, messages: &[Vec<u8>]) -> Result<Vec<String>, Error> {
        let batch: Vec<String> = messages.iter().map(hex::encode).collect();

        self.transport
            .post_json(
                &["local", "batcher", "injection"],
                &[KEEP_DUPLICATES],
                &batch,
            )
            .await
    }
}
