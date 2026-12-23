//! The messages a session has received for a channel and its consumer has not
//! taken yet.
//!
//! Queueing never waits. A session that waited for one consumer could not send
//! the output of that consumer's channel, or serve any other channel, and the
//! two sides would block each other. The peer is held back by its window
//! instead: only data that was taken is credited again.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::{Bytes, BytesMut};
use tokio::sync::Notify;

use crate::ChannelMsg;

/// Data packets below this size are joined, so that a peer that sends single
/// bytes does not make the queue many times larger than its window.
const SMALL_DATA: usize = 512;
const JOINED_DATA: usize = 32 * 1024;
/// Entries of any kind. Reached only by a peer that prevents the joining.
const MAX_ENTRIES: usize = 65_536;
/// Requests that may wait, if the configured channel buffer is smaller.
const MIN_REQUESTS: usize = 128;
/// Taken data after which the session looks at the window again.
const CREDIT_STEP: usize = 64 * 1024;

#[derive(Debug)]
enum Entry {
    Message(ChannelMsg),
    Joined { ext: Option<u32>, data: BytesMut },
}

#[derive(Debug, Default)]
struct State {
    entries: VecDeque<Entry>,
    /// Bytes of data in `entries`.
    unread: usize,
    /// Bytes taken since the session was last told.
    taken: usize,
    requests: usize,
    eof: bool,
    sender_gone: bool,
    receiver_gone: bool,
    waker: Option<Waker>,
    credit: Option<Arc<Notify>>,
}

impl State {
    fn wake(&mut self) -> Option<Waker> {
        self.waker.take()
    }
}

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    max_requests: usize,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Why a message was not queued.
#[derive(Debug, PartialEq, Eq)]
pub enum QueueError {
    /// Nothing reads this channel any more.
    Closed,
    /// The peer sent more messages than a channel may hold.
    Full,
}

/// The session's side of the queue.
#[derive(Debug)]
pub struct QueueSender {
    shared: Arc<Shared>,
}

/// The consumer's side of the queue.
#[derive(Debug)]
pub struct QueueReceiver {
    shared: Arc<Shared>,
}

/// `buffer` is the number of requests, not of data packets, that may wait.
pub fn queue(buffer: usize) -> (QueueSender, QueueReceiver) {
    let shared = Arc::new(Shared {
        state: Mutex::new(State::default()),
        max_requests: buffer.max(MIN_REQUESTS),
    });
    (
        QueueSender {
            shared: shared.clone(),
        },
        QueueReceiver { shared },
    )
}

impl QueueSender {
    /// Queue a message that carries no data.
    pub fn send(&self, message: ChannelMsg) -> Result<(), QueueError> {
        let mut state = self.shared.lock();
        if state.receiver_gone {
            return Err(QueueError::Closed);
        }
        match message {
            // One of each ends or opens a channel, and none may be lost.
            ChannelMsg::Open { .. } | ChannelMsg::OpenFailure(_) | ChannelMsg::Close => {}
            ChannelMsg::Eof => {
                if std::mem::replace(&mut state.eof, true) {
                    return Ok(());
                }
            }
            _ => {
                // Only the last of several sizes matters.
                if matches!(message, ChannelMsg::WindowChange { .. })
                    && let Some(Entry::Message(last @ ChannelMsg::WindowChange { .. })) =
                        state.entries.back_mut()
                {
                    *last = message;
                    return Ok(());
                }
                // Reports of the window are a hint, and must not take the place of
                // a request.
                let limit = if matches!(message, ChannelMsg::WindowAdjusted { .. }) {
                    self.shared.max_requests / 2
                } else {
                    self.shared.max_requests
                };
                if state.requests >= limit {
                    return Err(QueueError::Full);
                }
                state.requests += 1;
            }
        }
        state.entries.push_back(Entry::Message(message));
        let waker = state.wake();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(())
    }

    /// Queue data of the peer. `credit` is notified when it was taken.
    pub fn send_data(
        &self,
        ext: Option<u32>,
        data: Bytes,
        credit: &Arc<Notify>,
    ) -> Result<(), QueueError> {
        let mut state = self.shared.lock();
        if state.receiver_gone {
            return Err(QueueError::Closed);
        }
        if state.credit.is_none() {
            state.credit = Some(credit.clone());
        }
        let length = data.len();
        let joined = match state.entries.back_mut() {
            Some(Entry::Joined {
                ext: last,
                data: joined,
            }) if *last == ext && length < SMALL_DATA && joined.len() < JOINED_DATA => {
                joined.extend_from_slice(&data);
                true
            }
            _ => false,
        };
        if !joined {
            if state.entries.len() >= MAX_ENTRIES {
                return Err(QueueError::Full);
            }
            state.entries.push_back(if length < SMALL_DATA {
                Entry::Joined {
                    ext,
                    data: BytesMut::from(&data[..]),
                }
            } else {
                Entry::Message(data_message(ext, data))
            });
        }
        state.unread += length;
        let waker = state.wake();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(())
    }

    /// Bytes of data that were queued and not taken.
    pub fn unread(&self) -> usize {
        self.shared.lock().unread
    }
}

impl Drop for QueueSender {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        state.sender_gone = true;
        let waker = state.wake();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

fn data_message(ext: Option<u32>, data: Bytes) -> ChannelMsg {
    match ext {
        Some(ext) => ChannelMsg::ExtendedData { ext, data },
        None => ChannelMsg::Data { data },
    }
}

impl QueueReceiver {
    /// The next message, or `None` after the last one of an ended channel.
    pub async fn recv(&mut self) -> Option<ChannelMsg> {
        poll_fn(|cx| self.poll_recv(cx)).await
    }

    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<ChannelMsg>> {
        let mut state = self.shared.lock();
        let Some(entry) = state.entries.pop_front() else {
            if state.sender_gone || state.receiver_gone {
                return Poll::Ready(None);
            }
            state.waker = Some(cx.waker().clone());
            return Poll::Pending;
        };
        let message = match entry {
            Entry::Message(message) => message,
            Entry::Joined { ext, data } => data_message(ext, data.freeze()),
        };
        let mut credit = None;
        match &message {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                state.unread -= data.len();
                state.taken += data.len();
                if state.unread == 0 || state.taken >= CREDIT_STEP {
                    state.taken = 0;
                    credit = state.credit.clone();
                }
            }
            ChannelMsg::Open { .. }
            | ChannelMsg::OpenFailure(_)
            | ChannelMsg::Close
            | ChannelMsg::Eof => {}
            _ => state.requests -= 1,
        }
        drop(state);
        if let Some(credit) = credit {
            credit.notify_one();
        }
        Poll::Ready(Some(message))
    }

    /// Take no new messages. Those already queued can still be read.
    pub fn close(&mut self) {
        self.shared.lock().receiver_gone = true;
    }
}

impl Drop for QueueReceiver {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        state.receiver_gone = true;
        let entries = std::mem::take(&mut state.entries);
        state.unread = 0;
        let credit = state.credit.take();
        drop(state);
        drop(entries);
        // What nobody will read must not hold back the peer.
        if let Some(credit) = credit {
            credit.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(message: Option<ChannelMsg>) -> Bytes {
        match message {
            Some(ChannelMsg::Data { data }) => data,
            other => panic!("not data: {other:?}"),
        }
    }

    #[tokio::test]
    async fn queueing_does_not_wait_for_the_consumer() {
        let credit = Arc::new(Notify::new());
        let (sender, mut receiver) = queue(1);
        for _ in 0..1000 {
            sender
                .send_data(None, Bytes::from(vec![7; 1024]), &credit)
                .unwrap();
        }
        sender.send(ChannelMsg::Eof).unwrap();
        sender.send(ChannelMsg::Eof).unwrap();
        sender.send(ChannelMsg::Close).unwrap();
        assert_eq!(sender.unread(), 1000 * 1024);
        for _ in 0..1000 {
            assert_eq!(data(receiver.recv().await).len(), 1024);
        }
        assert_eq!(sender.unread(), 0);
        assert!(matches!(receiver.recv().await, Some(ChannelMsg::Eof)));
        assert!(matches!(receiver.recv().await, Some(ChannelMsg::Close)));
        drop(sender);
        assert!(receiver.recv().await.is_none());
    }

    #[tokio::test]
    async fn single_bytes_are_joined_in_order() {
        let credit = Arc::new(Notify::new());
        let (sender, mut receiver) = queue(1);
        for byte in 0..200_u8 {
            sender
                .send_data(None, Bytes::from(vec![byte]), &credit)
                .unwrap();
        }
        sender
            .send_data(Some(1), Bytes::from_static(b"other"), &credit)
            .unwrap();
        assert_eq!(
            data(receiver.recv().await),
            (0..200_u8).collect::<Vec<_>>()
        );
        assert!(matches!(
            receiver.recv().await,
            Some(ChannelMsg::ExtendedData { ext: 1, .. })
        ));
    }

    #[tokio::test]
    async fn taken_or_dropped_data_is_reported_to_the_session() {
        let credit = Arc::new(Notify::new());
        let (sender, mut receiver) = queue(1);
        let send = || {
            sender
                .send_data(None, Bytes::from(vec![0; 1024]), &credit)
                .unwrap()
        };
        send();
        send();
        receiver.recv().await;
        assert!(futures::poll!(Box::pin(credit.notified())).is_pending());
        receiver.recv().await;
        credit.notified().await;
        send();
        drop(receiver);
        credit.notified().await;
        assert_eq!(sender.unread(), 0);
        assert_eq!(
            sender.send(ChannelMsg::Success),
            Err(QueueError::Closed)
        );
    }

    #[tokio::test]
    async fn waiting_requests_are_limited_and_sizes_replaced() {
        let (sender, mut receiver) = queue(1);
        let size = |col_width| ChannelMsg::WindowChange {
            col_width,
            row_height: 1,
            pix_width: 0,
            pix_height: 0,
        };
        for width in 0..1000 {
            sender.send(size(width)).unwrap();
        }
        assert!(matches!(
            receiver.recv().await,
            Some(ChannelMsg::WindowChange { col_width: 999, .. })
        ));
        for _ in 0..MIN_REQUESTS {
            sender.send(ChannelMsg::Success).unwrap();
        }
        assert_eq!(sender.send(ChannelMsg::Success), Err(QueueError::Full));
        sender.send(ChannelMsg::Close).unwrap();
        receiver.recv().await;
        sender.send(ChannelMsg::Success).unwrap();
    }

    #[tokio::test]
    async fn a_waiting_consumer_is_woken() {
        let credit = Arc::new(Notify::new());
        let (sender, mut receiver) = queue(1);
        let reader = tokio::spawn(async move {
            let first = data(receiver.recv().await);
            (first, receiver.recv().await.is_none())
        });
        tokio::task::yield_now().await;
        sender
            .send_data(None, Bytes::from_static(b"x"), &credit)
            .unwrap();
        tokio::task::yield_now().await;
        drop(sender);
        assert_eq!(reader.await.unwrap(), (Bytes::from_static(b"x"), true));
    }
}
