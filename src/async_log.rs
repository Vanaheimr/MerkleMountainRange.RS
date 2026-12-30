use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, oneshot};

use crate::core::proofs::{AppendOptions, AppendResult};
use crate::core::secure_log::{SecureLog, SecureLogOptions};
use crate::error::{MmrError, Result};

struct PendingAppend {
    seq: i64,
    payload: Vec<u8>,
    options: Option<AppendOptions>,
    tx: oneshot::Sender<Result<AppendResult>>,
}

struct BarrierState {
    completed_watermark: i64,
    completed_above: HashSet<i64>,
    pending_flushes: Vec<(i64, oneshot::Sender<()>)>,
}

/// Asynchronous appender with bounded Tokio channel, batch flushing,
/// backpressure, and watermark-based `flush()` barriers.
pub struct AsyncSecureLog {
    log: Mutex<Option<Arc<SecureLog>>>,
    cached_entry_count: AtomicI64,
    cached_mmr_size: AtomicI64,
    tx: Mutex<Option<mpsc::Sender<PendingAppend>>>,
    next_seq: Arc<AtomicI64>,
    barriers: Arc<Mutex<BarrierState>>,
    worker: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl AsyncSecureLog {
    pub fn open<P: AsRef<Path>>(
        directory: P,
        options: SecureLogOptions,
        channel_capacity: usize,
        max_batch_size: usize,
    ) -> Result<Self> {
        let log = Arc::new(SecureLog::open_with_options(directory, options)?);
        Self::from_secure_log(log, channel_capacity, max_batch_size)
    }

    pub fn from_secure_log(
        log: Arc<SecureLog>,
        channel_capacity: usize,
        max_batch_size: usize,
    ) -> Result<Self> {
        if channel_capacity == 0 || max_batch_size == 0 {
            return Err(MmrError::OutOfRange(
                "channel_capacity and max_batch_size must be >= 1.".into(),
            ));
        }

        let (tx, mut rx) = mpsc::channel::<PendingAppend>(channel_capacity);
        let barriers = Arc::new(Mutex::new(BarrierState {
            completed_watermark: 0,
            completed_above: HashSet::new(),
            pending_flushes: Vec::new(),
        }));

        let worker_log = Arc::clone(&log);
        let worker_barriers = Arc::clone(&barriers);
        let worker = tokio::spawn(async move {
            let mut batch: Vec<PendingAppend> = Vec::with_capacity(max_batch_size);
            while let Some(first) = rx.recv().await {
                batch.clear();
                batch.push(first);
                while batch.len() < max_batch_size {
                    match rx.try_recv() {
                        Ok(item) => batch.push(item),
                        Err(_) => break,
                    }
                }

                let log_ref = Arc::clone(&worker_log);
                let items: Vec<(i64, Vec<u8>, Option<AppendOptions>)> = batch
                    .iter()
                    .map(|p| (p.seq, p.payload.clone(), p.options.clone()))
                    .collect();

                let batch_res = tokio::task::spawn_blocking(move || {
                    let mut results = Vec::with_capacity(items.len());
                    for (_, payload, opts) in &items {
                        results.push(log_ref.append_no_flush(payload, opts.as_ref())?);
                    }
                    log_ref.flush()?;
                    Ok::<Vec<AppendResult>, MmrError>(results)
                })
                .await;

                match batch_res {
                    Ok(Ok(results)) => {
                        let seqs: Vec<i64> = batch.iter().map(|p| p.seq).collect();
                        for (pending, res) in batch.drain(..).zip(results) {
                            let _ = pending.tx.send(Ok(res));
                        }
                        mark_batch_completed(&worker_barriers, &seqs);
                    }
                    Ok(Err(e)) => {
                        let msg = e.to_string();
                        let seqs: Vec<i64> = batch.iter().map(|p| p.seq).collect();
                        for pending in batch.drain(..) {
                            let _ = pending.tx.send(Err(MmrError::InvalidData(msg.clone())));
                        }
                        mark_batch_completed(&worker_barriers, &seqs);
                    }
                    Err(join_err) => {
                        let msg = join_err.to_string();
                        let seqs: Vec<i64> = batch.iter().map(|p| p.seq).collect();
                        for pending in batch.drain(..) {
                            let _ = pending.tx.send(Err(MmrError::InvalidData(msg.clone())));
                        }
                        mark_batch_completed(&worker_barriers, &seqs);
                    }
                }
            }
        });

        let init_entries = log.entry_count();
        let init_size = log.mmr_size();

        Ok(Self {
            log: Mutex::new(Some(log)),
            cached_entry_count: AtomicI64::new(init_entries),
            cached_mmr_size: AtomicI64::new(init_size),
            tx: Mutex::new(Some(tx)),
            next_seq: Arc::new(AtomicI64::new(0)),
            barriers,
            worker: Mutex::new(Some(worker)),
        })
    }

    pub fn entry_count(&self) -> i64 {
        if let Some(ref log) = *self.log.lock().unwrap() {
            let v = log.entry_count();
            self.cached_entry_count.store(v, Ordering::SeqCst);
            v
        } else {
            self.cached_entry_count.load(Ordering::SeqCst)
        }
    }

    pub fn mmr_size(&self) -> i64 {
        if let Some(ref log) = *self.log.lock().unwrap() {
            let v = log.mmr_size();
            self.cached_mmr_size.store(v, Ordering::SeqCst);
            v
        } else {
            self.cached_mmr_size.load(Ordering::SeqCst)
        }
    }

    pub async fn enqueue(
        &self,
        payload: Vec<u8>,
        options: Option<AppendOptions>,
    ) -> Result<AppendResult> {
        let sender = self
            .tx
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| MmrError::InvalidArgument("AsyncSecureLog is closed.".into()))?;

        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let (res_tx, res_rx) = oneshot::channel();
        if sender
            .send(PendingAppend {
                seq,
                payload,
                options,
                tx: res_tx,
            })
            .await
            .is_err()
        {
            mark_batch_completed(&self.barriers, &[seq]);
            return Err(MmrError::InvalidArgument(
                "AsyncSecureLog worker closed.".into(),
            ));
        }

        res_rx.await.map_err(|_| MmrError::Cancelled)?
    }

    /// Forces flushing of all previously enqueued entries via a watermark barrier.
    pub async fn flush(&self) -> Result<()> {
        let threshold = self.next_seq.load(Ordering::SeqCst);
        let rx = {
            let mut st = self.barriers.lock().unwrap();
            if st.completed_watermark >= threshold {
                return Ok(());
            }
            let (tx, rx) = oneshot::channel();
            st.pending_flushes.push((threshold, tx));
            rx
        };
        rx.await.map_err(|_| MmrError::Cancelled)
    }

    pub async fn close(&self) -> Result<()> {
        self.tx.lock().unwrap().take();
        let handle = self.worker.lock().unwrap().take();
        if let Some(h) = handle {
            let _ = h.await;
        }
        {
            let mut log_guard = self.log.lock().unwrap();
            if let Some(log) = log_guard.take() {
                self.cached_entry_count
                    .store(log.entry_count(), Ordering::SeqCst);
                self.cached_mmr_size.store(log.mmr_size(), Ordering::SeqCst);
                drop(log);
            }
        }
        let mut st = self.barriers.lock().unwrap();
        st.pending_flushes.clear();
        Ok(())
    }
}

fn mark_batch_completed(barriers: &Mutex<BarrierState>, seqs: &[i64]) {
    let mut to_notify = Vec::new();
    {
        let mut st = barriers.lock().unwrap();
        for &seq in seqs {
            if seq == st.completed_watermark + 1 {
                st.completed_watermark += 1;
                loop {
                    let next = st.completed_watermark + 1;
                    if !st.completed_above.remove(&next) {
                        break;
                    }
                    st.completed_watermark = next;
                }
            } else if seq > st.completed_watermark + 1 {
                st.completed_above.insert(seq);
            }
        }

        let wm = st.completed_watermark;
        let mut i = 0;
        while i < st.pending_flushes.len() {
            if wm >= st.pending_flushes[i].0 {
                let (_, tx) = st.pending_flushes.swap_remove(i);
                to_notify.push(tx);
            } else {
                i += 1;
            }
        }
    }
    for tx in to_notify {
        let _ = tx.send(());
    }
}
