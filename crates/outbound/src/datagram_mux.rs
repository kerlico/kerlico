//! A bounded set of flow readers sharing one datagram carrier.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use kerlico_shared::OpenError;

use crate::copy::{PipeRead, ReadEvent};

pub(crate) const IO_WAIT: Duration = Duration::from_millis(200);
const MAX_QUEUED: usize = 16 * 1024 * 1024;

type Routes<K> = HashMap<K, Vec<Arc<Entry>>>;

struct Entry {
    id: u64,
    sink: Sink,
}

pub(crate) trait DirectSink: Send + Sync {
    fn is_live(&self) -> bool;
    fn deliver(&self, source: Option<SocketAddr>, payload: &[u8]);
}

enum Sink {
    Queued(mpsc::SyncSender<Datagram>),
    Direct(Box<dyn DirectSink>),
}

impl Sink {
    fn is_live(&self) -> bool {
        match self {
            Self::Queued(_) => true,
            Self::Direct(sink) => sink.is_live(),
        }
    }
}

pub(crate) struct Mux<K> {
    // None is terminal. A reader registered after the receiver exits would
    // otherwise wait on a sender that can never deliver another datagram.
    routes: Mutex<Option<Routes<K>>>,
    next: AtomicU64,
    last: AtomicU64,
    allow_other_sources: bool,
    pending: Arc<AtomicUsize>,
}

struct Datagram {
    data: Vec<u8>,
    source: Option<SocketAddr>,
    pending: Arc<AtomicUsize>,
}

impl Datagram {
    fn try_new(
        data: &[u8],
        source: Option<SocketAddr>,
        pending: &Arc<AtomicUsize>,
    ) -> Option<Self> {
        let mut old = pending.load(Ordering::Relaxed);
        loop {
            let new = old.checked_add(data.len())?;
            if new > MAX_QUEUED {
                return None;
            }
            match pending.compare_exchange_weak(old, new, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(current) => old = current,
            }
        }
        Some(Self {
            data: data.to_vec(),
            source,
            pending: pending.clone(),
        })
    }
}

impl Drop for Datagram {
    fn drop(&mut self) {
        self.pending.fetch_sub(self.data.len(), Ordering::Relaxed);
    }
}

impl<K: Eq + Hash> Mux<K> {
    pub(crate) fn new(allow_other_sources: bool, pending: Arc<AtomicUsize>) -> Arc<Self> {
        Arc::new(Self {
            routes: Mutex::new(Some(HashMap::new())),
            next: AtomicU64::new(1),
            last: AtomicU64::new(0),
            allow_other_sources,
            pending,
        })
    }

    pub(crate) fn register(self: &Arc<Self>, key: K) -> Result<(u64, Reader<K>), OpenError>
    where
        K: Clone,
    {
        let (send, recv) = mpsc::sync_channel(16);
        let route = self.insert(key, Sink::Queued(send))?;
        Ok((
            route.id,
            Reader {
                _route: route,
                recv,
            },
        ))
    }

    pub(crate) fn register_direct(
        self: &Arc<Self>,
        key: K,
        sink: Box<dyn DirectSink>,
    ) -> Result<Route<K>, OpenError>
    where
        K: Clone,
    {
        self.insert(key, Sink::Direct(sink))
    }

    fn insert(self: &Arc<Self>, key: K, sink: Sink) -> Result<Route<K>, OpenError>
    where
        K: Clone,
    {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let entry = Arc::new(Entry { id, sink });
        let mut routes = self.routes.lock().expect("UDP routes");
        routes
            .as_mut()
            .ok_or(OpenError::Transport)?
            .entry(key.clone())
            .or_default()
            .push(entry);
        Ok(Route {
            mux: self.clone(),
            key,
            id,
        })
    }

    fn remove(&self, key: &K, id: u64) {
        let removed = {
            let mut table = self.routes.lock().expect("UDP routes");
            let Some(routes) = table.as_mut() else { return };
            let Some(sinks) = routes.get_mut(key) else { return };
            let Some(index) = sinks.iter().position(|entry| entry.id == id) else { return };
            let removed = sinks.remove(index);
            if sinks.is_empty() {
                routes.remove(key);
            }
            removed
        };
        // A reply callback may own another route that unregisters on drop.
        drop(removed);
    }

    fn candidate(&self, key: &K) -> Option<(Arc<Entry>, bool)> {
        let table = self.routes.lock().expect("UDP routes");
        let routes = table.as_ref()?;
        if let Some(entry) = routes.get(key).and_then(|sinks| sinks.last()) {
            return Some((entry.clone(), true));
        }
        let id = self.last.load(Ordering::Acquire);
        if !self.allow_other_sources || id == 0 {
            return None;
        }
        let entry = routes.values().flatten().find(|entry| entry.id == id)?;
        Some((entry.clone(), false))
    }

    pub(crate) fn mark_sent(&self, id: u64) {
        self.last.store(id, Ordering::Release);
    }

    pub(crate) fn deliver(&self, key: &K, source: Option<SocketAddr>, data: &[u8]) {
        // Both liveness and delivery can call back into a protocol. Keep one
        // entry alive across the callback without holding the registry lock.
        let entry = loop {
            let Some((entry, exact)) = self.candidate(key) else { return };
            if entry.sink.is_live() {
                break entry;
            }
            if !exact {
                return;
            }
            self.remove(key, entry.id);
        };
        match &entry.sink {
            Sink::Direct(sink) => sink.deliver(source, data),
            Sink::Queued(deliver) => {
                if let Some(datagram) = Datagram::try_new(data, source, &self.pending) {
                    let _ = deliver.try_send(datagram);
                }
            }
        }
    }

    pub(crate) fn close(&self) {
        let detached = self.routes.lock().expect("UDP routes").take();
        drop(detached);
    }

    pub(crate) fn prune_idle(&self)
    where
        K: Clone,
    {
        let direct = {
            let table = self.routes.lock().expect("UDP routes");
            let Some(routes) = table.as_ref() else { return };
            let mut direct = Vec::new();
            for (key, sinks) in routes {
                for entry in sinks {
                    if matches!(entry.sink, Sink::Direct(_)) {
                        direct.push((key.clone(), entry.clone()));
                    }
                }
            }
            direct
        };
        for (key, entry) in direct {
            if !entry.sink.is_live() {
                self.remove(&key, entry.id);
            }
        }
    }
}

pub(crate) struct Route<K: Eq + Hash> {
    mux: Arc<Mux<K>>,
    key: K,
    pub(crate) id: u64,
}

pub(crate) struct Reader<K: Eq + Hash> {
    _route: Route<K>,
    recv: mpsc::Receiver<Datagram>,
}

impl<K: Eq + Hash> Drop for Route<K> {
    fn drop(&mut self) {
        self.mux.remove(&self.key, self.id);
    }
}

impl<K: Eq + Hash + Send> PipeRead for Reader<K> {
    fn read_pipe(&mut self, buf: &mut [u8]) -> Result<ReadEvent, OpenError> {
        let datagram = self
            .recv
            .recv_timeout(IO_WAIT)
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => OpenError::Again,
                mpsc::RecvTimeoutError::Disconnected => OpenError::Transport,
            })?;
        let len = datagram.data.len();
        buf.get_mut(..len)
            .ok_or(OpenError::Transport)?
            .copy_from_slice(&datagram.data);
        Ok(datagram.source.map_or(ReadEvent::Data(len), |source| {
            ReadEvent::Datagram(len, source)
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    struct Direct {
        live: Arc<AtomicBool>,
        replies: mpsc::Sender<(Option<SocketAddr>, Vec<u8>)>,
    }

    impl DirectSink for Direct {
        fn is_live(&self) -> bool {
            self.live.load(Ordering::Relaxed)
        }

        fn deliver(&self, source: Option<SocketAddr>, payload: &[u8]) {
            self.replies.send((source, payload.to_vec())).unwrap();
        }
    }

    struct Reentrant {
        mux: std::sync::Weak<Mux<u8>>,
        own: Arc<Mutex<Option<Route<u8>>>>,
        unlocked: Arc<AtomicUsize>,
        live: bool,
    }

    impl Reentrant {
        fn check_lock(&self, bit: usize) -> bool {
            if self.mux.upgrade().unwrap().routes.try_lock().is_ok() {
                self.unlocked.fetch_or(bit, Ordering::Relaxed);
                return true;
            }
            false
        }
    }

    impl DirectSink for Reentrant {
        fn is_live(&self) -> bool {
            self.check_lock(1) && self.live
        }
        fn deliver(&self, _: Option<SocketAddr>, _: &[u8]) {
            if self.check_lock(2) {
                drop(self.own.lock().unwrap().take());
            }
        }
    }

    impl Drop for Reentrant {
        fn drop(&mut self) {
            self.check_lock(4);
        }
    }

    #[test]
    fn exact_route_can_unregister_itself_during_delivery() {
        let mux = Mux::new(true, Default::default());
        let (id, earlier) = mux.register(1).unwrap();
        mux.mark_sent(id);
        let own = Arc::new(Mutex::new(None));
        let unlocked = Arc::new(AtomicUsize::new(0));
        let sink = Reentrant {
            mux: Arc::downgrade(&mux),
            own: own.clone(),
            unlocked: unlocked.clone(),
            live: true,
        };
        *own.lock().unwrap() = Some(mux.register_direct(1, Box::new(sink)).unwrap());
        // A new exact route wins even before its first successful send.
        mux.deliver(&1, None, b"direct");
        assert_eq!(unlocked.load(Ordering::Relaxed), 1 | 2 | 4);
        assert!(own.lock().unwrap().is_none());
        assert!(earlier.recv.try_recv().is_err());
        mux.deliver(&1, None, b"next");
        assert_eq!(earlier.recv.try_recv().unwrap().data, b"next");
    }

    #[test]
    fn route_removal_pruning_and_close_release_callbacks_outside_the_lock() {
        let mux = Mux::new(false, Default::default());
        let unlocked = Arc::new(AtomicUsize::new(0));
        let register = || mux.register_direct(1, Box::new(Reentrant {
            mux: Arc::downgrade(&mux),
            own: Default::default(),
            unlocked: unlocked.clone(),
            live: false,
        }));
        drop(register().unwrap());
        assert_eq!(unlocked.swap(0, Ordering::Relaxed), 4);
        let _idle = register().unwrap();
        mux.prune_idle();
        assert_eq!(unlocked.swap(0, Ordering::Relaxed), 1 | 4);
        let _last = register().unwrap();
        let (_, reader) = mux.register(2).unwrap();
        mux.close();
        assert_eq!(unlocked.swap(0, Ordering::Relaxed), 4);
        assert!(matches!(reader.recv.try_recv(), Err(mpsc::TryRecvError::Disconnected)));
        assert!(matches!(mux.register(3), Err(OpenError::Transport)));
        assert!(matches!(register(), Err(OpenError::Transport)));
        assert_eq!(unlocked.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn expired_direct_route_leaves_alternate_replies_to_the_latest_sender() {
        let first = SocketAddr::from(([127, 0, 0, 1], 1001));
        let second = SocketAddr::from(([127, 0, 0, 1], 1002));
        let mux = Mux::new(true, Arc::new(0.into()));
        let (first_send, first_receive) = mpsc::channel();
        let (second_send, second_receive) = mpsc::channel();
        let live = Arc::new(AtomicBool::new(true));
        let _first = mux.register_direct(
            first,
            Box::new(Direct {
                live: live.clone(),
                replies: first_send,
            }),
        ).unwrap();
        let second_route = mux.register_direct(
            second,
            Box::new(Direct {
                live: Arc::new(true.into()),
                replies: second_send,
            }),
        ).unwrap();
        mux.mark_sent(second_route.id);
        mux.deliver(&first, Some(first), b"first");
        assert_eq!(
            first_receive.try_recv().unwrap(),
            (Some(first), b"first".to_vec())
        );
        live.store(false, Ordering::Relaxed);
        mux.deliver(&first, Some(first), b"alternate");
        assert_eq!(
            second_receive.try_recv().unwrap(),
            (Some(first), b"alternate".to_vec())
        );
        assert!(first_receive.try_recv().is_err());
        drop(second_route);
        mux.prune_idle();
        mux.deliver(&first, Some(first), b"discard");
        assert!(first_receive.try_recv().is_err());
    }
}
