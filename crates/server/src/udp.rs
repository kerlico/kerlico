use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use kerlico_outbound::Exit;
use kerlico_shared::{Destination, NodeTag, Transport, UserEmail};

const IDLE: Duration = Duration::from_secs(300);

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct Key {
    node: NodeTag,
    user: UserEmail,
    source: SocketAddr,
    host: String,
    port: u16,
}

pub fn key_from(
    node: &NodeTag,
    user: &UserEmail,
    source: Option<SocketAddr>,
    destination: &Destination,
) -> Option<Key> {
    if destination.transport() != Transport::Udp {
        return None;
    }
    Some(Key {
        node: node.clone(),
        user: user.clone(),
        source: source?,
        host: destination.host().to_ascii_lowercase(),
        port: destination.port(),
    })
}

#[derive(Clone, Default)]
pub struct Table {
    inner: Arc<Mutex<State>>,
    registration: u64,
}

#[derive(Default)]
struct State {
    slots: BTreeMap<(u64, Key), Slot>,
    last_registration: u64,
    last_sweep: Option<Instant>,
}

struct Slot {
    choice: Arc<OnceLock<Result<Exit, ()>>>,
    seen: Instant,
}

pub struct Session<'a> {
    table: &'a Table,
    key: (u64, Key),
    choice: Arc<OnceLock<Result<Exit, ()>>>,
}

impl Table {
    pub fn new() -> Self {
        Self::default()
    }

    // Keep one idle sweep for all registrations. The original handle (zero)
    // remains available to inbounds that don't register accounts.
    pub fn for_new_registration(&self) -> Self {
        let mut state = self.inner.lock().expect("udp");
        state.last_registration += 1;
        Self {
            inner: self.inner.clone(),
            registration: state.last_registration,
        }
    }

    pub fn session(&self, key: Key, now: Instant) -> Session<'_> {
        let key = (self.registration, key);
        let mut state = self.inner.lock().expect("udp");
        // Check this key on every access, but avoid scanning all sessions per packet.
        if state
            .last_sweep
            .is_none_or(|last| now.saturating_duration_since(last) >= Duration::from_secs(1))
        {
            state
                .slots
                .retain(|_, slot| now.saturating_duration_since(slot.seen) < IDLE);
            state.last_sweep = Some(now);
        }
        let choice = match state.slots.get_mut(&key) {
            Some(slot) if now.saturating_duration_since(slot.seen) < IDLE => {
                slot.seen = slot.seen.max(now);
                slot.choice.clone()
            }
            _ => {
                let choice = Arc::new(OnceLock::new());
                state.slots.insert(
                    key.clone(),
                    Slot {
                        choice: choice.clone(),
                        seen: now,
                    },
                );
                choice
            }
        };
        Session {
            table: self,
            key,
            choice,
        }
    }
}

impl Session<'_> {
    pub fn end(&self) {
        let mut state = self.table.inner.lock().expect("udp");
        // A failed dial can finish after the same key has been reused.
        if state
            .slots
            .get(&self.key)
            .is_some_and(|s| Arc::ptr_eq(&s.choice, &self.choice))
        {
            state.slots.remove(&self.key);
        }
    }
}

pub fn adopt(
    session: Option<&Session<'_>>,
    choose: impl FnOnce() -> Result<Exit, ()>,
) -> Result<Exit, ()> {
    // DNS and rule matching can block. Only packets for this session wait.
    match session {
        Some(session) => *session.choice.get_or_init(choose),
        None => choose(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn select(table: &Table, key: &Key, now: Instant, exit: Exit) -> Exit {
        let session = table.session(key.clone(), now);
        adopt(Some(&session), || Ok(exit)).unwrap()
    }

    fn key(port: u16) -> Key {
        Key {
            node: NodeTag::parse("first-node").unwrap(),
            user: UserEmail::parse("first-user").unwrap(),
            source: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 8), 40000)),
            host: "1.1.1.1".to_string(),
            port,
        }
    }

    #[test]
    fn concurrent_packets_share_the_first_in_flight_choice() {
        let table = Table::new();
        let saved = key(53);
        let start = Instant::now();
        let (entered, waiting) = std::sync::mpsc::channel();
        let (release, resume) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                let session = table.session(saved.clone(), start);
                adopt(Some(&session), move || {
                    entered.send(()).unwrap();
                    resume.recv_timeout(Duration::from_secs(5)).unwrap();
                    Ok(Exit::NativeV4)
                })
            });
            waiting.recv_timeout(Duration::from_secs(5)).unwrap();
            let second = table.session(saved.clone(), start);
            // An unrelated destination can finish while the first lookup is pending.
            assert_eq!(
                select(&table, &key(54), start, Exit::Landing),
                Exit::Landing
            );
            release.send(()).unwrap();
            assert_eq!(
                adopt(Some(&second), || Ok(Exit::WarpV4)),
                Ok(Exit::NativeV4)
            );
            assert_eq!(first.join().unwrap(), Ok(Exit::NativeV4));
        });
    }

    #[test]
    fn older_packet_cannot_move_the_idle_deadline_backwards() {
        let table = Table::new();
        let saved = key(53);
        let start = Instant::now();
        let later = start + Duration::from_secs(5);
        select(&table, &saved, later, Exit::NativeV4);
        select(&table, &saved, start, Exit::WarpV4);
        assert_eq!(
            select(&table, &saved, start + IDLE, Exit::WarpV4),
            Exit::NativeV4
        );
    }

    #[test]
    fn later_packet_keeps_the_first_exit_until_idle() {
        let table = Table::new();
        let saved = key(53);
        let start = Instant::now();
        let later = start + Duration::from_secs(200);
        let stale = table.session(saved.clone(), start);
        assert_eq!(
            adopt(Some(&stale), || Ok(Exit::NativeV4)),
            Ok(Exit::NativeV4)
        );
        assert_eq!(select(&table, &saved, later, Exit::WarpV4), Exit::NativeV4);

        // An unrelated sweep just before expiry must not extend this key's lifetime.
        let before = later + IDLE - Duration::from_millis(1);
        select(&table, &key(54), before, Exit::Landing);
        let current = table.session(saved.clone(), later + IDLE);
        assert_eq!(adopt(Some(&current), || Ok(Exit::WarpV4)), Ok(Exit::WarpV4));
        stale.end();
        assert_eq!(
            select(&table, &saved, later + IDLE, Exit::NativeV6),
            Exit::WarpV4
        );
        current.end();
        assert_eq!(
            select(&table, &saved, later + IDLE, Exit::NativeV6),
            Exit::NativeV6
        );
    }

    #[test]
    fn the_same_udp_source_cannot_borrow_another_nodes_or_users_exit() {
        let table = Table::new();
        let source = Some("127.0.0.1:40000".parse().unwrap());
        let destination = Destination::new("example.test", 9000, Transport::Udp).unwrap();
        let first_node = NodeTag::parse("first-node").unwrap();
        let second_node = NodeTag::parse("second-node").unwrap();
        let first_user = UserEmail::parse("first-user").unwrap();
        let second_user = UserEmail::parse("second-user").unwrap();
        let first = key_from(&first_node, &first_user, source, &destination).unwrap();
        let other_node = key_from(&second_node, &first_user, source, &destination).unwrap();
        let other_user = key_from(&first_node, &second_user, source, &destination).unwrap();
        let now = Instant::now();
        assert_eq!(select(&table, &first, now, Exit::NativeV4), Exit::NativeV4);
        assert_eq!(
            select(&table, &other_node, now, Exit::Landing),
            Exit::Landing
        );
        assert_eq!(select(&table, &other_user, now, Exit::WarpV6), Exit::WarpV6);
    }
}
