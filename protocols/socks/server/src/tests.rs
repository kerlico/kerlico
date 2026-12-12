use super::*;
use tokio::net::{TcpStream as Client, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(2);
const CONNECT: &[u8] = &[5, 1, 0, 1, 127, 0, 0, 1, 0, 80];

fn node() -> Node {
    let (ready, flows) = dispatch::sync_channel(1, None);
    let state = Arc::new(State {
        tag: NodeTag::parse("socks").unwrap(),
        auth: 2,
        anonymous: Identity::new(UserEmail::parse("socks").unwrap()),
        udp: true,
        advertised_ip: None,
        users: RwLock::default(),
        ready,
        queued: Arc::new(AtomicUsize::new(0)),
        associations: Semaphore::new(2),
    });
    add_account(&state, UserEmail::parse("alice").unwrap(), "u", "p").unwrap();
    Node { state, flows, stop: None, task: None }
}

fn replace_user(node: &mut Node) {
    let email = UserEmail::parse("alice").unwrap();
    node.remove_user(&email).unwrap();
    add_account(&node.state, email, "u", "p").unwrap();
}

async fn read<const N: usize>(client: &mut Client) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    timeout(WAIT, client.read_exact(&mut bytes)).await??;
    Ok(bytes)
}

async fn authenticated_client(node: &Node) -> io::Result<(Client, JoinHandle<io::Result<()>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut client = Client::connect(listener.local_addr()?).await?;
    let (stream, peer) = listener.accept().await?;
    let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let task = tokio::spawn(serve(stream, peer, node.state.clone(), permit));
    client.write_all(&[5, 1, 2, 1, 1, b'u', 1, b'p']).await?;
    assert_eq!(read::<4>(&mut client).await?, [5, 2, 1, 0]);
    Ok((client, task))
}

#[tokio::test]
async fn revoked_credentials_cannot_submit_or_release_queued_connects() -> io::Result<()> {
    let mut node = node();
    let (mut queued, task) = authenticated_client(&node).await?;
    queued.write_all(CONNECT).await?;
    timeout(WAIT, task).await?.unwrap()?;
    let (mut delayed, task) = authenticated_client(&node).await?;
    replace_user(&mut node);
    assert!(matches!(node.accept(), Err(OpenError::Again)));
    assert_eq!(read::<10>(&mut queued).await?[..2], [5, 2]);
    delayed.write_all(CONNECT).await?;
    timeout(WAIT, task).await?.unwrap()?;
    assert_eq!(read::<10>(&mut delayed).await?[..2], [5, 2]);
    assert!(matches!(node.accept(), Err(OpenError::Again)));

    let (mut fresh, task) = authenticated_client(&node).await?;
    fresh.write_all(CONNECT).await?;
    timeout(WAIT, task).await?.unwrap()?;
    node.accept().unwrap().report_connect(Ok(())).unwrap();
    assert_eq!(read::<10>(&mut fresh).await?[..2], [5, 0]);
    Ok(())
}

#[tokio::test]
async fn full_dispatch_queue_reports_proxy_failure_without_claiming_a_dial() -> io::Result<()> {
    let mut node = node();
    let (mut first, task) = authenticated_client(&node).await?;
    first.write_all(CONNECT).await?;
    timeout(WAIT, task).await?.unwrap()?;
    let (mut second, task) = authenticated_client(&node).await?;
    second.write_all(CONNECT).await?;
    timeout(WAIT, task).await?.unwrap()?;
    assert_eq!(read::<10>(&mut second).await?[..2], [5, 1]);
    node.accept().unwrap().report_connect(Err(OpenError::Transport)).unwrap();
    assert_eq!(read::<10>(&mut first).await?[..2], [5, 5]);
    Ok(())
}

#[test]
fn failed_connect_reply_stays_failed() -> io::Result<()> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let _client = TcpStream::connect(listener.local_addr()?)?;
    let (socket, peer) = listener.accept()?;
    socket.shutdown(Shutdown::Write)?;
    let flow = TcpFlow { socket, peer, reported: OnceLock::new() };
    assert_eq!(flow.report_connect(Ok(())), Err(PlaneFault::Closed));
    assert_eq!(flow.report_connect(Ok(())), Err(PlaneFault::Closed));
    Ok(())
}

#[tokio::test]
async fn accepted_tcp_preserves_early_bytes_one_bound_reply_and_half_close() -> io::Result<()> {
    let mut node = node();
    let (mut client, task) = authenticated_client(&node).await?;
    client.write_all(&[CONNECT, b"early"].concat()).await?;
    client.shutdown().await?;
    timeout(WAIT, task).await?.unwrap()?;
    let flow = node.accept().unwrap().stream();
    replace_user(&mut node);
    let bound = "127.0.0.1:2345".parse().unwrap();
    flow.report_connect_bound(Ok(()), Some(ConnectBound::Socket(bound))).unwrap();
    flow.report_connect(Err(OpenError::Transport)).unwrap();
    assert_eq!(&read::<10>(&mut client).await?[..], reply(0, bound));
    let mut bytes = [0; 5];
    let mut n = 0;
    while n < bytes.len() {
        let got = flow.read_from_user(&mut bytes[n..]).unwrap();
        assert_ne!(got, 0);
        n += got;
    }
    assert_eq!(&bytes, b"early");
    assert_eq!(flow.read_from_user(&mut bytes), Ok(0));
    assert_eq!(flow.write_to_user(b"ok"), Ok(2));
    assert_eq!(flow.finish_to_user(), Ok(true));
    let mut response = Vec::new();
    timeout(WAIT, client.read_to_end(&mut response)).await??;
    assert_eq!(response, b"ok");
    Ok(())
}

async fn associate(node: &Node) -> io::Result<(Client, JoinHandle<io::Result<()>>, UdpSocket)> {
    let (mut control, task) = authenticated_client(node).await?;
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let wire = read::<10>(&mut control).await?;
    assert_eq!(wire[..4], [5, 0, 0, 1]);
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    udp.connect(("127.0.0.1", u16::from_be_bytes([wire[8], wire[9]]))).await?;
    Ok((control, task, udp))
}

async fn wait_for_packet(node: &Node) -> io::Result<()> {
    timeout(WAIT, async {
        while node.state.queued.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
    }).await?;
    Ok(())
}

#[tokio::test]
async fn revoked_udp_control_keeps_only_previously_accepted_targets() -> io::Result<()> {
    let mut node = node();
    let (mut control, task, udp) = associate(&node).await?;
    let mut packet = [0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 1];
    udp.send(&packet).await?;
    wait_for_packet(&node).await?;
    let flow = node.accept().unwrap().stream();
    let mut buf = [0];
    assert_eq!(flow.read_from_user(&mut buf), Ok(1));
    assert_eq!(buf, [1]);
    packet[9] = 54;
    udp.send(&packet).await?;
    wait_for_packet(&node).await?;
    replace_user(&mut node);
    assert!(matches!(node.accept(), Err(OpenError::Again)));
    // Retry the rejected target, request another, then use the accepted one.
    for port in [54, 55, 53] {
        packet[9] = port;
        packet[10] = port;
        udp.send(&packet).await?;
    }
    wait_for_packet(&node).await?;
    assert!(matches!(node.accept(), Err(OpenError::Again)));
    assert_eq!(flow.read_from_user(&mut buf), Ok(1));
    assert_eq!(buf, [53]);
    control.shutdown().await?;
    timeout(WAIT, task).await?.unwrap()?;
    Ok(())
}

#[tokio::test]
async fn control_close_discards_a_sniffed_empty_datagram() -> io::Result<()> {
    let mut node = node();
    let (mut control, task, udp) = associate(&node).await?;
    udp.send(&[0, 0, 0, 1, 127, 0, 0, 1, 0, 53]).await?;
    wait_for_packet(&node).await?;
    let mut handoff = node.accept().unwrap();
    assert_eq!(handoff.read_into_prefix(&mut [0]), Ok(0));
    control.shutdown().await?;
    timeout(WAIT, task).await?.unwrap()?;
    assert_eq!(
        handoff.stream().read_from_user_to(&mut [0], &mut |_| panic!("sent after control close")),
        Err(PlaneFault::Closed)
    );
    Ok(())
}

#[tokio::test]
async fn udp_control_close_releases_port_and_invalidates_pending_packets() -> io::Result<()> {
    let mut node = node();
    let (mut control, task, udp) = associate(&node).await?;
    let relay = udp.peer_addr()?;
    let other = UdpSocket::bind("127.0.0.1:0").await?;
    other.send_to(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 53], relay).await?;
    other.send_to(&[0, 0, 0, 3, 1, 0, 0, 53], relay).await?;
    udp.send(&[0, 0, 0, 1, 127, 0, 0, 1, 0, 53]).await?;
    wait_for_packet(&node).await?;
    let handoff = node.accept().unwrap();
    assert_eq!(handoff.peer(), Some(udp.local_addr()?));
    assert_eq!(handoff.destination().host(), "127.0.0.1");
    let flow = handoff.stream();
    assert_eq!(flow.read_from_user(&mut [0]), Ok(0));
    udp.send(&[0, 0, 0, 1, 127, 0, 0, 1, 0, 54]).await?;
    wait_for_packet(&node).await?;
    control.shutdown().await?;
    timeout(WAIT, task).await?.unwrap()?;
    let _rebound = std::net::UdpSocket::bind(relay)?;
    assert!(matches!(node.accept(), Err(OpenError::Again)));
    assert_eq!(node.state.queued.load(Ordering::Acquire), 0);
    assert_eq!(flow.write_to_user(b"late"), Err(PlaneFault::Closed));
    Ok(())
}
