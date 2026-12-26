//! `lb_policy smart` against copies of an app that are slow, broken or busy, and against the
//! other policies. The copies have a few workers each and a queue, as real ones do.

mod common;
use common::free_port;

use nginr::server::Server;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// An app with `workers`, each `ms` on a request.
struct Copy {
    port: u16,
    ms: AtomicU64,
    status: AtomicU64,
    got: AtomicU64,
}

impl Copy {
    async fn new(ms: u64, status: u64, workers: usize) -> Arc<Copy> {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let me = Arc::new(Copy {
            port: l.local_addr().unwrap().port(),
            ms: ms.into(),
            status: status.into(),
            got: 0.into(),
        });
        let (it, free) = (me.clone(), Arc::new(tokio::sync::Semaphore::new(workers)));
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let (it, free) = (it.clone(), free.clone());
                tokio::spawn(async move {
                    let mut had = Vec::new();
                    while let Ok(1..) = s.read_buf(&mut had).await {
                        if !had.ends_with(b"\r\n\r\n") {
                            continue;
                        }
                        had.clear();
                        it.got.fetch_add(1, Relaxed);
                        let _one = free.acquire().await.unwrap();
                        tokio::time::sleep(Duration::from_millis(it.ms.load(Relaxed))).await;
                        let st = it.status.load(Relaxed);
                        let r = format!("HTTP/1.1 {st} X\r\nContent-Length: 2\r\n\r\nok");
                        if s.write_all(r.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        me
    }

    fn got(&self) -> u64 {
        self.got.swap(0, Relaxed)
    }
}

/// What visitors got: how long half, 99 in a hundred took, and the share of failures.
#[derive(Debug)]
struct Got {
    half: u128,
    p99: u128,
    bad: f64,
}

/// `rate` requests a second, whether the ones before are answered or not. They wait 3 seconds.
async fn visitors(port: u16, rate: u32, long: Duration) -> Got {
    let web = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3));
    let web = web.build().unwrap();
    let mut tick = tokio::time::interval(Duration::from_secs(1) / rate);
    let (end, mut all) = (Instant::now() + long, tokio::task::JoinSet::new());
    while Instant::now() < end {
        tick.tick().await;
        let r = web.get(format!("http://127.0.0.1:{port}/"));
        all.spawn(async move {
            let t = Instant::now();
            let ok = r.send().await.is_ok_and(|r| r.status() == 200);
            (ok, t.elapsed().as_millis())
        });
    }
    let all = all.join_all().await;
    let mut ms: Vec<u128> = all.iter().map(|a| a.1).collect();
    ms.sort_unstable();
    Got {
        half: ms[ms.len() / 2],
        p99: ms[ms.len() * 99 / 100],
        bad: all.iter().filter(|a| !a.0).count() as f64 / all.len() as f64,
    }
}

/// Ends with the test.
struct Up(Arc<Server>);

impl Drop for Up {
    fn drop(&mut self) {
        self.0.trigger_shutdown();
    }
}

async fn start(src: &str) -> Up {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap().keep();
    let src = format!("{{\n\tadmin off\n\tstorage {}\n}}\n{src}", dir.display());
    let s = Server::new(nginr::config::build::load_str(&src, "test").unwrap(), None);
    s.start().await.unwrap();
    Up(s)
}

async fn serve(copies: &[Arc<Copy>], policy: &str) -> (u16, Up) {
    let port = free_port();
    let to: String = copies
        .iter()
        .map(|c| format!(" 127.0.0.1:{}", c.port))
        .collect();
    let s = start(&format!(
        ":{port} {{\n\treverse_proxy{to} {{\n\t\tlb_policy {policy}\n\t}}\n}}\n"
    ))
    .await;
    (port, s)
}

/// The slow copy gets less, the broken one nearly nothing, and both are asked again.
#[tokio::test(flavor = "multi_thread")]
async fn who_answers_soonest() {
    let ok = (20, 200, 8);
    let copies = [ok, ok, (150, 200, 8), (0, 500, 8)];
    let mut all = Vec::new();
    for (ms, status, workers) in copies {
        all.push(Copy::new(ms, status, workers).await);
    }
    // both ways through the proxy
    let to: String = all
        .iter()
        .map(|c| format!(" 127.0.0.1:{}", c.port))
        .collect();
    let (fast, full) = (free_port(), free_port());
    let smart = format!("\treverse_proxy{to} {{\n\t\tlb_policy smart\n\t}}\n}}\n");
    let src =
        format!(":{fast} {{\n{smart}:{full} {{\n\theader X-Uri {{http.request.uri}}\n{smart}");
    let _s = start(&src).await;
    for port in [fast, full] {
        let g = visitors(port, 200, Duration::from_secs(3)).await;
        let got: Vec<u64> = all.iter().map(|c| c.got()).collect();
        assert!(got[0] > 4 * got[2] && got[1] > 4 * got[2], "{got:?}");
        assert!(g.bad < 0.08, "{g:?} {got:?}");
    }
    // well again: it is noticed though nobody was sent there
    all[3].status.store(200, Relaxed);
    all[3].ms.store(20, Relaxed);
    let end = Instant::now() + Duration::from_secs(30);
    while all[3].got() < 20 {
        assert!(Instant::now() < end, "never asked again");
        visitors(fast, 200, Duration::from_secs(1)).await;
    }
}

/// An app on a machine that is busy with something else.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_machine_says_so() {
    let secret = "s".repeat(40);
    let (agent, wrong) = (free_port(), free_port());
    // the other machine is one that nobody answers for
    let mut run = nginr_agent(agent, &secret);
    let (a, b) = (Copy::new(5, 200, 8).await, Copy::new(5, 200, 8).await);
    let to = format!("127.0.0.1:{} 127.0.0.1:{}", a.port, b.port);
    let site = |port: u16, agent: u16| {
        format!(
            ":{port} {{\n\treverse_proxy {to} {{\n\t\tlb_policy smart {{\n\t\t\tagent {secret} {agent}\n\t\t}}\n\t}}\n}}\n"
        )
    };
    let (one, two) = (free_port(), free_port());
    let s = start(&(site(one, agent) + &site(two, wrong))).await;
    let cpu = || s.0.current.load().ups[0].learned.load();
    let end = Instant::now() + Duration::from_secs(10);
    while cpu().is_none() {
        assert!(Instant::now() < end, "no report");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // without an answer the app is used all the same
    for port in [one, two] {
        assert_eq!(
            visitors(port, 50, Duration::from_millis(500)).await.bad,
            0.0
        );
    }
    // silent to who has no key
    let u = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    u.connect(("127.0.0.1", agent)).await.unwrap();
    for n in [0, 1, 12, 28, 44, 100, 1000] {
        u.send(&vec![7; n]).await.unwrap();
    }
    let any = tokio::time::timeout(Duration::from_millis(500), u.recv(&mut [0; 100])).await;
    assert!(any.is_err());
    run.kill().unwrap();
    run.wait().unwrap();
    // an old report counts for nothing
    let end = Instant::now() + Duration::from_secs(10);
    while cpu().is_some() {
        assert!(Instant::now() < end, "still there");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn nginr_agent(port: u16, secret: &str) -> std::process::Child {
    use common::Start;
    let mut c = common::nginr();
    c.args(["agent", "--listen", &format!("127.0.0.1:{port}")]);
    c.env("NGINR_AGENT_KEY", secret).start()
}

#[test]
fn what_an_agent_needs() {
    nginr::init_crypto();
    let load = |of: &str| {
        let src = format!(
            "{{\n\tadmin off\n}}\nhttp://a.test {{\n\treverse_proxy a:1 b:1 {{\n\t\tlb_policy {of}\n\t}}\n}}\ntcp/:9 {{\n\tproxy a:1 b:1 {{\n\t\tlb_policy {of}\n\t}}\n}}\n"
        );
        nginr::config::build::load_str(&src, "test").map(|_| ())
    };
    let key = "k".repeat(32);
    for good in [
        "smart",
        &format!("smart {{\nagent {key}\n}}"),
        &format!("smart {{\nagent {key} 9000\n}}"),
    ] {
        load(good).unwrap();
    }
    // both ways to name a variable, with one that is there and too short to be a key
    for way in ["{env.CARGO_PKG_NAME}", "{$CARGO_PKG_NAME}"] {
        let e = load(&format!("smart {{\nagent {way}\n}}")).unwrap_err();
        assert!(e.contains("32 letters"), "{e}");
    }
    assert!(
        load("smart {\nagent {env.NOT_THERE}\n}")
            .unwrap_err()
            .contains("NOT_THERE")
    );
    for bad in [
        "smart {\nagent short\n}",
        "smart {\nagent\n}",
        "smart {\ncolor red\n}",
        "round_robin {\nagent x\n}",
        &format!("smart {{\nagent {key} x\n}}"),
    ] {
        assert!(load(bad).is_err(), "{bad}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a comparison to read"]
async fn compare() {
    let long = Duration::from_secs(4);
    // name, milliseconds, status and workers of each copy, requests a second
    type Case = (&'static str, &'static [(u64, u64, usize)], u32);
    const OK: (u64, u64, usize) = (20, 200, 4);
    let cases: [Case; 7] = [
        ("all the same", &[OK; 4], 500),
        ("one 5 times slower", &[OK, OK, OK, (100, 200, 4)], 400),
        ("one half as big", &[OK, OK, OK, (20, 200, 2)], 450),
        ("one fails at once", &[OK, OK, OK, (0, 500, 4)], 400),
        ("one hangs", &[OK, OK, OK, (2500, 200, 4)], 300),
        (
            "two of four slow",
            &[OK, OK, (100, 200, 4), (100, 200, 4)],
            300,
        ),
        ("two, one slower", &[OK, (60, 200, 4)], 180),
    ];
    for (name, copies, rate) in cases {
        let one = async |policy| {
            let mut all = Vec::new();
            for (ms, status, workers) in copies {
                all.push(Copy::new(*ms, *status, *workers).await);
            }
            let (port, _s) = serve(&all, policy).await;
            let g = visitors(port, rate, long).await;
            let got: Vec<u64> = all.iter().map(|c| c.got()).collect();
            let (half, p99, bad) = (g.half, g.p99, g.bad * 100.0);
            format!("  {policy:12} half {half:5} ms  p99 {p99:5} ms  failed {bad:5.1}%  {got:?}")
        };
        let (a, b, c, d) = tokio::join!(
            one("round_robin"),
            one("least_conn"),
            one("p2c"),
            one("smart")
        );
        println!("{name}\n{a}\n{b}\n{c}\n{d}");
    }
}

/// Upstreams that a reload took away are not shown as down.
#[tokio::test(flavor = "multi_thread")]
async fn gone_is_gone() {
    let (a, b) = (Copy::new(1, 200, 1).await, Copy::new(1, 200, 1).await);
    let port = free_port();
    let site = |c: &Copy| {
        format!(
            "{{\n\tadmin off\n}}\n:{port} {{\n\treverse_proxy 127.0.0.1:{}\n}}\n",
            c.port
        )
    };
    let s = start(&format!(
        ":{port} {{\n\treverse_proxy 127.0.0.1:{}\n}}\n",
        a.port
    ))
    .await;
    let shown = |c: &Copy| {
        let all = nginr::proxy::upstream::status_all();
        all.iter()
            .any(|u| u.address.ends_with(&format!(":{}", c.port)))
    };
    visitors(port, 50, Duration::from_millis(200)).await;
    assert!(shown(&a) && !shown(&b));
    s.0.load(&site(&b), "test").await.unwrap();
    assert!(!shown(&a) && shown(&b));
}
