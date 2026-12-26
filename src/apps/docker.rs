//! Containers of Docker and Podman, and services of Docker Swarm.
//!
//! ```text
//! {
//!     docker
//! }
//! ```
//!
//! ```text
//! labels:
//!   nginr: app.example.com
//!   nginr.port: 3000
//! ```
//!
//! Only what has an `nginr` label is looked at. On a manager of Swarm that is also a service
//! with it below `deploy`, wherever its tasks run.

use super::api::{Api, At};
use super::labels::{self, App};
use super::{By, take};
use crate::config::parser::Node;
use crate::server::Server;
use http::Method;
use http_body_util::BodyExt;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq)]
pub struct Cfg {
    at: At,
    network: Option<String>,
}

impl Cfg {
    /// `docker [unix:///var/run/docker.sock | tcp://socket-proxy:2375] { network web }`
    pub fn build(n: &Node) -> Result<Cfg, String> {
        let at = match n.args.as_slice() {
            [] => At::Unix("/var/run/docker.sock".into()),
            [a] => {
                let tcp = ["tcp://", "http://"].iter().find_map(|p| a.strip_prefix(p));
                match (tcp, a.strip_prefix("unix://")) {
                    (Some(t), _) => At::Url(format!("http://{}", t.trim_end_matches('/'))),
                    (_, Some(p)) => At::Unix(p.to_string()),
                    _ if a.starts_with('/') => At::Unix(a.clone()),
                    _ => {
                        return Err(format!(
                            "{}: docker takes unix:///path or tcp://host:port, not '{a}'",
                            n.loc()
                        ));
                    }
                }
            }
            _ => return Err(format!("{}: docker takes one address", n.loc())),
        };
        let mut network = None;
        for c in n.children() {
            match (c.name.as_str(), c.args.as_slice()) {
                ("network", [v]) => network = Some(v.clone()),
                _ => return Err(format!("{}: unknown docker option '{}'", c.loc(), c.name)),
            }
        }
        Ok(Cfg { at, network })
    }

    fn api(&self) -> Api {
        Api {
            at: self.at.clone(),
            token: None,
            ca: None,
            limit: Duration::from_secs(20),
        }
    }
}

pub(super) async fn follow(server: Arc<Server>, cfg: Cfg) {
    let (mut down, mut told) = (false, Vec::new());
    loop {
        if let Err(e) = watch(&server, &cfg, &mut down, &mut told).await
            && !std::mem::replace(&mut down, true)
        {
            let hint = match e.contains("denied") {
                true => ". nginr needs read access to the Docker socket, see the docs",
                false => "",
            };
            tracing::error!("docker: {e}{hint}. Trying again");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// List everything, then again after every event. Ends when the connection does.
async fn watch(
    server: &Arc<Server>,
    cfg: &Cfg,
    down: &mut bool,
    told: &mut Vec<String>,
) -> Result<(), String> {
    // first the events, so that nothing between the two is missed
    let filter = "%7B%22type%22%3A%5B%22container%22%2C%22service%22%5D%2C%22event%22%3A%5B%22start%22%2C%22die%22%2C%22pause%22%2C%22unpause%22%2C%22health_status%22%2C%22update%22%2C%22remove%22%5D%7D";
    let events = format!("/events?filters={filter}");
    let mut events = cfg
        .api()
        .call(Method::GET, &events, None)
        .await?
        .into_body();
    let mut swarm = refresh(server, cfg, told).await?;
    if std::mem::take(down) {
        tracing::info!("docker: connected again");
    }
    loop {
        // Swarm tells nobody that a task on another machine is ready
        let wait = Duration::from_secs(if swarm { 2 } else { 60 });
        match tokio::time::timeout(wait, events.frame()).await {
            Ok(None) => return Ok(()),
            Ok(Some(Err(e))) => return Err(e.to_string()),
            Ok(Some(Ok(_))) => {
                // `compose up` starts many at once
                let quiet = Duration::from_millis(400);
                for _ in 0..10 {
                    match tokio::time::timeout(quiet, events.frame()).await {
                        Ok(Some(Ok(_))) => {}
                        _ => break,
                    }
                }
            }
            Err(_) => {} // look again now and then
        }
        swarm = refresh(server, cfg, told).await?;
    }
}

/// Look at everything and apply what changed. True on a manager of Swarm.
async fn refresh(server: &Arc<Server>, cfg: &Cfg, told: &mut Vec<String>) -> Result<bool, String> {
    let api = cfg.api();
    // the start of our own id, when nginr runs in a container
    let me = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
    let me = me.trim();
    let is_me = |id: &Value| me.len() >= 12 && id.as_str().is_some_and(|i| i.starts_with(me));

    let all = api.get("/containers/json").await?;
    let own = items(&all).find(|c| is_me(&c["Id"]));
    let mut ours: Vec<String> = own.iter().flat_map(|c| networks(c)).map(|n| n.0).collect();
    let mut read: Vec<Result<App, String>> =
        items(&all).flat_map(|v| container(v, cfg, &ours)).collect();

    let info = api.get("/info").await.unwrap_or_default();
    let swarm = info["Swarm"]["ControlAvailable"] == true;
    if swarm {
        // `tasks` first: a service that is gone by then has none
        let tasks = api.get("/tasks").await?;
        let services = api.get("/services").await?;
        let me = items(&tasks).find(|t| is_me(&t["Status"]["ContainerStatus"]["ContainerID"]));
        ours.extend(me.iter().flat_map(|t| attached(t)).map(|n| n.0));
        let inside = me.is_some() || own.is_some();
        read.extend(items(&services).flat_map(|s| service(s, &tasks, cfg, &ours, inside)));
    }

    let (mut apps, mut errors) = (Vec::new(), Vec::new());
    for r in read {
        match r {
            Ok(a) => apps.push(a),
            Err(e) => errors.push(e),
        }
    }
    apps.sort_by(|a, b| a.name.cmp(&b.name));
    let g = server.current.load_full();
    let dir = g.global.storage.join("apps");
    let mut news = labels::found(&apps, &dir, g.global.https_port);
    news.errors.extend(errors);
    if info["Swarm"]["LocalNodeState"] == "active" && !swarm {
        let e = "this machine is a worker of Swarm, and only managers know the services";
        news.notes.push(e.into());
    }
    take(server, By::Docker, news, told).await;
    Ok(swarm)
}

fn items(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn texts(v: &Value) -> impl Iterator<Item = (&str, &str)> {
    let all = v.as_object().into_iter().flatten();
    all.filter_map(|(k, v)| Some((k.as_str(), v.as_str()?)))
}

/// Name and address.
type Net = (String, String);

/// The networks of a container.
fn networks(v: &Value) -> Vec<Net> {
    let all = v["NetworkSettings"]["Networks"].as_object();
    let all = all.into_iter().flatten();
    all.map(|(k, n)| (k.clone(), n["IPAddress"].as_str().unwrap_or("").into()))
        .collect()
}

/// Those of a task.
fn attached(v: &Value) -> Vec<Net> {
    let all = items(&v["NetworksAttachments"]).filter_map(|a| {
        let s = &a["Network"]["Spec"];
        // the one that published ports come in by
        if s["Ingress"] == true {
            return None;
        }
        let ip = a["Addresses"][0].as_str().unwrap_or("");
        let ip = ip.split('/').next().unwrap_or("");
        Some((s["Name"].as_str()?.to_string(), ip.to_string()))
    });
    all.collect()
}

/// The address in the network that is wanted, or in one that nginr is in too.
fn pick(nets: &[Net], want: Option<&str>, ours: &[String]) -> Result<String, String> {
    let found = match want {
        Some(w) => {
            // compose and stacks put their name in front
            let end = format!("_{w}");
            let exact = nets.iter().find(|n| n.0 == w);
            let n = exact.or_else(|| nets.iter().find(|n| n.0.ends_with(&end)));
            n.ok_or_else(|| format!("it is not in the network '{w}'"))?
        }
        None if nets.iter().any(|n| n.0 == "host") => return Ok("127.0.0.1".into()),
        None => {
            let mut some = nets.iter().filter(|n| !n.1.is_empty());
            let shared = some.clone().find(|n| ours.contains(&n.0));
            let n = shared.or_else(|| some.next());
            n.ok_or("it has no address")?
        }
    };
    match found.1.parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_ipv6() => Ok(format!("[{ip}]")),
        Ok(ip) => Ok(ip.to_string()),
        Err(_) => Err("it has no address".into()),
    }
}

fn container(v: &Value, cfg: &Cfg, ours: &[String]) -> Vec<Result<App, String>> {
    // one that is not ready would answer with errors, and a paused one takes connections
    // without ever answering
    let state = v["Status"].as_str().unwrap_or("");
    let not = ["(unhealthy)", "(health: starting)", "(Paused)"];
    if not.iter().any(|n| state.contains(n)) {
        return Vec::new();
    }
    let name = v["Names"][0].as_str().unwrap_or("?");
    let name = name.trim_start_matches('/');
    let all = App::read(name, texts(&v["Labels"])).into_iter();
    all.map(|mut a| {
        let known = items(&v["Ports"]).filter(|p| p["Type"] == "tcp");
        let known = known.filter_map(|p| p["PrivatePort"].as_u64()?.try_into().ok());
        let port = a.port(known);
        let want = a.get("network").or(cfg.network.as_deref());
        let ip = pick(&networks(v), want, ours);
        let at = port.and_then(|p| Ok(format!("{}:{p}", ip?)));
        a.ups = vec![at.map_err(|e| format!("{name} is not served: {e}"))?];
        Ok(a)
    })
    .collect()
}

/// A service of Swarm, with its tasks that run. `inside` is whether nginr runs in a container.
fn service(
    v: &Value,
    tasks: &Value,
    cfg: &Cfg,
    ours: &[String],
    inside: bool,
) -> Vec<Result<App, String>> {
    let name = v["Spec"]["Name"].as_str().unwrap_or("?");
    let all = App::read(name, texts(&v["Spec"]["Labels"])).into_iter();
    all.map(|mut a| {
        let open = || items(&v["Endpoint"]["Ports"]).filter(|p| p["Protocol"] == "tcp");
        let number = |p: &Value, k: &str| -> Option<u16> { p[k].as_u64()?.try_into().ok() };
        let bad = |e: String| format!("{name} is not served: {e}");
        let port = a.port(open().filter_map(|p| number(p, "TargetPort")));
        let port = port.map_err(bad)?;
        if !inside {
            // from here only published ports can be reached
            let p = open().find(|p| number(p, "TargetPort") == Some(port));
            let p = p.and_then(|p| number(p, "PublishedPort")).ok_or_else(|| {
                bad("run nginr as a service in the same network, or publish its port".into())
            })?;
            a.ups = vec![format!("127.0.0.1:{p}")];
            return Ok(a);
        }
        let run = items(tasks).filter(|t| {
            // one that is to stop still runs for a moment, and one with a health check counts
            // as running only when that is good
            t["ServiceID"] == v["ID"]
                && t["DesiredState"] == "running"
                && t["Status"]["State"] == "running"
        });
        let want = a.get("network").or(cfg.network.as_deref());
        let ips = run.map(|t| pick(&attached(t), want, ours));
        let ips = ips.collect::<Result<Vec<_>, _>>().map_err(bad)?;
        a.ups = ips.iter().map(|ip| format!("{ip}:{port}")).collect();
        Ok(a)
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg() -> Cfg {
        Cfg {
            at: At::Unix(String::new()),
            network: None,
        }
    }

    fn read(labels: Value) -> Result<String, String> {
        let v = json!({"Names": ["/app"], "Labels": labels, "Status": "Up 3 seconds",
            "Ports": [{"PrivatePort": 9000, "Type": "tcp"}, {"PrivatePort": 3000, "Type": "tcp"}],
            "NetworkSettings": {"Networks": {"a_web": {"IPAddress": "172.18.0.2"}, "b": {"IPAddress": "172.19.0.2"}}}});
        let mut all = container(&v, &cfg(), &["b".into()]);
        all.pop()
            .map_or(Ok(String::new()), |a| Ok(a?.ups.join(" ")))
    }

    #[test]
    fn containers() {
        let is = |l: Value, want: &str| assert_eq!(read(l).unwrap(), want);
        is(json!({"traefik.enable": "true"}), "");
        // the lowest port, in a network nginr shares
        is(json!({"nginr": "a.com"}), "172.19.0.2:3000");
        let l = json!({"nginr": "a.com", "nginr.port": "81", "nginr.network": "web"});
        is(l, "172.18.0.2:81");
        assert!(read(json!({"nginr": "a.com", "nginr.network": "none"})).is_err());
        assert!(read(json!({"nginr": "a.com", "nginr.port": "x"})).is_err());
    }

    #[test]
    fn services() {
        let s = json!({"ID": "s1", "Spec": {"Name": "shop_web", "Labels": {"nginr": "a.com", "nginr.port": "3000"}},
            "Endpoint": {"Ports": [{"Protocol": "tcp", "TargetPort": 3000, "PublishedPort": 8080}]}});
        let task = |of: &str, want: &str, state: &str, ip: &str| {
            json!({"ServiceID": of, "DesiredState": want, "Status": {"State": state}, "NetworksAttachments": [
                {"Network": {"Spec": {"Name": "ingress", "Ingress": true}}, "Addresses": ["10.0.0.9/24"]},
                {"Network": {"Spec": {"Name": "shop_inner"}}, "Addresses": ["10.0.2.9/24"]},
                {"Network": {"Spec": {"Name": "edge"}}, "Addresses": [format!("{ip}/24")]}]})
        };
        let tasks = json!([
            task("s1", "running", "running", "10.0.1.5"),
            task("s1", "running", "running", "10.0.1.6"),
            task("s1", "running", "starting", "10.0.1.7"),
            task("s1", "shutdown", "running", "10.0.1.8"),
            task("s2", "running", "running", "10.0.1.9"),
        ]);
        let ups = |inside: bool| {
            let mut all = service(&s, &tasks, &cfg(), &["edge".into()], inside);
            all.remove(0).unwrap().ups
        };
        assert_eq!(ups(true), ["10.0.1.5:3000", "10.0.1.6:3000"]);
        assert_eq!(ups(false), ["127.0.0.1:8080"]);
    }
}
