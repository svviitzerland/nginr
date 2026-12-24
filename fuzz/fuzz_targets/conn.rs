//! A server with a few files, and connections to it that never touch the network.

use nginr::server::Server;
use std::sync::{Arc, LazyLock};

pub struct World {
    pub rt: tokio::runtime::Runtime,
    pub server: Arc<Server>,
    _dir: tempfile::TempDir,
}

pub static WORLD: LazyLock<World> = LazyLock::new(|| {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    std::fs::write(dir.path().join("index.html"), "home ".repeat(200)).unwrap();
    std::fs::write(dir.path().join("a.txt"), "alpha").unwrap();
    std::fs::write(dir.path().join("big.bin"), vec![7u8; 100_000]).unwrap();
    let src = format!(
        "{{\n\tadmin off\n}}\n:80 {{\n\troot {}\n\tencode\n\tfile_server\n}}\n",
        dir.path().display()
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = {
        let _in = rt.enter();
        Server::new(nginr::config::build::load_str(&src, "fuzz").unwrap(), None)
    };
    World {
        rt,
        server,
        _dir: dir,
    }
});

pub fn run(data: &[u8], piece: usize, h2: bool) -> (Vec<u8>, Option<Vec<u8>>) {
    let w = &*WORLD;
    let key = *w.server.current.load().listeners.keys().next().unwrap();
    let (out, left) =
        w.rt.block_on(nginr::fast::fuzz_conn(&w.server, key, data, piece, h2))
            .expect("the connection hangs");
    (out, left.map(|b| b.to_vec()))
}
