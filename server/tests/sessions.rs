use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn concurrent_sessions_survive_bad_peer() {
    for flags in [vec![], vec!["--threaded"]] {
        let mut server = Server(
            Command::new(env!("CARGO_BIN_EXE_smh-server"))
                .arg("127.0.0.1:0")
                .args(flags)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut line = String::new();
        BufReader::new(server.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let addr = line.trim().strip_prefix("LISTENING ").unwrap();
        let connect = || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"HELLO\n").unwrap();
            let mut ack = [0; 3];
            s.read_exact(&mut ack).unwrap();
            assert_eq!(&ack, b"OK\n");
            s
        };
        let mut a = connect();
        let mut b = connect();
        b.write_all(b"FAIL\n").unwrap();
        assert_eq!(b.read(&mut [0]).unwrap(), 0);
        let mut c = connect();
        for s in [&mut a, &mut c] {
            s.write_all(b"PING\nPING\n").unwrap();
            let mut data = [0; 10];
            s.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"PONG\nPONG\n");
        }
    }
}
