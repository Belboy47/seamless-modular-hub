//! Local TCP connectivity prototype. The wire format is provisional.

use std::env;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

const HELLO: &[u8; 6] = b"HELLO\n";
const ACK: &[u8; 3] = b"OK\n";
const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn handle_client(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut greeting = [0; HELLO.len()];
    stream.read_exact(&mut greeting)?;
    if &greeting != HELLO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid greeting",
        ));
    }
    stream.write_all(ACK)?;
    Ok(())
}

fn main() -> io::Result<()> {
    let mut args = env::args().skip(1);
    let address: SocketAddr = args
        .next()
        .unwrap_or_else(|| "127.0.0.1:7878".to_string())
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let once = match args.next().as_deref() {
        None => false,
        Some("--once") => true,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected --once",
            ))
        }
    };
    if args.next().is_some() || !address.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: smh-server [loopback-address:port] [--once]",
        ));
    }

    let listener = TcpListener::bind(address)?;
    println!("LISTENING {}", listener.local_addr()?);
    io::stdout().flush()?;
    loop {
        let (stream, peer) = listener.accept()?;
        println!("CONNECTED {peer}");
        let result = handle_client(stream);
        match &result {
            Ok(()) => println!("HELLO received; OK sent"),
            Err(error) => eprintln!("Connection rejected: {error}"),
        }
        println!("DISCONNECTED {peer}");
        if once {
            return result;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_greeting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || handle_client(listener.accept().unwrap().0));
        let mut client = TcpStream::connect(address).unwrap();
        client.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        client.write_all(HELLO).unwrap();
        let mut response = [0; ACK.len()];
        client.read_exact(&mut response).unwrap();
        assert_eq!(&response, ACK);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn rejects_invalid_greeting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || handle_client(listener.accept().unwrap().0));
        let mut client = TcpStream::connect(address).unwrap();
        client.write_all(b"WRONG\n").unwrap();
        assert_eq!(
            server.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
