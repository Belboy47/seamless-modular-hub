//! Local TCP connectivity prototype. The wire format is provisional.

use std::env;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

const HELLO: &[u8; 6] = b"HELLO\n";
const ACK: &[u8; 3] = b"OK\n";
const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn exchange(address: SocketAddr, device: Option<&str>) -> io::Result<()> {
    if !address.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the initial prototype supports only loopback addresses",
        ));
    }
    let mut stream = TcpStream::connect_timeout(&address, IO_TIMEOUT)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    println!("CONNECTED {address}");
    if let Some(id) = device {
        if id.is_empty()
            || id.len() > 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected 1-32 ASCII letters, digits, - or _",
            ));
        }
        let mut frame = [0; 38];
        frame[..6].copy_from_slice(b"DEVICE");
        frame[6..6 + id.len()].copy_from_slice(id.as_bytes());
        stream.write_all(&frame)?;
        println!("Registering {id}");
    } else {
        stream.write_all(HELLO)?;
        println!("HELLO sent");
    }
    let mut response = [0; ACK.len()];
    stream.read_exact(&mut response)?;
    if &response != ACK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid acknowledgement",
        ));
    }
    println!("OK received");
    if device.is_some() {
        loop {
            stream.write_all(b"PING\n")?;
            let mut pong = [0; 5];
            stream.read_exact(&mut pong)?;
            if &pong != b"PONG\n" {
                return Err(io::Error::other("invalid heartbeat"));
            }
            std::thread::sleep(Duration::from_secs(10));
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut args = env::args().skip(1);
    let address: SocketAddr = args
        .next()
        .unwrap_or_else(|| "127.0.0.1:7878".to_string())
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let device = args.next();
    if args.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: smh-client [loopback-address:port] [device-id]",
        ));
    }
    exchange(address, device.as_deref())?;
    println!("DISCONNECTED");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn test_exchange(response: &'static [u8]) -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
            let mut greeting = [0; HELLO.len()];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(&greeting, HELLO);
            stream.write_all(response).unwrap();
        });
        let result = exchange(address, None);
        server.join().unwrap();
        result
    }

    #[test]
    fn accepts_acknowledgement() {
        test_exchange(ACK).unwrap();
    }

    #[test]
    fn rejects_invalid_acknowledgement() {
        assert_eq!(
            test_exchange(b"NO\n").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn rejects_non_loopback_address() {
        assert_eq!(
            exchange("192.0.2.1:7878".parse().unwrap(), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
