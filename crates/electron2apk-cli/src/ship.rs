use crate::apk_builder::{build_apk, BuildOptions};
use qrcode::{Color, QrCode};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

fn local_address() -> io::Result<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect("192.0.2.1:80")?;
    Ok(socket.local_addr()?.ip())
}

fn token() -> Result<String, String> {
    let mut random = [0u8; 24];
    getrandom::fill(&mut random).map_err(|error| error.to_string())?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn page(code: &QrCode, download: &str, sha256: &str, bytes: usize) -> String {
    use std::fmt::Write as _;
    let side = code.width();
    let area = side + 8;
    let mut squares = String::new();
    for y in 0..side {
        for x in 0..side {
            if code[(x, y)] == Color::Dark {
                let _ = write!(squares, "M{} {}h1v1h-1z", x + 4, y + 4);
            }
        }
    }
    format!(r##"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Install Android APK</title>
<style>body{{font:1rem system-ui;margin:2rem auto;padding:0 1rem;max-width:38rem}}code{{overflow-wrap:anywhere}}svg{{max-width:100%}}</style>
<main><h1>Install Android APK</h1><svg xmlns="http://www.w3.org/2000/svg" width="240" height="240" viewBox="0 0 {area} {area}" role="img" aria-label="APK download QR code"><rect width="{area}" height="{area}" fill="white"/><path d="{squares}"/></svg>
<p><a href="{download}" download>Download signed APK</a> · {bytes} bytes</p><p>SHA-256 <code>{sha256}</code></p>
<p>Android may ask you to allow installation from this source. Play Protect may show a warning.</p></main></html>"##)
}

fn request_path(stream: &mut TcpStream, deadline: Instant) -> io::Result<String> {
    let mut request = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(3)).max(Duration::from_millis(1))))?;
        let n = stream.read(&mut chunk)?;
        if n == 0 || request.len() + n > 8192 || Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Incomplete HTTP request"));
        }
        request.extend_from_slice(&chunk[..n]);
        if request.windows(4).any(|part| part == b"\r\n\r\n") { break; }
    }
    let first = request.split(|byte| *byte == b'\n').next().unwrap_or_default();
    let mut fields = std::str::from_utf8(first).unwrap_or_default().split_ascii_whitespace();
    match (fields.next(), fields.next(), fields.next(), fields.next()) {
        (Some("GET"), Some(path), Some("HTTP/1.0" | "HTTP/1.1"), None) => Ok(path.to_owned()),
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "Unsupported HTTP request")),
    }
}

fn write_response(stream: &mut TcpStream, status: &str, mime: &str, extra: &str,
                  content: &[u8], deadline: Instant) -> io::Result<()> {
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    write!(stream, "HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n{extra}\r\n", content.len())?;
    for part in content.chunks(64 * 1024) {
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "Transfer deadline elapsed"));
        }
        stream.write_all(part)?;
    }
    stream.flush()
}

fn serve(listener: TcpListener, download: &str, page_path: &str, page: &str,
         bytes: &[u8], timeout: Duration) -> io::Result<bool> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(error) => return Err(error),
        };
        // macOS and Windows hand out accepted sockets in the listener's non-blocking mode.
        // Reads and writes below rely on blocking I/O bounded by their own timeouts.
        if stream.set_nonblocking(false).is_err() { continue; }
        let Ok(path) = request_path(&mut stream, deadline) else { continue; };
        if path == download {
            if write_response(&mut stream, "200 OK", "application/vnd.android.package-archive",
                "Content-Disposition: attachment; filename=\"electron2apk.apk\"\r\n", bytes, deadline).is_ok() {
                return Ok(true);
            }
        } else if path == page_path {
            let _ = write_response(&mut stream, "200 OK", "text/html; charset=utf-8", "", page.as_bytes(), deadline);
        } else {
            let _ = write_response(&mut stream, "404 Not Found", "text/plain", "", b"Not found", deadline);
        }
    }
    Ok(false)
}

pub fn run(options: BuildOptions, bind: Option<IpAddr>, port: u16, timeout: u64) -> Result<(), String> {
    if !(1..=3600).contains(&timeout) {
        return Err("Transfer timeout must be from 1 through 3600 seconds".into());
    }
    let address = match bind { Some(ip) => ip, None => local_address().map_err(|e| format!("Could not select a LAN address. Try --bind. {e}"))? };
    if address.is_unspecified() {
        return Err("Choose a concrete LAN address with --bind".into());
    }
    let tc = crate::toolchain::Toolchain::discover()?;
    let report = build_apk(&tc, &options)?;
    let bytes = fs::read(&report.output_apk).map_err(|e| e.to_string())?;
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    let listener = TcpListener::bind(SocketAddr::new(address, port)).map_err(|e| e.to_string())?;
    let host = listener.local_addr().map_err(|e| e.to_string())?;
    let route = format!("/{}", token()?);
    let download = format!("{route}/electron2apk.apk");
    let page_route = format!("{route}/");
    let download_url = format!("http://{host}{download}");
    let studio = format!("http://{host}{page_route}");
    let qr = QrCode::new(download_url.as_bytes()).map_err(|e| e.to_string())?;
    let document = page(&qr, &download, &sha256, bytes.len());
    println!("{}", qr.render::<qrcode::render::unicode::Dense1x2>().build());
    println!("Download {download_url}\nQR page {studio}\nSHA-256 {sha256}\nAPK {} bytes", bytes.len());
    println!("Android may ask you to allow installation from this source. Play Protect may show a warning.");
    let downloaded = serve(listener, &download, &page_route, &document, &bytes, Duration::from_secs(timeout))
        .map_err(|e| e.to_string())?;
    println!("{}", if downloaded { "APK delivered. Transfer closed." } else { "Transfer expired." });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn http_get(addr: SocketAddr, path: &str) -> (String, Vec<u8>) {
        let mut s = TcpStream::connect(addr).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").unwrap();
        s.flush().unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        let sep = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&resp[..sep]).into_owned();
        let body = resp[sep + 4..].to_vec();
        (head, body)
    }

    /// Regression: an APK larger than the socket send buffer must reach a client that sends its
    /// request late and reads slowly (a phone on Wi-Fi). On macOS and Windows an accepted socket
    /// inherits the listener's non-blocking mode, which used to abort the transfer with WouldBlock.
    #[test]
    fn ship_delivers_large_apk_to_late_slow_client() {
        let apk: Vec<u8> = (0..8 * 1024 * 1024u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
        let tok = token().unwrap();
        let dl = format!("/{tok}/electron2apk.apk");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expected = apk.clone();
        let handle = thread::spawn(move || serve(listener, &dl, "/page/", "<html></html>", &apk, Duration::from_secs(20)).unwrap());
        let mut s = TcpStream::connect(addr).unwrap();
        thread::sleep(Duration::from_millis(150)); // request arrives after accept()
        write!(s, "GET /{tok}/electron2apk.apk HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
        thread::sleep(Duration::from_millis(300)); // server fills the send buffer before we read
        let mut resp = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = s.read(&mut buf).unwrap();
            if n == 0 { break; }
            resp.extend_from_slice(&buf[..n]);
            thread::sleep(Duration::from_micros(200));
        }
        let sep = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert_eq!(resp.len() - sep - 4, expected.len(), "APK truncated");
        assert!(resp[sep + 4..] == expected[..]);
        assert!(handle.join().unwrap(), "a complete download must close the transfer");
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        #[test]
        fn pbt_ship_artifact_identity(apk_bytes in prop::collection::vec(any::<u8>(), 32..2048)) {
            let sha = format!("{:x}", Sha256::digest(&apk_bytes));
            let tok = token().unwrap();
            let dl = format!("/{tok}/electron2apk.apk");
            let qr = QrCode::new(format!("http://127.0.0.1:8080{dl}").as_bytes()).unwrap();
            let html = page(&qr, &dl, &sha, apk_bytes.len());
            prop_assert!(html.contains(&sha));
            prop_assert!(html.contains(&dl));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let page_path = format!("/{tok}/");
            let expected = apk_bytes.clone();
            let handle = thread::spawn(move || {
                serve(listener, &dl, &page_path, &html, &apk_bytes, Duration::from_secs(3)).unwrap()
            });
            let (head, body) = http_get(addr, &format!("/{tok}/electron2apk.apk"));
            prop_assert!(head.starts_with("HTTP/1.1 200 OK"));
            let body_sha = format!("{:x}", Sha256::digest(&body));
            prop_assert_eq!(body, expected);
            prop_assert_eq!(body_sha, sha);
            prop_assert!(handle.join().unwrap());
        }

        #[test]
        fn pbt_ship_transfer_lifecycle(
            wrong_probe in "[a-z0-9]{4,12}",
            should_download in any::<bool>(),
        ) {
            let tok = token().unwrap();
            let dl = format!("/{tok}/electron2apk.apk");
            let page_path = format!("/{tok}/");
            let payload = b"PK\x03\x04signed-apk-bytes".to_vec();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let dl_clone = dl.clone();
            let page_clone = page_path.clone();
            let timeout = if should_download { Duration::from_secs(3) } else { Duration::from_millis(120) };
            let handle = thread::spawn(move || {
                serve(listener, &dl_clone, &page_clone, "<html>qr</html>", &payload, timeout).unwrap()
            });

            // Wrong token returns 404 without shutting down the server
            let (head_404, _) = http_get(addr, &format!("/{wrong_probe}/electron2apk.apk"));
            prop_assert!(head_404.starts_with("HTTP/1.1 404 Not Found"));

            if should_download {
                // QR page stays available before first APK download
                let (head_page, _) = http_get(addr, &page_path);
                prop_assert!(head_page.starts_with("HTTP/1.1 200 OK"));

                // First valid APK download delivers bytes and immediately closes the listener
                let (head_ok, body) = http_get(addr, &dl);
                prop_assert!(head_ok.starts_with("HTTP/1.1 200 OK"));
                prop_assert_eq!(body, b"PK\x03\x04signed-apk-bytes");
                prop_assert!(handle.join().unwrap());
                prop_assert!(TcpStream::connect(addr).is_err());
            } else {
                // Expiry without valid download closes cleanly and returns false
                prop_assert!(!handle.join().unwrap());
            }
        }
    }
}
