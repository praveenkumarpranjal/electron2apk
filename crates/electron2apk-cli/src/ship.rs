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
