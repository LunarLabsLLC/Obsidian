use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use std::thread;

use serde_json::Value;

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_obsidian"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

fn serve_once(status_line: &'static str, body: Vec<u8>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap() > 0 {
            if line == "\r\n" || line == "\n" {
                break;
            }
            line.clear();
        }
        let header = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).unwrap();
        stream.write_all(&body).unwrap();
        stream.flush().unwrap();
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

#[test]
fn server_maintenance_reports_enabled_disabled_and_errors() {
    let enabled_cbor = b"\xa2fbanneroPlanned upgrade\x67enabled\xf5".to_vec();
    let (url, handle) = serve_once("200 OK", enabled_cbor.clone());
    let output = run_cli(&["server", "maintenance", &url]);
    handle.join().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Status   maintenance\n"));
    assert!(text.contains("Banner   Planned upgrade\n"));

    let (url, handle) = serve_once("200 OK", enabled_cbor);
    let output = run_cli(&["--json", "server", "maintenance", &url]);
    handle.join().unwrap();
    assert!(output.status.success());
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["server"], url);
    assert_eq!(parsed["maintenance"], true);
    assert_eq!(parsed["banner"], "Planned upgrade");

    let disabled_cbor = b"\xa2fbanner`genabled\xf4".to_vec();
    let (url, handle) = serve_once("200 OK", disabled_cbor);
    let output = run_cli(&["--json", "server", "maintenance", &url]);
    handle.join().unwrap();
    assert!(output.status.success());
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["maintenance"], false);
    assert!(parsed["banner"].is_null());

    let (url, handle) = serve_once("503 Service Unavailable", Vec::new());
    let output = run_cli(&["server", "maintenance", &url]);
    handle.join().unwrap();
    assert!(!output.status.success());
}
