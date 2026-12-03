use super::*;

/// Serves exactly one request and reports the head it received.
///
/// Blocking `std::net` on purpose: a test server needs no runtime, and the
/// connectors crate does not enable tokio's io features.
fn serve_capture_request() -> (String, std::sync::Arc<std::sync::Mutex<Option<String>>>) {
    use std::io::{BufRead, BufReader, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
    let sink = std::sync::Arc::clone(&captured);
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(socket.try_clone().expect("clone"));
        let mut head = String::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).expect("read") == 0 || line == "\r\n" {
                break;
            }
            head.push_str(&line);
        }
        *sink.lock().expect("lock") = Some(head);
        let body = b"{}";
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .expect("head");
        socket.write_all(body).expect("body");
        socket.flush().expect("flush");
    });
    (format!("http://{addr}"), captured)
}

fn header(name: &str, value: HeaderValue) -> HeaderSpec {
    HeaderSpec::new(name, value).expect("header")
}

#[tokio::test]
async fn declared_headers_reach_the_upstream_request() {
    // An upstream that wants a service key and the account id in headers
    // cannot be reached at all until this works: no path or query spelling
    // can express them.
    let (base_url, captured) = serve_capture_request();
    let spec = ResourceSpec::new("me", "/api/v1/user/me")
        .expect("spec")
        .with_headers(vec![
            header("x-api-key", HeaderValue::Literal("service-key".to_string())),
            header("x-user-id", HeaderValue::Subject),
            header("x-device-id", HeaderValue::Credential),
        ])
        .expect("headers");
    let endpoint = ConnectorEndpoint {
        id: ConnectorId::new(),
        name: "invtwd".to_string(),
        base_url,
        egress: EgressPolicy::Loopback,
        resources: vec![spec],
    };
    let broker = HttpBroker::new(
        ConnectorClients::new(
            std::slice::from_ref(&endpoint),
            TlsConfig::default(),
            std::time::Duration::from_secs(5),
        )
        .expect("clients"),
        4096,
    );
    let token = SecretString::from("upstream-token".to_string());
    let request = ResourceRequest::new("me", "player-42");
    let payload = broker
        .fetch_raw_data(&endpoint, &token, &request)
        .await
        .expect("fetch");
    assert_eq!(payload.body, b"{}");

    let head = captured.lock().expect("lock").clone().expect("head");
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("x-api-key: service-key"), "{head}");
    assert!(lower.contains("x-user-id: player-42"), "{head}");
    assert!(lower.contains("x-device-id: upstream-token"), "{head}");
    assert!(
        lower.contains("authorization: bearer upstream-token"),
        "{head}"
    );
}

#[test]
fn a_derived_header_value_cannot_split_the_request() {
    let spec = ResourceSpec::new("me", "/v1/me")
        .expect("spec")
        .with_headers(vec![header("x-user-id", HeaderValue::Subject)])
        .expect("headers");

    assert_eq!(
        build_headers(&spec, "a\r\nx-evil: 1", "secret"),
        Err(UpstreamError::Rejected),
        "a subject carrying CRLF would become a second header"
    );
    assert_eq!(
        build_headers(&spec, "", "secret"),
        Err(UpstreamError::Rejected),
        "an empty subject must not become a blank header"
    );
    assert_eq!(
        build_headers(&spec, "player-42", "secret"),
        Ok(vec![("x-user-id".to_string(), "player-42".to_string())])
    );
}
