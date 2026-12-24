//! Against a stand-in S3 that answers canned bytes over plain HTTP/1.1, for
//! the answers a healthy endpoint never gives.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxidt_s3::{Error, PutOptions, S3Client, S3Config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

/// Answers every request with `answer(head)`, after waiting `delay` before
/// reading its body. Records each request as text.
async fn fake(
    delay: Duration,
    read_timeout: Duration,
    answer: impl Fn(&str) -> String + Send + Sync + 'static,
) -> (S3Client, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let seen = Seen::default();
    let record = seen.clone();
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (record, answer) = (record.clone(), answer.clone());
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let head_end = loop {
                    if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                    if socket.read_buf(&mut raw).await.unwrap_or(0) == 0 {
                        return;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..head_end]).to_lowercase();
                let length: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .map_or(0, |v| v.parse().unwrap());
                tokio::time::sleep(delay).await;
                while raw.len() < head_end + length {
                    if socket.read_buf(&mut raw).await.unwrap_or(0) == 0 {
                        return;
                    }
                }
                record
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&raw).into_owned());
                let _ = socket.write_all(answer(&head).as_bytes()).await;
            });
        }
    });
    let mut config = S3Config::new("us-east-1", "media", "key", "secret")
        .with_endpoint(endpoint)
        .with_force_path_style(true)
        .with_path_prefix("app");
    config.read_timeout = read_timeout;
    (S3Client::new(config).unwrap(), seen)
}

async fn answering(answer: impl Fn(&str) -> String + Send + Sync + 'static) -> (S3Client, Seen) {
    fake(Duration::ZERO, Duration::from_secs(5), answer).await
}

fn response(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn an_upload_slower_than_the_read_timeout_completes() {
    let (client, seen) = fake(
        Duration::from_millis(600),
        Duration::from_millis(200),
        |_| response("200 OK", ""),
    )
    .await;
    client
        .put("big.bin", vec![b'x'; 4 << 20], PutOptions::default())
        .await
        .unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn an_empty_object_is_sent_with_its_length() {
    let (client, seen) = answering(|_| response("200 OK", "")).await;
    client
        .put("empty", Vec::new(), PutOptions::default())
        .await
        .unwrap();
    let request = seen.lock().unwrap()[0].to_lowercase();
    assert!(request.contains("\r\ncontent-length: 0\r\n"), "{request}");
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let (client, _) = answering(|head| {
        if head.contains("/login") {
            response("200 OK", "<html>sign in</html>")
        } else {
            "HTTP/1.1 302 Found\r\nlocation: /login\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                .into()
        }
    })
    .await;
    assert!(matches!(
        client.exists("a").await,
        Err(Error::Status { status: 302, .. })
    ));
    assert!(client.verify_connection().await.is_err());
    assert!(client.get("a").await.is_err());
}
