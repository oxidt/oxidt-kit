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

/// One stalled connection must not fail a small request.
#[tokio::test]
async fn only_a_large_upload_that_ran_out_of_time_is_not_repeated() {
    let (client, _) = fake(Duration::from_secs(60), Duration::from_millis(100), |_| {
        response("200 OK", "")
    })
    .await;
    // The pauses between three attempts take 600 ms.
    let started = std::time::Instant::now();
    let small = client.put("a", vec![b'x'; 1], PutOptions::default());
    assert!(small.await.is_err());
    assert!(started.elapsed() > Duration::from_millis(800), "no retry");

    // 100 ms, and 8 s for its size at the slowest rate: three would take 24 s.
    let large = client.put("b", vec![b'x'; (1 << 20) + 1], PutOptions::default());
    let once = tokio::time::timeout(Duration::from_secs(15), large);
    assert!(once.await.expect("it was repeated").is_err());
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

#[tokio::test]
async fn a_cut_listing_is_an_error_not_a_short_list() {
    let (client, _) = answering(|_| {
        response(
            "200 OK",
            "<ListBucketResult><IsTruncated>true</IsTruncated>\
             <Contents><Key>app/a</Key><Size>1</Size></Contents></ListBucketResult>",
        )
    })
    .await;
    assert!(matches!(client.list("").await, Err(Error::Xml(_))));
}

/// Consoles make a "folder" by storing an empty object named `app/`.
#[tokio::test]
async fn the_prefix_s_own_folder_marker_is_not_a_key() {
    let (client, seen) = answering(|head| {
        if head.starts_with("post") {
            response("200 OK", "<DeleteResult/>")
        } else {
            response(
                "200 OK",
                "<ListBucketResult><IsTruncated>false</IsTruncated>\
                 <Contents><Key>app/</Key><Size>0</Size></Contents>\
                 <Contents><Key>app/a</Key><Size>1</Size></Contents></ListBucketResult>",
            )
        }
    })
    .await;
    assert_eq!(client.delete_prefix("").await.unwrap(), 1);
    assert!(seen.lock().unwrap()[1].contains("<Key>app/a</Key>"));
}

#[tokio::test]
async fn a_batch_delete_reports_a_200_that_is_no_result() {
    for body in [
        "<Error><Code>InternalError</Code><Message>try again</Message></Error>",
        "<html><p>sign in</html>",
    ] {
        let (client, _) = answering(move |_| response("200 OK", body)).await;
        assert!(client.delete_many(&["a"]).await.is_err(), "{body}");
    }
}

#[tokio::test]
async fn a_carriage_return_in_a_key_survives_the_delete_body() {
    let (client, seen) = answering(|_| response("200 OK", "<DeleteResult/>")).await;
    client.delete_many(&["a\rb\nc"]).await.unwrap();
    let request = seen.lock().unwrap()[0].clone();
    assert!(
        request.contains("<Key>app/a&#13;b&#10;c</Key>"),
        "{request}"
    );
}

#[tokio::test]
async fn a_missing_bucket_is_not_a_missing_object() {
    let (client, _) = answering(|_| {
        response(
            "404 Not Found",
            "<Error><Code>NoSuchBucket</Code><Message>no such bucket</Message></Error>",
        )
    })
    .await;
    assert!(matches!(
        client.get("a").await,
        Err(Error::Status { status: 404, code: Some(code), .. }) if code == "NoSuchBucket"
    ));
}

#[tokio::test]
async fn a_copy_that_fails_after_its_200_is_transient() {
    let (client, _) = answering(|_| {
        response(
            "200 OK",
            "<Error><Code>InternalError</Code><Message>try again</Message></Error>",
        )
    })
    .await;
    assert!(client.copy("a", "b").await.unwrap_err().is_transient());
}

/// A caller may delete the source next.
#[tokio::test]
async fn a_copy_needs_its_result() {
    for body in [
        "",
        "<CopyObjectResult><ETag>",
        "<html><p>sign in</p></html>",
        "<html><p>sign in</html>",
    ] {
        let (client, _) = answering(move |_| response("200 OK", body)).await;
        let copied = client.copy("a", "b").await;
        assert!(matches!(copied, Err(Error::Xml(_))), "{body}: {copied:?}");
    }
    // AWS keeps a long copy's connection open with whitespace.
    let (client, _) = answering(|_| {
        response(
            "200 OK",
            "  \n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <CopyObjectResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <ETag>\"abc\"</ETag></CopyObjectResult>",
        )
    })
    .await;
    client.copy("a", "b").await.unwrap();
}

#[tokio::test]
async fn a_batch_delete_with_retryable_failures_is_transient() {
    for (code, transient) in [
        ("InternalError", true),
        ("SlowDown", true),
        ("AccessDenied", false),
    ] {
        let (client, _) = answering(move |_| {
            let body = format!(
                "<DeleteResult><Error><Key>app/a</Key><Code>{code}</Code></Error></DeleteResult>"
            );
            response("200 OK", &body)
        })
        .await;
        let err = client.delete_many(&["a"]).await.unwrap_err();
        assert!(matches!(err, Error::DeleteFailed { .. }), "{err}");
        assert_eq!(err.is_transient(), transient, "{code}");
    }
}
