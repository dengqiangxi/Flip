use super::*;

#[test]
fn sanitize_local_filename_blocks_path_traversal() {
    assert_eq!(sanitize_local_filename("report.txt").unwrap(), "report.txt");
    assert!(sanitize_local_filename("..").is_err());
    assert!(sanitize_local_filename("../etc/passwd").is_err());
    assert!(sanitize_local_filename("/etc/passwd").is_err());
    assert!(sanitize_local_filename("a\\b").is_err());
    assert!(sanitize_local_filename("bad\0name").is_err());
}

#[tokio::test]
async fn sliding_reader_handles_pipelining_short_reads_resume_offset_and_tail_growth() {
    use std::sync::atomic::AtomicUsize;

    use bytes::Bytes;
    use russh_sftp::protocol::{
        Data as SftpData, Handle as SftpHandlePkt, Packet, Status, StatusCode, Version,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 320 KiB payload; server caps reads to 20 KiB to force short-read adaptation,
    // and we simulate both a resume offset (64 KiB) and a file that grew 12 KiB past stat size.
    let total_len: usize = 320 * 1024;
    let payload: Vec<u8> = (0..total_len)
        .map(|i: usize| ((i.wrapping_mul(37) ^ (i >> 6)) & 0xff) as u8)
        .collect();
    let server_payload = Arc::new(payload.clone());
    let max_server_chunk = 20 * 1024usize;
    let peak_queued = Arc::new(AtomicUsize::new(0));
    let peak_c = Arc::clone(&peak_queued);

    let (client_io, mut server_io) = tokio::io::duplex(512 * 1024);

    let server_task = tokio::spawn(async move {
        async fn read_pkt(s: &mut tokio::io::DuplexStream) -> Option<Packet> {
            let mut len_buf = [0u8; 4];
            if s.read_exact(&mut len_buf).await.is_err() {
                return None;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            if s.read_exact(&mut body).await.is_err() {
                return None;
            }
            let mut b = Bytes::from(body);
            Packet::try_from(&mut b).ok()
        }

        async fn write_pkt(s: &mut tokio::io::DuplexStream, pkt: Packet) {
            let bytes = Bytes::try_from(pkt).unwrap();
            let _ = s.write_all(&bytes).await;
        }

        if let Some(Packet::Init(_)) = read_pkt(&mut server_io).await {
            write_pkt(&mut server_io, Packet::Version(Version::new())).await;
        }

        let mut queued_reads = Vec::new();
        loop {
            let Some(pkt) = read_pkt(&mut server_io).await else {
                break;
            };
            match pkt {
                Packet::Open(open) => {
                    write_pkt(
                        &mut server_io,
                        Packet::Handle(SftpHandlePkt {
                            id: open.id,
                            handle: "h-1".into(),
                        }),
                    )
                    .await;
                }
                Packet::Close(close) => {
                    write_pkt(
                        &mut server_io,
                        Packet::Status(Status {
                            id: close.id,
                            status_code: StatusCode::Ok,
                            error_message: "ok".into(),
                            language_tag: "en".into(),
                        }),
                    )
                    .await;
                }
                Packet::Read(r) => {
                    queued_reads.push(r);
                    while let Ok(Some(next_pkt)) =
                        tokio::time::timeout(Duration::from_millis(5), read_pkt(&mut server_io))
                            .await
                    {
                        match next_pkt {
                            Packet::Read(next_r) => {
                                queued_reads.push(next_r);
                                if queued_reads.len() >= 16 {
                                    break;
                                }
                            }
                            Packet::Close(close) => {
                                write_pkt(
                                    &mut server_io,
                                    Packet::Status(Status {
                                        id: close.id,
                                        status_code: StatusCode::Ok,
                                        error_message: "ok".into(),
                                        language_tag: "en".into(),
                                    }),
                                )
                                .await;
                                break;
                            }
                            _ => break,
                        }
                    }
                    peak_c.fetch_max(queued_reads.len(), Ordering::Relaxed);
                    for req in queued_reads.drain(..) {
                        let off = req.offset as usize;
                        if off >= server_payload.len() {
                            write_pkt(
                                &mut server_io,
                                Packet::Status(Status {
                                    id: req.id,
                                    status_code: StatusCode::Eof,
                                    error_message: "eof".into(),
                                    language_tag: "en".into(),
                                }),
                            )
                            .await;
                        } else {
                            let take = (req.len as usize)
                                .min(max_server_chunk)
                                .min(server_payload.len() - off);
                            write_pkt(
                                &mut server_io,
                                Packet::Data(SftpData {
                                    id: req.id,
                                    data: server_payload[off..off + take].to_vec(),
                                }),
                            )
                            .await;
                        }
                    }
                }
                _ => {}
            }
        }
    });

    let raw = RawSftpSession::new_with_config(client_io, sftp_client_config());
    raw.init().await.unwrap();
    let raw = Arc::new(raw);

    // Case 1: regular download with probe_past_expected_end=true when file grew +12 KiB since stat
    let mut reader = RawSftpSlidingReader::open(
        Arc::clone(&raw),
        "/remote/grow.bin",
        0,
        Some((total_len - 12 * 1024) as u64),
        DEFAULT_DOWNLOAD_CHUNK_LEN,
        true,
    )
    .await
    .unwrap();
    let mut assembled = Vec::with_capacity(total_len);
    while let Some(chunk) = reader.next_chunk().await.unwrap() {
        assembled.extend_from_slice(&chunk);
    }
    reader.close().await;
    assert_eq!(assembled.len(), total_len);
    assert_eq!(assembled, payload);
    assert!(
        peak_queued.load(Ordering::Relaxed) >= 2,
        "expected concurrent pipelined reads"
    );

    // Case 2: resumable download from 64 KiB offset with probe_past_expected_end=false
    let start_off: usize = 64 * 1024;
    let mut reader2 = RawSftpSlidingReader::open(
        Arc::clone(&raw),
        "/remote/resume.bin",
        start_off as u64,
        Some(total_len as u64),
        DEFAULT_DOWNLOAD_CHUNK_LEN,
        false,
    )
    .await
    .unwrap();
    let mut resumed = Vec::with_capacity(total_len - start_off);
    while let Some(chunk) = reader2.next_chunk().await.unwrap() {
        resumed.extend_from_slice(&chunk);
    }
    reader2.close().await;
    assert_eq!(resumed, payload[start_off..]);

    drop(raw);
    let _ = server_task.await;
}
