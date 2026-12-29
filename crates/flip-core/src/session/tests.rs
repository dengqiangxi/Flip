use super::*;

#[test]
fn ssh_coalescer_first_packet_after_idle_is_immediate() {
    let mut c = SshOutputCoalescer::new();
    let t0 = tokio::time::Instant::now();
    assert_eq!(c.admit(b"a", t0), CoalesceDecision::Immediate);
    assert!(c.pending.is_empty());
    assert!(c.deadline().is_none());
    // Caller delivered it; a full interval later the next echo is immediate again.
    c.last_flush = Some(t0);
    let later = t0 + Duration::from_millis(FRAME_FLUSH_INTERVAL_MS);
    assert_eq!(c.admit(b"b", later), CoalesceDecision::Immediate);
}

#[test]
fn ssh_coalescer_batches_bursts_within_window() {
    let mut c = SshOutputCoalescer::new();
    let t0 = tokio::time::Instant::now();
    c.last_flush = Some(t0);
    let t1 = t0 + Duration::from_millis(1);
    assert_eq!(c.admit(b"hello ", t1), CoalesceDecision::Buffered);
    assert_eq!(
        c.admit(b"world", t1 + Duration::from_millis(2)),
        CoalesceDecision::Buffered
    );
    assert_eq!(c.pending, b"hello world");
    // Deadline anchored to the last flush, not pushed back by later packets.
    assert_eq!(
        c.deadline(),
        Some(t0 + Duration::from_millis(FRAME_FLUSH_INTERVAL_MS))
    );
    // Non-empty pending never takes the immediate path, even after the window (keeps order).
    let late = t0 + Duration::from_millis(50);
    assert_eq!(c.admit(b"!", late), CoalesceDecision::Buffered);
    assert_eq!(c.pending, b"hello world!");
}

#[test]
fn ssh_coalescer_flushes_when_frame_full() {
    let mut c = SshOutputCoalescer::new();
    let t0 = tokio::time::Instant::now();
    c.last_flush = Some(t0);
    let big = vec![b'x'; MAX_FRAME_BYTES / 2];
    assert_eq!(c.admit(&big, t0), CoalesceDecision::Buffered);
    assert_eq!(c.admit(&big, t0), CoalesceDecision::FlushNow);
    assert_eq!(c.pending.len(), MAX_FRAME_BYTES);
}

#[tokio::test]
async fn queued_history_freezes_inherited_prod_and_orders_clear() {
    use crate::keychain::InMemoryKeychain;
    use crate::mcp::policy::is_history_record_visible_to_deny;
    use crate::paths::FlipPaths;
    use crate::store::entities::{GroupInput, HostInput};
    let dir = std::env::temp_dir().join(format!("flip-queued-history-{}", new_uuid_v7()));
    let paths = FlipPaths::from_data_dir(dir.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let mgr = SessionManager::new();
    mgr.configure_shell_integration(Arc::clone(&store), &dir)
        .unwrap();
    let group = store
        .save_group(&GroupInput {
            label: "servers".into(),
            environment: Some(HostEnvironment::Prod),
            ..Default::default()
        })
        .unwrap();
    let host = store
        .save_host(&HostInput {
            label: "server".into(),
            address: "localhost".into(),
            port: 22,
            group_id: Some(group.id.clone()),
            ..Default::default()
        })
        .unwrap();
    let enqueue = |command: &str| {
        mgr.shell_persistence.enqueue_command_finished(
            Arc::clone(&store),
            SessionKind::Ssh,
            Some(host.id.clone()),
            host.label.clone(),
            CommandBlock {
                command: command.to_string(),
                host_id: Some(host.id.clone()),
                ..Default::default()
            },
        )
    };
    let pause = || async {
        let (tx, rx) = std::sync::mpsc::channel();
        mgr.shell_persistence
            .tx
            .send(ShellPersistenceJob::Pause(rx))
            .await
            .unwrap();
        tx
    };
    let release = pause().await;
    enqueue("echo historic").await;
    store
        .save_group(&GroupInput {
            id: Some(group.id),
            label: group.label,
            environment: Some(HostEnvironment::Dev),
            ..Default::default()
        })
        .unwrap();
    release.send(()).unwrap();
    mgr.flush_shell_persistence().await.unwrap();
    let rows = store.search_command_history(None, None, 10).unwrap();
    assert_eq!(rows.len(), 1);
    let current = store.resolve_host_governance(&host.id).unwrap();
    assert_eq!(current.environment, HostEnvironment::Dev);
    assert_eq!(rows[0].environment.as_deref(), Some("prod"));
    assert!(!is_history_record_visible_to_deny(
        &rows[0],
        &HashMap::from([(host.id.clone(), current)])
    ));

    let release = pause().await;
    enqueue("echo pending").await;
    let mut clearing = std::pin::pin!(mgr.clear_command_history(Arc::clone(&store), "all"));
    tokio::select! {
        biased;
        _ = &mut clearing => panic!("clear overtook a queued insert"),
        _ = std::future::ready(()) => {}
    }
    release.send(()).unwrap();
    let deleted = clearing.await.unwrap();
    assert_eq!(deleted, 2);
    assert!(
        store
            .search_command_history(Some("pending"), None, 10)
            .unwrap()
            .is_empty()
    );
    let release = pause().await;
    enqueue("echo newer").await;
    let mut shutdown = std::pin::pin!(mgr.shutdown());
    tokio::select! {
        biased;
        _ = &mut shutdown => panic!("shutdown overtook a queued insert"),
        _ = std::future::ready(()) => {}
    }
    release.send(()).unwrap();
    shutdown.await.unwrap();
    let rows = store.search_command_history(None, None, 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].environment.as_deref(), Some("dev"));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn session_lifecycle_10mib_throughput_and_bounded_input_queue() {
    let mgr = SessionManager::new();
    let info = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 120,
            rows: 34,
            ..Default::default()
        })
        .unwrap();

    let mut handle = mgr.attach_session(&info.session_id).unwrap();

    let oversized = vec![b'x'; MAX_INPUT_QUEUE_BYTES + 1];
    assert!(matches!(
        mgr.send_input(&info.session_id, oversized),
        Err(FlipError::InputQueueFull(_))
    ));

    let cmd = b"printf '__S_%s__\\n' GO; dd if=/dev/zero bs=65536 count=160 2>/dev/null | tr '\\0' 'Z'; printf '\\n__FLIP_10M_%s__\\n' OK\n";
    mgr.send_input(&info.session_id, cmd.to_vec()).unwrap();

    let mut total_z = 0usize;
    let mut saw_start = false;
    let mut saw_end = false;
    let mut unacked = 0usize;
    let mut tail = Vec::<u8>::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), handle.receiver.recv()).await {
            Ok(Some(chunk)) => {
                unacked += chunk.bytes.len();
                if unacked >= UI_ACK_CHUNK_BYTES {
                    mgr.ack_output(&info.session_id, unacked).unwrap();
                    unacked = 0;
                }

                let slice: &[u8] = if !saw_start {
                    tail.extend_from_slice(&chunk.bytes);
                    if let Some(pos) = tail
                        .windows(b"__S_GO__".len())
                        .position(|w| w == b"__S_GO__")
                    {
                        saw_start = true;
                        let after = tail[pos + b"__S_GO__".len()..].to_vec();
                        tail.clear();
                        total_z += after.iter().filter(|&&b| b == b'Z').count();
                        if String::from_utf8_lossy(&after).contains("__FLIP_10M_OK__") {
                            saw_end = true;
                            break;
                        }
                        continue;
                    }
                    continue;
                } else {
                    &chunk.bytes
                };

                total_z += slice.iter().filter(|&&b| b == b'Z').count();
                if String::from_utf8_lossy(slice).contains("__FLIP_10M_OK__") {
                    saw_end = true;
                    break;
                }
            }
            _ => break,
        }
    }
    if unacked > 0 {
        let _ = mgr.ack_output(&info.session_id, unacked);
    }

    mgr.close_session(&info.session_id).unwrap();
    assert!(saw_start, "did not observe start marker");
    assert!(saw_end, "did not observe 10 MiB completion marker");
    assert_eq!(
        total_z,
        160 * 65536,
        "expected exact 10 MiB zero-loss output"
    );
}

#[tokio::test]
async fn joinhandle_panic_is_isolated_from_healthy_sessions() {
    let mgr = SessionManager::new();
    let healthy = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            ..Default::default()
        })
        .unwrap();

    let panic_handle = tokio::spawn(async {
        panic!("simulated session decoder panic");
    });
    let join_err = panic_handle.await.unwrap_err();
    assert!(join_err.is_panic());

    let mut h = mgr.attach_session(&healthy.session_id).unwrap();
    mgr.send_input(&healthy.session_id, b"printf 'ALIVE_%s\\n' YES\n".to_vec())
        .unwrap();
    let mut acc = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(c)) =
            tokio::time::timeout(Duration::from_millis(200), h.receiver.recv()).await
        {
            acc.push_str(&String::from_utf8_lossy(&c.bytes));
            if acc.contains("ALIVE_YES") {
                break;
            }
        }
    }
    mgr.close_session(&healthy.session_id).unwrap();
    assert!(acc.contains("ALIVE_YES"), "healthy session impacted: {acc}");
}

#[tokio::test]
async fn multi_window_detach_token_and_owner_window_cleanup_are_race_safe() {
    let mgr = SessionManager::new();
    let s1 = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            ..Default::default()
        })
        .unwrap();
    let s2 = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            ..Default::default()
        })
        .unwrap();

    let h_main = mgr
        .attach_session_for_window(&s1.session_id, Some("main"))
        .unwrap();
    let _h_main2 = mgr
        .attach_session_for_window(&s2.session_id, Some("main"))
        .unwrap();

    // Simulate detaching s1 to secondary window win-sec1
    mgr.transfer_session_owner(&s1.session_id, "win-sec1")
        .unwrap();
    let mut h_sec = mgr
        .attach_session_for_window(&s1.session_id, Some("win-sec1"))
        .unwrap();
    assert!(h_sec.attach_token > h_main.attach_token);
    assert_eq!(h_sec.info.owner_window.as_deref(), Some("win-sec1"));

    // Stale detach from `main` arrives AFTER `win-sec1` already attached — MUST NOT detach `win-sec1`!
    mgr.detach_session_with_token(&s1.session_id, Some(h_main.attach_token))
        .unwrap();
    mgr.send_input(&s1.session_id, b"printf 'DETACH_%s\\n' LIVE\n".to_vec())
        .unwrap();
    let mut acc = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(c)) =
            tokio::time::timeout(Duration::from_millis(200), h_sec.receiver.recv()).await
        {
            acc.push_str(&String::from_utf8_lossy(&c.bytes));
            if acc.contains("DETACH_LIVE") {
                break;
            }
        }
    }
    assert!(
        acc.contains("DETACH_LIVE"),
        "stale detach disrupted secondary window stream: {acc}"
    );

    // Closing secondary window win-sec1 closes ONLY s1, leaving s2 in main untouched
    let closed = mgr.close_sessions_for_window("win-sec1");
    assert_eq!(closed, 1);
    let remaining = mgr.list_sessions();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].session_id, s2.session_id);
    assert_eq!(remaining[0].owner_window.as_deref(), Some("main"));

    mgr.close_session(&s2.session_id).unwrap();
}

#[test]
fn remote_bootstrap_prompt_ready_waits_past_last_login_and_prompt_sp() {
    // Pure Last login + MOTD lines ending with CRLF must NOT trigger premature injection
    // while `.zshrc` / oh-my-zsh is still loading.
    assert!(!remote_bootstrap_prompt_ready(
        b"Last login: Mon Dec 21 16:25:48 2026\r\n"
    ));
    assert!(!remote_bootstrap_prompt_ready(
        b"Welcome to Ubuntu 24.04 LTS\r\nLast login: Mon Dec 21 16:25:48 2026 from 127.0.0.1\r\n"
    ));
    // zsh PROMPT_SP redraw (`%   \r \r`) leaves nothing after the final CR.
    assert!(!remote_bootstrap_prompt_ready(
        b"Last login: Mon Dec 21 16:25:48 2026\r\n%                                      \r \r"
    ));
    // Bracketed paste mode enable (`\x1b[?2004h`) is an immediate, authoritative prompt signal.
    assert!(remote_bootstrap_prompt_ready(
            b"Last login: Mon Dec 21 16:25:48 2026\r\n\r\x1b[01;32m\xe2\x9e\x9c  \x1b[36m~\x1b[00m \x1b[?2004h"
        ));
    // Classic bash/zsh/fish prompts without bracketed paste sit on an unterminated line.
    assert!(remote_bootstrap_prompt_ready(
        b"Last login: Mon Dec 21 16:25:48 2026\r\nroot@prod-01:~# "
    ));
    assert!(remote_bootstrap_prompt_ready(b"user@host:~$ "));
    assert!(remote_bootstrap_prompt_ready(b"bash-3.2$ "));
}

#[test]
fn looks_like_bootstrap_echo_detects_ansi_syntax_highlighted_zsh_echo() {
    // zsh-syntax-highlighting wraps every token in SGR color codes so raw substring matching fails.
    let highlighted = concat!(
        "\x1b[32meval\x1b[39m \x1b[33m\"$(printf %s 'W1sgLXogJF9G",
        "IF1dJiZ7IF9GPTE7'\x1b[39m|\x1b[32m(\x1b[39m\x1b[32mbase64\x1b[39m -d||",
        "\x1b[32mbase64\x1b[39m -D)2>\x1b[4m/dev/null\x1b[24m\x1b[33m)\"\x1b[39m\r\n"
    );
    assert!(looks_like_bootstrap_echo(highlighted.as_bytes()));
    assert!(looks_like_bootstrap_echo(
        b" printf %s 'aWYgbm90IHNldCAtcSBfRg=='|base64 -d|source\r\n"
    ));
    assert!(!looks_like_bootstrap_echo(
        b"Last login: Mon Dec 21 16:25:48 2026\r\nuser@host:~$ "
    ));
}

#[test]
fn find_bootstrap_osc_sentinel_supports_bel_and_st() {
    let bel = b"noisy echo\x1b]7;file://h/tmp\x07\x1b]133;A\x07prompt$ ";
    let end = find_bootstrap_osc_sentinel(bel).expect("BEL sentinel");
    assert_eq!(&bel[end..], b"prompt$ ");

    let st = b"noisy echo\x1b]133;A\x1b\\prompt$ ";
    let end_st = find_bootstrap_osc_sentinel(st).expect("ST sentinel");
    assert_eq!(&st[end_st..], b"prompt$ ");

    assert_eq!(find_bootstrap_osc_sentinel(b"no sentinel yet"), None);
}

#[tokio::test]
async fn read_raw_sftp_sliding_window_handles_concurrency_and_short_reads() {
    use bytes::Bytes;
    use russh_sftp::protocol::{Data as SftpData, Packet, Status, StatusCode, Version};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Build a deterministic 280 KiB payload so multiple 64 KiB + adapted 20 KiB chunks are needed.
    let total_len: usize = 280 * 1024;
    let payload: Vec<u8> = (0..total_len)
        .map(|i: usize| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
        .collect();
    let server_payload = Arc::new(payload.clone());
    let max_server_chunk = 20 * 1024usize; // Force short-read adaptation from 64 KiB -> 20 KiB!

    let (client_io, mut server_io) = tokio::io::duplex(512 * 1024);
    let peak_queued_reads = Arc::new(AtomicUsize::new(0));
    let peak_clone = Arc::clone(&peak_queued_reads);

    // Minimal SFTP wire server over duplex stream that batches incoming requests slightly so we
    // can verify pipelined concurrent reads AND short-read recovery.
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

        // 1. Version handshake
        if let Some(Packet::Init(_)) = read_pkt(&mut server_io).await {
            write_pkt(&mut server_io, Packet::Version(Version::new())).await;
        }

        let mut queued_reads: Vec<russh_sftp::protocol::Read> = Vec::new();
        loop {
            let Some(pkt) = read_pkt(&mut server_io).await else {
                break;
            };
            if let Packet::Read(r) = pkt {
                queued_reads.push(r);
                // Drain any additional already-pipelined read requests waiting on the wire.
                while let Ok(Some(Packet::Read(next_r))) =
                    tokio::time::timeout(Duration::from_millis(5), read_pkt(&mut server_io)).await
                {
                    queued_reads.push(next_r);
                    if queued_reads.len() >= 16 {
                        break;
                    }
                }
                peak_clone.fetch_max(queued_reads.len(), Ordering::Relaxed);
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
        }
    });

    let raw = Arc::new(RawSftpSession::new(client_io));
    raw.init().await.unwrap();

    let got = read_raw_sftp_sliding_window(
        &raw,
        russh_sftp::protocol::SftpHandle::from("h0".to_string()),
        Some(total_len as u64),
        1024 * 1024,
    )
    .await
    .unwrap();
    assert_eq!(got.len(), payload.len());
    assert_eq!(
        got, payload,
        "short-read adapted sliding window must be byte-exact"
    );
    assert!(
        peak_queued_reads.load(Ordering::Relaxed) >= 2,
        "expected pipelined concurrent reads in flight, saw peak={}",
        peak_queued_reads.load(Ordering::Relaxed)
    );

    // Also verify `limit` cap works cleanly without reading full payload.
    let capped = read_raw_sftp_sliding_window(
        &raw,
        russh_sftp::protocol::SftpHandle::from("h0".to_string()),
        None,
        50 * 1024,
    )
    .await
    .unwrap();
    assert!(capped.len() > 50 * 1024);
    assert_eq!(&capped[..50 * 1024], &payload[..50 * 1024]);

    drop(raw);
    let _ = server_task.await;
}

#[test]
fn retired_ssh_handshake_cannot_publish_or_answer_prompts() {
    let sessions = SessionManager::new();
    let mut events = sessions.subscribe_prompts();
    let generation = Arc::new(AtomicU64::new(1));
    let old = sessions.prompt_requester_for("ssh".into(), Some((Arc::clone(&generation), 1)));
    let request = |id: &str| AuthPromptRequest {
        session_id: "ssh".into(),
        request_id: id.into(),
        kind: crate::ssh::types::AuthPromptKind::Password {
            host: "test".into(),
            username: "test".into(),
            retry_reason: None,
        },
    };
    let (tx, mut rx) = oneshot::channel();
    old(request("first"), tx).unwrap();
    assert_eq!(events.try_recv().unwrap().request_id, "first");
    let new = sessions.retire_ssh_prompts("ssh", &generation);
    assert!(matches!(
        rx.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
    assert!(
        sessions
            .respond_auth_prompt("first", AuthPromptResponse::Cancel)
            .is_err()
    );
    assert!(old(request("stale"), oneshot::channel().0).is_err());
    assert!(events.try_recv().is_err());
    let current = sessions.prompt_requester_for("ssh".into(), Some((generation, new)));
    current(request("next"), oneshot::channel().0).unwrap();
    assert_eq!(events.try_recv().unwrap().request_id, "next");
}
