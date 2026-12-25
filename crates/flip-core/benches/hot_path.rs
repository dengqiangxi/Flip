use bytes::Bytes;
use criterion::{Criterion, Throughput, black_box, criterion_group, criterion_main};

use flip_core::http_client::SseParser;
use flip_core::pty::buffer::{DEFAULT_RING_CAPACITY, SessionBuffer};
use flip_core::shell_integration::osc::{CoreOscTracker, ShellIntegrationStatus};
use flip_core::trzsz::TrzszDetector;

fn bench_session_buffer(c: &mut Criterion) {
    let mut group = c.benchmark_group("session_buffer");
    let chunk = Bytes::from(vec![b'A'; 16 * 1024]);
    group.throughput(Throughput::Bytes((chunk.len() * 64) as u64));
    group.bench_function("push_1mib_bytes_zero_double_copy", |b| {
        b.iter(|| {
            let buf = SessionBuffer::new(DEFAULT_RING_CAPACITY);
            for _ in 0..64 {
                black_box(buf.push_output_bytes(chunk.clone(), false));
            }
            black_box(buf.peek_recent_bytes(4096));
        });
    });
    group.finish();
}

fn bench_osc_tracker(c: &mut Criterion) {
    let mut group = c.benchmark_group("osc_tracker");
    let plain_line = b"2026-12-25T08:00:00Z INFO request_id=abc123 status=200 latency_ms=12 path=/api/v1/health\r\n";
    let mut payload = Vec::with_capacity(plain_line.len() * 512);
    for _ in 0..512 {
        payload.extend_from_slice(plain_line);
    }
    group.throughput(Throughput::Bytes(payload.len() as u64));
    group.bench_function("feed_44kib_plain_logs", |b| {
        let mut tracker = CoreOscTracker::new(
            "bench-sess".into(),
            None,
            ShellIntegrationStatus::Active,
        );
        b.iter(|| {
            black_box(tracker.feed(black_box(&payload)));
        });
    });
    group.finish();
}

fn bench_trzsz_detector(c: &mut Criterion) {
    let mut group = c.benchmark_group("trzsz_detector");
    let payload = vec![b'x'; 64 * 1024];
    group.throughput(Throughput::Bytes(payload.len() as u64));
    group.bench_function("scan_64kib_non_trigger", |b| {
        let mut det = TrzszDetector::new();
        b.iter(|| {
            black_box(det.feed(black_box(&payload)));
        });
    });
    group.finish();
}

fn bench_sse_parser(c: &mut Criterion) {
    let mut group = c.benchmark_group("sse_parser");
    let mut stream = Vec::new();
    for i in 0..200 {
        stream.extend_from_slice(
            format!(
                "event: content_block_delta\ndata: {{\"delta\":{{\"text\":\"chunk-{i} \"}}}}\n\n"
            )
            .as_bytes(),
        );
    }
    group.throughput(Throughput::Bytes(stream.len() as u64));
    group.bench_function("parse_200_sse_frames_chunked_64b", |b| {
        b.iter(|| {
            let mut parser = SseParser::new();
            let mut total = 0usize;
            for slice in stream.chunks(64) {
                total += parser.push(black_box(slice)).len();
            }
            total += parser.finish().len();
            black_box(total);
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_session_buffer,
    bench_osc_tracker,
    bench_trzsz_detector,
    bench_sse_parser
);
criterion_main!(benches);
