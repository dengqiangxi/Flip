use std::path::PathBuf;
use std::sync::Arc;

use flip_core::pty::LocalPtyOptions;
use flip_core::session::{
    MAX_MEDIA_PREVIEW_BYTES, MediaPreviewKind, SessionManager, classify_media_extension,
    read_local_media_preview_file,
};

fn repo_icon_png(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../src-tauri/icons")
        .join(name)
}

#[test]
fn local_media_preview_validates_png_pdf_svg_magic_and_enforces_size_limit() {
    assert_eq!(MAX_MEDIA_PREVIEW_BYTES, 50 * 1024 * 1024);
    assert_eq!(
        classify_media_extension("/tmp/shot@2x.PNG"),
        Some(MediaPreviewKind::Image)
    );
    assert_eq!(
        classify_media_extension("/tmp/photo.heic"),
        Some(MediaPreviewKind::Image)
    );
    assert_eq!(
        classify_media_extension("/tmp/spec.PDF"),
        Some(MediaPreviewKind::Pdf)
    );
    assert_eq!(classify_media_extension("/tmp/app.rs"), None);

    // 1. Real PNG from repo icons
    let png_path = repo_icon_png("128x128@2x.png");
    let png = read_local_media_preview_file(png_path.to_str().unwrap(), MAX_MEDIA_PREVIEW_BYTES)
        .expect("real PNG must succeed");
    assert_eq!(png.media_kind, MediaPreviewKind::Image);
    assert_eq!(png.mime_type, "image/png");
    assert!(png.size_bytes > 1024);
    assert_eq!(png.bytes.len(), png.size_bytes);

    let tmp = std::env::temp_dir().join(format!("flip_media_preview_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create temp dir");

    // 2. Valid PDF
    let pdf_path = tmp.join("report.pdf");
    std::fs::write(&pdf_path, b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n").unwrap();
    let pdf = read_local_media_preview_file(pdf_path.to_str().unwrap(), MAX_MEDIA_PREVIEW_BYTES)
        .expect("valid PDF must succeed");
    assert_eq!(pdf.media_kind, MediaPreviewKind::Pdf);
    assert_eq!(pdf.mime_type, "application/pdf");

    // 3. Valid SVG
    let svg_path = tmp.join("diagram.svg");
    std::fs::write(
        &svg_path,
        b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
    )
    .unwrap();
    let svg = read_local_media_preview_file(svg_path.to_str().unwrap(), MAX_MEDIA_PREVIEW_BYTES)
        .expect("valid SVG must succeed");
    assert_eq!(svg.media_kind, MediaPreviewKind::Image);
    assert_eq!(svg.mime_type, "image/svg+xml");

    // 3b. Symlinks whose targets lack file extensions still resolve and preserve display filename
    #[cfg(unix)]
    {
        let svg_blob = tmp.join("content_blob_svg");
        std::fs::write(
            &svg_blob,
            b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 10 10\"></svg>",
        )
        .unwrap();
        let svg_link = tmp.join("linked_diagram.svg");
        std::os::unix::fs::symlink(&svg_blob, &svg_link).unwrap();
        let linked_svg =
            read_local_media_preview_file(svg_link.to_str().unwrap(), MAX_MEDIA_PREVIEW_BYTES)
                .expect("symlinked SVG without target extension must succeed");
        assert_eq!(linked_svg.media_kind, MediaPreviewKind::Image);
        assert_eq!(linked_svg.mime_type, "image/svg+xml");
        assert_eq!(linked_svg.file_name, "linked_diagram.svg");

        let png_blob = tmp.join("content_blob_png");
        std::fs::copy(&png_path, &png_blob).unwrap();
        let png_link = tmp.join("latest_shot.png");
        std::os::unix::fs::symlink(&png_blob, &png_link).unwrap();
        let linked_png =
            read_local_media_preview_file(png_link.to_str().unwrap(), MAX_MEDIA_PREVIEW_BYTES)
                .expect("symlinked PNG without target extension must succeed");
        assert_eq!(linked_png.media_kind, MediaPreviewKind::Image);
        assert_eq!(linked_png.mime_type, "image/png");
        assert_eq!(linked_png.file_name, "latest_shot.png");
    }

    // 4. Spoofed extensions must be rejected
    let fake_png = tmp.join("not_really.png");
    std::fs::write(&fake_png, b"hello plain text pretending to be png").unwrap();
    assert!(
        read_local_media_preview_file(fake_png.to_str().unwrap(), MAX_MEDIA_PREVIEW_BYTES).is_err()
    );

    let pdf_as_png = tmp.join("pdf_disguised.png");
    std::fs::write(&pdf_as_png, b"%PDF-1.7\n%%EOF\n").unwrap();
    assert!(
        read_local_media_preview_file(pdf_as_png.to_str().unwrap(), MAX_MEDIA_PREVIEW_BYTES)
            .is_err()
    );

    let png_as_pdf = tmp.join("png_disguised.pdf");
    std::fs::write(&png_as_pdf, b"\x89PNG\r\n\x1a\n0000").unwrap();
    assert!(
        read_local_media_preview_file(png_as_pdf.to_str().unwrap(), MAX_MEDIA_PREVIEW_BYTES)
            .is_err()
    );

    // 5. Enforces byte size limit (e.g. 4 KiB custom cap AND hard 50 MiB cap)
    let big_png = tmp.join("over_limit.png");
    let mut big_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    big_bytes.resize(8192, 0x42);
    std::fs::write(&big_png, &big_bytes).unwrap();
    let err = read_local_media_preview_file(big_png.to_str().unwrap(), 4096)
        .expect_err("file over limit must be rejected");
    assert!(
        err.to_string().contains("4 KiB"),
        "expected 4 KiB limit error, got {err}"
    );

    // Sparse file > 50 MiB rejected immediately by stat check without allocating 50 MiB
    let huge_pdf = tmp.join("over_50m.pdf");
    {
        let f = std::fs::File::create(&huge_pdf).unwrap();
        f.set_len((MAX_MEDIA_PREVIEW_BYTES as u64) + 1024).unwrap();
    }
    let err_50m =
        read_local_media_preview_file(huge_pdf.to_str().unwrap(), MAX_MEDIA_PREVIEW_BYTES)
            .expect_err("file > 50 MiB must be rejected");
    assert!(
        err_50m.to_string().contains("50 MiB"),
        "expected 50 MiB error, got {err_50m}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn session_manager_reads_local_image_and_pdf_preview() {
    let mgr = Arc::new(SessionManager::new());
    let info = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/bash".into()),
            cols: 80,
            rows: 24,
            enable_shell_integration: false,
            ..Default::default()
        })
        .expect("spawn local session");

    let png_path = repo_icon_png("32x32.png");
    let payload = mgr
        .read_session_media_preview(
            &info.session_id,
            png_path.to_str().unwrap(),
            MAX_MEDIA_PREVIEW_BYTES,
        )
        .await
        .expect("session media preview for PNG must succeed");
    assert_eq!(payload.media_kind, MediaPreviewKind::Image);
    assert_eq!(payload.mime_type, "image/png");
    assert!(!payload.bytes.is_empty());

    mgr.close_session(&info.session_id).expect("close session");
}
