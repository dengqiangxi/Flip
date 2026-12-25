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
