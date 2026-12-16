//! Kingfisher compatibility API for the pure Rust Vectorscan engine.
//! The optional native feature exposes the original implementation at the
//! crate root for comparison with the Rust backend in `rust`.

#[cfg(not(any(feature = "native", feature = "rust")))]
compile_error!("Enable the native or rust feature.");

#[cfg(feature = "native")]
mod native;
#[cfg(feature = "native")]
mod wrapper;

/// Rust port. Available alongside the native backend for differential testing.
#[cfg(feature = "rust")]
pub use vectorscan as rust;

#[cfg(feature = "native")]
pub use native::*;
#[cfg(all(feature = "rust", not(feature = "native")))]
pub use rust::*;
pub use vectorscan::{AsResult, Error, HyperscanErrorCode};
pub use vectorscan::{Flag, Pattern, Scan, ScanMode};
#[cfg(feature = "native")]
pub use wrapper::Scratch;

#[cfg(test)]
mod tests {
    use super::*;

    // Windows links an externally installed library instead of the vendored build.
    #[cfg(all(feature = "native", not(target_os = "windows")))]
    #[test]
    fn vendored_runtime_version() {
        assert_eq!(version().split_whitespace().next(), Some("5.4.13"));
        assert_eq!(kingfisher_vectorscan_sys::HS_PATCH, 13);
        assert_eq!(
            kingfisher_vectorscan_sys::HS_VERSION_32BIT,
            (5 << 24) | (4 << 16) | (13 << 8)
        );
    }

    #[cfg(not(feature = "native"))]
    #[test]
    fn rust_runtime_version() {
        assert!(version().starts_with("vectorscan-rust "));
        assert_eq!(rust::VECTORSCAN_VERSION, "5.4.13");
    }

    #[test]
    fn unsupported_character_class_operations_are_rejected() {
        // Exercise the 5.4.13 grammar on each backend.
        for expression in [b"[a[b]c]".as_slice(), b"[a-z&&[^aeiou]]"] {
            let pattern = Pattern::new(expression.to_vec(), Flag::default(), None);
            assert!(BlockDatabase::new(vec![pattern]).is_err());
        }
        let literal_bracket = Pattern::new(br"[a\[]".to_vec(), Flag::default(), None);
        assert!(BlockDatabase::new(vec![literal_bracket]).is_ok());
    }

    #[test]
    fn streaming_horizons_validate_mode_and_report_start() {
        let patterns = vec![Pattern::new(b"ab+c".to_vec(), Flag::SOM_LEFTMOST, Some(7))];
        for mode in [
            ScanMode::BLOCK,
            ScanMode::VECTORED,
            ScanMode::STREAM,
            ScanMode::STREAM | ScanMode::BLOCK,
            ScanMode::STREAM | ScanMode::SOM_SMALL | ScanMode::SOM_LARGE,
        ] {
            assert!(StreamingDatabase::with_mode(patterns.clone(), mode).is_err());
        }
        for horizon in [
            ScanMode::SOM_SMALL,
            ScanMode::SOM_MEDIUM,
            ScanMode::SOM_LARGE,
        ] {
            let db =
                StreamingDatabase::with_mode(patterns.clone(), ScanMode::STREAM | horizon).unwrap();
            let scanner = db.create_scanner().unwrap();
            let mut stream = scanner.open_stream().unwrap();
            let mut hits = Vec::new();
            for piece in [b"xxab".as_slice(), b"bc"] {
                stream
                    .scan(piece, |id, from, to, _| {
                        hits.push((id, from, to));
                        Scan::Continue
                    })
                    .unwrap();
            }
            stream.close(|_, _, _, _| panic!()).unwrap();
            assert_eq!(hits, [(7, 2, 6)]);
        }
    }

    #[test]
    fn block_scanning_basic() -> Result<(), Error> {
        let patterns = vec![Pattern::new(b"hello".to_vec(), Flag::default(), None)];
        let db = BlockDatabase::new(patterns)?;
        let test_basic = |scanner: &mut BlockScanner| -> Result<(), Error> {
            let mut matches = Vec::new();
            scanner.scan(b"hello hello", |id: u32, from: u64, to: u64, flags: u32| {
                matches.push((id, from, to, flags));
                Scan::Continue
            })?;
            assert_eq!(matches.as_slice(), &[(0, 0, 5, 0), (0, 0, 11, 0)]);
            Ok(())
        };

        // The clone remains usable after the original scanner goes out of scope.
        let mut scanner2 = {
            let mut scanner = BlockScanner::new(&db)?;
            test_basic(&mut scanner)?;
            scanner.clone()
        };
        test_basic(&mut scanner2)?;

        #[cfg(not(feature = "native"))]
        assert!(db.size()? <= 1000);
        #[cfg(feature = "native")]
        assert_eq!(db.size()?, 1000); // N.B. this value may change if the vectorscan code changes

        Ok(())
    }

    #[test]
    fn stream_scanning_basic() -> Result<(), Error> {
        let patterns = vec![Pattern::new(b"hello".to_vec(), Flag::default(), None)];
        let db = StreamingDatabase::new(patterns)?;
        let test_basic = |scanner: &mut StreamingScanner| -> Result<(), Error> {
            let mut scanner = scanner.open_stream()?;

            let mut matches = Vec::new();

            scanner.scan(b"hel", |id, from, to, flags| {
                matches.push((id, from, to, flags));
                Scan::Continue
            })?;
            assert_eq!(matches.as_slice(), &[]);

            scanner.scan(b"lo hello", |id, from, to, flags: u32| {
                matches.push((id, from, to, flags));
                Scan::Continue
            })?;

            let expected = &[(0, 0, 5, 0), (0, 0, 11, 0)];
            assert_eq!(matches.as_slice(), expected);

            scanner.close(|id, from, to, flags| {
                matches.push((id, from, to, flags));
                Scan::Continue
            })?;
            assert_eq!(matches.as_slice(), expected);

            #[cfg(not(feature = "native"))]
            {
                assert!(db.size()? <= 1000);
                assert!(db.stream_size()? <= 22);
            }
            #[cfg(feature = "native")]
            assert_eq!(db.size()?, 1000); // N.B. this value may change if the vectorscan code changes
            #[cfg(feature = "native")]
            assert_eq!(db.stream_size()?, 22); // N.B. this value may change if the vectorscan code changes

            Ok(())
        };

        // The clone remains usable after the original scanner goes out of scope.
        let mut scanner2 = {
            let mut scanner = StreamingScanner::new(&db)?;
            test_basic(&mut scanner)?;
            scanner.clone()
        };
        test_basic(&mut scanner2)?;

        Ok(())
    }

    #[should_panic]
    #[test]
    fn empty_database() {
        let _db = BlockDatabase::new(vec![]).unwrap();
    }

    #[cfg(not(feature = "native"))]
    #[test]
    fn clone_database() -> Result<(), Error> {
        let db = BlockDatabase::new(vec![Pattern::new(b"hello".to_vec(), Flag::default(), None)])?;
        let copies: Vec<_> = (0..100).map(|_| db.clone()).collect();
        drop(db);
        for db in copies {
            let mut hits = vec![];
            db.create_scanner()?.scan(b"hello", |_, _, to, _| {
                hits.push(to);
                Scan::Continue
            })?;
            assert_eq!(hits, [5]);
        }
        Ok(())
    }

    #[cfg(not(feature = "native"))]
    #[test]
    fn database_size() -> Result<(), Error> {
        let db = BlockDatabase::new(vec![Pattern::new(b"hello".to_vec(), Flag::default(), None)])?;
        let size = db.size()?;
        assert!((1..=1000).contains(&size));
        let archive = db.serialize()?;
        assert_eq!(CompiledDatabase::deserialize(&archive)?.size(), size);
        assert_eq!(BlockDatabase::deserialize(&archive)?.size()?, size);
        Ok(())
    }

    #[cfg(feature = "native")]
    #[test]
    fn clone_database() -> Result<(), Error> {
        let patterns = vec![Pattern::new(b"hello".to_vec(), Flag::default(), None)];

        let db = wrapper::Database::new(patterns, ScanMode::BLOCK)?;
        let _dbs: Vec<wrapper::Database> = (0..100).map(|_| db.clone()).collect();
        drop(db);
        Ok(())
    }

    #[cfg(feature = "native")]
    #[test]
    fn database_size() -> Result<(), Error> {
        let patterns = vec![Pattern::new(b"hello".to_vec(), Flag::default(), None)];

        let db = wrapper::Database::new(patterns, ScanMode::BLOCK)?;
        let db_size = db.size()?;
        assert_eq!(db_size, 1000); // N.B. this value may change if the vectorscan code changes

        let sdb = db.serialize()?;
        let sdb_size = sdb.deserialized_size()?;
        assert_eq!(db_size, sdb_size);

        let db2 = sdb.deserialize()?;
        let db2_size = db2.size()?;
        assert_eq!(db2_size, db_size);

        Ok(())
    }

    #[test]
    fn stream_size() -> Result<(), Error> {
        let patterns = vec![
            Pattern::new(b"hello".to_vec(), Flag::default(), None),
            Pattern::new(b"world".to_vec(), Flag::default(), None),
            Pattern::new(b"hello.*world".to_vec(), Flag::default(), None),
        ];

        #[cfg(feature = "native")]
        let db = wrapper::Database::new(patterns, ScanMode::STREAM)?;
        #[cfg(not(feature = "native"))]
        let db = StreamingDatabase::new(patterns)?;
        let db_size = db.size()?;
        #[cfg(not(feature = "native"))]
        assert!((1..=5432).contains(&db_size));
        #[cfg(feature = "native")]
        assert_eq!(db_size, 5432); // N.B. this value may change if the vectorscan code changes

        let stream_size = db.stream_size()?;
        #[cfg(not(feature = "native"))]
        assert!((1..=39).contains(&stream_size));
        #[cfg(feature = "native")]
        assert_eq!(stream_size, 39); // N.B. this value may change if the vectorscan code changes

        Ok(())
    }

    #[test]
    fn test_pattern_with_flags() -> Result<(), Error> {
        let patterns = vec![
            Pattern::new(b"HELLO".to_vec(), Flag::CASELESS, Some(0)),
            Pattern::new(
                b"w[o0]rld".to_vec(),
                Flag::CASELESS | Flag::SOM_LEFTMOST,
                Some(1),
            ),
        ];
        let db = BlockDatabase::new(patterns)?;
        let mut scanner = BlockScanner::new(&db)?;

        let mut matches = Vec::new();
        scanner.scan(b"hello W0RLD", |id, from, to, flags| {
            matches.push((id, from, to, flags));
            Scan::Continue
        })?;

        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0], (0, 0, 5, 0)); // matches "hello"
        assert_eq!(matches[1], (1, 6, 11, 0)); // matches "W0RLD"

        Ok(())
    }

    #[test]
    fn test_early_termination() -> Result<(), Error> {
        let patterns = vec![
            Pattern::new(b"test".to_vec(), Flag::default(), None),
            Pattern::new(b"pattern".to_vec(), Flag::default(), None),
        ];
        let db = BlockDatabase::new(patterns)?;
        let mut scanner = BlockScanner::new(&db)?;

        let mut match_count = 0;
        scanner.scan(b"test pattern test pattern", |_id, _from, _to, _flags| {
            match_count += 1;
            Scan::Continue
        })?;
        assert_eq!(match_count, 4);

        let mut match_count = 0;
        scanner.scan(b"test pattern test pattern", |_id, _from, _to, _flags| {
            match_count += 1;
            if match_count >= 2 {
                Scan::Terminate
            } else {
                Scan::Continue
            }
        })?;

        assert_eq!(match_count, 2); // Should stop after 2 matches
        Ok(())
    }

    #[test]
    fn test_pattern_compilation_errors() -> Result<(), Error> {
        // Test invalid regex syntax
        let result = BlockDatabase::new(vec![Pattern::new(b"[".to_vec(), Flag::default(), None)]);
        let err = result.expect_err("Expected error but got success");
        assert!(matches!(err, Error::HyperscanCompile(..)));

        // Test unsupported regex features
        let result = BlockDatabase::new(vec![
            Pattern::new(b"(?R)".to_vec(), Flag::default(), None), // Recursive patterns not supported
        ]);
        let err = result.expect_err("Expected error but got success");
        assert!(matches!(err, Error::HyperscanCompile(..)));

        // Test empty pattern
        let result = BlockDatabase::new(vec![Pattern::new(b"".to_vec(), Flag::default(), None)]);
        let err = result.expect_err("Expected error but got success");
        assert!(matches!(err, Error::HyperscanCompile(..)));

        // Test pattern with null bytes
        let result = BlockDatabase::new(vec![Pattern::new(
            b"test\0pattern".to_vec(),
            Flag::default(),
            None,
        )]);
        let err = result.expect_err("Expected error but got success");
        assert!(matches!(err, Error::Nul(_)));

        Ok(())
    }
}
