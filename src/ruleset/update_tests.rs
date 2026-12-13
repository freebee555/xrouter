use super::*;
use std::fs;

const FIRST: &[u8] = br#"{"version":2,"rules":[{"domain":"one.test"}]}"#;
const SECOND: &[u8] = br#"{"version":2,"rules":[{"domain":"two.test"}]}"#;

fn remote(name: &str) -> RuleSetConfig {
    RuleSetConfig {
        name: name.into(),
        source: format!("https://example.org/{name}"),
        format: "json".into(),
        remote: true,
        action: RuleAction::proxy(),
    }
}

fn fetch(data: &'static [u8]) -> RemoteFetchFn {
    Arc::new(move |_| Box::pin(async move { Ok(data.to_vec()) }))
}

#[tokio::test]
async fn invalid_updates_and_commit_failure_keep_active_rules() {
    let dir = std::env::temp_dir().join(format!("xrouter-update-{}", rand::random::<u64>()));
    let cache = dir.to_str().unwrap();
    let cfg = remote("test");
    let path = rule_cache_file_path(cache, &cfg);
    let backup = format!("{path}.bak");
    let rm = RuleManager::new();
    rm.load_initial(std::slice::from_ref(&cfg), cache);
    rm.set_fetcher(fetch(FIRST));
    assert!(rm.update_all(true).await[0].loaded);
    assert!(rm.match_target("one.test", 443, "tcp").is_some());
    for bad in [
        b"{".as_slice(),
        br#"{"version":2,"rules":[]}"#,
        br#"{"version":2,"rules":[{"process_name":"foo"}]}"#,
    ] {
        rm.set_fetcher(fetch(bad));
        let st = rm.update_all(true).await;
        assert!(!st[0].last_error.is_empty());
        assert_eq!(st[0].hit_count, 1);
        assert_eq!(fs::read(&path).unwrap(), FIRST);
    }
    fs::create_dir(&backup).unwrap();
    rm.set_fetcher(fetch(SECOND));
    let st = rm.update_all(true).await;
    assert!(st[0].last_error.contains("commit"));
    assert!(rm.match_target("one.test", 443, "tcp").is_some());
    assert_eq!(fs::read(&path).unwrap(), FIRST);
    fs::remove_dir(&backup).unwrap();
    for expected_change in [true, false] {
        let (statuses, started, changed) = rm.try_update_with_changes(true).await;
        assert!(started && statuses[0].last_error.is_empty());
        assert_eq!(changed, expected_change);
        assert_eq!(fs::read(&path).unwrap(), SECOND);
        assert_eq!(fs::read(&backup).unwrap(), FIRST);
    }
    assert_eq!(fs::read_dir(cache).unwrap().count(), 2);
    fs::write(&path, b"bad").unwrap();
    let restarted = RuleManager::new();
    restarted.load_initial(&[cfg], cache);
    assert!(restarted.match_target("one.test", 443, "tcp").is_some());
    assert_eq!(fs::read(&path).unwrap(), FIRST);
    assert_eq!(fs::read(&backup).unwrap(), FIRST);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn cancelling_batch_discards_prepared_updates() {
    let dir = std::env::temp_dir().join(format!("xrouter-cancel-{}", rand::random::<u64>()));
    let cache = dir.to_str().unwrap();
    let cfg = remote("fast");
    let path = rule_cache_file_path(cache, &cfg);
    write_rule_cache_atomic(&path, FIRST).unwrap();
    let rm = RuleManager::new();
    rm.load_initial(&[cfg, remote("slow")], cache);
    rm.set_fetcher(Arc::new(|url| {
        Box::pin(async move {
            if url.ends_with("slow") {
                std::future::pending::<()>().await;
            }
            Ok(SECOND.to_vec())
        })
    }));
    {
        let mut batch = Box::pin(rm.update_all(true));
        tokio::select! {
            _ = &mut batch => panic!("slow download finished"),
            _ = tokio::time::timeout(Duration::from_secs(5), async {
                while fs::read_dir(cache).unwrap().count() < 3 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }) => assert!(fs::read_dir(cache).unwrap().count() >= 3),
        }
        assert!(!rm.try_update_all(true).await.1);
    }
    assert_eq!(fs::read(&path).unwrap(), FIRST);
    assert!(rm.match_target("one.test", 443, "tcp").is_some());
    rm.set_fetcher(fetch(SECOND));
    assert!(rm.try_update_all(true).await.1);
    assert_eq!(fs::read(&path).unwrap(), SECOND);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rejects_incomplete_or_corrupt_srs_streams() {
    let mut data = srs::encode_test_srs(&["one.test".into()], &[], &[], &[]);
    assert!(parse_ruleset_bytes(&data, "").is_ok());
    assert!(parse_ruleset_bytes(&data[..data.len() - 1], "").is_err());
    data.push(0);
    assert!(parse_ruleset_bytes(&data, "").is_err());
    data.pop();
    *data.last_mut().unwrap() ^= 1;
    assert!(parse_ruleset_bytes(&data, "").is_err());
}
