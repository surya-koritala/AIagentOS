//! The memory syscalls after entries gained provenance: clients written
//! against the earlier request shapes keep working unchanged, and the new
//! optional fields reach the central store.

use std::sync::Arc;

use kernel::context::{MemorySource, MemoryStatus, MemoryTrust};
use kernel::syscall_server::{Syscall, SyscallServer};
use kernel::AgentKernelImpl;
use serde_json::json;
use starlings_sdk::{
    KernelClient, MemoryConsolidateRequest, MemoryQueryOptions, MemoryStoreOptions,
    MemoryUpdateOptions,
};

async fn spawn_server() -> std::net::SocketAddr {
    let kernel = Arc::new(AgentKernelImpl::new().expect("kernel"));
    let server = SyscallServer::bind(kernel, "127.0.0.1:0")
        .await
        .expect("bind");
    let addr = server.local_addr().expect("local_addr");
    tokio::spawn(server.serve());
    addr
}

/// Requests exactly as an earlier client encodes them still decode, and a
/// current client that uses no new option encodes exactly the earlier shape,
/// so it can still talk to an earlier server.
#[test]
fn earlier_request_shapes_decode_and_default_options_add_no_fields() {
    let agent = uuid::Uuid::new_v4().to_string();
    let fact = uuid::Uuid::new_v4().to_string();
    for earlier in [
        json!({"op": "memory_store", "agent_id": agent, "content": "c", "category": "fact"}),
        json!({"op": "memory_store", "agent_id": agent, "content": "c"}),
        json!({"op": "memory_query", "agent_id": agent, "query": "q"}),
        json!({"op": "memory_update", "agent_id": agent, "fact_id": fact, "content": "c"}),
        json!({"op": "memory_delete", "agent_id": agent, "fact_id": fact}),
    ] {
        let call: Syscall = serde_json::from_value(earlier.clone())
            .unwrap_or_else(|error| panic!("{earlier} no longer decodes: {error}"));
        let mut encoded = serde_json::to_value(&call).unwrap();
        // An absent optional category encodes as null in both versions.
        if earlier.get("category").is_none() {
            encoded.as_object_mut().unwrap().remove("category");
        }
        assert_eq!(encoded, earlier, "default options must not add fields");
    }
}

#[tokio::test]
async fn earlier_memory_calls_behave_as_before() {
    let addr = spawn_server().await;
    let mut client = KernelClient::connect(addr).await.expect("connect");
    let agent = client
        .create_agent("mem", "t", None, None, None)
        .await
        .unwrap();

    let id = client
        .memory_store(
            &agent,
            "api token rotates monthly",
            Some("instruction".into()),
        )
        .await
        .unwrap();
    let found = client.memory_query(&agent, "token rotates").await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, id);
    assert_eq!(found[0].content, "api token rotates monthly");
    assert_eq!(found[0].category, "Instruction");

    // A store that names no user is not a user statement.
    let entry = found[0].entry.as_ref().expect("the entry with provenance");
    assert_eq!(entry.trust, MemoryTrust::Untrusted);
    assert_eq!(entry.source, MemorySource::Import { origin: None });

    assert!(client
        .memory_update(&agent, &id, "api token rotates weekly")
        .await
        .unwrap());
    let found = client.memory_query(&agent, "token rotates").await.unwrap();
    assert_eq!(found[0].id, id, "an update keeps the id");
    assert_eq!(found[0].content, "api token rotates weekly");

    assert!(client.memory_delete(&agent, &id).await.unwrap());
    assert!(client
        .memory_query(&agent, "token rotates")
        .await
        .unwrap()
        .is_empty());
    assert!(!client.memory_delete(&agent, &id).await.unwrap());
    // The earlier delete is now a retraction: the entry is still readable.
    let kept = client.memory_show(&agent, &id).await.unwrap().unwrap();
    assert!(matches!(
        kept.entry.unwrap().status,
        MemoryStatus::Retracted { .. }
    ));
}

#[tokio::test]
async fn new_options_reach_the_central_store() {
    let addr = spawn_server().await;
    let mut client = KernelClient::connect(addr).await.expect("connect");
    let writer = client
        .create_agent("writer", "t", None, None, None)
        .await
        .unwrap();
    let reader = client
        .create_agent("reader", "t", None, None, None)
        .await
        .unwrap();

    let stated = client
        .memory_store_with(
            &writer,
            "The team deploys from the release branch",
            Some("project_note".into()),
            MemoryStoreOptions {
                scope: Some("global".into()),
                user_stated: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let guess = client
        .memory_store_with(
            &writer,
            "The release branch might be protected",
            None,
            MemoryStoreOptions {
                scope: Some("global".into()),
                confidence: Some(30),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Another agent of the tenant sees global entries, ranked and filtered.
    let all = client
        .memory_query_with(&reader, "release branch", MemoryQueryOptions::default())
        .await
        .unwrap();
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|hit| hit.score.is_some()));
    let trusted_only = client
        .memory_query_with(
            &reader,
            "release branch",
            MemoryQueryOptions {
                include_untrusted: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(trusted_only.len(), 1);
    assert_eq!(trusted_only[0].id, stated);
    let notes = client
        .memory_list(&reader, Some(vec!["project_note".into()]), None)
        .await
        .unwrap();
    assert_eq!(notes.len(), 1);
    assert!(client
        .memory_query_with(
            &reader,
            "release branch",
            MemoryQueryOptions {
                kinds: Some(vec!["not-a-kind".into()]),
                ..Default::default()
            },
        )
        .await
        .is_err());

    // Confirm, then edit as the user; history is kept.
    assert!(client.memory_confirm(&writer, &guess).await.unwrap());
    assert!(client
        .memory_update_with(
            &writer,
            &guess,
            "The release branch is protected",
            MemoryUpdateOptions {
                user_stated: Some(true),
                confidence: Some(95),
                ..Default::default()
            },
        )
        .await
        .unwrap());
    let shown = client.memory_show(&reader, &guess).await.unwrap().unwrap();
    let entry = shown.entry.unwrap();
    assert_eq!(entry.trust, MemoryTrust::Trusted);
    assert_eq!(entry.confidence, 95);
    let history = shown.history.unwrap();
    assert_eq!(
        history.len(),
        2,
        "confirmation and edit each archived a version"
    );
    assert_eq!(
        history[0].fact.content,
        "The release branch might be protected"
    );

    // Retract with a reason, restore the archived version, then erase.
    assert!(client
        .memory_retract(&writer, &guess, "no longer protected")
        .await
        .unwrap());
    assert!(client
        .memory_update_with(
            &writer,
            "",
            "",
            MemoryUpdateOptions {
                restore_history_id: Some(history[0].history_id),
                ..Default::default()
            },
        )
        .await
        .unwrap());
    let restored = client.memory_show(&writer, &guess).await.unwrap().unwrap();
    assert_eq!(restored.content, "The release branch might be protected");
    assert!(client.memory_erase(&writer, &guess).await.unwrap());
    assert!(client.memory_show(&writer, &guess).await.unwrap().is_none());

    // Import: untrusted unless imported as trusted.
    let exported = client.memory_show(&writer, &stated).await.unwrap().unwrap();
    let line = serde_json::to_value(exported.entry.unwrap()).unwrap();
    let imported = client
        .memory_import(&reader, line.clone(), false)
        .await
        .unwrap();
    let entry = client
        .memory_show(&reader, &imported)
        .await
        .unwrap()
        .unwrap()
        .entry
        .unwrap();
    assert_eq!(entry.trust, MemoryTrust::Untrusted);
    assert!(matches!(entry.source, MemorySource::Import { .. }));
    let imported = client.memory_import(&reader, line, true).await.unwrap();
    let entry = client
        .memory_show(&reader, &imported)
        .await
        .unwrap()
        .unwrap()
        .entry
        .unwrap();
    assert_eq!(entry.trust, MemoryTrust::Trusted);
}

#[tokio::test]
async fn consolidation_runs_over_the_wire() {
    let addr = spawn_server().await;
    let mut client = KernelClient::connect(addr).await.expect("connect");
    let agent = client
        .create_agent("mem", "t", None, None, None)
        .await
        .unwrap();
    for content in ["CI runs on every push", "ci runs on every push"] {
        client.memory_store(&agent, content, None).await.unwrap();
    }

    let plan = client
        .memory_consolidate(
            &agent,
            "run",
            MemoryConsolidateRequest {
                dry_run: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(plan["dry_run"], true);
    assert_eq!(plan["automatic"].as_array().unwrap().len(), 1);
    assert_eq!(
        client.memory_list(&agent, None, None).await.unwrap().len(),
        2
    );

    let report = client
        .memory_consolidate(&agent, "run", MemoryConsolidateRequest::default())
        .await
        .unwrap();
    assert_eq!(
        client.memory_list(&agent, None, None).await.unwrap().len(),
        1
    );
    assert!(report["summary"]
        .as_str()
        .unwrap()
        .contains("merged 1 groups of exact duplicates"));

    let summaries = client
        .memory_consolidate(&agent, "summaries", MemoryConsolidateRequest::default())
        .await
        .unwrap();
    assert_eq!(summaries.as_array().unwrap().len(), 1);
    let proposals = client
        .memory_consolidate(&agent, "proposals", MemoryConsolidateRequest::default())
        .await
        .unwrap();
    assert_eq!(proposals, json!([]));

    let change = report["automatic"][0]["change_id"].as_str().unwrap();
    let reverted = client
        .memory_consolidate(
            &agent,
            "revert",
            MemoryConsolidateRequest {
                change_id: Some(change.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(reverted["restored"], 2);
    assert_eq!(
        client.memory_list(&agent, None, None).await.unwrap().len(),
        2
    );

    assert!(client
        .memory_consolidate(&agent, "explode", MemoryConsolidateRequest::default())
        .await
        .is_err());
}
