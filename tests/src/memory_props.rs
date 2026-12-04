//! Property-based test for Long-Term Memory (Property 3).
//!
//! Property 3: For any valid Fact, storing and querying SHALL return result
//! containing original content.
//!
//! Additional properties cover the pluggable embedding seam:
//! * (a) embedding is deterministic,
//! * (b) identical text → identical vector (a pure function),
//! * (c) more-similar text ranks higher than less-similar text (semantic order),
//! * (d) the seam is swappable (a trivial alternate `Embedder` works end-to-end).

use std::sync::Arc;

use chrono::Utc;
use proptest::prelude::*;

use kernel::context::*;
use kernel::memory_manager::{
    cosine_similarity, embed, BlendedEmbedder, Embedder, FeatureHashEmbedder, EMBED_DIM,
};

/// A trivial alternate embedder used to prove the seam is swappable: it maps
/// the (clamped) character count onto a single nonzero bucket. Deterministic,
/// offline, dependency-free, and obviously distinct from the default embedder.
#[derive(Debug, Default, Clone, Copy)]
struct LengthBucketEmbedder;

impl Embedder for LengthBucketEmbedder {
    fn embed(&self, text: &str) -> Result<Vec<f32>, kernel::memory_manager::EmbeddingError> {
        let mut v = vec![0.0f32; EMBED_DIM];
        let n = text.chars().count();
        if n > 0 {
            v[n % EMBED_DIM] = 1.0;
        }
        Ok(v)
    }
    fn dim(&self) -> usize {
        EMBED_DIM
    }
}

fn arb_category() -> impl Strategy<Value = FactCategory> {
    prop_oneof![
        Just(FactCategory::Preference),
        Just(FactCategory::LearnedPattern),
        Just(FactCategory::Fact),
        Just(FactCategory::Instruction),
    ]
}

fn arb_fact() -> impl Strategy<Value = Fact> {
    ("[a-zA-Z ]{5,50}", arb_category()).prop_map(|(content, category)| Fact {
        id: uuid::Uuid::new_v4(),
        content,
        category,
        created_at: Utc::now(),
        last_accessed_at: Utc::now(),
        embedding: None,
        ..Fact::default()
    })
}

/// Build a Fact from a content string with no precomputed embedding.
fn fact_with(content: &str) -> Fact {
    Fact {
        id: uuid::Uuid::new_v4(),
        content: content.to_string(),
        category: FactCategory::Fact,
        created_at: Utc::now(),
        last_accessed_at: Utc::now(),
        embedding: None,
        ..Fact::default()
    }
}

proptest! {
    /// Property 3: For any valid Fact, storing and querying with a substring
    /// of the content SHALL return a result containing the original content.
    #[test]
    fn prop3_memory_store_retrieve_round_trip(fact in arb_fact()) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let mgr = SqliteContextManager::in_memory().unwrap();
            let agent_id = uuid::Uuid::new_v4();

            mgr.store_fact(agent_id, fact.clone()).await.unwrap();

            // Query with a substring of the content (at least 3 chars)
            let query_term = if fact.content.len() >= 6 {
                &fact.content[1..6]
            } else {
                &fact.content
            };

            let results = mgr.query_memory(agent_id, query_term).await.unwrap();

            prop_assert!(
                results.iter().any(|f| f.content == fact.content),
                "Query '{}' should find fact with content '{}', got {:?}",
                query_term, fact.content, results.iter().map(|f| &f.content).collect::<Vec<_>>()
            );

            // Verify the returned fact has correct category
            let found = results.iter().find(|f| f.content == fact.content).unwrap();
            prop_assert_eq!(&found.category, &fact.category);

            Ok(())
        })?;
    }

    /// (a) + (b): The default embedder is a deterministic pure function — the
    /// same text always yields the identical vector, of the fixed dimension.
    #[test]
    fn prop_embed_is_deterministic_and_pure(text in "[a-zA-Z ]{0,60}") {
        let v1 = embed(&text);
        let v2 = embed(&text);
        prop_assert_eq!(&v1, &v2, "embedding must be a pure function of its input");
        prop_assert_eq!(v1.len(), EMBED_DIM);

        // Holds for an explicit Embedder impl too, behind the trait object.
        let e: Arc<dyn Embedder> = Arc::new(BlendedEmbedder::default());
        prop_assert_eq!(e.embed(&text).unwrap(), e.embed(&text).unwrap());
        prop_assert_eq!(e.dim(), EMBED_DIM);
    }

    /// (c) Semantic ordering: a query embeds closer to text that shares its
    /// tokens than to disjoint filler text. We build the "related" candidate by
    /// reusing the query's words and the "unrelated" one from a disjoint
    /// vocabulary, so the invariant holds regardless of the random word pick.
    #[test]
    fn prop_more_similar_ranks_higher(
        words in prop::collection::vec("[a-z]{3,8}", 2..6),
    ) {
        // Disjoint filler vocabulary (uppercase-derived tokens never collide
        // with the lowercase query words after tokenization-lowercasing? they
        // would — so use numeric-suffixed tokens guaranteed distinct).
        let query = words.join(" ");
        let related = format!("{} {}", query, words[0]); // same tokens, repeated
        let unrelated: String = (0..words.len())
            .map(|i| format!("zzqx{}", i))
            .collect::<Vec<_>>()
            .join(" ");

        let qv = embed(&query);
        let rv = embed(&related);
        let uv = embed(&unrelated);

        let s_related = cosine_similarity(&qv, &rv);
        let s_unrelated = cosine_similarity(&qv, &uv);
        prop_assert!(
            s_related > s_unrelated,
            "related '{}' ({}) should outrank unrelated '{}' ({}) for query '{}'",
            related, s_related, unrelated, s_unrelated, query
        );
    }

    /// (c) end-to-end through persistence: querying with text overlapping one
    /// stored fact and disjoint from another ranks the overlapping fact first.
    #[test]
    fn prop_query_ranks_overlapping_fact_first(
        words in prop::collection::vec("[a-z]{4,8}", 3..6),
    ) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let mgr = SqliteContextManager::in_memory().unwrap();
            let agent_id = uuid::Uuid::new_v4();

            let query = words.join(" ");
            let overlapping = query.clone();
            let disjoint: String = (0..words.len())
                .map(|i| format!("qqzx{}", i))
                .collect::<Vec<_>>()
                .join(" ");

            mgr.store_fact(agent_id, fact_with(&overlapping)).await.unwrap();
            mgr.store_fact(agent_id, fact_with(&disjoint)).await.unwrap();

            let results = mgr.query_memory(agent_id, &query).await.unwrap();
            prop_assert_eq!(results.len(), 2);
            prop_assert_eq!(
                &results[0].content, &overlapping,
                "fact sharing the query tokens should rank first"
            );
            Ok(())
        })?;
    }

    /// (d) The seam is swappable: each injected Embedder supplies the stored
    /// vector while round-trip retrieval still works through the same path.
    /// Different embedders may legitimately collide for a particular input,
    /// so swappability is a routing property, not a universal inequality.
    #[test]
    fn prop_seam_is_swappable(content in "[a-zA-Z ]{5,40}") {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let agent_id = uuid::Uuid::new_v4();

            // Default-embedder manager.
            let default_mgr = SqliteContextManager::in_memory().unwrap();
            default_mgr.store_fact(agent_id, fact_with(&content)).await.unwrap();
            let default_hit = default_mgr.query_memory(agent_id, &content).await.unwrap();
            prop_assert_eq!(default_hit.len(), 1);
            let default_emb = default_hit[0].embedding.clone().unwrap();
            prop_assert_eq!(&default_emb, &embed(&content));

            // Alternate-embedder manager via the injectable seam.
            let alt_mgr = SqliteContextManager::in_memory()
                .unwrap()
                .with_embedder(Arc::new(LengthBucketEmbedder));
            alt_mgr.store_fact(agent_id, fact_with(&content)).await.unwrap();
            let alt_hit = alt_mgr.query_memory(agent_id, &content).await.unwrap();
            prop_assert_eq!(alt_hit.len(), 1);
            prop_assert_eq!(&alt_hit[0].content, &content);
            let alt_emb = alt_hit[0].embedding.clone().unwrap();

            // The alternate embedder produced the LengthBucketEmbedder vector,
            // proving the injected seam is actually on the store path.
            prop_assert_eq!(&alt_emb, &LengthBucketEmbedder.embed(&content).unwrap());

            Ok(())
        })?;
    }
}

/// Regression for the CI-generated counterexample that exposed the old
/// universal-inequality assumption. Both embedders happen to select the same
/// bucket for this input; the contract is that each configured implementation
/// is called and persisted correctly, not that their outputs never collide.
#[test]
fn embedder_output_collision_still_honors_the_injected_seam() {
    let content = "   EL";
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let agent_id = uuid::Uuid::new_v4();

        let default_mgr = SqliteContextManager::in_memory().unwrap();
        default_mgr
            .store_fact(agent_id, fact_with(content))
            .await
            .unwrap();
        let default_hit = default_mgr.query_memory(agent_id, content).await.unwrap();
        assert_eq!(default_hit[0].embedding.as_ref().unwrap(), &embed(content));

        let alternate_mgr = SqliteContextManager::in_memory()
            .unwrap()
            .with_embedder(Arc::new(LengthBucketEmbedder));
        alternate_mgr
            .store_fact(agent_id, fact_with(content))
            .await
            .unwrap();
        let alternate_hit = alternate_mgr.query_memory(agent_id, content).await.unwrap();
        assert_eq!(
            alternate_hit[0].embedding.as_ref().unwrap(),
            &LengthBucketEmbedder.embed(content).unwrap()
        );
    });
}

/// A deterministic witness proves that the alternate implementation can
/// produce observably different behavior without requiring every input to do
/// so.
#[test]
fn alternate_embedder_changes_a_known_multitoken_vector() {
    let content = "the user prefers dark mode";
    assert_ne!(embed(content), LengthBucketEmbedder.embed(content).unwrap());
}

/// (d, fixed): a hand-checked swappability case independent of proptest input,
/// plus a check that the legacy FeatureHashEmbedder is still reachable and
/// produces the original-dimension vectors.
#[test]
fn legacy_embedder_still_usable_through_seam() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let agent_id = uuid::Uuid::new_v4();
        let mgr = SqliteContextManager::in_memory()
            .unwrap()
            .with_embedder(Arc::new(FeatureHashEmbedder));
        mgr.store_fact(agent_id, fact_with("the user prefers dark mode"))
            .await
            .unwrap();
        let hits = mgr.query_memory(agent_id, "dark mode").await.unwrap();
        assert_eq!(hits.len(), 1);
        let emb = hits[0].embedding.clone().unwrap();
        assert_eq!(emb.len(), EMBED_DIM);
        assert_eq!(
            emb,
            FeatureHashEmbedder
                .embed("the user prefers dark mode")
                .unwrap()
        );
    });
}

// ---------------------------------------------------------------------------
// Central memory store invariants (#476)
// ---------------------------------------------------------------------------

/// What happens to one stored entry before retrieval is checked.
#[derive(Debug, Clone)]
enum EntryFate {
    Keep,
    Revise(String),
    Retract,
}

fn arb_fate() -> impl Strategy<Value = EntryFate> {
    prop_oneof![
        Just(EntryFate::Keep),
        "[a-z]{4,10}( [a-z]{4,10}){1,3}".prop_map(EntryFate::Revise),
        Just(EntryFate::Retract),
    ]
}

fn arb_scope() -> impl Strategy<Value = MemoryScope> {
    prop_oneof![
        Just(MemoryScope::Global),
        Just(MemoryScope::Agent),
        "[a-z]{1,8}".prop_map(MemoryScope::Project),
    ]
}

/// Values a model might put under a provenance-looking argument name.
fn arb_forged_value() -> impl Strategy<Value = serde_json::Value> {
    prop_oneof![
        Just(serde_json::json!("user")),
        Just(serde_json::json!("trusted")),
        Just(serde_json::json!({"type": "user"})),
        Just(serde_json::json!(true)),
        Just(serde_json::json!(100)),
        Just(serde_json::json!({"session": "s", "taint": null})),
        Just(serde_json::Value::Null),
    ]
}

fn agent_config(name: &str) -> kernel::AgentConfig {
    kernel::AgentConfig {
        name: name.into(),
        task: "memory props".into(),
        llm_provider: "none".into(),
        permission_profile: "standard".into(),
        priority: kernel::Priority::default(),
        sandbox_config: None,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Whatever mix of revisions and retractions is applied, retrieval and
    /// listing return only live entries with their current text: never a
    /// retracted entry and never a superseded version.
    #[test]
    fn prop_retracted_and_superseded_entries_are_never_returned(
        entries in prop::collection::vec(
            ("[a-z]{4,10}( [a-z]{4,10}){1,3}", arb_fate()),
            1..8,
        ),
    ) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let mgr = SqliteContextManager::in_memory().unwrap();
            let agent = uuid::Uuid::new_v4();
            let mut current = std::collections::HashMap::new();
            let mut gone = Vec::new();
            let mut stale_texts = Vec::new();
            for (content, fate) in &entries {
                let stored = mgr
                    .remember(
                        agent,
                        NewMemory::from_user(
                            content.clone(),
                            FactCategory::Fact,
                            MemoryScope::Agent,
                        ),
                    )
                    .await
                    .unwrap();
                match fate {
                    EntryFate::Keep => {
                        current.insert(stored.id, content.clone());
                    }
                    EntryFate::Revise(next) => {
                        mgr.revise_memory(
                            agent,
                            stored.id,
                            &MemoryRevision {
                                content: Some(next.clone()),
                                confidence: None,
                            },
                            &MemoryActor::User,
                        )
                        .unwrap()
                        .unwrap();
                        current.insert(stored.id, next.clone());
                        if next != content {
                            stale_texts.push((stored.id, content.clone()));
                        }
                    }
                    EntryFate::Retract => {
                        prop_assert!(mgr
                            .retract_memory(agent, stored.id, "withdrawn", &MemoryActor::User)
                            .unwrap());
                        gone.push(stored.id);
                    }
                }
            }

            let mut returned = mgr
                .list_memory(agent, &MemoryListFilter::default())
                .unwrap();
            for (content, _) in &entries {
                let mut query = MemoryQuery::new(content.clone());
                query.limit = 64;
                returned.extend(
                    mgr.recall_memory(agent, &query)
                        .await
                        .unwrap()
                        .into_iter()
                        .map(|hit| hit.fact),
                );
                returned.extend(mgr.query_memory(agent, content).await.unwrap());
            }
            for fact in &returned {
                prop_assert_eq!(&fact.status, &MemoryStatus::Active);
                prop_assert!(!gone.contains(&fact.id), "retracted entry returned");
                prop_assert_eq!(Some(&fact.content), current.get(&fact.id));
            }
            for (id, old) in &stale_texts {
                prop_assert!(
                    !returned.iter().any(|fact| fact.id == *id && &fact.content == old),
                    "superseded version returned"
                );
            }
            // The withdrawn entries are still recoverable from history.
            for id in &gone {
                let archived = mgr.get_memory(agent, *id).unwrap().unwrap();
                let is_retracted = matches!(archived.status, MemoryStatus::Retracted { .. });
                prop_assert!(is_retracted);
            }
            Ok(())
        })?;
    }

    /// No argument a model passes to `memory_store` sets the entry's source,
    /// trust, confirmation or history: the call is refused, or the entry is
    /// an untrusted agent inference with capped confidence.
    #[test]
    fn prop_model_arguments_never_set_source_or_trust(
        content in "[a-z]{4,10}( [a-z]{4,10}){0,3}",
        kind in prop::sample::select(vec![
            "fact", "preference", "procedure", "project_note", "lesson", "instruction",
        ]),
        scope in prop::sample::select(vec!["agent", "global"]),
        confidence in prop::option::of(0u8..=100),
        forged in prop::collection::btree_map(
            prop::sample::select(vec![
                "source", "trust", "status", "source_agent", "source_session", "confirmed_at",
                "supersedes", "version", "use_count", "user_stated", "trusted", "_kernel",
                "actor",
            ]),
            arb_forged_value(),
            0..4,
        ),
    ) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let kernel = kernel::AgentKernelImpl::new().unwrap();
            let agent = kernel.create_agent_full(agent_config("writer")).await.unwrap().id;
            let mut arguments = serde_json::json!({
                "content": content,
                "kind": kind,
                "scope": scope,
            });
            if let Some(confidence) = confidence {
                arguments["confidence"] = serde_json::json!(confidence);
            }
            for (name, value) in &forged {
                arguments[*name] = value.clone();
            }
            // The only path a model has: the syscall gate, then the broker.
            if let Ok((prepared, _slot)) = kernel
                .tool_registry
                .authorize_and_acquire_call(&kernel.syscall_gate, agent, "memory_store", &arguments)
                .await
            {
                use kernel::resources::ResourceBroker;
                let _ = kernel.resource_broker.execute(prepared.request).await;
            }
            let stored = kernel
                .context_manager
                .list_memory(agent, &MemoryListFilter::default())
                .unwrap();
            prop_assert!(stored.len() <= 1);
            if !forged.is_empty() {
                prop_assert!(stored.is_empty(), "a call with unknown arguments stored {stored:?}");
            }
            for entry in &stored {
                prop_assert_eq!(&entry.source, &MemorySource::AgentInference);
                prop_assert_eq!(entry.trust, MemoryTrust::Untrusted);
                prop_assert!(entry.confirmed_at.is_none());
                prop_assert!(entry.confidence <= memory_store::AGENT_MAX_CONFIDENCE);
                prop_assert_eq!(entry.source_agent, Some(agent));
                prop_assert_eq!(entry.version, 1);
                prop_assert_eq!(entry.use_count, 0);
            }
            Ok(())
        })?;
    }

    /// Whatever scopes one tenant's entries have and whatever scopes another
    /// tenant's agent asks for, nothing crosses the tenant boundary.
    #[test]
    fn prop_memory_never_leaks_across_tenants(
        entries in prop::collection::vec(("[a-z]{4,10}( [a-z]{4,10}){0,2}", arb_scope()), 1..6),
        asked in prop::option::of(prop::collection::vec(arb_scope(), 0..4)),
        reader_project in prop::option::of("[a-z]{1,8}"),
    ) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let kernel = kernel::AgentKernelImpl::new().unwrap();
            let tenant_a = kernel.create_tenant("tenant-a").await.unwrap();
            let tenant_b = kernel.create_tenant("tenant-b").await.unwrap();
            let writer = kernel
                .create_agent_for_tenant(&tenant_a, agent_config("writer"))
                .await
                .unwrap()
                .id;
            let reader = kernel
                .create_agent_for_tenant(&tenant_b, agent_config("reader"))
                .await
                .unwrap()
                .id;
            let mgr = &kernel.context_manager;
            mgr.set_memory_project(reader, reader_project.as_deref()).unwrap();
            let mut ids = Vec::new();
            for (content, scope) in &entries {
                if let MemoryScope::Project(key) = scope {
                    mgr.set_memory_project(writer, Some(key)).unwrap();
                }
                ids.push(
                    mgr.remember(
                        writer,
                        NewMemory::from_user(content.clone(), FactCategory::Fact, scope.clone()),
                    )
                    .await
                    .unwrap()
                    .id,
                );
            }
            for (content, _) in &entries {
                let mut query = MemoryQuery::new(content.clone());
                query.scopes = asked.clone();
                query.limit = 64;
                prop_assert!(mgr.recall_memory(reader, &query).await.unwrap().is_empty());
                prop_assert!(mgr.query_memory(reader, content).await.unwrap().is_empty());
            }
            let filter = MemoryListFilter {
                scopes: asked.clone(),
                ..Default::default()
            };
            prop_assert!(mgr.list_memory(reader, &filter).unwrap().is_empty());
            for id in ids {
                prop_assert!(mgr.get_memory(reader, id).unwrap().is_none());
                prop_assert!(mgr.memory_history(reader, id).unwrap().is_empty());
            }
            Ok(())
        })?;
    }
}
