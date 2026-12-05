//! The surface parity matrix (#487).
//!
//! Every surface crate declares what it can do. This suite collects the
//! declarations, refuses ones that are not fit to publish, and keeps
//! `docs/PARITY.md` equal to what they render. Regenerate the file with
//! `STARLINGS_UPDATE_PARITY=1 cargo test --package integration-tests surface_parity`.

use starlings_sdk::parity::{render_parity_matrix, Feature, Support, SurfaceCapabilities};
use std::path::{Path, PathBuf};

fn surfaces() -> Vec<SurfaceCapabilities> {
    vec![
        starlings_cli::surface_capabilities(),
        coding_agent::surface_capabilities(),
        starlings_tui::surface_capabilities(),
        tauri_app::surface_capabilities(),
        starlings_sdk::parity::surface_capabilities(),
        starlings_cli::acp_surface_capabilities(),
    ]
}

fn parity_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("docs")
        .join("PARITY.md")
}

#[test]
fn every_surface_declares_every_feature_and_explains_what_it_lacks() {
    let surfaces = surfaces();
    assert_eq!(
        surfaces
            .iter()
            .map(|surface| surface.surface)
            .collect::<Vec<_>>(),
        [
            "starlings CLI",
            "starlings-code",
            "TUI",
            "desktop",
            "server / SDK",
            "ACP"
        ]
    );
    let problems: Vec<String> = surfaces
        .iter()
        .flat_map(SurfaceCapabilities::problems)
        .collect();
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn a_required_feature_missing_without_a_reason_fails_the_check() {
    let mut features = Feature::ALL.to_vec();
    features.retain(|feature| *feature != Feature::ToolApprovals);
    let mut surface = SurfaceCapabilities::new("example", "example", "example");
    for feature in features {
        surface = surface.with(feature, Support::Supported);
    }
    assert!(Feature::ToolApprovals.required());
    assert_eq!(
        surface.problems(),
        ["example: Tool approvals is not declared (required: declare it, or say why it is missing)"]
    );

    let unexplained = surface.with(Feature::ToolApprovals, Support::Unsupported(""));
    assert_eq!(
        unexplained.problems(),
        ["example: Tool approvals is no without a reason"]
    );
}

#[test]
fn the_newer_kernel_features_are_claimed_only_where_they_are_wired() {
    let newer = [
        Feature::Rewind,
        Feature::DryRun,
        Feature::ComputerControlVisibility,
        Feature::Skills,
    ];
    // Every full claim, and the test that backs it.
    let claimed = [
        // `--dry-run`: crates/cli/tests/orchestrate.rs.
        ("starlings CLI", Feature::DryRun),
        // `/checkpoints`, `/rewind`, `/undo`, `/dry-run`:
        // `the_tui_dry_runs_a_turn_then_lists_rewinds_and_undoes_checkpoints`.
        ("TUI", Feature::Rewind),
        ("TUI", Feature::DryRun),
        // `thread_rewind`, `turn_start.dry_run` and friends:
        // `checkpoints_are_listed_rewound_and_redone_over_the_wire`,
        // `a_dry_run_turn_judges_changes_without_making_them`.
        ("server / SDK", Feature::Rewind),
        ("server / SDK", Feature::DryRun),
        // Slash commands:
        // `slash_commands_list_rewind_undo_and_dry_run_without_reaching_the_model`.
        ("ACP", Feature::Rewind),
        ("ACP", Feature::DryRun),
    ];
    for surface in surfaces() {
        for feature in newer {
            assert!(!feature.required());
            let support = surface.support(feature).expect("declared");
            if *support == Support::Supported {
                assert!(
                    claimed.contains(&(surface.surface, feature)),
                    "{}: {} is claimed as supported",
                    surface.surface,
                    feature.name()
                );
            } else {
                assert!(support
                    .reason()
                    .is_some_and(|reason| !reason.trim().is_empty()));
            }
        }
    }
    let cli = starlings_cli::surface_capabilities();
    assert_eq!(cli.support(Feature::DryRun), Some(&Support::Supported));
    assert!(matches!(
        cli.support(Feature::Rewind),
        Some(Support::Partial(_))
    ));
    // The desktop backend does not call the wire operations yet.
    let desktop = tauri_app::surface_capabilities();
    for feature in [Feature::Rewind, Feature::DryRun, Feature::Skills] {
        assert!(matches!(
            desktop.support(feature),
            Some(Support::Pending(_))
        ));
    }
}

#[test]
fn docs_parity_md_matches_the_declarations() {
    let rendered = render_parity_matrix(&surfaces());
    let path = parity_path();
    if std::env::var_os("STARLINGS_UPDATE_PARITY").is_some() {
        std::fs::write(&path, &rendered).expect("write docs/PARITY.md");
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == rendered,
        "docs/PARITY.md is out of date; regenerate it with \
         STARLINGS_UPDATE_PARITY=1 cargo test --package integration-tests surface_parity"
    );
}
