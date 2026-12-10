//! Pure validation of dependency-query ecosystem constraints.

/// Validate version syntax and ecosystem-specific filter combinations.
/// Errors identify a field and, for list members, its index.
pub fn validate_dependency_constraints(
    ecosystems: &[String],
    version_ranges: &[String],
    features: &[String],
    lock_associations: &[String],
) -> Result<(), (&'static str, Option<usize>, String)> {
    let go_ecosystem = matches!(
        ecosystems,
        [ecosystem] if ecosystem == brokk_bifrost_go::version::GO_MODULE_ECOSYSTEM
            || ecosystem == brokk_bifrost_go::version::GO_TOOLCHAIN_ECOSYSTEM
    );
    let ruby_ecosystem = matches!(
        ecosystems,
        [ecosystem] if ecosystem == brokk_bifrost_ruby::version::RUBYGEMS_ECOSYSTEM
            || ecosystem == brokk_bifrost_ruby::version::RUBY_TOOLCHAIN_ECOSYSTEM
    );
    let composer_ecosystem = matches!(
        ecosystems,
        [ecosystem] if ecosystem == brokk_bifrost_php::version::COMPOSER_ECOSYSTEM
            || ecosystem == brokk_bifrost_php::version::PHP_TOOLCHAIN_ECOSYSTEM
    );
    let maven_ecosystem = matches!(
        ecosystems,
        [ecosystem] if ecosystem == brokk_bifrost_jvm::version::MAVEN_ECOSYSTEM
            || ecosystem == brokk_bifrost_jvm::version::JVM_TOOLCHAIN_ECOSYSTEM
    );
    if !version_ranges.is_empty()
        && ecosystems != ["cargo"]
        && ecosystems != [brokk_bifrost_rust::ecosystem::RUST_TOOLCHAIN_ECOSYSTEM]
        && ecosystems != ["npm"]
        && ecosystems != ["nuget"]
        && !go_ecosystem
        && !ruby_ecosystem
        && !composer_ecosystem
        && !maven_ecosystem
    {
        return Err(("version_ranges", None, "version_ranges requires exactly one supported ecosystem: cargo, rust-toolchain, npm, nuget, go-module, go-toolchain, rubygems, ruby-toolchain, composer, php-toolchain, maven or jvm-toolchain".to_string()));
    }
    // Only Cargo records which features a declaration requests.
    if !features.is_empty() && ecosystems != ["cargo"] {
        return Err((
            "features",
            None,
            "features requires exactly the cargo ecosystem".to_string(),
        ));
    }
    // Only Cargo ties a declaration and its member's lock instances together
    // through a recorded association (#9919).
    if !lock_associations.is_empty() && ecosystems != ["cargo"] {
        return Err((
            "lock_associations",
            None,
            "lock_associations requires exactly the cargo ecosystem".to_string(),
        ));
    }
    for (index, association) in lock_associations.iter().enumerate() {
        if !brokk_bifrost_rust::ecosystem::CARGO_LOCK_ASSOCIATIONS.contains(&association.as_str()) {
            return Err((
                "lock_associations",
                Some(index),
                "unknown Cargo lock association".to_string(),
            ));
        }
    }
    for (index, range) in version_ranges.iter().enumerate() {
        let error = if ecosystems == ["npm"] {
            brokk_bifrost_js_ts::npm_version::NpmVersionRange::parse(range)
                .err()
                .map(|e| e.to_string())
        } else if ecosystems == ["nuget"] {
            brokk_bifrost_csharp::nuget_version::NugetVersionRange::parse(range).err()
        } else if go_ecosystem {
            brokk_bifrost_go::version::GoVersionRange::parse(&ecosystems[0], range).err()
        } else if ruby_ecosystem {
            brokk_bifrost_ruby::version::RubyVersionRange::parse(&ecosystems[0], range).err()
        } else if composer_ecosystem {
            brokk_bifrost_php::version::ComposerVersionRange::parse(&ecosystems[0], range).err()
        } else if maven_ecosystem {
            brokk_bifrost_jvm::version::MavenVersionRange::parse(&ecosystems[0], range).err()
        } else {
            semver::VersionReq::parse(range)
                .err()
                .map(|e| e.to_string())
        };
        if let Some(error) = error {
            return Err(("version_ranges", Some(index), error));
        }
    }
    Ok(())
}
