//! Store-owned construction of prepared SQL row payloads.
use super::resolution_prepare::ResolutionInteriorPreparation;
use super::resolution_prepare::prepare_resolution_bundle_with_source_facts_and_epoch;
use super::*;
use brokk_bifrost_resolution::resolution::lower_resolution_facts_with_identity_catalog;
use brokk_bifrost_store_api::resolution::BindingFragmentId;

enum CanonicalPreparation {
    Prepared(
        Box<PreparedParsedBlobRows>,
        HashMap<CodeUnit, i64>,
        Vec<HashMap<CodeUnit, i64>>,
    ),
    Cancelled,
}

#[allow(clippy::too_many_arguments)]
fn prepare_canonical_internal<A: StoreLanguageAdapter + ?Sized>(
    syntax: &PreparedSyntaxTree,
    key: &BlobKey,
    generations: &HashMap<String, GenerationId>,
    adapter: &A,
    state: Arc<FileState>,
    required_existing_additional_storage_languages: &[String],
    cancellation: &CancellationToken,
) -> Result<CanonicalPreparation> {
    assert_eq!(
        key.variant,
        syntax.parse_variant(),
        "storage key must match prepared syntax variant"
    );
    let oid = key.oid;
    let lang = key.lang.as_str();
    macro_rules! stop_if_cancelled {
        () => {
            if cancellation.is_cancelled() {
                return Ok(CanonicalPreparation::Cancelled);
            }
        };
    }
    stop_if_cancelled!();
    require_complete_file_state(state.as_ref())?;
    assert!(
        adapter.side_fact_families().admits(state.as_ref()),
        "a {lang} parse produced side facts outside the families its adapter declares: {:?}",
        adapter.side_fact_families()
    );
    let source_facts_version = adapter.produces_canonical_source_facts().then(|| {
        brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            adapter.language(),
        )
        .facts_version
    });
    let source_writer = adapter.source_fact_writer();
    let metadata_bridges_required = adapter.requires_source_declaration_metadata_bridges();
    assert!(!metadata_bridges_required || source_facts_version.is_some());
    if source_facts_version.is_some() && state.source_facts.is_none() {
        return Err(StoreError::new(
            "canonical source publication is required by the producer",
        ));
    }
    let declaration_visibility_version = adapter.declaration_visibility_facts_version();
    let java_type_constructor_version = adapter.java_type_constructor_facts_version();
    let go_source_version = adapter.go_source_facts_version();
    let java_source_version = adapter.java_source_facts_version();
    let scala_source_version = adapter.scala_source_facts_version();
    if scala_source_version.is_some()
        && state
            .source_facts
            .as_ref()
            .and_then(|facts| facts.scala.as_ref())
            .is_none()
    {
        return Err(StoreError::new(
            "Scala publication requires canonical declaration source facts",
        ));
    }
    let ruby_source_version = adapter.ruby_source_facts_version();
    if ruby_source_version.is_some()
        && state
            .source_facts
            .as_ref()
            .and_then(|facts| facts.ruby.as_ref())
            .is_none()
    {
        return Err(StoreError::new(
            "Ruby publication requires canonical load source facts",
        ));
    }
    let php_source_version = adapter.php_source_facts_version();
    if php_source_version.is_some()
        && state
            .source_facts
            .as_ref()
            .and_then(|facts| facts.php.as_ref())
            .is_none()
    {
        return Err(StoreError::new(
            "PHP publication requires canonical declaration source facts",
        ));
    }
    let cpp_source_version = adapter.cpp_source_facts_version();
    let js_ts_source_version = adapter.js_ts_source_facts_version();
    let python_source_version = adapter.python_source_facts_version();
    if python_source_version.is_some()
        && state
            .source_facts
            .as_ref()
            .and_then(|facts| facts.python.as_ref())
            .is_none()
    {
        return Err(StoreError::new(
            "Python publication requires canonical callable return source facts",
        ));
    }
    if java_source_version.is_some()
        && state
            .source_facts
            .as_ref()
            .and_then(|facts| facts.java.as_ref())
            .is_none()
    {
        return Err(StoreError::new(
            "Java publication requires canonical declaration source facts",
        ));
    }
    if go_source_version.is_some()
        && state
            .source_facts
            .as_ref()
            .and_then(|facts| facts.go.as_ref())
            .is_none()
    {
        return Err(StoreError::new(
            "Go publication requires canonical declaration source facts",
        ));
    }
    if cpp_source_version.is_some()
        && state
            .source_facts
            .as_ref()
            .and_then(|facts| facts.cpp.as_ref())
            .is_none()
    {
        return Err(StoreError::new(
            "C++ publication requires canonical declaration source facts",
        ));
    }
    if js_ts_source_version.is_some()
        && state
            .source_facts
            .as_ref()
            .and_then(|facts| facts.js_ts.as_ref())
            .is_none()
    {
        return Err(StoreError::new(
            "JavaScript/TypeScript publication requires canonical source facts",
        ));
    }
    if declaration_visibility_version.is_some()
        && state
            .source_facts
            .as_ref()
            .and_then(|facts| facts.declaration_visibilities.as_ref())
            .is_none()
    {
        return Err(StoreError::new(format!(
            "{} publication requires canonical declaration visibility facts",
            adapter.language().config_label()
        )));
    }
    if adapter.language() == Language::Rust
        && state
            .source_facts
            .as_ref()
            .and_then(|facts| facts.rust_modules.as_ref())
            .is_none()
    {
        return Err(StoreError::new(
            "Rust publication requires canonical module source facts",
        ));
    }
    let generation = generations.get(lang).copied().ok_or_else(|| {
        StoreError::stale_generation(format!(
            "missing captured analyzer generation for prepared storage language {lang}"
        ))
    })?;
    assert_ne!(adapter.language(), Language::None);
    let _collect_units_timing = crate::profiling::scope_with(|| {
        format!("store.prepare_parsed_blob.collect_unit_keys[{lang}][{oid}]")
    });
    let stored_units = collect_stored_units(adapter, state.as_ref());
    let unit_keys = stored_unit_keys_from_units(&stored_units);
    let mut source_declaration_units = state
        .source_declaration_units
        .iter()
        .filter_map(|(declaration, unit)| unit_keys.get(unit).map(|key| (*declaration, *key)))
        .collect::<Vec<_>>();
    source_declaration_units.sort_unstable_by_key(|(declaration, key)| (declaration.get(), *key));
    source_declaration_units.dedup();
    let mut source_declaration_metadata = Vec::new();
    for link in &state.source_declaration_metadata {
        let unit_key = *unit_keys
            .get(&link.unit)
            .expect("source metadata links identify stored units");
        source_declaration_metadata.push((
            link.declaration,
            unit_key,
            usize_to_i64(link.metadata_ordinal)?,
        ));
    }
    source_declaration_metadata
        .sort_unstable_by_key(|(declaration, unit, ordinal)| (declaration.get(), *unit, *ordinal));
    source_declaration_metadata.dedup();
    drop(_collect_units_timing);
    let _additional_timing = crate::profiling::scope_with(|| {
        format!("store.prepare_parsed_blob.additional_projections[{lang}][{oid}]")
    });
    // The same blob's other readings (see `FileState::additional_projections`)
    // carry the exact generation captured with the primary. A projection state
    // has no projections of its own, so this traversal is bounded to one level.
    let mut additional = Vec::with_capacity(state.additional_projections.len());
    let mut additional_keys = Vec::with_capacity(state.additional_projections.len());
    let mut storage_languages = HashSet::default();
    storage_languages.insert(lang.to_owned());
    for (projection_lang, projection_state) in &state.additional_projections {
        stop_if_cancelled!();
        assert!(
            projection_state.additional_projections.is_empty(),
            "prepared projection nesting must be exactly one level"
        );
        if !storage_languages.insert((*projection_lang).to_owned()) {
            return Err(StoreError::new(format!(
                "duplicate prepared storage projection {projection_lang} for blob {oid}"
            )));
        }
        let projection = prepare_canonical_internal(
            syntax,
            &BlobKey {
                oid,
                lang: projection_lang.to_string(),
                variant: key.variant,
            },
            generations,
            adapter,
            Arc::clone(projection_state),
            &[],
            cancellation,
        )?;
        match projection {
            CanonicalPreparation::Prepared(projection, keys, nested) => {
                assert!(nested.is_empty());
                additional.push(*projection);
                additional_keys.push(keys);
            }
            CanonicalPreparation::Cancelled => {
                return Ok(CanonicalPreparation::Cancelled);
            }
        }
    }
    let mut required_seen = HashSet::default();
    for projection_lang in required_existing_additional_storage_languages {
        stop_if_cancelled!();
        if projection_lang == lang {
            return Err(StoreError::new(format!(
                "required repair projection {projection_lang} equals its primary storage language for blob {oid}"
            )));
        }
        if !required_seen.insert(projection_lang.as_str()) {
            return Err(StoreError::new(format!(
                "duplicate required repair projection {projection_lang} for blob {oid}"
            )));
        }
        if storage_languages.contains(projection_lang) {
            // A fresh dialect-specific reading is more precise than the
            // identical-primary fallback used only when the adapter omits it.
            continue;
        }
        if !generations.contains_key(projection_lang) {
            return Err(StoreError::stale_generation(format!(
                "missing captured analyzer generation for required repair projection {projection_lang}"
            )));
        }
        storage_languages.insert(projection_lang.clone());
        let mut projection_state = state.as_ref().clone();
        projection_state.source.clear();
        projection_state.additional_projections.clear();
        let projection = prepare_canonical_internal(
            syntax,
            &BlobKey {
                oid,
                lang: projection_lang.to_string(),
                variant: key.variant,
            },
            generations,
            adapter,
            Arc::new(projection_state),
            &[],
            cancellation,
        )?;
        match projection {
            CanonicalPreparation::Prepared(projection, keys, nested) => {
                assert!(nested.is_empty());
                additional.push(*projection);
                additional_keys.push(keys);
            }
            CanonicalPreparation::Cancelled => {
                return Ok(CanonicalPreparation::Cancelled);
            }
        }
    }
    stop_if_cancelled!();
    stop_if_cancelled!();
    drop(_additional_timing);
    let _structural_timing = crate::profiling::scope_with(|| {
        format!("store.prepare_parsed_blob.structural_rows[{lang}][{oid}]")
    });
    let persist_lookup_keys = adapter.persist_content_stable_lookup_keys();
    let mut units = Vec::with_capacity(stored_units.len());
    for stored in stored_units {
        stop_if_cancelled!();
        let content_qualifier =
            adapter.storage_content_qualifier(&stored.unit, &state.content_qualifier);
        let prepared_fq = prepare_unit_fq(adapter, &stored.unit, &content_qualifier)?;
        let exact_fqn = persist_lookup_keys.then(|| stored.unit.fq_name());
        let normalized_fqn = exact_fqn
            .as_deref()
            .map(|fqn| adapter.normalize_full_name(fqn));
        let simple_type_name = stored
            .unit
            .is_class()
            .then(|| adapter.simple_type_name(&stored.unit));
        units.push(PreparedUnitRow {
            key: stored.key,
            kind: code_unit_kind_to_i64(stored.unit.kind()),
            short_name: stored.unit.short_name().to_string(),
            // Selected target matching prefilters on this column, because
            // units that compare equal have equal identifiers. Keep it derived
            // from the same unit as the stored FQN, in the same row.
            identifier: stored.unit.identifier().to_string(),
            content_qualifier: content_qualifier.clone(),
            exact_fqn,
            normalized_fqn,
            simple_type_name,
            signature: stored.unit.signature().map(str::to_string),
            synthetic: bool_to_i64(stored.unit.is_synthetic()),
            is_type_alias: bool_to_i64(stored.is_type_alias),
            top_level_ordinal: stored.top_level_ordinal.map(usize_to_i64).transpose()?,
            in_declarations: bool_to_i64(stored.in_declarations),
            in_definition_lookup: bool_to_i64(stored.in_definition_lookup),
            in_test_region: bool_to_i64(stored.in_test_region),
            fq_segment_count: prepared_fq
                .as_ref()
                .map_or(Ok(0), |fq| usize_to_i64(fq.segments.len()))?,
            fq_segment_bytes: prepared_fq.as_ref().map_or(Ok(0), |fq| {
                usize_to_i64(
                    fq.segments
                        .iter()
                        .map(|(_, kind, segment)| kind.len() + segment.len())
                        .sum(),
                )
            })?,
            fq_anchor_kind: prepared_fq.as_ref().and_then(|fq| fq.anchor_kind),
            fq_anchor_pop: prepared_fq.as_ref().and_then(|fq| fq.anchor_pop),
            fq_package_tail_segments: prepared_fq.as_ref().map(|fq| fq.package_tail_segments),
            exact_fqn_tail: prepared_fq.as_ref().map(|fq| fq.exact_tail.clone()),
            normalized_fqn_tail: prepared_fq
                .as_ref()
                .and_then(|fq| fq.normalized_tail.clone()),
            exact_parent_fqn_tail: prepared_fq.as_ref().map(|fq| fq.exact_parent_tail.clone()),
            normalized_parent_fqn_tail: prepared_fq
                .as_ref()
                .and_then(|fq| fq.normalized_parent_tail.clone()),
            package_fqn_tail: prepared_fq.as_ref().map(|fq| fq.package_tail.clone()),
            relational_fq_segments: prepared_fq
                .as_ref()
                .map(|fq| fq.segments.clone())
                .unwrap_or_default(),
        });
    }

    let mut ranges = Vec::new();
    for (unit, entries) in &state.ranges {
        stop_if_cancelled!();
        let Some(&unit_key) = unit_keys.get(unit) else {
            continue;
        };
        for (ordinal, range) in entries.iter().enumerate() {
            ranges.push((
                unit_key,
                usize_to_i64(ordinal)?,
                usize_to_i64(range.start_byte)?,
                usize_to_i64(range.end_byte)?,
                usize_to_i64(range.start_line)?,
                usize_to_i64(range.end_line)?,
                state
                    .body_normalized_token_counts
                    .get(&(unit.clone(), *range))
                    .copied()
                    .map(i64::from),
            ));
        }
    }
    let mut signatures = Vec::new();
    for (unit, entries) in &state.signatures {
        stop_if_cancelled!();
        let Some(&unit_key) = unit_keys.get(unit) else {
            continue;
        };
        for (ordinal, signature) in entries.iter().enumerate() {
            signatures.push((unit_key, usize_to_i64(ordinal)?, signature.clone()));
        }
    }
    let mut signature_metadata = Vec::new();
    let mut signature_metadata_signature_ordinals = Vec::new();
    for (unit, entries) in &state.signature_metadata {
        stop_if_cancelled!();
        let Some(&unit_key) = unit_keys.get(unit) else {
            continue;
        };
        if entries.is_empty() {
            continue;
        }
        let signature_ordinals = state
            .signature_metadata_signature_ordinals
            .get(unit)
            .unwrap_or_else(|| {
                panic!("signature metadata for {unit:?} has no captured signature ordinals")
            });
        assert_eq!(
            signature_ordinals.len(),
            entries.len(),
            "signature metadata and captured signature ordinal lengths must agree for {unit:?}"
        );
        let signatures = state.signatures.get(unit).unwrap_or_else(|| {
            panic!("signature metadata for {unit:?} has no captured signature rows")
        });
        for (ordinal, (metadata, &signature_ordinal)) in
            entries.iter().zip(signature_ordinals).enumerate()
        {
            stop_if_cancelled!();
            assert!(
                signature_ordinal < signatures.len(),
                "signature metadata for {unit:?} points ordinal {signature_ordinal} beyond {} signatures",
                signatures.len()
            );
            let mut columns = SignatureMetadataColumns::encode(metadata)?;
            if java_type_constructor_version.is_some()
                && !unit.is_synthetic()
                && unit.is_class()
                && metadata.java_type_constructor_shape().is_none()
            {
                return Err(StoreError::new(format!(
                    "canonical Java type constructor shape is unavailable for declaration={}, fqn={}, path={:?}",
                    unit.declaration_id(),
                    unit.fq_name(),
                    unit.source().rel_path(),
                )));
            }
            assert!(
                metadata.java_type_constructor_shape().is_none()
                    || (adapter.language() == Language::Java
                        && unit.is_class()
                        && !unit.is_synthetic()),
                "Java type constructor shape belongs to a nonsynthetic Java type: {unit:?}"
            );
            if declaration_visibility_version.is_some() && !unit.is_synthetic() {
                columns.callable_declared_visibility = None;
            }
            signature_metadata.push((unit_key, usize_to_i64(ordinal)?, columns));
            signature_metadata_signature_ordinals.push((
                unit_key,
                usize_to_i64(ordinal)?,
                usize_to_i64(signature_ordinal)?,
            ));
        }
    }
    signature_metadata_signature_ordinals.sort_unstable();
    for (unit, ordinals) in &state.signature_metadata_signature_ordinals {
        assert!(
            ordinals.is_empty()
                || !unit_keys.contains_key(unit)
                || state
                    .signature_metadata
                    .get(unit)
                    .is_some_and(|metadata| !metadata.is_empty()),
            "captured signature ordinals for {unit:?} have no metadata rows"
        );
    }
    let cpp_templates =
        cpp_template::PreparedCppTemplates::prepare(&state.cpp_template_metadata, &unit_keys)?;
    let mut supertypes = Vec::new();
    for (unit, entries) in &state.raw_supertypes {
        stop_if_cancelled!();
        let Some(&unit_key) = unit_keys.get(unit) else {
            continue;
        };
        for (ordinal, raw) in entries.iter().enumerate() {
            supertypes.push((
                unit_key,
                usize_to_i64(ordinal)?,
                raw.clone(),
                state
                    .supertype_lookup_paths
                    .get(unit)
                    .and_then(|paths| paths.get(ordinal))
                    .cloned()
                    .unwrap_or_default(),
            ));
        }
    }
    let mut children = Vec::new();
    for (parent, entries) in state.children.iter() {
        stop_if_cancelled!();
        let Some(&parent_key) = unit_keys.get(parent) else {
            continue;
        };
        for (ordinal, child) in entries.iter().enumerate() {
            let Some(&child_key) = unit_keys.get(child) else {
                continue;
            };
            children.push((parent_key, child_key, usize_to_i64(ordinal)?));
        }
    }
    let mut ruby_dispatch_modes = Vec::new();
    for (unit, mode) in &state.ruby_method_dispatch_modes {
        stop_if_cancelled!();
        if let Some(&unit_key) = unit_keys.get(unit) {
            ruby_dispatch_modes.push((unit_key, ruby_dispatch_mode_to_i64(*mode)));
        }
    }
    let mut scala_traits = Vec::new();
    for unit in &state.scala_traits {
        stop_if_cancelled!();
        if let Some(&unit_key) = unit_keys.get(unit) {
            scala_traits.push(unit_key);
        }
    }
    let mut materialization_records = Vec::new();
    for (ordinal, record) in state.materialization_records.iter().enumerate() {
        stop_if_cancelled!();
        let (unit, payload) = record.split();
        let unit_key = match unit {
            Some(unit) => match unit_keys.get(unit) {
                Some(&key) => Some(key),
                None => continue,
            },
            None => None,
        };
        materialization_records.push((usize_to_i64(ordinal)?, unit_key, serialize_blob(&payload)?));
    }
    stop_if_cancelled!();
    let imports = ImportRows::from_imports(
        &state.imports,
        state
            .source_facts
            .as_ref()
            .map(|source| source.generic_imports.as_slice()),
    )?;
    stop_if_cancelled!();
    let mut scala_exports = Vec::new();
    for (owner, entries) in &state.scala_exports {
        stop_if_cancelled!();
        let Some(&owner_key) = unit_keys.get(owner) else {
            continue;
        };
        for (ordinal, info) in entries.iter().enumerate() {
            scala_exports.push((owner_key, usize_to_i64(ordinal)?, serialize_blob(info)?));
        }
    }
    stop_if_cancelled!();
    let rust_facts =
        RustFactRows::from_facts(&state.rust_usage_facts, state.source_facts.as_ref())?;
    stop_if_cancelled!();
    let mut type_identifiers: Vec<_> = state.type_identifiers.iter().cloned().collect();
    type_identifiers.sort();
    stop_if_cancelled!();
    drop(_structural_timing);

    let optional_counts = optional_fact_counts(
        cpp_templates.header_count(),
        ruby_dispatch_modes.len(),
        scala_traits.len(),
        scala_exports.len(),
        materialization_records.len(),
        signature_metadata_signature_ordinals.len(),
    );
    let parsed_logical_rows = saturating_sum([
        4,
        optional_counts.nonzero_len(),
        units.len(),
        saturating_sum(units.iter().map(|row| row.relational_fq_segments.len())),
        ranges.len(),
        signatures.len(),
        signature_metadata.len(),
        saturating_sum(
            signature_metadata
                .iter()
                .map(|(_, _, columns)| columns.parameter_count),
        ),
        signature_metadata_signature_ordinals.len(),
        supertypes.len(),
        children.len(),
        imports.logical_rows(),
        scala_exports.len(),
        type_identifiers.len(),
        ruby_dispatch_modes.len(),
        scala_traits.len(),
        materialization_records.len(),
        rust_facts.logical_rows(),
        cpp_templates.logical_rows(),
    ]);
    let unit_string_bytes = saturating_sum(units.iter().map(|row| {
        saturating_sum([
            row.short_name.len(),
            row.identifier.len(),
            row.content_qualifier.len(),
            row.exact_fqn.as_ref().map_or(0, String::len),
            row.normalized_fqn.as_ref().map_or(0, String::len),
            row.simple_type_name.as_ref().map_or(0, String::len),
            row.signature.as_ref().map_or(0, String::len),
            row.fq_anchor_kind.map_or(0, str::len),
            row.exact_fqn_tail.as_ref().map_or(0, String::len),
            row.normalized_fqn_tail.as_ref().map_or(0, String::len),
            row.exact_parent_fqn_tail.as_ref().map_or(0, String::len),
            row.normalized_parent_fqn_tail
                .as_ref()
                .map_or(0, String::len),
            row.package_fqn_tail.as_ref().map_or(0, String::len),
            saturating_sum(
                row.relational_fq_segments
                    .iter()
                    .map(|(_, kind, segment)| kind.len().saturating_add(segment.len())),
            ),
        ])
    }));
    let string_bytes = saturating_sum([
        unit_string_bytes,
        saturating_sum(signatures.iter().map(|(_, _, text)| text.len())),
        // Sum the metadata cells and relational parameter payload. Read-side
        // materialization separately budgets the generated parameter JSON.
        saturating_sum(
            signature_metadata
                .iter()
                .map(|(_, _, columns)| columns.stored_text_bytes()),
        ),
        saturating_sum(
            supertypes
                .iter()
                .map(|(_, _, raw, path)| raw.len().saturating_add(path.len())),
        ),
        imports.string_bytes(),
        saturating_sum(type_identifiers.iter().map(String::len)),
        rust_facts.string_bytes(),
        cpp_templates.payload_bytes(),
    ]);
    let binary_bytes = saturating_sum([
        saturating_sum(scala_exports.iter().map(|(_, _, bytes)| bytes.len())),
        saturating_sum(
            materialization_records
                .iter()
                .map(|(_, _, bytes)| bytes.len()),
        ),
    ]);
    let content_package = adapter.storage_file_content_qualifier(&state.content_qualifier);
    let contains_tests = bool_to_i64(adapter.storage_contains_tests(&state));
    stop_if_cancelled!();
    let (source_rows, source_bytes) = state.source_facts.as_ref().map_or((0, 0), |facts| {
        source_facts::source_fact_cost(
            source_writer,
            facts,
            &source_declaration_units,
            &source_declaration_metadata,
        )
    });
    let canonical_payload_bytes = string_bytes
        .saturating_add(binary_bytes)
        .saturating_add(content_package.len())
        .saturating_add(source_bytes);
    let logical_rows = parsed_logical_rows.saturating_add(source_rows);
    let payload_bytes = state
        .source
        .len()
        .saturating_add(canonical_payload_bytes)
        .saturating_add(lang.len());

    let _fragment_timing = crate::profiling::scope_with(|| {
        format!("store.prepare_parsed_blob.fragment_build[{lang}][{oid}]")
    });
    let rows = Box::new(PreparedParsedBlobRows {
        // M4b-B2: attach producer symbols with with_condition_symbols before persistence.
        csharp_condition_symbols: Vec::new(),
        // The language producer attaches variant-specific chains before persistence.
        csharp_undecided_scan: None,
        key: key.clone(),
        generation,
        state,
        units,
        source_declaration_units,
        source_declaration_metadata,
        declaration_visibility_version,
        java_type_constructor_version,
        go_source_version,
        java_source_version,
        scala_source_version,
        ruby_source_version,
        php_source_version,
        cpp_source_version,
        source_facts_version,
        source_writer,
        metadata_bridges_required,
        js_ts_source_version,
        python_source_version,
        ranges,
        signatures,
        signature_metadata,
        signature_metadata_signature_ordinals,
        cpp_templates,
        supertypes,
        children,
        imports,
        scala_exports,
        rust_facts,
        type_identifiers,
        ruby_dispatch_modes,
        scala_traits,
        materialization_records,
        contains_tests,
        content_package,
        semantic_language: adapter.language(),
        resolution: None,
        canonical_payload_bytes,
        logical_rows,
        payload_bytes,
        mutation_logical_rows: saturating_sum(
            std::iter::once(logical_rows)
                .chain(additional.iter().map(|blob| blob.mutation_logical_rows)),
        ),
        mutation_payload_bytes: saturating_sum(
            std::iter::once(payload_bytes)
                .chain(additional.iter().map(|blob| blob.mutation_payload_bytes)),
        ),
        additional,
    });
    Ok(CanonicalPreparation::Prepared(
        rows,
        unit_keys,
        additional_keys,
    ))
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn prepare_canonical_source_blob_rows_at_generations<A: StoreLanguageAdapter + ?Sized>(
    syntax: &PreparedSyntaxTree,
    key: &BlobKey,
    generations: &HashMap<String, GenerationId>,
    adapter: &A,
    state: Arc<FileState>,
    required: &[String],
    cancellation: &CancellationToken,
) -> Result<PreparedParsedBlobRowsPreparation> {
    Ok(
        match prepare_canonical_internal(
            syntax,
            key,
            generations,
            adapter,
            state,
            required,
            cancellation,
        )? {
            CanonicalPreparation::Prepared(rows, _, _) => {
                PreparedParsedBlobRowsPreparation::Prepared(rows)
            }
            CanonicalPreparation::Cancelled => PreparedParsedBlobRowsPreparation::Cancelled,
        },
    )
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn prepare_parsed_blob_rows_at_generations<A: StoreLanguageAdapter + ?Sized>(
    syntax: &PreparedSyntaxTree,
    key: &BlobKey,
    generations: &HashMap<String, GenerationId>,
    adapter: &A,
    state: Arc<FileState>,
    required_existing_additional_storage_languages: &[String],
    cancellation: &CancellationToken,
) -> Result<PreparedParsedBlobRowsPreparation> {
    let (mut root, keys, additional_keys) = match prepare_canonical_internal(
        syntax,
        key,
        generations,
        adapter,
        state,
        required_existing_additional_storage_languages,
        cancellation,
    )? {
        CanonicalPreparation::Prepared(root, keys, additional_keys) => {
            (root, keys, additional_keys)
        }
        CanonicalPreparation::Cancelled => {
            return Ok(PreparedParsedBlobRowsPreparation::Cancelled);
        }
    };
    if !attach_resolution(root.as_mut(), adapter, &keys, cancellation)? {
        return Ok(PreparedParsedBlobRowsPreparation::Cancelled);
    }
    assert_eq!(root.additional.len(), additional_keys.len());
    for (blob, keys) in root.additional.iter_mut().zip(&additional_keys) {
        if !attach_resolution(blob, adapter, keys, cancellation)? {
            return Ok(PreparedParsedBlobRowsPreparation::Cancelled);
        }
    }
    root.mutation_logical_rows = saturating_sum(
        std::iter::once(root.logical_rows).chain(root.additional.iter().map(|b| b.logical_rows)),
    );
    root.mutation_payload_bytes = saturating_sum(
        std::iter::once(root.payload_bytes).chain(root.additional.iter().map(|b| b.payload_bytes)),
    );
    Ok(PreparedParsedBlobRowsPreparation::Prepared(root))
}

fn attach_resolution<A: StoreLanguageAdapter + ?Sized>(
    blob: &mut PreparedParsedBlobRows,
    adapter: &A,
    keys: &HashMap<CodeUnit, i64>,
    cancellation: &CancellationToken,
) -> Result<bool> {
    let _resolution_timing = crate::profiling::scope_with(|| {
        format!(
            "store.prepare_parsed_blob.resolution_prepare[{}][{}]",
            blob.key.lang, blob.key.oid
        )
    });
    let resolution =
        match prepare_resolution_for_state(adapter, &blob.state, keys, &blob.key, cancellation)? {
            ResolutionInteriorPreparation::Prepared(bundle) => *bundle,
            ResolutionInteriorPreparation::Cancelled => return Ok(false),
            ResolutionInteriorPreparation::Rejected(error) => return Err(error),
        };
    assert_eq!(resolution.semantic_language(), adapter.language());
    let (rows, bytes) = if blob.declaration_visibility_version.is_some() {
        let Some(cost) = resolution.declaration_visibility_storage_cost(cancellation) else {
            return Ok(false);
        };
        cost
    } else {
        (0, 0)
    };
    blob.logical_rows = blob.logical_rows.saturating_add(
        resolution
            .logical_rows()
            .checked_sub(rows)
            .expect("visibility rows belong to resolution"),
    );
    blob.payload_bytes = blob.payload_bytes.saturating_add(
        resolution
            .payload_bytes()
            .checked_sub(bytes)
            .expect("visibility bytes belong to resolution"),
    );
    blob.mutation_logical_rows = blob.logical_rows;
    blob.mutation_payload_bytes = blob.payload_bytes;
    blob.resolution = Some(resolution);
    Ok(true)
}

/// Lower the resolution portion independently of canonical source row construction.
fn prepare_resolution_for_state<A: StoreLanguageAdapter + ?Sized>(
    adapter: &A,
    state: &FileState,
    unit_keys: &HashMap<CodeUnit, i64>,
    key: &BlobKey,
    cancellation: &CancellationToken,
) -> Result<ResolutionInteriorPreparation> {
    let lowered = {
        let _lowering_timing = crate::profiling::scope_with(|| {
            format!(
                "store.prepare_parsed_blob.resolution_lowering[{}][{}]",
                key.lang, key.oid
            )
        });
        lower_resolution_facts_with_identity_catalog(
            BindingFragmentId::unmounted(),
            adapter.language(),
            &state.resolution_facts,
        )
    };
    if cancellation.is_cancelled() {
        return Ok(ResolutionInteriorPreparation::Cancelled);
    }
    prepare_resolution_bundle_with_source_facts_and_epoch(
        &lowered,
        unit_keys,
        state.source_facts.as_ref(),
        Some(&state.source),
        crate::analyzer::store::resolution::resolution_producer_epoch(adapter),
        cancellation,
    )
}

pub(super) struct PreparedUnitIdentity<'a> {
    pub key: i64,
    pub kind: i64,
    pub short_name: &'a str,
    pub identifier: &'a str,
    pub content_qualifier: &'a str,
    pub signature: Option<&'a str>,
    pub synthetic: i64,
    pub exact_fqn: Option<&'a str>,
    pub anchor_kind: Option<&'a str>,
    pub anchor_pop: Option<i64>,
    pub package_tail_segments: Option<i64>,
    pub in_declarations: i64,
    pub segment_count: i64,
}

pub(super) struct PreparedUnitIdentityHasher(sha2::Sha256);

impl PreparedUnitIdentityHasher {
    pub fn new() -> Self {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(b"bifrost:prepared-unit-identities:v1\0");
        Self(hasher)
    }

    pub fn push(&mut self, unit: PreparedUnitIdentity<'_>) {
        use sha2::Digest;
        fn text(hasher: &mut sha2::Sha256, value: &str) {
            hasher.update(
                u64::try_from(value.len())
                    .expect("string length fits u64")
                    .to_le_bytes(),
            );
            hasher.update(value.as_bytes());
        }
        self.0.update(unit.key.to_le_bytes());
        self.0.update(unit.kind.to_le_bytes());
        text(&mut self.0, unit.short_name);
        text(&mut self.0, unit.identifier);
        text(&mut self.0, unit.content_qualifier);
        match unit.signature {
            Some(signature) => {
                self.0.update([1]);
                text(&mut self.0, signature);
            }
            None => self.0.update([0]),
        }
        self.0.update(unit.synthetic.to_le_bytes());
        for value in [unit.exact_fqn, unit.anchor_kind] {
            match value {
                Some(value) => {
                    self.0.update([1]);
                    text(&mut self.0, value);
                }
                None => self.0.update([0]),
            }
        }
        match unit.anchor_pop {
            Some(value) => {
                self.0.update([1]);
                self.0.update(value.to_le_bytes());
            }
            None => self.0.update([0]),
        }
        match unit.package_tail_segments {
            Some(value) => {
                self.0.update([1]);
                self.0.update(value.to_le_bytes());
            }
            None => self.0.update([0]),
        }
        self.0.update(unit.in_declarations.to_le_bytes());
        self.0.update(unit.segment_count.to_le_bytes());
    }

    pub fn segment(&mut self, ordinal: i64, kind: &str, value: &str) {
        use sha2::Digest;
        self.0.update(ordinal.to_le_bytes());
        for text in [kind, value] {
            self.0.update(
                u64::try_from(text.len())
                    .expect("string length fits u64")
                    .to_le_bytes(),
            );
            self.0.update(text.as_bytes());
        }
    }

    pub fn finish(self) -> [u8; 32] {
        use sha2::Digest;
        self.0.finalize().into()
    }
}

pub(super) type PreparedResolutionPayload = (PreparedResolutionBundle, Arc<FileState>, [u8; 32]);

impl AnalyzerStore {
    #[doc(hidden)]
    pub fn prepare_resolution_bundle_rows(
        &self,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        adapter: &dyn StoreLanguageAdapter,
        state: Arc<FileState>,
        cancellation: &CancellationToken,
    ) -> Result<Option<brokk_bifrost_resolution::store_api::PreparedResolutionRows>> {
        if key.variant != syntax.parse_variant() {
            return Err(StoreError::corrupt(
                "resolution key variant does not match prepared syntax",
            ));
        }
        if key.oid != syntax.source_oid() {
            return Err(StoreError::corrupt(
                "resolution key oid does not match prepared syntax",
            ));
        }
        if !state.source.is_empty() && state.source != syntax.source() {
            return Err(StoreError::corrupt(
                "resolution source does not match prepared syntax",
            ));
        }
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        require_complete_file_state(&state)?;
        let units = collect_stored_units(adapter, &state);
        let keys = stored_unit_keys_from_units(&units);
        let bundle = match prepare_resolution_for_state(adapter, &state, &keys, key, cancellation)?
        {
            ResolutionInteriorPreparation::Prepared(bundle) => *bundle,
            ResolutionInteriorPreparation::Cancelled => return Ok(None),
            ResolutionInteriorPreparation::Rejected(error) => return Err(error),
        };
        let logical_rows = bundle.logical_rows();
        let payload_bytes = bundle.payload_bytes();
        // collect_stored_units assigns keys in its sorted iteration order.
        let mut hasher = PreparedUnitIdentityHasher::new();
        for (index, stored) in units.iter().enumerate() {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            debug_assert_eq!(
                stored.key,
                i64::try_from(index).expect("unit index fits i64")
            );
            let qualifier =
                adapter.storage_content_qualifier(&stored.unit, &state.content_qualifier);
            let prepared_fq = prepare_unit_fq(adapter, &stored.unit, &qualifier)?;
            let exact_fqn = adapter
                .persist_content_stable_lookup_keys()
                .then(|| stored.unit.fq_name());
            hasher.push(PreparedUnitIdentity {
                key: stored.key,
                kind: code_unit_kind_to_i64(stored.unit.kind()),
                short_name: stored.unit.short_name(),
                identifier: stored.unit.identifier(),
                content_qualifier: &qualifier,
                signature: stored.unit.signature(),
                synthetic: bool_to_i64(stored.unit.is_synthetic()),
                exact_fqn: exact_fqn.as_deref(),
                anchor_kind: prepared_fq.as_ref().and_then(|fq| fq.anchor_kind),
                anchor_pop: prepared_fq.as_ref().and_then(|fq| fq.anchor_pop),
                package_tail_segments: prepared_fq.as_ref().map(|fq| fq.package_tail_segments),
                in_declarations: bool_to_i64(stored.in_declarations),
                segment_count: prepared_fq
                    .as_ref()
                    .map_or(Ok(0), |fq| usize_to_i64(fq.segments.len()))?,
            });
            if let Some(fq) = prepared_fq {
                for (ordinal, kind, segment) in &fq.segments {
                    hasher.segment(*ordinal, kind, segment);
                }
            }
        }
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let payload: PreparedResolutionPayload = (bundle, state, hasher.finish());
        Ok(Some(
            brokk_bifrost_resolution::store_api::PreparedResolutionRows::new(
                key.clone(),
                payload,
                logical_rows,
                payload_bytes,
            ),
        ))
    }
}
