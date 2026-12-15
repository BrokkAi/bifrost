use super::EnvironmentOptionKind;
use super::ir::{
    AbsentMemberProofFilter, CallIdentity, CodeQuery, CodeQueryPlan, CodeQueryPlanSource,
    CodeQueryResultDetail, DeclarationModifier, MAX_DECORATOR_BINDING_FILTER_LENGTH, QueryStep,
    ResolvedCallReceiverType,
};
use super::schema::{
    ALL_RQL_FORMS, BINDING_OF_STEP_OPTIONS, CodeQueryExecutionMode, ConfigurationCodeRelationField,
    ConfigurationFactsFilterField, ConfigurationKeyRelationField, CrossDomainField,
    DECORATOR_BINDING_STEP_OPTIONS, DependencyConfigurationRelationField, QueryStepField,
    QueryStepOp, ReceiverTypeConstraintForm, RqlForm, RqlFormClass, RqlProperty,
    SCOPE_SEED_RQL_LABELS, ScopeFilterField, binding_option_for_rql_label,
    candidate_option_for_rql_label, configuration_code_relation_field_for_rql_label,
    configuration_facts_field_for_rql_label, configuration_key_relation_field_for_rql_label,
    constrained_step_option_labels, cross_domain_field_for_rql_label,
    declaration_state_option_for_rql_label, dependency_configuration_relation_field_for_rql_label,
    export_field_for_rql_label, generation_site_field_for_rql_label,
    occurrence_option_for_rql_label, resolve_rql_schema_version,
};
use crate::sexp::{Expr, ExprKind, ParseError, ParsedSexp, parse_sexp};
use brokk_bifrost_core::analyzer::cpp_class_facts::CppClassFactKind;
use brokk_bifrost_core::analyzer::structural::facts::AssignmentSequenceKind;
use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role, RoleValueShape};
use brokk_bifrost_core::schema_version::SchemaVersionResolution;
use serde_json::{Map, Number, Value, json};
use std::fmt;
use std::ops::Range;

const MAX_SEXP_INPUT_BYTES: usize = 64 * 1024;

impl CodeQuery {
    pub fn from_sexp(input: &str) -> Result<Self, String> {
        let expr = parse_query_expr(input)?;
        let version = resolve_rql_schema_version(None)
            .expect("the RQL registry always resolves an omitted schema version");
        code_query_from_expr(&expr, version).map_err(QueryExprError::into_rql_message)
    }
}

pub fn sexp_to_json(input: &str) -> Result<Value, String> {
    let expr = parse_query_expr(input)?;
    query_expr_to_json(&expr).map_err(|error| error.message)
}

fn parse_query_expr(input: &str) -> Result<Expr, String> {
    if input.len() > MAX_SEXP_INPUT_BYTES {
        return Err(format!(
            "S-expression query is too large: {} bytes exceeds {}",
            input.len(),
            MAX_SEXP_INPUT_BYTES
        ));
    }
    let parsed = parse_query_sexp(input).map_err(parse_error_message)?;
    if let Some(error) = parsed.incomplete {
        return Err(error.message);
    }
    let expr = parsed
        .expr
        .ok_or_else(|| "expected expression, found end of input".to_string())?;
    Ok(expr)
}

fn parse_error_message(error: ParseError) -> String {
    error.message
}

pub(super) fn parse_query_sexp(input: &str) -> Result<ParsedSexp, ParseError> {
    parse_sexp(input).map_err(|mut error| {
        if error.message == "unexpected input after the expression" {
            error.message = "unexpected input after the query".to_string();
        }
        error
    })
}

/// An error lowering one already-parsed RQL subtree.
///
/// `range` always points into the original enclosing S-expression source, so
/// RQLP can surface a nested selector error without rendering and reparsing
/// the selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryExprError {
    pub path: String,
    pub range: Range<usize>,
    pub message: String,
    pub origin: QueryExprErrorOrigin,
    kind: QueryExprErrorKind,
}

/// Whether a diagnostic names local selector structure or a scope supplied by
/// the embedding. Ranges always remain in the local expression/document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryExprErrorOrigin {
    Local,
    SharedScope,
}

#[derive(Debug)]
pub(super) struct QueryLowerError {
    pub(super) range: Range<usize>,
    pub(super) message: String,
}

type LowerResult<T> = Result<T, QueryLowerError>;

trait LocateLoweringError<T> {
    fn at(self, expr: &Expr) -> LowerResult<T>;
}

impl<T> LocateLoweringError<T> for Result<T, String> {
    fn at(self, expr: &Expr) -> LowerResult<T> {
        self.map_err(|message| QueryLowerError {
            range: expr.range.clone(),
            message,
        })
    }
}

fn lower_error(expr: &Expr, message: impl Into<String>) -> QueryLowerError {
    QueryLowerError {
        range: expr.range.clone(),
        message: message.into(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueryExprErrorKind {
    Lowering,
    Semantic,
}

impl QueryExprError {
    fn into_rql_message(self) -> String {
        match self.kind {
            QueryExprErrorKind::Lowering => self.message,
            QueryExprErrorKind::Semantic => self.to_string(),
        }
    }
}

impl fmt::Display for QueryExprError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            formatter.write_str(&self.message)
        } else {
            write!(
                formatter,
                "invalid query at {}: {}",
                self.path, self.message
            )
        }
    }
}

impl std::error::Error for QueryExprError {}

/// Lower an already-parsed RQL subtree to the canonical query JSON shape.
pub(crate) fn query_expr_to_json(expr: &Expr) -> Result<Value, QueryExprError> {
    query_to_json(expr).map_err(|error| {
        let path = super::source::query_expr_path_for_range(expr, &error.range)
            .unwrap_or_else(|| "match".to_string());
        QueryExprError {
            path,
            range: error.range,
            message: error.message,
            origin: QueryExprErrorOrigin::Local,
            kind: QueryExprErrorKind::Lowering,
        }
    })
}

/// Lower and validate an already-parsed RQL subtree exactly once.
///
/// The caller supplies the independently resolved RQL schema version. Inline
/// policy selectors therefore do not need a source-text reconstruction step.
pub fn code_query_from_expr(
    expr: &Expr,
    schema: SchemaVersionResolution,
) -> Result<CodeQuery, QueryExprError> {
    let mut value = query_expr_to_json(expr)?;
    let Some(object) = value.as_object_mut() else {
        panic!("RQL lowering always produces a query object");
    };
    object.insert("schema_version".to_string(), json!(schema.version));
    let mut query = CodeQuery::from_json(&value).map_err(|error| {
        let range = super::source::query_expr_range_for_path(expr, &error.path);
        QueryExprError {
            path: error.path,
            range,
            message: error.message,
            origin: QueryExprErrorOrigin::Local,
            kind: QueryExprErrorKind::Semantic,
        }
    })?;
    annotate_call_identity_ranges(&mut query.plan, expr, "");
    Ok(query)
}

fn annotate_call_identity_ranges(plan: &mut CodeQueryPlan, expr: &Expr, path: &str) {
    let child_path = |field: String| {
        if path.is_empty() {
            field
        } else {
            format!("{path}.{field}")
        }
    };
    match &mut plan.source {
        CodeQueryPlanSource::Set { op, branches } => {
            for (index, branch) in branches.iter_mut().enumerate() {
                let branch_path = child_path(format!("{}[{index}]", op.label()));
                annotate_call_identity_ranges(branch, expr, &branch_path);
            }
        }
        CodeQueryPlanSource::CallReachability(relation) => {
            annotate_call_identity_ranges(
                &mut relation.sources,
                expr,
                &child_path("call_reachability.sources".into()),
            );
            annotate_call_identity_ranges(
                &mut relation.sinks,
                expr,
                &child_path("call_reachability.sinks".into()),
            );
        }
        CodeQueryPlanSource::Correlate(correlation) => {
            annotate_call_identity_ranges(
                &mut correlation.code,
                expr,
                &child_path("correlate.code".to_owned()),
            );
            annotate_call_identity_ranges(
                &mut correlation.configuration,
                expr,
                &child_path("correlate.configuration".to_owned()),
            );
        }
        CodeQueryPlanSource::RequireBoth(requirement) => {
            annotate_call_identity_ranges(
                &mut requirement.code,
                expr,
                &child_path("require_both.code".to_owned()),
            );
            annotate_call_identity_ranges(
                &mut requirement.configuration,
                expr,
                &child_path("require_both.configuration".to_owned()),
            );
        }
        CodeQueryPlanSource::Join(join) => {
            annotate_call_identity_ranges(&mut join.left, expr, &child_path("join.left".into()));
            annotate_call_identity_ranges(&mut join.right, expr, &child_path("join.right".into()));
        }
        CodeQueryPlanSource::Seed(seed) => {
            for (pattern, field) in std::iter::once((&mut seed.root, "match"))
                .chain(seed.inside.iter_mut().map(|pattern| (pattern, "inside")))
                .chain(
                    seed.inside_decl
                        .iter_mut()
                        .map(|pattern| (pattern, "inside_decl")),
                )
                .chain(
                    seed.inside_iteration
                        .iter_mut()
                        .map(|pattern| (pattern, "inside_iteration")),
                )
                .chain(
                    seed.not_inside
                        .iter_mut()
                        .map(|pattern| (pattern, "not_inside")),
                )
            {
                annotate_pattern_qualifying_ranges(pattern, expr, &child_path(field.to_owned()));
            }
        }
        CodeQueryPlanSource::Occurrences(_)
        | CodeQueryPlanSource::Scopes(_)
        | CodeQueryPlanSource::Bindings(_)
        | CodeQueryPlanSource::Paths(_)
        | CodeQueryPlanSource::GenerationSites(_)
        | CodeQueryPlanSource::Exports(_)
        | CodeQueryPlanSource::DependencyEvidence(_)
        | CodeQueryPlanSource::ConfigurationFacts(_) => {}
    }
    let steps_path = if path.is_empty() {
        "steps".to_owned()
    } else {
        format!("{path}.steps")
    };
    for (index, step) in plan.steps.iter_mut().enumerate() {
        match step {
            QueryStep::ReferencesOf(filter)
            | QueryStep::UsedBy(filter)
            | QueryStep::Uses(filter) => {
                if let Some(enclosing) = &mut filter.enclosing {
                    annotate_pattern_qualifying_ranges(
                        &mut enclosing.pattern,
                        expr,
                        &format!("{steps_path}[{index}].enclosing"),
                    );
                }
            }
            QueryStep::EdgesOf(filter) | QueryStep::EdgesFrom(filter) => {
                if let Some(enclosing) = &mut filter.enclosing {
                    annotate_pattern_qualifying_ranges(
                        &mut enclosing.pattern,
                        expr,
                        &format!("{steps_path}[{index}].enclosing"),
                    );
                }
            }
            QueryStep::ResolvedCall(filter) => {
                annotate_call_identity_range(
                    &mut filter.resolves_to,
                    expr,
                    &format!("{steps_path}[{index}].resolves_to"),
                );
                if let Some(receiver_type) = &mut filter.receiver_type {
                    let path_suffix =
                        if matches!(receiver_type, ResolvedCallReceiverType::AssignableTo { .. }) {
                            ".assignable_to"
                        } else {
                            ""
                        };
                    annotate_call_identity_range(
                        receiver_type.root_mut(),
                        expr,
                        &format!("{steps_path}[{index}].receiver_type{path_suffix}"),
                    );
                }
            }
            QueryStep::ExactExternalCallee(Some(identity)) => annotate_call_identity_range(
                identity,
                expr,
                &format!("{steps_path}[{index}].resolves_to"),
            ),
            QueryStep::ResolvedValue(filter) => annotate_call_identity_range(
                &mut filter.resolves_to,
                expr,
                &format!("{steps_path}[{index}].resolves_to"),
            ),
            _ => {}
        }
    }
}

fn annotate_pattern_qualifying_ranges(pattern: &mut super::ir::Pattern, expr: &Expr, path: &str) {
    pattern
        .visit_qualifying_types_mut_with_path::<std::convert::Infallible>(path, &mut |ty, path| {
            let mut pending = vec![(ty, path.to_owned())];
            while let Some((ty, path)) = pending.pop() {
                annotate_call_identity_range(
                    &mut ty.identity,
                    expr,
                    &format!("{path}.identity.qualified"),
                );
                for (index, argument) in ty.arguments.iter_mut().enumerate() {
                    pending.push((argument, format!("{path}.arguments[{index}]")));
                }
            }
            Ok(())
        })
        .expect("source annotation cannot fail");
}

fn annotate_call_identity_range(identity: &mut CallIdentity, expr: &Expr, path: &str) {
    if let CallIdentity::Qualified { source_range, .. } = identity {
        *source_range = Some(super::source::query_expr_range_for_path(expr, path));
    }
}

/// Lower a local selector with embedding-owned language and path context.
///
/// Shared expressions are structured `Expr` values and are never spliced into
/// source text. Scope-conflict ranges point into `expr` so callers can
/// attribute them to the referenced selector even when shared atoms come from
/// another document.
pub fn code_query_from_expr_with_scope(
    expr: &Expr,
    schema: SchemaVersionResolution,
    languages: &[Expr],
    where_globs: &[Expr],
) -> Result<CodeQuery, QueryExprError> {
    let mut value = query_expr_to_json(expr)?;
    value
        .as_object_mut()
        .expect("RQL lowering produces an object")
        .insert("schema_version".into(), json!(schema.version));
    let mut query = CodeQuery::from_json_unvalidated_with_schema_registry(
        &value,
        super::schema::rql_schema_version_registry(),
    )
    .map_err(|error| QueryExprError {
        range: super::source::query_expr_range_for_path(expr, &error.path),
        path: error.path,
        message: error.message,
        origin: QueryExprErrorOrigin::Local,
        kind: QueryExprErrorKind::Semantic,
    })?;
    annotate_call_identity_ranges(&mut query.plan, expr, "");
    let shared_globs = where_globs
        .iter()
        .map(string_arg)
        .collect::<LowerResult<Vec<_>>>()
        .map_err(|error| shared_scope_error(expr, "where", error))?;
    let shared_scope = super::decode::decode_path_scope(&array_of_strings(shared_globs), "where")
        .map_err(|error| {
        shared_scope_error(expr, &error.path, lower_error(expr, error.message))
    })?;
    let shared_labels =
        language_args(languages).map_err(|error| shared_scope_error(expr, "languages", error))?;
    let shared_languages =
        super::decode::decode_languages(&array_of_strings(shared_labels), "languages").map_err(
            |error| shared_scope_error(expr, &error.path, lower_error(expr, error.message)),
        )?;
    super::decode::conjoin_plan_scope(
        &mut query.plan,
        (!where_globs.is_empty()).then_some(&shared_scope),
        (!languages.is_empty()).then_some(&shared_languages),
        "",
    )
    .map_err(|error| shared_scope_error(expr, &error.path, lower_error(expr, error.message)))?;
    query.validate_steps().map_err(|error| QueryExprError {
        range: super::source::query_expr_range_for_path(expr, &error.path),
        path: error.path,
        message: error.message,
        origin: QueryExprErrorOrigin::Local,
        kind: QueryExprErrorKind::Semantic,
    })?;
    Ok(query)
}

fn shared_scope_error(expr: &Expr, path: &str, error: QueryLowerError) -> QueryExprError {
    let range = super::source::query_expr_range_for_path(expr, path);
    QueryExprError {
        path: path.to_string(),
        range,
        message: error.message,
        origin: QueryExprErrorOrigin::SharedScope,
        kind: QueryExprErrorKind::Semantic,
    }
}

/// Reject query output controls that an embedding must own itself.
///
/// Policy evaluation fixes its result detail and finding budget independently
/// of authored selectors. Keeping this check beside the RQL form registry
/// prevents the policy frontend from growing a second list of query keywords.
pub fn validate_policy_selector_expr(expr: &Expr) -> Result<(), QueryExprError> {
    let mut stack = vec![expr];
    while let Some(current) = stack.pop() {
        let items = match &current.kind {
            ExprKind::List(items) | ExprKind::Vector(items) => items,
            ExprKind::String(_) | ExprKind::Symbol(_) | ExprKind::Number(_) => continue,
        };
        if matches!(&current.kind, ExprKind::List(_))
            && let Some(head) = items.first()
            && let Some(label) = head.as_symbol()
            && let Some(
                form @ (RqlForm::Limit
                | RqlForm::ResultDetail
                | RqlForm::Explain
                | RqlForm::Profile),
            ) = RqlForm::from_label(label)
        {
            let (path, authored_label) = match form {
                RqlForm::Limit => ("limit", "limit"),
                RqlForm::ResultDetail => ("result_detail", "result-detail"),
                RqlForm::Explain => ("execution_mode", "explain"),
                RqlForm::Profile => ("execution_mode", "profile"),
                _ => unreachable!("output-control forms were filtered above"),
            };
            return Err(QueryExprError {
                path: path.to_string(),
                range: head.range.clone(),
                message: format!(
                    "policy selectors cannot author `{authored_label}`; policy evaluation owns query output controls"
                ),
                origin: QueryExprErrorOrigin::Local,
                kind: QueryExprErrorKind::Semantic,
            });
        }
        stack.extend(items.iter().rev());
    }
    Ok(())
}

/// Reject decoded policy joins, attributing the typed operator to its source.
pub fn validate_policy_selector_plan(query: &CodeQuery, expr: &Expr) -> Result<(), QueryExprError> {
    if !query.plan.contains_join() {
        return Ok(());
    }
    let mut pending = vec![(&query.plan, String::new())];
    while let Some((plan, path)) = pending.pop() {
        let location = if matches!(plan.source, CodeQueryPlanSource::Join(_)) {
            Some(super::child_path(&path, "join"))
        } else {
            plan.steps
                .iter()
                .position(|step| matches!(step, QueryStep::LeftOf | QueryStep::RightOf))
                .map(|index| format!("{}[{index}]", super::child_path(&path, "steps")))
        };
        if let Some(path) = location {
            return Err(QueryExprError {
                range: super::source::query_expr_range_for_path(expr, &path),
                path,
                message: "join is not yet supported in policy rules (Ref #13942)".into(),
                origin: QueryExprErrorOrigin::Local,
                kind: QueryExprErrorKind::Semantic,
            });
        }
        let child_fields: Vec<String> = match &plan.source {
            CodeQueryPlanSource::Set { op, branches } => (0..branches.len())
                .map(|index| format!("{}[{index}]", op.label()))
                .collect(),
            CodeQueryPlanSource::CallReachability(_) => {
                ["call_reachability.sources", "call_reachability.sinks"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            }
            CodeQueryPlanSource::Correlate(_) => ["correlate.code", "correlate.configuration"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            CodeQueryPlanSource::RequireBoth(_) => {
                ["require_both.code", "require_both.configuration"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            }
            _ => Vec::new(),
        };
        pending.extend(
            plan.source
                .child_plans()
                .into_iter()
                .zip(child_fields)
                .map(|(child, field)| (child, super::child_path(&path, &field))),
        );
    }
    unreachable!("contains_join identified an operator in the decoded plan")
}

pub(super) fn query_to_json(expr: &Expr) -> LowerResult<Value> {
    if let Some(value) = wrapper_query_to_json(expr)? {
        return Ok(value);
    }
    Ok(json!({ "match": pattern_to_json(expr)? }))
}

fn wrapper_query_to_json(expr: &Expr) -> LowerResult<Option<Value>> {
    let Some(items) = expr.as_list() else {
        return Ok(None);
    };
    let Some(head) = head_symbol(items)? else {
        return Ok(None);
    };
    let Some(form) = RqlForm::from_label(head) else {
        return Ok(None);
    };
    if form.class() != RqlFormClass::Wrapper {
        return Ok(None);
    }
    match form {
        RqlForm::Where => {
            if items.len() < 3 {
                return Err(lower_error(
                    expr,
                    "(where ...) requires at least one glob and a query",
                ));
            }
            let mut query = query_object(&items[items.len() - 1])?;
            let globs = items[1..items.len() - 1]
                .iter()
                .map(string_arg)
                .collect::<Result<Vec<_>, _>>()?;
            let scope = combine_scope_values(query.get("where").cloned(), array_of_strings(globs))
                .at(expr)?;
            query.insert("where".to_string(), scope);
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Language => {
            if items.len() < 3 {
                return Err(lower_error(
                    expr,
                    "(language ...) requires at least one label and a query",
                ));
            }
            let mut query = query_object(&items[items.len() - 1])?;
            let labels = language_args(&items[1..items.len() - 1])?;
            let languages =
                combine_language_values(query.get("languages").cloned(), array_of_strings(labels))
                    .at(expr)?;
            query.insert("languages".to_string(), languages);
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Limit => {
            expect_len(expr, items, 3, "limit")?;
            let mut query = query_object(&items[2])?;
            insert_unique(&mut query, "limit", number_value(&items[1], "limit")?).at(expr)?;
            Ok(Some(Value::Object(query)))
        }
        RqlForm::ResultDetail => {
            expect_len(expr, items, 3, head)?;
            let mut query = query_object(&items[2])?;
            insert_unique(
                &mut query,
                "result_detail",
                Value::String(result_detail_arg(&items[1])?),
            )
            .at(expr)?;
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Explain | RqlForm::Profile => {
            expect_len(expr, items, 2, head)?;
            let mut query = query_object(&items[1])?;
            let mode = if form == RqlForm::Explain {
                CodeQueryExecutionMode::Explain
            } else {
                CodeQueryExecutionMode::Profile
            };
            insert_unique(
                &mut query,
                "execution_mode",
                Value::String(mode.label().to_string()),
            )
            .at(&items[0])?;
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Inside | RqlForm::InsideDecl | RqlForm::InsideIteration | RqlForm::NotInside => {
            expect_len(expr, items, 3, head)?;
            let mut query = query_object(&items[2])?;
            let field = match form {
                RqlForm::Inside => "inside",
                RqlForm::InsideDecl => "inside_decl",
                RqlForm::InsideIteration => "inside_iteration",
                RqlForm::NotInside => "not_inside",
                _ => unreachable!("containment forms were filtered above"),
            };
            insert_unique(&mut query, field, pattern_to_json(&items[1])?).at(expr)?;
            Ok(Some(Value::Object(query)))
        }
        RqlForm::CallReachability => {
            if !(items.len() - 1).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    "call-reachability expects keyword/query pairs",
                ));
            }
            let mut body = Map::new();
            for pair in items[1..].as_chunks::<2>().0 {
                let field = pair[0]
                    .as_symbol()
                    .and_then(super::schema::call_reachability_field_for_rql_label)
                    .ok_or_else(|| lower_error(&pair[0], "unknown call-reachability option"))?;
                let value = match field {
                    super::schema::CallReachabilityField::Sources
                    | super::schema::CallReachabilityField::Sinks => query_to_json(&pair[1])?,
                    super::schema::CallReachabilityField::Depth => {
                        non_negative_integer_value(&pair[1])?
                    }
                };
                insert_unique(&mut body, field.label(), value).at(&pair[0])?;
            }
            Ok(Some(json!({ "call_reachability": body })))
        }
        RqlForm::Correlate | RqlForm::RequireBoth => {
            let operator = cross_domain_inputs_to_json(expr, head, &items[1..])?;
            let mut query = Map::new();
            let field = if form == RqlForm::Correlate {
                "correlate"
            } else {
                "require_both"
            };
            query.insert(field.to_string(), Value::Object(operator));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Union | RqlForm::Intersect | RqlForm::Except => {
            if items.len() < 3 {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) requires at least two queries"),
                ));
            }
            let branches = items[1..]
                .iter()
                .map(query_to_json)
                .collect::<Result<Vec<_>, _>>()?;
            let mut query = Map::new();
            query.insert(head.to_string(), Value::Array(branches));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Join => {
            if items.len() != 9 {
                return Err(lower_error(
                    expr,
                    "join expects :kind, :on, :left and :right",
                ));
            }
            let mut body = Map::new();
            for option in items[1..].as_chunks::<2>().0 {
                let label = option[0]
                    .as_symbol()
                    .ok_or_else(|| lower_error(&option[0], "expected a join option"))?;
                let value = match label {
                    ":kind" => Value::String(symbol_or_string(&option[1])?),
                    ":on" => {
                        let fields = option[1]
                            .as_list()
                            .filter(|fields| fields.len() == 2)
                            .ok_or_else(|| {
                                lower_error(&option[1], "join :on requires two field paths")
                            })?;
                        Value::Array(
                            fields
                                .iter()
                                .map(symbol_or_string)
                                .map(|field| field.map(Value::String))
                                .collect::<Result<Vec<_>, _>>()?,
                        )
                    }
                    ":left" | ":right" => query_to_json(&option[1])?,
                    _ => return Err(lower_error(&option[0], "unknown join option")),
                };
                insert_unique(&mut body, &label[1..], value).at(&option[0])?;
            }
            Ok(Some(json!({ "join": body })))
        }
        RqlForm::LeftOf | RqlForm::RightOf => {
            expect_len(expr, items, 2, head)?;
            let op = if form == RqlForm::LeftOf {
                "left_of"
            } else {
                "right_of"
            };
            let mut step = Map::new();
            step.insert("op".into(), Value::String(op.into()));
            append_step(expr, &items[1], step)
        }
        RqlForm::Filter => {
            if items.len() != 4 || items[1].as_symbol() != Some(":where") {
                return Err(lower_error(
                    expr,
                    "(filter ...) expects :where, a bounded predicate list, and a query",
                ));
            }
            let predicates = row_predicates_value(&items[2])?;
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String("filter".to_string()));
            step.insert("where".to_string(), predicates);
            append_step(expr, &items[3], step)
        }
        RqlForm::Project => {
            if items.len() != 4 || items[1].as_symbol() != Some(":columns") {
                return Err(lower_error(
                    expr,
                    "(project ...) expects :columns, a bounded column list, and a query",
                ));
            }
            let columns = row_projection_columns_value(&items[2])?;
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String("project".to_string()));
            step.insert("columns".to_string(), columns);
            append_step(expr, &items[3], step)
        }
        RqlForm::Anchor => {
            if items.len() != 4 || items[1].as_symbol() != Some(":capture") {
                return Err(lower_error(
                    expr,
                    "(anchor ...) expects :capture, a capture name, and a query",
                ));
            }
            let capture = string_arg(&items[2])?;
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String("anchor".to_string()));
            step.insert("capture".to_string(), Value::String(capture));
            append_step(expr, &items[3], step)
        }
        RqlForm::IdenticalCaptures => {
            if items.len() != 6
                || items[1].as_symbol() != Some(":left")
                || items[3].as_symbol() != Some(":right")
            {
                return Err(lower_error(
                    expr,
                    "(identical-captures ...) expects :left, a capture name, :right, a capture name, and a query",
                ));
            }
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String("identical_captures".to_string()),
            );
            step.insert("left".to_string(), Value::String(string_arg(&items[2])?));
            step.insert("right".to_string(), Value::String(string_arg(&items[4])?));
            append_step(expr, &items[5], step)
        }
        RqlForm::StatementFacts => {
            if items.len() != 4 || items[1].as_symbol() != Some(":kind") {
                return Err(lower_error(
                    expr,
                    "(statement-facts ...) expects :kind, a statement fact label, and a query",
                ));
            }
            let label = symbol_or_string(&items[2])?;
            let kind =
                brokk_bifrost_core::analyzer::statement_facts::StatementFactKind::from_label(
                    &label,
                )
                .ok_or_else(|| {
                    lower_error(&items[2], format!("unknown statement fact `{label}`"))
                })?;
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String("statement_facts".to_string()),
            );
            step.insert(
                QueryStepField::StatementFactKind.label().to_string(),
                Value::String(kind.label().to_string()),
            );
            append_step(expr, &items[3], step)
        }
        RqlForm::CppFacts => {
            let option = items
                .get(1)
                .and_then(Expr::as_symbol)
                .and_then(|label| QueryStepOp::CppFacts.option_for_rql_label(label));
            if items.len() != 4
                || option.is_none_or(|option| option.field() != QueryStepField::CppFactKind)
            {
                return Err(lower_error(
                    expr,
                    "(cpp-facts ...) expects :kind RULE followed by a query",
                ));
            }
            let kind_expr = &items[2];
            let kind_label = symbol_or_string(kind_expr)?;
            if CppClassFactKind::from_label(&kind_label).is_none() {
                return Err(lower_error(
                    kind_expr,
                    format!(
                        "(cpp-facts :kind ...) must be one of {}",
                        CppClassFactKind::ALL
                            .iter()
                            .map(|kind| kind.label())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ));
            }
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::CppFacts.label().to_string()),
            );
            step.insert(
                QueryStepField::CppFactKind.json_label().to_string(),
                Value::String(kind_label),
            );
            append_step(expr, &items[3], step)
        }
        RqlForm::ProgramPointById => {
            let op = form
                .query_step_op()
                .expect("program-point-by-id declares a query step");
            let option = items
                .get(1)
                .and_then(Expr::as_symbol)
                .and_then(|label| op.option_for_rql_label(label));
            if items.len() != 4
                || option.is_none_or(|option| option.field() != QueryStepField::ProgramPointId)
            {
                return Err(lower_error(
                    expr,
                    "(program-point-by-id ...) expects :id, a public program-point id string, and a procedure query",
                ));
            }
            let id = string_arg(&items[2])?;
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String(op.label().to_string()));
            step.insert(
                option
                    .expect("validated program-point-by-id option")
                    .field()
                    .label()
                    .to_string(),
                Value::String(id),
            );
            append_step(expr, &items[3], step)
        }
        RqlForm::EnclosingDecl
        | RqlForm::ProcedureOf
        | RqlForm::ProgramPointOf
        | RqlForm::CfgEntry
        | RqlForm::CfgExits
        | RqlForm::CfgSuccessorEdges
        | RqlForm::CfgPredecessorEdges
        | RqlForm::CfgEdgeSource
        | RqlForm::CfgEdgeTarget
        | RqlForm::ClassSet
        | RqlForm::RustMarkerImplsOf
        | RqlForm::RustPointerFindings
        | RqlForm::FileOf
        | RqlForm::ImportsOf
        | RqlForm::ImportersOf
        | RqlForm::PythonImportSite
        | RqlForm::PythonImportCycles
        | RqlForm::PythonCommentedOutCode
        | RqlForm::Members
        | RqlForm::Owner => {
            expect_len(expr, items, 2, head)?;
            let mut query = query_object(&items[1])?;
            let steps = query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?;
            let op = form
                .query_step_op()
                .expect("typed pipeline wrapper has a declarative query-step association")
                .label();
            steps.push(json!({ "op": op }));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Typestate => {
            let option = items
                .get(1)
                .and_then(Expr::as_symbol)
                .and_then(|label| QueryStepOp::Typestate.option_for_rql_label(label));
            if items.len() != 4
                || option.is_none_or(|option| option.field() != QueryStepField::ProtocolRef)
            {
                return Err(lower_error(
                    expr,
                    "(typestate ...) expects :protocol-ref namespace:name followed by a query",
                ));
            }
            let protocol_ref = symbol_or_string(&items[2])?;
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::Typestate.label().to_string()),
            );
            step.insert(
                option
                    .expect("validated typestate option")
                    .field()
                    .label()
                    .to_string(),
                Value::String(protocol_ref),
            );
            let mut query = query_object(&items[3])?;
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(Value::Object(step));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::ValueFlow => {
            let option = items
                .get(1)
                .and_then(Expr::as_symbol)
                .and_then(|label| QueryStepOp::ValueFlow.option_for_rql_label(label));
            if items.len() != 4
                || option.is_none_or(|option| option.field() != QueryStepField::PlanRef)
            {
                return Err(lower_error(
                    expr,
                    "(value-flow ...) expects :plan-ref namespace:name followed by a query",
                ));
            }
            let plan_ref = symbol_or_string(&items[2])?;
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::ValueFlow.label().to_string()),
            );
            step.insert(
                option
                    .expect("validated value-flow option")
                    .field()
                    .label()
                    .to_string(),
                Value::String(plan_ref),
            );
            let mut query = query_object(&items[3])?;
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(Value::Object(step));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Taint => {
            let option = items
                .get(1)
                .and_then(Expr::as_symbol)
                .and_then(|label| QueryStepOp::Taint.option_for_rql_label(label));
            if items.len() != 4
                || option.is_none_or(|option| option.field() != QueryStepField::TaintRef)
            {
                return Err(lower_error(
                    expr,
                    "(taint ...) expects :taint-ref namespace:name followed by a query",
                ));
            }
            let taint_ref = symbol_or_string(&items[2])?;
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::Taint.label().to_string()),
            );
            step.insert(
                option
                    .expect("validated taint option")
                    .field()
                    .label()
                    .to_string(),
                Value::String(taint_ref),
            );
            let mut query = query_object(&items[3])?;
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(Value::Object(step));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::AbsentMember => {
            if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects option/value pairs followed by a query"),
                ));
            }
            let op = QueryStepOp::AbsentMember;
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String(op.label().to_string()));
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let key = pair[0].as_symbol().ok_or_else(|| {
                    lower_error(
                        &pair[0],
                        format!("({head} ...) option names must be symbols"),
                    )
                })?;
                let option = op.option_for_rql_label(key).ok_or_else(|| {
                    lower_error(&pair[0], format!("({head} ...) accepts only :proof"))
                })?;
                let label = symbol_or_string(&pair[1])?;
                if AbsentMemberProofFilter::from_label(&label).is_none() {
                    return Err(lower_error(
                        &pair[1],
                        format!(
                            "({head} :proof ...) must be one of {}",
                            constrained_step_option_labels(option.field()).join(", ")
                        ),
                    ));
                }
                if step
                    .insert(option.field().label().to_string(), Value::String(label))
                    .is_some()
                {
                    return Err(lower_error(
                        &pair[0],
                        format!("({head} ...) repeats option {key}"),
                    ));
                }
            }
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::Witness => {
            if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    "(witness ...) expects option/value pairs followed by a query",
                ));
            }
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String("witness".to_string()));
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let key = pair[0].as_symbol().ok_or_else(|| {
                    lower_error(&pair[0], "(witness ...) option names must be symbols")
                })?;
                let field = QueryStepOp::Witness
                    .option_for_rql_label(key)
                    .ok_or_else(|| {
                        lower_error(
                            &pair[0],
                            "(witness ...) accepts only :max-steps and :max-bytes",
                        )
                    })?
                    .field()
                    .label();
                if step
                    .insert(field.to_string(), number_value(&pair[1], "witness")?)
                    .is_some()
                {
                    return Err(lower_error(
                        &pair[0],
                        format!("(witness ...) repeats option {key}"),
                    ));
                }
            }
            let mut query = query_object(items.last().expect("witness wrapper has a query"))?;
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(Value::Object(step));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::ReferencesOf | RqlForm::UsedBy | RqlForm::Uses => {
            if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects option/value pairs followed by a query"),
                ));
            }
            let query_expr = items.last().expect("reference wrapper has a query");
            let mut query = query_object(query_expr)?;
            let op = match form {
                RqlForm::ReferencesOf => "references_of",
                RqlForm::UsedBy => "used_by",
                RqlForm::Uses => "uses",
                _ => unreachable!("reference wrapper filtered above"),
            };
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String(op.to_string()));
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let key = pair[0].as_symbol().ok_or_else(|| {
                    lower_error(
                        &pair[0],
                        format!("({head} ...) option names must be symbols"),
                    )
                })?;
                let (field, value) = match key {
                    ":reference-kinds" => {
                        let values = pair[1].as_sequence().ok_or_else(|| {
                            lower_error(
                                &pair[1],
                                format!("({head} :reference-kinds ...) requires a vector"),
                            )
                        })?;
                        let labels = values
                            .iter()
                            .map(symbol_or_string)
                            .collect::<Result<Vec<_>, _>>()?
                            .into_iter()
                            .map(|label| label.replace('-', "_"))
                            .collect();
                        ("reference_kinds", array_of_strings(labels))
                    }
                    ":proof" => (
                        "proof",
                        Value::String(symbol_or_string(&pair[1])?.replace('-', "_")),
                    ),
                    ":surface" => (
                        "surface",
                        Value::String(symbol_or_string(&pair[1])?.replace('-', "_")),
                    ),
                    ":enclosing" if matches!(form, RqlForm::ReferencesOf) => {
                        ("enclosing", pattern_to_json(&pair[1])?)
                    }
                    _ => {
                        return Err(lower_error(
                            &pair[0],
                            format!(
                                "({head} ...) accepts only :reference-kinds, :proof, and :surface"
                            ),
                        ));
                    }
                };
                if step.insert(field.to_string(), value).is_some() {
                    return Err(lower_error(
                        &pair[0],
                        format!("({head} ...) repeats option {key}"),
                    ));
                }
            }
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(Value::Object(step));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Callers | RqlForm::Callees | RqlForm::CallSitesTo | RqlForm::CallSitesFrom => {
            if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects option/value pairs followed by a query"),
                ));
            }
            let query_expr = items.last().expect("call wrapper has a query");
            let mut query = query_object(query_expr)?;
            let op = match form {
                RqlForm::Callers => "callers",
                RqlForm::Callees => "callees",
                RqlForm::CallSitesTo => "call_sites_to",
                RqlForm::CallSitesFrom => "call_sites_from",
                _ => unreachable!("call wrapper filtered above"),
            };
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String(op.to_string()));
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let key = pair[0].as_symbol().ok_or_else(|| {
                    lower_error(
                        &pair[0],
                        format!("({head} ...) option names must be symbols"),
                    )
                })?;
                let (field, value) = match key {
                    ":depth" if matches!(form, RqlForm::Callers | RqlForm::Callees) => {
                        ("depth", number_value(&pair[1], head)?)
                    }
                    ":proof" => (
                        "proof",
                        Value::String(symbol_or_string(&pair[1])?.replace('-', "_")),
                    ),
                    ":completeness" if matches!(form, RqlForm::Callers | RqlForm::Callees) => {
                        let label = symbol_or_string(&pair[1])?.replace('-', "_");
                        if super::schema::call_traversal_completeness_from_label(&label).is_none() {
                            return Err(lower_error(
                                &pair[1],
                                "expected exhaustive or proven-subset",
                            ));
                        }
                        ("completeness", Value::String(label))
                    }
                    _ => {
                        return Err(lower_error(
                            &pair[0],
                            format!(
                                "({head} ...) accepts :proof{}",
                                if matches!(form, RqlForm::Callers | RqlForm::Callees) {
                                    " , :depth, and :completeness"
                                } else {
                                    ""
                                }
                            ),
                        ));
                    }
                };
                if step.insert(field.to_string(), value).is_some() {
                    return Err(lower_error(
                        &pair[0],
                        format!("({head} ...) repeats option {key}"),
                    ));
                }
            }
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(Value::Object(step));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::CallInput => {
            if items.len() != 4 {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects one selector option followed by a query"),
                ));
            }
            let key = items[1].as_symbol().ok_or_else(|| {
                lower_error(&items[1], format!("({head} ...) selector must be a symbol"))
            })?;
            let (field, value) = match key {
                ":receiver" if items[2].as_symbol() == Some("true") => {
                    ("receiver", Value::Bool(true))
                }
                ":receiver" => {
                    return Err(lower_error(
                        &items[2],
                        format!("({head} :receiver ...) requires true"),
                    ));
                }
                ":parameter-index" => ("parameter_index", number_value(&items[2], head)?),
                ":parameter-name" => (
                    "parameter_name",
                    Value::String(symbol_or_string(&items[2])?),
                ),
                _ => {
                    return Err(lower_error(
                        &items[1],
                        format!(
                            "({head} ...) requires :receiver, :parameter-index, or :parameter-name"
                        ),
                    ));
                }
            };
            let mut query = query_object(&items[3])?;
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String("call_input".to_string()));
            step.insert(field.to_string(), value);
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(Value::Object(step));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::ResolvedCall => {
            if items.len() < 6 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    format!(
                        "({head} ...) expects :resolves-to, :proof, an optional :receiver-type, and a query"
                    ),
                ));
            }
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::ResolvedCall.label().to_string()),
            );
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let key = pair[0].as_symbol().ok_or_else(|| {
                    lower_error(
                        &pair[0],
                        format!("({head} ...) option names must be symbols"),
                    )
                })?;
                let option = QueryStepOp::ResolvedCall
                    .option_for_rql_label(key)
                    .ok_or_else(|| lower_error(&pair[0], format!("unknown {head} option {key}")))?;
                let value = match option.field() {
                    QueryStepField::ResolvesTo => call_identity_value(&pair[1], head)?,
                    QueryStepField::ReceiverType => receiver_type_value(&pair[1], head)?,
                    QueryStepField::CallProof => {
                        Value::String(symbol_or_string(&pair[1])?.replace('-', "_"))
                    }
                    _ => unreachable!("resolved-call registry contains only its three options"),
                };
                if step
                    .insert(option.field().label().to_string(), value)
                    .is_some()
                {
                    return Err(lower_error(
                        &pair[0],
                        format!("({head} ...) repeats option {key}"),
                    ));
                }
            }
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::ExactExternalCallee => {
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::ExactExternalCallee.label().to_string()),
            );
            match items.len() {
                2 => {}
                4 if QueryStepOp::ExactExternalCallee
                    .option_for_rql_label(items[1].as_symbol().unwrap_or_default())
                    .is_some() =>
                {
                    step.insert(
                        "resolves_to".to_string(),
                        call_identity_value(&items[2], head)?,
                    );
                }
                _ => {
                    return Err(lower_error(
                        expr,
                        "exact-external-callee expects optional :resolves-to and a query",
                    ));
                }
            }
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::ResolvedValue => {
            if items.len() < 6 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    "(resolved-value ...) expects :resolves-to, :proof, and a query",
                ));
            }
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::ResolvedValue.label().to_string()),
            );
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let key = pair[0].as_symbol().ok_or_else(|| {
                    lower_error(&pair[0], "resolved-value option names must be symbols")
                })?;
                let option = QueryStepOp::ResolvedValue
                    .option_for_rql_label(key)
                    .ok_or_else(|| {
                        lower_error(&pair[0], format!("unknown resolved-value option {key}"))
                    })?;
                let value = match option.field() {
                    QueryStepField::ResolvesTo => call_identity_value(&pair[1], head)?,
                    QueryStepField::CallProof | QueryStepField::Access => {
                        Value::String(symbol_or_string(&pair[1])?.replace('-', "_"))
                    }
                    _ => unreachable!("resolved-value registry contains only its options"),
                };
                if step
                    .insert(option.field().label().to_string(), value)
                    .is_some()
                {
                    return Err(lower_error(
                        &pair[0],
                        format!("resolved-value repeats option {key}"),
                    ));
                }
            }
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::SiblingArgument => {
            if items.len() != 6 || items[3].as_symbol() != Some(":where") {
                return Err(lower_error(
                    expr,
                    "sibling-argument expects a formal selector, :where predicates and a query",
                ));
            }
            let key = items[1]
                .as_symbol()
                .ok_or_else(|| lower_error(&items[1], "selector must be a keyword"))?;
            let option = QueryStepOp::SiblingArgument
                .option_for_rql_label(key)
                .ok_or_else(|| lower_error(&items[1], "unknown sibling selector"))?;
            let value = match option.field() {
                QueryStepField::FormalName => Value::String(symbol_or_string(&items[2])?),
                QueryStepField::FormalIndex => number_value(&items[2], head)?,
                _ => return Err(lower_error(&items[1], "expected a formal selector")),
            };
            let mut step = Map::new();
            step.insert(
                "op".to_owned(),
                Value::String(QueryStepOp::SiblingArgument.label().to_owned()),
            );
            step.insert(option.field().label().to_owned(), value);
            step.insert("where".to_owned(), row_predicates_value(&items[4])?);
            append_step(expr, &items[5], step)
        }
        RqlForm::CallArgument => {
            if items.len() != 4 {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects one formal selector followed by a query"),
                ));
            }
            let key = items[1].as_symbol().ok_or_else(|| {
                lower_error(&items[1], format!("({head} ...) selector must be a symbol"))
            })?;
            let option = QueryStepOp::CallArgument
                .option_for_rql_label(key)
                .ok_or_else(|| lower_error(&items[1], format!("unknown {head} option {key}")))?;
            let value = match option.field() {
                QueryStepField::FormalName => Value::String(symbol_or_string(&items[2])?),
                QueryStepField::FormalIndex => number_value(&items[2], head)?,
                QueryStepField::FormalAnnotationType => Value::String(symbol_or_string(&items[2])?),
                _ => unreachable!("call-argument registry contains only its three options"),
            };
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::CallArgument.label().to_string()),
            );
            step.insert(option.field().label().to_string(), value);
            append_step(expr, &items[3], step)
        }
        RqlForm::JsxAttributeValue => {
            if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects option/value pairs followed by a query"),
                ));
            }
            let query_expr = items.last().expect("jsx wrapper has a query");
            let mut query = query_object(query_expr)?;
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::JsxAttributeValue.label().to_string()),
            );
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let key = pair[0].as_symbol().ok_or_else(|| {
                    lower_error(
                        &pair[0],
                        format!("({head} ...) option names must be symbols"),
                    )
                })?;
                let option = QueryStepOp::JsxAttributeValue
                    .option_for_rql_label(key)
                    .ok_or_else(|| {
                        lower_error(
                            &pair[0],
                            format!(
                                "({head} ...) accepts :identity, :element-name, and :property-name"
                            ),
                        )
                    })?;
                let field = option.field().label();
                let value = match option.field() {
                    QueryStepField::Identity => {
                        Value::String(symbol_or_string(&pair[1])?.replace('-', "_"))
                    }
                    QueryStepField::ElementName | QueryStepField::PropertyName => {
                        Value::String(symbol_or_string(&pair[1])?)
                    }
                    _ => unreachable!("jsx wrapper registry contains only its three options"),
                };
                if step.insert(field.to_string(), value).is_some() {
                    return Err(lower_error(
                        &pair[0],
                        format!("({head} ...) repeats option {key}"),
                    ));
                }
            }
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(Value::Object(step));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::ReceiverTargets | RqlForm::PointsTo | RqlForm::MemberTargets => {
            if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects option/value pairs followed by a query"),
                ));
            }
            let op = form
                .query_step_op()
                .expect("receiver wrappers declare a query step");
            let accepted = if form == RqlForm::MemberTargets {
                ":capture, :member-form, and :trivial-property"
            } else {
                ":capture"
            };
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String(op.label().to_string()));
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let (key_expr, key, value) = filter_option_pair(pair, head)?;
                let unknown =
                    || lower_error(key_expr, format!("({head} ...) accepts only {accepted}"));
                let (field, value) = if key == ":capture" {
                    (
                        QueryStepField::Capture.label(),
                        Value::String(symbol_or_string(value)?),
                    )
                } else {
                    let option = op.option_for_rql_label(key).ok_or_else(unknown)?;
                    let value = match option.field() {
                        QueryStepField::MemberForms => filter_labels_value(value)?,
                        QueryStepField::TrivialProperty => match value.as_symbol() {
                            Some("true") => Value::Bool(true),
                            Some("false") => Value::Bool(false),
                            _ => {
                                return Err(lower_error(
                                    value,
                                    format!("{key} must be true or false"),
                                ));
                            }
                        },
                        _ => unreachable!("member-targets registry holds its two options"),
                    };
                    (option.field().label(), value)
                };
                insert_unique(&mut step, field, value).at(key_expr)?;
            }
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::ReceiverOutcome
        | RqlForm::ReceiverEvidence
        | RqlForm::PointsToCandidates
        | RqlForm::MemberSelection
        | RqlForm::CandidateHierarchy
        | RqlForm::DispatchOutcome
        | RqlForm::DispatchTargets
        | RqlForm::MemberFamily
        | RqlForm::FamilyEdges
        | RqlForm::ClassHierarchy
        | RqlForm::ClassBases
        | RqlForm::ClassMro
        | RqlForm::MroMembers
        | RqlForm::PythonOverrides
        | RqlForm::PythonCallRelations
        | RqlForm::PythonOverrideSignatures
        | RqlForm::PythonDocumentation
        | RqlForm::PythonUselessClass
        | RqlForm::PythonAttributeShadowsMethod
        | RqlForm::PythonModificationOfDefaultValue
        | RqlForm::PythonOverlyComplexDelete
        | RqlForm::CallShape
        | RqlForm::CallResults
        | RqlForm::CallArgumentGroups
        | RqlForm::CallArguments
        | RqlForm::CallBindings
        | RqlForm::CppBadStrncpySize
        | RqlForm::CppNetworkToHostFunctionAsArrayBound
        | RqlForm::CppNonConstantFormat
        | RqlForm::CppWrongNumberFormatArguments
        | RqlForm::CppTooManyFormatArguments
        | RqlForm::CppWrongTypeFormatArgument
        | RqlForm::CppNonPortablePrintf
        | RqlForm::CppOverflowingSnprintf
        | RqlForm::CppInconsistentLoopDirection
        | RqlForm::CppUnsafeArrayForDaysOfTheYear
        | RqlForm::CallEffects
        | RqlForm::ResultContractCalls
        | RqlForm::CallResultContracts
        | RqlForm::CallResultObligations
        | RqlForm::ProcedureReturnProfile
        | RqlForm::PythonIteratorReturnProtocol
        | RqlForm::PythonBuiltinIdentity
        | RqlForm::PythonUninitializedVariable
        | RqlForm::PythonRaiseNotImplemented
        | RqlForm::PythonUnsafeCyclicImport
        | RqlForm::CallResultUse
        | RqlForm::PythonAssertionContext
        | RqlForm::TupleReturnAssignment
        | RqlForm::PythonImplicitStringConcatenation
        | RqlForm::TupleReturnGroups
        | RqlForm::LambdaForwarding
        | RqlForm::PythonFormatIssues
        | RqlForm::PythonUrlConstruction
        | RqlForm::PythonRaiseLegality
        | RqlForm::PythonSpecialMethodRaise
        | RqlForm::ResultContractUses
        | RqlForm::ResultSubjectUses
        | RqlForm::ResultContractOperationUses
        | RqlForm::NilnessOperations
        | RqlForm::SwitchCoverage
        | RqlForm::DetachedTaskTransfers
        | RqlForm::ProcedureEffects
        | RqlForm::CallableSignature
        | RqlForm::LiteralOccurrences
        | RqlForm::CallableMetrics
        | RqlForm::SignatureParameters
        | RqlForm::CallableApplicability
        | RqlForm::OverloadSelection => {
            expect_len(expr, items, 2, head)?;
            let mut query = query_object(&items[1])?;
            let op = match form {
                RqlForm::ReceiverOutcome => "receiver_outcome",
                RqlForm::ReceiverEvidence => "receiver_evidence",
                RqlForm::PointsToCandidates => "points_to_candidates",
                RqlForm::CallShape => "call_shape",
                RqlForm::CallResults => "call_results",
                RqlForm::CallArgumentGroups => "call_argument_groups",
                RqlForm::CallArguments => "call_arguments",
                RqlForm::CallBindings => "call_bindings",
                RqlForm::CppBadStrncpySize => "cpp_bad_strncpy_size",
                RqlForm::CppNetworkToHostFunctionAsArrayBound => {
                    "cpp_network_to_host_function_as_array_bound"
                }
                RqlForm::CppNonConstantFormat => "cpp_non_constant_format",
                RqlForm::CppWrongNumberFormatArguments => "cpp_wrong_number_format_arguments",
                RqlForm::CppTooManyFormatArguments => "cpp_too_many_format_arguments",
                RqlForm::CppWrongTypeFormatArgument => "cpp_wrong_type_format_argument",
                RqlForm::CppNonPortablePrintf => "cpp_non_portable_printf",
                RqlForm::CppOverflowingSnprintf => "cpp_overflowing_snprintf",
                RqlForm::CppInconsistentLoopDirection => "cpp_inconsistent_loop_direction",
                RqlForm::CppUnsafeArrayForDaysOfTheYear => "cpp_unsafe_array_for_days_of_the_year",
                RqlForm::CallEffects => "call_effects",
                RqlForm::ResultContractCalls => "result_contract_calls",
                RqlForm::CallResultContracts => "call_result_contracts",
                RqlForm::CallResultObligations => "call_result_obligations",
                RqlForm::ProcedureReturnProfile => "procedure_return_profile",
                RqlForm::PythonIteratorReturnProtocol => "python_iterator_return_protocol",
                RqlForm::PythonBuiltinIdentity => "python_builtin_identity",
                RqlForm::PythonUninitializedVariable => "python_uninitialized_variable",
                RqlForm::PythonRaiseNotImplemented => "python_raise_not_implemented",
                RqlForm::PythonUnsafeCyclicImport => "python_unsafe_cyclic_import",
                RqlForm::PythonCommentedOutCode => "python_commented_out_code",
                RqlForm::CallResultUse => "call_result_use",
                RqlForm::PythonAssertionContext => "python_assertion_context",
                RqlForm::TupleReturnAssignment => "tuple_return_assignment",
                RqlForm::PythonImplicitStringConcatenation => {
                    "python_implicit_string_concatenation"
                }
                RqlForm::TupleReturnGroups => "tuple_return_groups",
                RqlForm::LambdaForwarding => "lambda_forwarding",
                RqlForm::PythonFormatIssues => "python_format_issues",
                RqlForm::PythonUrlConstruction => "python_url_construction",

                RqlForm::PythonRaiseLegality => "python_raise_legality",
                RqlForm::PythonSpecialMethodRaise => "python_special_method_raise",
                RqlForm::ResultContractUses => "result_contract_uses",
                RqlForm::ResultSubjectUses => "result_subject_uses",
                RqlForm::ResultContractOperationUses => "result_contract_operation_uses",
                RqlForm::NilnessOperations => "nilness_operations",
                RqlForm::SwitchCoverage => "switch_coverage",
                RqlForm::DetachedTaskTransfers => "detached_task_transfers",
                RqlForm::ProcedureEffects => "procedure_effects",
                RqlForm::CallableSignature => "callable_signature",
                RqlForm::LiteralOccurrences => "literal_occurrences",
                RqlForm::CallableMetrics => "callable_metrics",
                RqlForm::SignatureParameters => "signature_parameters",
                RqlForm::CallableApplicability => "callable_applicability",
                RqlForm::OverloadSelection => "overload_selection",
                RqlForm::MemberSelection => "member_selection",
                RqlForm::CandidateHierarchy => "candidate_hierarchy",
                RqlForm::DispatchOutcome => "dispatch_outcome",
                RqlForm::DispatchTargets => "dispatch_targets",
                RqlForm::MemberFamily => "member_family",
                RqlForm::FamilyEdges => "family_edges",
                RqlForm::ClassHierarchy => "class_hierarchy",
                RqlForm::ClassBases => "class_bases",
                RqlForm::ClassMro => "class_mro",
                RqlForm::MroMembers => "mro_members",
                RqlForm::PythonOverrides => "python_overrides",
                RqlForm::PythonCallRelations => "python_call_relations",
                RqlForm::PythonOverrideSignatures => "python_override_signatures",
                RqlForm::PythonDocumentation => "python_documentation",
                RqlForm::PythonUselessClass => "python_useless_class",
                RqlForm::PythonAttributeShadowsMethod => "python_attribute_shadows_method",
                RqlForm::PythonModificationOfDefaultValue => "python_modification_of_default_value",
                RqlForm::PythonOverlyComplexDelete => "python_overly_complex_delete",
                _ => unreachable!("receiver row wrapper filtered above"),
            };
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(json!({ "op": op }));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::FieldWriteValue => {
            if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects option/value pairs followed by a query"),
                ));
            }
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::FieldWriteValue.label().to_string()),
            );
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let key = pair[0]
                    .as_symbol()
                    .ok_or_else(|| lower_error(&pair[0], "expected an option name"))?;
                let field = QueryStepOp::FieldWriteValue
                    .option_for_rql_label(key)
                    .ok_or_else(|| lower_error(&pair[0], format!("unknown {head} option {key}")))?
                    .field()
                    .label();
                let value = symbol_or_string(&pair[1])?;
                if value.is_empty() {
                    return Err(lower_error(&pair[1], "identity must not be empty"));
                }
                if step
                    .insert(field.to_string(), Value::String(value))
                    .is_some()
                {
                    return Err(lower_error(
                        &pair[0],
                        format!("({head} ...) repeats option {key}"),
                    ));
                }
            }
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::KeyedReadValue => {
            if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects option/value pairs followed by a query"),
                ));
            }
            let mut step = Map::new();
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::KeyedReadValue.label().to_string()),
            );
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let key = pair[0]
                    .as_symbol()
                    .ok_or_else(|| lower_error(&pair[0], "expected an option name"))?;
                let option = QueryStepOp::KeyedReadValue
                    .option_for_rql_label(key)
                    .ok_or_else(|| lower_error(&pair[0], format!("unknown {head} option {key}")))?;
                let field = option.field().label();
                let value = match option.field() {
                    QueryStepField::Index => number_value(&pair[1], head)?,
                    QueryStepField::IndexMin | QueryStepField::IndexMax => {
                        number_value(&pair[1], head)?
                    }
                    QueryStepField::KeyKind => {
                        let label = symbol_or_string(&pair[1])?;
                        let kind =
                            super::schema::RuntimeKeyKind::from_label(&label).ok_or_else(|| {
                                lower_error(
                                    &pair[1],
                                    "key-kind must be static-property or static-index",
                                )
                            })?;
                        Value::String(kind.label().to_string())
                    }
                    QueryStepField::Runtime
                    | QueryStepField::Global
                    | QueryStepField::Container
                    | QueryStepField::Property
                    | QueryStepField::SourceOrigin => Value::String(symbol_or_string(&pair[1])?),
                    _ => unreachable!("keyed-read-value registry contains only its options"),
                };
                if step.insert(field.to_string(), value).is_some() {
                    return Err(lower_error(
                        &pair[0],
                        format!("({head} ...) repeats option {key}"),
                    ));
                }
            }
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::DecoratorBindings => {
            if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects option/value pairs followed by a query"),
                ));
            }
            let mut step =
                decorator_binding_filter_to_json(expr, head, &items[1..items.len() - 1])?;
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::DecoratorBindings.label().to_string()),
            );
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::Supertypes | RqlForm::Subtypes => {
            let (query_expr, option) = match items.len() {
                2 => (&items[1], None),
                4 => (&items[3], Some((&items[1], &items[2]))),
                _ => {
                    return Err(lower_error(
                        expr,
                        format!(
                            "({head} ...) expects a query, optionally preceded by :depth count or :transitive true"
                        ),
                    ));
                }
            };
            let mut query = query_object(query_expr)?;
            let op = if form == RqlForm::Supertypes {
                "supertypes"
            } else {
                "subtypes"
            };
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String(op.to_string()));
            if let Some((key, value)) = option {
                match key.as_symbol() {
                    Some(":depth") => {
                        step.insert("depth".to_string(), number_value(value, head)?);
                    }
                    Some(":transitive") => {
                        if value.as_symbol() != Some("true") {
                            return Err(lower_error(
                                value,
                                format!("({head} :transitive ...) requires true"),
                            ));
                        }
                        step.insert("transitive".to_string(), Value::Bool(true));
                    }
                    _ => {
                        return Err(lower_error(
                            key,
                            format!("({head} ...) accepts only :depth count or :transitive true"),
                        ));
                    }
                }
            }
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(Value::Object(step));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Occurrences => {
            let filter = occurrence_filter_to_json(expr, head, &items[1..])?;
            let mut query = Map::new();
            query.insert("occurrences".to_string(), Value::Object(filter));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::OccurrencesOf | RqlForm::OccurrencesIn => {
            if items.len() < 2 {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects optional filters followed by a query"),
                ));
            }
            let mut step = occurrence_filter_to_json(expr, head, &items[1..items.len() - 1])?;
            step.insert(
                "op".to_string(),
                Value::String(
                    form.query_step_op()
                        .expect("occurrence wrappers declare a query step")
                        .label()
                        .to_string(),
                ),
            );
            let mut query = query_object(&items[items.len() - 1])?;
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(Value::Object(step));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::OccurrenceTarget => {
            expect_len(expr, items, 2, head)?;
            let mut query = query_object(&items[1])?;
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(json!({ "op": QueryStepOp::OccurrenceTarget.label() }));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::DirectivesOf => {
            expect_len(expr, items, 2, head)?;
            let mut query = query_object(&items[1])?;
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(json!({ "op": QueryStepOp::DirectivesOf.label() }));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::CppExpressions => {
            expect_len(expr, items, 2, head)?;
            let mut query = query_object(&items[1])?;
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(json!({ "op": QueryStepOp::CppExpressions.label() }));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Scopes => {
            let filter =
                environment_filter_to_json(expr, head, &items[1..], EnvironmentFilterKind::Scope)?;
            let mut query = Map::new();
            query.insert("scopes".to_string(), Value::Object(filter));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::GenerationSites => {
            let filter = materialization_filter_to_json(
                expr,
                head,
                &items[1..],
                MaterializationFilterKind::GenerationSite,
            )?;
            let mut query = Map::new();
            query.insert("generation_sites".to_string(), Value::Object(filter));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Exports => {
            let filter = materialization_filter_to_json(
                expr,
                head,
                &items[1..],
                MaterializationFilterKind::Export,
            )?;
            let mut query = Map::new();
            query.insert("exports".to_string(), Value::Object(filter));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::DependencyEvidence => {
            let mut filter = Map::new();
            if !items[1..].len().is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    "dependency-evidence options must be pairs",
                ));
            }
            for pair in items[1..].as_chunks::<2>().0 {
                let key = pair[0]
                    .as_symbol()
                    .ok_or_else(|| lower_error(&pair[0], "expected option name"))?;
                let field = super::schema::dependency_evidence_field_for_rql_label(key)
                    .ok_or_else(|| lower_error(&pair[0], "unknown dependency-evidence option"))?;
                let labels = match pair[1].as_sequence() {
                    Some(entries) => entries
                        .iter()
                        .map(symbol_or_string)
                        .collect::<Result<Vec<_>, _>>()?,
                    None => vec![symbol_or_string(&pair[1])?],
                };
                insert_unique(&mut filter, field.label(), array_of_strings(labels)).at(&pair[0])?;
            }
            let mut query = Map::new();
            query.insert("dependency_evidence".into(), Value::Object(filter));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::ConfigurationFacts => {
            let filter = configuration_facts_filter_to_json(expr, head, &items[1..])?;
            let mut query = Map::new();
            query.insert("configuration_facts".to_string(), Value::Object(filter));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::ConfigurationAbsence => {
            if items.len() < 2 {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects filter options followed by a query"),
                ));
            }
            let mut scope = None;
            let mut filter_options = Vec::new();
            let options = &items[1..items.len() - 1];
            if !options.len().is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    "configuration-absence options must be pairs",
                ));
            }
            for pair in options.as_chunks::<2>().0 {
                if pair[0].as_symbol() == Some(":scope") {
                    let label = pair[1].as_symbol().ok_or_else(|| {
                        lower_error(&pair[1], ":scope must be document or subtree")
                    })?;
                    if label != "document" && label != "subtree" {
                        return Err(lower_error(&pair[1], ":scope must be document or subtree"));
                    }
                    scope = Some(label);
                } else {
                    filter_options.extend_from_slice(pair);
                }
            }
            let mut step = configuration_facts_filter_to_json(expr, head, &filter_options)?;
            if let Some(scope) = scope {
                step.insert("scope".to_string(), Value::String(scope.to_string()));
            }
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::ConfigurationAbsence.label().to_string()),
            );
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::DeclarationStateOf => {
            if items.len() < 2 {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects optional filters followed by a query"),
                ));
            }
            let mut step = materialization_filter_to_json(
                expr,
                head,
                &items[1..items.len() - 1],
                MaterializationFilterKind::DeclarationState,
            )?;
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::DeclarationStateOf.label().to_string()),
            );
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::Bindings => {
            let filter = environment_filter_to_json(
                expr,
                head,
                &items[1..],
                EnvironmentFilterKind::Binding,
            )?;
            let mut query = Map::new();
            query.insert("bindings".to_string(), Value::Object(filter));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::Paths => {
            let options = &items[1..];
            if !options.len().is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    "(paths ...) filter options must be name/value pairs",
                ));
            }
            let mut filter = Map::new();
            for pair in options.as_chunks::<2>().0 {
                let key = pair[0].as_symbol().ok_or_else(|| {
                    lower_error(&pair[0], "(paths ...) option names must be symbols")
                })?;
                if key != ":min-segments" && key != ":min_segments" {
                    return Err(lower_error(
                        &pair[0],
                        "(paths ...) accepts only :min-segments",
                    ));
                }
                let ExprKind::Number(count) = pair[1].kind else {
                    return Err(lower_error(&pair[1], ":min-segments takes an integer"));
                };
                insert_unique(&mut filter, "min_segments", Value::Number(count.into()))
                    .at(&pair[0])?;
            }
            let mut query = Map::new();
            query.insert("paths".to_string(), Value::Object(filter));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::SegmentsOf => {
            if items.len() < 2 {
                return Err(lower_error(
                    expr,
                    "(segments-of ...) expects optional :resolved true followed by a query",
                ));
            }
            let options = &items[1..items.len() - 1];
            if !options.len().is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    "(segments-of ...) options must be name/value pairs",
                ));
            }
            let mut step = Map::new();
            for pair in options.as_chunks::<2>().0 {
                let key = pair[0].as_symbol().ok_or_else(|| {
                    lower_error(&pair[0], "(segments-of ...) option names must be symbols")
                })?;
                if key != ":resolved" {
                    return Err(lower_error(
                        &pair[0],
                        "(segments-of ...) accepts only :resolved",
                    ));
                }
                if !matches!(pair[1].kind, ExprKind::Symbol(ref text) if text == "true") {
                    return Err(lower_error(&pair[1], ":resolved must be true when present"));
                }
                insert_unique(&mut step, "resolved", Value::Bool(true)).at(&pair[0])?;
            }
            step.insert(
                "op".to_string(),
                Value::String(QueryStepOp::SegmentsOf.label().to_string()),
            );
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::BindingsIn | RqlForm::CandidatesOf | RqlForm::BindingOf => {
            if items.len() < 2 {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects optional filters followed by a query"),
                ));
            }
            let kind = match form {
                RqlForm::BindingsIn => EnvironmentFilterKind::Binding,
                RqlForm::CandidatesOf => EnvironmentFilterKind::Candidate,
                _ => EnvironmentFilterKind::BindingOf,
            };
            let mut step =
                environment_filter_to_json(expr, head, &items[1..items.len() - 1], kind)?;
            step.insert(
                "op".to_string(),
                Value::String(
                    form.query_step_op()
                        .expect("environment wrappers declare a query step")
                        .label()
                        .to_string(),
                ),
            );
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::EdgesOf | RqlForm::EdgesFrom => {
            if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects option/value pairs followed by a query"),
                ));
            }
            let query_expr = items.last().expect("edge wrapper has a query");
            let mut query = query_object(query_expr)?;
            let op = form
                .query_step_op()
                .expect("edge wrappers declare a query step");
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String(op.label().to_string()));
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let key = pair[0].as_symbol().ok_or_else(|| {
                    lower_error(
                        &pair[0],
                        format!("({head} ...) option names must be symbols"),
                    )
                })?;
                let list_option = |field: &'static str| -> LowerResult<(&'static str, Value)> {
                    let values = pair[1].as_sequence().ok_or_else(|| {
                        lower_error(&pair[1], format!("({head} {key} ...) requires a vector"))
                    })?;
                    let labels = values
                        .iter()
                        .map(symbol_or_string)
                        .collect::<Result<Vec<_>, _>>()?
                        .into_iter()
                        .map(|label| label.replace('-', "_"))
                        .collect();
                    Ok((field, array_of_strings(labels)))
                };
                let (field, value) = match key {
                    ":reference-kinds" => list_option("reference_kinds")?,
                    ":usage" => list_option("usage")?,
                    ":relation" => list_option("relation")?,
                    ":site-class" => list_option("site_class")?,
                    ":proof" => (
                        "proof",
                        Value::String(symbol_or_string(&pair[1])?.replace('-', "_")),
                    ),
                    ":surface" => (
                        "surface",
                        Value::String(symbol_or_string(&pair[1])?.replace('-', "_")),
                    ),
                    ":enclosing" => ("enclosing", pattern_to_json(&pair[1])?),
                    _ => {
                        return Err(lower_error(
                            &pair[0],
                            format!(
                                "({head} ...) accepts only :reference-kinds, :proof, :surface, :usage, :relation, and :site-class"
                            ),
                        ));
                    }
                };
                if step.insert(field.to_string(), value).is_some() {
                    return Err(lower_error(
                        &pair[0],
                        format!("({head} ...) repeats option {key}"),
                    ));
                }
            }
            query
                .entry("steps".to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
                .push(Value::Object(step));
            Ok(Some(Value::Object(query)))
        }
        RqlForm::EdgeTarget => {
            expect_len(expr, items, 2, head)?;
            let op = form
                .query_step_op()
                .expect("edge wrappers declare a query step");
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String(op.label().to_string()));
            append_step(expr, &items[1], step)
        }
        RqlForm::BindingInitializerCallsOf
        | RqlForm::SelectedPropertyRelationsOf
        | RqlForm::FieldWritesOf
        | RqlForm::FieldReadsOf => {
            expect_len(expr, items, 2, head)?;
            let op = form
                .query_step_op()
                .expect("unit wrapper declares a query step");
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String(op.label().to_string()));
            append_step(expr, &items[1], step)
        }
        RqlForm::GuardedPaths | RqlForm::ContractCases | RqlForm::ValueTransfers => {
            if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects option/value pairs followed by a query"),
                ));
            }
            let op = form.query_step_op().expect("wrapper declares a query step");
            let mut step = Map::new();
            step.insert("op".to_owned(), Value::String(op.label().to_owned()));
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let option = pair[0]
                    .as_symbol()
                    .and_then(|key| op.option_for_rql_label(key))
                    .ok_or_else(|| {
                        lower_error(
                            &pair[0],
                            format!("({head} ...) accepts only {}", constrained_option_help(op)),
                        )
                    })?;
                let field = option.field();
                let value = if field == QueryStepField::Depth {
                    non_negative_integer_value(&pair[1])?
                } else {
                    Value::String(symbol_or_string(&pair[1])?)
                };
                if step.insert(field.json_label().to_owned(), value).is_some() {
                    return Err(lower_error(
                        &pair[0],
                        format!("({head} ...) repeats option {}", option.rql_labels()[0]),
                    ));
                }
            }
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::ResultContractFailureUses
        | RqlForm::StateEventsOf
        | RqlForm::FlowRelationsOf
        | RqlForm::ControlRelations
        | RqlForm::AssignmentRelations
        | RqlForm::CppProvenance
        | RqlForm::LoopRelations
        | RqlForm::StatementReachability
        | RqlForm::BranchRelations
        | RqlForm::RewritePathsOf => {
            if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
                return Err(lower_error(
                    expr,
                    format!("({head} ...) expects option/value pairs followed by a query"),
                ));
            }
            let op = form
                .query_step_op()
                .expect("constrained-option wrappers declare a query step");
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String(op.label().to_string()));
            for pair in items[1..items.len() - 1].as_chunks::<2>().0 {
                let key = pair[0].as_symbol().ok_or_else(|| {
                    lower_error(
                        &pair[0],
                        format!("({head} ...) option names must be symbols"),
                    )
                })?;
                let option = op.option_for_rql_label(key).ok_or_else(|| {
                    lower_error(
                        &pair[0],
                        format!("({head} ...) accepts only {}", constrained_option_help(op)),
                    )
                })?;
                let values = pair[1].as_sequence().ok_or_else(|| {
                    lower_error(&pair[1], format!("({head} {key} ...) requires a vector"))
                })?;
                let labels = values
                    .iter()
                    .map(symbol_or_string)
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .map(|label| label.replace('-', "_"))
                    .collect();
                let field = option.field().label();
                if step
                    .insert(field.to_string(), array_of_strings(labels))
                    .is_some()
                {
                    return Err(lower_error(
                        &pair[0],
                        format!("({head} ...) repeats option {key}"),
                    ));
                }
            }
            append_step(expr, &items[items.len() - 1], step)
        }
        RqlForm::FlowSource
        | RqlForm::FlowTarget
        | RqlForm::TargetOf
        | RqlForm::FileTargetOwnershipOf
        | RqlForm::SourceSetOf
        | RqlForm::BuildConfigurationOf
        | RqlForm::TopologyEdgesOf
        | RqlForm::GuardsOf
        | RqlForm::LocksHeldAt
        | RqlForm::FailureHandlerState
        | RqlForm::PendingCleanupFlows => {
            expect_len(expr, items, 2, head)?;
            let op = form
                .query_step_op()
                .expect("constrained-option wrappers declare a query step");
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String(op.label().to_string()));
            append_step(expr, &items[1], step)
        }
        RqlForm::ScopeOf
        | RqlForm::ScopeAncestors
        | RqlForm::BindingOccurrence
        | RqlForm::BindingUses
        | RqlForm::PythonVariableOf
        | RqlForm::PythonVariableDefinitions
        | RqlForm::PythonVariableUses
        | RqlForm::PythonVariablePeers
        | RqlForm::PythonVariableNestedLoops
        | RqlForm::PythonComparisonConstants
        | RqlForm::PythonComparisonUsingIs
        | RqlForm::PythonComparisonUsingIsNonPortable
        | RqlForm::IdenticalOperands
        | RqlForm::PythonMissingSelf
        | RqlForm::CandidateTarget
        | RqlForm::Generates
        | RqlForm::GeneratedBy
        | RqlForm::ImplementationOf
        | RqlForm::StubsOf
        | RqlForm::ExportTarget
        | RqlForm::SegmentTarget => {
            expect_len(expr, items, 2, head)?;
            let op = form
                .query_step_op()
                .expect("environment wrappers declare a query step");
            let mut step = Map::new();
            step.insert("op".to_string(), Value::String(op.label().to_string()));
            append_step(expr, &items[1], step)
        }
        RqlForm::Name
        | RqlForm::StringValue
        | RqlForm::NameRegex
        | RqlForm::TextRegex
        | RqlForm::BooleanValue
        | RqlForm::DuplicateKey
        | RqlForm::Parenthesized
        | RqlForm::IntegerValue
        | RqlForm::IntegerHasAnyBits
        | RqlForm::IntegerHasAllBits
        | RqlForm::IntegerHasNoBits
        | RqlForm::AssignmentTargetKind
        | RqlForm::AssignmentValueKind
        | RqlForm::AssignmentTargetUnstarredCount
        | RqlForm::AssignmentValueUnstarredCount
        | RqlForm::AssignmentTargetStarred
        | RqlForm::AssignmentValueStarred
        | RqlForm::AssignmentUnstarredCountMismatch
        | RqlForm::Index
        | RqlForm::Async
        | RqlForm::UnsafeContext
        | RqlForm::Modifier
        | RqlForm::TypeKind
        | RqlForm::StringValueRegex
        | RqlForm::Not
        | RqlForm::All
        | RqlForm::Any
        | RqlForm::InstantiatedType
        | RqlForm::Qualified
        | RqlForm::LocalValue
        | RqlForm::Capture
        | RqlForm::Has
        | RqlForm::Each
        | RqlForm::ArgumentMode
        | RqlForm::NotHas
        | RqlForm::NotKind
        | RqlForm::Arity
        | RqlForm::Count
        | RqlForm::Visibility
        | RqlForm::ParameterType
        | RqlForm::ParameterTypeRegex
        | RqlForm::BodyState
        | RqlForm::BodyOwner => unreachable!("predicate filtered above"),
        RqlForm::ConfigurationKey
        | RqlForm::ConfigurationCode
        | RqlForm::DependencyConfiguration
        | RqlForm::LanguageRule => {
            unreachable!("relation forms are not wrappers")
        }
    }
}

/// Append one already-built step object to the inner query's step list.
fn append_step(expr: &Expr, inner: &Expr, step: Map<String, Value>) -> LowerResult<Option<Value>> {
    let mut query = query_object(inner)?;
    query
        .entry("steps".to_string())
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| lower_error(expr, "internal error: steps must be an array"))?
        .push(Value::Object(step));
    Ok(Some(Value::Object(query)))
}

/// Which lexical-environment filter vocabulary a form accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvironmentFilterKind {
    Scope,
    Binding,
    Candidate,
    BindingOf,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MaterializationFilterKind {
    GenerationSite,
    Export,
    DeclarationState,
}

impl MaterializationFilterKind {
    fn accepted_options(self) -> &'static str {
        match self {
            Self::GenerationSite => EnvironmentOptionKind::GenerationSite.accepted(),
            Self::Export => EnvironmentOptionKind::Export.accepted(),
            Self::DeclarationState => EnvironmentOptionKind::DeclarationState.accepted(),
        }
    }
}

/// Lower the generation-site/export/declaration-state option pairs into the
/// canonical filter object. Vocabulary validation stays in the JSON decoder,
/// exactly as for the environment filters.
fn materialization_filter_to_json(
    expr: &Expr,
    head: &str,
    options: &[Expr],
    kind: MaterializationFilterKind,
) -> LowerResult<Map<String, Value>> {
    validate_filter_option_pairs(expr, head, options)?;
    let mut object = Map::new();
    for pair in options.as_chunks::<2>().0 {
        let (key_expr, key, value) = filter_option_pair(pair, head)?;
        let unknown = || {
            lower_error(
                key_expr,
                format!("({head} ...) accepts only {}", kind.accepted_options()),
            )
        };
        match kind {
            MaterializationFilterKind::GenerationSite => {
                let field = generation_site_field_for_rql_label(key).ok_or_else(unknown)?;
                insert_unique(&mut object, field.label(), filter_labels_value(value)?)
                    .at(key_expr)?;
            }
            MaterializationFilterKind::Export => {
                let field = export_field_for_rql_label(key).ok_or_else(unknown)?;
                insert_unique(&mut object, field.label(), filter_labels_value(value)?)
                    .at(key_expr)?;
            }
            MaterializationFilterKind::DeclarationState => {
                let option = declaration_state_option_for_rql_label(key).ok_or_else(unknown)?;
                match option.field().value_shape() {
                    super::schema::ValueShape::Boolean => {
                        let value = match &value.kind {
                            ExprKind::Symbol(text) if text == "true" => true,
                            ExprKind::Symbol(text) if text == "false" => false,
                            _ => {
                                return Err(lower_error(
                                    value,
                                    format!("{key} must be true or false"),
                                ));
                            }
                        };
                        insert_unique(&mut object, option.field().label(), Value::Bool(value))
                            .at(key_expr)?;
                    }
                    _ => {
                        insert_unique(
                            &mut object,
                            option.field().label(),
                            filter_labels_value(value)?,
                        )
                        .at(key_expr)?;
                    }
                }
            }
        }
    }
    Ok(object)
}

/// Lower the configuration-fact filter options into canonical JSON. Enum-like
/// axes accept one label or a vector; route syntax is structural and validated
/// here so bad route nesting cannot look like a missing nested query.
/// Lower the `:relation`, `:code`, and `:configuration` option pairs of a
/// cross-domain operator. Presence rules (a relation only on `correlate`,
/// both inputs required) belong to the canonical decoder, so RQL and JSON
/// report them identically.
fn cross_domain_inputs_to_json(
    expr: &Expr,
    head: &str,
    options: &[Expr],
) -> LowerResult<Map<String, Value>> {
    if !options.len().is_multiple_of(2) {
        return Err(lower_error(
            expr,
            format!("({head} ...) expects :relation, :code, and :configuration option/value pairs"),
        ));
    }
    let mut object = Map::new();
    for pair in options.as_chunks::<2>().0 {
        let key = pair[0].as_symbol().ok_or_else(|| {
            lower_error(
                &pair[0],
                format!("({head} ...) option names must be symbols"),
            )
        })?;
        let field = cross_domain_field_for_rql_label(key).ok_or_else(|| {
            lower_error(
                &pair[0],
                format!("({head} ...) accepts only :relation, :code, and :configuration"),
            )
        })?;
        let value = match field {
            CrossDomainField::Relation => cross_domain_relation_to_json(&pair[1])?,
            CrossDomainField::Code | CrossDomainField::Configuration => query_to_json(&pair[1])?,
        };
        insert_unique(&mut object, field.label(), value).at(&pair[0])?;
    }
    Ok(object)
}

fn cross_domain_relation_to_json(expr: &Expr) -> LowerResult<Value> {
    let relation_forms = ALL_RQL_FORMS
        .iter()
        .filter(|form| form.class() == RqlFormClass::Relation)
        .map(|form| form.label())
        .collect::<Vec<_>>();
    let items = expr.as_list().ok_or_else(|| {
        lower_error(
            expr,
            format!("a relation is one registered relation form: {relation_forms:?}"),
        )
    })?;
    let form = head_symbol(items)?
        .and_then(RqlForm::from_label)
        .filter(|form| form.class() == RqlFormClass::Relation)
        .ok_or_else(|| {
            lower_error(
                expr,
                format!("unknown cross-domain relation; expected one of {relation_forms:?}"),
            )
        })?;
    let head = form.label();
    let options = &items[1..];
    if !options.len().is_multiple_of(2) {
        return Err(lower_error(
            expr,
            format!("({head} ...) options must be name/value pairs"),
        ));
    }
    let mut body = Map::new();
    for pair in options.as_chunks::<2>().0 {
        let key = pair[0].as_symbol().ok_or_else(|| {
            lower_error(
                &pair[0],
                format!("({head} ...) option names must be symbols"),
            )
        })?;
        let (label, value) = match form {
            RqlForm::ConfigurationKey => {
                let field =
                    configuration_key_relation_field_for_rql_label(key).ok_or_else(|| {
                        lower_error(&pair[0], format!("({head} ...) accepts only :documents"))
                    })?;
                let ConfigurationKeyRelationField::Documents = field;
                let documents = match pair[1].as_sequence() {
                    Some(entries) => entries.iter().map(string_arg).collect::<Result<_, _>>()?,
                    None => vec![string_arg(&pair[1])?],
                };
                (field.label(), array_of_strings(documents))
            }
            RqlForm::ConfigurationCode => {
                let field =
                    configuration_code_relation_field_for_rql_label(key).ok_or_else(|| {
                        lower_error(&pair[0], format!("unknown ({head} ...) option {key}"))
                    })?;
                let value = match field {
                    ConfigurationCodeRelationField::Match => {
                        Value::String(symbol_or_string(&pair[1])?)
                    }
                    ConfigurationCodeRelationField::Absence => {
                        let value = pair[1].as_symbol().ok_or_else(|| {
                            lower_error(&pair[1], ":absence expects true or false")
                        })?;
                        Value::Bool(match value {
                            "true" => true,
                            "false" => false,
                            _ => {
                                return Err(lower_error(
                                    &pair[1],
                                    ":absence expects true or false",
                                ));
                            }
                        })
                    }
                };
                (field.label(), value)
            }
            RqlForm::DependencyConfiguration => {
                let field = dependency_configuration_relation_field_for_rql_label(key).ok_or_else(
                    || lower_error(&pair[0], format!("unknown ({head} ...) option {key}")),
                )?;
                let value = match field {
                    DependencyConfigurationRelationField::Owner => {
                        Value::String(string_arg(&pair[1])?)
                    }
                    DependencyConfigurationRelationField::Ecosystem => {
                        Value::String(symbol_or_string(&pair[1])?)
                    }
                    DependencyConfigurationRelationField::VersionRanges
                    | DependencyConfigurationRelationField::Documents
                    | DependencyConfigurationRelationField::Values => {
                        let entries = match pair[1].as_sequence() {
                            Some(entries) => {
                                entries.iter().map(string_arg).collect::<Result<_, _>>()?
                            }
                            None => vec![string_arg(&pair[1])?],
                        };
                        array_of_strings(entries)
                    }
                    DependencyConfigurationRelationField::Overrides => {
                        let edges = pair[1].as_sequence().ok_or_else(|| {
                            lower_error(&pair[1], "overrides requires an array of document pairs")
                        })?;
                        Value::Array(edges.iter().map(|edge| {
                            let endpoints = edge.as_sequence().filter(|entries| entries.len() == 2).ok_or_else(|| lower_error(edge, "override edge requires exactly two document strings"))?;
                            Ok(array_of_strings(endpoints.iter().map(string_arg).collect::<Result<_, _>>()?))
                        }).collect::<LowerResult<Vec<_>>>()?)
                    }
                };
                (field.label(), value)
            }
            _ => unreachable!("only registered relations reach this lowerer"),
        };
        insert_unique(&mut body, label, value).at(&pair[0])?;
    }
    let mut relation = Map::new();
    let relation_label = match form {
        RqlForm::ConfigurationKey => "configuration_key",
        RqlForm::ConfigurationCode => "configuration_code",
        RqlForm::DependencyConfiguration => "dependency_configuration",
        _ => unreachable!("only relation-class forms reach relation lowering"),
    };
    relation.insert(relation_label.to_string(), Value::Object(body));
    Ok(Value::Object(relation))
}

fn configuration_facts_filter_to_json(
    expr: &Expr,
    head: &str,
    options: &[Expr],
) -> LowerResult<Map<String, Value>> {
    if !options.len().is_multiple_of(2) {
        return Err(lower_error(
            expr,
            format!("({head} ...) filter options must be name/value pairs"),
        ));
    }
    let mut object = Map::new();
    for pair in options.as_chunks::<2>().0 {
        let key = pair[0].as_symbol().ok_or_else(|| {
            lower_error(
                &pair[0],
                format!("({head} ...) option names must be symbols"),
            )
        })?;
        let field = configuration_facts_field_for_rql_label(key).ok_or_else(|| {
            lower_error(
                &pair[0],
                format!(
                    "({head} ...) accepts configuration axes and XML structural-relation options"
                ),
            )
        })?;
        let value = if field == ConfigurationFactsFilterField::Routes {
            let alternatives = pair[1].as_sequence().ok_or_else(|| {
                lower_error(&pair[1], format!("{key} must be a sequence of routes"))
            })?;
            let mut routes = Vec::with_capacity(alternatives.len());
            for alternative in alternatives {
                let segments = alternative.as_sequence().ok_or_else(|| {
                    lower_error(
                        alternative,
                        format!("{key} routes must each be a sequence of segments"),
                    )
                })?;
                let mut json_route = Vec::with_capacity(segments.len());
                for segment in segments {
                    json_route.push(configuration_route_segment_to_json(segment)?);
                }
                routes.push(Value::Array(json_route));
            }
            Value::Array(routes)
        } else if matches!(
            field,
            ConfigurationFactsFilterField::Keys
                | ConfigurationFactsFilterField::Values
                | ConfigurationFactsFilterField::ValuesIgnoreCase
                | ConfigurationFactsFilterField::XmlParentKeys
                | ConfigurationFactsFilterField::XmlPrecedingSiblingKeys
                | ConfigurationFactsFilterField::XmlSiblingAttributeKeys
                | ConfigurationFactsFilterField::XmlSiblingAttributeValues
                | ConfigurationFactsFilterField::XmlSiblingAttributeValuesIgnoreCase
                | ConfigurationFactsFilterField::XmlReferenceSourceKeys
                | ConfigurationFactsFilterField::XmlReferenceTargetKeys
                | ConfigurationFactsFilterField::XmlReferenceTargetElementKeys
                | ConfigurationFactsFilterField::XmlReferenceTargetChildKeys
                | ConfigurationFactsFilterField::XmlPeerElementKeys
                | ConfigurationFactsFilterField::XmlPeerAttributeKeys
                | ConfigurationFactsFilterField::XmlPeerChildKeys
        ) {
            let labels = match pair[1].as_sequence() {
                Some(entries) => entries
                    .iter()
                    .map(|entry| {
                        entry.as_string().map(str::to_string).ok_or_else(|| {
                            lower_error(entry, format!("{key} values must be strings"))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                None => vec![pair[1].as_string().map(str::to_string).ok_or_else(|| {
                    lower_error(&pair[1], format!("{key} values must be strings"))
                })?],
            };
            Value::Array(labels.into_iter().map(Value::String).collect())
        } else if field == ConfigurationFactsFilterField::ValueRegex {
            Value::String(
                pair[1]
                    .as_string()
                    .ok_or_else(|| lower_error(&pair[1], format!("{key} must be a regex string")))?
                    .to_string(),
            )
        } else if field == ConfigurationFactsFilterField::XmlPeerMinSharedChildren {
            number_value(&pair[1], key)?
        } else if field == ConfigurationFactsFilterField::FactOrdinals {
            let values = match pair[1].as_sequence() {
                Some(entries) => entries.iter().collect(),
                None => vec![&pair[1]],
            };
            let mut ordinals = Vec::with_capacity(values.len());
            for value in values {
                ordinals.push(number_value(value, head)?);
            }
            Value::Array(ordinals)
        } else if matches!(
            field,
            ConfigurationFactsFilterField::ValueLt
                | ConfigurationFactsFilterField::ValueLe
                | ConfigurationFactsFilterField::ValueGt
                | ConfigurationFactsFilterField::ValueGe
        ) {
            let value = pair[1]
                .as_string()
                .ok_or_else(|| lower_error(&pair[1], format!("{key} must be a decimal numeric bound string whose exponent fits a 64-bit integer")))?;
            if brokk_bifrost_analysis::analyzer::configuration::ConfigurationNumber::parse(value)
                .is_none()
            {
                return Err(lower_error(
                    &pair[1],
                    format!(
                        "{key} must be a decimal numeric bound string whose exponent fits a 64-bit integer"
                    ),
                ));
            }
            Value::String(value.to_string())
        } else {
            let labels = match pair[1].as_sequence() {
                Some(entries) => entries
                    .iter()
                    .map(symbol_or_string)
                    .collect::<Result<Vec<_>, _>>()?,
                None => vec![symbol_or_string(&pair[1])?],
            };
            array_of_strings(labels)
        };
        insert_unique(&mut object, field.label(), value).at(&pair[0])?;
    }
    Ok(object)
}

fn configuration_route_segment_to_json(expr: &Expr) -> LowerResult<Value> {
    let Some(items) = expr.as_list() else {
        return Err(lower_error(
            expr,
            "configuration route segment must be a list",
        ));
    };
    let Some(kind) = head_symbol(items)? else {
        return Err(lower_error(expr, "route segment must not be empty"));
    };
    let mut object = Map::new();
    match (kind, items.len()) {
        ("key", 2) => {
            let Some(key) = items[1].as_string() else {
                return Err(lower_error(&items[1], "(key ...) requires an exact string"));
            };
            object.insert("kind".to_string(), json!("key"));
            object.insert("key".to_string(), json!(key));
        }
        ("index", 2) => {
            object.insert("kind".to_string(), json!("index"));
            object.insert(
                "ordinal".to_string(),
                number_value(&items[1], "configuration route")?,
            );
        }
        ("any", 1) => {
            object.insert("kind".to_string(), json!("any"));
        }
        ("key" | "index", _) => {
            return Err(lower_error(expr, format!("({kind} ...) expects one value")));
        }
        ("any", _) => return Err(lower_error(expr, "(any ...) expects no value")),
        _ => {
            return Err(lower_error(
                expr,
                "unknown route segment kind; expected key, index, or any",
            ));
        }
    }
    Ok(Value::Object(object))
}

impl EnvironmentFilterKind {
    fn accepted_options(self) -> &'static str {
        match self {
            Self::Scope => EnvironmentOptionKind::Scope.accepted(),
            Self::Binding => EnvironmentOptionKind::Binding.accepted(),
            Self::Candidate => EnvironmentOptionKind::Candidate.accepted(),
            Self::BindingOf => EnvironmentOptionKind::BindingOf.accepted(),
        }
    }
}

fn decorator_binding_filter_to_json(
    _expr: &Expr,
    head: &str,
    options: &[Expr],
) -> LowerResult<Map<String, Value>> {
    let mut object = Map::new();
    for pair in options.as_chunks::<2>().0 {
        let key = pair[0].as_symbol().ok_or_else(|| {
            lower_error(
                &pair[0],
                format!("({head} ...) option names must be symbols"),
            )
        })?;
        let option = DECORATOR_BINDING_STEP_OPTIONS
            .iter()
            .copied()
            .find(|option| option.accepts_rql_label(key))
            .ok_or_else(|| {
                lower_error(
                    &pair[0],
                    format!(
                        "({head} ...) accepts only :module, :imported-name and :annotation-type"
                    ),
                )
            })?;
        let value = symbol_or_string(&pair[1])?;
        if value.is_empty() || value.len() > MAX_DECORATOR_BINDING_FILTER_LENGTH {
            return Err(lower_error(
                &pair[1],
                format!("{key} must be between 1 and {MAX_DECORATOR_BINDING_FILTER_LENGTH} bytes"),
            ));
        }
        insert_unique(&mut object, option.field().label(), Value::String(value)).at(&pair[0])?;
    }
    Ok(object)
}

/// Lower the `:kind`/`:name`/`:hoisting`/`:tier`/`:outcome`/`:boundary`/
/// `:include-shadowed` option pairs into the canonical filter object.
///
/// Vocabulary validation stays in the JSON decoder, exactly as for the
/// occurrence filter, so a label is checked in exactly one place.
fn environment_filter_to_json(
    expr: &Expr,
    head: &str,
    options: &[Expr],
    kind: EnvironmentFilterKind,
) -> LowerResult<Map<String, Value>> {
    validate_filter_option_pairs(expr, head, options)?;
    let mut object = Map::new();
    for pair in options.as_chunks::<2>().0 {
        let (key_expr, key, value) = filter_option_pair(pair, head)?;
        let unknown = || {
            lower_error(
                key_expr,
                format!("({head} ...) accepts only {}", kind.accepted_options()),
            )
        };
        match kind {
            EnvironmentFilterKind::BindingOf => {
                let option = BINDING_OF_STEP_OPTIONS
                    .iter()
                    .copied()
                    .find(|option| option.accepts_rql_label(key))
                    .ok_or_else(unknown)?;
                if !matches!(&value.kind, ExprKind::Symbol(text) if text == "true") {
                    return Err(lower_error(
                        value,
                        format!("{key} must be true when present"),
                    ));
                }
                insert_unique(&mut object, option.field().label(), Value::Bool(true))
                    .at(key_expr)?;
            }
            _ => {
                let field = match kind {
                    EnvironmentFilterKind::Scope => {
                        if !SCOPE_SEED_RQL_LABELS.contains(&key) {
                            return Err(unknown());
                        }
                        ScopeFilterField::ScopeKinds.label()
                    }
                    EnvironmentFilterKind::Binding => binding_option_for_rql_label(key)
                        .ok_or_else(unknown)?
                        .field()
                        .label(),
                    _ => candidate_option_for_rql_label(key)
                        .ok_or_else(unknown)?
                        .field()
                        .label(),
                };
                insert_unique(&mut object, field, filter_labels_value(value)?).at(key_expr)?;
            }
        }
    }
    Ok(object)
}

/// Lower `:class`/`:role`/`:namespace` option pairs into the canonical filter
/// object shared by the `occurrences` seed and the two occurrence steps.
///
/// Each option accepts one label or a vector of labels; the JSON decoder owns
/// vocabulary validation so there is exactly one place a label is checked.
fn occurrence_filter_to_json(
    expr: &Expr,
    head: &str,
    options: &[Expr],
) -> LowerResult<Map<String, Value>> {
    validate_filter_option_pairs(expr, head, options)?;
    let mut object = Map::new();
    for pair in options.as_chunks::<2>().0 {
        let (key_expr, key, value) = filter_option_pair(pair, head)?;
        let option = occurrence_option_for_rql_label(key).ok_or_else(|| {
            lower_error(
                key_expr,
                format!("({head} ...) accepts only :class, :role, and :namespace"),
            )
        })?;
        insert_unique(
            &mut object,
            option.field().label(),
            filter_labels_value(value)?,
        )
        .at(key_expr)?;
    }
    Ok(object)
}

fn validate_filter_option_pairs(expr: &Expr, head: &str, options: &[Expr]) -> LowerResult<()> {
    if options.len().is_multiple_of(2) {
        Ok(())
    } else {
        Err(lower_error(
            expr,
            format!("({head} ...) filter options must be name/value pairs"),
        ))
    }
}

fn filter_option_pair<'a>(
    pair: &'a [Expr],
    head: &str,
) -> LowerResult<(&'a Expr, &'a str, &'a Expr)> {
    let key_expr = &pair[0];
    let key = key_expr.as_symbol().ok_or_else(|| {
        lower_error(
            key_expr,
            format!("({head} ...) option names must be symbols"),
        )
    })?;
    Ok((key_expr, key, &pair[1]))
}

fn filter_labels_value(expr: &Expr) -> LowerResult<Value> {
    let labels = match expr.as_sequence() {
        Some(entries) => entries
            .iter()
            .map(symbol_or_string)
            .collect::<Result<Vec<_>, _>>()?,
        None => vec![symbol_or_string(expr)?],
    };
    Ok(array_of_strings(labels))
}

fn query_object(expr: &Expr) -> LowerResult<Map<String, Value>> {
    match query_to_json(expr)? {
        Value::Object(object) => Ok(object),
        _ => unreachable!("query_to_json always returns an object"),
    }
}

fn pattern_to_json(expr: &Expr) -> LowerResult<Value> {
    let Some(items) = expr.as_list() else {
        return Err(lower_error(expr, "pattern must be an S-expression list"));
    };
    let Some(head) = head_symbol(items)? else {
        return Err(lower_error(expr, "pattern list must not be empty"));
    };

    let mut object = Map::new();
    if NormalizedKind::from_label(head).is_some() {
        insert_unique(&mut object, "kind", Value::String(head.to_string())).at(&items[0])?;
        parse_pattern_tail(&mut object, &items[1..])?;
        return Ok(Value::Object(object));
    }

    let Some(form) = RqlForm::from_label(head) else {
        return Err(lower_error(
            &items[0],
            format!("unknown S-expression form `{head}`"),
        ));
    };
    if form.class() == RqlFormClass::Relation {
        return Err(lower_error(
            &items[0],
            format!(
                "`{head}` is a cross-domain relation, valid only as the :relation of correlate"
            ),
        ));
    }
    if form.class() != RqlFormClass::Predicate {
        return Err(lower_error(
            &items[0],
            format!("S-expression wrapper `{head}` is not a pattern"),
        ));
    }
    match form {
        RqlForm::InstantiatedType | RqlForm::Qualified => {
            return Err(lower_error(
                expr,
                "type-constraint forms are only valid inside qualifying-type",
            ));
        }

        RqlForm::Name => {
            expect_len(expr, items, 2, "name")?;
            insert_unique(&mut object, "name", Value::String(string_arg(&items[1])?)).at(expr)?;
        }
        RqlForm::StringValue => {
            expect_len(expr, items, 2, "string-value")?;
            insert_unique(
                &mut object,
                "string_value",
                Value::String(string_arg(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::NameRegex => {
            expect_len(expr, items, 2, "name/regex")?;
            insert_unique(
                &mut object,
                "name".to_string(),
                json!({ "regex": string_arg(&items[1])? }),
            )
            .at(expr)?;
        }
        RqlForm::TextRegex => {
            expect_len(expr, items, 2, "text/regex")?;
            insert_unique(
                &mut object,
                "text".to_string(),
                json!({ "regex": string_arg(&items[1])? }),
            )
            .at(expr)?;
        }
        RqlForm::BooleanValue => {
            expect_len(expr, items, 2, "boolean-value")?;
            insert_unique(
                &mut object,
                "boolean_value",
                Value::Bool(boolean_arg(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::DuplicateKey => {
            expect_len(expr, items, 2, "duplicate-key")?;
            insert_unique(
                &mut object,
                "duplicate_key",
                Value::Bool(boolean_arg(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::UnsafeContext => {
            expect_len(expr, items, 2, "unsafe-context")?;
            insert_unique(&mut object, "kind", json!("call")).at(expr)?;
            insert_unique(
                &mut object,
                "unsafe_context",
                Value::Bool(boolean_arg(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::Async => {
            expect_len(expr, items, 2, "async")?;
            insert_unique(&mut object, "async", Value::Bool(boolean_arg(&items[1])?)).at(expr)?;
        }
        RqlForm::TypeKind => {
            expect_len(expr, items, 2, "type-kind")?;
            insert_unique(
                &mut object,
                "type_kind",
                Value::String(symbol_or_string(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::Modifier => {
            expect_len(expr, items, 2, "modifier")?;
            let label = symbol_or_string(&items[1])?;
            if DeclarationModifier::from_label(&label).is_none() {
                return Err(lower_error(&items[1], "unknown declaration modifier"));
            }
            insert_unique(&mut object, "modifier", Value::String(label)).at(expr)?;
        }
        RqlForm::Parenthesized => {
            expect_len(expr, items, 2, "parenthesized")?;
            insert_unique(
                &mut object,
                "parenthesized",
                Value::Bool(boolean_arg(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::IntegerValue => {
            expect_len(expr, items, 2, "integer-value")?;
            insert_unique(
                &mut object,
                "integer_value",
                canonical_integer_decimal_value(&items[1])?,
            )
            .at(expr)?;
        }
        RqlForm::IntegerHasAnyBits => {
            expect_len(expr, items, 2, "integer-has-any-bits")?;
            insert_unique(
                &mut object,
                "integer_has_any_bits",
                permission_bit_mask_value(&items[1])?,
            )
            .at(expr)?;
        }
        RqlForm::IntegerHasAllBits => {
            expect_len(expr, items, 2, "integer-has-all-bits")?;
            insert_unique(
                &mut object,
                "integer_has_all_bits",
                permission_bit_mask_value(&items[1])?,
            )
            .at(expr)?;
        }
        RqlForm::IntegerHasNoBits => {
            expect_len(expr, items, 2, "integer-has-no-bits")?;
            insert_unique(
                &mut object,
                "integer_has_no_bits",
                permission_bit_mask_value(&items[1])?,
            )
            .at(expr)?;
        }
        RqlForm::AssignmentTargetKind => {
            expect_len(expr, items, 2, "assignment-target-kind")?;
            insert_unique(
                &mut object,
                "assignment_target_kind",
                assignment_sequence_kind_value(&items[1])?,
            )
            .at(expr)?;
        }
        RqlForm::AssignmentValueKind => {
            expect_len(expr, items, 2, "assignment-value-kind")?;
            insert_unique(
                &mut object,
                "assignment_value_kind",
                assignment_sequence_kind_value(&items[1])?,
            )
            .at(expr)?;
        }
        RqlForm::AssignmentTargetUnstarredCount => {
            expect_len(expr, items, 2, "assignment-target-unstarred-count")?;
            insert_unique(
                &mut object,
                "assignment_target_unstarred_count",
                non_negative_integer_value(&items[1])?,
            )
            .at(expr)?;
        }
        RqlForm::AssignmentValueUnstarredCount => {
            expect_len(expr, items, 2, "assignment-value-unstarred-count")?;
            insert_unique(
                &mut object,
                "assignment_value_unstarred_count",
                non_negative_integer_value(&items[1])?,
            )
            .at(expr)?;
        }
        RqlForm::AssignmentTargetStarred => {
            expect_len(expr, items, 2, "assignment-target-starred")?;
            insert_unique(
                &mut object,
                "assignment_target_starred",
                Value::Bool(boolean_arg(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::AssignmentValueStarred => {
            expect_len(expr, items, 2, "assignment-value-starred")?;
            insert_unique(
                &mut object,
                "assignment_value_starred",
                Value::Bool(boolean_arg(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::AssignmentUnstarredCountMismatch => {
            expect_len(expr, items, 2, "assignment-unstarred-count-mismatch")?;
            insert_unique(
                &mut object,
                "assignment_unstarred_count_mismatch",
                Value::Bool(boolean_arg(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::Index => {
            expect_len(expr, items, 2, "index")?;
            insert_unique(&mut object, "index", non_negative_integer_value(&items[1])?).at(expr)?;
        }
        RqlForm::StringValueRegex => {
            expect_len(expr, items, 2, "value/regex")?;
            insert_unique(
                &mut object,
                "string_value".to_string(),
                json!({ "regex": string_arg(&items[1])? }),
            )
            .at(expr)?;
        }
        RqlForm::Not => {
            expect_len(expr, items, 2, "not")?;
            insert_unique(&mut object, "not", pattern_to_json(&items[1])?).at(expr)?;
        }
        RqlForm::LocalValue => {
            expect_len(expr, items, 2, "local-value")?;
            insert_unique(&mut object, "local_value", pattern_to_json(&items[1])?).at(expr)?;
        }
        RqlForm::All | RqlForm::Any => {
            if items.len() < 2 {
                return Err(lower_error(
                    expr,
                    format!("{head} expects at least one pattern"),
                ));
            }
            let patterns = items[1..]
                .iter()
                .map(pattern_to_json)
                .collect::<LowerResult<Vec<_>>>()?;
            insert_unique(
                &mut object,
                if form == RqlForm::All { "all" } else { "any" },
                Value::Array(patterns),
            )
            .at(expr)?;
        }
        RqlForm::Capture => {
            expect_len(expr, items, 2, "capture")?;
            insert_unique(
                &mut object,
                "capture",
                Value::String(string_arg(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::Has | RqlForm::Each | RqlForm::NotHas => {
            expect_len(expr, items, 2, head)?;
            insert_unique(
                &mut object,
                match form {
                    RqlForm::Has => "has",
                    RqlForm::Each => "each",
                    _ => "not_has",
                }
                .to_string(),
                pattern_to_json(&items[1])?,
            )
            .at(expr)?;
        }
        RqlForm::NotKind => {
            expect_len(expr, items, 2, "not-kind")?;
            insert_unique(&mut object, "not_kind", kind_value(&items[1])?).at(expr)?;
        }
        RqlForm::Arity => {
            insert_unique(&mut object, "arity", arity_value(expr, &items[1..])?).at(expr)?;
        }
        RqlForm::Count => {
            insert_unique(&mut object, "count", count_value(expr, &items[1..])?).at(expr)?;
        }
        RqlForm::ArgumentMode => {
            insert_unique(
                &mut object,
                "argument_mode",
                Value::Array(
                    items[1..]
                        .iter()
                        .map(|item| symbol_or_string(item).map(Value::String))
                        .collect::<LowerResult<Vec<_>>>()?,
                ),
            )
            .at(expr)?;
        }
        RqlForm::Visibility => {
            expect_len(expr, items, 2, "visibility")?;
            insert_unique(&mut object, "visibility", visibility_value(&items[1])?).at(expr)?;
        }
        RqlForm::ParameterType => {
            expect_len(expr, items, 2, "parameter-type")?;
            insert_unique(
                &mut object,
                "parameter_type",
                Value::String(string_arg(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::ParameterTypeRegex => {
            expect_len(expr, items, 2, "parameter-type/regex")?;
            insert_unique(
                &mut object,
                "parameter_type".to_string(),
                json!({ "regex": string_arg(&items[1])? }),
            )
            .at(expr)?;
        }
        RqlForm::LanguageRule => {
            expect_len(expr, items, 2, "language-rule")?;
            insert_unique(
                &mut object,
                "language_rule",
                Value::String(string_arg(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::BodyState => {
            expect_len(expr, items, 2, "body-state")?;
            insert_unique(
                &mut object,
                "body_state",
                Value::String(symbol_or_string(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::BodyOwner => {
            expect_len(expr, items, 2, "body-owner")?;
            insert_unique(
                &mut object,
                "body_owner",
                Value::String(symbol_or_string(&items[1])?),
            )
            .at(expr)?;
        }
        RqlForm::Where
        | RqlForm::Language
        | RqlForm::Limit
        | RqlForm::ResultDetail
        | RqlForm::Explain
        | RqlForm::Profile
        | RqlForm::CppFacts
        | RqlForm::Inside
        | RqlForm::InsideDecl
        | RqlForm::InsideIteration
        | RqlForm::NotInside
        | RqlForm::Union
        | RqlForm::Intersect
        | RqlForm::Except
        | RqlForm::Join
        | RqlForm::Filter
        | RqlForm::Project
        | RqlForm::LeftOf
        | RqlForm::RightOf
        | RqlForm::Anchor
        | RqlForm::IdenticalCaptures
        | RqlForm::StatementFacts
        | RqlForm::EnclosingDecl
        | RqlForm::ProcedureOf
        | RqlForm::ProgramPointOf
        | RqlForm::ProgramPointById
        | RqlForm::CfgEntry
        | RqlForm::CfgExits
        | RqlForm::CfgSuccessorEdges
        | RqlForm::CfgPredecessorEdges
        | RqlForm::CfgEdgeSource
        | RqlForm::CfgEdgeTarget
        | RqlForm::Typestate
        | RqlForm::ValueFlow
        | RqlForm::Taint
        | RqlForm::Witness
        | RqlForm::FileOf
        | RqlForm::ImportsOf
        | RqlForm::ImportersOf
        | RqlForm::PythonImportSite
        | RqlForm::PythonImportCycles
        | RqlForm::PythonCommentedOutCode
        | RqlForm::Supertypes
        | RqlForm::Subtypes
        | RqlForm::Members
        | RqlForm::Owner
        | RqlForm::ReferencesOf
        | RqlForm::UsedBy
        | RqlForm::Uses
        | RqlForm::Callers
        | RqlForm::Callees
        | RqlForm::CallSitesTo
        | RqlForm::CallSitesFrom
        | RqlForm::CallInput
        | RqlForm::JsxAttributeValue
        | RqlForm::ReceiverTargets
        | RqlForm::PointsTo
        | RqlForm::MemberTargets
        | RqlForm::KeyedReadValue
        | RqlForm::FieldWriteValue
        | RqlForm::ReceiverOutcome
        | RqlForm::ReceiverEvidence
        | RqlForm::PointsToCandidates
        | RqlForm::CallShape
        | RqlForm::ExactExternalCallee
        | RqlForm::CallResults
        | RqlForm::CallArgumentGroups
        | RqlForm::CallArguments
        | RqlForm::CallBindings
        | RqlForm::CppBadStrncpySize
        | RqlForm::CppNetworkToHostFunctionAsArrayBound
        | RqlForm::CppNonConstantFormat
        | RqlForm::CppWrongNumberFormatArguments
        | RqlForm::CppTooManyFormatArguments
        | RqlForm::CppWrongTypeFormatArgument
        | RqlForm::CppNonPortablePrintf
        | RqlForm::CppOverflowingSnprintf
        | RqlForm::CppInconsistentLoopDirection
        | RqlForm::CppUnsafeArrayForDaysOfTheYear
        | RqlForm::ResolvedCall
        | RqlForm::ResolvedValue
        | RqlForm::CallArgument
        | RqlForm::SiblingArgument
        | RqlForm::CallEffects
        | RqlForm::ResultContractCalls
        | RqlForm::CallResultContracts
        | RqlForm::CallResultObligations
        | RqlForm::ProcedureReturnProfile
        | RqlForm::PythonIteratorReturnProtocol
        | RqlForm::PythonBuiltinIdentity
        | RqlForm::PythonUninitializedVariable
        | RqlForm::PythonRaiseNotImplemented
        | RqlForm::PythonUnsafeCyclicImport
        | RqlForm::CallResultUse
        | RqlForm::PythonAssertionContext
        | RqlForm::TupleReturnAssignment
        | RqlForm::PythonImplicitStringConcatenation
        | RqlForm::TupleReturnGroups
        | RqlForm::LambdaForwarding
        | RqlForm::PythonFormatIssues
        | RqlForm::PythonUrlConstruction
        | RqlForm::PythonRaiseLegality
        | RqlForm::PythonSpecialMethodRaise
        | RqlForm::ResultContractUses
        | RqlForm::ResultSubjectUses
        | RqlForm::ResultContractOperationUses
        | RqlForm::ResultContractFailureUses
        | RqlForm::NilnessOperations
        | RqlForm::SwitchCoverage
        | RqlForm::DetachedTaskTransfers
        | RqlForm::ProcedureEffects
        | RqlForm::CallableSignature
        | RqlForm::LiteralOccurrences
        | RqlForm::CallableMetrics
        | RqlForm::SignatureParameters
        | RqlForm::DecoratorBindings
        | RqlForm::CallableApplicability
        | RqlForm::OverloadSelection
        | RqlForm::MemberSelection
        | RqlForm::Occurrences
        | RqlForm::OccurrencesOf
        | RqlForm::OccurrencesIn
        | RqlForm::OccurrenceTarget
        | RqlForm::Scopes
        | RqlForm::Bindings
        | RqlForm::ScopeOf
        | RqlForm::ScopeAncestors
        | RqlForm::BindingsIn
        | RqlForm::BindingOf
        | RqlForm::BindingOccurrence
        | RqlForm::BindingUses
        | RqlForm::PythonVariableOf
        | RqlForm::PythonVariableDefinitions
        | RqlForm::PythonVariableUses
        | RqlForm::PythonVariablePeers
        | RqlForm::PythonVariableNestedLoops
        | RqlForm::PythonComparisonConstants
        | RqlForm::PythonComparisonUsingIs
        | RqlForm::PythonComparisonUsingIsNonPortable
        | RqlForm::IdenticalOperands
        | RqlForm::PythonMissingSelf
        | RqlForm::CandidatesOf
        | RqlForm::CandidateHierarchy
        | RqlForm::DispatchOutcome
        | RqlForm::DispatchTargets
        | RqlForm::MemberFamily
        | RqlForm::FamilyEdges
        | RqlForm::ClassHierarchy
        | RqlForm::ClassBases
        | RqlForm::ClassMro
        | RqlForm::MroMembers
        | RqlForm::PythonOverrides
        | RqlForm::PythonCallRelations
        | RqlForm::PythonOverrideSignatures
        | RqlForm::PythonDocumentation
        | RqlForm::PythonUselessClass
        | RqlForm::PythonAttributeShadowsMethod
        | RqlForm::PythonModificationOfDefaultValue
        | RqlForm::PythonOverlyComplexDelete
        | RqlForm::CandidateTarget
        | RqlForm::GenerationSites
        | RqlForm::Exports
        | RqlForm::DependencyEvidence
        | RqlForm::ConfigurationFacts
        | RqlForm::ConfigurationAbsence
        | RqlForm::ConfigurationCode
        | RqlForm::CallReachability
        | RqlForm::Correlate
        | RqlForm::RequireBoth
        | RqlForm::ConfigurationKey
        | RqlForm::DependencyConfiguration
        | RqlForm::Generates
        | RqlForm::GeneratedBy
        | RqlForm::DeclarationStateOf
        | RqlForm::ImplementationOf
        | RqlForm::StubsOf
        | RqlForm::ExportTarget
        | RqlForm::EdgesOf
        | RqlForm::EdgesFrom
        | RqlForm::EdgeTarget
        | RqlForm::BindingInitializerCallsOf
        | RqlForm::SelectedPropertyRelationsOf
        | RqlForm::FieldWritesOf
        | RqlForm::FieldReadsOf
        | RqlForm::StateEventsOf
        | RqlForm::FlowRelationsOf
        | RqlForm::FlowSource
        | RqlForm::TargetOf
        | RqlForm::FileTargetOwnershipOf
        | RqlForm::SourceSetOf
        | RqlForm::BuildConfigurationOf
        | RqlForm::TopologyEdgesOf
        | RqlForm::GuardsOf
        | RqlForm::LocksHeldAt
        | RqlForm::FailureHandlerState
        | RqlForm::PendingCleanupFlows
        | RqlForm::FlowTarget
        | RqlForm::ControlRelations
        | RqlForm::AssignmentRelations
        | RqlForm::DirectivesOf
        | RqlForm::CppExpressions
        | RqlForm::CppProvenance
        | RqlForm::GuardedPaths
        | RqlForm::ContractCases
        | RqlForm::ValueTransfers
        | RqlForm::LoopRelations
        | RqlForm::StatementReachability
        | RqlForm::BranchRelations
        | RqlForm::RewritePathsOf => unreachable!("wrapper filtered above"),
        RqlForm::ClassSet
        | RqlForm::AbsentMember
        | RqlForm::RustMarkerImplsOf
        | RqlForm::RustPointerFindings => {
            unreachable!("wrapper filtered above")
        }
        RqlForm::Paths | RqlForm::SegmentsOf | RqlForm::SegmentTarget => {
            unreachable!("wrapper filtered above")
        }
    }
    Ok(Value::Object(object))
}

fn parse_pattern_tail(object: &mut Map<String, Value>, tail: &[Expr]) -> LowerResult<()> {
    let mut index = 0;
    while index < tail.len() {
        match &tail[index].kind {
            ExprKind::Symbol(keyword) if keyword.starts_with(':') => {
                if index + 1 >= tail.len() {
                    return Err(lower_error(
                        &tail[index],
                        format!("keyword `{keyword}` requires a value"),
                    ));
                }
                insert_keyword(object, &tail[index], &keyword[1..], &tail[index + 1])?;
                index += 2;
            }
            ExprKind::List(_) => {
                merge_pattern_fragment(object, pattern_to_json(&tail[index])?, &tail[index])?;
                index += 1;
            }
            _ => {
                return Err(lower_error(
                    &tail[index],
                    format!(
                        "unexpected pattern argument {}; use :field value or a predicate form",
                        describe_expr(&tail[index])
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn insert_keyword(
    object: &mut Map<String, Value>,
    key_expr: &Expr,
    key: &str,
    value: &Expr,
) -> LowerResult<()> {
    let value_is_role_pattern = key == Role::Value.label()
        && object
            .get("kind")
            .and_then(Value::as_str)
            .and_then(NormalizedKind::from_label)
            .is_some_and(|kind| Role::Value.valid_for(kind));
    if !value_is_role_pattern && let Some(property) = RqlProperty::from_label(key) {
        return match property {
            RqlProperty::QualifyingType => insert_unique(
                object,
                "qualifying_type",
                instantiated_type_value(value, 0)?,
            )
            .at(key_expr),
            RqlProperty::InstantiatedIdentity | RqlProperty::InstantiatedArguments => Err(
                lower_error(key_expr, "property is only valid inside instantiated-type"),
            ),
            RqlProperty::Name => {
                insert_unique(object, "name", Value::String(string_arg(value)?)).at(key_expr)
            }
            RqlProperty::StringValue => {
                insert_unique(object, "string_value", Value::String(string_arg(value)?))
                    .at(key_expr)
            }
            RqlProperty::NameRegex => {
                insert_unique(object, "name", json!({ "regex": string_arg(value)? })).at(key_expr)
            }
            RqlProperty::TextRegex => {
                insert_unique(object, "text", json!({ "regex": string_arg(value)? })).at(key_expr)
            }
            RqlProperty::CommentBlockRegex => insert_unique(
                object,
                "comment_block_text",
                json!({ "regex": string_arg(value)? }),
            )
            .at(key_expr),
            RqlProperty::BooleanValue => {
                insert_unique(object, "boolean_value", Value::Bool(boolean_arg(value)?))
                    .at(key_expr)
            }
            RqlProperty::DuplicateKey => {
                insert_unique(object, "duplicate_key", Value::Bool(boolean_arg(value)?))
                    .at(key_expr)
            }
            RqlProperty::UnsafeContext => {
                insert_unique(object, "unsafe_context", Value::Bool(boolean_arg(value)?))
                    .at(key_expr)
            }
            RqlProperty::Async => {
                insert_unique(object, "async", Value::Bool(boolean_arg(value)?)).at(key_expr)
            }
            RqlProperty::TypeKind => {
                insert_unique(object, "type_kind", Value::String(symbol_or_string(value)?))
                    .at(key_expr)
            }
            RqlProperty::Modifier => {
                let label = symbol_or_string(value)?;
                if DeclarationModifier::from_label(&label).is_none() {
                    return Err(lower_error(value, ":unknown declaration modifier"));
                }
                insert_unique(object, "modifier", Value::String(label)).at(key_expr)
            }
            RqlProperty::Parenthesized => {
                insert_unique(object, "parenthesized", Value::Bool(boolean_arg(value)?))
                    .at(key_expr)
            }
            RqlProperty::IntegerValue => insert_unique(
                object,
                "integer_value",
                canonical_integer_decimal_value(value)?,
            )
            .at(key_expr),
            RqlProperty::IntegerHasAnyBits => insert_unique(
                object,
                "integer_has_any_bits",
                permission_bit_mask_value(value)?,
            )
            .at(key_expr),
            RqlProperty::IntegerHasAllBits => insert_unique(
                object,
                "integer_has_all_bits",
                permission_bit_mask_value(value)?,
            )
            .at(key_expr),
            RqlProperty::IntegerHasNoBits => insert_unique(
                object,
                "integer_has_no_bits",
                permission_bit_mask_value(value)?,
            )
            .at(key_expr),
            RqlProperty::AssignmentTargetKind => insert_unique(
                object,
                "assignment_target_kind",
                assignment_sequence_kind_value(value)?,
            )
            .at(key_expr),
            RqlProperty::AssignmentValueKind => insert_unique(
                object,
                "assignment_value_kind",
                assignment_sequence_kind_value(value)?,
            )
            .at(key_expr),
            RqlProperty::AssignmentTargetUnstarredCount => insert_unique(
                object,
                "assignment_target_unstarred_count",
                non_negative_integer_value(value)?,
            )
            .at(key_expr),
            RqlProperty::AssignmentValueUnstarredCount => insert_unique(
                object,
                "assignment_value_unstarred_count",
                non_negative_integer_value(value)?,
            )
            .at(key_expr),
            RqlProperty::AssignmentTargetStarred => insert_unique(
                object,
                "assignment_target_starred",
                Value::Bool(boolean_arg(value)?),
            )
            .at(key_expr),
            RqlProperty::AssignmentValueStarred => insert_unique(
                object,
                "assignment_value_starred",
                Value::Bool(boolean_arg(value)?),
            )
            .at(key_expr),
            RqlProperty::AssignmentUnstarredCountMismatch => insert_unique(
                object,
                "assignment_unstarred_count_mismatch",
                Value::Bool(boolean_arg(value)?),
            )
            .at(key_expr),
            RqlProperty::Index => {
                insert_unique(object, "index", non_negative_integer_value(value)?).at(key_expr)
            }
            RqlProperty::StringValueRegex => insert_unique(
                object,
                "string_value".to_string(),
                json!({ "regex": string_arg(value)? }),
            )
            .at(key_expr),
            RqlProperty::Capture => {
                insert_unique(object, "capture", Value::String(string_arg(value)?)).at(key_expr)
            }
            RqlProperty::NotKind => {
                insert_unique(object, "not_kind", kind_value(value)?).at(key_expr)
            }
            RqlProperty::Arity => {
                insert_unique(object, "arity", arity_property_value(value)?).at(key_expr)
            }
            RqlProperty::Count => {
                let items = value
                    .as_sequence()
                    .ok_or_else(|| lower_error(value, ":count requires a vector"))?;
                insert_unique(object, "count", count_value(value, items)?).at(key_expr)
            }
            RqlProperty::ArgumentMode => {
                let entries = value
                    .as_sequence()
                    .ok_or_else(|| lower_error(value, ":argument-mode requires a vector"))?;
                insert_unique(
                    object,
                    "argument_mode",
                    Value::Array(
                        entries
                            .iter()
                            .map(|item| symbol_or_string(item).map(Value::String))
                            .collect::<LowerResult<Vec<_>>>()?,
                    ),
                )
                .at(key_expr)
            }
            RqlProperty::Visibility => {
                insert_unique(object, "visibility", visibility_value(value)?).at(key_expr)
            }
            RqlProperty::ParameterType => {
                insert_unique(object, "parameter_type", Value::String(string_arg(value)?))
                    .at(key_expr)
            }
            RqlProperty::ParameterTypeRegex => insert_unique(
                object,
                "parameter_type".to_string(),
                json!({ "regex": string_arg(value)? }),
            )
            .at(key_expr),
            RqlProperty::LanguageRule => {
                insert_unique(object, "language_rule", Value::String(string_arg(value)?))
                    .at(key_expr)
            }
            RqlProperty::BodyState => insert_unique(
                object,
                "body_state",
                Value::String(symbol_or_string(value)?),
            )
            .at(key_expr),
            RqlProperty::BodyOwner => insert_unique(
                object,
                "body_owner",
                Value::String(symbol_or_string(value)?),
            )
            .at(key_expr),
            RqlProperty::Has => insert_unique(object, "has", pattern_to_json(value)?).at(key_expr),
            RqlProperty::Each => {
                insert_unique(object, "each", pattern_to_json(value)?).at(key_expr)
            }
            RqlProperty::NotHas => {
                insert_unique(object, "not_has", pattern_to_json(value)?).at(key_expr)
            }
            RqlProperty::LocalValue => {
                insert_unique(object, "local_value", pattern_to_json(value)?).at(key_expr)
            }
            RqlProperty::Not => insert_unique(object, "not", pattern_to_json(value)?).at(key_expr),
            RqlProperty::All | RqlProperty::Any => insert_unique(
                object,
                if property == RqlProperty::All {
                    "all"
                } else {
                    "any"
                },
                pattern_array(value)?,
            )
            .at(key_expr),
        };
    }
    let Some(role) = Role::from_label(key) else {
        return Err(lower_error(
            key_expr,
            format!("unknown pattern field `:{key}`"),
        ));
    };
    match role.value_shape() {
        RoleValueShape::Pattern => {
            insert_unique(object, role.label(), single_role_value(value)?).at(key_expr)
        }
        RoleValueShape::PatternList => {
            insert_unique(object, role.label(), pattern_array(value)?).at(key_expr)
        }
        RoleValueShape::PatternMap => {
            insert_unique(object, role.label(), kwargs_object(value)?).at(key_expr)
        }
    }
}

fn merge_pattern_fragment(
    object: &mut Map<String, Value>,
    fragment: Value,
    origin: &Expr,
) -> LowerResult<()> {
    let Value::Object(fragment) = fragment else {
        return Err(lower_error(
            origin,
            "pattern fragment must lower to an object",
        ));
    };
    for (key, value) in fragment {
        insert_unique(object, key, value).at(origin)?;
    }
    Ok(())
}

fn insert_unique(
    object: &mut Map<String, Value>,
    key: impl Into<String>,
    value: Value,
) -> Result<(), String> {
    let key = key.into();
    if object.contains_key(&key) {
        Err(format!("duplicate S-expression field `{key}`"))
    } else {
        object.insert(key, value);
        Ok(())
    }
}

fn single_role_value(expr: &Expr) -> LowerResult<Value> {
    match expr.as_string() {
        Some(value) => Ok(json!({ "name": value })),
        None => pattern_to_json(expr),
    }
}

fn boolean_arg(expr: &Expr) -> LowerResult<bool> {
    match &expr.kind {
        ExprKind::Symbol(value) if value == "true" => Ok(true),
        ExprKind::Symbol(value) if value == "false" => Ok(false),
        _ => Err(lower_error(expr, "expected true or false")),
    }
}

fn pattern_array(expr: &Expr) -> LowerResult<Value> {
    let items = expr
        .as_sequence()
        .ok_or_else(|| lower_error(expr, "expected a list/vector of patterns"))?;
    items
        .iter()
        .map(pattern_to_json)
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
}

fn kwargs_object(expr: &Expr) -> LowerResult<Value> {
    let pairs = expr
        .as_sequence()
        .ok_or_else(|| lower_error(expr, "expected a list/vector of keyword argument pairs"))?;
    let mut object = Map::new();
    for pair in pairs {
        let Some(items) = pair.as_list() else {
            return Err(lower_error(pair, "keyword argument entry must be a list"));
        };
        expect_len(pair, items, 2, "kwargs entry")?;
        let key = symbol_or_string(&items[0])?;
        insert_unique(&mut object, key, pattern_to_json(&items[1])?).at(&items[0])?;
    }
    Ok(Value::Object(object))
}

fn kind_value(expr: &Expr) -> LowerResult<Value> {
    match expr.as_sequence() {
        Some(items) => items
            .iter()
            .map(kind_label)
            .collect::<Result<Vec<_>, _>>()
            .map(array_of_strings),
        None => Ok(Value::String(kind_label(expr)?)),
    }
}

fn kind_label(expr: &Expr) -> LowerResult<String> {
    let label = symbol_or_string(expr)?;
    if NormalizedKind::from_label(&label).is_some() {
        Ok(label)
    } else {
        Err(lower_error(
            expr,
            format!("unknown normalized kind `{label}`"),
        ))
    }
}

fn language_args(exprs: &[Expr]) -> LowerResult<Vec<String>> {
    if exprs.len() > super::ir::MAX_LANGUAGE_FILTERS {
        return Err(lower_error(
            &exprs[super::ir::MAX_LANGUAGE_FILTERS],
            format!(
                "at most {} language filters are allowed",
                super::ir::MAX_LANGUAGE_FILTERS
            ),
        ));
    }
    let mut labels = Vec::new();
    for expr in exprs {
        let label = symbol_or_string(expr)?;
        let expanded = super::schema::expand_language_labels(&[label.as_str()]).at(expr)?;
        for language in expanded {
            let label = language.config_label().to_string();
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
    }
    Ok(labels)
}

fn result_detail_arg(expr: &Expr) -> LowerResult<String> {
    let label = symbol_or_string(expr)?;
    CodeQueryResultDetail::from_label(&label)
        .map(|detail| detail.label().to_string())
        .ok_or_else(|| lower_error(expr, format!("unknown result detail `{label}`")))
}

fn string_arg(expr: &Expr) -> LowerResult<String> {
    expr.as_string().map(str::to_string).ok_or_else(|| {
        lower_error(
            expr,
            format!("expected string, got {}", describe_expr(expr)),
        )
    })
}

fn combine_scope_values(existing: Option<Value>, outer_group: Value) -> Result<Value, String> {
    if outer_group.as_array().is_some_and(Vec::is_empty) {
        return Ok(existing.unwrap_or_else(|| Value::Array(Vec::new())));
    }
    let mut groups = match existing {
        None => Vec::new(),
        Some(value) => scope_value_groups(&value)?,
    };
    groups.push(scope_group_value(&outer_group)?);
    let mut unique = Vec::with_capacity(groups.len());
    for group in groups {
        if !unique.contains(&group) {
            unique.push(group);
        }
    }
    let mut groups = unique;
    if groups.len() == 1 {
        return Ok(groups.remove(0));
    }
    Ok(Value::Array(groups))
}

fn scope_value_groups(value: &Value) -> Result<Vec<Value>, String> {
    let entries = value
        .as_array()
        .ok_or_else(|| "where scope must be an array".to_string())?;
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    if entries.iter().all(Value::is_string) {
        return Ok(vec![value.clone()]);
    }
    entries
        .iter()
        .map(|entry| {
            if entry.is_array() {
                Ok(entry.clone())
            } else {
                Err("where groups must be arrays of glob strings".to_string())
            }
        })
        .collect()
}

fn scope_group_value(value: &Value) -> Result<Value, String> {
    if value.is_array() {
        Ok(value.clone())
    } else {
        Err("where scope must be an array".to_string())
    }
}

fn combine_language_values(existing: Option<Value>, shared: Value) -> Result<Value, String> {
    let local_labels = language_labels(&existing.unwrap_or_else(|| Value::Array(Vec::new())))?;
    let shared_labels = language_labels(&shared)?;
    let local = super::schema::expand_language_labels(
        &local_labels.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    let shared = super::schema::expand_language_labels(
        &shared_labels.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    let combined =
        super::ir::intersect_language_scopes(&local, &shared).map_err(|error| error.to_string())?;
    Ok(array_of_strings(
        combined
            .into_iter()
            .map(|language| language.config_label().to_string())
            .collect(),
    ))
}

fn language_labels(value: &Value) -> Result<Vec<String>, String> {
    let labels = value
        .as_array()
        .ok_or_else(|| "languages scope must be an array".to_string())?;
    labels
        .iter()
        .map(|label| {
            label
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "language labels must be strings".to_string())
        })
        .collect()
}

/// Lower the tail of an `(arity ...)` predicate to its JSON value: a single
/// non-negative integer (exact count), or `:min`/`:max` keyword bounds
/// (inclusive range). Bound ranges and `min <= max` are enforced by the
/// decoder; this only shapes the JSON.
fn arity_value(expr: &Expr, tail: &[Expr]) -> LowerResult<Value> {
    if let [only] = tail
        && let Some(count) = only.as_number()
    {
        return Ok(Value::Number(count.into()));
    }
    if tail.is_empty() || !tail.len().is_multiple_of(2) {
        return Err(lower_error(
            expr,
            "(arity ...) expects a count or :min/:max integer pairs",
        ));
    }
    let mut object = Map::new();
    for pair in tail.as_chunks::<2>().0 {
        let key = pair[0]
            .as_symbol()
            .ok_or_else(|| lower_error(&pair[0], "(arity ...) bound names must be :min or :max"))?;
        let field = match key {
            ":min" => "min",
            ":max" => "max",
            _ => {
                return Err(lower_error(
                    &pair[0],
                    "(arity ...) accepts only :min and :max",
                ));
            }
        };
        let ExprKind::Number(count) = pair[1].kind else {
            return Err(lower_error(
                &pair[1],
                format!("{key} takes a non-negative integer"),
            ));
        };
        insert_unique(&mut object, field, Value::Number(count.into())).at(&pair[0])?;
    }
    Ok(Value::Object(object))
}

fn count_value(expr: &Expr, tail: &[Expr]) -> LowerResult<Value> {
    if tail.len() < 4 || !(tail.len() - 2).is_multiple_of(2) {
        return Err(lower_error(
            expr,
            "count requires :role pattern and at least one bound",
        ));
    }
    let role = tail[0]
        .as_symbol()
        .ok_or_else(|| lower_error(&tail[0], "count role must be a keyword"))?;
    let role = role
        .strip_prefix(':')
        .ok_or_else(|| lower_error(&tail[0], "count role must be a keyword"))?;
    if !Role::from_label(role).is_some_and(|role| Role::list_target_roles().contains(&role)) {
        return Err(lower_error(&tail[0], "count role must be a list role"));
    }
    let mut object = Map::new();
    object.insert("role".to_string(), json!(role));
    object.insert("pattern".to_string(), pattern_to_json(&tail[1])?);
    for pair in tail[2..].as_chunks::<2>().0 {
        let key = pair[0]
            .as_symbol()
            .ok_or_else(|| lower_error(&pair[0], "count bound must be :min or :max"))?;
        let field = match key {
            ":min" => "min",
            ":max" => "max",
            _ => return Err(lower_error(&pair[0], "count bound must be :min or :max")),
        };
        let count = pair[1]
            .as_number()
            .ok_or_else(|| lower_error(&pair[1], "count bound must be a non-negative integer"))?;
        insert_unique(&mut object, field, json!(count)).at(&pair[0])?;
    }
    Ok(Value::Object(object))
}

fn visibility_value(expr: &Expr) -> LowerResult<Value> {
    if let Some(items) = expr.as_sequence() {
        if items.is_empty() {
            return Err(lower_error(expr, "visibility list must not be empty"));
        }
        let mut labels = Vec::with_capacity(items.len());
        for item in items {
            labels.push(Value::String(visibility_label(item)?));
        }
        return Ok(Value::Array(labels));
    }
    match &expr.kind {
        ExprKind::Symbol(_) | ExprKind::String(_) => Ok(Value::String(visibility_label(expr)?)),
        _ => Err(lower_error(
            expr,
            "visibility must be a label or a non-empty vector of labels",
        )),
    }
}

fn visibility_label(expr: &Expr) -> LowerResult<String> {
    let Some(label) = expr.as_symbol().or_else(|| expr.as_string()) else {
        return Err(lower_error(
            expr,
            "visibility must be a symbol or string label",
        ));
    };
    Ok(label.replace('-', "_"))
}

/// Lower an inline `:arity` property value: a single non-negative integer
/// (exact count). Ranges use the `(arity :min .. :max ..)` predicate form.
fn arity_property_value(expr: &Expr) -> LowerResult<Value> {
    match expr.as_number() {
        Some(count) => Ok(Value::Number(count.into())),
        None => Err(lower_error(
            expr,
            ":arity takes a non-negative integer; use (arity :min .. :max ..) for a range",
        )),
    }
}

fn non_negative_integer_value(expr: &Expr) -> LowerResult<Value> {
    match expr.as_number() {
        Some(value) => Ok(Value::Number(value.into())),
        None => Err(lower_error(expr, "index takes a non-negative integer")),
    }
}

fn canonical_integer_decimal_value(expr: &Expr) -> LowerResult<Value> {
    let Some(value) = expr.as_string() else {
        return Err(lower_error(
            expr,
            "expected a quoted canonical non-negative decimal integer",
        ));
    };
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || !((bytes[0] == b'0' && bytes.len() == 1)
            || (matches!(bytes[0], b'1'..=b'9')
                && bytes[1..].iter().all(|byte| byte.is_ascii_digit())))
    {
        return Err(lower_error(
            expr,
            "expected a quoted canonical non-negative decimal integer",
        ));
    }
    Ok(Value::String(value.to_owned()))
}

fn permission_bit_mask_value(expr: &Expr) -> LowerResult<Value> {
    let Some(value) = expr.as_number() else {
        return Err(lower_error(expr, "expected a positive u32 bit mask"));
    };
    if value == 0 || value > u64::from(u32::MAX) {
        return Err(lower_error(expr, "expected a positive u32 bit mask"));
    }
    Ok(Value::Number(value.into()))
}

fn assignment_sequence_kind_value(expr: &Expr) -> LowerResult<Value> {
    let label = symbol_or_string(expr)?;
    if AssignmentSequenceKind::from_label(&label).is_none() {
        return Err(lower_error(expr, "expected `list` or `tuple`"));
    }
    Ok(Value::String(label))
}

fn symbol_or_string(expr: &Expr) -> LowerResult<String> {
    expr.as_symbol_or_string()
        .map(str::to_string)
        .ok_or_else(|| {
            lower_error(
                expr,
                format!("expected symbol or string, got {}", describe_expr(expr)),
            )
        })
}

fn row_field_name(expr: &Expr, what: &str) -> LowerResult<String> {
    let name = symbol_or_string(expr)?;
    if !super::ir::is_valid_row_field_name(&name) {
        return Err(lower_error(
            expr,
            format!(
                "{what} must contain from 1 through {} bytes",
                super::ir::MAX_ROW_FIELD_NAME_LENGTH
            ),
        ));
    }
    Ok(name)
}

fn row_literal_value(expr: &Expr) -> LowerResult<Value> {
    let mut literal = Map::new();
    match &expr.kind {
        ExprKind::String(value) => {
            literal.insert("string".to_string(), Value::String(value.clone()));
        }
        ExprKind::Number(value) => {
            literal.insert("integer".to_string(), Value::Number((*value).into()));
        }
        ExprKind::Symbol(value) if value == "true" || value == "false" => {
            literal.insert("boolean".to_string(), Value::Bool(value == "true"));
        }
        ExprKind::Symbol(value) => {
            literal.insert("enum".to_string(), Value::String(value.clone()));
        }
        ExprKind::List(parts)
            if parts.first().and_then(Expr::as_symbol)
                == Some(super::schema::ROW_SITE_NULL_LITERAL.label) =>
        {
            if parts.len() != 1 {
                return Err(lower_error(expr, "site-null takes no arguments"));
            }
            literal.insert("site_null".to_string(), Value::Bool(true));
        }
        ExprKind::List(parts)
            if parts.first().and_then(Expr::as_symbol)
                == Some(super::schema::ROW_ENUM_LITERAL.label) =>
        {
            if parts.len() != 2 {
                return Err(lower_error(expr, "enum literal requires exactly one label"));
            }
            let label = parts[1]
                .as_symbol()
                .or_else(|| parts[1].as_string())
                .ok_or_else(|| lower_error(&parts[1], "enum literal requires a label"))?;
            literal.insert("enum".to_string(), Value::String(label.to_owned()));
        }
        ExprKind::List(values) | ExprKind::Vector(values) => {
            if values.first().and_then(Expr::as_symbol) == Some("integer-list") {
                let integers = values[1..]
                    .iter()
                    .map(|value| match &value.kind {
                        ExprKind::Number(number) => Ok(Value::Number((*number).into())),
                        _ => Err(lower_error(
                            value,
                            "integer-list row literals contain only non-negative integers",
                        )),
                    })
                    .collect::<LowerResult<Vec<_>>>()?;
                literal.insert("integer_list".to_string(), Value::Array(integers));
            } else if !values.is_empty()
                && values
                    .iter()
                    .all(|value| matches!(&value.kind, ExprKind::Number(_)))
            {
                let integers = values
                    .iter()
                    .map(|value| match &value.kind {
                        ExprKind::Number(number) => Ok(Value::Number((*number).into())),
                        _ => unreachable!("the row literal was checked as numeric"),
                    })
                    .collect::<LowerResult<Vec<_>>>()?;
                literal.insert("integer_list".to_string(), Value::Array(integers));
            } else {
                let strings = values
                    .iter()
                    .map(|value| {
                        value.as_string().map(str::to_owned).ok_or_else(|| {
                            lower_error(value, "string-list row literals contain only strings")
                        })
                    })
                    .collect::<LowerResult<Vec<_>>>()?;
                literal.insert("string_list".to_string(), json!(strings));
            }
        }
    }
    Ok(Value::Object(literal))
}

fn row_predicates_value(expr: &Expr) -> LowerResult<Value> {
    let entries = expr
        .as_sequence()
        .ok_or_else(|| lower_error(expr, "row predicates must be a list or vector"))?;
    if entries.is_empty() || entries.len() > super::ir::MAX_ROW_PREDICATES {
        return Err(lower_error(
            expr,
            format!(
                "row predicates must contain from 1 through {} entries",
                super::ir::MAX_ROW_PREDICATES
            ),
        ));
    }
    let mut predicates = Vec::with_capacity(entries.len());
    for entry in entries {
        let values = entry
            .as_sequence()
            .ok_or_else(|| lower_error(entry, "row predicate must be a list or vector"))?;
        if !(2..=3).contains(&values.len()) {
            return Err(lower_error(
                entry,
                "row predicate must contain two or three values",
            ));
        }
        let field = row_field_name(&values[0], "row predicate field")?;
        let operator = values[1]
            .as_symbol()
            .and_then(super::ir::QueryRowPredicateOp::from_label)
            .ok_or_else(|| lower_error(&values[1], "unknown row predicate operator"))?;
        let mut predicate = Map::new();
        predicate.insert("field".to_string(), Value::String(field));
        predicate.insert(
            "op".to_string(),
            Value::String(operator.label().replace('-', "_")),
        );
        match operator {
            super::ir::QueryRowPredicateOp::IsNull | super::ir::QueryRowPredicateOp::IsNotNull => {
                if values.len() != 2 {
                    return Err(lower_error(entry, "null row predicates take no operand"));
                }
            }
            super::ir::QueryRowPredicateOp::In => {
                let Some(operand) = values.get(2) else {
                    return Err(lower_error(entry, "in requires a bounded literal set"));
                };
                let members = operand.as_sequence().ok_or_else(|| {
                    lower_error(operand, "row membership set must be a list or vector")
                })?;
                if members.is_empty() || members.len() > super::ir::MAX_ROW_PREDICATE_SET_MEMBERS {
                    return Err(lower_error(
                        operand,
                        format!(
                            "row membership set must contain from 1 through {} literals",
                            super::ir::MAX_ROW_PREDICATE_SET_MEMBERS
                        ),
                    ));
                }
                predicate.insert(
                    "values".to_string(),
                    Value::Array(
                        members
                            .iter()
                            .map(row_literal_value)
                            .collect::<LowerResult<Vec<_>>>()?,
                    ),
                );
            }
            _ => {
                let Some(operand) = values.get(2) else {
                    return Err(lower_error(
                        entry,
                        "comparison row predicate requires an operand",
                    ));
                };
                let sequence_head = operand
                    .as_sequence()
                    .and_then(|items| items.first())
                    .and_then(Expr::as_symbol);
                let is_vector_literal = matches!(&operand.kind, ExprKind::Vector(_));
                let value = if let Some(field_operand) = operand.as_sequence()
                    && !is_vector_literal
                    && sequence_head != Some(super::schema::ROW_ENUM_LITERAL.label)
                    && sequence_head != Some("integer-list")
                    && sequence_head != Some(super::schema::ROW_SITE_NULL_LITERAL.label)
                {
                    if field_operand.len() != 2 || field_operand[0].as_symbol() != Some("field") {
                        return Err(lower_error(
                            operand,
                            "row field operand must use (field FIELD)",
                        ));
                    }
                    json!({ "field": row_field_name(&field_operand[1], "row operand field")? })
                } else {
                    row_literal_value(operand)?
                };
                predicate.insert("value".to_string(), value);
            }
        }
        predicates.push(Value::Object(predicate));
    }
    Ok(Value::Array(predicates))
}

fn row_projection_columns_value(expr: &Expr) -> LowerResult<Value> {
    let entries = expr
        .as_sequence()
        .ok_or_else(|| lower_error(expr, "row projection columns must be a list or vector"))?;
    if entries.is_empty() || entries.len() > super::ir::MAX_ROW_PROJECTION_COLUMNS {
        return Err(lower_error(
            expr,
            format!(
                "row projection columns must contain from 1 through {} entries",
                super::ir::MAX_ROW_PROJECTION_COLUMNS
            ),
        ));
    }
    entries
        .iter()
        .map(|entry| {
            let (source, name) = if let Some(pair) = entry.as_sequence() {
                if pair.len() != 2 {
                    return Err(lower_error(
                        entry,
                        "renamed row projection column must contain source and output name",
                    ));
                }
                (
                    row_field_name(&pair[0], "row projection source")?,
                    row_field_name(&pair[1], "row projection output")?,
                )
            } else {
                let source = row_field_name(entry, "row projection source")?;
                (source.clone(), source)
            };
            Ok(json!({ "source": source, "name": name }))
        })
        .collect::<LowerResult<Vec<_>>>()
        .map(Value::Array)
}

fn call_identity_value(expr: &Expr, context: &str) -> LowerResult<Value> {
    let (kind, value) = match &expr.kind {
        ExprKind::Symbol(value) => ("stable", value),
        ExprKind::String(value) => ("qualified", value),
        _ => {
            return Err(lower_error(
                expr,
                format!(
                    "({context} ...) identity must be a stable symbol or quoted qualified locator"
                ),
            ));
        }
    };
    if value.is_empty() {
        return Err(lower_error(expr, "call identity must not be empty"));
    }
    let mut identity = Map::new();
    identity.insert(kind.to_owned(), Value::String(value.clone()));
    Ok(Value::Object(identity))
}

pub(super) fn instantiated_type_value(expr: &Expr, depth: usize) -> LowerResult<Value> {
    if depth > super::ir::MAX_PATTERN_DEPTH {
        return Err(lower_error(
            expr,
            "instantiated-type nesting exceeds the pattern limit",
        ));
    }
    let ExprKind::List(items) = &expr.kind else {
        return Err(lower_error(expr, "expected an instantiated-type form"));
    };
    if items
        .first()
        .and_then(Expr::as_symbol)
        .and_then(RqlForm::from_label)
        != Some(RqlForm::InstantiatedType)
    {
        return Err(lower_error(expr, "expected an instantiated-type form"));
    }
    let mut object = Map::new();
    if (items.len() - 1) % 2 != 0 {
        return Err(lower_error(
            expr,
            "instantiated-type requires property/value pairs",
        ));
    }
    for pair in items[1..].as_chunks::<2>().0 {
        let property = pair[0]
            .as_symbol()
            .and_then(|key| key.strip_prefix(':'))
            .and_then(RqlProperty::from_label);
        match property {
            Some(RqlProperty::InstantiatedIdentity) => {
                let ExprKind::List(identity) = &pair[1].kind else {
                    return Err(lower_error(
                        &pair[1],
                        "identity requires (qualified \"locator\")",
                    ));
                };
                expect_len(&pair[1], identity, 2, "qualified")?;
                if identity[0].as_symbol().and_then(RqlForm::from_label) != Some(RqlForm::Qualified)
                {
                    return Err(lower_error(
                        &pair[1],
                        "identity requires a qualified locator",
                    ));
                }
                string_arg(&identity[1])?;
                insert_unique(
                    &mut object,
                    "identity",
                    call_identity_value(&identity[1], "qualified")?,
                )
                .at(&pair[0])?;
            }
            Some(RqlProperty::InstantiatedArguments) => {
                let arguments = pair[1]
                    .as_sequence()
                    .ok_or_else(|| lower_error(&pair[1], "arguments requires a vector"))?;
                insert_unique(
                    &mut object,
                    "arguments",
                    Value::Array(
                        arguments
                            .iter()
                            .map(|argument| instantiated_type_value(argument, depth + 1))
                            .collect::<LowerResult<_>>()?,
                    ),
                )
                .at(&pair[0])?;
            }
            _ => return Err(lower_error(&pair[0], "unknown instantiated-type property")),
        }
    }
    if !object.contains_key("identity") {
        return Err(lower_error(expr, "instantiated-type requires identity"));
    }
    Ok(Value::Object(object))
}

fn receiver_type_value(expr: &Expr, context: &str) -> LowerResult<Value> {
    let ExprKind::List(items) = &expr.kind else {
        return call_identity_value(expr, context);
    };
    if items.len() != 2 {
        return Err(lower_error(
            expr,
            format!(
                "({context} ...) receiver family must use {}",
                ReceiverTypeConstraintForm::AssignableTo.signature()
            ),
        ));
    }
    let Some(head) = items[0].as_symbol() else {
        return Err(lower_error(
            &items[0],
            "receiver family constraint must start with assignable-to",
        ));
    };
    let Some(form) = ReceiverTypeConstraintForm::from_rql_label(head) else {
        return Err(lower_error(
            &items[0],
            "receiver family constraint must start with assignable-to",
        ));
    };
    let mut constraint = Map::new();
    constraint.insert(
        form.canonical_label().to_owned(),
        call_identity_value(&items[1], context)?,
    );
    constraint.insert("resolved_identities".to_owned(), Value::Array(Vec::new()));
    Ok(Value::Object(constraint))
}

fn number_value(expr: &Expr, context: &str) -> LowerResult<Value> {
    expr.as_number()
        .map(|value| Value::Number(Number::from(value)))
        .ok_or_else(|| lower_error(expr, format!("({context} ...) requires a number")))
}

fn array_of_strings(values: Vec<String>) -> Value {
    Value::Array(values.into_iter().map(Value::String).collect())
}

/// The option spellings one constrained-option wrapper accepts, for the error
/// message an author sees. Read from the registry, so a new option cannot be
/// missing from the help text.
fn constrained_option_help(op: QueryStepOp) -> String {
    op.options()
        .iter()
        .flat_map(|option| option.rql_labels().iter().copied())
        .collect::<Vec<_>>()
        .join(", ")
}

fn head_symbol(items: &[Expr]) -> LowerResult<Option<&str>> {
    match items.first() {
        Some(expr) if expr.as_symbol().is_some() => Ok(expr.as_symbol()),
        Some(other) => Err(lower_error(
            other,
            format!(
                "S-expression head must be a symbol, got {}",
                describe_expr(other)
            ),
        )),
        None => Ok(None),
    }
}

fn expect_len(expr: &Expr, items: &[Expr], len: usize, form: &str) -> LowerResult<()> {
    if items.len() == len {
        Ok(())
    } else {
        Err(lower_error(
            expr,
            format!(
                "({form} ...) expects {} argument{}",
                len - 1,
                if len == 2 { "" } else { "s" }
            ),
        ))
    }
}

fn describe_expr(expr: &Expr) -> &'static str {
    match &expr.kind {
        ExprKind::List(_) => "a list",
        ExprKind::Vector(_) => "a vector",
        ExprKind::String(_) => "a string",
        ExprKind::Symbol(_) => "a symbol",
        ExprKind::Number(_) => "a number",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn canonical(input: &str) -> Value {
        let canonical = CodeQuery::from_sexp(input).unwrap().to_canonical_json();
        let decoded = CodeQuery::from_json(&canonical).expect("generated machine serialization");
        assert_eq!(decoded.to_canonical_json(), canonical, "{input}");
        canonical
    }

    fn canonical_json(value: Value) -> Value {
        CodeQuery::from_json(&value).unwrap().to_canonical_json()
    }

    fn rql_schema_resolution() -> SchemaVersionResolution {
        resolve_rql_schema_version(None).unwrap()
    }

    #[test]
    fn decoded_string_value_and_boolean_composition_lower_to_json() {
        let query = canonical(
            r#"(string_literal
                (value/regex "^http://")
                (not (or
                    (value/regex "localhost")
                    (value/regex "127\\.0\\.0\\.1"))) )"#,
        );
        assert_eq!(
            query["match"]["string_value"],
            json!({ "regex": "^http://" })
        );
        assert_eq!(
            query["match"]["not"]["any"],
            json!([
                { "string_value": { "regex": "localhost" } },
                { "string_value": { "regex": "127\\.0\\.0\\.1" } }
            ])
        );
    }

    #[test]
    fn decoded_string_value_accepts_exact_json_predicates() {
        let query = CodeQuery::from_json(&json!({
            "match": {
                "kind": "string_literal",
                "string_value": "https://example.com"
            }
        }))
        .expect("decoded string value is a valid pattern");
        assert_eq!(
            query.to_canonical_json()["match"]["string_value"],
            json!("https://example.com")
        );
    }

    #[test]
    fn policy_selector_validation_rejects_output_controls_at_their_head() {
        for (source, expected) in [
            ("(limit 10 (call))", "limit"),
            (
                "(union (call) (result-detail full (call)))",
                "result-detail",
            ),
            ("(explain (call))", "explain"),
            ("(profile (call))", "profile"),
        ] {
            let expr = parse_query_expr(source).unwrap();
            let error = validate_policy_selector_expr(&expr).unwrap_err();
            assert_eq!(&source[error.range], expected);
        }

        let expr = parse_query_expr(r#"(call :callee (name "limit"))"#).unwrap();
        validate_policy_selector_expr(&expr).unwrap();
    }

    #[test]
    fn policy_selector_validation_rejects_join_and_side_selectors() {
        let join = "(join :kind inner :on (id id) :left (enclosing-decl (function)) :right (enclosing-decl (function)))";
        for source in [
            join.to_string(),
            format!("(left-of {join})"),
            format!("(right_of {join})"),
            format!("(union {join} {join})"),
        ] {
            let expr = parse_query_expr(&source).unwrap();
            validate_policy_selector_expr(&expr).unwrap();
            let query = code_query_from_expr(&expr, rql_schema_resolution()).unwrap();
            let error = validate_policy_selector_plan(&query, &expr).unwrap_err();
            assert_eq!(&source[error.range], "join");
            assert!(
                error
                    .message
                    .contains("join is not yet supported in policy rules")
            );
        }
        for selector in ["left-of", "right_of"] {
            let source = format!("({selector} (union {join} {join}))");
            let expr = parse_query_expr(&source).unwrap();
            let query = code_query_from_expr(&expr, rql_schema_resolution()).unwrap();
            let error = validate_policy_selector_plan(&query, &expr).unwrap_err();
            assert_eq!(&source[error.range], selector);
        }
        let expr = parse_query_expr("(call :kwargs [(join (identifier))])").unwrap();
        validate_policy_selector_expr(&expr).unwrap();
        let query = code_query_from_expr(&expr, rql_schema_resolution()).unwrap();
        validate_policy_selector_plan(&query, &expr).unwrap();
    }

    #[test]
    fn parsed_subtree_lowers_without_source_reconstruction() {
        let source = r#"(policy :selector (call :callee (name "eval")))"#;
        let parsed = parse_sexp(source).unwrap();
        let document = parsed.expr.unwrap();
        let selector = document
            .as_list()
            .and_then(|items| items.last())
            .expect("selector subtree");

        let query = code_query_from_expr(selector, rql_schema_resolution()).unwrap();

        assert_eq!(
            query.to_canonical_json(),
            canonical_json(json!({
                "match": { "kind": "call", "callee": { "name": "eval" } }
            }))
        );
        assert_eq!(
            &source[selector.range.clone()],
            r#"(call :callee (name "eval"))"#
        );
    }

    #[test]
    fn parsed_subtree_error_retains_semantic_path_and_original_range() {
        let source = "(policy :selector (limit 0 (call)))";
        assert_parsed_subtree_error(source, "limit", "0");
    }

    #[test]
    fn nested_set_semantic_error_retains_canonical_path_and_absolute_leaf_range() {
        let invalid_name = "x".repeat(crate::MAX_STRING_PREDICATE_LENGTH + 1);
        let source = format!(
            r#"(policy :selector (union (call) (intersect (call) (call :name "{invalid_name}"))))"#
        );
        let expected_leaf = format!(r#""{invalid_name}""#);
        assert_parsed_subtree_error(&source, "union[1].intersect[1].match.name", &expected_leaf);
    }

    #[test]
    fn nested_wrapper_semantic_error_retains_canonical_path_and_absolute_leaf_range() {
        let source = r#"(policy :selector (union (call) (intersect (where "[" (call)) (call))))"#;
        assert_parsed_subtree_error(source, "union[1].intersect[0].where[0]", r#""[""#);
    }

    #[test]
    fn parsed_subtree_incomplete_property_error_retains_keyword_range() {
        let source = "(policy :selector (call :callee))";
        assert_parsed_subtree_error(source, "match", ":callee");
    }

    fn assert_parsed_subtree_error(source: &str, expected_path: &str, expected_leaf: &str) {
        let parsed = parse_sexp(source).unwrap();
        let document = parsed.expr.unwrap();
        let selector = document
            .as_list()
            .and_then(|items| items.last())
            .expect("selector subtree");

        let error = code_query_from_expr(selector, rql_schema_resolution())
            .expect_err("invalid selector subtree must fail");

        assert_eq!(error.path, expected_path);
        assert_eq!(&source[error.range], expected_leaf);
    }

    #[test]
    fn parsed_subtree_lowering_range_follows_first_failing_branch() {
        for source in [
            "(policy :selector (union (call :callee) (call :receiver)))",
            r#"(policy :selector (union (call :callee) (call :unknown "value")))"#,
        ] {
            let parsed = parse_sexp(source).unwrap();
            let document = parsed.expr.unwrap();
            let selector = document
                .as_list()
                .and_then(|items| items.last())
                .expect("selector subtree");

            let error = code_query_from_expr(selector, rql_schema_resolution())
                .expect_err("first malformed branch must fail");

            assert!(error.message.contains("requires a value"), "{error}");
            assert_eq!(&source[error.range], ":callee", "{source}");
        }
    }

    #[test]
    fn lowering_range_ignores_earlier_decoder_only_diagnostic() {
        let source = r#"(policy :selector (assignment :callee (name "run") :unknown "value"))"#;
        let parsed = parse_sexp(source).unwrap();
        let document = parsed.expr.unwrap();
        let selector = document
            .as_list()
            .and_then(|items| items.last())
            .expect("selector subtree");

        let error = code_query_from_expr(selector, rql_schema_resolution())
            .expect_err("unknown field must fail during lowering");

        assert!(error.message.contains("unknown pattern field"), "{error}");
        assert_eq!(&source[error.range], ":unknown");
    }

    #[test]
    fn callers_proven_subset_lowers_only_with_proven_proof() {
        assert_eq!(
            canonical(
                r#"(callers :depth 2 :proof proven :completeness proven-subset (enclosing-decl (method :name "sink")))"#,
            ),
            canonical_json(json!({
                "match": { "kind": "method", "name": "sink" },
                "steps": [
                    { "op": "enclosing_decl" },
                    {
                        "op": "callers",
                        "depth": 2,
                        "proof": "proven",
                        "completeness": "proven_subset"
                    }
                ]
            }))
        );
        for invalid in [
            r#"(callers :completeness proven-subset (enclosing-decl (method :name "sink")))"#,
            r#"(callees :proof proven :completeness proven-subset (enclosing-decl (method :name "sink")))"#,
        ] {
            assert!(CodeQuery::from_sexp(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn call_binding_selectors_lower_to_typed_pipeline_steps() {
        let version = rql_schema_resolution().version.to_string();
        assert_eq!(
            canonical(
                r#"(call-argument :formal-name "sql"
                      (resolved-call :resolves-to member.statement.execute :proof exact
                        :receiver-type type.statement
                        (call-bindings (call-shape (call :callee (name "execute"))))))"#,
            ),
            json!({
                "match": { "kind": "call", "callee": { "name": "execute" } },
                "steps": [
                    { "op": "call_shape" },
                    { "op": "call_bindings" },
                    {
                        "op": "resolved_call",
                        "resolves_to": { "stable": "member.statement.execute" },
                        "call_proof": "exact",
                        "receiver_type": { "stable": "type.statement" },
                    },
                    { "op": "call_argument", "formal_name": "sql" },
                ],
                "limit": 100,
                "result_detail": "compact",
                "execution_mode": "results",
                "schema_version": version,
            })
        );

        assert_eq!(
            canonical(
                r#"(call-argument :formal-annotation-type "Refit.HeaderAttribute"
                      (call-bindings (call-shape (call))))"#,
            ),
            json!({
                "match": { "kind": "call" },
                "steps": [
                    { "op": "call_shape" },
                    { "op": "call_bindings" },
                    {
                        "op": "call_argument",
                        "formal_annotation_type": "Refit.HeaderAttribute",
                    },
                ],
                "limit": 100,
                "result_detail": "compact",
                "execution_mode": "results",
                "schema_version": version,
            })
        );

        let source = r#"(resolved-call :resolves-to "Widget.create" :proof exact
                          (call-bindings (call-shape (call :callee "create"))))"#;
        let query = CodeQuery::from_sexp(source).unwrap();
        let QueryStep::ResolvedCall(filter) = &query.plan.steps[2] else {
            panic!("expected resolved-call step")
        };
        let CallIdentity::Qualified { source_range, .. } = &filter.resolves_to else {
            panic!("quoted identity must remain a qualified locator")
        };
        let range = source_range
            .clone()
            .expect("RQL locator keeps its source range");
        assert_eq!(&source[range], "\"Widget.create\"");

        let mut resolved = query;
        let QueryStep::ResolvedCall(filter) = &mut resolved.plan.steps[2] else {
            panic!("expected resolved-call step")
        };
        let CallIdentity::Qualified {
            resolved: identity, ..
        } = &mut filter.resolves_to
        else {
            panic!("quoted identity must remain a qualified locator")
        };
        *identity = Some(crate::query::ResolvedCallIdentity {
            kind: crate::query::ResolvedCallIdentityKind::ActiveSemanticModel,
            identity: "model.callable.widget.create".to_owned(),
            callable_name: None,
        });
        let canonical = resolved.to_canonical_json();
        assert_eq!(
            canonical["steps"][2]["resolves_to"],
            json!({ "active_semantic_model": "model.callable.widget.create" })
        );
        let decoded = CodeQuery::from_json(&canonical).unwrap();
        assert_eq!(decoded.to_canonical_json(), canonical);
        let QueryStep::ResolvedCall(filter) = &decoded.plan.steps[2] else {
            panic!("expected resolved-call step")
        };
        let CallIdentity::Qualified {
            resolved: Some(identity),
            ..
        } = &filter.resolves_to
        else {
            panic!("canonical identity must retain its resolved domain")
        };
        assert_eq!(
            identity.kind,
            crate::query::ResolvedCallIdentityKind::ActiveSemanticModel
        );

        let union_source = r#"(union
          (resolved-call :resolves-to "Widget.create" :proof exact
            (call-bindings (call-shape (call :callee "create"))))
          (resolved-call :resolves-to "Other.create" :proof exact
            (call-bindings (call-shape (call :callee "create")))))"#;
        let union = CodeQuery::from_sexp(union_source).unwrap();
        let CodeQueryPlanSource::Set { branches, .. } = &union.plan.source else {
            panic!("expected a union plan")
        };
        for (branch, expected) in branches.iter().zip(["Widget.create", "Other.create"]) {
            let QueryStep::ResolvedCall(filter) = &branch.steps[2] else {
                panic!("expected resolved-call step")
            };
            let CallIdentity::Qualified {
                source_range: Some(range),
                ..
            } = &filter.resolves_to
            else {
                panic!("qualified union locator must retain its source range")
            };
            assert_eq!(&union_source[range.clone()], format!("\"{expected}\""));
        }
    }

    #[test]
    fn assignable_receiver_family_has_typed_canonical_json_and_source_range() {
        let source = r#"(resolved-call :resolves-to "Child.sink" :proof exact
          :receiver-type (assignable-to "Base")
          (call-bindings (call-shape (call :callee "sink"))))"#;
        let mut query = CodeQuery::from_sexp(source).unwrap();
        let QueryStep::ResolvedCall(filter) = &mut query.plan.steps[2] else {
            panic!("expected resolved-call step")
        };
        let Some(ResolvedCallReceiverType::AssignableTo {
            root,
            resolved_identities,
        }) = &mut filter.receiver_type
        else {
            panic!("expected assignable receiver family")
        };
        let CallIdentity::Qualified {
            source_range,
            resolved,
            ..
        } = root
        else {
            panic!("quoted family root must remain a qualified locator")
        };
        let range = source_range.clone().expect("family root source range");
        assert_eq!(&source[range], "\"Base\"");
        *resolved = Some(crate::query::ResolvedCallIdentity {
            kind: crate::query::ResolvedCallIdentityKind::WorkspaceDeclaration,
            identity: "decl:v1:base".to_owned(),
            callable_name: None,
        });
        *resolved_identities = vec!["decl:v1:base".to_owned(), "decl:v1:child".to_owned()];

        let canonical = query.to_canonical_json();
        assert_eq!(
            canonical["steps"][2]["receiver_type"],
            json!({
                "assignable_to": { "workspace_declaration": "decl:v1:base" },
                "resolved_identities": ["decl:v1:base", "decl:v1:child"],
            })
        );
        assert_eq!(
            CodeQuery::from_json(&canonical)
                .unwrap()
                .to_canonical_json(),
            canonical
        );
        assert_eq!(
            canonical,
            canonical_json(json!({
                "match": { "kind": "call", "callee": { "name": "sink" } },
                "steps": [
                    { "op": "call_shape" },
                    { "op": "call_bindings" },
                    {
                        "op": "resolved_call",
                        "resolves_to": { "qualified": "Child.sink" },
                        "call_proof": "exact",
                        "receiver_type": {
                            "assignable_to": { "workspace_declaration": "decl:v1:base" },
                            "resolved_identities": ["decl:v1:base", "decl:v1:child"],
                        },
                    },
                ],
            }))
        );

        let alias = source.replace("assignable-to", "assignable_to");
        let alias_canonical = CodeQuery::from_sexp(&alias).unwrap().to_canonical_json();
        assert_eq!(
            alias_canonical["steps"][2]["receiver_type"],
            json!({
                "assignable_to": { "qualified": "Base" },
                "resolved_identities": [],
            })
        );
    }

    #[test]
    fn call_binding_selectors_reject_incomplete_or_mistyped_contracts() {
        for invalid in [
            r#"(resolved-call :resolves-to member.statement.execute
                  (call-bindings (call-shape (call))))"#,
            r#"(resolved-call :resolves-to member.statement.execute :proof guessed
                  (call-bindings (call-shape (call))))"#,
            r#"(call-argument :formal-name "sql" :formal-index 0
                  (call-bindings (call-shape (call))))"#,
            r#"(call-argument :formal-index 0 (call-shape (call)))"#,
            r#"(call-argument :formal-annotation-type ""
                  (call-bindings (call-shape (call))))"#,
            r#"(call-argument :formal-name "user" :formal-annotation-type "Refit.HeaderAttribute"
                  (call-bindings (call-shape (call))))"#,
        ] {
            assert!(CodeQuery::from_sexp(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn configuration_facts_json_and_rql_have_one_canonical_meaning() {
        let json = json!({
            "configuration_facts": {
                "formats": ["props"],
                "node_kinds": ["member"],
                "roles": ["object_member"],
                "scalar_kinds": ["string"],
                "keys": ["host"],
                "routes": [[
                    {"kind": "key", "key": "server"},
                    {"kind": "index", "ordinal": 0}
                ]],
                "fact_ordinals": [1],
                "provenances": ["authored"],
                "completenesses": ["incomplete"]
            }
        });
        let sexp = r#"(configuration-facts
          :format props
          :node-kind member
          :role object-member
          :scalar-kind string
          :key "host"
          :route [[(key "server") (index 0)]]
          :fact-ordinal 1
          :provenance authored
          :completeness incomplete)"#;
        let from_json = CodeQuery::from_json(&json).expect("valid JSON query");
        let from_sexp = CodeQuery::from_sexp(sexp).expect("valid RQL query");
        assert_eq!(from_json.to_canonical_json(), from_sexp.to_canonical_json());
        assert_eq!(
            from_sexp.to_canonical_json()["configuration_facts"]["formats"],
            json!(["properties"])
        );
    }

    const BOUND_KEYS: &str = r#"(call-input :parameter-index 0
        (call-sites-to :proof proven (enclosing-decl (method (name "get")))))"#;

    #[test]
    fn cross_domain_operators_have_one_canonical_meaning_in_json_and_rql() {
        let code = CodeQuery::from_sexp(BOUND_KEYS)
            .expect("code input")
            .to_canonical_query_plan_json();
        let mut code = code.as_object().expect("plan object").clone();
        code.remove("schema_version");
        let configuration = json!({ "configuration_facts": { "formats": ["properties"] } });
        let correlate_json = json!({
            "correlate": {
                "relation": { "configuration_key": {
                    "documents": ["src/main/resources/b.properties", "a.properties", "a.properties"]
                } },
                "code": code,
                "configuration": configuration,
            }
        });
        let correlate_rql = format!(
            r#"(correlate
              :relation (configuration-key :documents ["src/main/resources/b.properties" "a.properties"])
              :code {BOUND_KEYS}
              :configuration (configuration-facts :format properties))"#
        );
        let from_json = CodeQuery::from_json(&correlate_json).expect("valid JSON correlate");
        assert_eq!(canonical(&correlate_rql), from_json.to_canonical_json());
        // Declared documents are canonical: sorted and deduplicated.
        assert_eq!(
            from_json.to_canonical_json()["correlate"]["relation"]["configuration_key"]["documents"],
            json!(["a.properties", "src/main/resources/b.properties"])
        );

        let require_rql = format!(
            "(require-both :code {BOUND_KEYS} :configuration (configuration-facts :format properties))"
        );
        let require_json =
            json!({ "require_both": { "code": code, "configuration": configuration } });
        assert_eq!(canonical(&require_rql), canonical_json(require_json));
    }

    #[test]
    fn dependency_configuration_has_one_canonical_json_and_rql_meaning() {
        let rql = r#"(correlate
            :relation (dependency-configuration :owner "npm:workspace:packages/a"
                :ecosystem npm :version-range "<2.0.0"
                :documents ["a/base.properties" "a/override.properties"]
                :overrides [["a/base.properties" "a/override.properties"]] :value "true")
            :code (dependency-evidence :ecosystem npm :kind locked)
            :configuration (configuration-facts :format properties :key "feature.enabled"))"#;
        let parsed = CodeQuery::from_sexp(rql).expect("dependency configuration relation");
        let canonical = parsed.to_canonical_json();
        let decoded = CodeQuery::from_json(&canonical).expect("canonical JSON relation");
        assert_eq!(canonical, decoded.to_canonical_json());
        assert_eq!(
            canonical["correlate"]["relation"]["dependency_configuration"]["overrides"],
            json!([["a/base.properties", "a/override.properties"]])
        );
        let wrong_kind = rql.replace(
            "(dependency-evidence :ecosystem npm :kind locked)",
            "(call)",
        );
        assert!(
            CodeQuery::from_sexp(&wrong_kind)
                .unwrap_err()
                .to_string()
                .contains("requires dependency_evidence")
        );
    }

    #[test]
    fn direct_ir_dependency_configuration_rejects_duplicate_documents() {
        let mut query = CodeQuery::from_sexp(
            r#"(correlate
            :relation (dependency-configuration :owner "npm:workspace:packages/a"
                :ecosystem npm :version-range "<2.0.0" :documents ["a.properties"] :value "true")
            :code (dependency-evidence :ecosystem npm :kind locked)
            :configuration (configuration-facts :format properties :key "feature.enabled"))"#,
        )
        .expect("valid relation");
        let CodeQueryPlanSource::Correlate(correlation) = &mut query.plan.source else {
            panic!("correlation source");
        };
        let super::super::ir::CrossDomainRelation::DependencyConfiguration(relation) =
            &mut correlation.relation
        else {
            panic!("dependency configuration relation");
        };
        relation.documents.push("a.properties".to_owned());
        let error = query
            .validate_steps()
            .expect_err("duplicate direct IR documents");
        assert_eq!(
            error.path,
            "correlate.relation.dependency_configuration.documents[1]"
        );
        assert!(error.message.contains("must be unique"));
    }

    #[test]
    fn cross_domain_operators_validate_their_typed_inputs() {
        let relation = r#"(configuration-key :documents ["app.properties"])"#;
        let configuration = "(configuration-facts :format properties)";
        for (source, expected) in [
            (
                format!("(correlate :code {BOUND_KEYS} :configuration {configuration})"),
                "requires a registered relation",
            ),
            (
                format!(
                    "(require-both :relation {relation} :code {BOUND_KEYS} :configuration {configuration})"
                ),
                "require_both never relates rows",
            ),
            (
                format!(
                    "(correlate :relation {relation} :code (call) :configuration {configuration})"
                ),
                "correlates expression_site rows",
            ),
            (
                format!(
                    "(correlate :relation {relation} :code {configuration} :configuration {configuration})"
                ),
                "must produce programming-code rows",
            ),
            (
                format!(
                    "(correlate :relation {relation} :code {BOUND_KEYS} :configuration {BOUND_KEYS})"
                ),
                "must produce configuration_fact rows",
            ),
            (
                format!(
                    "(correlate :relation {relation} :code (language python {BOUND_KEYS}) :configuration {configuration})"
                ),
                "domain intersection is disjoint",
            ),
            (
                format!(
                    "(correlate :relation {relation} :code {BOUND_KEYS} :configuration (configuration-facts :format yaml))"
                ),
                "domain intersection is disjoint",
            ),
            (
                format!(
                    r#"(correlate :relation (configuration-key :documents ["conf/*.properties"]) :code {BOUND_KEYS} :configuration {configuration})"#
                ),
                "exact `/`-separated workspace-relative path",
            ),
            (
                format!(
                    r#"(correlate :relation (configuration-key :documents ["../app.properties"]) :code {BOUND_KEYS} :configuration {configuration})"#
                ),
                "exact `/`-separated workspace-relative path",
            ),
            (
                format!(
                    r#"(correlate :relation (configuration-key :documents ["application.yml"]) :code {BOUND_KEYS} :configuration {configuration})"#
                ),
                "is not a [Properties] document",
            ),
            (
                format!(
                    "(correlate :relation (configuration-key :documents []) :code {BOUND_KEYS} :configuration {configuration})"
                ),
                "declares from 1 through",
            ),
            (
                format!("(union {BOUND_KEYS} {configuration})"),
                "heterogeneous union requires a domain discriminator",
            ),
            (
                format!(
                    "(except (correlate :relation {relation} :code {BOUND_KEYS} :configuration {configuration}) (correlate :relation {relation} :code {BOUND_KEYS} :configuration {configuration}))"
                ),
                "heterogeneous rows cannot be intersected",
            ),
            (
                relation.to_string(),
                "cross-domain relation, valid only as the :relation of correlate",
            ),
        ] {
            let error = CodeQuery::from_sexp(&source).expect_err(&source);
            assert!(error.contains(expected), "{source}: {error}");
        }
    }

    #[test]
    fn configuration_facts_rejects_a_programming_language_scope() {
        let json = json!({
            "languages": ["rust"],
            "configuration_facts": {}
        });
        let error = CodeQuery::from_json(&json).unwrap_err();
        assert_eq!(error.path, "languages");
        assert!(error.message.contains("configuration facts"));
    }
}

#[cfg(test)]
mod authoring_tests;
