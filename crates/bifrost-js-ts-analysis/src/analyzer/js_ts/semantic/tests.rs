use crate::analyzer::js_ts::semantic::control::boolean_literal_condition;

use crate::analyzer::js_ts::semantic::control::counted_for_starts_true;

use crate::analyzer::js_ts::semantic::control::lexical_write_may_fail;

use crate::analyzer::js_ts::semantic::syntax::body_contains_free_this;

use crate::analyzer::js_ts::semantic::syntax::callable_field_belongs_to_procedure;

use crate::analyzer::js_ts::semantic::syntax::class_definition_expressions;

use brokk_bifrost_core::analyzer::structural::adapter_helpers::first_named_child;

use brokk_bifrost_core::analyzer::tree_walk::named_children;

use crate::analyzer::js_ts::semantic::values::allocation_alias_use;

use crate::analyzer::js_ts::semantic::values::constant_array_index;

use crate::analyzer::js_ts::semantic::values::plain_member_base_use;

use crate::analyzer::js_ts::semantic::values::stable_member_key;

use crate::analyzer::js_ts::semantic::*;
use brokk_bifrost_analysis::analyzer::semantic::{SemanticGapImpact, SemanticGapSubject};

use brokk_bifrost_analysis::analyzer::semantic::floating_value_for_test as floating;

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSourceOrigin;

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::LanguageDialect;
use std::sync::Arc;

#[test]
#[brokk_bifrost_test_macros::hardwon("#19257: wrapped member calls lost their bound receiver")]
fn wrapped_member_calls_keep_bound_receiver() {
    for (lower, calls) in [
        (
            lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
            vec![
                ("obj.m()", true),
                ("(obj.m)()", true),
                ("obj[k]()", true),
                ("(0, obj.m)()", false),
                ("(obj?.m)()", true),
            ],
        ),
        (
            lower_typescript_source as fn(&str) -> Vec<ProcedureSemanticsParts>,
            vec![
                ("obj.m()", true),
                ("(obj.m)()", true),
                ("(obj.m as Fn)()", true),
                ("obj[k]()", true),
                ("(obj[k] as Fn)()", true),
                ("(0, obj.m)()", false),
                ("(obj.m as )()", false),
                ("(obj.m!)()", true),
                ("obj.m!()", true),
                ("(obj.m<Fn>)()", true),
            ],
        ),
    ] {
        for (call, bound) in calls {
            let source = format!("function g(obj, k) {{ {call}; }}");
            let parts = lower(&source);
            let part = parts
                .iter()
                .find(|part| !part.properties.is_synthetic && !part.call_sites.is_empty())
                .unwrap();
            let site = part.call_sites.last().unwrap();
            let callable = part
                .points
                .iter()
                .flat_map(|p| &p.events)
                .find_map(|event| match &event.effect {
                    SemanticEffect::CallableReference { result, callable }
                        if *result == site.callee =>
                    {
                        Some(callable)
                    }
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                callable.kind,
                if bound {
                    CallableReferenceKind::BoundMethod
                } else {
                    CallableReferenceKind::Function
                },
                "{call}"
            );
            assert_eq!(callable.bound_receiver, site.receiver, "{call}");
            if bound {
                let receiver = site.receiver.expect(call);
                assert_eq!(
                    mapped_text(part, &source, part.values[receiver.index()].source),
                    "obj",
                    "{call}"
                );
                assert!(part.points.iter().flat_map(|p| &p.events).any(|e| matches!(&e.effect, SemanticEffect::ValueFlow { target, .. } if *target == receiver)), "receiver not evaluated: {call}");
            } else {
                assert!(site.receiver.is_none(), "{call}");
            }
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#19257: leading comments prevented wrapped member callee evaluation"
)]
fn commented_wrapped_member_call_evaluates_receiver() {
    for (lower, calls) in [
        (
            lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
            vec!["(/* c */ getObj().m)()"],
        ),
        (
            lower_typescript_source as fn(&str) -> Vec<ProcedureSemanticsParts>,
            vec![
                "(/* c */ getObj().m)()",
                "(/* c */ getObj().m as Fn)()",
                "(<Fn>/* c */ getObj().m)()",
            ],
        ),
    ] {
        for call in calls {
            let source = format!("function g(getObj) {{ {call}; }}");
            let parts = lower(&source);
            let part = parts
                .iter()
                .find(|p| !p.properties.is_synthetic && !p.call_sites.is_empty())
                .unwrap();
            let inner = part
                .call_sites
                .iter()
                .find(|site| {
                    mapped_text(part, &source, part.values[site.callee.index()].source) == "getObj"
                })
                .expect("inner getObj() call site");
            let (outer, callable) = part
                .call_sites
                .iter()
                .find_map(|site| {
                    part.points
                        .iter()
                        .flat_map(|p| &p.events)
                        .find_map(|event| match &event.effect {
                            SemanticEffect::CallableReference { result, callable }
                                if *result == site.callee
                                    && callable.kind == CallableReferenceKind::BoundMethod =>
                            {
                                Some((site, callable))
                            }
                            _ => None,
                        })
                })
                .expect("bound outer call");
            let receiver = outer.receiver.expect("receiver");
            assert_eq!(callable.bound_receiver, Some(receiver), "{call}");
            assert_eq!(inner.result, Some(receiver), "{call}");
        }
    }
}

#[test]
fn wrapped_module_callee_matches_bare_call_accounting() {
    use brokk_bifrost_analysis::analyzer::semantic::lowering::scoped_call_control_accounting;

    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for prefix in [
            "function f(){return 1} ",
            "import {f} from './m'; ",
            "const {f} = require('child_process'); ",
        ] {
            for in_function in [false, true] {
                let inspect = |call: &str| {
                    let body = if in_function {
                        format!("function g() {{ {call}; }}")
                    } else {
                        format!("{call};")
                    };
                    let parts = lower(&format!("{prefix}{body}"));
                    let module = parts
                        .iter()
                        .find(|part| {
                            part.properties.is_synthetic != in_function
                                && !part.call_sites.is_empty()
                        })
                        .unwrap();
                    let site = module.call_sites.last().unwrap();
                    let refs = module
                        .points
                        .iter()
                        .flat_map(|p| &p.events)
                        .filter_map(|event| {
                            if let SemanticEffect::CallableReference { result, callable } =
                                &event.effect
                            {
                                (*result == site.callee)
                                    .then_some((callable.kind, callable.targets.clone()))
                            } else {
                                None
                            }
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(refs.len(), 1, "{prefix}{call}");
                    let gaps = module
                        .gaps
                        .iter()
                        .filter(|gap| gap.subject == SemanticGapSubject::Value(site.callee))
                        .map(|gap| (gap.capability, gap.kind, gap.discharge))
                        .collect::<Vec<_>>();
                    let accounting =
                        scoped_call_control_accounting(&module.call_sites, &module.gaps);
                    assert!(module.strict_temporary_census().is_empty());
                    (
                        refs,
                        gaps,
                        accounting.missing_unknown_pair,
                        accounting.obligations.len(),
                        accounting.unaccounted_gap_ids.len(),
                    )
                };
                assert_eq!(inspect("f()"), inspect("((f))()"), "{prefix}");
            }
        }
    }
}

#[test]
#[hardwon(
    "#19444: tagged wrappers must retain value gaps and comments must not occupy argument positions"
)]
fn tagged_and_commented_module_call_arguments() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for (source, tagged) in [
            ("function tag(){} (tag)`a${x}b`;", true),
            ("function tag(){} tag`a${x}b`;", true),
            ("function tag(){} (tag)(a /* c */, b);", false),
        ] {
            let parts = lower(source);
            let module = parts
                .iter()
                .find(|part| part.properties.is_synthetic)
                .unwrap();
            let call = module.call_sites.last().expect("production call lowered");
            let binding_gap = module
                .gaps
                .iter()
                .any(|gap| gap.detail.as_ref() == "module binding read has no modeled value" && matches!(gap.subject, SemanticGapSubject::Value(value) if matches!(mapped_text(module, source, module.values[value.index()].source), "tag" | "(tag)")));
            assert_eq!(
                binding_gap,
                tagged,
                "{source}: {:?}",
                module
                    .gaps
                    .iter()
                    .map(|g| (mapped_text(module, source, g.source), &g.detail))
                    .collect::<Vec<_>>()
            );
            if !tagged {
                assert_eq!(call.arguments.len(), 2, "{source}");
                let value = call.arguments[1].value;
                let mapping = module.values[value.index()].source;
                assert_eq!(mapped_text(module, source, mapping), "b");
            }
        }
    }
}

#[test]
fn wrapped_module_call_reads_keep_value_controls_open() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for (source, expected) in [
            ("function f(){return 1} (f)();", 0),
            ("function f(){return 1} ((f))();", 0),
            ("function f(){return 1} (f)?.();", 0),
            ("function f(){} const g = (f);", 1),
            ("function f(){} (0, f)();", 1),
            ("function f(){} f = () => 0; (f)();", 1),
            ("function f(){} eval('f=other'); (f)();", 2),
            ("class C{} new (C)();", 1),
            ("import {f} from './m'; (f)();", 0),
            ("const {f} = require('child_process'); (f)();", 1),
            ("const {f} = require('child_process'); const h = (f);", 1),
            ("let {f} = require('child_process'); f = other; (f)();", 2),
            (
                "const {f} = require('child_process'); eval('f=other'); (f)();",
                2,
            ),
            (
                "const {f} = require('child_process'); with (obj) { (f)(); }",
                2,
            ),
        ] {
            let parts = lower(source);
            let module = parts
                .iter()
                .find(|part| part.properties.is_synthetic)
                .unwrap();
            let gaps = module
                .gaps
                .iter()
                .filter(|gap| gap.detail.as_ref() == "module binding read has no modeled value")
                .count();
            assert_eq!(gaps, expected, "{source}: {:?}", module.gaps);
            if expected == 0 {
                assert!(
                    module.strict_temporary_census().is_empty(),
                    "{source}: {:?}",
                    module.strict_temporary_census()
                );
            }
        }
    }
}

#[test]
fn commonjs_function_module_read_controls() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for (source, expected) in [
            (
                "const {f} = require('child_process'); function g(){ (f)(); }",
                0,
            ),
            (
                "const {f} = require('child_process'); function g(){ const h = (f); }",
                1,
            ),
            (
                "let {f} = require('child_process'); f = other; function g(){ (f)(); }",
                1,
            ),
            (
                "const {f} = require('child_process'); eval('x'); function g(){ (f)(); }",
                1,
            ),
            (
                "const {f} = require('child_process'); function g(){ with (obj) { (f)(); } }",
                1,
            ),
        ] {
            let parts = lower(source);
            let function = parts
                .iter()
                .find(|part| !part.properties.is_synthetic)
                .unwrap();
            let gaps = function
                .gaps
                .iter()
                .filter(|gap| gap.detail.as_ref() == "module binding read has no modeled value")
                .count();
            assert_eq!(gaps, expected, "{source}: {:?}", function.gaps);
        }
    }
}

#[test]
fn commonjs_sequence_callee_stays_unknown() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let source = "const {f} = require('child_process'); (0, f)();";
        let parts = lower(source);
        let module = parts
            .iter()
            .find(|part| part.properties.is_synthetic)
            .unwrap();
        let call = module.call_sites.last().unwrap();
        let mapping = &module.source_mappings[module.values[call.callee.index()].source.index()];
        let span = brokk_bifrost_analysis::analyzer::test_support::source_mapping_span(mapping);
        assert_ne!(
            &source[span.start_byte() as usize..span.end_byte() as usize],
            "f"
        );
        for capability in [
            SemanticCapability::Calls,
            SemanticCapability::DynamicDispatch,
        ] {
            assert!(
                module
                    .gaps
                    .iter()
                    .any(|gap| gap.subject == SemanticGapSubject::CallSite(call.id)
                        && gap.capability == capability
                        && gap.kind == SemanticGapKind::Unknown),
                "{:?}",
                module.gaps
            );
        }
    }
}

#[test]
fn typescript_assertion_wrapped_module_call_reads() {
    for source in [
        "function f(){return 1} (f as () => number)();",
        "function f(){return 1} (f satisfies () => number)();",
        "function f(){return 1} (<() => number>f)();",
    ] {
        let parts = lower_typescript_source(source);
        let module = parts
            .iter()
            .find(|part| part.properties.is_synthetic)
            .unwrap();
        assert!(
            !module
                .gaps
                .iter()
                .any(|gap| gap.detail.as_ref() == "module binding read has no modeled value"),
            "{source}: {:?}",
            module.gaps
        );
        assert!(
            module.strict_temporary_census().is_empty(),
            "{source}: {:?}",
            module.strict_temporary_census()
        );
    }
}

#[test]
#[hardwon("#17370: parentless procedures silently omitted individual module binding reads")]
fn parentless_module_read_obligations_follow_each_use() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower("const a=source(); function g(v=a){sink(a); let x={a}; sink(a)}");
        let g = parts
            .iter()
            .find(|part| {
                part.locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("g")
            })
            .unwrap();
        let gaps = g
            .gaps
            .iter()
            .filter(|gap| gap.detail.as_ref() == "module binding read has no modeled value")
            .collect::<Vec<_>>();
        assert_eq!(gaps.len(), 4, "{gaps:#?}");
        assert!(
            gaps.iter()
                .all(|gap| matches!(gap.subject, SemanticGapSubject::Value(_))
                    && gap.capability == SemanticCapability::LocalFlow
                    && gap.kind == SemanticGapKind::Unsupported
                    && gap.discharge == SemanticGapDischarge::DataDependency)
        );
    }
}

#[test]
#[hardwon("#17370: escaped reads and read-modify-writes lost module value gaps")]
fn escaped_and_read_modify_write_values_keep_gaps() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for source in [
            r"const a=source(); function g(){sink(\u0061)}",
            "let a; function g(x){a=x; return a++}",
            "let a; function g(x){a=x; return a+=x}",
        ] {
            let parts = lower(source);
            let g = parts
                .iter()
                .find(|part| {
                    part.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some("g")
                })
                .unwrap();
            let gaps = g
                .gaps
                .iter()
                .filter(|gap| gap.detail.as_ref() == "module binding read has no modeled value")
                .collect::<Vec<_>>();
            assert_eq!(gaps.len(), 1, "{source}: {gaps:?}");
            if !source.contains("sink") {
                let SemanticGapSubject::Value(read) = gaps[0].subject else {
                    panic!("{gaps:?}")
                };
                assert!(
                    g.points
                        .iter()
                        .flat_map(|point| &point.events)
                        .any(|event| matches!(event.effect,
                    SemanticEffect::ValueFlow { source, .. } if source == read)),
                    "{source}: {:?}",
                    g.points
                );
                assert!(
                    g.gaps
                        .iter()
                        .any(|gap| gap.capability == SemanticCapability::StaticMemory)
                );
            }
        }
    }
}

#[test]
#[hardwon("#17370: escaped declarations made plain module references disappear")]
fn escaped_declarations_keep_unknown_module_references_open() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for (source, expected) in [
            (r"const \u0061=source(); function g(){sink(a)}", true),
            (r"let \u0061; function g(x){a=x}", true),
            (r"const \u0061=0; function g(x){return x}", false),
        ] {
            let parts = lower(source);
            let g = parts
                .iter()
                .find(|part| {
                    part.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some("g")
                })
                .unwrap();
            assert_eq!(
                g.gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::StaticMemory
                        && matches!(gap.subject, SemanticGapSubject::Procedure)
                        && gap.impacts.contains(SemanticGapImpact::HeapRead)
                        && gap.impacts.contains(SemanticGapImpact::HeapWrite)),
                expected,
                "{source}: {:?}",
                g.gaps
            );
        }
    }
}

#[test]
#[hardwon("#17370: module-scope direct eval kept parentless callable exemptions proven")]
fn module_scope_direct_eval_refuses_parentless_callable_exemptions() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for source in [
            "function f(){} eval('f=other'); function g(){f()}",
            "function f(){} with({}){f()} function g(){f()}",
        ] {
            let parts = lower(source);
            let g = parts
                .iter()
                .find(|part| {
                    part.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some("g")
                })
                .unwrap();
            let gaps = g
                .gaps
                .iter()
                .filter(|gap| gap.detail.as_ref() == "module binding read has no modeled value")
                .collect::<Vec<_>>();
            assert_eq!(gaps.len(), 1, "{source}: {gaps:#?}");
        }
    }
}

#[test]
#[hardwon("#17370: imported and callable module values need exemptions only at proven call uses")]
fn parentless_call_exemptions_are_per_use() {
    for (source, expected) in [
        ("function f(){} function g(){f()}", 0),
        ("class S{} function g(){new S()}", 0),
        ("class S{} S=Other; function g(){new S()}", 1),
        ("function f(){} function g(){sink(f)}", 1),
        ("function f(){} f = other; function g(){f()}", 1),
        (r"function f(){} \u0066 = other; function g(){f()}", 1),
        (
            "function f(){} function mutate(){eval('f=other')} function g(){f()}",
            1,
        ),
        (
            "import {exec} from 'child_process'; function g(){exec('x')}",
            0,
        ),
        ("import {f} from './missing'; function g(){f()}", 0),
        ("import f from './missing'; function g(){new f()}", 0),
        ("import {f} from './missing'; function g(){sink(f)}", 1),
        (
            "import {obj} from './m'; obj.run=r; function g(){obj.run()}",
            1,
        ),
        (
            "import fs from 'node:fs'; fs.readFile=r; function g(){fs.readFile()}",
            1,
        ),
        ("import fs from 'node:fs'; function g(){fs.readFile()}", 0),
        ("import obj from './m'; function g(){obj.run()}", 1),
        ("const obj=require('./m'); function g(){obj.run()}", 1),
        ("class S{static get(){}} function g(){S.get()}", 0),
        ("function F(){} function g(){F.m()}", 0),
        ("import {obj} from './m'; function g(){obj.run()}", 0),
        (
            "import {obj} from './m'; mutate(obj); function g(){obj.run()}",
            1,
        ),
        (
            "class S{static get(){}} S.get=other; function g(){S.get()}",
            1,
        ),
        (
            "class S{static get(){}} function mutate(){S.get=other} function g(){S.get()}",
            1,
        ),
        (
            "class S{static get(){}} S.get+=other; function g(){S.get()}",
            1,
        ),
        ("class S{static get(){}} S.get++; function g(){S.get()}", 1),
        (
            "class S{static get(){}} delete S.get; function g(){S.get()}",
            1,
        ),
        (
            "class S{static get(){}} mutate(S); function g(){S.get()}",
            1,
        ),
        (
            "class S{static get(){}} function shadow(S){S.get=other} function g(){S.get()}",
            0,
        ),
        ("class S{static count=0} function g(){sink(S.count)}", 1),
        ("class S{static get(){}} function g(k){S[k]()}", 1),
        ("class S{static get(){}} S=Other; function g(){S.get()}", 1),
        ("class S{static get(){}} function g(){sink(S)}", 1),
        (
            "class P{static get(){}} class S extends P{} function g(){S.get()}",
            0,
        ),
        (
            "class S{static get value(){return 1}} function g(){S.value()}",
            0,
        ),
        ("class S{} function g(){S.missing()}", 0),
        (
            "import * as cp from 'child_process'; function g(){cp.exec('x')}",
            0,
        ),
        (
            "const {exec}=require('child_process'); function g(){exec('x')}",
            0,
        ),
        (
            "const {exec}=require('child_process'); function g(){sink(exec)}",
            1,
        ),
        (
            "function require(x){} const {exec}=require('child_process'); function g(){exec('x')}",
            1,
        ),
        (
            "require = other; const {exec}=require('child_process'); function g(){exec('x')}",
            1,
        ),
        (
            "const cp=require('child_process'); function g(){cp.exec('x')}",
            0,
        ),
        (
            "const cp=require('child_process'); function g(){sink(cp)}",
            1,
        ),
        ("const cp=require(path); function g(){cp.exec('x')}", 1),
        (
            "let cp=require('child_process'); cp=other; function g(){cp.exec('x')}",
            1,
        ),
        (
            "const cp=require('child_process'); cp.exec=other; function g(){cp.exec('x')}",
            1,
        ),
    ] {
        let parts = lower_javascript_parts(source);
        let g = parts
            .iter()
            .find(|part| {
                part.locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("g")
            })
            .unwrap();
        let gaps = g
            .gaps
            .iter()
            .filter(|gap| gap.detail.as_ref() == "module binding read has no modeled value")
            .collect::<Vec<_>>();
        assert_eq!(gaps.len(), expected, "{source}: {gaps:#?}");
    }
}

#[test]
#[hardwon("#17370: file-scope class members and module writes omitted the module binding boundary")]
fn parentless_class_reads_and_module_writes_keep_gaps() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower("const a=source(); class C { field=a; static {sink(a)} }");
        let deferred = parts
            .iter()
            .filter(|part| {
                part.gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::DeferredExecution)
            })
            .collect::<Vec<_>>();
        assert_eq!(deferred.len(), 2);
        assert!(deferred.iter().all(|part| {
            part.gaps
                .iter()
                .any(|gap| gap.detail.as_ref() == "module binding read has no modeled value")
        }));
        for assignment in [
            "a=x",
            r"\u0061=x",
            r"\u0061+=x",
            r"\u0061++",
            r"([\u0061]=x)",
            r"for (\u0061 of x) {}",
            r"for (\u0061 in x) {}",
            "(a)=x",
            "[a]=x",
            "a+=x",
            "a++",
            "({a}=x)",
            "for (a of x) {}",
            "for (a in x) {}",
            "for (a=0; a<1; a++) {}",
        ] {
            let source = format!("let a; function set(x){{{assignment}}}");
            let parts = lower(&source);
            let set = parts
                .iter()
                .find(|part| {
                    part.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some("set")
                })
                .unwrap();
            assert!(
                set.gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::StaticMemory
                        && matches!(gap.subject, SemanticGapSubject::Procedure)
                        && gap.impacts.contains(SemanticGapImpact::HeapRead)
                        && gap.impacts.contains(SemanticGapImpact::HeapWrite)),
                "{source}: {:?}",
                set.gaps
            );
        }
    }
}

#[test]
#[hardwon("#17370: wrapped reassignment escaped the lexical index's call exemption proof")]
fn wrapped_reassignment_refuses_module_callable_exemption() {
    for source in [
        "function f(){} (f as any)=other; function g(){f()}",
        "function f(){} function mutate(){f! = other} function g(){f()}",
    ] {
        let parts = lower_typescript_source(source);
        let g = parts
            .iter()
            .find(|part| {
                part.locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("g")
            })
            .unwrap();
        assert!(
            g.gaps
                .iter()
                .any(|gap| gap.detail.as_ref() == "module binding read has no modeled value"),
            "{source}: {:?}",
            g.gaps
        );
    }
}

#[test]
#[hardwon("#17397: an unrelated wrapped write refused every module callable exemption")]
fn unrelated_wrapped_write_preserves_module_callable_exemption() {
    let source = "function f(){} let g; (g as any)=1; function caller(){f()}";
    let parts = lower_typescript_source(source);
    let caller = parts
        .iter()
        .find(|part| {
            part.locator
                .declaration()
                .segments()
                .last()
                .and_then(|segment| segment.name())
                == Some("caller")
        })
        .unwrap();
    assert!(
        !caller
            .gaps
            .iter()
            .any(|gap| gap.detail.as_ref() == "module binding read has no modeled value"),
        "{:?}",
        caller.gaps
    );
}

#[test]
#[hardwon("#17370: TypeScript expression wrappers hid writes to module bindings")]
fn wrapped_module_write_targets_keep_the_static_memory_gap() {
    for assignment in [
        "(a as any)=x",
        "a! = x",
        "(a satisfies any)=x",
        "(<any>a)=x",
        "([a!]=x)",
        "for ((a as any) of x) {}",
    ] {
        let source = format!("let a; function set(x){{{assignment}}}");
        let parts = lower_typescript_source(&source);
        let set = parts
            .iter()
            .find(|part| {
                part.locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("set")
            })
            .unwrap();
        assert!(
            set.gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::StaticMemory
                    && matches!(gap.subject, SemanticGapSubject::Procedure)
                    && gap.impacts.contains(SemanticGapImpact::HeapRead)
                    && gap.impacts.contains(SemanticGapImpact::HeapWrite)),
            "{source}: {:?}",
            set.gaps
        );
    }
}

#[test]
#[hardwon("#17370: a namespace import in object shorthand was exempted without its static load")]
fn namespace_shorthand_has_a_static_load() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower("import * as ns from './dep'; function g(){ return {ns}; }");
        let g = parts
            .iter()
            .find(|part| {
                part.locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("g")
            })
            .unwrap();
        assert!(
            g.points
                .iter()
                .flat_map(|point| &point.events)
                .any(|event| matches!(
                    event.effect,
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Static,
                        ..
                    }
                )),
            "{:?}",
            g.points
        );
        assert!(
            !g.gaps
                .iter()
                .any(|gap| gap.detail.as_ref() == "module binding read has no modeled value")
        );
    }
}

fn lower_javascript_source(source: &str) -> ProcedureSemanticsParts {
    lower_javascript_procedure(source, None)
}

fn lower_javascript_procedure(
    source: &str,
    procedure_name: Option<&str>,
) -> ProcedureSemanticsParts {
    lower_javascript_parts(source)
        .into_iter()
        .find(|procedure| {
            procedure.kind == ProcedureKind::Function
                && procedure_name.is_none_or(|name| {
                    procedure
                        .locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
        })
        .expect("function procedure must be lowered")
}

fn lower_prepared_source(
    lowerer: JsTsSemanticLowerer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    language: &str,
) -> Vec<ProcedureSemanticsParts> {
    let outcome = lowerer
        .lower(
            file,
            prepared,
            &SemanticBudget::default(),
            &CancellationToken::default(),
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
        )
        .unwrap_or_else(|error| panic!("{language} semantic lowering must succeed: {error:?}"));
    let SemanticOutcome::Complete { value, .. } = outcome else {
        panic!("{language} semantic lowering must complete");
    };
    value
}

fn lower_javascript_parts(source: &str) -> Vec<ProcedureSemanticsParts> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .expect("JavaScript grammar must load");
    let tree = parser
        .parse(source, None)
        .expect("JavaScript source must parse");
    let prepared = PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(Arc::from(source)),
        tree,
        brokk_bifrost_core::text_utils::compute_line_starts(source),
        LanguageDialect::Standard(Language::JavaScript),
        PreparedSourceOrigin::Disk,
    );
    let file = ProjectFile::new(std::env::temp_dir(), "semantic-expression-propagation.js");
    lower_prepared_source(
        JsTsSemanticLowerer::javascript(),
        &file,
        &prepared,
        "JavaScript",
    )
}

#[test]
fn dynamic_scope_observation_marks_lexical_owners_open() {
    let source = r#"
function outer() {
    let value = 1;
    function inner() { eval("value"); }
    value = 2;
}
function scoped(object) {
    let value = 1;
    with (object) { value = 2; }
    value = 3;
}
function wrapped() {
    let value = 1;
    (eval)("value");
    value = 2;
}
"#;
    let parts = lower_javascript_parts(source);
    for name in ["outer", "inner", "scoped", "wrapped"] {
        let procedure = parts
            .iter()
            .find(|procedure| {
                procedure
                    .locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some(name)
            })
            .expect("named procedure exists");
        assert!(
            procedure.gaps.iter().any(|gap| {
                gap.capability == SemanticCapability::LocalFlow
                    && gap.kind == SemanticGapKind::Unsupported
            }),
            "{name}: {:?}",
            procedure.gaps
        );
    }
}

#[test]
#[hardwon(
    "#19134: a call under with or after a direct eval proved the outer binding as its target"
)]
fn dynamic_scope_on_call_chain_withholds_lexical_target() {
    let source = r#"
const withTarget = function (x) { sink(x); };
function withCall(input) {
    with ({ withTarget: function () {} }) {
        withTarget(input);
    }
}
function withScope(input) {
    with ({}) {
        var withClosure = () => withTarget(input);
    }
}
const evalTarget = function (x) { sink(x); };
function evalCall(input) {
    eval("var evalTarget = function () {};");
    evalTarget(input);
}
function evalScope(input) {
    eval("");
    const evalClosure = () => evalTarget(input);
}
function evalInOwner(input) {
    const ownedTarget = function (x) { sink(x); };
    eval("");
    ownedTarget(input);
}
function declared(x) { sink(x); }
function withDeclared(input) {
    with ({}) {
        declared(input);
    }
}
function plainDeclared(input) { declared(input); }
function mutableOwner() { function f() {} eval("f = evil"); f(); }
let mutableTop = () => 1;
const constantTop = () => 1;
function mutateTop() { eval("mutableTop = () => 2"); }
mutableTop();
constantTop();
"#;
    let parts = lower_javascript_parts(source);
    let named = |name: &str| {
        parts
            .iter()
            .find(|procedure| {
                procedure
                    .locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some(name)
            })
            .unwrap_or_else(|| panic!("missing {name} procedure"))
    };
    let calls_local = |caller: &str, target: &str| {
        let target = named(target).id;
        named(caller).call_sites.iter().any(|call| {
            call.declared_targets == CallableTargetResolution::Proven(CallableTarget::Local(target))
        })
    };
    // The withheld target must also stay open to workspace dispatch, which
    // can close an `Unknown` call-site gap by a lexical definition lookup.
    let unsupported_dispatch = |caller: &str| {
        named(caller).gaps.iter().any(|gap| {
            matches!(gap.subject, SemanticGapSubject::CallSite(_))
                && gap.capability == SemanticCapability::DynamicDispatch
                && gap.kind == SemanticGapKind::Unsupported
        })
    };
    for (caller, target) in [
        ("withCall", "withTarget"),
        ("withClosure", "withTarget"),
        ("evalCall", "evalTarget"),
        ("evalClosure", "evalTarget"),
    ] {
        assert!(
            !calls_local(caller, target),
            "{caller}: {:?}",
            named(caller).call_sites
        );
        assert!(
            unsupported_dispatch(caller),
            "{caller}: {:?}",
            named(caller).gaps
        );
    }
    assert!(
        unsupported_dispatch("withDeclared"),
        "{:?}",
        named("withDeclared").gaps
    );
    for caller in ["plainDeclared", "mutableOwner"] {
        assert!(
            unsupported_dispatch(caller),
            "{caller}: {:?}",
            named(caller).gaps
        );
    }
    let escaped_source = r#"
const t = () => 1;
function escapedEval() { \u0065val("var t = () => 2"); t(); }
"#;
    let escaped_parts = lower_javascript_parts(escaped_source);
    let escaped_caller = escaped_parts
        .iter()
        .find(|p| {
            p.locator
                .declaration()
                .segments()
                .last()
                .and_then(|s| s.name())
                == Some("escapedEval")
        })
        .unwrap();
    let target = escaped_parts
        .iter()
        .find(|p| {
            p.locator
                .declaration()
                .segments()
                .last()
                .and_then(|s| s.name())
                == Some("t")
        })
        .unwrap();
    assert!(
        !escaped_caller.call_sites.iter().any(|c| c.declared_targets
            == CallableTargetResolution::Proven(CallableTarget::Local(target.id))),
        "{:?}",
        escaped_caller.call_sites
    );
    let escaped_call = escaped_caller
        .call_sites
        .iter()
        .find(|c| mapped_text(escaped_caller, escaped_source, c.source) == "t()")
        .unwrap();
    assert!(
        escaped_caller.gaps.iter().any(|g| g.subject
            == SemanticGapSubject::CallSite(escaped_call.id)
            && g.capability == SemanticCapability::DynamicDispatch
            && g.kind == SemanticGapKind::Unsupported),
        "{:?}",
        escaped_caller.gaps
    );
    assert!(calls_local("evalInOwner", "ownedTarget"));
    let program = parts
        .iter()
        .find(|p| {
            p.lexical_parent.is_none()
                && p.call_sites.iter().any(|c| {
                    c.declared_targets
                        == CallableTargetResolution::Proven(CallableTarget::Local(
                            named("constantTop").id,
                        ))
                })
        })
        .expect("program keeps top-level const target");
    assert!(!program.call_sites.iter().any(|c| c.declared_targets
        == CallableTargetResolution::Proven(CallableTarget::Local(named("mutableTop").id))));
    assert!(
        program
            .gaps
            .iter()
            .any(|gap| matches!(gap.subject, SemanticGapSubject::CallSite(_))
                && gap.capability == SemanticCapability::DynamicDispatch
                && gap.kind == SemanticGapKind::Unsupported)
    );
}

#[test]
#[hardwon("#19134: with only intercepts names read in its body outside inner bindings")]
fn with_scope_respects_object_operand_and_inner_bindings() {
    let parts = lower_javascript_parts(
        r#"
function declared() {}
function unrelated() { with ({}) {} }
function outside() { declared(); }
const makeObject = () => ({});
function objectOperand() { with (makeObject()) {} }
function innerBinding(obj) { with (obj) { const inner = () => 1; inner(); } }
function outerBinding(obj) { with (obj) { declared(); } }
"#,
    );
    let named = |name: &str| {
        parts
            .iter()
            .find(|p| {
                p.locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some(name)
            })
            .unwrap_or_else(|| panic!("missing {name}"))
    };
    for (caller, target) in [("objectOperand", "makeObject"), ("innerBinding", "inner")] {
        assert!(
            named(caller).call_sites.iter().any(|c| c.declared_targets
                == CallableTargetResolution::Proven(CallableTarget::Local(named(target).id))),
            "{caller}: {:?}",
            named(caller).call_sites
        );
    }
    let gaps = |caller: &str, kind| {
        named(caller).gaps.iter().any(|g| {
            matches!(g.subject, SemanticGapSubject::CallSite(_))
                && g.capability == SemanticCapability::DynamicDispatch
                && g.kind == kind
        })
    };
    assert!(gaps("outside", SemanticGapKind::Unknown));
    assert!(!gaps("outside", SemanticGapKind::Unsupported));
    assert!(gaps("outerBinding", SemanticGapKind::Unsupported));
}

#[test]
#[hardwon("#19134: optional eval?.() was treated as harmless though it can rebind a global var")]
fn indirect_eval_keeps_const_target_but_optional_eval_fails_closed() {
    // A comma-form indirect eval runs in the global environment, where it
    // can neither shadow nor rebind a const, so lexical resolution stays.
    // `eval?.()` is indirect too, but it can rebind the global `var`, so it
    // stays in the fail-closed set like a possible direct eval.
    let control = r#"
const target = () => 1;
function declared() {}
function caller() { (0, eval)(""); target(); declared(); }
"#;
    let optional = r#"
var target = () => 1;
function declared() {}
function caller() { eval?.("target = () => 2"); target(); declared(); }
"#;
    for (source, dynamic) in [(control, false), (optional, true)] {
        let parts = lower_javascript_parts(source);
        let named = |name: &str| {
            parts
                .iter()
                .find(|p| {
                    p.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some(name)
                })
                .unwrap()
        };
        let caller = named("caller");
        assert_eq!(
            caller.call_sites.iter().any(|c| c.declared_targets
                == CallableTargetResolution::Proven(CallableTarget::Local(named("target").id))),
            !dynamic,
            "{source}: {:?}",
            caller.call_sites
        );
        let declared_call = caller
            .call_sites
            .iter()
            .find(|c| mapped_text(caller, source, c.source) == "declared()")
            .unwrap();
        let expected = if dynamic {
            SemanticGapKind::Unsupported
        } else {
            SemanticGapKind::Unknown
        };
        assert!(
            caller.gaps.iter().any(
                |g| g.subject == SemanticGapSubject::CallSite(declared_call.id)
                    && g.capability == SemanticCapability::DynamicDispatch
                    && g.kind == expected
            ),
            "{source}: {:?}",
            caller.gaps
        );
    }
}

#[test]
#[hardwon("#17281: comment extras in parentheses hid the per-iteration identifier write")]
fn commented_parenthesized_loop_target_writes_local() {
    let procedure =
        lower_javascript_source("function f() { var x = 0; for ((/* c */ x) of [1]) {} }");
    let target = procedure
        .gaps
        .iter()
        .find_map(|gap| match gap.subject {
            SemanticGapSubject::Value(target)
                if gap.discharge == SemanticGapDischarge::DataDependency
                    && gap.detail.as_ref() == "binder value is not yet lowered" =>
            {
                Some(target)
            }
            _ => None,
        })
        .expect("iteration value has a data dependency gap");
    assert!(procedure.points.iter().flat_map(|point| &point.events).any(|event| {
        matches!(event.effect, SemanticEffect::Assignment { target: written, value }
            if written == target && matches!(procedure.values[value.index()].kind, SemanticValueKind::Temporary))
    }));
}

#[test]
fn for_initializer_let_is_established_before_body_and_increment_writes() {
    let procedure = lower_javascript_source(
        "function f() { for (let iteration = 0; iteration < 3; iteration = iteration + 1) { iteration = 1; } }",
    );
    assert!(
        !procedure
            .gaps
            .iter()
            .any(|gap| gap.capability == SemanticCapability::LocalFlow),
        "{:?}",
        procedure.gaps
    );
}

use brokk_bifrost_test_macros::hardwon;
#[test]
#[hardwon(
    "#2640: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; regression for local callback target publication and capture flow"
)]
fn local_const_callback_publishes_target_and_capture_ports() {
    let source = r#"
        function capture(source) {
            const captured = source;
            const callback = () => sink(captured);
            callback();
        }
    "#;
    let parts = lower_javascript_parts(source);
    let callback = parts
        .iter()
        .find(|procedure| procedure.kind == ProcedureKind::Lambda)
        .expect("callback procedure");
    let parent = parts
        .iter()
        .find(|procedure| {
            procedure
                .locator
                .declaration()
                .segments()
                .last()
                .and_then(|segment| segment.name())
                == Some("capture")
        })
        .expect("capture procedure");

    assert!(
        parent.call_sites.iter().any(|call| {
            call.declared_targets
                == CallableTargetResolution::Proven(CallableTarget::Local(callback.id))
        }),
        "call sites={:#?}",
        parent.call_sites
    );
    assert!(
        parent
            .captures
            .iter()
            .any(|capture| capture.target == callback.id),
        "captures={:#?}",
        parent.captures
    );
    assert!(callback.memory_locations.iter().any(|location| {
        matches!(
            location.kind,
            MemoryLocationKind::Capture { lexical_parent, .. } if lexical_parent == parent.id
        )
    }));
    let captured_source = parent
        .captures
        .iter()
        .find_map(|capture| (capture.target == callback.id).then_some(capture.captured))
        .and_then(|captured| match captured {
            CaptureSource::Value(value) => Some(value),
            CaptureSource::Location(_) => None,
        })
        .expect("value capture source");
    let tree = parse_javascript_source(source);
    let source_call = nodes_of_kind(tree.root_node(), "call_expression")
        .into_iter()
        .find(|call| source.get(call.byte_range()) == Some("sink(captured)"))
        .expect("sink call");
    let captured_read = source_call
        .child_by_field_name("arguments")
        .and_then(|arguments| arguments.named_child(0))
        .expect("captured sink argument");
    let captured_input = callback
        .points
        .iter()
        .flat_map(|point| &point.events)
        .find_map(|event| match event.effect {
            SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Capture,
                result,
                ..
            } => Some(result),
            _ => None,
        })
        .expect("capture input load");
    assert!(value_flow_reaches(
        &all_value_flows(callback),
        captured_input,
        value_for_node(callback, captured_read)
    ));
    assert!(
        parent
            .values
            .iter()
            .any(|value| value.id == captured_source)
    );
}

#[test]
#[hardwon(
    "#2640: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; keeps unsupported captures from fabricating a precise invocation target"
)]
fn callback_with_reassigned_parameter_capture_keeps_invocation_unknown() {
    let source = r#"
        function capture(input) {
            input = input + "";
            const callback = () => sink(input);
            callback();
        }
    "#;
    let parts = lower_javascript_parts(source);
    let parent = parts
        .iter()
        .find(|procedure| {
            procedure
                .locator
                .declaration()
                .segments()
                .last()
                .and_then(|segment| segment.name())
                == Some("capture")
        })
        .expect("capture procedure");
    let callback = parts
        .iter()
        .find(|procedure| procedure.kind == ProcedureKind::Lambda)
        .expect("callback procedure");

    assert_eq!(
        parent.call_sites.len(),
        1,
        "call sites={:#?}",
        parent.call_sites
    );
    assert_eq!(
        parent.call_sites[0].declared_targets,
        CallableTargetResolution::Unknown
    );
    assert!(
        !parent
            .gaps
            .iter()
            .any(|gap| gap.capability == SemanticCapability::Captures)
    );
    assert!(callback.gaps.iter().any(|gap| {
        gap.capability == SemanticCapability::Captures && gap.kind == SemanticGapKind::Unsupported
    }));
}

fn assert_omitted_input_flows_to(procedure: &ProcedureSemanticsParts, target: ValueId) {
    assert!(procedure.gaps.iter().any(|gap| {
        let SemanticGapSubject::Value(input) = gap.subject else { return false; };
        gap.capability == SemanticCapability::Captures
            && gap.kind == SemanticGapKind::Unsupported
            && procedure.values[input.index()].kind == SemanticValueKind::Local
            && procedure.points.iter().flat_map(|point| &point.events).any(|event| matches!(event.effect,
                SemanticEffect::ValueFlow { kind: ValueFlowKind::Local, source, target: to } if source == input && to == target))
    }), "{procedure:#?}");
}

#[test]
#[hardwon(
    "#3148: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; pins callable value identity when an omitted capture is used as a callee"
)]
fn reassigned_parameter_capture_in_call_position_remains_callable() {
    let source = r#"
        function outer(callback) {
            callback = callback || fallback;
            const write = () => {
                callback();
            };
            write();
        }
    "#;
    let parts = lower_javascript_parts(source);
    let callback = parts
        .iter()
        .find(|procedure| procedure.kind == ProcedureKind::Lambda)
        .expect("callback procedure");

    assert_eq!(
        callback.call_sites.len(),
        1,
        "call sites={:#?}",
        callback.call_sites
    );
    let callee = callback.call_sites[0].callee;
    assert_eq!(
        callback.values[callee.index()].kind,
        SemanticValueKind::Callable,
        "captured call must retain a callable callee row"
    );
    assert_omitted_input_flows_to(callback, callee);
}

#[test]
#[hardwon(
    "#3148: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; pins callable value identity when an omitted capture is used as a constructor"
)]
fn reassigned_parameter_capture_in_constructor_position_remains_callable() {
    let source = r#"
        function outer(callback) {
            callback = callback || Fallback;
            const make = () => {
                new callback();
            };
            make();
        }
    "#;
    let parts = lower_javascript_parts(source);
    let callback = parts
        .iter()
        .find(|procedure| procedure.kind == ProcedureKind::Lambda)
        .expect("callback procedure");

    assert_eq!(
        callback.call_sites.len(),
        1,
        "call sites={:#?}",
        callback.call_sites
    );
    let callee = callback.call_sites[0].callee;
    assert_eq!(
        callback.values[callee.index()].kind,
        SemanticValueKind::Callable
    );
    assert_omitted_input_flows_to(callback, callee);
}

#[test]
#[hardwon(
    "#3148: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; keeps a locally passed callback value after unsupported capture lowering"
)]
fn reassigned_parameter_capture_as_call_argument_remains_local() {
    let source = r#"
        function outer(callback) {
            callback = callback || fallback;
            const use = () => {
                sink(callback);
            };
            use();
        }
    "#;
    let parts = lower_javascript_parts(source);
    let callback = parts
        .iter()
        .find(|procedure| procedure.kind == ProcedureKind::Lambda)
        .expect("callback procedure");

    assert_eq!(
        callback.call_sites.len(),
        1,
        "call sites={:#?}",
        callback.call_sites
    );
    let argument = callback.call_sites[0].arguments[0].value;
    assert_omitted_input_flows_to(callback, argument);
}

#[test]
#[hardwon(
    "#2640: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; prevents sibling nested callbacks from sharing the wrong capture target"
)]
fn sibling_callback_chain_keeps_each_capture_target_distinct() {
    let source = r#"
        function capture(input) {
            const tainted = input;
            const inner = () => sink(tainted);
            const outer = () => inner();
            outer();
        }
    "#;
    let parts = lower_javascript_parts(source);
    let named = |name: &str| {
        parts
            .iter()
            .find(|procedure| {
                procedure
                    .locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some(name)
            })
            .unwrap_or_else(|| panic!("missing {name} procedure"))
    };
    let parent = named("capture");
    let inner = named("inner");
    let outer = named("outer");

    assert!(
        parent
            .captures
            .iter()
            .any(|capture| capture.target == inner.id)
    );
    assert!(
        parent
            .captures
            .iter()
            .any(|capture| capture.target == outer.id)
    );
    assert!(outer.call_sites.iter().any(|call| {
        call.declared_targets == CallableTargetResolution::Proven(CallableTarget::Local(inner.id))
    }));
    for child in [inner, outer] {
        let child_slots = child
            .memory_locations
            .iter()
            .filter(|location| matches!(location.kind, MemoryLocationKind::Capture { .. }))
            .count();
        assert_eq!(child_slots, 1, "{:?} capture slots", child.locator);
    }
}

fn prepare_typescript_source(source: &str) -> PreparedSyntaxTree {
    let tree = brokk_bifrost_js_ts::test_support::parse_typescript(source);
    PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(Arc::from(source)),
        tree,
        brokk_bifrost_core::text_utils::compute_line_starts(source),
        LanguageDialect::Standard(Language::TypeScript),
        PreparedSourceOrigin::Disk,
    )
}

fn lower_typescript_source(source: &str) -> Vec<ProcedureSemanticsParts> {
    let prepared = prepare_typescript_source(source);
    let file = ProjectFile::new(std::env::temp_dir(), "semantic-parameter-identity.ts");
    lower_prepared_source(
        JsTsSemanticLowerer::typescript(),
        &file,
        &prepared,
        "TypeScript",
    )
}

macro_rules! escaped_parameter_flow_test {
    ($name:ident, $source:expr) => {
        #[test]
        #[hardwon("#19412: escaped lexical spelling loses parameter flow")]
        fn $name() {
            for lower in [lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>, lower_typescript_source] {
                let parts = lower($source);
                let f = parts.iter().find(|p| p.locator.declaration().last_segment_name() == Some("f")).expect("f lowered");
                let parameter = f.values.iter().find(|v| matches!(v.kind, SemanticValueKind::Parameter { .. })).expect("parameter").id;
                assert!(f.points.iter().flat_map(|p| &p.events).any(|e| matches!(e.effect, SemanticEffect::ValueFlow { source, kind: ValueFlowKind::Parameter, .. } if source == parameter)), "missing parameter flow: {}", $source);
            }
        }
    };
}
escaped_parameter_flow_test!(
    issue_19412_escaped_read,
    r"function f(x) { return \u0078; }"
);
escaped_parameter_flow_test!(
    issue_19412_escaped_undefined_read,
    r"function f(undefined) { return \u0075ndefined; }"
);
escaped_parameter_flow_test!(
    issue_19412_escaped_declaration,
    r"function f(\u0078) { return x; }"
);
escaped_parameter_flow_test!(
    issue_19412_escaped_undefined_declaration,
    r"function f(\u0075ndefined) { return undefined; }"
);
escaped_parameter_flow_test!(
    issue_19412_dollar_identifier,
    r"function f(\u0024) { return $; }"
);
escaped_parameter_flow_test!(
    issue_19412_underscore_identifier,
    r"function f(\u005f) { return _; }"
);
escaped_parameter_flow_test!(
    issue_19412_joiner_identifier,
    r"function f(a\u200c) { return a\u{200c}; }"
);
escaped_parameter_flow_test!(
    issue_19412_joiner2_identifier,
    r"function f(a\u200d) { return a\u{200d}; }"
);
escaped_parameter_flow_test!(
    issue_19412_both_escaped,
    r"function f(\u{78}) { return \u0078; }"
);

#[test]
#[hardwon("#19412: escaped assignment target missed its local binding")]
fn issue_19412_local_write() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower(r"function f() { let x = src(); \u0078 = clean(); return x; }");
        let f = parts
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
            .expect("f lowered");
        let writes = f.points.iter().flat_map(|p| &p.events).filter(|e| matches!(e.effect, SemanticEffect::Assignment { target, .. } if matches!(f.values[target.index()].kind, SemanticValueKind::Local))).count();
        assert_eq!(writes, 2, "both writes target the local");
    }
}

#[test]
#[hardwon("#19412: undecodable lexical spelling lacks a specific flow gap")]
fn issue_19412_invalid_escape() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for source in [
            r"function f(\u{110000}) { return x; }",
            r"function f(x) { return \u{110000}; }",
        ] {
            let parts = lower(source);
            let f = parts
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
                .expect("f lowered");
            assert!(
                !f.points.is_empty() && f.gaps.iter().any(|gap| gap.detail.contains("undecodable")),
                "{source}: missing undecodable binding gap: {:?}",
                f.gaps
            );
        }
    }
}

#[test]
#[hardwon("#19412: escaped global undefined was not lowered as a constant")]
fn issue_19412_escaped_global_undefined() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for source in [
            r"function f() { return undefined; }",
            r"function f() { return \u0075ndefined; }",
        ] {
            let parts = lower(source);
            let f = parts
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
                .expect("f lowered");
            assert!(
                f.values
                    .iter()
                    .any(|v| matches!(v.kind, SemanticValueKind::Constant)),
                "{source}: global undefined must be constant"
            );
            assert!(!f.points.is_empty(), "production path ran");
            assert!(f.gaps.is_empty(), "{source}: unexpected gaps: {:?}", f.gaps);
        }
    }
}

#[test]
#[hardwon("#19412: undecodable captured binding must remain incomplete")]
fn issue_19412_undecodable_capture() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower(r"function f() { const \u{110000} = 1; return () => \u{110000}; }");
        let closure = parts
            .iter()
            .find(|p| p.lexical_parent.is_some())
            .expect("closure lowered");
        assert!(
            !closure.points.is_empty() && closure.captures.is_empty(),
            "no rejected binding may become a capture"
        );
        assert!(
            closure
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::LocalFlow
                    && gap.kind == SemanticGapKind::Unknown),
            "missing unknown-flow gap: {:?}",
            closure.gaps
        );
    }
}

#[test]
fn issue_19412_decoded_invalid_capture_consistent() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower(r"function f() { const \u002d = 1; return () => \u002d; }");
        let closure = parts
            .iter()
            .find(|p| p.lexical_parent.is_some())
            .expect("closure lowered");
        // #19494: the rejected declaration cannot become a capture.
        assert!(!closure.points.is_empty() && closure.captures.is_empty());
        // #19494: the rejected read stays explicitly incomplete.
        assert!(
            closure
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::LocalFlow
                    && gap.kind == SemanticGapKind::Unknown),
            "{:?}",
            closure.gaps
        );
    }
}

#[test]
fn issue_19412_contextual_and_unicode_parameter_flow() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for source in [
            r"function f(\u0061wait) { return \u0061wait; }",
            r"function f(\u0073tatic) { return static; }",
        ] {
            let parts = lower(source);
            let f = parts
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
                .expect("f lowered");
            // #19494: source type is unknown, so contextual names fail closed.
            assert!(
                !f.points.is_empty() && !f.gaps.is_empty(),
                "{source}: {:?}",
                f.gaps
            );
        }
        let source = "function f(\\u037a) { return \u{37a}; }";
        let parts = lower(source);
        let f = parts
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
            .expect("f lowered");
        let parameter = f
            .values
            .iter()
            .find(|v| matches!(v.kind, SemanticValueKind::Parameter { .. }))
            .expect("parameter")
            .id;
        // #19494: Unicode ID_Start includes U+037A even though XID_Start does not.
        assert!(f.points.iter().flat_map(|p| &p.events).any(|e| matches!(e.effect, SemanticEffect::ValueFlow { source, kind: ValueFlowKind::Parameter, .. } if source == parameter)));
    }
}

#[test]
fn issue_19412_keyword_shaped_identifiers_lower() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for source in [
            r"function f(\u0074his) { return \u0074his; }",
            r"function f(\u0073uper) { return \u0073uper; }",
        ] {
            let parts = lower(source);
            let f = parts
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
                .expect("f lowered");
            // #19494: escaped always-reserved words cannot form bindings.
            assert!(
                !f.points.is_empty() && !f.gaps.is_empty(),
                "{source}: {:?}",
                f.gaps
            );
        }
        for source in [
            "function f(eval) { return eval; }",
            "function f(arguments) { return arguments; }",
        ] {
            let parts = lower(source);
            let f = parts
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
                .expect("f lowered");
            let parameter = f
                .values
                .iter()
                .find(|v| matches!(v.kind, SemanticValueKind::Parameter { .. }))
                .expect("parameter")
                .id;
            assert!(f.points.iter().flat_map(|p| &p.events).any(|e| matches!(e.effect, SemanticEffect::ValueFlow { source, kind: ValueFlowKind::Parameter, .. } if source == parameter)), "{source}");
        }
    }
}

#[test]
#[hardwon("#19309: escaped lexical binders made shadowed undefined a global constant")]
fn escaped_undefined_bindings_do_not_lower_as_global() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for (source, global) in [
            (r"function f(\u0075ndefined) { return undefined; }", false),
            (
                r"function f() { const \u{75}ndefined = 1; return undefined; }",
                false,
            ),
            (r"function f(undefined) { return \u0075ndefined; }", false),
            (r"function f(\u{110000}) { return undefined; }", false),
            (r"function f() { return undefined; }", true),
        ] {
            let parts = lower(source);
            let f = parts
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
                .expect(source);
            let found = f
                .values
                .iter()
                .any(|value| matches!(&value.kind, SemanticValueKind::Constant));
            assert_eq!(found, global, "{source}");
        }
    }
}

#[test]
fn uninitialized_js_ts_declarations_establish_undefined_at_the_right_time() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower(
            "function hoisted() { return x; var x; }\n\
             function lexical() { let x; return x; }\n\
             function redeclared() { var x = 1; var x; return x; }\n\
             function shadowed() { var x; { let x; } return x; }\n\
             function outer() { var own; function inner() { var hidden; } }",
        );
        let named = |name: &str| {
            parts
                .iter()
                .find(|part| {
                    part.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .unwrap_or_else(|| panic!("missing {name} procedure"))
        };
        let assignments = |part: &ProcedureSemanticsParts| {
            part.points
                .iter()
                .flat_map(|point| {
                    point.events.iter().filter_map(move |event| {
                        if let SemanticEffect::Assignment { target, value } = &event.effect {
                            Some((point.id, *target, *value))
                        } else {
                            None
                        }
                    })
                })
                .filter(|(_, target, _)| {
                    matches!(&part.values[target.index()].kind, SemanticValueKind::Local)
                })
                .collect::<Vec<_>>()
        };
        let entry = |part: &ProcedureSemanticsParts| {
            part.points
                .iter()
                .find(|point| {
                    point
                        .events
                        .iter()
                        .any(|event| matches!(&event.effect, SemanticEffect::Entry))
                })
                .expect("procedure entry")
                .id
        };
        let reaches = |part: &ProcedureSemanticsParts, target: ProgramPointId| {
            let mut pending = vec![entry(part)];
            let mut visited = HashSet::default();
            while let Some(point) = pending.pop() {
                if point == target {
                    return true;
                }
                if visited.insert(point) {
                    pending.extend(
                        part.control_edges
                            .iter()
                            .filter(|edge| edge.source_point == point)
                            .map(|edge| edge.target_point),
                    );
                }
            }
            false
        };

        let hoisted = named("hoisted");
        assert_eq!(assignments(hoisted).len(), 1);
        assert_eq!(assignments(hoisted)[0].0, entry(hoisted));
        assert!(matches!(
            &hoisted.values[assignments(hoisted)[0].2.index()].kind,
            SemanticValueKind::LanguageDefined(name) if name.as_ref() == "js.undefined"
        ));

        let lexical = named("lexical");
        assert_eq!(assignments(lexical).len(), 1);
        assert_ne!(assignments(lexical)[0].0, entry(lexical));
        assert!(reaches(lexical, assignments(lexical)[0].0));
        assert!(matches!(
            &lexical.values[assignments(lexical)[0].2.index()].kind,
            SemanticValueKind::LanguageDefined(name) if name.as_ref() == "js.undefined"
        ));

        let redeclared = named("redeclared");
        assert_eq!(assignments(redeclared).len(), 2);
        assert_eq!(
            assignments(redeclared)
                .iter()
                .filter(|(point, _, _)| *point == entry(redeclared))
                .count(),
            1,
        );

        let shadowed = named("shadowed");
        assert_eq!(assignments(shadowed).len(), 2);
        assert_ne!(assignments(shadowed)[0].1, assignments(shadowed)[1].1);
        assert_eq!(
            assignments(shadowed)
                .iter()
                .filter(|(point, _, _)| *point == entry(shadowed))
                .count(),
            1,
        );

        for name in ["outer", "inner"] {
            let procedure = named(name);
            assert_eq!(assignments(procedure).len(), 1, "{name}");
            assert_eq!(assignments(procedure)[0].0, entry(procedure), "{name}");
        }
    }
}

#[test]
#[hardwon(
    "#17202: a destructuring declarator skipped its binder writes, so a stale value survived"
)]
fn destructuring_js_ts_declarators_write_binders_and_publish_value_gaps() {
    let source = "function source() { return \"t\"; }\n\
                  function sink(value) {}\n\
                  function overwritten() { var x = source(); var [x] = [0]; sink(x); }\n\
                  function assignedLater() { let [y] = [0]; y = source(); sink(y); }\n\
                  function renamed() { var t = source(); var { a: z } = { a: t }; sink(z); }\n\
                  function copied(parameter) { var [parameter] = [0]; return parameter; }";
    for parts in [
        lower_javascript_parts(source),
        lower_typescript_source(source),
    ] {
        let named = |name: &str| {
            parts
                .iter()
                .find(|part| {
                    part.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .unwrap_or_else(|| panic!("missing {name} procedure"))
        };
        let local_named = |part: &ProcedureSemanticsParts, name: &str| -> ValueId {
            part.values
                .iter()
                .find_map(|value| {
                    if !matches!(value.kind, SemanticValueKind::Local) {
                        return None;
                    }
                    let mapping = &part.source_mappings[value.source.index()];
                    let span = mapping.locator.anchor().span();
                    (&source[span.start_byte() as usize..span.end_byte() as usize] == name)
                        .then_some(value.id)
                })
                .unwrap_or_else(|| panic!("missing local `{name}`"))
        };
        let assignments = |part: &ProcedureSemanticsParts, target: ValueId| {
            part.points
                .iter()
                .flat_map(|point| {
                    point
                        .events
                        .iter()
                        .filter_map(move |event| match &event.effect {
                            SemanticEffect::Assignment {
                                target: written,
                                value,
                            } if *written == target => Some((point.id, *value)),
                            _ => None,
                        })
                })
                .collect::<Vec<_>>()
        };

        let overwritten = named("overwritten");
        let x = local_named(overwritten, "x");
        let writes = assignments(overwritten, x);
        assert_eq!(
            writes.len(),
            3,
            "var hoist, the simple declarator, and the destructuring declarator"
        );
        let (declarator_point, fresh) = writes[2];
        assert!(matches!(
            overwritten.values[fresh.index()].kind,
            SemanticValueKind::Temporary
        ));
        assert!(overwritten.points.iter().any(|point| {
            point.id == declarator_point
                && point.events.iter().any(|event| {
                    matches!(
                        &event.effect,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            source,
                            target,
                        } if *source == fresh && *target == x
                    )
                })
        }));
        let gaps = overwritten
            .gaps
            .iter()
            .filter(|gap| gap.subject == SemanticGapSubject::Value(x))
            .collect::<Vec<_>>();
        assert_eq!(gaps.len(), 1, "one value-scoped gap per binder");
        assert_eq!(gaps[0].capability, SemanticCapability::LocalFlow);
        assert_eq!(gaps[0].kind, SemanticGapKind::Unsupported);
        assert_eq!(gaps[0].discharge, SemanticGapDischarge::DataDependency);
        assert_eq!(gaps[0].point, declarator_point);
        assert_eq!(&*gaps[0].detail, "binder value is not yet lowered");

        let assigned_later = named("assignedLater");
        let y = local_named(assigned_later, "y");
        assert_eq!(
            assignments(assigned_later, y).len(),
            2,
            "declarator write plus the later assignment"
        );
        assert!(
            assigned_later
                .gaps
                .iter()
                .all(|gap| &*gap.detail
                    != "lexical assignment may fail before establishing its binding"),
            "a later write to a pattern-declared let must not claim its binding may be unestablished"
        );
        assert_eq!(
            assigned_later
                .gaps
                .iter()
                .filter(|gap| gap.subject == SemanticGapSubject::Value(y))
                .count(),
            1
        );

        let renamed = named("renamed");
        let z = local_named(renamed, "z");
        assert_eq!(
            assignments(renamed, z).len(),
            2,
            "var hoist plus the object-pattern write"
        );
        assert_eq!(
            renamed
                .gaps
                .iter()
                .filter(|gap| gap.subject == SemanticGapSubject::Value(z))
                .count(),
            1
        );
        let (_, source) = assignments(renamed, z)[1];
        assert!(
            renamed.points.iter().any(|point| {
                point.events.iter().any(|event| {
            matches!(&event.effect, SemanticEffect::ValueFlow { kind: ValueFlowKind::LanguageDefined, target, .. } if *target == source)
        })
            }),
            "the object binder must be written from the extraction flow"
        );
        assert!(
            field_memory_events(renamed).loads.is_empty(),
            "destructuring must not publish a field load"
        );

        let copied = named("copied");
        let parameter_binding = local_named(copied, "parameter");
        let formal = copied
            .values
            .iter()
            .find_map(|value| match value.kind {
                SemanticValueKind::Parameter { .. } => Some(value.id),
                _ => None,
            })
            .expect("formal parameter value");
        assert!(copied.points.iter().any(|point| {
            point.events.iter().any(|event| {
                matches!(
                    &event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Parameter,
                        source,
                        target,
                    } if *source == formal && *target == parameter_binding
                )
            })
        }));
        assert_eq!(
            copied
                .gaps
                .iter()
                .filter(|gap| gap.subject == SemanticGapSubject::Value(parameter_binding))
                .count(),
            1
        );
    }
}

#[test]
#[hardwon(
    "0b35f54978eb: JavaScript update expressions failed to write local and parameter bindings"
)]
fn js_ts_updates_write_computed_values_or_report_open_targets() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower(
            "function local() { let x = make(); x++; ++x; x += 1; return x; }\n\
             function parameter(x) { x++; }\n\
             function property(obj) { obj.x++; }\n\
             function unresolved() { external++; }",
        );
        let named = |name: &str| {
            parts
                .iter()
                .find(|part| {
                    part.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .unwrap_or_else(|| panic!("missing {name} procedure"))
        };
        let writes = |part: &ProcedureSemanticsParts,
                      target_kind: fn(&SemanticValueKind) -> bool| {
            part.points
                .iter()
                .flat_map(|point| point.events.iter())
                .filter_map(|event| match &event.effect {
                    SemanticEffect::Assignment { target, value }
                        if target_kind(&part.values[target.index()].kind) =>
                    {
                        Some(*value)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };

        let local = named("local");
        let local_writes = writes(local, |kind| matches!(kind, SemanticValueKind::Local));
        assert_eq!(local_writes.len(), 4, "local writes: {local_writes:?}");
        assert_eq!(
            local_writes
                .iter()
                .filter(|value| matches!(
                    &local.values[value.index()].kind,
                    SemanticValueKind::LanguageDefined(name) if name.as_ref() == "js.update.write"
                ))
                .count(),
            2,
            "both prefix and postfix updates must invalidate the old binding",
        );
        assert!(
            local
                .gaps
                .iter()
                .filter(|gap| {
                    gap.capability == SemanticCapability::Calls
                        && gap.impacts.contains(SemanticGapImpact::CallEvaluation)
                })
                .count()
                >= 3,
            "each update and compound operator may run user conversion code",
        );
        let parameter = named("parameter");
        assert_eq!(
            writes(parameter, |kind| matches!(
                kind,
                SemanticValueKind::Parameter { .. }
            ))
            .len(),
            1,
        );
        {
            let name = "unresolved";
            assert!(
                named(name).gaps.iter().any(|gap| {
                    gap.capability == SemanticCapability::Assignments
                        && gap.kind == SemanticGapKind::Unknown
                }),
                "{name} update must report its unmodeled target store",
            );
        }
    }
}

#[test]
#[hardwon(
    "60b172595e48: Strict equality does not invoke coercion and must not acquire a spurious operator-throw gap"
)]
fn js_ts_strict_comparison_keeps_operand_gaps_without_operator_throw_gap() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower(
            "function strict_equal(x) { return x === null; }\n\
             function strict_unequal(x) { return x !== null; }\n\
             function loose_equal(x) { return x == null; }\n\
             function member(obj) { return obj.value === null; }",
        );
        let procedure = |name: &str| {
            parts
                .iter()
                .find(|part| {
                    part.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .unwrap_or_else(|| panic!("missing {name} procedure"))
        };
        let has_exception_gap = |name: &str| {
            procedure(name)
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::ExceptionalControlFlow)
        };
        let lowers_abort_route = |name: &str| {
            procedure(name)
                .control_edges
                .iter()
                .any(|edge| edge.kind == ControlEdgeKind::Exceptional)
        };
        // The intrinsic strict comparison neither coerces nor dispatches user
        // code, so it both publishes no claim and lowers no abort route.
        for name in ["strict_equal", "strict_unequal"] {
            assert!(!has_exception_gap(name), "{name} keeps no operator claim");
            assert!(!lowers_abort_route(name), "{name} cannot throw");
        }
        // A loose comparison can coerce and dispatch user code. Its implicit
        // abort is lowered as a real route to the enclosing handler, cleanup,
        // or exceptional exit instead of an unmodeled point claim: the route,
        // not a discharge, answers whether the abort can carry a store.
        assert!(
            !has_exception_gap("loose_equal"),
            "the lowered route replaces the coercing operator's unmodeled claim",
        );
        assert!(
            lowers_abort_route("loose_equal"),
            "the coercing comparison lowers its implicit abort route",
        );
        // Operand evaluation stays open under a strict operator: the property
        // read keeps its own runtime-read claim.
        assert!(has_exception_gap("member"));
    }
}

fn value_for_node(parts: &ProcedureSemanticsParts, node: tree_sitter::Node<'_>) -> ValueId {
    parts
        .values
        .iter()
        .find_map(|value| {
            let mapping = &parts.source_mappings[value.source.index()];
            let span = brokk_bifrost_analysis::analyzer::test_support::source_mapping_span(mapping);
            (span.start_byte() == node.start_byte() as u32
                && span.end_byte() == node.end_byte() as u32)
                .then_some(value.id)
        })
        .unwrap_or_else(|| panic!("semantic value must cover `{}`", node.kind()))
}

#[test]
#[hardwon(
    "#2816: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; checks decorated parameter facts retain exact structural identities"
)]
fn typescript_parameters_retain_exact_structural_fact_identities() {
    let source = r#"
        declare const Query: ParameterDecorator;

        class Controller {
            constructor(@Query id: string) {}

            method(@Query value: string, page: number) {}
        }
    "#;
    let facts = brokk_bifrost_analysis::analyzer::structural::extract::extract_file_facts(
        &brokk_bifrost_js_ts::structural::TYPESCRIPT_STRUCTURAL_SPEC,
        &tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        source,
    )
    .expect("TypeScript structural facts must extract");
    let parameter_fact_ids = facts
        .nodes()
        .iter()
        .enumerate()
        .filter_map(|(id, node)| {
            (node.kind
                == brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind::Parameter)
                .then_some(id as u32)
        })
        .collect::<Vec<_>>();
    assert_eq!(parameter_fact_ids.len(), 3);

    let procedures = lower_typescript_source(source);
    let parameter_identities = procedures
        .iter()
        .flat_map(|procedure| {
            procedure
                .values
                .iter()
                .filter(|value| matches!(value.kind, SemanticValueKind::Parameter { .. }))
                .map(|value| {
                    procedure.source_mappings[value.source.index()]
                        .ast_identity
                        .expect("TypeScript parameter mapping must retain structural identity")
                })
        })
        .collect::<Vec<_>>();
    assert_eq!(parameter_identities.len(), 3);
    assert!(parameter_identities.iter().all(|identity| {
        identity.content() == facts.source_identity()
            && parameter_fact_ids.contains(&identity.node_id())
    }));
    let mut identity_ids = parameter_identities
        .iter()
        .map(|identity| identity.node_id())
        .collect::<Vec<_>>();
    identity_ids.sort_unstable();
    identity_ids.dedup();
    assert_eq!(identity_ids.len(), parameter_identities.len());
}

#[test]
#[hardwon(
    "#2816: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; pins accounting of structural identity traversal against the semantic budget"
)]
fn typescript_structural_identity_pass_is_charged_to_semantic_budget() {
    let source = "class Controller { method(value: string) {} }";
    let prepared = prepare_typescript_source(source);
    let file = ProjectFile::new(std::env::temp_dir(), "semantic-parameter-budget.ts");
    let default_budget = SemanticBudget::default();
    let inventory = enumerate_procedures(
        &file,
        &prepared,
        &default_budget,
        &CancellationToken::default(),
    )
    .expect("TypeScript procedure inventory must succeed");
    let ProcedureEnumeration::Complete { inventory_work, .. } = inventory else {
        panic!("default TypeScript procedure inventory must complete");
    };
    assert!(inventory_work.nested_entries > 0);

    let mut limits = SemanticWork::default_limits();
    limits.nested_entries = inventory_work.nested_entries;
    let budget = SemanticBudget::new(limits).expect("inventory-sized budget is positive");
    let outcome = JsTsSemanticLowerer::typescript()
        .lower(
            &file,
            &prepared,
            &budget,
            &CancellationToken::default(),
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
        )
        .expect("TypeScript semantic lowering must report its bounded outcome");
    let SemanticOutcome::ExceededBudget { exceeded, work, .. } = outcome else {
        panic!("the structural identity pass must not run outside the semantic budget");
    };
    assert_eq!(exceeded.dimension(), SemanticBudgetDimension::NestedEntries);
    assert_eq!(work.nested_entries, inventory_work.nested_entries + 1);
}

fn parse_javascript_source(source: &str) -> tree_sitter::Tree {
    brokk_bifrost_js_ts::test_support::parse_javascript(source)
}

fn local_value_flows(parts: &ProcedureSemanticsParts) -> Vec<(ValueId, ValueId)> {
    parts
        .points
        .iter()
        .flat_map(|point| point.events.iter())
        .filter_map(|event| match &event.effect {
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Local,
                source,
                target,
            } => Some((*source, *target)),
            _ => None,
        })
        .collect()
}

fn all_value_flows(parts: &ProcedureSemanticsParts) -> Vec<(ValueId, ValueId)> {
    parts
        .points
        .iter()
        .flat_map(|point| point.events.iter())
        .filter_map(|event| match &event.effect {
            SemanticEffect::ValueFlow { source, target, .. } => Some((*source, *target)),
            _ => None,
        })
        .collect()
}

fn value_flow_reaches(flows: &[(ValueId, ValueId)], source: ValueId, target: ValueId) -> bool {
    brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
        source,
        target,
        |current, pending| {
            pending.extend(
                flows
                    .iter()
                    .filter_map(|(from, to)| (*from == current).then_some(*to)),
            );
        },
    )
}

struct FieldMemoryEvents {
    stores: Vec<(MemoryLocationId, ValueId)>,
    loads: Vec<(MemoryLocationId, ValueId)>,
}

fn field_memory_events(parts: &ProcedureSemanticsParts) -> FieldMemoryEvents {
    parts
        .points
        .iter()
        .flat_map(|point| point.events.iter())
        .fold(
            FieldMemoryEvents {
                stores: Vec::new(),
                loads: Vec::new(),
            },
            |mut events, event| {
                match event.effect {
                    SemanticEffect::MemoryStore {
                        kind: MemoryAccessKind::Field,
                        location,
                        value,
                    } => events.stores.push((location, value)),
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Field,
                        location,
                        result,
                    } => events.loads.push((location, result)),
                    _ => {}
                }
                events
            },
        )
}

#[test]
fn binderless_catch_routes_control_without_payload_identity() {
    let source = r#"
        function flow() {
            const payload = 1;
            try {
                throw payload;
            } catch {
                return 1;
            }
        }
    "#;
    let parts = lower_javascript_source(source);
    let tree = parse_javascript_source(source);
    let throw_statement = first_named_kind(tree.root_node(), "throw_statement");
    let catch_clause = first_named_kind(tree.root_node(), "catch_clause");
    assert!(catch_clause.child_by_field_name("parameter").is_none());
    let argument = throw_statement
        .child_by_field_name("argument")
        .or_else(|| first_named_child(throw_statement))
        .expect("throw argument");
    let argument_value = value_for_node(&parts, argument);
    let flows = local_value_flows(&parts);
    let carrier = flows
        .iter()
        .find_map(|(source, target)| (*source == argument_value).then_some(*target))
        .expect("throw argument must flow into an exception carrier");

    assert!(!flows.iter().any(|(source, _)| *source == carrier));
}

#[test]
fn destructured_catch_binder_is_explicitly_incomplete() {
    let source = r#"
        function flow(payload) {
            try {
                throw payload;
            } catch ({ value }) {
                return value;
            }
        }
    "#;
    let parts = lower_javascript_source(source);

    assert!(parts.gaps.iter().any(|gap| {
        gap.capability == SemanticCapability::ExceptionalControlFlow
            && gap.kind == SemanticGapKind::Unsupported
            && gap
                .detail
                .contains("catch binders are not yet lowered with payload identity")
    }));
}

#[test]
fn dynamic_error_constructor_argument_keeps_field_identity_incomplete() {
    let source = r#"
        function flow(source) {
            const payload = new Error(source());
            payload.value = source;
            try {
                throw payload;
            } catch (caught) {
                return caught.value;
            }
        }
    "#;
    let parts = lower_javascript_source(source);

    assert!(parts.gaps.iter().any(|gap| {
        gap.capability == SemanticCapability::FieldMemory
            && gap.kind == SemanticGapKind::Unknown
            && gap
                .detail
                .contains("field occurrence is structured, but its declaration identity")
    }));
}

#[test]
fn shadowed_error_constructor_keeps_field_identity_incomplete() {
    let source = r#"
        function flow(source) {
            const Error = factory;
            const payload = new Error("flow");
            payload.value = source;
            try {
                throw payload;
            } catch (caught) {
                return caught.value;
            }
        }
    "#;
    let parts = lower_javascript_source(source);

    assert!(parts.gaps.iter().any(|gap| {
        gap.capability == SemanticCapability::FieldMemory
            && gap.kind == SemanticGapKind::Unknown
            && gap
                .detail
                .contains("field occurrence is structured, but its declaration identity")
    }));
}

#[test]
fn dynamic_error_field_access_remains_incomplete() {
    let source = r#"
        function flow(source, key) {
            const payload = new Error("flow");
            payload[key] = source;
            try {
                throw payload;
            } catch (caught) {
                return caught[key];
            }
        }
    "#;
    let parts = lower_javascript_source(source);

    assert!(parts.gaps.iter().any(|gap| {
        gap.capability == SemanticCapability::IndexMemory
            && gap.kind == SemanticGapKind::Unknown
            && gap.detail.contains("array index is structured")
    }));
}

#[test]
#[hardwon(
    "#2317: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; regression for parenthesized arithmetic taint losing operand identity or targeting an unrelated literal"
)]
fn parenthesized_expression_preserves_value_identity_without_targeting_unrelated_literal() {
    let source = r#"
        function compute(value) {
            const computed = (value * 3) + 7;
            const unrelated = 7;
            return computed;
        }
    "#;
    let parts = lower_javascript_source(source);

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .expect("JavaScript grammar must load");
    let tree = parser
        .parse(source, None)
        .expect("JavaScript source must parse");
    let function = named_children(tree.root_node())
        .into_iter()
        .find(|node| node.kind() == "function_declaration")
        .expect("function declaration must be present");
    let body = function
        .child_by_field_name("body")
        .expect("function must have a body");
    let declarations = named_children(body)
        .into_iter()
        .filter(|node| node.kind() == "lexical_declaration")
        .flat_map(named_children)
        .filter(|node| node.kind() == "variable_declarator")
        .collect::<Vec<_>>();
    let computed = declarations
        .first()
        .copied()
        .expect("computed declaration must be present");
    let unrelated = declarations
        .get(1)
        .copied()
        .expect("unrelated declaration must be present");
    let outer = computed
        .child_by_field_name("value")
        .expect("computed declaration must have a value");
    let parenthesized = outer
        .child_by_field_name("left")
        .expect("outer arithmetic must have a left operand");
    let inner = parenthesized
        .child_by_field_name("expression")
        .or_else(|| first_named_child(parenthesized))
        .expect("parenthesized expression must have an inner expression");
    let source_operand = inner
        .child_by_field_name("left")
        .expect("inner arithmetic must have a left operand");
    let unrelated_literal = unrelated
        .child_by_field_name("value")
        .expect("unrelated declaration must have a value");
    assert_eq!(outer.kind(), "binary_expression");
    assert_eq!(parenthesized.kind(), "parenthesized_expression");
    assert_eq!(inner.kind(), "binary_expression");
    let inner_value = value_for_node(&parts, inner);
    let parenthesized_value = value_for_node(&parts, parenthesized);
    let outer_value = value_for_node(&parts, outer);
    let source_value = value_for_node(&parts, source_operand);
    let unrelated_value = value_for_node(&parts, unrelated_literal);

    let flows = parts.points.iter().flat_map(|point| {
        point.events.iter().filter_map(|event| match &event.effect {
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Local,
                source,
                target,
            } => Some((ValueFlowKind::Local, *source, *target)),
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::LanguageDefined,
                source,
                target,
            } => Some((ValueFlowKind::LanguageDefined, *source, *target)),
            _ => None,
        })
    });
    let flows = flows.collect::<Vec<_>>();
    assert!(flows.contains(&(ValueFlowKind::LanguageDefined, source_value, inner_value)));
    assert!(flows.contains(&(ValueFlowKind::Local, inner_value, parenthesized_value)));
    assert!(flows.contains(&(
        ValueFlowKind::LanguageDefined,
        parenthesized_value,
        outer_value,
    )));
    assert!(
        !flows
            .iter()
            .any(|(_, _, target)| *target == unrelated_value)
    );
}

fn first_named_kind<'tree>(root: Node<'tree>, kind: &str) -> Node<'tree> {
    brokk_bifrost_core::analyzer::tree_walk::first_named_descendant_of_kind_inclusive(root, kind)
        .expect("expected syntax node")
}

fn counted_loop_starts_true(source: &str) -> bool {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .expect("JavaScript grammar must load");
    let tree = parser
        .parse(source, None)
        .expect("JavaScript source must parse");
    let loop_node = first_named_kind(tree.root_node(), "for_statement");
    counted_for_starts_true(
        source,
        loop_node.child_by_field_name("initializer"),
        loop_node
            .child_by_field_name("condition")
            .expect("counted loop condition"),
        loop_node
            .child_by_field_name("increment")
            .expect("counted loop increment"),
    )
}

fn boolean_condition_value(source: &str) -> Option<bool> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .expect("JavaScript grammar must load");
    let tree = parser
        .parse(source, None)
        .expect("JavaScript source must parse");
    let mut literal = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
        tree.root_node(),
        true,
        |node| {
            if matches!(node.kind(), "true" | "false") {
                literal = Some(node);
                WalkControl::Break
            } else {
                WalkControl::Continue
            }
        },
    );
    literal.and_then(boolean_literal_condition)
}

#[test]
#[hardwon(
    "#2318: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; pins feasible-edge selection for true and false literal conditions"
)]
fn boolean_literal_conditions_have_one_feasible_edge() {
    assert_eq!(boolean_condition_value("if (true) {}"), Some(true));
    assert_eq!(boolean_condition_value("if (false) {}"), Some(false));
}

#[test]
#[hardwon(
    "#2318: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; prevents a dynamic loop bound from being treated as a proven first iteration"
)]
fn counted_for_first_iteration_requires_numeric_static_shape() {
    assert!(counted_loop_starts_true(
        "for (let iteration = 0; iteration < 3; iteration++) {}"
    ));
    assert!(!counted_loop_starts_true(
        "for (let iteration = 0; iteration < limit; iteration++) {}"
    ));
}

fn nodes_of_kind<'tree>(root: Node<'tree>, kind: &str) -> Vec<Node<'tree>> {
    let mut nodes = Vec::new();
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(root, true, |node| {
        if node.kind() == kind {
            nodes.push(node);
        }
        WalkControl::Continue
    });
    nodes
}

#[test]
fn free_this_scan_honors_cancellation() {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
        .expect("TypeScript grammar must load");
    let tree = parser
        .parse(
            "function value() { const first = 1; const second = 2; return this; }",
            None,
        )
        .expect("TypeScript source must parse");
    let mut body = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
        tree.root_node(),
        true,
        |node| {
            if node.kind() == "statement_block" {
                body = Some(node);
                WalkControl::Break
            } else {
                WalkControl::Continue
            }
        },
    );

    let cancellation = CancellationToken::cancel_after_checks_for_test(2);
    assert_eq!(
        body_contains_free_this(
            body.expect("function body"),
            tree.root_node(),
            &cancellation
        ),
        Err(LoweringCancelled)
    );
}

#[test]
fn class_definition_expression_collection_honors_cancellation() {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
        .expect("TypeScript grammar must load");
    let tree = parser
        .parse(
            r#"
                class Nested extends base() {
                    [first()] = value();
                    [second()]() {}
                }
            "#,
            None,
        )
        .expect("TypeScript source must parse");
    let mut class = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
        tree.root_node(),
        true,
        |node| {
            if node.kind() == "class_declaration" {
                class = Some(node);
                WalkControl::Break
            } else {
                WalkControl::Continue
            }
        },
    );

    let cancellation = CancellationToken::cancel_after_checks_for_test(2);
    assert_eq!(
        class_definition_expressions(class.expect("class declaration"), &cancellation),
        Err(LoweringCancelled)
    );
}

#[test]
fn class_definition_collection_excludes_erased_typescript_members() {
    let source = r#"
        abstract class Nested implements Marker {
            declare [declaredKey]: string;
            abstract [abstractKey]: string;
            @decorate
            [runtimeField] = value;
            [runtimeMethod]() {}
            [overload](value: string): void;
            [overload](value: unknown) {}
        }
    "#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
        .expect("TypeScript grammar must load");
    let tree = parser
        .parse(source, None)
        .expect("TypeScript source must parse");
    let mut class = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
        tree.root_node(),
        true,
        |node| {
            if node.kind() == "abstract_class_declaration" {
                class = Some(node);
                WalkControl::Break
            } else {
                WalkControl::Continue
            }
        },
    );

    let evaluation = class_definition_expressions(
        class.expect("abstract class declaration"),
        &CancellationToken::default(),
    )
    .expect("class definition collection must succeed");
    let expressions = evaluation
        .expressions
        .iter()
        .map(|node| &source[node.byte_range()])
        .collect::<Vec<_>>();

    assert!(evaluation.has_decorators);
    assert_eq!(
        expressions,
        vec!["[runtimeField]", "[runtimeMethod]", "[overload]",]
    );
}

#[test]
fn method_decorators_stay_in_the_class_definition_context() {
    let source = r#"
        class Nested {
            @decorate(() => this)
            method() {}
        }
    "#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .expect("JavaScript grammar must load");
    let tree = parser
        .parse(source, None)
        .expect("JavaScript source must parse");
    let mut method = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
        tree.root_node(),
        true,
        |node| {
            if node.kind() == "method_definition" {
                method = Some(node);
                WalkControl::Break
            } else {
                WalkControl::Continue
            }
        },
    );
    let method = method.expect("method definition");
    assert!(!callable_field_belongs_to_procedure(
        method.kind(),
        Some("decorator")
    ));
}

#[test]
#[hardwon("#2311: equal numeric array indices did not share heap identity")]
fn numeric_index_tokens_reuse_equal_tokens_and_separate_different_tokens() {
    let source = r#"
        const values = [0, "0"];
        values[0];
        values[0];
        values[1];
        values["0"];
    "#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .expect("JavaScript grammar must load");
    let tree = parser
        .parse(source, None)
        .expect("JavaScript source must parse");
    let indices = nodes_of_kind(tree.root_node(), "number")
        .into_iter()
        .chain(nodes_of_kind(tree.root_node(), "string"))
        .filter(|node| {
            node.parent()
                .is_some_and(|parent| parent.kind() == "subscript_expression")
        })
        .collect::<Vec<_>>();
    assert_eq!(indices.len(), 4);

    let numeric_first = stable_member_key(source, indices[0]).expect("numeric index key");
    let numeric_second = stable_member_key(source, indices[1]).expect("numeric index key");
    let numeric_other = stable_member_key(source, indices[2]).expect("numeric index key");
    let string_index = stable_member_key(source, indices[3]);
    assert_eq!(numeric_first, numeric_second);
    assert_ne!(numeric_first, numeric_other);
    assert!(string_index.is_none());
}

#[test]
#[hardwon("#2311: plain-object fields accepted prototype and call-result bases")]
fn plain_object_field_keys_share_only_allowed_member_bases() {
    let source = r#"
        const original = { value: 0 };
        original.value;
        original.__proto__;
        original.method();
    "#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .expect("JavaScript grammar must load");
    let tree = parser
        .parse(source, None)
        .expect("JavaScript source must parse");
    let members = nodes_of_kind(tree.root_node(), "member_expression");
    let member = |property: &str| {
        let key = format!("property_identifier:{property}").into_boxed_str();
        members
            .iter()
            .find(|node| {
                node.child_by_field_name("property")
                    .and_then(|property_node| stable_member_key(source, property_node))
                    .is_some_and(|actual| actual == key)
            })
            .copied()
            .expect("member expression in fixture")
    };

    let value_member = member("value");
    let value_property = value_member
        .child_by_field_name("property")
        .expect("value property");
    assert_eq!(
        stable_member_key(source, value_property).as_deref(),
        Some("property_identifier:value")
    );
    assert!(plain_member_base_use(
        source,
        value_member
            .child_by_field_name("object")
            .expect("value object")
    ));

    let proto_member = member("__proto__");
    assert!(!plain_member_base_use(
        source,
        proto_member
            .child_by_field_name("object")
            .expect("proto object")
    ));

    let call_member = member("method");
    assert!(!plain_member_base_use(
        source,
        call_member
            .child_by_field_name("object")
            .expect("call object")
    ));
}

#[test]
#[hardwon("#2311: direct allocation aliases lost their structured source identity")]
fn direct_alias_assignment_is_structurally_identifiable() {
    let source = "const original = {}; const alias = original;";
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .expect("JavaScript grammar must load");
    let tree = parser
        .parse(source, None)
        .expect("JavaScript source must parse");
    let alias_value = nodes_of_kind(tree.root_node(), "identifier")
        .into_iter()
        .find(|node| {
            node.parent().is_some_and(|parent| {
                parent.kind() == "variable_declarator"
                    && parent
                        .child_by_field_name("value")
                        .is_some_and(|value| value.id() == node.id())
            })
        })
        .expect("alias right-hand side");
    let (target, value) = allocation_alias_use(alias_value).expect("direct alias assignment");
    assert_eq!(source.get(target.byte_range()), Some("alias"));
    assert_eq!(source.get(value.byte_range()), Some("original"));
}

#[test]
#[hardwon("#2311: decimal array-index forms were normalized inconsistently")]
fn array_index_keys_normalize_decimal_integer_tokens_only() {
    let source = r#"
        const values = [0];
        values[0];
        values[00];
        values[1];
        values[1.0];
        values[010];
        values[08];
        values[0o10];
        values[0x10];
        values[0b10];
        values["0"];
    "#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .expect("JavaScript grammar must load");
    let tree = parser
        .parse(source, None)
        .expect("JavaScript source must parse");
    let indices = nodes_of_kind(tree.root_node(), "number")
        .into_iter()
        .filter(|node| {
            node.parent()
                .is_some_and(|parent| parent.kind() == "subscript_expression")
        })
        .collect::<Vec<_>>();
    assert_eq!(indices.len(), 9);
    assert_eq!(constant_array_index(source, indices[0]), Some(0));
    assert_eq!(constant_array_index(source, indices[1]), Some(0));
    assert_eq!(constant_array_index(source, indices[2]), Some(1));
    assert_eq!(constant_array_index(source, indices[3]), None);
    assert_eq!(constant_array_index(source, indices[4]), None);
    assert_eq!(constant_array_index(source, indices[5]), None);
    assert_eq!(constant_array_index(source, indices[6]), Some(8));
    assert_eq!(constant_array_index(source, indices[7]), Some(16));
    assert_eq!(constant_array_index(source, indices[8]), Some(2));
    assert_eq!(
        stable_member_key(source, indices[0]).as_deref(),
        Some("number:0")
    );
    assert_eq!(
        stable_member_key(source, indices[1]).as_deref(),
        Some("number:0")
    );
    assert_eq!(stable_member_key(source, indices[4]), None);
    assert_eq!(stable_member_key(source, indices[5]), None);
    assert_eq!(
        stable_member_key(source, indices[6]).as_deref(),
        Some("number:8")
    );
}

#[test]
#[hardwon(
    "#2764: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; regression for array-element field stores and loads using different allocation identities"
)]
fn array_element_object_fields_reuse_literal_identity() {
    let source = r#"
        function flow(source) {
            const items = [{ value: 0 }, { value: 0 }];
            items[0].value = source;
            return items[0].value;
        }
    "#;
    let parts = lower_javascript_source(source);
    let field_events = field_memory_events(&parts);
    assert_eq!(field_events.stores.len(), 3);
    assert_eq!(field_events.loads.len(), 1);
    let (store_location, _) = field_events.stores[2];
    let (load_location, _) = field_events.loads[0];
    let store_member = match &parts.memory_locations[store_location.index()].kind {
        MemoryLocationKind::Field { member, .. } => member,
        _ => panic!("field store must use a field location"),
    };
    let load_member = match &parts.memory_locations[load_location.index()].kind {
        MemoryLocationKind::Field { member, .. } => member,
        _ => panic!("field load must use a field location"),
    };
    assert_eq!(store_member, load_member);
    assert!(!parts.gaps.iter().any(|gap| {
        matches!(
            gap.capability,
            SemanticCapability::FieldMemory | SemanticCapability::ExceptionalControlFlow
        )
    }));
}

#[test]
#[hardwon(
    "#2764: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; pins the conservative boundary when an array element escapes through a local alias"
)]
fn escaped_array_element_keeps_field_identity_incomplete() {
    let source = r#"
        function flow(source) {
            const items = [{ value: 0 }];
            const extracted = items[0];
            extracted.value = source;
            return items[0].value;
        }
    "#;
    let parts = lower_javascript_source(source);
    assert!(parts.gaps.iter().any(|gap| {
        gap.capability == SemanticCapability::FieldMemory && gap.kind == SemanticGapKind::Unknown
    }));
}

#[test]
#[hardwon(
    "#2764: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; prevents a missing literal field from receiving a fabricated precise identity"
)]
fn absent_array_element_field_keeps_field_identity_incomplete() {
    let source = r#"
        function flow() {
            const items = [{ other: 0 }];
            return items[0].value;
        }
    "#;
    let parts = lower_javascript_source(source);
    assert!(parts.gaps.iter().any(|gap| {
        gap.capability == SemanticCapability::FieldMemory && gap.kind == SemanticGapKind::Unknown
    }));
}

/// #3352/#3373: the runtime oracle joins a keyed read to its structural seed
/// through the `ast_identity` of the load result's source mapping. The
/// mapping anchored at the query's candidate anchor must be the one carrying
/// that identity: the terminal load itself for a dot read, and the load of
/// the base of its access chain for a subscript read. Local `const`
/// initializers must preserve this exactly as return positions do.

#[test]
fn runtime_keyed_store_gaps_are_not_read_discharges() {
    let source =
        "function write(value) { process.env.DFB_INPUT = value; process.argv[2] = value; }";
    for procedures in [
        lower_typescript_source(source),
        lower_javascript_parts(source),
    ] {
        let mut stores = 0;
        for procedure in procedures {
            for point in &procedure.points {
                if point
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::MemoryStore { .. }))
                {
                    stores += 1;
                    assert!(procedure.gaps.iter().filter(|gap| gap.point == point.id).all(|gap|
                        gap.discharge != brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::RuntimeReadBehavior));
                }
            }
        }
        assert_eq!(stores, 2);
    }
}

#[test]
#[hardwon("#3352: Runtime-load identity was lost through a local const initializer")]
fn const_initializer_runtime_loads_keep_the_structural_identity_the_oracle_joins_on() {
    let source = "function read() {\
                  \n  const dot = process.env.DFB_INPUT;\
                  \n  const bracket = process.env['DFB_INPUT'];\
                  \n  const indexed = process.argv[2];\
                  \n}";

    for procedures in [
        lower_javascript_parts(source),
        lower_typescript_source(source),
    ] {
        let procedure = procedures
            .into_iter()
            .find(|procedure| procedure.kind == ProcedureKind::Function)
            .expect("function procedure must be lowered");
        let mut identity_anchors: Vec<&str> = Vec::new();
        for point in &procedure.points {
            for event in &point.events {
                let SemanticEffect::MemoryLoad {
                    location, result, ..
                } = event.effect
                else {
                    continue;
                };
                let value = &procedure.values[result.index()];
                let mapping = &procedure.source_mappings[value.source.index()];
                let span = mapping.locator.anchor().span();
                let anchored = &source[span.start_byte() as usize..span.end_byte() as usize];
                if anchored == "process.env.DFB_INPUT" {
                    // Dot read: the terminal load anchors the full member
                    // expression fact the query joins on.
                    assert!(
                        mapping.ast_identity.is_some(),
                        "const-held dot load must retain its AST identity"
                    );
                    identity_anchors.push(anchored);
                } else if anchored == "process.env" || anchored == "process.argv" {
                    // Subscript reads: the container load anchors the
                    // member_expression fact the query joins on.
                    assert!(
                        mapping.ast_identity.is_some(),
                        "const-held subscript container `{anchored}` must retain its AST identity"
                    );
                    identity_anchors.push(anchored);
                } else {
                    // Subscript terminals anchor spans that are not structural
                    // facts, so they carry the seed identity of the base of
                    // their access chain instead. The oracle reads that
                    // identity directly from the load.
                    let base = match &procedure.memory_locations[location.index()].kind {
                        brokk_bifrost_analysis::analyzer::semantic::MemoryLocationKind::Field { base, .. }
                        | brokk_bifrost_analysis::analyzer::semantic::MemoryLocationKind::Property {
                            base, ..
                        }
                        | brokk_bifrost_analysis::analyzer::semantic::MemoryLocationKind::Index { base, .. } => {
                            *base
                        }
                        kind => panic!("const-held runtime load has non-memory kind: {kind:?}"),
                    };
                    let base_mapping =
                        &procedure.source_mappings[procedure.values[base.index()].source.index()];
                    assert_eq!(
                        mapping.ast_identity, base_mapping.ast_identity,
                        "const-held runtime subscript `{anchored}` must keep the seed identity of its container"
                    );
                }
            }
        }
        for expected in ["process.env.DFB_INPUT", "process.env", "process.argv"] {
            assert!(
                identity_anchors.contains(&expected),
                "expected an identity-bearing load anchored at `{expected}`, got {identity_anchors:?}"
            );
        }
    }
}

#[test]
#[hardwon(
    "#3373: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; pins the structural seed identity and count for both runtime subscript load forms"
)]
fn runtime_keyed_subscript_loads_retain_the_ast_derived_seed_identity() {
    let source = "function probe() { const token = process.env['CONFIG_TOKEN']; const index = process.argv[7]; }";
    for procedures in [
        lower_typescript_source(source),
        lower_javascript_parts(source),
    ] {
        let mut checked = 0;
        for procedure in &procedures {
            for point in &procedure.points {
                for event in &point.events {
                    let SemanticEffect::MemoryLoad {
                        location, result, ..
                    } = event.effect
                    else {
                        continue;
                    };
                    let base = match &procedure.memory_locations[location.index()].kind {
                        brokk_bifrost_analysis::analyzer::semantic::MemoryLocationKind::Property { base, key }
                            if key == "CONFIG_TOKEN" =>
                        {
                            *base
                        }
                        brokk_bifrost_analysis::analyzer::semantic::MemoryLocationKind::Index {
                            base,
                            constant_index: Some(7),
                            ..
                        } => *base,
                        _ => continue,
                    };
                    let load_mapping =
                        &procedure.source_mappings[procedure.values[result.index()].source.index()];
                    let container_mapping =
                        &procedure.source_mappings[procedure.values[base.index()].source.index()];
                    let load_identity = load_mapping
                        .ast_identity
                        .expect("a runtime subscript load keeps its structural seed identity");
                    assert_eq!(
                        Some(load_identity),
                        container_mapping.ast_identity,
                        "the subscript load is represented by its container field"
                    );
                    let container_span = container_mapping.locator.anchor().span();
                    let container_text = &source
                        [container_span.start_byte() as usize..container_span.end_byte() as usize];
                    assert!(
                        matches!(container_text, "process.env" | "process.argv"),
                        "unexpected container field `{container_text}`"
                    );
                    checked += 1;
                }
            }
        }
        assert_eq!(
            checked, 2,
            "both runtime subscript loads must carry identity"
        );
    }
}

#[test]
#[hardwon(
    "#3373: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; negative regression prevents ordinary subscript loads from inheriting runtime identity"
)]
fn ordinary_subscript_values_do_not_borrow_a_runtime_seed_identity() {
    let source = "function probe(items) { return items[7]; }";
    for procedures in [
        lower_typescript_source(source),
        lower_javascript_parts(source),
    ] {
        let mut checked = 0;
        for procedure in &procedures {
            for point in &procedure.points {
                for event in &point.events {
                    let SemanticEffect::MemoryLoad { result, .. } = event.effect else {
                        continue;
                    };
                    let mapping =
                        &procedure.source_mappings[procedure.values[result.index()].source.index()];
                    let span = mapping.locator.anchor().span();
                    if &source[span.start_byte() as usize..span.end_byte() as usize] != "items[7]" {
                        continue;
                    }
                    assert!(
                        mapping.ast_identity.is_none(),
                        "a non-runtime subscript must not borrow a structural seed identity"
                    );
                    checked += 1;
                }
            }
        }
        assert_eq!(
            checked, 1,
            "the ordinary subscript load must remain unseeded"
        );
    }
}

#[test]
#[hardwon(
    "#3373: Parses real JS/TS source with Tree-sitter and checks semantic lowerer output; pins root-binding identity through a computed runtime container chain"
)]
fn computed_runtime_container_loads_resolve_to_the_binding_their_chain_starts_from() {
    let source = "function probe() { const token = process['env']['CONFIG_TOKEN']; }";
    for procedures in [
        lower_typescript_source(source),
        lower_javascript_parts(source),
    ] {
        let mut found = false;
        for procedure in &procedures {
            for point in &procedure.points {
                for event in &point.events {
                    let SemanticEffect::MemoryLoad { result, .. } = event.effect else {
                        continue;
                    };
                    let mapping =
                        &procedure.source_mappings[procedure.values[result.index()].source.index()];
                    let span = mapping.locator.anchor().span();
                    if &source[span.start_byte() as usize..span.end_byte() as usize]
                        != "process['env']['CONFIG_TOKEN']"
                    {
                        continue;
                    }
                    let identity = mapping.ast_identity.expect(
                        "a computed runtime container still resolves to a structural binding",
                    );
                    let root = procedure
                        .values
                        .iter()
                        .map(|value| &procedure.source_mappings[value.source.index()])
                        .find(|candidate| {
                            let span = candidate.locator.anchor().span();
                            &source[span.start_byte() as usize..span.end_byte() as usize]
                                == "process"
                        })
                        .expect("the runtime root binding has a value");
                    assert_eq!(
                        Some(identity),
                        root.ast_identity,
                        "a computed chain is represented by the binding it starts from"
                    );
                    found = true;
                }
            }
        }
        assert!(found, "the computed runtime container load must be lowered");
    }
}

/// One lowering route per dialect the adapters accept. `.jsx` and `.tsx`
/// both parse with the TSX grammar under their own language's semantics.
#[derive(Debug, Clone, Copy)]
enum NumericFlavor {
    JavaScript,
    Jsx,
    TypeScript,
    Tsx,
}

impl NumericFlavor {
    const ALL: [Self; 4] = [Self::JavaScript, Self::Jsx, Self::TypeScript, Self::Tsx];

    fn lower(self, source: &str) -> ProcedureSemanticsParts {
        self.lower_kind(source, ProcedureKind::Function)
    }

    fn lower_kind(self, source: &str, kind: ProcedureKind) -> ProcedureSemanticsParts {
        let (dialect, lowerer, file) = match self {
            Self::JavaScript => (
                LanguageDialect::Standard(Language::JavaScript),
                JsTsSemanticLowerer::javascript(),
                "numeric.js",
            ),
            Self::Jsx => (
                LanguageDialect::JavaScriptJsx,
                JsTsSemanticLowerer::javascript(),
                "numeric.jsx",
            ),
            Self::TypeScript => (
                LanguageDialect::Standard(Language::TypeScript),
                JsTsSemanticLowerer::typescript(),
                "numeric.ts",
            ),
            Self::Tsx => (
                LanguageDialect::TypeScriptTsx,
                JsTsSemanticLowerer::typescript(),
                "numeric.tsx",
            ),
        };
        let grammar = brokk_bifrost_analysis::analyzer::parser_language_for_dialect(dialect)
            .expect("dialect has a grammar");
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&grammar).expect("grammar must load");
        let tree = parser.parse(source, None).expect("source must parse");
        assert!(!tree.root_node().has_error(), "{self:?}: {source}");
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source)),
            tree,
            brokk_bifrost_core::text_utils::compute_line_starts(source),
            dialect,
            PreparedSourceOrigin::Disk,
        );
        let file = ProjectFile::new(std::env::temp_dir(), file);
        lower_prepared_source(lowerer, &file, &prepared, &format!("{self:?}"))
            .into_iter()
            .find(|procedure| procedure.kind == kind)
            .expect("requested procedure must be lowered")
    }
}

fn mapped_text<'source>(
    parts: &ProcedureSemanticsParts,
    source: &'source str,
    mapping: SourceMappingId,
) -> &'source str {
    brokk_bifrost_analysis::analyzer::test_support::source_mapping_text(
        &parts.source_mappings[mapping.index()],
        source,
    )
}

/// The kind of the one value minted for an exactly spelled expression.
fn value_kind_for_text(
    parts: &ProcedureSemanticsParts,
    source: &str,
    text: &str,
) -> SemanticValueKind {
    let kinds = parts
        .values
        .iter()
        .filter(|value| mapped_text(parts, source, value.source) == text)
        .map(|value| value.kind.clone())
        .collect::<Vec<_>>();
    assert_eq!(kinds.len(), 1, "`{text}` must mint one value: {kinds:?}");
    kinds.into_iter().next().expect("one value")
}

#[test]
fn js_ts_numeric_and_boolean_literals_publish_typed_constants() {
    let body = "let a = 1_000; let b = 0x1_F; let c = 0o17; let d = 0B101; let e = 1.5; \
         let f = 2.5e3; let g = -7; let h = 9007199254740992; let i = 017; let j = 10n; \
         let k = true; let l = false; let m = 1e400; let n = -0.0; let o = 0.1; \
         let p = 9007199254740991; let q = -9007199254740990; let r = 0.5e1; let s = -1.25; \
         let t = 08; let u = 0; let v = .5; let w = -20n;";
    let cases = [
        ("1_000", SemanticValueKind::UnsignedInteger(1000)),
        ("0x1_F", SemanticValueKind::UnsignedInteger(31)),
        ("0o17", SemanticValueKind::UnsignedInteger(15)),
        ("0B101", SemanticValueKind::UnsignedInteger(5)),
        ("1.5", floating(1.5)),
        ("2.5e3", SemanticValueKind::UnsignedInteger(2500)),
        ("-7", SemanticValueKind::SignedInteger(-7)),
        ("9007199254740992", floating(9_007_199_254_740_992.0)),
        ("017", SemanticValueKind::Constant),
        ("10n", SemanticValueKind::Constant),
        ("true", SemanticValueKind::Boolean(true)),
        ("false", SemanticValueKind::Boolean(false)),
        ("1e400", SemanticValueKind::Constant),
        ("-0.0", SemanticValueKind::UnsignedInteger(0)),
        ("0.1", floating(0.1)),
        (
            "9007199254740991",
            SemanticValueKind::UnsignedInteger(9_007_199_254_740_991),
        ),
        (
            "-9007199254740990",
            SemanticValueKind::SignedInteger(-9_007_199_254_740_990),
        ),
        ("0.5e1", SemanticValueKind::UnsignedInteger(5)),
        ("-1.25", floating(-1.25)),
        ("08", SemanticValueKind::Constant),
        ("0", SemanticValueKind::UnsignedInteger(0)),
        (".5", floating(0.5)),
        ("-20n", SemanticValueKind::Temporary),
    ];
    for flavor in NumericFlavor::ALL {
        let source = format!("function f() {{ {body} }}");
        let parts = flavor.lower(&source);
        for (text, expected) in &cases {
            assert_eq!(
                &value_kind_for_text(&parts, &source, text),
                expected,
                "{flavor:?}: `{text}`"
            );
        }
    }
}

fn describe_guards(parts: &ProcedureSemanticsParts, source: &str) -> Vec<String> {
    let kind = |value: ValueId| &parts.values[value.index()].kind;
    parts
        .guard_facts
        .iter()
        .map(|guard| {
            let predicate = match guard.predicate {
                GuardPredicate::OrderedIntegerComparison { relation, constant } => {
                    format!("int {} {:?}", relation.label(), kind(constant))
                }
                GuardPredicate::OrderedFloatComparison { relation, constant } => {
                    let SemanticValueKind::FloatingPoint { bits } = kind(constant) else {
                        panic!("a floating guard compares with a floating constant");
                    };
                    format!("float {} {}", relation.label(), f64::from_bits(*bits))
                }
                GuardPredicate::ConstantEquality { negated, constant } => {
                    format!("equality negated={negated} {:?}", kind(constant))
                }
                GuardPredicate::NanComparison { nan_on_true } => {
                    format!("nan nan_on_true={nan_on_true}")
                }
                GuardPredicate::Truthy { value } => {
                    assert_eq!(Some(value), guard.subject, "truthiness tests its subject");
                    "truthy".to_string()
                }
                GuardPredicate::Opaque { .. } => "opaque".to_string(),
                other => format!("{other:?}"),
            };
            let subject = guard.subject.map_or("<none>", |subject| {
                mapped_text(parts, source, parts.values[subject.index()].source)
            });
            format!(
                "{}: {predicate} on {subject}",
                mapped_text(parts, source, guard.source)
            )
        })
        .collect()
}

#[test]
fn js_ts_numeric_comparisons_publish_scalar_guards() {
    let conditions = [
        ("x < 5", "int less_than UnsignedInteger(5) on x"),
        ("5 < x", "int greater_than UnsignedInteger(5) on x"),
        (
            "x >= -2",
            "int greater_than_or_equal SignedInteger(-2) on x",
        ),
        ("-2 >= x", "int less_than_or_equal SignedInteger(-2) on x"),
        ("x <= 1.5", "float less_than_or_equal 1.5 on x"),
        ("0.5 > x", "float less_than 0.5 on x"),
        ("x === 3", "equality negated=false UnsignedInteger(3) on x"),
        ("3 == x", "equality negated=false UnsignedInteger(3) on x"),
        (
            "x != 0x10",
            "equality negated=true UnsignedInteger(16) on x",
        ),
        ("x !== x", "nan nan_on_true=true on x"),
        ("x != x", "nan nan_on_true=true on x"),
        ("x === x", "nan nan_on_true=false on x"),
        ("x <= x", "nan nan_on_true=false on x"),
        ("x", "truthy on x"),
        // Strict equality tests exactly `null`; loose equality also holds for
        // `undefined`, so it compares with the null constant and refines no
        // arm to null or not-null.
        ("x === null", "NullComparison { null_on_true: true } on x"),
        ("null !== x", "NullComparison { null_on_true: false } on x"),
        ("x == null", "equality negated=false Null on x"),
        ("null != x", "equality negated=true Null on x"),
        // Loose equality converts a Boolean operand with ToNumber.
        (
            "x == true",
            "equality negated=false UnsignedInteger(1) on x",
        ),
        (
            "false != x",
            "equality negated=true UnsignedInteger(0) on x",
        ),
        ("x === true", "equality negated=false Boolean(true) on x"),
        ("x < true", "opaque on x < true"),
        // Negative shapes keep the generic guard.
        ("x < x", "opaque on x < x"),
        ("o.x < 5", "opaque on o.x < 5"),
        ("x < 10n", "opaque on x < 10n"),
        ("x < 017", "opaque on x < 017"),
        ("x < 1e400", "opaque on x < 1e400"),
        ("x === \"5\"", "opaque on x === \"5\""),
        ("\"a\" < x", "opaque on \"a\" < x"),
        ("x < y", "opaque on x < y"),
        ("x < -(5)", "opaque on x < -(5)"),
        ("x + 1 < 5", "opaque on x + 1 < 5"),
        ("!x", "opaque on !x"),
    ];
    for flavor in NumericFlavor::ALL {
        for (condition, expected) in conditions {
            let source =
                format!("function f(x, y, o) {{ if ({condition}) {{ return 1; }} return 0; }}");
            let parts = flavor.lower(&source);
            assert_eq!(
                describe_guards(&parts, &source),
                [format!("{condition}: {expected}")],
                "{flavor:?}"
            );
        }
        let source = "function f(x) { if (x !== -2.5) { return 1; } return 0; }";
        let parts = flavor.lower(source);
        let [guard] = parts.guard_facts.as_slice() else {
            panic!("{flavor:?}: one guard: {:?}", parts.guard_facts);
        };
        let GuardPredicate::ConstantEquality {
            negated: true,
            constant,
        } = guard.predicate
        else {
            panic!("{flavor:?}: {:?}", guard.predicate);
        };
        assert_eq!(parts.values[constant.index()].kind, floating(-2.5));
    }
}

fn integer_offsets<'source>(
    parts: &ProcedureSemanticsParts,
    source: &'source str,
) -> Vec<(&'source str, &'source str, bool, u128)> {
    parts
        .points
        .iter()
        .flat_map(|point| point.events.iter())
        .filter_map(|event| match event.effect {
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::IntegerOffset { offset },
                source: from,
                target,
            } => Some((
                mapped_text(parts, source, parts.values[from.index()].source),
                mapped_text(parts, source, parts.values[target.index()].source),
                offset.negative(),
                offset.magnitude(),
            )),
            _ => None,
        })
        .collect()
}

#[test]
fn tsx_and_jsx_numeric_guard_beside_markup_keeps_its_shape() {
    for flavor in [
        NumericFlavor::JavaScript,
        NumericFlavor::Jsx,
        NumericFlavor::Tsx,
    ] {
        let source = "function f(x) { if (x < 5) { return <div>{x}</div>; } return null; }";
        let parts = flavor.lower(source);
        assert_eq!(
            describe_guards(&parts, source),
            ["x < 5: int less_than UnsignedInteger(5) on x"],
            "{flavor:?}"
        );
    }
}

#[test]
#[hardwon("#3528: counted loops stayed incomplete because JavaScript updates lost integer offsets")]
fn js_ts_updates_and_compound_literals_publish_integer_offsets() {
    let source = "function f() { let i = 0; i++; ++i; i--; i += 2; i -= 3; i *= 2; }";
    for flavor in NumericFlavor::ALL {
        let parts = flavor.lower(source);
        let mut offsets = integer_offsets(&parts, source);
        offsets.sort_unstable();
        // Each update writes the original plus or minus one (the written
        // value maps to the update); a prefix update evaluates to that write
        // and a postfix update to the original.
        assert_eq!(
            offsets,
            [
                ("i", "++i", false, 1),
                ("i", "++i", false, 1),
                ("i", "i += 2", false, 2),
                ("i", "i -= 3", true, 3),
                ("i", "i++", false, 0),
                ("i", "i++", false, 1),
                ("i", "i--", false, 0),
                ("i", "i--", true, 1),
            ],
            "{flavor:?}"
        );
        // `i` only ever holds primitives, so no conversion runs user code.
        assert!(parts.gaps.is_empty(), "{flavor:?}: {:?}", parts.gaps);
    }
}

#[test]
#[hardwon("#19309: escaped parameter spelling hid a nested plain write")]
fn escaped_parameter_nested_plain_write_keeps_capture_open() {
    assert!(
        lower_javascript_parts(r"function f(\u006f){function g(){o=1} return g}")
            .iter()
            .flat_map(|p| &p.gaps)
            .any(|g| g.discharge == SemanticGapDischarge::RebindAtCallOrSuspension)
    );
}

#[test]
#[hardwon("#19309: write token length differs from the primitive binding read")]
fn escaped_primitive_write_stays_closed() {
    for flavor in NumericFlavor::ALL {
        let parts = flavor.lower(r"function f() { let i = 0; \u0069 = 1; i++; }");
        assert!(
            !parts
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::Calls
                    && gap.impacts.contains(SemanticGapImpact::CallEvaluation)),
            "{flavor:?}: {:?}",
            parts.gaps
        );
    }
}

#[test]
#[hardwon("#19309: undecodable writes cannot prove a binding holds only primitives")]
fn undecodable_write_keeps_update_conversion_open() {
    let source = r"function f(o) { let i = 0; \u{110000} = o; i++; }";
    for flavor in NumericFlavor::ALL {
        let parts = flavor.lower(source);
        assert!(
            parts
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::Calls
                    && gap.impacts.contains(SemanticGapImpact::CallEvaluation)),
            "{flavor:?}: {source}"
        );
    }
}

#[test]
#[hardwon("#3528: updates of non-primitive bindings need an open conversion-call gap")]
fn js_ts_update_conversion_stays_open_unless_the_binding_holds_only_primitives() {
    let call_gaps = |parts: &ProcedureSemanticsParts| {
        parts
            .gaps
            .iter()
            .filter(|gap| {
                gap.capability == SemanticCapability::Calls
                    && gap.impacts.contains(SemanticGapImpact::CallEvaluation)
            })
            .count()
    };
    for (source, expected) in [
        ("function f() { let i = 0, s = \"a\"; i++; s += 1; }", 0),
        // An object may reach the binding through any one write.
        ("function f(o) { let i = 0; i = o; i++; }", 2),
        (
            "function f(o) { let i = 0; const g = () => { i = o; }; i++; }",
            2,
        ),
        ("function f(o) { let i = 0; i ??= o; i++; }", 2),
        ("function f(o) { let [i] = o; i++; }", 2),
        ("function f(i) { i++; }", 2),
        // Compound assignment keeps one gap at entry and one after operands.
        ("function f(o) { let i = 0; i += o; }", 2),
    ] {
        for flavor in NumericFlavor::ALL {
            let parts = flavor.lower(source);
            assert_eq!(call_gaps(&parts), expected, "{flavor:?}: {source}");
        }
    }
    let source = "let i = 0; function f() { i++; }";
    for flavor in NumericFlavor::ALL {
        let parts = flavor.lower(source);
        assert_eq!(
            call_gaps(&parts),
            2,
            "{flavor:?}: a program binding is writable from other scripts"
        );
    }
}

#[test]
#[hardwon(
    "#21899: a direct eval or with statement can write a binding the primitive proof trusted"
)]
fn dynamic_scope_keeps_update_conversion_open() {
    fn conversion_gaps(parts: &ProcedureSemanticsParts) -> usize {
        parts
            .gaps
            .iter()
            .filter(|gap| {
                gap.capability == SemanticCapability::Calls
                    && gap.impacts.contains(SemanticGapImpact::CallEvaluation)
            })
            .count()
    }
    // The update's own conversion gaps: lower the body with and without it.
    let update_gaps = |flavor: NumericFlavor, body: &str| {
        let lower = |tail: &str| {
            let source = format!("function f(o) {{ let i = 0; {body} {tail} }}");
            conversion_gaps(&flavor.lower(&source))
        };
        lower("i++;") - lower("")
    };
    let javascript_forms = [
        // Control: no dynamic scope keeps the proof (the first case of the
        // update conversion test above).
        ("", 0),
        // An indirect eval cannot see function locals.
        ("(0, eval)(\"i = o\");", 0),
        ("eval(\"i = o\");", 2),
        ("(eval)(\"i = o\");", 2),
        // A sibling closure's eval still writes the shared binding.
        ("function a() { eval(\"i = o\"); }", 2),
        ("with (o) { i++; }", 2),
    ];
    let typescript_forms = [
        ("eval!(\"i = o\");", 2),
        ("(eval<string>)(\"i = o\");", 2),
        ("(eval as any)(\"i = o\");", 2),
    ];
    for flavor in NumericFlavor::ALL {
        for (body, expected) in javascript_forms {
            assert_eq!(update_gaps(flavor, body), expected, "{flavor:?}: {body}");
        }
    }
    for flavor in [NumericFlavor::TypeScript, NumericFlavor::Tsx] {
        for (body, expected) in typescript_forms {
            assert_eq!(update_gaps(flavor, body), expected, "{flavor:?}: {body}");
        }
    }
}

#[test]
#[hardwon("#21899: a runtime instantiation expression dropped its operand during lowering")]
fn runtime_instantiation_expression_lowers_its_operand() {
    for source in [
        "function make() {} function f() { (make())<string>; }",
        "function make() {} function f() { make()<string>; }",
    ] {
        let parts = lower_typescript_source(source);
        let f = parts
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
            .expect("f lowered");
        assert!(
            f.call_sites
                .iter()
                .any(|site| mapped_text(f, source, site.source) == "make()"),
            "{source}: {:?}",
            f.call_sites
        );
    }
}

#[test]
#[hardwon("#21899: an optional chain ended at a runtime instantiation expression")]
fn optional_chain_continues_through_runtime_instantiation_expression() {
    let source = "a?.b<T>.c;";
    let prepared = prepare_typescript_source(source);
    let root = prepared.tree().root_node();
    let member = root
        .named_child(0)
        .and_then(|statement| statement.named_child(0))
        .filter(|node| node.kind() == "member_expression")
        .unwrap_or_else(|| panic!("{}", root.to_sexp()));
    assert!(
        member
            .child_by_field_name("object")
            .is_some_and(|object| object.kind() == "instantiation_expression"),
        "{}",
        root.to_sexp()
    );
    assert!(
        crate::analyzer::js_ts::semantic::syntax::continuous_optional_chain(member),
        "{}",
        root.to_sexp()
    );
}

#[test]
fn module_await_has_valid_async_contract_in_both_dialects() {
    for language in [Language::JavaScript, Language::TypeScript] {
        for (source, module_async) in [
            ("const result = await load();", true),
            ("if (enabled) { await load(); }", true),
            ("const C = class extends (await load()) {};", true),
            ("const C = class { [await load()]() {} };", true),
            ("const task = async () => await load(); use(task);", false),
            ("async function task() { await load(); } use(task);", false),
            ("const result = load();", false),
            ("function f(){return 1} ((f))();", false),
            ("import {f} from './m'; (f)();", false),
        ] {
            let mut parser = tree_sitter::Parser::new();
            let grammar = match language {
                Language::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
                Language::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
                _ => unreachable!(),
            };
            parser.set_language(&grammar).unwrap();
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error());
            let dialect = LanguageDialect::Standard(language);
            let prepared = PreparedSyntaxTree::new(
                PreparedSyntaxSource::Exact(Arc::from(source)),
                tree,
                brokk_bifrost_core::text_utils::compute_line_starts(source),
                dialect,
                PreparedSourceOrigin::Disk,
            );
            let file = ProjectFile::new(std::env::temp_dir(), "module-await.js");
            let lowerer = match language {
                Language::JavaScript => JsTsSemanticLowerer::javascript(),
                Language::TypeScript => JsTsSemanticLowerer::typescript(),
                _ => unreachable!(),
            };
            let outcome = lowerer
                .lower(
                    &file,
                    &prepared,
                    &SemanticBudget::default(),
                    &CancellationToken::default(),
                    &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
                )
                .unwrap();
            let SemanticOutcome::Complete { value, .. } = outcome else {
                panic!("fixture lowering must complete");
            };
            let module_parts = value.iter().find(|p| p.properties.is_synthetic).unwrap();
            assert!(
                module_parts.strict_temporary_census().is_empty(),
                "{language:?}: {source}: {:?}",
                module_parts.strict_temporary_census()
            );
            let identity = lowerer.identity();
            let key = SemanticArtifactKey::new(
                WorkspaceMountId::from_root(file.root()),
                WorkspaceRelativePath::try_from_path(file.rel_path()).unwrap(),
                dialect,
                SourceRevision::Disk {
                    content: ContentIdentity::hash_bytes(source.as_bytes()),
                },
                identity.adapter,
                SemanticIrVersion::current(),
                identity.configuration,
                identity.dependencies,
            );
            let artifact = SemanticArtifact::try_new(key, lowerer.capabilities(), value)
                .unwrap_or_else(|error| panic!("{language:?}: {source}: {error}"));
            let module = artifact
                .procedures()
                .iter()
                .find(|p| p.properties().is_synthetic)
                .unwrap();
            assert_eq!(
                module.properties().is_async,
                module_async,
                "{language:?}: {source}"
            );
        }
    }
}

fn assert_boolean_results_have_strict_temporary_coverage(
    lower: fn(&str) -> Vec<ProcedureSemanticsParts>,
    expected: &str,
) {
    let parts = lower(
        "function f(a, b) { let less = a < b; let eq = a == b; let neg = !a; if (a == b) sink(eq); sink(less, eq, neg); }",
    );
    let f = parts
        .iter()
        .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
        .unwrap();
    assert!(f.values.iter().any(|value| matches!(
        &value.kind,
        SemanticValueKind::LanguageDefined(name) if name.as_ref() == expected
    )));
    assert!(
        f.strict_temporary_census().is_empty(),
        "{:?}",
        f.strict_temporary_census()
    );
}

#[test]
#[hardwon("#17795: JavaScript boolean operator results lacked definitions after #17532")]
fn javascript_boolean_results_have_strict_temporary_coverage() {
    assert_boolean_results_have_strict_temporary_coverage(
        lower_javascript_parts,
        "javascript.boolean_operator_result",
    );
}

#[test]
#[hardwon("#17795: TypeScript boolean operator results lacked definitions after #17532")]
fn typescript_boolean_results_have_strict_temporary_coverage() {
    assert_boolean_results_have_strict_temporary_coverage(
        lower_typescript_source,
        "typescript.boolean_operator_result",
    );
}

#[test]
#[hardwon("#17795: opaque destructuring inputs were consumed without a value gap")]
fn opaque_destructuring_source_has_census_coverage() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower("function f(items) { for (const item of items) { sink(item); } }");
        let f = parts
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
            .unwrap();
        assert!(
            f.strict_temporary_census().is_empty(),
            "{:?}",
            f.strict_temporary_census()
        );
        assert!(
            f.gaps
                .iter()
                .any(|g| g.detail.as_ref() == "destructuring source value is not yet lowered")
        );
        assert!(
            f.gaps
                .iter()
                .any(|g| g.detail.as_ref() == "binder value is not yet lowered")
        );
    }
}

#[test]
#[hardwon(
    "#17176: a bound undefined occurrence must invalidate exact object and array proofs when its alias escapes"
)]
fn undefined_alias_escape_does_not_keep_exact_allocation_proof() {
    for (allocation, read) in [("{ x: 0 }", "obj.x"), ("[{ x: 0 }]", "obj[0].x")] {
        for name in ["alias", "undefined"] {
            let source = format!(
                "function f() {{ const obj = {allocation}; const {name} = obj; mutate({name}); return {read}; }}"
            );
            let parts = lower_javascript_source(&source);
            assert!(
                parts
                    .gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::FieldMemory
                        && gap.kind == SemanticGapKind::Unknown),
                "{source}"
            );
        }
    }
}

#[test]
#[hardwon("#17176: the undefined literal type is not an escape of a same-named value alias")]
fn undefined_literal_type_does_not_invalidate_allocation_proof() {
    for (allocation, read) in [("{ p: 0 }", "obj.p"), ("[{ p: 0 }]", "obj[0].p")] {
        let source = format!(
            "function f() {{ const obj = {allocation}; const undefined = obj; let unused: undefined; return {read}; }}"
        );
        let parts = lower_typescript_source(&source)
            .into_iter()
            .find(|p| p.kind == ProcedureKind::Function)
            .expect("function");
        assert!(
            !parts
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::FieldMemory
                    && gap.kind == SemanticGapKind::Unknown),
            "{source}"
        );
    }
}

fn has_unsupported_capture_gap(source: &str) -> bool {
    lower_javascript_parts(source).iter().any(|procedure| {
        procedure.gaps.iter().any(|gap| {
            gap.capability == SemanticCapability::Captures
                && gap.kind == SemanticGapKind::Unsupported
        })
    })
}

#[test]
#[hardwon(
    "#17175: a hoisted function declaration snapshotted its capture at its declaration, after a call above it had run"
)]
fn hoisted_declaration_capture_stays_unsupported() {
    assert!(has_unsupported_capture_gap(
        r#"
        function outer(request) {
            let name = request;
            send();
            function send() {
                sink(name);
            }
        }
    "#
    ));
}

#[test]
#[hardwon(
    "#17175: an escaped `arguments` store rebinding a parameter left its closure capture stable"
)]
fn escaped_arguments_store_keeps_parameter_capture_unsupported() {
    assert!(has_unsupported_capture_gap(
        r#"
        function outer(request) {
            const send = () => sink(request);
            arguments[0] = "safe";
            send();
        }
    "#
    ));
}

#[test]
#[hardwon(
    "#17175: an escaped assignment to a captured let was invisible to the reassignment index"
)]
fn escaped_local_store_keeps_let_capture_unsupported() {
    assert!(has_unsupported_capture_gap(
        r#"
        function outer(input) {
            let x = "safe";
            const send = () => sink(x);
            x = input;
            send();
        }
    "#
    ));
}

#[test]
#[hardwon(
    "#17175: an escaped shorthand destructuring binder rebinding a captured var was not a write"
)]
fn escaped_shorthand_binder_keeps_var_capture_unsupported() {
    assert!(has_unsupported_capture_gap(
        r#"
        function outer(input) {
            var x = "safe";
            const send = () => sink(x);
            var { x } = { x: input };
            send();
        }
    "#
    ));
}

#[test]
#[hardwon(
    "#17244: a closure under a file-scope declaration omitted its module-scope read as a capture, so the closure was never entered"
)]
fn module_scope_read_is_not_a_capture_and_carries_static_memory_gap() {
    let parts = lower_javascript_parts(
        r#"
        var fs = require("fs");
        function handle(request) {
            const read = function () {
                fs.readFileSync(request);
            };
            read();
        }
        exports.handle = handle;
    "#,
    );
    assert!(
        !parts
            .iter()
            .any(|procedure| procedure.gaps.iter().any(|gap| {
                gap.capability == SemanticCapability::Captures
                    && gap.kind == SemanticGapKind::Unsupported
            })),
        "a module-scope reference is not an omitted capture"
    );
    let module_gaps = parts
        .iter()
        .flat_map(|procedure| &procedure.gaps)
        .filter(|gap| gap.capability == SemanticCapability::StaticMemory)
        .collect::<Vec<_>>();
    assert_eq!(
        module_gaps.len(),
        1,
        "one procedure-scoped StaticMemory gap: {module_gaps:#?}"
    );
    assert!(
        matches!(module_gaps[0].subject, SemanticGapSubject::Procedure),
        "the gap is procedure-scoped: {module_gaps:#?}"
    );
    assert!(
        module_gaps[0].kind == SemanticGapKind::Unsupported
            && module_gaps[0].impacts.contains(SemanticGapImpact::HeapRead)
            && module_gaps[0]
                .impacts
                .contains(SemanticGapImpact::HeapWrite),
        "the procedure gap carries HeapRead+HeapWrite: {module_gaps:#?}"
    );

    // Several module reads and writes in one closure, including destructuring
    // targets, still produce exactly one procedure-scoped gap.
    let mixed = lower_javascript_parts(
        r#"
        var current = "safe.txt";
        var other = "safe.txt";
        function handle(input) {
            const update = function () {
                sink(other);
                current = input;
                ({ other } = { other: input });
                ({ key: current } = { key: input });
                [current] = [input];
                for ({ other } of [input]) {
                    break;
                }
            };
            update();
        }
    "#,
    );
    let mixed_gaps = mixed
        .iter()
        .flat_map(|procedure| &procedure.gaps)
        .filter(|gap| gap.capability == SemanticCapability::StaticMemory)
        .collect::<Vec<_>>();
    assert_eq!(
        mixed_gaps.len(),
        1,
        "one procedure gap covers all its module reads and writes: {mixed_gaps:#?}"
    );
    assert!(
        matches!(mixed_gaps[0].subject, SemanticGapSubject::Procedure)
            && mixed_gaps[0].kind == SemanticGapKind::Unsupported
            && mixed_gaps[0].impacts.contains(SemanticGapImpact::HeapRead)
            && mixed_gaps[0].impacts.contains(SemanticGapImpact::HeapWrite),
        "the mixed closure gap is procedure-scoped with HeapRead+HeapWrite: {mixed_gaps:#?}"
    );

    // A namespace import is the one module binding with a real static load, so
    // a namespace-only read needs no procedure gap.
    let namespace = lower_javascript_parts(
        r#"
        import * as ns from "pkg";
        function handle() {
            const read = function () {
                sink(ns.value);
            };
            read();
        }
        exports.handle = handle;
    "#,
    );
    assert!(
        !namespace.iter().any(|procedure| procedure
            .gaps
            .iter()
            .any(|gap| { gap.capability == SemanticCapability::StaticMemory })),
        "a namespace import read is a static load, not a module-memory gap"
    );

    // A closure created by the module body captures a module binding through
    // its lexical parent; it is not a procedure-scope read.
    let module_closure = lower_javascript_parts(
        r#"
        var current = "safe.txt";
        const read = function () {
            sink(current);
        };
        read();
    "#,
    );
    assert!(
        !module_closure.iter().any(|procedure| procedure
            .gaps
            .iter()
            .any(|gap| { gap.capability == SemanticCapability::StaticMemory })),
        "a module-body-created closure captures through its lexical parent"
    );

    // A module-scope shorthand declaration is a binder the lexical index
    // registers; a closure reading it is a module reference and gets the
    // procedure gap.
    let shorthand_declaration = lower_javascript_parts(
        r#"
        const { current } = config;
        function handle() {
            const read = function () {
                sink(current);
            };
            read();
        }
        exports.handle = handle;
    "#,
    );
    let shorthand_gaps = shorthand_declaration
        .iter()
        .flat_map(|procedure| &procedure.gaps)
        .filter(|gap| gap.capability == SemanticCapability::StaticMemory)
        .collect::<Vec<_>>();
    assert_eq!(
        shorthand_gaps.len(),
        1,
        "the closure reading a shorthand module declaration needs one gap: {shorthand_gaps:#?}"
    );
    assert!(
        matches!(shorthand_gaps[0].subject, SemanticGapSubject::Procedure)
            && shorthand_gaps[0].kind == SemanticGapKind::Unsupported
            && shorthand_gaps[0]
                .impacts
                .contains(SemanticGapImpact::HeapRead)
            && shorthand_gaps[0]
                .impacts
                .contains(SemanticGapImpact::HeapWrite),
        "the shorthand module read gap is procedure-scoped: {shorthand_gaps:#?}"
    );

    // A parameter default executes on every call. A module read there is a
    // module reference even though it is outside the body.
    let parameter_default_module_read = lower_javascript_parts(
        r#"
        var moduleValue = "safe.txt";
        function handle() {
            const read = function (value = moduleValue) {
                sink(value);
            };
            read();
        }
    "#,
    );
    let parameter_default_gaps = parameter_default_module_read
        .iter()
        .flat_map(|procedure| &procedure.gaps)
        .filter(|gap| gap.capability == SemanticCapability::StaticMemory)
        .collect::<Vec<_>>();
    assert_eq!(
        parameter_default_gaps.len(),
        1,
        "a module read in a parameter default needs one procedure gap: {parameter_default_gaps:#?}"
    );
    assert!(
        matches!(
            parameter_default_gaps[0].subject,
            SemanticGapSubject::Procedure
        ) && parameter_default_gaps[0].kind == SemanticGapKind::Unsupported
            && parameter_default_gaps[0]
                .impacts
                .contains(SemanticGapImpact::HeapRead)
            && parameter_default_gaps[0]
                .impacts
                .contains(SemanticGapImpact::HeapWrite),
        "the parameter-default module read gap is procedure-scoped: {parameter_default_gaps:#?}"
    );

    // An outer local read in a parameter default is a capture (or an omitted
    // capture), not a silently producer-less read, and never a module read.
    let parameter_default_capture = lower_javascript_parts(
        r#"
        function handle(request) {
            const read = function (value = request) {
                sink(value);
            };
            read();
        }
    "#,
    );
    assert!(
        !parameter_default_capture.iter().any(|procedure| procedure
            .gaps
            .iter()
            .any(|gap| { gap.capability == SemanticCapability::StaticMemory })),
        "an outer local in a parameter default is not module memory"
    );
    assert!(
        parameter_default_capture.iter().any(|procedure| {
            !procedure.captures.is_empty()
                || procedure.gaps.iter().any(|gap| {
                    gap.capability == SemanticCapability::Captures
                        && gap.kind == SemanticGapKind::Unsupported
                })
        }),
        "an outer local in a parameter default must be captured or omitted"
    );

    // Object-literal shorthand is a value reference spelled
    // `shorthand_property_identifier`, not `identifier`.
    let shorthand_module_read = lower_javascript_parts(
        r#"
        var current = "safe.txt";
        function handle() {
            const read = function () {
                return { current };
            };
            read();
        }
    "#,
    );
    let shorthand_read_gaps = shorthand_module_read
        .iter()
        .flat_map(|procedure| &procedure.gaps)
        .filter(|gap| gap.capability == SemanticCapability::StaticMemory)
        .collect::<Vec<_>>();
    assert_eq!(
        shorthand_read_gaps.len(),
        1,
        "an object-literal shorthand module read needs one procedure gap: {shorthand_read_gaps:#?}"
    );
    assert!(
        matches!(
            shorthand_read_gaps[0].subject,
            SemanticGapSubject::Procedure
        ) && shorthand_read_gaps[0]
            .impacts
            .contains(SemanticGapImpact::HeapRead)
            && shorthand_read_gaps[0]
                .impacts
                .contains(SemanticGapImpact::HeapWrite),
        "the shorthand module read gap is procedure-scoped: {shorthand_read_gaps:#?}"
    );

    // The same shorthand spelling reading an outer local is a capture (or an
    // omitted capture), not a silently producer-less value.
    let shorthand_local_read = lower_javascript_parts(
        r#"
        function handle() {
            const current = "safe.txt";
            const read = function () {
                return { current };
            };
            read();
        }
    "#,
    );
    assert!(
        !shorthand_local_read.iter().any(|procedure| procedure
            .gaps
            .iter()
            .any(|gap| { gap.capability == SemanticCapability::StaticMemory })),
        "an outer local in object-literal shorthand is not module memory"
    );
    assert!(
        shorthand_local_read.iter().any(|procedure| {
            !procedure.captures.is_empty()
                || procedure.gaps.iter().any(|gap| {
                    gap.capability == SemanticCapability::Captures
                        && gap.kind == SemanticGapKind::Unsupported
                })
        }),
        "an outer local in object-literal shorthand must be captured or omitted"
    );

    // Type-only positions are erased at runtime and are not references.
    let parameter_annotation = lower_typescript_source(
        r#"
        var moduleValue = "safe";
        function handle() {
            const read = function (x: typeof moduleValue) {
                return x;
            };
            read("safe");
        }
    "#,
    );
    assert!(
        !parameter_annotation.iter().any(|procedure| procedure
            .gaps
            .iter()
            .any(|gap| { gap.capability == SemanticCapability::StaticMemory })),
        "a typeof type annotation on a parameter is not a module read"
    );
    let body_annotation = lower_typescript_source(
        r#"
        var moduleValue = "safe";
        function handle() {
            const read = function () {
                let y: typeof moduleValue;
                return y;
            };
            read();
        }
    "#,
    );
    assert!(
        !body_annotation.iter().any(|procedure| procedure
            .gaps
            .iter()
            .any(|gap| { gap.capability == SemanticCapability::StaticMemory })),
        "a typeof type annotation in a body is not a module read"
    );
}

#[test]
#[hardwon(
    "#17244: a shadowing parameter or inner var was resolved as the module binding instead of the inner binding"
)]
fn shadowed_module_binding_is_not_a_module_read() {
    let parts = lower_javascript_parts(
        r#"
        var fs = require("fs");
        var path = "index.html";
        function handle(request, fs) {
            const read = function () {
                var path = "safe.txt";
                fs.readFileSync(path);
            };
            read();
        }
        exports.handle = handle;
    "#,
    );
    assert!(
        !parts.iter().any(|procedure| procedure
            .gaps
            .iter()
            .any(|gap| { gap.capability == SemanticCapability::StaticMemory })),
        "shadowed names resolve to their inner bindings, not module scope"
    );
}

#[test]
#[hardwon(
    "#17244: a class field initializer whose body is its arrow value treated the arrow's own local as a module read"
)]
fn field_initializer_body_root_callable_keeps_its_local() {
    let parts = lower_javascript_parts(
        r#"
        function handle() {
            class C {
                field = () => {
                    const x = 1;
                    return x;
                };
            }
            return C;
        }
    "#,
    );
    assert!(
        !parts.iter().any(|procedure| procedure
            .gaps
            .iter()
            .any(|gap| { gap.capability == SemanticCapability::StaticMemory })),
        "the arrow's own local is not a module-scope read"
    );
    let arrow = parts
        .iter()
        .find(|procedure| procedure.kind == ProcedureKind::Lambda)
        .expect("field value arrow");
    // The arrow declares x itself, so it captures nothing from handle; the
    // field initializer only publishes the callable value and captures nothing
    // either.
    assert!(arrow.captures.is_empty(), "{:#?}", arrow.captures);
    assert!(
        !arrow
            .memory_locations
            .iter()
            .any(|location| matches!(location.kind, MemoryLocationKind::Capture { .. })),
        "the arrow owns x locally"
    );
    let initializer = parts
        .iter()
        .find(|procedure| {
            procedure.kind == ProcedureKind::Initializer && !procedure.properties.is_synthetic
        })
        .expect("field initializer");
    assert!(
        initializer.captures.is_empty(),
        "{:#?}",
        initializer.captures
    );

    // An arrow returning an arrow is the same body-root shape: the inner
    // arrow's z is its own local, while x and y are real captures.
    let nested = lower_javascript_parts(
        r#"
        function f(x) {
            const g = (y) => (z) => x + y + z;
        }
    "#,
    );
    assert!(
        !nested.iter().any(|procedure| procedure
            .gaps
            .iter()
            .any(|gap| { gap.capability == SemanticCapability::StaticMemory })),
        "a nested arrow's own locals are not module-scope reads"
    );
}

#[test]
#[hardwon(
    "#17372: a concise body rooted at a nested callable attributed its deferred module read to the enclosing procedure"
)]
fn concise_callable_body_keeps_deferred_module_reads_in_the_inner_procedure() {
    for (body, expected_outer_gap) in [
        ("() => current", false),
        ("() => () => current", false),
        ("function () { return current; }", false),
        ("(() => current)", false),
        ("class { m() { return current; } }", false),
        ("({ m() { return current; } })", false),
        ("class extends current { m() {} }", true),
        ("({ [current]() {} })", true),
        ("current", true),
        ("(use(current), () => 1)", true),
    ] {
        let source = format!("let current = 0; function handle() {{ const make = () => {body}; }}");
        let parts = lower_javascript_parts(&source);
        let outer = parts
            .iter()
            .find(|procedure| procedure.kind == ProcedureKind::Lambda)
            .expect("outer arrow is lowered");
        let has_gap = outer
            .gaps
            .iter()
            .any(|gap| gap.capability == SemanticCapability::StaticMemory);
        assert_eq!(
            has_gap, expected_outer_gap,
            "outer body {body}: {:#?}",
            outer.gaps
        );
        if body.contains("return current") || body.starts_with("() =>") || body == "(() => current)"
        {
            assert!(
                parts
                    .iter()
                    .skip_while(|p| p.id != outer.id)
                    .skip(1)
                    .any(|p| p
                        .gaps
                        .iter()
                        .any(|gap| gap.capability == SemanticCapability::StaticMemory)),
                "nested read must remain visible: {body}"
            );
        }
    }

    for value in ["() => current", "function () { return current; }"] {
        let source = format!("let current = 0; function handle() {{ class C {{ f = {value}; }} }}");
        let parts = lower_javascript_parts(&source);
        let initializer = parts
            .iter()
            .find(|p| p.kind == ProcedureKind::Initializer && !p.properties.is_synthetic)
            .expect("field initializer is lowered");
        assert!(
            !initializer
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::StaticMemory),
            "field value {value}: {:#?}",
            initializer.gaps
        );
        assert!(
            parts.iter().any(|p| p
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::StaticMemory)),
            "the nested callable retains its module read: {value}"
        );
    }

    let parts = lower_javascript_parts(
        "let current = 0; function handle() { const f = (x = current) => x; }",
    );
    let arrow = parts
        .iter()
        .find(|p| p.kind == ProcedureKind::Lambda)
        .expect("arrow with default parameter");
    assert!(
        arrow
            .gaps
            .iter()
            .any(|gap| gap.capability == SemanticCapability::StaticMemory),
        "parameter defaults execute in the procedure"
    );
}

#[test]
#[hardwon(
    "#17372: a concise arrow returning a function captured that function's own this as its outer receiver"
)]
fn concise_callable_body_keeps_receiver_ownership_and_arrow_relay() {
    let parts = lower_javascript_parts(
        "function handle() { const make = () => function () { return this; }; return make; }",
    );
    let outer = parts
        .iter()
        .find(|p| p.kind == ProcedureKind::Lambda)
        .expect("outer arrow");
    assert!(
        !outer
            .memory_locations
            .iter()
            .any(|location| matches!(location.kind, MemoryLocationKind::Capture { .. })),
        "a function expression owns its own receiver"
    );

    for body in ["() => this", "() => () => this"] {
        let source = format!("function handle() {{ const make = () => {body}; return make; }}");
        let parts = lower_javascript_parts(&source);
        let arrows: Vec<_> = parts
            .iter()
            .filter(|p| p.kind == ProcedureKind::Lambda)
            .collect();
        assert_eq!(arrows.len(), if body == "() => this" { 2 } else { 3 });
        for arrow in &arrows {
            assert!(
                arrow
                    .memory_locations
                    .iter()
                    .any(|location| matches!(location.kind, MemoryLocationKind::Capture { .. })),
                "arrow must receive the lexical receiver: {body}"
            );
        }
        for pair in arrows.windows(2) {
            assert!(
                pair[0]
                    .captures
                    .iter()
                    .any(|capture| capture.target == pair[1].id),
                "receiver must relay to the nested arrow: {body}"
            );
        }
    }
}

#[test]
#[hardwon("#18087: module const reads folded before initialization")]
fn const_conditions_require_initialization_before_the_read() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for (source, name, folded) in [
            ("if (ready) { run(); } const ready = true;", "ready", false),
            (
                "function check() { if (ready) { run(); } } check(); const ready = true;",
                "ready",
                false,
            ),
            (
                "const ready = true; function check() { if (ready) { run(); } } check();",
                "ready",
                false,
            ),
            (
                "function check() { const ready = true; if (ready) { run(); } }",
                "ready",
                true,
            ),
            (
                "switch (value) { case 0: const ready = true; case 1: if (ready) { run(); } }",
                "ready",
                false,
            ),
            (
                "const first = true; const ready = first; if (ready) { run(); }",
                "ready",
                true,
            ),
            (
                "const ready = first; const first = true; if (ready) { run(); }",
                "ready",
                false,
            ),
            (
                "export const ready = true; if (ready) { run(); }",
                "ready",
                true,
            ),
            (
                "if (ready) { run(); } export const ready = true;",
                "ready",
                false,
            ),
            (
                "function check() { if (ready) { run(); } } check(); let ready = true;",
                "ready",
                false,
            ),
            (
                "function check() { if (Ready) { run(); } } check(); class Ready {}",
                "Ready",
                false,
            ),
        ] {
            let parts = lower(source);
            let guards: Vec<_> = parts
                .iter()
                .flat_map(|part| {
                    part.guard_facts.iter().filter(move |guard| {
                        let text = mapped_text(part, source, guard.source);
                        text == name || text == format!("({name})")
                    })
                })
                .collect();
            let [guard] = guards.as_slice() else {
                panic!("expected one guard for {source}: {guards:?}");
            };
            if folded {
                assert!(
                    matches!(
                        guard.predicate,
                        GuardPredicate::ConstantBoolean { value: true }
                    ),
                    "{source}: {guard:?}"
                );
                assert!(
                    guard.true_arm.is_some() && guard.false_arm.is_none(),
                    "{source}: {guard:?}"
                );
            } else {
                assert!(
                    !matches!(guard.predicate, GuardPredicate::ConstantBoolean { .. }),
                    "{source}: {guard:?}"
                );
                assert!(
                    guard.true_arm.is_some() && guard.false_arm.is_some(),
                    "{source}: {guard:?}"
                );
            }
        }
    }
}

#[test]
#[hardwon("#19198: comments inside parentheses hid callable and class binding names")]
fn commented_parentheses_keep_binding_locators() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for (plain, commented, expected) in [
            (
                "const handler = (function () { return 1; });",
                "const handler = (/* note */ function () { return 1; });",
                "handler",
            ),
            (
                "const Widget = (class { method() {} });",
                "const Widget = (/* note */ class { method() {} });",
                "Widget",
            ),
            (
                "const fn = (() => 1);",
                "const fn = (/* note */ () => 1);",
                "fn",
            ),
            (
                "const line = (function () {});",
                "const line = (\n // note\n function () {});",
                "line",
            ),
            (
                "const nested = (((function () {})));",
                "const nested = ((/* c1 */ (/* c2 */ function () {})));",
                "nested",
            ),
            (
                "const trailing = (function () {});",
                "const trailing = (function () {} /* t */);",
                "trailing",
            ),
        ] {
            let names = |source| {
                lower(source)
                    .iter()
                    .map(|part| {
                        part.locator
                            .declaration()
                            .segments()
                            .iter()
                            .map(|segment| segment.name().map(str::to_owned))
                            .collect::<Vec<_>>()
                    })
                    .collect::<Vec<_>>()
            };
            let plain_names = names(plain);
            assert!(
                plain_names
                    .iter()
                    .flatten()
                    .any(|name| name.as_deref() == Some(expected)),
                "{plain_names:?}"
            );
            assert_eq!(plain_names, names(commented), "{commented}");
        }
        for source in [
            "const x = (foo, function () {});",
            "const x = (/* note */ foo, function () {});",
        ] {
            let parts = lower(source);
            assert!(parts.len() > 1, "{source}");
            assert!(
                parts
                    .iter()
                    .all(|part| part.locator.declaration().last_segment_name() != Some("x")),
                "{source}"
            );
        }
    }
}
#[test]
#[hardwon("#18956: consumed JS/TS expression results lacked definitions")]
fn selected_expression_results_have_definitions() {
    for (lower, cast, truth) in [
        (
            lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
            "false",
            "true",
        ),
        (
            lower_typescript_source as fn(&str) -> Vec<ProcedureSemanticsParts>,
            "false /* n */ as boolean",
            "true /* n */ as boolean",
        ),
    ] {
        let source = format!(
            r#"
            function f(a, b, c, d, x, y, xs, sink, tag, source) {{
                sink(a && b, a || b, a ?? b, (a && b) || c, a ?? b ?? c);
                sink((false) && x, ({cast}) && x, true && x, 0 ?? x);
                sink((false && x) && y, (a && false) && y, ({cast}) && y);
                sink((a || b) && c, (a ? b : c) && d, !a && b, (1 - 1) && y, !"a" && y, (!a) && y);
                sink((true ?? source()) || c, (({truth}) ?? source()) || c, (({truth}) ?? source()), (0 ?? x) && c, (/* n */ a) || c, (/* n */ a) && c);
                sink((0 ?? x) && source(), (false ?? x) || source(), (1 ?? x) || source(), (/* c */ 0) ?? x);
                sink(... /* n */ xs);
                const guarded = x && x.foo;
                sink(guarded, a ? b : c, a ? (b ? c : a) : b, /abc/, import.meta, import /* c */ .meta);
                sink(...xs); sink((a, (b, c))); tag`a\nb${{x}}`;
            }}
        "#
        );
        let source = if cast.contains(" as ") {
            format!("{source}\nfunction typed(f) {{ return (0 as number) ?? f; }}")
        } else {
            source
        };
        let parts = lower(&source);
        assert!(!parts.is_empty());
        for f in parts.iter().filter(|p| {
            matches!(
                p.locator.declaration().last_segment_name(),
                Some("f" | "typed")
            )
        }) {
            assert!(
                f.strict_temporary_census().is_empty(),
                "{:?}",
                f.strict_temporary_census()
            );
        }
    }
}
#[test]
#[hardwon("#19198: else comments hid the alternative return from CFG lowering and abruptness")]
fn commented_else_returns_do_not_fall_through() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for suffix in ["", " unreachable();"] {
            let sources = [
                format!("function f(flag) {{ if (flag) return 1; else return 2;{suffix} }}"),
                format!(
                    "function f(flag) {{ if (flag) return 1; else /* note */ return 2;{suffix} }}"
                ),
                format!(
                    "function f(flag) {{ if (flag) return 1; else // note\n return 2;{suffix} }}"
                ),
            ];
            let mut baseline = None;
            for source in sources {
                let parts = lower(&source);
                let f = parts
                    .iter()
                    .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
                    .unwrap();
                let entry = f
                    .points
                    .iter()
                    .find(|p| {
                        p.events
                            .iter()
                            .any(|e| matches!(e.effect, SemanticEffect::Entry))
                    })
                    .unwrap()
                    .id;
                let exits = f
                    .points
                    .iter()
                    .filter(|p| {
                        p.events
                            .iter()
                            .any(|e| matches!(e.effect, SemanticEffect::NormalExit))
                    })
                    .map(|p| p.id)
                    .collect::<HashSet<_>>();
                let returns = f
                    .points
                    .iter()
                    .filter(|p| {
                        p.events.iter().any(|e| {
                            matches!(e.effect, SemanticEffect::ProcedureReturn { value: Some(_) })
                        })
                    })
                    .map(|p| p.id)
                    .collect::<HashSet<_>>();
                assert_eq!(returns.len(), 2, "{source}");
                assert_eq!(exits.len(), 1, "{source}");
                let edges = f
                    .control_edges
                    .iter()
                    .map(|e| (e.source_point, e.target_point, e.kind))
                    .collect::<Vec<_>>();
                let mut pending = vec![entry];
                let mut visited = HashSet::default();
                while let Some(point) = pending.pop() {
                    if !visited.insert(point) || returns.contains(&point) {
                        continue;
                    }
                    assert!(!exits.contains(&point), "fallthrough: {source}");
                    pending.extend(
                        f.control_edges
                            .iter()
                            .filter(|e| e.source_point == point)
                            .map(|e| e.target_point),
                    );
                }
                for point in &returns {
                    assert!(
                        f.control_edges
                            .iter()
                            .any(|e| e.target_point == *point && visited.contains(&e.source_point)),
                        "unreachable return: {source}"
                    );
                }
                if let Some(expected) = &baseline {
                    assert_eq!(&edges, expected, "{source}");
                } else {
                    baseline = Some(edges);
                }
            }
        }
    }
}
#[test]
#[hardwon("#18956: value-context short circuits must retain truthiness guards")]
fn selected_expression_retains_truthiness_guard() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower("function f(x) { const y = x && x.foo; return y; }");
        let f = parts
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
            .unwrap();
        assert!(f.guard_facts.iter().any(|guard| matches!(
            guard.predicate,
            GuardPredicate::Truthy { .. }
        ) && guard.true_arm.is_some()
            && guard.false_arm.is_some()));
    }
}

#[test]
#[hardwon("#18956: inner short-circuit continuation must not flow an unselected value")]
fn nested_short_circuit_only_flows_selected_operand() {
    let source = "function f(a, b, c) { return (a && b) || c; }";
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower(source);
        let f = parts
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
            .unwrap();
        let ids = |text| {
            f.values
                .iter()
                .enumerate()
                .filter(|(_, v)| mapped_text(f, source, v.source) == text)
                .map(|(i, _)| ValueId::new(i as u32))
                .collect::<Vec<_>>()
        };
        let a = ids("a");
        let b = ids("b");
        let c = ids("c");
        let result = ids("(a && b) || c");
        assert!(!a.is_empty() && !b.is_empty() && !c.is_empty() && result.len() == 1);
        let flows = f
            .points
            .iter()
            .flat_map(|p| p.events.iter())
            .filter_map(|e| match e.effect {
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source,
                    target,
                } if target == result[0] => Some(source),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(
            !flows.iter().any(|v| a.contains(v)),
            "unselected a reached the outer result: {flows:?}"
        );
        assert!(
            flows.iter().any(|v| b.contains(v)) && flows.iter().any(|v| c.contains(v)),
            "both selected operands must reach the result: {flows:?}"
        );
    }
}

#[test]
#[hardwon("#19170: member updates left consumed results undefined")]
fn member_update_results_are_defined_and_stored() {
    let source = "function f(o, k, sink) { sink(o.v++, ++o.v, o[k]++); }";
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        let parts = flavor.lower(source);
        let offsets = integer_offsets(&parts, source);
        assert!(
            offsets
                .iter()
                .any(|(from, to, neg, n)| *from == "o.v" && *to == "o.v++" && !neg && *n == 0),
            "{offsets:?}"
        );
        assert!(
            offsets
                .iter()
                .any(|(from, to, neg, n)| *from == "o.v" && *to == "++o.v" && !neg && *n == 1),
            "{offsets:?}"
        );
        assert!(
            parts.strict_temporary_census().is_empty(),
            "{:?}",
            parts.strict_temporary_census()
        );
    }
}

#[test]
fn member_update_evaluates_reference_once() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        let source = "function f(getObj, arr, i, sink) { sink(getObj().value++, arr[i++]++, ++(/* c */ arr[i])); }";
        let parts = flavor.lower(source);
        assert_eq!(parts.call_sites.len(), 2, "{:?}", parts.call_sites);
        let (loads, stores) = parts.points.iter().flat_map(|point| &point.events).fold(
            (0, 0),
            |(loads, stores), event| match event.effect {
                SemanticEffect::MemoryLoad { .. } => (loads + 1, stores),
                SemanticEffect::MemoryStore { .. } => (loads, stores + 1),
                _ => (loads, stores),
            },
        );
        assert_eq!((loads, stores), (3, 3));
        assert!(
            parts.strict_temporary_census().is_empty(),
            "{:?}",
            parts.strict_temporary_census()
        );
        let offsets = integer_offsets(&parts, source);
        assert_eq!(
            offsets
                .iter()
                .filter(|(from, to, _, magnitude)| *from == "i" && *to == "i++" && *magnitude == 1)
                .count(),
            1,
            "{offsets:?}"
        );
    }
}

#[test]
fn typed_member_update_wrappers_keep_result_flows() {
    let source = "function f(o, sink) { sink(o.v!++, (o.v as any)++, ++(/* c */ o.v)); }";
    let parts = NumericFlavor::TypeScript.lower(source);
    let offsets = integer_offsets(&parts, source);
    assert!(
        offsets
            .iter()
            .any(|(_, to, _, n)| *to == "o.v!++" && *n == 0),
        "{offsets:?}"
    );
    assert!(
        offsets
            .iter()
            .any(|(_, to, _, n)| *to == "(o.v as any)++" && *n == 0),
        "{offsets:?}"
    );
    assert!(
        offsets
            .iter()
            .any(|(_, to, _, n)| *to == "++(/* c */ o.v)" && *n == 1),
        "{offsets:?}"
    );
    assert!(
        parts.strict_temporary_census().is_empty(),
        "{:?}",
        parts.strict_temporary_census()
    );
}

#[test]
fn member_updates_include_private_and_super_targets() {
    let source = "class C extends B { #x = 1; f(sink) { sink(++this.#x, super.x++); } }";
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower(source);
        let f = parts
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
            .unwrap();
        let offsets = integer_offsets(f, source);
        assert!(
            offsets
                .iter()
                .any(|(_, to, _, n)| *to == "++this.#x" && *n == 1),
            "{offsets:?}"
        );
        let stores = f
            .points
            .iter()
            .flat_map(|p| &p.events)
            .filter(|e| matches!(e.effect, SemanticEffect::MemoryStore { .. }))
            .count();
        assert_eq!(stores, 1);
    }
}

#[test]
fn invalid_update_target_keeps_assignment_gap_and_result() {
    let source = "function f(g, sink) { sink(++(g())); }";
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        let parts = flavor.lower(source);
        assert!(
            parts
                .gaps
                .iter()
                .any(|gap| gap.capability == SemanticCapability::Assignments),
            "{:?}",
            parts.gaps
        );
        assert!(
            integer_offsets(&parts, source)
                .iter()
                .any(|(_, to, _, _)| *to == "++(g())")
        );
    }
}

#[test]
#[hardwon("#19485: indexed updates produced duplicate exceptional gaps rejected by IR validation")]
fn indexed_update_artifacts_pass_validation() {
    for (language, lowerer, lower) in [
        (
            Language::JavaScript,
            JsTsSemanticLowerer::javascript(),
            lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        ),
        (
            Language::TypeScript,
            JsTsSemanticLowerer::typescript(),
            lower_typescript_source,
        ),
    ] {
        for source in [
            "function f(obj, k) { return obj[k]++; }",
            "function f(a, b) { return a[b++]++; }",
            "function f(x) { return x++; }",
            "function f(sink) { const obj = { get x() { return 1; } }; try { obj.x++; } catch { sink(obj.x); } }",
            "class C extends B { f(i) { return super[i++]++; } }",
            "class C extends B { f(i) { super.x++; return this.x; } }",
            "class C extends B { f(i) { super[i++]++; return this[i]; } }",
            "function f(obj, other, i, sink) { try { obj[(other.key, i = 1)]++; } catch { sink(i); } }",
            "function f(obj, k) { return obj[k] += 1; }",
            "function f(obj) { return obj.x++; }",
            "function f() { let a = [1]; return a[0]++; }",
            "function f(obj, state, sink) { try { obj.x++; } catch { sink(state); } }",
            "function f(obj, k, state, sink) { try { obj[k]++; } catch { sink(state); } }",
            "class C extends B { f(k, sink) { sink(super.x++, super[k]++); } }",
        ] {
            let parts = lower(source);
            let f = parts
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
                .unwrap();
            if source.contains("super.") || source.contains("super[") {
                assert!(
                    f.strict_temporary_census().is_empty(),
                    "{language:?}: {:?}",
                    f.strict_temporary_census()
                );
                assert!(
                    f.gaps
                        .iter()
                        .any(|g| g.capability == SemanticCapability::Assignments
                            && g.kind == SemanticGapKind::Unsupported)
                );
                assert!(
                    !f.points
                        .iter()
                        .flat_map(|p| &p.events)
                        .any(|e| matches!(e.effect, SemanticEffect::MemoryStore { .. }))
                );
            } else if source.contains("try { obj")
                && (source.contains("sink(state)") || source.contains("get x()"))
            {
                let store = f
                    .points
                    .iter()
                    .find(|p| {
                        p.events
                            .iter()
                            .any(|e| matches!(e.effect, SemanticEffect::MemoryStore { .. }))
                    })
                    .unwrap();
                let sink = f
                    .call_sites
                    .iter()
                    .find(|call| {
                        mapped_text(f, source, f.values[call.callee.index()].source) == "sink"
                    })
                    .unwrap()
                    .point;
                assert!(
                    f.control_edges
                        .iter()
                        .filter(|e| e.kind == ControlEdgeKind::Exceptional
                            && f.control_edges
                                .iter()
                                .any(|normal| normal.source_point == e.source_point
                                    && normal.target_point == store.id
                                    && normal.kind == ControlEdgeKind::Normal)
                            && !f.points[e.source_point.index()].events.iter().any(
                                |event| matches!(
                                    event.effect,
                                    SemanticEffect::MemoryStore { .. }
                                        | SemanticEffect::ValueFlow { .. }
                                )
                            ))
                        .any(|edge| {
                            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                                edge.target_point,
                                sink,
                                |point, pending| {
                                    pending.extend(
                                        f.control_edges
                                            .iter()
                                            .filter(|e| {
                                                e.source_point == point
                                                    && e.target_point != store.id
                                            })
                                            .map(|e| e.target_point),
                                    );
                                },
                            )
                        }),
                    "{language:?}: {source}"
                );
            }
            if source.contains("super.x++; return") || source.contains("super[i++]++; return") {
                let gap = f
                    .gaps
                    .iter()
                    .find(|g| {
                        g.kind == SemanticGapKind::Unsupported
                            && g.subject == SemanticGapSubject::Point
                            && matches!(
                                g.capability,
                                SemanticCapability::FieldMemory | SemanticCapability::IndexMemory
                            )
                            && g.impacts.contains(SemanticGapImpact::HeapRead)
                    })
                    .unwrap();
                let load = f
                    .points
                    .iter()
                    .find(|p| {
                        p.events
                            .iter()
                            .any(|e| matches!(e.effect, SemanticEffect::MemoryLoad { .. }))
                    })
                    .unwrap();
                assert!(
                    brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                        gap.point,
                        load.id,
                        |point, pending| {
                            pending.extend(
                                f.control_edges
                                    .iter()
                                    .filter(|e| e.source_point == point)
                                    .map(|e| e.target_point),
                            );
                        }
                    ),
                    "{language:?}: {source}"
                );
            }
            let filename = match language {
                Language::JavaScript => "semantic-expression-propagation.js",
                Language::TypeScript => "semantic-parameter-identity.ts",
                _ => unreachable!(),
            };
            let file = ProjectFile::new(std::env::temp_dir(), filename);
            let identity = lowerer.identity();
            let key = SemanticArtifactKey::new(
                WorkspaceMountId::from_root(file.root()),
                WorkspaceRelativePath::try_from_path(file.rel_path()).unwrap(),
                LanguageDialect::Standard(language),
                SourceRevision::Disk {
                    content: ContentIdentity::hash_bytes(source.as_bytes()),
                },
                identity.adapter,
                SemanticIrVersion::current(),
                identity.configuration,
                identity.dependencies,
            );
            let artifact = SemanticArtifact::try_new(key, lowerer.capabilities(), parts)
                .unwrap_or_else(|error| panic!("{language:?}: {source}: {error}"));
            let procedure = artifact
                .procedures()
                .iter()
                .find(|p| p.locator().declaration().last_segment_name() == Some("f"))
                .unwrap();
            if source.contains("super.")
                || source.contains("super[")
                || source.contains("return x++")
            {
                continue;
            }
            assert!(
                procedure
                    .points()
                    .iter()
                    .flat_map(|p| &p.events)
                    .any(|event| matches!(event.effect, SemanticEffect::MemoryStore { .. })),
                "{source}"
            );
        }
    }
}

#[test]
#[hardwon("#19485: invalid optional-chain update targets reached an ordinary memory store")]
fn optional_chain_update_targets_fail_closed_without_a_store() {
    for (language, lowerer, lower) in [
        (
            Language::JavaScript,
            JsTsSemanticLowerer::javascript(),
            lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        ),
        (
            Language::TypeScript,
            JsTsSemanticLowerer::typescript(),
            lower_typescript_source,
        ),
    ] {
        for (source, optional_chain_target) in [
            ("function f(obj) { obj?.x++; return obj.x; }", true),
            (
                "function f(obj, key) { obj?.[key]++; return obj[key]; }",
                true,
            ),
            ("function f(a) { a?.b.c++; return a.b; }", true),
            // Parentheses end the optional chain: the operand is a value and
            // `.c` is an ordinary member, so this stays an ordinary update.
            ("function f(a) { return (a?.b).c++; }", false),
        ] {
            let parts = lower(source);
            let f = parts
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
                .unwrap();
            let stores = f
                .points
                .iter()
                .flat_map(|p| &p.events)
                .filter(|e| matches!(e.effect, SemanticEffect::MemoryStore { .. }))
                .count();
            if optional_chain_target {
                assert_eq!(stores, 0, "{language:?}: {source}");
                let capability = if source.contains("?.[key]") {
                    SemanticCapability::IndexMemory
                } else {
                    SemanticCapability::FieldMemory
                };
                let heap_gap = f
                    .gaps
                    .iter()
                    .find(|g| {
                        g.subject == SemanticGapSubject::Point
                            && g.capability == capability
                            && g.kind == SemanticGapKind::Unsupported
                            && g.impacts.contains(SemanticGapImpact::HeapRead)
                            && g.impacts.contains(SemanticGapImpact::HeapWrite)
                    })
                    .unwrap_or_else(|| {
                        panic!("missing heap gap: {language:?}: {source}: {:?}", f.gaps)
                    });
                let load = f
                    .points
                    .iter()
                    .find(|p| {
                        mapped_text(f, source, p.source)
                            == if source.contains("obj") {
                                if capability == SemanticCapability::IndexMemory {
                                    "obj[key]"
                                } else {
                                    "obj.x"
                                }
                            } else {
                                "a.b"
                            }
                            && p.events
                                .iter()
                                .any(|e| matches!(e.effect, SemanticEffect::MemoryLoad { .. }))
                    })
                    .unwrap_or_else(|| panic!("missing subsequent load: {language:?}: {source}"));
                assert!(
                    brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                        heap_gap.point,
                        load.id,
                        |point, pending| pending.extend(
                            f.control_edges
                                .iter()
                                .filter(|e| e.source_point == point)
                                .map(|e| e.target_point)
                        )
                    ),
                    "heap gap must reach subsequent load: {language:?}: {source}"
                );

                let assignment_gap = f
                    .gaps
                    .iter()
                    .find(|g| {
                        g.subject == SemanticGapSubject::Point
                            && g.capability == SemanticCapability::Assignments
                            && g.kind == SemanticGapKind::Unsupported
                    })
                    .expect("missing assignment gap");
                let successors = f
                    .control_edges
                    .iter()
                    .filter(|edge| edge.source_point == heap_gap.point)
                    .map(|edge| edge.target_point)
                    .collect::<Vec<_>>();
                assert_eq!(
                    successors,
                    vec![assignment_gap.point],
                    "{language:?}: {source}"
                );
                assert!(
                    brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                        assignment_gap.point,
                        load.id,
                        |point, pending| pending.extend(
                            f.control_edges
                                .iter()
                                .filter(|edge| edge.source_point == point)
                                .map(|edge| edge.target_point)
                        )
                    ),
                    "assignment gap must reach subsequent load: {language:?}: {source}"
                );
                assert!(
                    !brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                        heap_gap.point,
                        load.id,
                        |point, pending| pending.extend(
                            f.control_edges
                                .iter()
                                .filter(|edge| edge.source_point == point
                                    && edge.target_point != assignment_gap.point)
                                .map(|edge| edge.target_point)
                        )
                    ),
                    "subsequent load bypasses assignment gap: {language:?}: {source}"
                );
            } else {
                assert_eq!(stores, 1, "{language:?}: {source}");
            }
            let filename = match language {
                Language::JavaScript => "semantic-expression-propagation.js",
                Language::TypeScript => "semantic-parameter-identity.ts",
                _ => unreachable!(),
            };
            let file = ProjectFile::new(std::env::temp_dir(), filename);
            let identity = lowerer.identity();
            let key = SemanticArtifactKey::new(
                WorkspaceMountId::from_root(file.root()),
                WorkspaceRelativePath::try_from_path(file.rel_path()).unwrap(),
                LanguageDialect::Standard(language),
                SourceRevision::Disk {
                    content: ContentIdentity::hash_bytes(source.as_bytes()),
                },
                identity.adapter,
                SemanticIrVersion::current(),
                identity.configuration,
                identity.dependencies,
            );
            SemanticArtifact::try_new(key, lowerer.capabilities(), parts)
                .unwrap_or_else(|error| panic!("{language:?}: {source}: {error}"));
        }
    }
}

#[test]
#[hardwon("#19652: optional-chain assignment targets reached an ordinary memory store")]
fn optional_chain_assignment_targets_fail_closed_without_a_store() {
    for (language, lowerer, lower) in [
        (
            Language::JavaScript,
            JsTsSemanticLowerer::javascript(),
            lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        ),
        (
            Language::TypeScript,
            JsTsSemanticLowerer::typescript(),
            lower_typescript_source,
        ),
    ] {
        for (source, optional_chain_target) in [
            (
                "function f(obj, rhs) { obj?.x = rhs(); return obj.x; }",
                true,
            ),
            (
                "function f(obj, key, rhs) { obj?.[key] = rhs(); return obj[key]; }",
                true,
            ),
            ("function f(a, rhs) { a?.b.c = rhs(); return a.b; }", true),
            (
                "function f(obj, rhs) { obj?.x += rhs(); return obj.x; }",
                true,
            ),
            ("function f(a, rhs) { return (a?.b).c = rhs(); }", false),
            ("function f(a, rhs) { return (a?.b).c += rhs(); }", false),
        ] {
            let parts = lower(source);
            let f = parts
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
                .unwrap();
            assert!(
                !f.call_sites.is_empty(),
                "RHS call missing: {language:?}: {source}"
            );
            let stores = f
                .points
                .iter()
                .flat_map(|p| &p.events)
                .filter(|e| matches!(e.effect, SemanticEffect::MemoryStore { .. }))
                .count();
            if optional_chain_target {
                assert_eq!(stores, 0, "{language:?}: {source}");
                let capability = if source.contains("?.[key]") {
                    SemanticCapability::IndexMemory
                } else {
                    SemanticCapability::FieldMemory
                };
                let heap_gap = f
                    .gaps
                    .iter()
                    .find(|g| {
                        g.subject == SemanticGapSubject::Point
                            && g.capability == capability
                            && g.kind == SemanticGapKind::Unsupported
                            && g.impacts.contains(SemanticGapImpact::HeapRead)
                            && g.impacts.contains(SemanticGapImpact::HeapWrite)
                    })
                    .unwrap_or_else(|| {
                        panic!("missing heap gap: {language:?}: {source}: {:?}", f.gaps)
                    });
                let load = f
                    .points
                    .iter()
                    .find(|p| {
                        mapped_text(f, source, p.source)
                            == if source.contains("obj") {
                                if capability == SemanticCapability::IndexMemory {
                                    "obj[key]"
                                } else {
                                    "obj.x"
                                }
                            } else {
                                "a.b"
                            }
                            && p.events
                                .iter()
                                .any(|e| matches!(e.effect, SemanticEffect::MemoryLoad { .. }))
                    })
                    .unwrap_or_else(|| panic!("missing subsequent load: {language:?}: {source}"));
                assert!(
                    brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                        heap_gap.point,
                        load.id,
                        |point, pending| pending.extend(
                            f.control_edges
                                .iter()
                                .filter(|e| e.source_point == point)
                                .map(|e| e.target_point)
                        )
                    ),
                    "heap gap must reach subsequent load: {language:?}: {source}"
                );

                let assignment_gap = f
                    .gaps
                    .iter()
                    .find(|g| {
                        g.subject == SemanticGapSubject::Point
                            && g.capability == SemanticCapability::Assignments
                            && g.kind == SemanticGapKind::Unsupported
                    })
                    .expect("missing assignment gap");
                let successors = f
                    .control_edges
                    .iter()
                    .filter(|edge| edge.source_point == heap_gap.point)
                    .map(|edge| edge.target_point)
                    .collect::<Vec<_>>();
                assert_eq!(
                    successors,
                    vec![assignment_gap.point],
                    "{language:?}: {source}"
                );
                assert!(
                    brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                        assignment_gap.point,
                        load.id,
                        |point, pending| pending.extend(
                            f.control_edges
                                .iter()
                                .filter(|edge| edge.source_point == point)
                                .map(|edge| edge.target_point)
                        )
                    ),
                    "assignment gap must reach subsequent load: {language:?}: {source}"
                );
                assert!(
                    !brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                        heap_gap.point,
                        load.id,
                        |point, pending| pending.extend(
                            f.control_edges
                                .iter()
                                .filter(|edge| edge.source_point == point
                                    && edge.target_point != assignment_gap.point)
                                .map(|edge| edge.target_point)
                        )
                    ),
                    "subsequent load bypasses assignment gap: {language:?}: {source}"
                );
            } else {
                assert_eq!(stores, 1, "{language:?}: {source}");
            }
            let filename = match language {
                Language::JavaScript => "semantic-expression-propagation.js",
                Language::TypeScript => "semantic-parameter-identity.ts",
                _ => unreachable!(),
            };
            let file = ProjectFile::new(std::env::temp_dir(), filename);
            let identity = lowerer.identity();
            let key = SemanticArtifactKey::new(
                WorkspaceMountId::from_root(file.root()),
                WorkspaceRelativePath::try_from_path(file.rel_path()).unwrap(),
                LanguageDialect::Standard(language),
                SourceRevision::Disk {
                    content: ContentIdentity::hash_bytes(source.as_bytes()),
                },
                identity.adapter,
                SemanticIrVersion::current(),
                identity.configuration,
                identity.dependencies,
            );
            SemanticArtifact::try_new(key, lowerer.capabilities(), parts)
                .unwrap_or_else(|error| panic!("{language:?}: {source}: {error}"));
        }
    }
}

#[test]
#[hardwon("#19652: plain optional-chain assignment read the destination property")]
fn optional_chain_plain_assignment_does_not_read_destination() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for (source, loads, calls) in [
            ("function f(obj, rhs) { obj?.x = rhs(); }", 0, &["rhs"][..]),
            (
                "function f(obj, k, rhs) { obj?.[k()] = rhs(); }",
                0,
                &["k", "rhs"][..],
            ),
            ("function f(a, rhs) { a?.b.c = rhs(); }", 1, &["rhs"][..]),
            ("function f(obj, rhs) { obj?.x += rhs(); }", 1, &["rhs"][..]),
            ("function f(obj) { obj?.x++; }", 1, &[][..]),
        ] {
            let parts = flavor.lower(source);
            let actual = parts
                .points
                .iter()
                .flat_map(|p| &p.events)
                .filter(|e| matches!(e.effect, SemanticEffect::MemoryLoad { .. }))
                .count();
            assert_eq!(actual, loads, "{source}");
            for name in calls {
                assert!(
                    parts.call_sites.iter().any(|call| mapped_text(
                        &parts,
                        source,
                        parts.values[call.callee.index()].source
                    ) == *name),
                    "missing call {name}: {source}"
                );
            }
        }
    }
}

#[test]
#[hardwon("#19485: update operand read failures lost their catch and finally routes")]
fn update_operand_read_abort_reaches_handler_before_index_write() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for (source, update) in [
            (
                "function f(sink) { const obj = { get x() { throw 1; } }; try { obj.x++; } catch { sink(0); } }",
                "obj.x++",
            ),
            (
                "function f(sink) { try { x++; let x = 0; } finally { sink(0); } }",
                "x++",
            ),
            (
                "function f(obj, state, sink) { try { obj.missing.x[(state = 1)]++; } catch { sink(state); } }",
                "obj.missing.x[(state = 1)]++",
            ),
            (
                "function f(obj, other, i, sink) { try { obj[(other.key, i = 1)]++; } catch { sink(i); } }",
                "obj[(other.key, i = 1)]++",
            ),
        ] {
            let parts = flavor.lower(source);
            let sink = parts
                .call_sites
                .iter()
                .find(|call| {
                    mapped_text(&parts, source, parts.values[call.callee.index()].source) == "sink"
                })
                .unwrap()
                .point;
            let reaches = |from, to, excluded| {
                brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                    from,
                    to,
                    |point, pending| {
                        pending.extend(
                            parts
                                .control_edges
                                .iter()
                                .filter(|e| {
                                    e.source_point == point && Some(e.target_point) != excluded
                                })
                                .map(|e| e.target_point),
                        );
                    },
                )
            };
            let index_write = parts
                .points
                .iter()
                .find(|p| {
                    matches!(mapped_text(&parts, source, p.source), "i = 1" | "state = 1")
                        && p.events
                            .iter()
                            .any(|e| matches!(e.effect, SemanticEffect::Assignment { .. }))
                })
                .map(|p| p.id);
            let routes: Vec<_> = parts
                .control_edges
                .iter()
                .filter(|e| {
                    e.kind == ControlEdgeKind::Exceptional
                        && !parts.points[e.source_point.index()]
                            .events
                            .iter()
                            .any(|event| matches!(event.effect, SemanticEffect::MemoryStore { .. }))
                        && mapped_text(&parts, source, parts.points[e.target_point.index()].source)
                            == update
                        && reaches(e.target_point, sink, None)
                })
                .collect();
            assert_eq!(
                routes.len(),
                if update == "x++" { 3 } else { 4 },
                "{source}: {routes:?}"
            );
            if update.starts_with("obj[(") {
                assert!(
                    index_write.is_some(),
                    "missing computed index assignment: {source}"
                );
            }
            if let Some(write) = index_write {
                let entry = parts
                    .points
                    .iter()
                    .find(|p| {
                        p.events
                            .iter()
                            .any(|e| matches!(e.effect, SemanticEffect::Entry))
                    })
                    .unwrap()
                    .id;
                assert!(
                    routes
                        .iter()
                        .any(|e| reaches(entry, e.source_point, Some(write))),
                    "pre-evaluation path missing: {source}"
                );
                assert!(
                    routes
                        .iter()
                        .any(|e| !reaches(entry, e.source_point, Some(write))),
                    "{source}"
                );
            }
        }
    }
}

#[test]
#[hardwon("#19170: member update coercion throws after index side effects")]
fn member_update_coercion_abort_follows_index_write_and_load() {
    let source = "function f(arr, i, sink) { try { arr[i++]++; } catch { sink(i); } }";
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        let parts = flavor.lower(source);
        let entry = parts
            .points
            .iter()
            .find(|p| {
                p.events
                    .iter()
                    .any(|e| matches!(e.effect, SemanticEffect::Entry))
            })
            .unwrap()
            .id;
        let index_write = parts
            .points
            .iter()
            .find(|p| {
                mapped_text(&parts, source, p.source) == "i++"
                    && p.events
                        .iter()
                        .any(|e| matches!(e.effect, SemanticEffect::Assignment { .. }))
            })
            .unwrap()
            .id;
        let member_load = parts
            .points
            .iter()
            .find(|p| {
                p.events
                    .iter()
                    .any(|e| matches!(e.effect, SemanticEffect::MemoryLoad { .. }))
            })
            .unwrap()
            .id;
        let outer_abort = parts
            .control_edges
            .iter()
            .rev()
            .find(|e| {
                e.kind == ControlEdgeKind::Exceptional
                    && mapped_text(&parts, source, parts.points[e.source_point.index()].source)
                        == "arr[i++]++"
                    && !parts.points[e.source_point.index()]
                        .events
                        .iter()
                        .any(|event| matches!(event.effect, SemanticEffect::MemoryStore { .. }))
            })
            .unwrap();
        let sink = parts
            .call_sites
            .iter()
            .find(|call| {
                mapped_text(&parts, source, parts.values[call.callee.index()].source) == "sink"
            })
            .unwrap()
            .point;
        let reaches = |from, to, excluded| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                to,
                |point, pending| {
                    pending.extend(
                        parts
                            .control_edges
                            .iter()
                            .filter(|e| e.source_point == point && Some(e.target_point) != excluded)
                            .map(|e| e.target_point),
                    );
                },
            )
        };
        assert!(
            !reaches(entry, outer_abort.source_point, Some(index_write)),
            "coercion abort bypasses index write"
        );
        assert!(
            !reaches(entry, outer_abort.source_point, Some(member_load)),
            "coercion abort bypasses member load"
        );
        assert!(
            reaches(outer_abort.target_point, sink, None),
            "coercion abort must reach catch sink"
        );
    }
}

#[test]
#[hardwon("#19475: compound coercion throws after index side effects")]
fn compound_assignment_coercion_abort_follows_index_write_and_load() {
    let source = "function f(arr, i, sink) { try { arr[i++] += 1; } catch { sink(i); } }";
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        let parts = flavor.lower(source);
        let entry = parts
            .points
            .iter()
            .find(|p| {
                p.events
                    .iter()
                    .any(|e| matches!(e.effect, SemanticEffect::Entry))
            })
            .unwrap()
            .id;
        let index_write = parts
            .points
            .iter()
            .find(|p| {
                mapped_text(&parts, source, p.source) == "i++"
                    && p.events
                        .iter()
                        .any(|e| matches!(e.effect, SemanticEffect::Assignment { .. }))
            })
            .unwrap()
            .id;
        let member_load = parts
            .points
            .iter()
            .find(|p| {
                p.events
                    .iter()
                    .any(|e| matches!(e.effect, SemanticEffect::MemoryLoad { .. }))
            })
            .unwrap()
            .id;
        // The assignment's entry carries its own exceptional edge for operand
        // reads that throw (#19506); the coercion abort is the one leaving the
        // point that carries the coercion call-effect gap.
        let sink = parts
            .call_sites
            .iter()
            .find(|call| {
                mapped_text(&parts, source, parts.values[call.callee.index()].source) == "sink"
            })
            .unwrap()
            .point;
        let reaches = |from, to, excluded| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                to,
                |point, pending| {
                    pending.extend(
                        parts
                            .control_edges
                            .iter()
                            .filter(|e| e.source_point == point && Some(e.target_point) != excluded)
                            .map(|e| e.target_point),
                    );
                },
            )
        };
        let coercion_point = parts
            .gaps
            .iter()
            .find(|g| {
                g.detail.as_ref()
                    == "augmented-assignment coercion may invoke user code and change state"
                    && !reaches(entry, g.point, Some(index_write))
                    && !reaches(entry, g.point, Some(member_load))
            })
            .unwrap()
            .point;
        let outer_abort = parts
            .control_edges
            .iter()
            .find(|e| e.kind == ControlEdgeKind::Exceptional && e.source_point == coercion_point)
            .unwrap();
        assert!(
            !reaches(entry, outer_abort.source_point, Some(index_write)),
            "coercion abort bypasses index write"
        );
        assert!(
            !reaches(entry, outer_abort.source_point, Some(member_load)),
            "coercion abort bypasses member load"
        );
        assert!(
            reaches(outer_abort.target_point, sink, None),
            "coercion abort must reach catch sink"
        );
    }
}

#[test]
#[hardwon("#19475: compound coercion follows RHS while LHS exceptions precede it")]
fn compound_assignment_coercion_and_operand_exception_order() {
    for op in [
        "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=",
    ] {
        let source = format!(
            "function f(getArr, i, rhs, sink) {{ try {{ getArr()[i] {op} rhs(); }} catch {{ sink(i); }} }}"
        );
        let expression = format!("getArr()[i] {op} rhs()");
        for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
            let parts = flavor.lower(&source);
            let call = |name| {
                parts
                    .call_sites
                    .iter()
                    .find(|c| {
                        mapped_text(&parts, &source, parts.values[c.callee.index()].source) == name
                    })
                    .unwrap()
                    .point
            };
            let lhs = call("getArr");
            let rhs = call("rhs");
            let sink = call("sink");
            let entry = parts
                .points
                .iter()
                .find(|p| {
                    p.events
                        .iter()
                        .any(|e| matches!(e.effect, SemanticEffect::Entry))
                })
                .unwrap()
                .id;
            let lhs_abort = parts
                .control_edges
                .iter()
                .find(|e| e.kind == ControlEdgeKind::Exceptional && e.source_point == lhs)
                .unwrap();
            let reaches = |from, to, excluded| {
                brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                    from,
                    to,
                    |point, pending| {
                        pending.extend(
                            parts
                                .control_edges
                                .iter()
                                .filter(|e| {
                                    e.source_point == point && Some(e.target_point) != excluded
                                })
                                .map(|e| e.target_point),
                        )
                    },
                )
            };
            let coercion_point = parts
                .gaps
                .iter()
                .find(|g| {
                    g.detail.as_ref()
                        == "augmented-assignment coercion may invoke user code and change state"
                        && !reaches(entry, g.point, Some(rhs))
                })
                .unwrap()
                .point;
            let abort = parts
                .control_edges
                .iter()
                .find(|e| {
                    e.kind == ControlEdgeKind::Exceptional && e.source_point == coercion_point
                })
                .unwrap();
            assert!(
                !reaches(entry, abort.source_point, Some(rhs)),
                "{op}: coercion bypasses rhs"
            );
            assert!(
                reaches(lhs_abort.target_point, sink, Some(rhs)),
                "{op}: LHS exception must reach catch without RHS"
            );
            assert!(parts.gaps.iter().any(|g| g.point == abort.source_point
                && g.detail.as_ref()
                    == "augmented-assignment coercion may invoke user code and change state"));
            assert_eq!(
                mapped_text(
                    &parts,
                    &source,
                    parts.points[abort.source_point.index()].source
                ),
                expression,
                "{op}: the coercion abort must leave the whole compound expression"
            );
        }
    }
}

#[test]
#[hardwon("#19475: member compound coercion occurs after RHS and before store")]
fn member_compound_coercion_follows_rhs_and_precedes_store() {
    let source = "function f(o, rhs, sink) { try { o.v *= rhs(); } catch { sink(o); } }";
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        let parts = flavor.lower(source);
        let entry = parts
            .points
            .iter()
            .find(|p| {
                p.events
                    .iter()
                    .any(|e| matches!(e.effect, SemanticEffect::Entry))
            })
            .unwrap()
            .id;
        let rhs = parts
            .call_sites
            .iter()
            .find(|c| mapped_text(&parts, source, parts.values[c.callee.index()].source) == "rhs")
            .unwrap()
            .point;
        let store = parts
            .points
            .iter()
            .find(|p| {
                p.events
                    .iter()
                    .any(|e| matches!(e.effect, SemanticEffect::MemoryStore { .. }))
            })
            .unwrap()
            .id;
        let reaches = |from, to, excluded| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                to,
                |point, pending| {
                    pending.extend(
                        parts
                            .control_edges
                            .iter()
                            .filter(|e| e.source_point == point && Some(e.target_point) != excluded)
                            .map(|e| e.target_point),
                    )
                },
            )
        };
        let coercion_point = parts
            .gaps
            .iter()
            .find(|g| {
                g.detail.as_ref()
                    == "augmented-assignment coercion may invoke user code and change state"
                    && !reaches(entry, g.point, Some(rhs))
            })
            .unwrap()
            .point;
        let abort = parts
            .control_edges
            .iter()
            .find(|e| e.kind == ControlEdgeKind::Exceptional && e.source_point == coercion_point)
            .unwrap();
        assert!(!reaches(entry, abort.source_point, Some(rhs)));
        assert!(!reaches(entry, store, Some(abort.source_point)));
        assert!(reaches(abort.source_point, store, None));
    }
}

#[test]
fn logical_assignments_remain_unsupported_without_coercion() {
    for op in ["&&=", "||=", "??="] {
        let source = format!("function f(x, rhs) {{ try {{ x {op} rhs(); }} catch {{}} }}");
        let expression = format!("x {op} rhs()");
        for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
            let parts = flavor.lower(&source);
            assert!(
                parts
                    .gaps
                    .iter()
                    .any(|g| g.capability == SemanticCapability::NormalControlFlow
                        && g.kind == SemanticGapKind::Unsupported
                        && g.detail.contains("logical assignment operator"))
            );
            assert!(
                !parts
                    .gaps
                    .iter()
                    .any(|g| g.detail.contains("augmented-assignment coercion"))
            );
            assert!(
                !parts
                    .control_edges
                    .iter()
                    .any(|e| e.kind == ControlEdgeKind::Exceptional
                        && mapped_text(
                            &parts,
                            &source,
                            parts.points[e.source_point.index()].source
                        ) == expression)
            );
        }
    }
}

fn assert_catch_body_writes(
    parts: &ProcedureSemanticsParts,
    source: &str,
    writes: &[(&str, &str)],
) {
    let parameter_start = source.find("catch (").unwrap() + "catch (".len();
    let parameter_end = source[parameter_start..].find(") {").unwrap() + parameter_start;
    for (name, expression) in writes {
        let local = parts
            .values
            .iter()
            .find(|value| {
                let span = parts.source_mappings[value.source.index()]
                    .locator
                    .anchor()
                    .span();
                matches!(value.kind, SemanticValueKind::Local)
                    && (span.start_byte() as usize) >= parameter_start
                    && (span.end_byte() as usize) <= parameter_end
                    && mapped_text(parts, source, value.source) == *name
            })
            .unwrap_or_else(|| panic!("missing catch local {name}: {source}"));
        assert!(
            parts.points.iter().any(|point| {
                mapped_text(parts, source, point.source) == *expression
                    && point.events.iter().any(|event| {
                        matches!(event.effect,
                    SemanticEffect::Assignment { target, .. } if target == local.id)
                    })
            }),
            "{expression} must write catch local {name}: {source}"
        );
    }
}

#[test]
#[hardwon("#19484: catch binding body writes acquired spurious lexical gaps")]
fn catch_binding_writes_and_shadowing() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for (parameter, body, expected_gap) in [
            ("e", "e = 2; e++;", false),
            ("e", "{ const e = 1; e = 2; }", true),
            ("e", "{ e = 2; let e; }", true),
        ] {
            let source =
                format!("function f() {{ try {{ throw 1; }} catch ({parameter}) {{ {body} }} }}");
            let parts = flavor.lower(&source);
            let gap = parts.gaps.iter().any(|gap| {
                gap.detail.as_ref() == "lexical assignment may fail before establishing its binding"
            });
            assert_eq!(gap, expected_gap, "{source}: {:?}", parts.gaps);
            if parameter == "e" && !expected_gap {
                assert_catch_body_writes(&parts, &source, &[("e", "e = 2"), ("e", "e++")]);
            }
        }
    }
    // Destructured catch binders have no payload local yet. Body expressions
    // may assign temporaries but do not exercise the lexical-write gap check.
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for (parameter, body, expressions) in [
            ("{ a, b = 1 }", "a = 2; b++;", ["a = 2", "b++"]),
            ("[a]", "a = 2; a++;", ["a = 2", "a++"]),
        ] {
            let source =
                format!("function f() {{ try {{ throw 1; }} catch ({parameter}) {{ {body} }} }}");
            let parts = flavor.lower(&source);
            for expression in expressions {
                let points = parts
                    .points
                    .iter()
                    .filter(|point| mapped_text(&parts, &source, point.source) == expression)
                    .collect::<Vec<_>>();
                assert!(
                    !points.is_empty(),
                    "missing expression {expression}: {source}"
                );
                assert!(
                    points.iter().flat_map(|point| &point.events).all(|event| {
                        match event.effect {
                            SemanticEffect::Assignment { target, .. } => !matches!(
                                parts.values[target.index()].kind,
                                SemanticValueKind::Local
                            ),
                            _ => true,
                        }
                    }),
                    "unexpected local write {expression}: {source}"
                );
            }
        }
    }
    // Defaults are not lowered; this checks the generic destructured catch-entry gap.
    for pattern in ["{ a = b, b }", "{ a = (b = 2), b }"] {
        let source = format!("function f() {{ try {{ throw 1; }} catch ({pattern}) {{ }} }}");
        let parts = NumericFlavor::JavaScript.lower(&source);
        assert!(
            parts.gaps.iter().any(|gap| gap.capability
                == SemanticCapability::ExceptionalControlFlow
                && gap.kind == SemanticGapKind::Unsupported
                && gap.detail.as_ref() == "destructured or unresolved catch binders are not yet lowered with payload identity"),
            "{source}: {:?}",
            parts.gaps
        );
    }
    for ty in ["unknown", "any"] {
        let source =
            format!("function f() {{ try {{ throw 1; }} catch (e: {ty}) {{ e = 2; e++; }} }}");
        let parts = NumericFlavor::TypeScript.lower(&source);
        assert_catch_body_writes(&parts, &source, &[("e", "e = 2"), ("e", "e++")]);
        assert!(
            !parts.gaps.iter().any(|gap| gap.detail.as_ref()
                == "lexical assignment may fail before establishing its binding"),
            "{source}: {:?}",
            parts.gaps
        );
    }
}

#[test]
#[hardwon("#19583: destructured formal writes incorrectly reported lexical gaps")]
fn destructured_formal_writes_and_predicate() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for source in [
            "function f({ n }) { n = 2; n++; }",
            "function f([n]) { n = 2; n++; }",
            "function f({ x: [n = 1] }) { n = 2; n++; }",
            "const f = ({ n }) => (n = 2);",
            "class C { m({ n }) { n = 2; n++; } }",
            "class C { constructor({ n }) { n = 2; n++; } }",
        ] {
            let kind = if source.starts_with("const f") {
                ProcedureKind::Lambda
            } else if source.contains("constructor") {
                ProcedureKind::Constructor
            } else if source.starts_with("class") {
                ProcedureKind::Method
            } else {
                ProcedureKind::Function
            };
            let parts = flavor.lower_kind(source, kind);
            assert!(
                !parts.gaps.iter().any(|gap| gap.detail.as_ref()
                    == "lexical assignment may fail before establishing its binding"),
                "{source}: {:?}",
                parts.gaps
            );
            let local = parts
                .values
                .iter()
                .find(|v| {
                    matches!(v.kind, SemanticValueKind::Local)
                        && mapped_text(&parts, source, v.source) == "n"
                })
                .expect(source);
            assert!(parts.points.iter().flat_map(|p| &p.events).any(|event|
                matches!(event.effect, SemanticEffect::Assignment { target, .. } if target == local.id)), "{source}");
        }
    }
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for (source, kind) in [
            ("function* f({ n }) { n = 2; }", ProcedureKind::Function),
            (
                "async function f({ n }) { n = 2; }",
                ProcedureKind::Function,
            ),
            ("class C { set x({ n }) { n = 2; } }", ProcedureKind::Method),
            ("class C { f = ({ n }) => (n = 2); }", ProcedureKind::Lambda),
            (
                "const f = function({ n }) { n = 2; };",
                ProcedureKind::Function,
            ),
        ] {
            let parts = flavor.lower_kind(source, kind);
            assert!(
                !parts.gaps.iter().any(|gap| gap.detail.as_ref()
                    == "lexical assignment may fail before establishing its binding"),
                "{source}: {:?}",
                parts.gaps
            );
            let local = parts
                .values
                .iter()
                .find(|v| {
                    matches!(v.kind, SemanticValueKind::Local)
                        && mapped_text(&parts, source, v.source) == "n"
                })
                .expect(source);
            assert!(parts.points.iter().flat_map(|p| &p.events).any(|event| matches!(event.effect, SemanticEffect::Assignment { target, .. } if target == local.id)), "{source}");
        }
        let source = "function f({ n }) { { const n = 1; n = 2; } }";
        let parts = flavor.lower(source);
        assert!(
            parts.gaps.iter().any(|gap| gap.detail.as_ref()
                == "lexical assignment may fail before establishing its binding"),
            "{source}"
        );
    }
    let source = "class C { constructor(public x: number) { x = 2; } }";
    let parts = NumericFlavor::TypeScript.lower_kind(source, ProcedureKind::Constructor);
    assert!(
        !parts.gaps.iter().any(|gap| gap.detail.as_ref()
            == "lexical assignment may fail before establishing its binding"),
        "{source}: {:?}",
        parts.gaps
    );
    for source in [
        "function f(...rest) { rest = 2; }",
        "function f(...[n]) { n = 2; }",
        "function f({ n = 1 }) { n = 2; }",
        "const f = ({ n }) => (n = 2);",
    ] {
        let tree = parse_javascript_source(source);
        let root = tree.root_node();
        let formals = first_named_kind(root, "formal_parameters");
        let write = first_named_kind(root, "assignment_expression");
        let name = if source.contains("rest") { "rest" } else { "n" };
        let offset = formals.start_byte()
            + source[formals.start_byte()..formals.end_byte()]
                .find(name)
                .unwrap();
        let binding = root
            .named_descendant_for_byte_range(offset, offset + name.len())
            .unwrap();
        assert!(binding.start_byte() >= formals.start_byte());
        assert!(
            !lexical_write_may_fail(
                root,
                brokk_bifrost_core::analyzer::tree_walk::node_range(binding),
                write
            ),
            "{source}"
        );
    }
    for source in [
        "function f({ n }: { n: number }) { n = 2; n++; }",
        "function f({ n = 1 }: { n?: number }) { n = 2; n++; }",
    ] {
        let parts = NumericFlavor::TypeScript.lower(source);
        let local = parts
            .values
            .iter()
            .find(|v| {
                matches!(v.kind, SemanticValueKind::Local)
                    && mapped_text(&parts, source, v.source) == "n"
            })
            .expect(source);
        assert!(parts.points.iter().flat_map(|p| &p.events).any(|event| matches!(event.effect, SemanticEffect::Assignment { target, .. } if target == local.id)), "{source}");
        assert!(
            !parts.gaps.iter().any(|gap| gap.detail.as_ref()
                == "lexical assignment may fail before establishing its binding"),
            "{source}: {:?}",
            parts.gaps
        );
    }
    {
        let source = "function f({ n = (n = 1) }: { n?: number }) { n = 2; }";
        let mut parser = tree_sitter::Parser::new();
        let grammar = brokk_bifrost_analysis::analyzer::parser_language_for_dialect(
            LanguageDialect::Standard(Language::TypeScript),
        )
        .unwrap();
        parser.set_language(&grammar).unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let formal = first_named_kind(root, "formal_parameters");
        let pattern = first_named_kind(formal, "object_assignment_pattern");
        let binding = pattern.child_by_field_name("left").unwrap();
        let init_write = first_named_kind(
            pattern.child_by_field_name("right").unwrap(),
            "assignment_expression",
        );
        let body = first_named_kind(root, "statement_block");
        let body_write = first_named_kind(body, "assignment_expression");
        let range = brokk_bifrost_core::analyzer::tree_walk::node_range(binding);
        assert!(lexical_write_may_fail(root, range, init_write));
        assert!(!lexical_write_may_fail(root, range, body_write));
    }
    for source in [
        "function f({ a = (b = 1), b }) {}",
        "function f({ a = (a = 1) }) {}",
        "function f({ [n = 1]: x }, n) {}",
        "function f(x = (() => { n = 2; })(), { n } = o) {}",
    ] {
        let tree = parse_javascript_source(source);
        let root = tree.root_node();
        let formals = first_named_kind(root, "formal_parameters");
        let write = first_named_kind(formals, "assignment_expression");
        let name = if source.contains("b = 1") {
            "b"
        } else if source.contains("a = 1") {
            "a"
        } else {
            "n"
        };
        let offset = if source.contains("a = (a = 1)") {
            source.find("a = (").unwrap()
        } else {
            source.rfind(name).unwrap()
        };
        let binding = root
            .named_descendant_for_byte_range(offset, offset + name.len())
            .unwrap();
        assert!(
            lexical_write_may_fail(
                root,
                brokk_bifrost_core::analyzer::tree_walk::node_range(binding),
                write
            ),
            "{source}"
        );
    }
}

#[test]
#[hardwon("#19484: destructured catch bindings are established for body writes")]
fn destructured_catch_binding_write_predicate() {
    for (source, names) in [
        (
            "function f() { try { throw 1; } catch ({ a, b = 1 }) { a = 2; b++; } }",
            &["a", "b"][..],
        ),
        (
            "function f() { try { throw 1; } catch ([a]) { a = 2; a++; } }",
            &["a", "a"][..],
        ),
    ] {
        let tree = parse_javascript_source(source);
        let root = tree.root_node();
        let handler = first_named_kind(root, "catch_clause");
        let parameter = handler.child_by_field_name("parameter").unwrap();
        let body = handler.child_by_field_name("body").unwrap();
        let binding = |name: &str| {
            let mut pending = vec![parameter];
            while let Some(node) = pending.pop() {
                if node.named_child_count() == 0
                    && node.utf8_text(source.as_bytes()).unwrap() == name
                {
                    return brokk_bifrost_core::analyzer::tree_walk::node_range(node);
                }
                pending.extend(named_children(node).into_iter().rev());
            }
            panic!("missing binding {name}: {source}");
        };
        for (name, kind) in names
            .iter()
            .zip(["assignment_expression", "update_expression"])
        {
            let write = first_named_kind(body, kind);
            assert!(
                !lexical_write_may_fail(root, binding(name), write),
                "{name}: {source}"
            );
        }
    }

    let source = "function f() { try { throw 1; } catch ({ a = (a = 1) }) { a = 2; } a = 3; }";
    let tree = parse_javascript_source(source);
    let root = tree.root_node();
    let handler = first_named_kind(root, "catch_clause");
    let parameter = handler.child_by_field_name("parameter").unwrap();
    let pattern = first_named_kind(parameter, "object_assignment_pattern");
    let binding = pattern.child_by_field_name("left").unwrap();
    let initializer_write = first_named_kind(
        pattern.child_by_field_name("right").unwrap(),
        "assignment_expression",
    );
    assert!(lexical_write_may_fail(
        root,
        brokk_bifrost_core::analyzer::tree_walk::node_range(binding),
        initializer_write
    ));
    let outside = root
        .named_descendant_for_byte_range(
            source.rfind("a = 3").unwrap(),
            source.rfind("a = 3").unwrap() + "a = 3".len(),
        )
        .unwrap();
    assert!(lexical_write_may_fail(
        root,
        brokk_bifrost_core::analyzer::tree_walk::node_range(binding),
        outside
    ));
}

#[test]
#[hardwon("#19170: parenthesized identifier updates bypassed lexical write checks")]
fn wrapped_updates_preserve_lexical_write_checks() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for (declaration, target, expected_gap) in [
            ("const", "n", true),
            ("const", "(n)", true),
            ("let", "n", false),
            ("let", "(n)", false),
        ] {
            let source =
                format!("function f(sink) {{ {declaration} n = 1; {target}++; sink(n); }}");
            let parts = flavor.lower(&source);
            let gap = parts.gaps.iter().any(|gap| {
                gap.capability == SemanticCapability::LocalFlow
                    && gap.kind == SemanticGapKind::Unsupported
            });
            assert_eq!(gap, expected_gap, "{source}: {:?}", parts.gaps);
            assert!(
                parts
                    .points
                    .iter()
                    .flat_map(|p| &p.events)
                    .any(|e| matches!(e.effect, SemanticEffect::Assignment { value, .. }
                        if matches!(&parts.values[value.index()].kind, SemanticValueKind::LanguageDefined(name) if name.as_ref() == "js.update.write"))),
                "{source}"
            );
        }
    }
}

#[test]
#[hardwon("#19170: a member update store may throw after the read and coercion")]
fn member_update_store_keeps_abrupt_completion_gap() {
    for source in [
        "function f(obj, sink) { try { obj.x++; } catch { sink(obj.x); } }",
        "function f(obj, k, sink) { try { obj[k]++; } catch { sink(obj[k]); } }",
        "class C { #x = 1; f(sink) { try { this.#x++; } catch { sink(this.#x); } } }",
    ] {
        for lower in [
            lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
            lower_typescript_source,
        ] {
            let parts = lower(source);
            let f = parts
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
                .unwrap();
            let store = f
                .points
                .iter()
                .find(|p| {
                    p.events
                        .iter()
                        .any(|e| matches!(e.effect, SemanticEffect::MemoryStore { .. }))
                })
                .unwrap();
            assert!(
                f.gaps.iter().any(|gap| f
                    .control_edges
                    .iter()
                    .any(|e| e.source_point == gap.point
                        && e.target_point == store.id
                        && e.kind == ControlEdgeKind::Normal)
                    && gap.capability == SemanticCapability::ExceptionalControlFlow
                    && gap.kind == SemanticGapKind::Unsupported
                    && matches!(
                        gap.detail.as_ref(),
                        "implicit exceptions from member update stores are not yet lowered"
                            | "implicit exceptions from indexed stores are not yet lowered"
                    )),
                "{source}: {:?}",
                f.gaps
            );
            let load = f
                .points
                .iter()
                .find(|p| {
                    p.events
                        .iter()
                        .any(|e| matches!(e.effect, SemanticEffect::MemoryLoad { .. }))
                })
                .unwrap();
            let update_text = mapped_text(f, source, store.source);
            let coercion = f
                .control_edges
                .iter()
                .rev()
                .find(|e| {
                    e.kind == ControlEdgeKind::Exceptional
                        && mapped_text(f, source, f.points[e.source_point.index()].source)
                            == update_text
                        && f.control_edges.iter().any(|edge| {
                            edge.source_point == e.source_point
                                && edge.target_point == store.id
                                && edge.kind == ControlEdgeKind::Normal
                        })
                })
                .unwrap()
                .source_point;
            let reaches = |from, to| {
                brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                    from,
                    to,
                    |point, pending| {
                        pending.extend(
                            f.control_edges
                                .iter()
                                .filter(|e| {
                                    e.source_point == point
                                        && e.kind != ControlEdgeKind::Exceptional
                                })
                                .map(|e| e.target_point),
                        )
                    },
                )
            };
            assert!(
                reaches(load.id, coercion) && reaches(coercion, store.id),
                "{source}"
            );
        }
    }
}

#[test]
#[hardwon(
    "#19475: operand reads that throw lost their route when the coercion abort moved past the entry"
)]
fn compound_operand_read_failure_leaves_from_entry_before_operand_effects() {
    let source = "function f(o) { let x = 0; try { o.v += (x = 1); } catch { return x; } }";
    let expression = "o.v += (x = 1);";
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        let parts = flavor.lower(source);
        let entry = parts
            .points
            .iter()
            .find(|p| {
                p.events
                    .iter()
                    .any(|e| matches!(e.effect, SemanticEffect::Entry))
            })
            .unwrap()
            .id;
        let operand_write = parts
            .points
            .iter()
            .find(|p| {
                mapped_text(&parts, source, p.source) == "x = 1"
                    && p.events
                        .iter()
                        .any(|e| matches!(e.effect, SemanticEffect::Assignment { .. }))
            })
            .unwrap()
            .id;
        let handler = parts
            .points
            .iter()
            .find(|p| mapped_text(&parts, source, p.source) == "{ return x; }")
            .unwrap()
            .id;
        let coercion_detail = "augmented-assignment coercion may invoke user code and change state";
        // Normal edges only: an abort point is itself reached by an exceptional
        // edge, so a route's own continuation must not count as a route.
        let normal_reaches = |from, to, excluded| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                to,
                |point, pending| {
                    pending.extend(
                        parts
                            .control_edges
                            .iter()
                            .filter(|e| {
                                e.source_point == point
                                    && e.kind != ControlEdgeKind::Exceptional
                                    && Some(e.target_point) != excluded
                            })
                            .map(|e| e.target_point),
                    )
                },
            )
        };
        let reaches = |from, to, excluded| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                to,
                |point, pending| {
                    pending.extend(
                        parts
                            .control_edges
                            .iter()
                            .filter(|e| e.source_point == point && Some(e.target_point) != excluded)
                            .map(|e| e.target_point),
                    )
                },
            )
        };
        // A read that throws inside the operands leaves from the assignment's
        // entry, where the operand write has not run yet: the handler sees
        // `x` still 0.
        let pre_operand_routes: Vec<_> = parts
            .control_edges
            .iter()
            .filter(|e| {
                e.kind == ControlEdgeKind::Exceptional
                    && normal_reaches(entry, e.source_point, Some(operand_write))
                    && reaches(e.target_point, handler, Some(operand_write))
            })
            .collect();
        assert_eq!(
            pre_operand_routes.len(),
            1,
            "{flavor:?}: exactly one pre-operand route must reach the handler"
        );
        assert!(
            parts.gaps.iter().any(|g| {
                g.point == pre_operand_routes[0].source_point
                    && g.capability == SemanticCapability::Calls
                    && g.kind == SemanticGapKind::Unknown
                    && g.impacts.contains(SemanticGapImpact::CallEvaluation)
                    && g.detail.as_ref() == coercion_detail
            }),
            "{flavor:?}: operand exception entry must carry the Calls gap"
        );
        assert_eq!(
            mapped_text(
                &parts,
                source,
                parts.points[pre_operand_routes[0].source_point.index()].source
            ),
            expression
        );
        // The operator's own coercion still leaves after both operands.
        let post_operand_routes: Vec<_> = parts
            .control_edges
            .iter()
            .filter(|e| {
                e.kind == ControlEdgeKind::Exceptional
                    && normal_reaches(entry, e.source_point, None)
                    && !normal_reaches(entry, e.source_point, Some(operand_write))
                    && reaches(e.target_point, handler, None)
            })
            .collect();
        assert_eq!(
            post_operand_routes.len(),
            2,
            "{flavor:?}: coercion and store routes must reach the handler"
        );
        assert!(parts.gaps.iter().any(|g| {
            post_operand_routes
                .iter()
                .any(|route| g.point == route.source_point)
                && g.capability == SemanticCapability::Calls
                && g.kind == SemanticGapKind::Unknown
                && g.impacts.contains(SemanticGapImpact::CallEvaluation)
                && g.detail.as_ref() == coercion_detail
        }));
    }
}

#[test]
#[hardwon("#19168: subsequent reads of omitted captures had no producer")]
fn omitted_capture_reads_share_an_incomplete_input() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for source in [
            "function outer() { let v = 0; const f = () => { sink2(v); sink(v); }; v = 1; return f; }",
            "function outer(undefined) { const f = () => { sink2(undefined); sink(undefined); }; undefined = 1; return f; }",
        ] {
            let parts = lower(source);
            let closures: Vec<_> = parts
                .iter()
                .filter(|p| {
                    p.gaps.iter().any(|g| {
                        g.capability == SemanticCapability::Captures
                            && matches!(g.subject, SemanticGapSubject::Value(_))
                    })
                })
                .collect();
            assert_eq!(closures.len(), 1, "{parts:#?}");
            let p = closures[0];
            let input = p
                .gaps
                .iter()
                .find_map(|g| {
                    if g.capability == SemanticCapability::Captures {
                        if let SemanticGapSubject::Value(v) = g.subject {
                            Some(v)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
                .unwrap();
            assert_eq!(p.values[input.index()].kind, SemanticValueKind::Local);
            let reads: Vec<_> = p
                .points
                .iter()
                .flat_map(|point| &point.events)
                .filter_map(|event| match event.effect {
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local,
                        source,
                        target,
                    } if source == input => Some(target),
                    _ => None,
                })
                .collect();
            assert_eq!(reads.len(), 2, "{p:#?}");
            assert_ne!(reads[0], reads[1]);
            for read in &reads {
                assert_eq!(
                    p.gaps
                        .iter()
                        .filter(|g| g.capability == SemanticCapability::Captures
                            && g.kind == SemanticGapKind::Unsupported
                            && g.subject == SemanticGapSubject::Value(*read))
                        .count(),
                    1,
                    "{source}: {p:#?}"
                );
            }
            for call in &p.call_sites {
                if ["sink2", "sink"].contains(&mapped_text(
                    p,
                    source,
                    p.values[call.callee.index()].source,
                )) {
                    assert!(reads.contains(&call.arguments[0].value), "{source}: {p:#?}");
                }
            }
            let later_sink = p
                .call_sites
                .iter()
                .find(|call| mapped_text(p, source, p.values[call.callee.index()].source) == "sink")
                .expect("later sink call");
            assert!(
                reads.contains(&later_sink.arguments[0].value),
                "{source}: {p:#?}"
            );
            assert!(
                p.strict_temporary_census().is_empty(),
                "{:?}",
                p.strict_temporary_census()
            );
        }
    }
}

#[test]
#[hardwon("#19168: omitted capture reads must preserve lexical identity and write behavior")]
fn omitted_capture_read_controls() {
    for (lower, language) in [
        (
            lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
            Language::JavaScript,
        ),
        (lower_typescript_source, Language::TypeScript),
    ] {
        for source in [
            "function outer() { let v=0; const f=()=>{ v=clean(); sink(v); v++; }; v=1; return f; }",
            "function outer() { var v; var v; const f=()=>{ sink(v); sink(v); }; v=1; return f; }",
            "function outer() { let v=0; const f=()=>{ v(); sink(v); }; v=1; return f; }",
        ] {
            let parts = lower(source);
            let closure = parts
                .iter()
                .find(|p| {
                    p.gaps.iter().any(|g| {
                        g.detail.starts_with("closure capture is mutable")
                            && matches!(g.subject, SemanticGapSubject::Value(_))
                    })
                })
                .expect("omitted capture");
            let input = closure
                .gaps
                .iter()
                .find_map(|g| match g.subject {
                    SemanticGapSubject::Value(v)
                        if g.detail.starts_with("closure capture is mutable") =>
                    {
                        Some(v)
                    }
                    _ => None,
                })
                .unwrap();
            let flows: Vec<_> = closure
                .points
                .iter()
                .flat_map(|p| &p.events)
                .filter_map(|e| match e.effect {
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local,
                        source,
                        target,
                    } if source == input => Some(target),
                    _ => None,
                })
                .collect();
            assert!(!flows.is_empty(), "{source}: {closure:#?}");
            for read in &flows {
                assert_eq!(
                    closure
                        .gaps
                        .iter()
                        .filter(|g| g.capability == SemanticCapability::Captures
                            && g.kind == SemanticGapKind::Unsupported
                            && g.subject == SemanticGapSubject::Value(*read))
                        .count(),
                    1,
                    "{source}: {closure:#?}"
                );
            }
            assert!(!closure.points.iter().flat_map(|p| &p.events).any(
                |e| matches!(e.effect, SemanticEffect::Assignment { target, .. } if target == input)
            ));
            if source.contains("v++") {
                assert!(
                    closure
                        .gaps
                        .iter()
                        .any(|g| g.capability == SemanticCapability::Assignments)
                );
            }
            if source.contains("v()") {
                assert!(
                    flows
                        .iter()
                        .any(|v| closure.values[v.index()].kind == SemanticValueKind::Callable)
                );
            }
            if source.contains("var v; var v;") {
                // Each redeclaration has its own omitted input; a read still
                // gets exactly one flow from one of them, not one per range.
                let inputs: Vec<_> = closure
                    .gaps
                    .iter()
                    .filter_map(|g| match g.subject {
                        SemanticGapSubject::Value(v)
                            if g.detail.starts_with("closure capture is mutable")
                                && !flows.contains(&v) =>
                        {
                            Some(v)
                        }
                        _ => None,
                    })
                    .collect();
                let input_flows = closure
                    .points
                    .iter()
                    .flat_map(|p| &p.events)
                    .filter(|e| {
                        matches!(e.effect, SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            source,
                            ..
                        } if inputs.contains(&source))
                    })
                    .count();
                assert_eq!(input_flows, 2, "{source}: {closure:#?}");
                let lowerer = match language {
                    Language::JavaScript => JsTsSemanticLowerer::javascript(),
                    Language::TypeScript => JsTsSemanticLowerer::typescript(),
                    _ => unreachable!(),
                };
                let filename = match language {
                    Language::JavaScript => "semantic-expression-propagation.js",
                    Language::TypeScript => "semantic-parameter-identity.ts",
                    _ => unreachable!(),
                };
                let file = ProjectFile::new(std::env::temp_dir(), filename);
                let identity = lowerer.identity();
                let key = SemanticArtifactKey::new(
                    WorkspaceMountId::from_root(file.root()),
                    WorkspaceRelativePath::try_from_path(file.rel_path()).unwrap(),
                    LanguageDialect::Standard(language),
                    SourceRevision::Disk {
                        content: ContentIdentity::hash_bytes(source.as_bytes()),
                    },
                    identity.adapter,
                    SemanticIrVersion::current(),
                    identity.configuration,
                    identity.dependencies,
                );
                SemanticArtifact::try_new(key, lowerer.capabilities(), parts)
                    .unwrap_or_else(|error| panic!("{language:?}: {source}: {error}"));
            }
        }
    }
}

#[test]
#[hardwon("#19168: omitted inputs must follow lexical bindings and preserve namespace loads")]
fn omitted_capture_shadow_relay_and_namespace_controls() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        let parts = lower(
            "function outer() { let v=0; const f=()=>{ sink(v); { const v=1; sink(v); } return ()=>sink(v); }; v=2; return f; }",
        );
        let closures: Vec<_> = parts
            .iter()
            .filter(|p| {
                p.gaps
                    .iter()
                    .any(|g| g.detail.starts_with("closure capture is mutable"))
            })
            .collect();
        assert_eq!(closures.len(), 2, "{parts:#?}");
        for p in &closures {
            let input = p
                .gaps
                .iter()
                .find_map(|g| match g.subject {
                    SemanticGapSubject::Value(v)
                        if g.detail.starts_with("closure capture is mutable") =>
                    {
                        Some(v)
                    }
                    _ => None,
                })
                .unwrap();
            let flows: Vec<_> = p
                .points
                .iter()
                .flat_map(|pt| &pt.events)
                .filter_map(|e| match e.effect {
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local,
                        source,
                        target,
                    } if source == input => Some(target),
                    _ => None,
                })
                .collect();
            assert_eq!(flows.len(), 1, "{p:#?}");
        }
        for source in [
            "import * as ns from './m'; const f = () => ns.foo;",
            r"import * as ns from './m'; const \u0061 = 1; const f = () => ns.foo;",
        ] {
            let ns = lower(source);
            assert!(ns.iter().any(|p| p.points.iter().flat_map(|pt| &pt.events).any(|e| matches!(e.effect, SemanticEffect::MemoryLoad { location, .. } if matches!(p.memory_locations[location.index()].kind, MemoryLocationKind::Static { .. })))), "{source}: {ns:#?}");
        }
        let escaped = lower(r"import * as \u006e\u0073 from './m'; const f = () => ns.foo;");
        assert!(escaped.iter().any(|p| p.kind == ProcedureKind::Lambda));
        assert!(!escaped.iter().any(|p| p.points.iter().flat_map(|pt| &pt.events).any(|e| matches!(e.effect, SemanticEffect::MemoryLoad { location, .. } if matches!(p.memory_locations[location.index()].kind, MemoryLocationKind::Static { .. })))), "{escaped:#?}");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#20286: JavaScript formal-parameter emission ignored cancellation"
)]
fn formal_parameter_emission_honors_cancellation() {
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use std::sync::Arc;
    let params = (0..20)
        .map(|i| format!("p{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let source: Arc<str> = format!("function f({params}) {{}}").into();
    let file = ProjectFile::new(std::env::temp_dir(), "C.js");
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source.as_ref(), None).unwrap();
    let prepared = PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(Arc::clone(&source)),
        tree,
        brokk_bifrost_core::text_utils::compute_line_starts(&source),
        LanguageDialect::for_path(Language::JavaScript, file.rel_path()),
        PreparedSourceOrigin::Disk,
    );
    let lower = |token: &CancellationToken| {
        JsTsSemanticLowerer::javascript()
            .lower(
                &file,
                &prepared,
                &SemanticBudget::default(),
                token,
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .unwrap()
    };
    assert!(matches!(
        lower(&CancellationToken::default()),
        SemanticOutcome::Complete { .. }
    ));
    assert!(
        (1..10000).any(
            |checks| matches!(lower(&CancellationToken::cancel_after_checks_for_test(checks)),
        SemanticOutcome::Cancelled { work, .. } if (5..15).contains(&work.values))
        ),
        "cancellation must stop after some but before all 20 formal values are emitted"
    );
}

#[test]
#[hardwon("#21808: module-level const read made the JS procedure unsupported since #17411")]
fn module_primitive_literal_reads_keep_exception_paths() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for literal in [
            "'/srv/uploads'",
            "`/srv/uploads`",
            "1",
            "-1",
            "true",
            "false",
            "null",
        ] {
            let source = format!(
                "const UPLOAD_DIR={literal}; function g(){{try {{ const y=UPLOAD_DIR; sink({{UPLOAD_DIR}}); }} catch(e) {{sink(source())}} }}"
            );
            let parts = lower(&source);
            let g = parts
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("g"))
                .unwrap();
            assert!(
                !g.gaps
                    .iter()
                    .any(|gap| gap.detail.as_ref() == "module binding read has no modeled value"),
                "{source}: {:?}",
                g.gaps
            );
            assert!(
                g.values
                    .iter()
                    .any(|v| matches!(v.kind, SemanticValueKind::Constant)),
                "{source}"
            );
            assert!(
                g.control_edges
                    .iter()
                    .any(|edge| edge.kind == ControlEdgeKind::Exceptional),
                "{source}"
            );
        }
        for source in [
            "const fs=require('fs'); const path=require('path'); const UPLOAD_DIR='/srv/uploads'; function argumentAsContent(){const note=process.argv[2]; fs.writeFileSync(path.join(UPLOAD_DIR,'notes.txt'),note)} module.exports={argumentAsContent};",
            "const UPLOAD_DIR='/srv/uploads'; export function g(){return UPLOAD_DIR}",
            "const UPLOAD_DIR='/srv/uploads'; function g(){return ()=>UPLOAD_DIR}",
        ] {
            let parts = lower(source);
            assert!(!parts.iter().filter(|p| !p.properties.is_synthetic).any(|p| p.gaps.iter().any(|gap| gap.detail.as_ref() == "module binding read has no modeled value" && matches!(gap.subject, SemanticGapSubject::Value(v) if mapped_text(p, source, p.values[v.index()].source) == "UPLOAD_DIR"))), "{source}: {parts:?}");
            assert!(
                !parts
                    .iter()
                    .filter(|p| p.lexical_parent.is_some())
                    .any(|p| p
                        .gaps
                        .iter()
                        .any(|gap| gap.capability == SemanticCapability::StaticMemory)),
                "{source}: {parts:?}"
            );
        }
        for initializer in ["source()", "{}", "[]", "`${x}`", "undefined"] {
            let source = format!("const a={initializer}; function g(){{sink(a)}}");
            let parts = lower(&source);
            let g = parts
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("g"))
                .unwrap();
            assert!(
                g.gaps
                    .iter()
                    .any(|gap| gap.detail.as_ref() == "module binding read has no modeled value"),
                "{source}: {:?}",
                g.gaps
            );
        }
        let source = "const a='safe'; function outer(){return ()=>{sink(a); a=source()}}";
        let parts = lower(source);
        assert!(
            parts.iter().any(|p| p.lexical_parent.is_some()
                && p.gaps
                    .iter()
                    .any(|g| g.capability == SemanticCapability::StaticMemory)),
            "{parts:?}"
        );
    }
}

#[test]
#[hardwon("#21808: module-level const read made the JS procedure unsupported since #17411")]
fn module_const_tdz_edges_reach_catch_in_functions_and_closures() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for source in [
            "const a='safe'; function g(){try{const y=a}catch(e){sink(source())}}",
            "const a='safe'; function outer(){return ()=>{try{const y=a}catch(e){sink(source())}}}",
        ] {
            let parts = lower(source);
            let p = parts
                .iter()
                .find(|p| {
                    p.call_sites.iter().any(|call| {
                        mapped_text(p, source, p.values[call.callee.index()].source) == "sink"
                    })
                })
                .unwrap();
            let read = p.points.iter().find(|point| point.events.iter().any(|event| matches!(event.effect, SemanticEffect::ValueFlow { source: value, .. } if matches!(p.values[value.index()].kind, SemanticValueKind::Constant) && mapped_text(p, source, p.values[value.index()].source) == "a"))).unwrap();
            let sink = p
                .call_sites
                .iter()
                .find(|call| mapped_text(p, source, p.values[call.callee.index()].source) == "sink")
                .unwrap()
                .point;
            assert!(
                p.control_edges
                    .iter()
                    .filter(|e| e.kind == ControlEdgeKind::Exceptional && e.source_point == read.id)
                    .any(
                        |e| brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                            e.target_point,
                            sink,
                            |point, pending| pending.extend(
                                p.control_edges
                                    .iter()
                                    .filter(|edge| edge.source_point == point)
                                    .map(|edge| edge.target_point)
                            )
                        )
                    ),
                "{source}: {:?}",
                p.control_edges
            );
        }
    }
}

#[test]
#[hardwon("#21899: erased wrappers hid a direct eval from module binding stability")]
fn wrapped_direct_eval_makes_module_bindings_unstable() {
    for source in [
        "const a='safe'; function g(){(eval)(''); sink(a)}",
        "const a='safe'; function g(){eval!(''); sink(a)}",
        "const a='safe'; function g(){(eval<string>)(''); sink(a)}",
        "const a='safe'; function g(){(eval as any)(''); sink(a)}",
        "const a='safe'; function outer(){eval!(''); return ()=>sink(a)}",
    ] {
        let parts = lower_typescript_source(source);
        assert!(
            parts.iter().any(|p| p.gaps.iter().any(|g| matches!(
                g.capability,
                SemanticCapability::StaticMemory | SemanticCapability::LocalFlow
            ))),
            "{source}: {parts:?}"
        );
    }
    // A comma-form indirect eval stays stable.
    let source = "const a='safe'; function g(){(0, eval)(''); return a}";
    let parts = lower_typescript_source(source);
    let g = parts
        .iter()
        .find(|p| p.locator.declaration().last_segment_name() == Some("g"))
        .unwrap();
    assert!(
        !g.gaps
            .iter()
            .any(|gap| gap.detail.as_ref() == "module binding read has no modeled value"),
        "{:?}",
        g.gaps
    );
}

#[test]
fn module_const_qualification_rejects_nonliteral_and_dynamic_bindings() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for source in [
            "let a='safe'; function g(){sink(a)}",
            "var a='safe'; function g(){sink(a)}",
            "const a=source(); function g(){sink(a)}",
            "const a={dir:'/srv'}; function g(){sink(a)}",
            "const a=['/srv']; function g(){sink(a)}",
            "const {a}={a:'/srv'}; function g(){sink(a)}",
            "import {a} from './x'; function g(){sink(a)}",
            "const a=`${x}`; function g(){sink(a)}",
            "const a=undefined; function g(){sink(a)}",
            "const a='safe'; function g(){eval(''); sink(a)}",
            "const a='safe'; function g(){with({}){sink(a)}}",
            "const a='safe'; function outer(){eval(''); return ()=>sink(a)}",
            "const a='safe'; function outer(){with({}){return ()=>sink(a)}}",
            r"const a='safe'; function g(){sink(\u0061)}",
        ] {
            let parts = lower(source);
            assert!(
                parts.iter().any(|p| p.gaps.iter().any(|g| matches!(
                    g.capability,
                    SemanticCapability::StaticMemory | SemanticCapability::LocalFlow
                ))),
                "{source}: {parts:?}"
            );
        }
    }
    for source in [
        "const a: string='/srv'; function g(){return a}",
        "const a='/srv' as const; function g(){return a}",
        "export const a=('/srv' satisfies string); export function g(){return a}",
    ] {
        let parts = lower_typescript_source(source);
        let g = parts
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("g"))
            .unwrap();
        assert!(
            !g.gaps
                .iter()
                .any(|gap| gap.detail.as_ref() == "module binding read has no modeled value"),
            "{source}: {:?}",
            g.gaps
        );
    }
}

#[test]
fn module_const_exemption_excludes_writes_blocks_and_recovery() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for source in [
            "const a='safe'; function g(x){a=x}",
            "const a='safe'; function g(){a++}",
            "{const a='safe'; function g(){return a}}",
            "const a=+1n; function g(){return a}",
            "const a=('safe' + ); function g(){return a}",
        ] {
            let parts = lower(source);
            assert!(
                !parts
                    .iter()
                    .flat_map(|p| p.values.iter().map(move |v| (p, v)))
                    .any(|(p, v)| matches!(v.kind, SemanticValueKind::Constant)
                        && mapped_text(p, source, v.source) == "a"),
                "{source}: {parts:?}"
            );
        }
    }
    let source = "const a=('safe'!); function g(){return a}";
    let parts = lower_typescript_source(source);
    assert!(
        !parts
            .iter()
            .flat_map(|p| p.values.iter().map(move |v| (p, v)))
            .any(|(p, v)| matches!(v.kind, SemanticValueKind::Constant)
                && mapped_text(p, source, v.source) == "a"),
        "{source}: {parts:?}"
    );
}

#[test]
#[hardwon("#21808: module-level const read made the JS procedure unsupported since #17411")]
fn nested_module_const_writes_after_read_keep_static_memory_gap() {
    for lower in [
        lower_javascript_parts as fn(&str) -> Vec<ProcedureSemanticsParts>,
        lower_typescript_source,
    ] {
        for write in [
            "UPLOAD_DIR='other'",
            "UPLOAD_DIR+='x'",
            "UPLOAD_DIR++",
            "for (UPLOAD_DIR of []) {}",
            "(UPLOAD_DIR)='other'",
        ] {
            let source = format!(
                "const UPLOAD_DIR='/srv'; function outer(){{return ()=>{{const read=UPLOAD_DIR; {write};}}}}"
            );
            let parts = lower(&source);
            let closure = parts
                .iter()
                .find(|p| p.lexical_parent.is_some())
                .expect("nested closure");
            assert!(closure.points.iter().flat_map(|p| &p.events).any(|event| matches!(event.effect, SemanticEffect::ValueFlow { source: v, .. } if matches!(closure.values[v.index()].kind, SemanticValueKind::Constant) && mapped_text(closure, &source, closure.values[v.index()].source) == "UPLOAD_DIR")), "{source}: {closure:?}");
            assert!(
                closure
                    .gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::StaticMemory
                        && matches!(gap.subject, SemanticGapSubject::Procedure)),
                "{source}: {:?}",
                closure.gaps
            );
        }
    }
}

#[test]
#[hardwon("#21809: implicit conversions invoke user code after their operands")]
fn implicit_conversion_points_have_normal_and_exceptional_successors() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for (expression, expected) in [
            ("x + obj", true),
            ("x < obj", true),
            ("obj == 1", true),
            ("obj != 1", true),
            ("obj == null", false),
            ("obj == void 0", false),
            ("1 + 2", false),
            ("(1 + 2) + 3", false),
            ("+obj", true),
            ("~obj", true),
            ("+1", false),
            ("typeof obj", false),
            ("!obj", false),
            ("void obj", false),
            ("+i++", false),
            ("x in obj", true),
            ("x instanceof C", true),
            ("x instanceof 1", false),
        ] {
            let source = format!(
                "function f(x, obj, C, i) {{ try {{ let y = {expression}; }} catch (e) {{}} }}"
            );
            let parts = flavor.lower(&source);
            let gaps = parts
                .gaps
                .iter()
                .filter(|g| {
                    g.detail.as_ref() == "operator coercion may invoke user code and change state"
                })
                .collect::<Vec<_>>();
            assert_eq!(!gaps.is_empty(), expected, "{flavor:?} {expression}");
            for gap in gaps {
                assert_eq!(gap.subject, SemanticGapSubject::Point);
                assert_eq!(gap.capability, SemanticCapability::Calls);
                assert!(
                    parts
                        .control_edges
                        .iter()
                        .any(|e| e.source_point == gap.point
                            && e.kind == ControlEdgeKind::Exceptional),
                    "{expression}"
                );
                assert!(
                    parts
                        .control_edges
                        .iter()
                        .any(|e| e.source_point == gap.point
                            && e.kind != ControlEdgeKind::Exceptional),
                    "{expression}"
                );
            }
        }
        for (expression, expected) in [
            ("`${obj}`", true),
            ("`${1}`", false),
            ("`${1 + 2}`", false),
            ("tag`${obj}`", false),
        ] {
            let source = format!(
                "function f(obj, tag) {{ try {{ let y = {expression}; }} catch (e) {{}} }}"
            );
            let parts = flavor.lower(&source);
            let gaps = parts
                .gaps
                .iter()
                .filter(|g| {
                    g.detail.as_ref() == "template substitution conversion may invoke user code"
                })
                .collect::<Vec<_>>();
            assert_eq!(!gaps.is_empty(), expected, "{flavor:?} {expression}");
            for gap in gaps {
                assert!(
                    parts
                        .control_edges
                        .iter()
                        .any(|e| e.source_point == gap.point
                            && e.kind == ControlEdgeKind::Exceptional)
                );
                assert!(
                    parts
                        .control_edges
                        .iter()
                        .any(|e| e.source_point == gap.point
                            && e.kind != ControlEdgeKind::Exceptional)
                );
            }
        }
    }
}

#[test]
#[hardwon("#21809: JSX construction and template coercion can call after children run")]
fn conversion_points_follow_child_assignment() {
    for (flavor, expression, detail) in [
        (
            NumericFlavor::JavaScript,
            "(x = 1, obj) + 1",
            "operator coercion may invoke user code and change state",
        ),
        (
            NumericFlavor::TypeScript,
            "(x = 1, obj) + 1",
            "operator coercion may invoke user code and change state",
        ),
        (
            NumericFlavor::JavaScript,
            "+(x = 1, obj)",
            "operator coercion may invoke user code and change state",
        ),
        (
            NumericFlavor::TypeScript,
            "+(x = 1, obj)",
            "operator coercion may invoke user code and change state",
        ),
        (
            NumericFlavor::JavaScript,
            "`${(x = new A(), obj)}`",
            "template substitution conversion may invoke user code",
        ),
        (
            NumericFlavor::TypeScript,
            "`${(x = new A(), obj)}`",
            "template substitution conversion may invoke user code",
        ),
        (
            NumericFlavor::Jsx,
            "<Comp>{(x = 1, obj)}</Comp>",
            "JSX runtime construction depends on the configured JSX transform",
        ),
        (
            NumericFlavor::Tsx,
            "<Comp>{(x = 1, obj)}</Comp>",
            "JSX runtime construction depends on the configured JSX transform",
        ),
    ] {
        let source = format!(
            "function f(obj, Comp, A) {{ let x = 0; try {{ let y = {expression}; }} catch (e) {{}} }}"
        );
        let parts = flavor.lower(&source);
        let assignment = parts
            .points
            .iter()
            .find(|p| {
                (mapped_text(&parts, &source, p.source) == "x = 1"
                    || mapped_text(&parts, &source, p.source) == "x = new A()")
                    && p.events
                        .iter()
                        .any(|e| matches!(e.effect, SemanticEffect::Assignment { .. }))
            })
            .expect("child assignment")
            .id;
        let entry = parts
            .points
            .iter()
            .find(|p| {
                p.events
                    .iter()
                    .any(|e| matches!(e.effect, SemanticEffect::Entry))
            })
            .unwrap()
            .id;
        let gap = parts
            .gaps
            .iter()
            .find(|g| {
                g.detail.as_ref() == detail
                    && parts.control_edges.iter().any(|e| {
                        e.source_point == g.point && e.kind == ControlEdgeKind::Exceptional
                    })
            })
            .expect("post-child gap with exceptional edge");
        assert!(
            parts
                .control_edges
                .iter()
                .any(|e| e.source_point == gap.point && e.kind != ControlEdgeKind::Exceptional)
        );
        let reaches_without_assignment =
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                entry,
                gap.point,
                |point, pending| {
                    pending.extend(
                        parts
                            .control_edges
                            .iter()
                            .filter(|e| e.source_point == point && e.target_point != assignment)
                            .map(|e| e.target_point),
                    )
                },
            );
        assert!(!reaches_without_assignment, "{flavor:?} {expression}");
    }
}

#[test]
#[hardwon("#21809: private brand checks do not call coercion hooks")]
fn private_brand_check_has_no_conversion_call_gap() {
    let parts = lower_javascript_parts("class C { #p; f(obj) { return #p in obj; } }");
    let f = parts
        .iter()
        .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
        .unwrap();
    assert!(!f.gaps.iter().any(|g| g.detail.as_ref() == "operator coercion may invoke user code and change state"));
}

#[test]
#[hardwon("#21809: syntax recovery cannot certify a coercion operand as primitive")]
fn recovered_operator_operand_does_not_suppress_conversion_gap() {
    let parts = lower_javascript_parts("function f() { return 1 + (2 3); }");
    let f = parts
        .iter()
        .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
        .unwrap();
    assert!(f.gaps.iter().any(|g| g.detail.as_ref() == "operator coercion may invoke user code and change state"));
}

#[test]
fn constant_string_switch_selector_uses_exact_edges_through_nested_parentheses() {
    use brokk_bifrost_analysis::analyzer::semantic::{ControlEdgeId, ControlEdgeKind};
    use brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression;

    fn prepare_javascript(source: &str) -> PreparedSyntaxTree {
        PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source)),
            parse_javascript_source(source),
            brokk_bifrost_core::text_utils::compute_line_starts(source),
            LanguageDialect::Standard(Language::JavaScript),
            PreparedSourceOrigin::Disk,
        )
    }

    fn edge_for_case(
        parts: &ProcedureSemanticsParts,
        prepared: &PreparedSyntaxTree,
        source: &str,
        label: &str,
        kind: ControlEdgeKind,
    ) -> ControlEdgeId {
        let root = prepared.tree().root_node();
        parts
            .control_edges
            .iter()
            .enumerate()
            .find_map(|(index, edge)| {
                if edge.kind != kind {
                    return None;
                }
                let mapping = parts.source_mappings.get(edge.source.index())?;
                let span = mapping.locator.anchor().span();
                let start = span.start_byte() as usize;
                let end = span.end_byte() as usize;
                let case = root.named_descendant_for_byte_range(start, end)?;
                if case.kind() != "switch_case"
                    || case.start_byte() != start
                    || case.end_byte() != end
                {
                    return None;
                }
                let value = case.child_by_field_name("value")?;
                (source.get(value.start_byte()..value.end_byte()) == Some(label))
                    .then(|| ControlEdgeId::try_from_index(index).expect("validated edge index"))
            })
            .unwrap_or_else(|| panic!("missing {kind:?} edge for case {label}"))
    }

    for language in [Language::JavaScript, Language::TypeScript] {
        for selector in ["\"ABC\"[1]", "(((\"ABC\"[1])))"] {
            let source = format!(
                r#"function dfb_source() {{ return "tainted"; }}
function dfb_sink(value) {{ return value; }}
function run() {{
  switch ({selector}) {{
    case "B": dfb_sink(dfb_source()); break;
    case "C": dfb_sink("safe"); break;
    default: dfb_sink("safe"); break;
  }}
}}
"#
            );
            let prepared = match language {
                Language::JavaScript => prepare_javascript(&source),
                Language::TypeScript => prepare_typescript_source(&source),
                _ => unreachable!("only JS/TS selectors are tested"),
            };
            let parts = match language {
                Language::JavaScript => lower_javascript_procedure(&source, Some("run")),
                Language::TypeScript => lower_typescript_source(&source)
                    .into_iter()
                    .find(|parts| {
                        parts.kind == ProcedureKind::Function
                            && parts.locator.declaration().last_segment_name() == Some("run")
                    })
                    .expect("run procedure is lowered"),
                _ => unreachable!("only JS/TS selectors are tested"),
            };

            let matching_false = edge_for_case(
                &parts,
                &prepared,
                &source,
                "\"B\"",
                ControlEdgeKind::ConditionalFalse,
            );
            let crossed_success = edge_for_case(
                &parts,
                &prepared,
                &source,
                "\"C\"",
                ControlEdgeKind::SwitchCase,
            );
            let mut expected = vec![matching_false, crossed_success];
            expected.sort_unstable();
            let mut actual = constant_string_selector::infeasible_switch_edges_from_rows(
                &prepared,
                &parts.control_edges,
                &parts.source_mappings,
            );
            actual.sort_unstable();
            assert_eq!(actual, expected, "{language:?} selector {selector}");

            assert!(
                parts
                    .gaps
                    .iter()
                    .all(|gap| gap.capability != SemanticCapability::IndexMemory),
                "in-range switch-string indexing has no unresolved indexed-read gap: {:?}",
                parts.gaps
            );
            assert!(
                !parts
                    .points
                    .iter()
                    .flat_map(|point| &point.events)
                    .any(|event| {
                        matches!(
                            event.effect,
                            SemanticEffect::MemoryLoad {
                                kind: MemoryAccessKind::Index,
                                ..
                            }
                        )
                    }),
                "the known string unit must not become an unknown memory load"
            );

            let root = prepared.tree().root_node();
            let switch = first_named_kind(root, "switch_statement");
            let selector_node = unwrap_parenthesized_expression(
                switch.child_by_field_name("value").expect("switch value"),
            );
            assert!(
                parts.values.iter().any(|value| {
                    matches!(&value.kind, SemanticValueKind::ConstantString(value) if value.as_ref() == "B")
                        && parts.source_mappings.get(value.source.index()).is_some_and(|mapping| {
                            mapping.locator.anchor().span().start_byte() as usize
                                == selector_node.start_byte()
                                && mapping.locator.anchor().span().end_byte() as usize
                                    == selector_node.end_byte()
                        })
                }),
                "the selector result is an exact constant string for {selector}: {:?}",
                parts.values
            );
        }
    }
}

#[test]
#[hardwon("#21809: computed property conversion must occur after operand evaluation")]
fn computed_key_and_delete_calls_have_ordered_exceptional_points() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for (body, count, deleting) in [
            ("const a = { [key]: rhs };", 1, false),
            ("const a = { [key]() {} };", 1, false),
            ("const a = { get [key]() {} };", 1, false),
            ("const a = { set [key](v) {} };", 1, false),
            ("class C { [key]() {} }", 1, false),
            ("class C { get [key]() {} }", 1, false),
            ("class C { set [key](v) {} }", 1, false),
            ("class C { [key] = rhs; }", 1, false),
            ("class C { static [key]() {} }", 1, false),
            ("const { [key]: v } = obj;", 1, false),
            ("const a = obj[key];", 1, false),
            ("const a = obj?.[key];", 1, false),
            ("obj[key] = rhs;", 1, false),
            ("obj[key] += rhs;", 1, false),
            ("++obj[key];", 1, false),
            ("obj[key]++;", 1, false),
            ("delete obj[key];", 1, true),
            ("delete obj?.[key];", 1, true),
            ("delete obj?.prop;", 0, true),
            ("delete obj.prop;", 0, true),
            ("const a = { ['a']: rhs };", 0, false),
            ("const a = obj[0];", 0, false),
            ("obj['k'] = rhs;", 0, false),
        ] {
            let source = format!("function f(obj, key, rhs) {{ try {{ {body} }} catch (e) {{}} }}");
            let parts = flavor.lower(&source);
            let keys = parts
                .gaps
                .iter()
                .filter(|g| {
                    g.detail.as_ref() == "computed property key conversion may invoke user code"
                })
                .collect::<Vec<_>>();
            assert_eq!(keys.len(), count, "{flavor:?}: {body}");
            for gap in keys {
                assert_eq!(gap.subject, SemanticGapSubject::Point);
                assert_eq!(gap.capability, SemanticCapability::Calls);
                assert!(
                    parts
                        .control_edges
                        .iter()
                        .any(|e| e.source_point == gap.point
                            && e.kind == ControlEdgeKind::Exceptional),
                    "{body}"
                );
                assert!(
                    parts
                        .control_edges
                        .iter()
                        .any(|e| e.source_point == gap.point
                            && e.kind != ControlEdgeKind::Exceptional),
                    "{body}"
                );
            }
            let deletes = parts
                .gaps
                .iter()
                .filter(|g| g.detail.as_ref() == "property deletion may invoke user code")
                .count();
            assert_eq!(deletes, usize::from(deleting), "{flavor:?}: {body}");
            if deleting {
                assert!(
                    !parts
                        .points
                        .iter()
                        .flat_map(|p| &p.events)
                        .any(|event| matches!(event.effect, SemanticEffect::MemoryLoad { .. })),
                    "{body}"
                );
            }
        }
    }
}

#[test]
#[hardwon("#21809: key conversion and store must preserve runtime side-effect order")]
fn computed_key_points_follow_key_rhs_and_read_in_order() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for (body, count, has_rhs, has_read) in [
            ("obj[(n = 1, key)] = (n = 2, rhs);", 1, true, false),
            ("obj[(n = 1, key)] += (n = 2, rhs);", 1, true, true),
            ("++obj[(n = 1, key)];", 1, false, true),
            (
                "const a = { [(n = 1, key)]: (n = 2, rhs) };",
                1,
                true,
                false,
            ),
            ("const a = { [(n = 1, key)]() {} };", 1, false, false),
            ("class C { [(n = 1, key)]() {} }", 1, false, false),
            ("const a = obj[(n = 1, key)];", 1, false, false),
            ("const a = obj?.[(n = 1, key)];", 1, false, false),
            ("delete obj[(n = 1, key)];", 1, false, false),
            (
                "const { [(n = 1, key)]: v = (n = 2, rhs) } = obj;",
                1,
                true,
                false,
            ),
        ] {
            let source = format!(
                "function f(obj, key, rhs) {{ let n = 0; try {{ {body} }} catch (e) {{}} }}"
            );
            let parts = flavor.lower(&source);
            let key_assignment = parts
                .points
                .iter()
                .filter(|p| {
                    mapped_text(&parts, &source, p.source) == "n = 1"
                        && p.events
                            .iter()
                            .any(|e| matches!(e.effect, SemanticEffect::Assignment { .. }))
                })
                .collect::<Vec<_>>();
            assert_eq!(key_assignment.len(), 1, "{body}");
            let key_assignment = key_assignment[0].id;
            let key_gaps = parts
                .gaps
                .iter()
                .filter(|g| {
                    g.detail.as_ref() == "computed property key conversion may invoke user code"
                })
                .map(|g| g.point)
                .collect::<Vec<_>>();
            assert_eq!(key_gaps.len(), count, "{body}");
            let reaches = |from, to| {
                brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                    from,
                    to,
                    |point, pending| {
                        pending.extend(
                            parts
                                .control_edges
                                .iter()
                                .filter(|edge| {
                                    edge.source_point == point
                                        && edge.kind != ControlEdgeKind::Exceptional
                                })
                                .map(|edge| edge.target_point),
                        )
                    },
                )
            };
            let first = *key_gaps
                .iter()
                .find(|point| {
                    key_gaps
                        .iter()
                        .all(|other| point == &other || reaches(**point, *other))
                })
                .expect("first key conversion");
            assert!(reaches(key_assignment, first), "{body}");
            let rhs_assignment = parts
                .points
                .iter()
                .find(|p| {
                    mapped_text(&parts, &source, p.source) == "n = 2"
                        && p.events
                            .iter()
                            .any(|e| matches!(e.effect, SemanticEffect::Assignment { .. }))
                })
                .map(|p| p.id);
            if has_rhs {
                let rhs = rhs_assignment.expect("RHS/default assignment");
                if body.starts_with("obj[") && !has_read {
                    assert!(reaches(rhs, first), "{body}");
                } else {
                    assert!(reaches(first, rhs), "{body}");
                }
            }
            if has_read {
                let read = parts
                    .points
                    .iter()
                    .find(|p| {
                        p.events
                            .iter()
                            .any(|e| matches!(e.effect, SemanticEffect::MemoryLoad { .. }))
                    })
                    .expect("old value read")
                    .id;
                let store = parts
                    .points
                    .iter()
                    .find(|p| {
                        p.events
                            .iter()
                            .any(|e| matches!(e.effect, SemanticEffect::MemoryStore { .. }))
                    })
                    .expect("updated value store")
                    .id;
                assert!(reaches(first, read) && reaches(read, store), "{body}");
                if let Some(rhs) = rhs_assignment {
                    assert!(reaches(read, rhs) && reaches(rhs, store), "{body}");
                }
                assert!(
                    !reaches(read, first),
                    "key conversion must not recur after the read: {body}"
                );
            }
        }
    }
}

#[test]
#[hardwon("#21809: optional deletion must skip key conversion and proxy deletion on nullish bases")]
fn optional_delete_skips_key_and_delete_operations() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        let source = "function f(obj, key) { let n = 0; delete obj?.[(n = 1, key)]; }";
        let parts = flavor.lower(source);
        let key = parts
            .gaps
            .iter()
            .find(|g| g.detail.as_ref() == "computed property key conversion may invoke user code")
            .unwrap()
            .point;
        let delete = parts
            .gaps
            .iter()
            .find(|g| g.detail.as_ref() == "property deletion may invoke user code")
            .unwrap()
            .point;
        let branch = parts
            .control_edges
            .iter()
            .find(|e| {
                e.kind == ControlEdgeKind::ConditionalFalse
                    && parts.control_edges.iter().any(|other| {
                        other.source_point == e.source_point
                            && other.kind == ControlEdgeKind::ConditionalTrue
                    })
            })
            .expect("optional branch");
        let yes = parts
            .control_edges
            .iter()
            .find(|e| {
                e.source_point == branch.source_point && e.kind == ControlEdgeKind::ConditionalTrue
            })
            .unwrap();
        let reaches = |from, to| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                to,
                |point, pending| {
                    pending.extend(
                        parts
                            .control_edges
                            .iter()
                            .filter(|e| {
                                e.source_point == point && e.kind != ControlEdgeKind::Exceptional
                            })
                            .map(|e| e.target_point),
                    )
                },
            )
        };
        assert!(reaches(yes.target_point, key) && reaches(key, delete));
        assert!(!reaches(branch.target_point, key) && !reaches(branch.target_point, delete));
    }
}

#[test]
#[hardwon(
    "#21809: computed class keys execute at definition without running instance initializers"
)]
fn computed_class_keys_do_not_execute_method_or_instance_bodies() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        let source = "function f(key, instance, method) { class C { [key()] = instance(); get [key()]() { method(); } } }";
        let parts = flavor.lower(source);
        let callees = parts
            .call_sites
            .iter()
            .map(|call| mapped_text(&parts, source, parts.values[call.callee.index()].source))
            .collect::<Vec<_>>();
        assert_eq!(
            callees.iter().filter(|name| **name == "key").count(),
            2,
            "{flavor:?}: {callees:?}"
        );
        assert!(
            !callees.contains(&"instance") && !callees.contains(&"method"),
            "{flavor:?}: {callees:?}"
        );
        assert_eq!(
            parts
                .gaps
                .iter()
                .filter(|g| g.detail.as_ref()
                    == "computed property key conversion may invoke user code")
                .count(),
            2
        );
    }
}

#[test]
#[hardwon("#21809: optional indexed reads must skip computed keys for nullish bases")]
fn optional_read_skips_key_conversion_on_nullish_base() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        let source = "function f(obj, key) { let n = 0; obj?.[(n = 1, key)]; }";
        let parts = flavor.lower(source);
        let key = parts
            .gaps
            .iter()
            .find(|g| g.detail.as_ref() == "computed property key conversion may invoke user code")
            .unwrap()
            .point;
        let branch = parts
            .control_edges
            .iter()
            .find(|e| {
                e.kind == ControlEdgeKind::ConditionalFalse
                    && parts.control_edges.iter().any(|other| {
                        other.source_point == e.source_point
                            && other.kind == ControlEdgeKind::ConditionalTrue
                    })
            })
            .expect("optional branch");
        let yes = parts
            .control_edges
            .iter()
            .find(|e| {
                e.source_point == branch.source_point && e.kind == ControlEdgeKind::ConditionalTrue
            })
            .unwrap();
        let reaches = |from, to| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                to,
                |point, pending| {
                    pending.extend(
                        parts
                            .control_edges
                            .iter()
                            .filter(|e| {
                                e.source_point == point && e.kind != ControlEdgeKind::Exceptional
                            })
                            .map(|e| e.target_point),
                    )
                },
            )
        };
        assert!(reaches(yes.target_point, key));
        assert!(!reaches(branch.target_point, key));
    }
}

#[test]
#[hardwon("#21809: wrapped subscript writes still convert the key and delete retains entry abort")]
fn wrapped_subscript_targets_and_delete_entry_abort() {
    for (flavor, body, expected) in [
        (NumericFlavor::JavaScript, "(obj[key]) = 1;", 1),
        (NumericFlavor::TypeScript, "(obj[key]) = 1;", 1),
        (NumericFlavor::JavaScript, "(obj[key]) += 1;", 1),
        (NumericFlavor::TypeScript, "(obj[key]) += 1;", 1),
        (NumericFlavor::TypeScript, "obj[key]! = 1;", 1),
        (NumericFlavor::TypeScript, "obj[key]! += 1;", 1),
    ] {
        let source = format!("function f(obj, key) {{ try {{ {body} }} catch (e) {{}} }}");
        let parts = flavor.lower(&source);
        let gaps = parts
            .gaps
            .iter()
            .filter(|gap| {
                gap.detail.as_ref() == "computed property key conversion may invoke user code"
            })
            .count();
        assert_eq!(gaps, expected, "{flavor:?}: {body}");
        let loads = parts
            .points
            .iter()
            .flat_map(|p| &p.events)
            .filter(|event| matches!(event.effect, SemanticEffect::MemoryLoad { .. }))
            .count();
        assert_eq!(
            loads,
            usize::from(body.contains("+=")),
            "{flavor:?}: {body}"
        );
    }
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        let source = "function f(obj, key) { let n = 0; try { delete obj[(n = 1, key)]; } catch (e) { n = 3; } }";
        let parts = flavor.lower(source);
        let key = parts
            .gaps
            .iter()
            .find(|gap| {
                gap.detail.as_ref() == "computed property key conversion may invoke user code"
            })
            .unwrap()
            .point;
        let reaches = |from, to| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                to,
                |point, pending| {
                    pending.extend(
                        parts
                            .control_edges
                            .iter()
                            .filter(|e| {
                                e.source_point == point && e.kind != ControlEdgeKind::Exceptional
                            })
                            .map(|e| e.target_point),
                    )
                },
            )
        };
        let key_write = parts
            .points
            .iter()
            .find(|point| {
                mapped_text(&parts, source, point.source) == "n = 1"
                    && point
                        .events
                        .iter()
                        .any(|event| matches!(event.effect, SemanticEffect::Assignment { .. }))
            })
            .unwrap()
            .id;
        let catch = parts
            .points
            .iter()
            .find(|point| {
                mapped_text(&parts, source, point.source) == "n = 3"
                    && point
                        .events
                        .iter()
                        .any(|event| matches!(event.effect, SemanticEffect::Assignment { .. }))
            })
            .unwrap()
            .id;
        let reaches_without_key = |from| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                catch,
                |point, pending| {
                    if point != key_write {
                        pending.extend(
                            parts
                                .control_edges
                                .iter()
                                .filter(|e| e.source_point == point && e.target_point != key_write)
                                .map(|e| e.target_point),
                        );
                    }
                },
            )
        };
        assert!(
            parts
                .control_edges
                .iter()
                .any(|edge| edge.kind == ControlEdgeKind::Exceptional
                    && edge.source_point != key
                    && reaches(edge.source_point, key_write)
                    && reaches_without_key(edge.target_point)),
            "entry abort must reach catch without evaluating the key"
        );
    }
}

#[test]
#[hardwon("#21809: deleting properties must open reaching memory facts")]
fn deletion_opens_memory_and_optional_skip_bypasses_it() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for (expr, capability, optional) in [
            ("delete obj.prop", SemanticCapability::FieldMemory, false),
            ("delete obj[key]", SemanticCapability::IndexMemory, false),
            ("delete obj?.prop", SemanticCapability::FieldMemory, true),
            ("delete obj?.[key]", SemanticCapability::IndexMemory, true),
        ] {
            let source = format!("function f(obj, key) {{ try {{ {expr}; }} catch (e) {{}} }}");
            let parts = flavor.lower(&source);
            let write = parts
                .gaps
                .iter()
                .find(|g| {
                    g.detail.as_ref() == "property deletion memory mutation is not yet lowered"
                })
                .expect("delete memory gap");
            assert_eq!(write.capability, capability, "{expr}");
            assert_eq!(write.subject, SemanticGapSubject::Point);
            assert!(write.impacts.contains(SemanticGapImpact::HeapWrite));
            assert!(
                parts.control_edges.iter().any(
                    |e| e.source_point == write.point && e.kind == ControlEdgeKind::Exceptional
                )
            );
            let call = parts
                .gaps
                .iter()
                .find(|g| g.detail.as_ref() == "property deletion may invoke user code")
                .unwrap()
                .point;
            assert!(parts.control_edges.iter().any(|e| e.source_point == call
                && e.target_point == write.point
                && e.kind == ControlEdgeKind::Normal));
            if optional {
                let skip = parts
                    .control_edges
                    .iter()
                    .find(|e| {
                        e.kind == ControlEdgeKind::ConditionalFalse
                            && parts.control_edges.iter().any(|other| {
                                other.source_point == e.source_point
                                    && other.kind == ControlEdgeKind::ConditionalTrue
                            })
                    })
                    .expect("optional branch");
                let reaches = |from, to| {
                    brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                        from,
                        to,
                        |point, pending| {
                            pending.extend(
                                parts
                                    .control_edges
                                    .iter()
                                    .filter(|e| {
                                        e.source_point == point
                                            && e.kind != ControlEdgeKind::Exceptional
                                    })
                                    .map(|e| e.target_point),
                            )
                        },
                    )
                };
                assert!(
                    !reaches(skip.target_point, call) && !reaches(skip.target_point, write.point),
                    "{expr}"
                );
            }
        }
    }
}

#[test]
#[hardwon("#21809: statically throwing receivers must abort before key conversion and deletion")]
fn statically_throwing_property_references_abort_before_conversion() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for (body, n1, n2, method) in [
            ("delete null[(n = 1, key)];", true, false, false),
            ("delete (void (n = 1))[(n = 2, key)];", true, true, false),
            ("delete super[(n = 1, key)];", true, false, true),
            ("delete super.prop;", false, false, true),
            ("null[(n = 1, key)];", true, false, false),
            ("null[(n = 1, key)] = (n = 2, rhs);", true, true, false),
            ("null[(n = 1, key)] += (n = 2, rhs);", true, false, false),
            ("++null[(n = 1, key)];", true, false, false),
        ] {
            let source = if method {
                format!(
                    "class C extends B {{ f(key, rhs) {{ let n = 0; try {{ {body} n = 99; }} catch (e) {{ n = 3; }} }} }}"
                )
            } else {
                format!(
                    "function f(key, rhs) {{ let n = 0; try {{ {body} n = 99; }} catch (e) {{ n = 3; }} }}"
                )
            };
            let parts = flavor.lower_kind(
                &source,
                if method {
                    ProcedureKind::Method
                } else {
                    ProcedureKind::Function
                },
            );
            assert!(
                !parts.gaps.iter().any(|g| g.detail.as_ref()
                    == "computed property key conversion may invoke user code"
                    || g.detail.as_ref().starts_with("property deletion")),
                "{flavor:?} {body}"
            );
            let assignment = |text: &str| {
                parts
                    .points
                    .iter()
                    .find(|p| {
                        mapped_text(&parts, &source, p.source) == text
                            && p.events
                                .iter()
                                .any(|e| matches!(e.effect, SemanticEffect::Assignment { .. }))
                    })
                    .map(|p| p.id)
            };
            let catch = assignment("n = 3").expect("catch assignment");
            let post = assignment("n = 99").expect("post assignment");
            let reaches = |from, to, include_exceptional| {
                brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                    from,
                    to,
                    |point, pending| {
                        pending.extend(
                            parts
                                .control_edges
                                .iter()
                                .filter(|e| {
                                    e.source_point == point
                                        && (include_exceptional
                                            || e.kind != ControlEdgeKind::Exceptional)
                                })
                                .map(|e| e.target_point),
                        )
                    },
                )
            };
            for (text, expected) in [("n = 1", n1), ("n = 2", n2)] {
                let found = assignment(text);
                assert_eq!(found.is_some(), expected, "{flavor:?} {body}: {text}");
                if let Some(found) = found {
                    assert!(
                        reaches(found, catch, true),
                        "{body}: {text} must reach catch"
                    );
                    assert!(
                        !reaches(found, post, false),
                        "{body}: {text} must not reach post statement"
                    );
                }
            }
        }
        let parts = flavor.lower("function f(key) { delete null[key]; }");
        assert!(
            !parts
                .gaps
                .iter()
                .any(|g| g.detail.as_ref().starts_with("property deletion")
                    || g.detail.as_ref()
                        == "computed property key conversion may invoke user code")
        );
    }
}

#[test]
#[hardwon("#21809: optional and super references retain valid key conversion paths")]
fn nonthrowing_property_reference_controls() {
    for flavor in [NumericFlavor::JavaScript, NumericFlavor::TypeScript] {
        for (body, method, delete) in [
            ("delete obj[key];", false, true),
            ("delete super.x[key];", true, true),
            ("super[key];", true, false),
            ("super[key] = rhs;", true, false),
            ("delete null?.[key];", false, true),
        ] {
            let source = if method {
                format!("class C extends B {{ f(obj, key, rhs) {{ {body} }} }}")
            } else {
                format!("function f(obj, key, rhs) {{ {body} }}")
            };
            let parts = flavor.lower_kind(
                &source,
                if method {
                    ProcedureKind::Method
                } else {
                    ProcedureKind::Function
                },
            );
            assert!(
                parts.gaps.iter().any(|g| g.detail.as_ref()
                    == "computed property key conversion may invoke user code"),
                "{flavor:?}: {body}"
            );
            assert_eq!(
                parts
                    .gaps
                    .iter()
                    .any(|g| g.detail.as_ref() == "property deletion may invoke user code"),
                delete,
                "{flavor:?}: {body}"
            );
        }
    }
    for body in [
        "delete (null!)[key];",
        "(null as any)[key];",
        "(null!)[key] = rhs;",
        "(null!)[key] += rhs;",
        "++(null!)[key];",
    ] {
        let source = format!("function f(key, rhs) {{ {body} }}");
        let parts = NumericFlavor::TypeScript.lower(&source);
        assert!(
            !parts.gaps.iter().any(|g| g.detail.as_ref()
                == "computed property key conversion may invoke user code"
                || g.detail.as_ref().starts_with("property deletion")),
            "{body}"
        );
    }
}

#[test]
#[hardwon("#22031: literal array holes and spreads lost element stores and effects")]
fn literal_array_stores_keep_indices_and_spread_gap() {
    for procedures in [
        lower_javascript_parts("function f(a,b,x) { return [a, /*hole*/, b, ...x, a]; }"),
        lower_typescript_source("function f(a,b,x) { return [a, /*hole*/, b, ...x, a]; }"),
    ] {
        let mut indices = Vec::new();
        let mut found_gap = false;
        let mut found_calls = false;
        for procedure in procedures {
            for point in &procedure.points {
                for event in &point.events {
                    if let SemanticEffect::MemoryStore {
                        location,
                        kind: MemoryAccessKind::Index,
                        ..
                    } = event.effect
                        && let MemoryLocationKind::Index {
                            index: Some(value),
                            constant_index: Some(index),
                            ..
                        } = procedure.memory_locations[location.index()].kind
                    {
                        assert!(
                            matches!(procedure.values[value.index()].kind, SemanticValueKind::UnsignedInteger(n) if n == index)
                        );
                        indices.push(index);
                    }
                }
            }
            found_gap |= procedure.gaps.iter().any(|gap| {
                gap.capability == SemanticCapability::IndexMemory
                    && gap.impacts == brokk_bifrost_analysis::analyzer::semantic::SemanticGapImpacts::single(brokk_bifrost_analysis::analyzer::semantic::SemanticGapImpact::HeapWrite)
                    && gap.discharge == SemanticGapDischarge::ModeledEffectPartition
                    && gap.kind == SemanticGapKind::Unsupported
                    && matches!(gap.subject, SemanticGapSubject::Value(_))
            });
            found_calls |= procedure.gaps.iter().any(|gap| {
                gap.capability == SemanticCapability::Calls
                    && gap.detail.as_ref() == "literal spread may invoke user code and mutate state"
                    && procedure.control_edges.iter().any(|edge| {
                        edge.source_point == gap.point && edge.kind == ControlEdgeKind::Exceptional
                    })
            });
        }
        assert_eq!(indices, vec![0, 2]);
        assert!(found_gap && found_calls);
    }
}

#[test]
#[hardwon("#22031: non-plain object writes lacked an incomplete result and throwing effects")]
fn non_plain_object_literals_record_unmodeled_writes_and_calls() {
    for expression in [
        "{a:'clean', a:t}",
        "{[k]:t}",
        "{...xs}",
        "{get a(){return t;}}",
    ] {
        let source = format!("function f(t,k,xs) {{ return {expression}; }}");
        for procedures in [
            lower_javascript_parts(&source),
            lower_typescript_source(&source),
        ] {
            assert!(
                procedures
                    .iter()
                    .flat_map(|p| &p.gaps)
                    .any(|g| g.capability == SemanticCapability::Values
                        && g.discharge == SemanticGapDischarge::DataDependency
                        && g.impacts == brokk_bifrost_analysis::analyzer::semantic::SemanticGapImpacts::for_gap_with_discharge(g.capability, g.subject, g.discharge)
                        && g.kind == SemanticGapKind::Unsupported
                        && matches!(g.subject, SemanticGapSubject::Value(_))),
                "{expression}"
            );
            if expression.starts_with("{[") || expression.starts_with("{...") {
                assert!(
                    procedures.iter().any(|p| p.gaps.iter().any(|g| g.capability
                        == SemanticCapability::Calls
                        && p.control_edges
                            .iter()
                            .any(|e| e.source_point == g.point
                                && e.kind == ControlEdgeKind::Exceptional))),
                    "{expression}"
                );
            }
        }
    }
}

#[test]
#[hardwon(
    "#22031: synthetic array literal indices shared element AST identities and subscript values"
)]
fn synthetic_array_literal_indices_stay_separate_from_elements_and_subscripts() {
    let source = "function f(x) { const a = [x]; return a[0]; }";
    let elem_start = source.find("[x]").expect("array literal") + 1;
    let elem_end = elem_start + 1;
    let sub_start = source.find("a[0]").expect("subscript") + 2;
    let sub_end = sub_start + 1;
    for procedures in [
        lower_javascript_parts(source),
        lower_typescript_source(source),
    ] {
        let proc = procedures
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
            .expect("function f");
        let (store_index, store_value) = proc
            .points
            .iter()
            .flat_map(|point| &point.events)
            .find_map(|event| {
                let SemanticEffect::MemoryStore {
                    location,
                    value,
                    kind: MemoryAccessKind::Index,
                } = event.effect
                else {
                    return None;
                };
                let MemoryLocationKind::Index {
                    index: Some(index),
                    constant_index: Some(0),
                    ..
                } = proc.memory_locations[location.index()].kind
                else {
                    return None;
                };
                Some((index, value))
            })
            .expect("array literal element store");
        let load_index = proc
            .points
            .iter()
            .flat_map(|point| &point.events)
            .find_map(|event| {
                let SemanticEffect::MemoryLoad {
                    location,
                    kind: MemoryAccessKind::Index,
                    ..
                } = event.effect
                else {
                    return None;
                };
                let MemoryLocationKind::Index {
                    index: Some(index),
                    constant_index: Some(0),
                    ..
                } = proc.memory_locations[location.index()].kind
                else {
                    return None;
                };
                Some(index)
            })
            .expect("subscript load");
        assert_ne!(
            store_index, load_index,
            "synthetic literal index must stay distinct from explicit subscript literal"
        );
        let synthetic_mapping =
            &proc.source_mappings[proc.values[store_index.index()].source.index()];
        assert_eq!(
            synthetic_mapping.kind,
            SourceMappingKind::Synthetic,
            "synthetic literal index must use a Synthetic source mapping"
        );
        assert!(
            synthetic_mapping.ast_identity.is_none(),
            "synthetic literal index must not carry an AST identity"
        );
        let synthetic_span = synthetic_mapping.locator.anchor().span();
        assert_eq!(
            synthetic_span.start_byte(),
            synthetic_span.end_byte(),
            "synthetic literal index must use a zero-width anchor so neither the array nor element selects it"
        );
        assert_ne!(
            (
                synthetic_span.start_byte() as usize,
                synthetic_span.end_byte() as usize
            ),
            (elem_start, elem_end),
            "synthetic literal index must not share the element expression's span"
        );
        let elem_mapping = &proc.source_mappings[proc.values[store_value.index()].source.index()];
        let elem_span = elem_mapping.locator.anchor().span();
        assert_eq!(
            (
                elem_span.start_byte() as usize,
                elem_span.end_byte() as usize
            ),
            (elem_start, elem_end)
        );
        let sub_mapping = &proc.source_mappings[proc.values[load_index.index()].source.index()];
        assert_eq!(sub_mapping.kind, SourceMappingKind::Exact);
        let sub_span = sub_mapping.locator.anchor().span();
        assert_eq!(
            (sub_span.start_byte() as usize, sub_span.end_byte() as usize),
            (sub_start, sub_end)
        );
    }
}

#[test]
#[hardwon(
    "#22031: interning constant subscript values dropped source mappings for equivalent numeric literals"
)]
fn equivalent_numeric_subscript_literals_keep_distinct_source_mappings() {
    let source = "function f(a) { return a[16] + a[0x10] + a[0] + a[0x0]; }";
    let expected_tokens = [
        ("16", 16u128),
        ("0x10", 16u128),
        ("0", 0u128),
        ("0x0", 0u128),
    ];
    let expected_spans: Vec<_> = expected_tokens
        .iter()
        .map(|(tok, idx)| {
            let needle = format!("a[{tok}]");
            let start = source.find(&needle).expect(&needle) + 2;
            (start, start + tok.len(), *idx)
        })
        .collect();
    for procedures in [
        lower_javascript_parts(source),
        lower_typescript_source(source),
    ] {
        let proc = procedures
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("f"))
            .expect("function f");
        let load_indices: Vec<_> = proc
            .points
            .iter()
            .flat_map(|point| &point.events)
            .filter_map(|event| {
                let SemanticEffect::MemoryLoad {
                    location,
                    kind: MemoryAccessKind::Index,
                    ..
                } = event.effect
                else {
                    return None;
                };
                let MemoryLocationKind::Index {
                    index: Some(index),
                    constant_index: Some(constant_index),
                    ..
                } = proc.memory_locations[location.index()].kind
                else {
                    return None;
                };
                Some((index, constant_index))
            })
            .collect();
        assert_eq!(
            load_indices.len(),
            expected_spans.len(),
            "expected one index load per subscript literal: {load_indices:?}"
        );
        let unique_values: std::collections::HashSet<_> =
            load_indices.iter().map(|(val, _)| *val).collect();
        assert_eq!(
            unique_values.len(),
            expected_spans.len(),
            "equivalent numeric subscript literals must retain distinct ValueIds: {load_indices:?}"
        );
        for ((index_value, constant_index), (exp_start, exp_end, exp_index)) in
            load_indices.iter().zip(expected_spans.iter())
        {
            assert_eq!(constant_index, exp_index);
            let mapping = &proc.source_mappings[proc.values[index_value.index()].source.index()];
            assert_eq!(mapping.kind, SourceMappingKind::Exact);
            let span = mapping.locator.anchor().span();
            assert_eq!(
                (span.start_byte() as usize, span.end_byte() as usize),
                (*exp_start, *exp_end),
                "subscript literal must retain its exact source span"
            );
        }
    }
}
