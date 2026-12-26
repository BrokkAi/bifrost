//! Reflection lookup reach used by JVM dead-code coverage.
//!
//! A modeled lookup has kind-scoped reach across the selected workspace until
//! class and JVM-name mapping can be proved (#20748, #20749).

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Reach {
    Methods,
    Fields,
    Constructors,
    Types,
    Members,
    All,
}

/// The earliest applicable site in the already-sorted trigger inventory.
#[derive(Default)]
pub(super) struct ReachIndex<'a> {
    sites: &'a [Trigger],
    all: Option<usize>,
    types: Option<usize>,
    constructors: Option<usize>,
    members: Option<usize>,
    methods: Option<usize>,
    fields: Option<usize>,
    unnamed_methods: Option<usize>,
    unnamed_fields: Option<usize>,
    named_methods: std::collections::HashMap<&'a str, usize>,
    named_fields: std::collections::HashMap<&'a str, usize>,
}

pub(super) struct CandidateReach<'a> {
    pub name: &'a str,
    pub java: bool,
    pub class: bool,
    pub constructor: bool,
    pub method: bool,
    pub field: bool,
}

impl<'a> ReachIndex<'a> {
    pub fn new(sites: &'a [Trigger], cancelled: impl Fn() -> bool) -> Option<Self> {
        let mut index = Self {
            sites,
            ..Self::default()
        };
        for (rank, site) in sites.iter().enumerate() {
            if cancelled() {
                return None;
            }
            match site.reach {
                Reach::All => {
                    index.all.get_or_insert(rank);
                }
                Reach::Types => {
                    index.types.get_or_insert(rank);
                }
                Reach::Constructors => {
                    index.constructors.get_or_insert(rank);
                }
                Reach::Members => {
                    index.members.get_or_insert(rank);
                }
                Reach::Methods | Reach::Fields => {
                    let (all, unnamed, named) = if site.reach == Reach::Methods {
                        (
                            &mut index.methods,
                            &mut index.unnamed_methods,
                            &mut index.named_methods,
                        )
                    } else {
                        (
                            &mut index.fields,
                            &mut index.unnamed_fields,
                            &mut index.named_fields,
                        )
                    };
                    all.get_or_insert(rank);
                    if let Some(name) = site.member_name.as_deref() {
                        named.entry(name).or_insert(rank);
                    } else {
                        unnamed.get_or_insert(rank);
                    }
                }
            }
        }
        Some(index)
    }

    pub fn find(&self, candidate: &CandidateReach<'_>) -> Option<&'a Trigger> {
        let mut rank = self.all;
        let mut consider = |next: Option<usize>| {
            if let Some(next) = next {
                rank = Some(rank.map_or(next, |old| old.min(next)));
            }
        };
        if candidate.class {
            consider(self.types);
        }
        if candidate.constructor {
            consider(self.constructors);
        }
        if candidate.field || candidate.method {
            consider(self.members);
        }
        if candidate.method || (!candidate.java && candidate.field) {
            if candidate.java {
                consider(self.unnamed_methods);
                consider(self.named_methods.get(candidate.name).copied());
            } else {
                consider(self.methods);
            }
        }
        if candidate.field {
            if candidate.java {
                consider(self.unnamed_fields);
                consider(self.named_fields.get(candidate.name).copied());
            } else {
                consider(self.fields);
            }
        }
        rank.map(|rank| &self.sites[rank])
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Root {
    Class,
    ClassLoader,
    MethodHandles,
    Kotlin,
    Scala,
    Unknown,
}

/// Classify a structured member name. A syntactically identified lookup root
/// takes the complement of these tables; an unresolved receiver triggers only
/// for a known lookup name.
pub(super) fn modeled(name: &str) -> Option<Reach> {
    Some(match name {
        "getMethod"
        | "getMethods"
        | "getDeclaredMethod"
        | "getDeclaredMethods"
        | "findVirtual"
        | "findSpecial"
        | "findStatic"
        | "bind"
        | "getEnclosingMethod"
        | "memberFunctions"
        | "declaredFunctions"
        | "functions"
        | "declaredMemberFunctions"
        | "memberExtensionFunctions"
        | "declaredMemberExtensionFunctions"
        | "staticFunctions" => Reach::Methods,
        "getField"
        | "getFields"
        | "getDeclaredField"
        | "getDeclaredFields"
        | "findGetter"
        | "findSetter"
        | "findStaticGetter"
        | "findStaticSetter"
        | "findVarHandle"
        | "findStaticVarHandle" => Reach::Fields,
        "getConstructor"
        | "getConstructors"
        | "getDeclaredConstructor"
        | "getDeclaredConstructors"
        | "newInstance"
        | "findConstructor"
        | "getEnclosingConstructor"
        | "constructors"
        | "primaryConstructor"
        | "createInstance" => Reach::Constructors,
        "getClasses"
        | "getDeclaredClasses"
        | "findClass"
        | "forName"
        | "loadClass"
        | "getNestMembers"
        | "getPermittedSubclasses"
        | "nestedClasses"
        | "sealedSubclasses"
        | "supertypes"
        | "typeParameters"
        | "getNestedClasses"
        | "getSealedSubclasses"
        | "getSupertypes"
        | "getTypeParameters"
        | "java"
        | "javaObjectType"
        | "javaPrimitiveType"
        | "getJavaClass"
        | "getJavaObjectType"
        | "getJavaPrimitiveType" => Reach::Types,
        // Initialization and property/accessor relationships can reach more
        // than one declaration kind.
        "getRecordComponents"
        | "getEnumConstants"
        | "defineClass"
        | "defineHiddenClass"
        | "defineHiddenClassWithClassData"
        | "unreflect"
        | "unreflectSpecial"
        | "unreflectConstructor"
        | "unreflectGetter"
        | "unreflectSetter"
        | "unreflectVarHandle"
        | "revealDirect"
        | "javaConstructor"
        | "javaField"
        | "javaGetter"
        | "javaMethod"
        | "javaSetter"
        | "kotlinFunction"
        | "kotlinProperty"
        | "reflect"
        | "reflectAs"
        | "runtimeMirror"
        | "reflectClass"
        | "reflectModule"
        | "reflectMethod"
        | "reflectField"
        | "classSymbol"
        | "staticClass"
        | "staticModule"
        | "decl"
        | "member"
        | "decls"
        | "typeOf"
        | "ensureInitialized"
        | "accessClass"
        | "classData"
        | "classDataAt" => Reach::All,
        "objectInstance" | "getObjectInstance" | "annotations" | "getAnnotations" => Reach::All,
        "definePackage"
        | "findLibrary"
        | "findLoadedClass"
        | "findResource"
        | "findResources"
        | "findSystemClass"
        | "getClassLoadingLock"
        | "getPackages"
        | "registerAsParallelCapable"
        | "resolveClass"
        | "setSigners" => Reach::All,
        "members"
        | "getMembers"
        | "declaredMembers"
        | "memberProperties"
        | "declaredMemberProperties"
        | "memberExtensionProperties"
        | "declaredMemberExtensionProperties"
        | "staticProperties" => Reach::Members,
        _ => return None,
    })
}

// These zero-argument getters are also the source of Kotlin property aliases.
// Keep them in the safe table used by Java calls so both classifications agree.
fn safe_zero_arg_getter(root: Root, name: &str) -> bool {
    match root {
        Root::ClassLoader => matches!(
            name,
            "getName"
                | "getParent"
                | "getUnnamedModule"
                | "getPlatformClassLoader"
                | "getSystemClassLoader"
                | "getDefinedPackages"
                | "isRegisteredAsParallelCapable"
        ),
        Root::Kotlin => matches!(
            name,
            "getSimpleName"
                | "getQualifiedName"
                | "getVisibility"
                | "isAbstract"
                | "isFinal"
                | "isOpen"
                | "isSealed"
                | "isData"
                | "isInner"
                | "isCompanion"
                | "isFun"
                | "isValue"
        ),
        Root::Class => matches!(
            name,
            "getName"
                | "getSimpleName"
                | "getCanonicalName"
                | "getPackage"
                | "isInterface"
                | "isArray"
                | "getModifiers"
                | "getClassLoader"
                | "getSuperclass"
                | "getInterfaces"
                | "getAnnotations"
                | "getDeclaredAnnotations"
                | "isEnum"
                | "getComponentType"
                | "isPrimitive"
                | "isAnnotation"
                | "isSynthetic"
                | "getModule"
                | "getTypeParameters"
                | "getGenericSuperclass"
                | "getPackageName"
                | "getGenericInterfaces"
                | "getSigners"
                | "getDeclaringClass"
                | "getEnclosingClass"
                | "getTypeName"
                | "isAnonymousClass"
                | "isLocalClass"
                | "isMemberClass"
                | "isUnnamedClass"
                | "getProtectionDomain"
                | "isRecord"
                | "getAnnotatedSuperclass"
                | "getAnnotatedInterfaces"
                | "getNestHost"
                | "isHidden"
                | "isSealed"
        ),
        _ => false,
    }
}

/// Safe names shared by the supported root tables. A name that is also a
/// lookup on another root must be classified by that root rather than this
/// table when the receiver identity is known.
fn safe(root: Root, name: &str) -> bool {
    if safe_zero_arg_getter(root, name) {
        return true;
    }
    if root == Root::ClassLoader {
        return matches!(
            name,
            "getResource"
                | "getResources"
                | "resources"
                | "getResourceAsStream"
                | "getSystemResource"
                | "getSystemResources"
                | "getSystemResourceAsStream"
                | "getDefinedPackage"
                | "setDefaultAssertionStatus"
                | "setPackageAssertionStatus"
                | "setClassAssertionStatus"
                | "clearAssertionStatus"
        );
    }
    if root == Root::Kotlin {
        return matches!(
            name,
            "simpleName"
                | "qualifiedName"
                | "visibility"
                | "isInstance"
                | "equals"
                | "hashCode"
                | "toString"
        );
    }
    if root == Root::MethodHandles {
        // These factory/combinator APIs use a supplied class, value, method
        // type, or existing handle; they do not find a workspace member by
        // name. The lookup-class and mode accessors only describe a Lookup.
        // All find*, bind, unreflect*, revealDirect, define*, class-data and
        // initialization operations remain outside this safe list.
        return matches!(
            name,
            "lookup"
                | "publicLookup"
                | "privateLookupIn"
                | "lookupClass"
                | "previousLookupClass"
                | "lookupModes"
                | "in"
                | "dropLookupMode"
                | "hasPrivateAccess"
                | "hasFullPrivilegeAccess"
                | "arrayConstructor"
                | "arrayLength"
                | "arrayElementGetter"
                | "arrayElementSetter"
                | "arrayElementVarHandle"
                | "byteArrayViewVarHandle"
                | "byteBufferViewVarHandle"
                | "spreadInvoker"
                | "exactInvoker"
                | "invoker"
                | "varHandleExactInvoker"
                | "varHandleInvoker"
                | "explicitCastArguments"
                | "permuteArguments"
                | "constant"
                | "identity"
                | "zero"
                | "empty"
                | "insertArguments"
                | "dropArguments"
                | "dropArgumentsToMatch"
                | "dropReturn"
                | "filterArguments"
                | "collectArguments"
                | "filterReturnValue"
                | "foldArguments"
                | "guardWithTest"
                | "catchException"
                | "throwException"
                | "loop"
                | "whileLoop"
                | "doWhileLoop"
                | "countedLoop"
                | "iteratedLoop"
                | "tryFinally"
                | "tableSwitch"
                | "memorySegmentViewVarHandle"
                | "filterValue"
                | "filterCoordinates"
                | "insertCoordinates"
                | "permuteCoordinates"
                | "collectCoordinates"
                | "dropCoordinates"
                | "toString"
        );
    }
    if root != Root::Class {
        return false;
    }
    matches!(
        name,
        "isInstance"
            | "cast"
            | "isAssignableFrom"
            | "hashCode"
            | "equals"
            | "toString"
            | "getResourceAsStream"
            | "getResource"
            | "getAnnotation"
            | "getDeclaredAnnotation"
            | "isAnnotationPresent"
            | "accessFlags"
            | "toGenericString"
            | "desiredAssertionStatus"
            | "asSubclass"
            | "getAnnotationsByType"
            | "getDeclaredAnnotationsByType"
            | "isNestmateOf"
            | "descriptorString"
            | "componentType"
            | "arrayType"
            | "describeConstable"
    )
}
/// A member on an established root uses the strict complement. For unknown
/// receivers only names known to discover members enter the veto inventory.
pub(super) fn classify(name: &str, root: Option<Root>) -> Option<Reach> {
    let Some(root) = root else {
        // Scala reflection and Kotlin extension APIs are guarded by their
        // package presence; their common method names alone are not evidence
        // that an unrelated receiver belongs to one of those packages.
        if matches!(
            name,
            "runtimeMirror"
                | "reflectClass"
                | "reflectModule"
                | "reflectMethod"
                | "reflectField"
                | "classSymbol"
                | "staticClass"
                | "staticModule"
                | "decl"
                | "member"
                | "decls"
                | "typeOf"
                | "reflect"
                | "javaConstructor"
                | "javaField"
                | "javaGetter"
                | "javaMethod"
                | "javaSetter"
                | "kotlinFunction"
                | "kotlinProperty"
                | "memberFunctions"
                | "declaredFunctions"
                | "functions"
                | "declaredMemberFunctions"
                | "memberExtensionFunctions"
                | "declaredMemberExtensionFunctions"
                | "staticFunctions"
                | "declaredMembers"
                | "memberProperties"
                | "declaredMemberProperties"
                | "memberExtensionProperties"
                | "declaredMemberExtensionProperties"
                | "staticProperties"
                | "primaryConstructor"
                | "createInstance"
        ) {
            return None;
        }
        return modeled(name);
    };
    if modeled_on_root(root, name) {
        modeled(name)
    } else if safe(root, name) {
        None
    } else {
        Some(Reach::All)
    }
}

fn modeled_on_root(root: Root, name: &str) -> bool {
    match root {
        Root::Class => matches!(
            name,
            "getMethod"
                | "getMethods"
                | "getDeclaredMethod"
                | "getDeclaredMethods"
                | "getField"
                | "getFields"
                | "getDeclaredField"
                | "getDeclaredFields"
                | "getConstructor"
                | "getConstructors"
                | "getDeclaredConstructor"
                | "getDeclaredConstructors"
                | "newInstance"
                | "getClasses"
                | "getDeclaredClasses"
                | "forName"
                | "getRecordComponents"
                | "getEnumConstants"
                | "getEnclosingMethod"
                | "getEnclosingConstructor"
                | "getNestMembers"
                | "getPermittedSubclasses"
        ),
        Root::ClassLoader => matches!(name, "loadClass" | "findClass"),
        Root::MethodHandles => matches!(
            name,
            "findVirtual"
                | "findSpecial"
                | "findStatic"
                | "bind"
                | "findGetter"
                | "findSetter"
                | "findStaticGetter"
                | "findStaticSetter"
                | "findVarHandle"
                | "findStaticVarHandle"
                | "findConstructor"
                | "findClass"
        ),
        Root::Kotlin => matches!(
            name,
            "members"
                | "getMembers"
                | "nestedClasses"
                | "getNestedClasses"
                | "sealedSubclasses"
                | "getSealedSubclasses"
                | "supertypes"
                | "getSupertypes"
                | "typeParameters"
                | "getTypeParameters"
                | "objectInstance"
                | "getObjectInstance"
                | "getConstructors"
                | "java"
                | "javaObjectType"
                | "javaPrimitiveType"
                | "getJavaClass"
                | "getJavaObjectType"
                | "getJavaPrimitiveType"
                | "annotations"
                | "getAnnotations"
                | "memberFunctions"
                | "declaredFunctions"
                | "functions"
                | "declaredMemberFunctions"
                | "memberExtensionFunctions"
                | "declaredMemberExtensionFunctions"
                | "staticFunctions"
                | "memberProperties"
                | "declaredMemberProperties"
                | "memberExtensionProperties"
                | "declaredMemberExtensionProperties"
                | "staticProperties"
                | "declaredMembers"
                | "constructors"
                | "primaryConstructor"
                | "createInstance"
        ),
        Root::Scala | Root::Unknown => false,
    }
}

use super::dead_code_vetoes::node_text;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::symbol_path::strip_backtick_quotes;
use brokk_bifrost_core::analyzer::tree_walk::named_children;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

#[derive(Clone, Debug)]
pub(super) struct Trigger {
    pub reach: Reach,
    pub location: String,
    pub name: String,
    /// Exact Java string operand for supported singular member lookups.
    pub member_name: Option<String>,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for Trigger {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;

        size_of::<Self>()
            + allocation_size(self.name.capacity())
            + allocation_size(self.location.capacity())
            + self
                .member_name
                .as_ref()
                .map_or(0, |s| allocation_size(s.capacity()))
    }
}

#[cfg(test)]
mod reach_index_tests {
    use super::*;

    #[test]
    fn indexed_reach_preserves_sorted_first_site() {
        let sites = vec![
            Trigger {
                reach: Reach::Fields,
                location: "a:1".into(),
                name: "getField".into(),
                member_name: Some("x".into()),
            },
            Trigger {
                reach: Reach::Methods,
                location: "b:1".into(),
                name: "getMethod".into(),
                member_name: Some("x".into()),
            },
            Trigger {
                reach: Reach::Methods,
                location: "c:1".into(),
                name: "getMethods".into(),
                member_name: None,
            },
            Trigger {
                reach: Reach::Fields,
                location: "d:1".into(),
                name: "getFields".into(),
                member_name: None,
            },
            Trigger {
                reach: Reach::Members,
                location: "e:1".into(),
                name: "members".into(),
                member_name: None,
            },
            Trigger {
                reach: Reach::Constructors,
                location: "f:1".into(),
                name: "newInstance".into(),
                member_name: None,
            },
            Trigger {
                reach: Reach::Types,
                location: "g:1".into(),
                name: "forName".into(),
                member_name: None,
            },
        ];
        for with_package in [false, true] {
            let mut selected: Vec<_> = sites.iter().collect();
            let package = Trigger {
                reach: Reach::All,
                location: "z:1".into(),
                name: "reflection package".into(),
                member_name: None,
            };
            if with_package {
                selected.insert(0, &package);
            }
            let owned: Vec<_> = selected
                .into_iter()
                .map(|s| Trigger {
                    reach: s.reach,
                    location: s.location.clone(),
                    name: s.name.clone(),
                    member_name: s.member_name.clone(),
                })
                .collect();
            let index = ReachIndex::new(&owned, || false).unwrap();
            for java in [false, true] {
                for (class, constructor, method, field) in [
                    (true, false, false, false),
                    (false, true, false, false),
                    (false, false, true, false),
                    (false, false, false, true),
                    (false, false, false, false),
                ] {
                    for name in ["x", "y"] {
                        let candidate = CandidateReach {
                            name,
                            java,
                            class,
                            constructor,
                            method,
                            field,
                        };
                        let expected = owned.iter().find(|site| match site.reach {
                            Reach::All => true,
                            Reach::Types => class,
                            Reach::Constructors => constructor,
                            Reach::Members => method || field,
                            Reach::Methods => {
                                (method || (!java && field))
                                    && (!java
                                        || site.member_name.as_deref().is_none_or(|n| n == name))
                            }
                            Reach::Fields => {
                                field
                                    && (!java
                                        || site.member_name.as_deref().is_none_or(|n| n == name))
                            }
                        });
                        assert_eq!(
                            index.find(&candidate).map(|s| &s.location),
                            expected.map(|s| &s.location)
                        );
                    }
                }
            }
        }
        assert!(ReachIndex::new(&sites, || true).is_none());
    }
}

#[cfg(test)]
mod package_walk_tests {
    use super::*;

    #[test]
    fn scala_package_walk_visits_sibling_clauses_once() {
        let mut source = String::new();
        for n in 0..1000 {
            source.push_str(&format!("package p{n} {{ object U{n} }}\n"));
        }
        source.push_str("package scala { package reflect { object Probe } }\n");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::scala::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let mut stack = vec![(tree.root_node(), ScalaPackage::Start)];
        let mut nodes = 0usize;
        let mut clauses = 0usize;
        let mut matches = 0usize;
        while let Some((node, state)) = stack.pop() {
            nodes += 1;
            if node.kind() == "package_clause" {
                clauses += 1;
                matches += usize::from(state.matches());
            }
            push_scala_package_children(node, &source, state, &mut stack);
        }
        assert_eq!(clauses, 1002);
        assert_eq!(matches, 2);
        assert!(nodes < 20 * clauses, "{nodes} nodes for {clauses} clauses");
    }

    #[test]
    fn scala_package_walk_matches_existing_scope_for_nested_and_sequential_clauses() {
        for source in [
            "package scala\npackage reflect\npackage runtime\nobject U",
            "package com\npackage scala\npackage reflect\nobject U",
            "package outer { package inner { object U } }\npackage scala { package reflect { object V } }",
            "package scala.reflect\nimport runtime.universe\nobject U",
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&brokk_bifrost_jvm::scala::language::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error(), "{source}");
            let root = tree.root_node();
            let mut stack = vec![(root, ScalaPackage::Start)];
            let mut clauses = 0;
            while let Some((node, state)) = stack.pop() {
                if node.kind() == "package_clause" {
                    clauses += 1;
                    let position =
                        node.child_by_field_name("body")
                            .map_or(node.start_byte(), |body| {
                                body.start_byte()
                                    .saturating_add(1)
                                    .min(body.end_byte().saturating_sub(1))
                            });
                    let old = brokk_bifrost_jvm::scala::wildcard_imports::scala_enclosing_package_segments_at(root, source, position);
                    let old: Vec<_> = old.iter().map(|part| strip_backtick_quotes(part)).collect();
                    let old = old.strip_prefix(&["_root_"]).unwrap_or(&old);
                    assert_eq!(
                        state.matches(),
                        matches!(
                            old,
                            ["scala"]
                                | ["scala", "reflect"]
                                | ["scala", "reflect", "runtime"]
                                | ["scala", "reflect", "api"]
                        ),
                        "{source} {old:?}"
                    );
                }
                push_scala_package_children(node, source, state, &mut stack);
            }
            assert!(clauses > 0);
        }
    }
}

#[cfg(test)]
mod reference_tests {
    use super::*;

    #[test]
    fn java_constructor_reference_does_not_select_its_receiver_name() {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        for (expression, expected) in [
            ("getMethods /*receiver*/ :: /*terminal*/ new", false),
            ("Class /*receiver*/ :: /*terminal*/ getMethods", true),
        ] {
            let source = format!("class getMethods {{}} class U {{ Object f = {expression}; }}");
            let tree = parser.parse(&source, None).unwrap();
            assert!(!tree.root_node().has_error());
            let triggers = scan(tree.root_node(), &source, Language::Java, "U.java");
            assert_eq!(
                triggers
                    .iter()
                    .any(|trigger| trigger.reach == Reach::Methods && trigger.name == "getMethods"),
                expected,
                "{expression}: {triggers:?}"
            );
        }
    }
}

/// Public/protected JDK 8 through 25 API overload arities, unioned
/// by name across Class, ClassLoader, MethodHandles, MethodHandles.Lookup, Constructor,
/// Method, Field, Array, Proxy, Executable, AccessibleObject, RecordComponent,
/// MethodHandle and VarHandle, plus shared modeled names on Kotlin KClass,
/// KCallable, KFunction and KProperty. See the Java SE API docs for each
/// version; nonpublic JDK 21 overloads are included too. Unlisted names stay
/// possible: Kotlin/Scala or an unmodeled overload must never be ruled out
/// merely because this table lacks an entry.
fn compatible_arity(name: &str, n: usize) -> bool {
    match name {
        "getMethod" | "getDeclaredMethod" => n >= 1, // String, Class<?>...
        "getConstructor" | "getDeclaredConstructor" | "newInstance" => true, // varargs
        "forName" => matches!(n, 1..=3),
        "loadClass" => matches!(n, 1 | 2),
        "getMethods"
        | "getDeclaredMethods"
        | "getFields"
        | "getDeclaredFields"
        | "getConstructors"
        | "getDeclaredConstructors"
        | "getClasses"
        | "getDeclaredClasses"
        | "getRecordComponents"
        | "getEnumConstants"
        | "getEnclosingMethod"
        | "getEnclosingConstructor"
        | "getNestMembers"
        | "getPermittedSubclasses"
        | "getPackages" => n == 0,
        "registerAsParallelCapable" => n <= 1,
        "findClass" | "findResource" => matches!(n, 1 | 2),
        "defineClass" => matches!(n, 1 | 3..=5),
        "definePackage" => matches!(n, 1 | 2 | 8),
        "getField"
        | "getDeclaredField"
        | "unreflect"
        | "unreflectConstructor"
        | "unreflectGetter"
        | "unreflectSetter"
        | "unreflectVarHandle"
        | "revealDirect"
        | "ensureInitialized"
        | "accessClass"
        | "findLibrary"
        | "findLoadedClass"
        | "findResources"
        | "findSystemClass"
        | "getClassLoadingLock"
        | "resolveClass" => n == 1,
        "findConstructor" | "unreflectSpecial" | "reflectAs" | "setSigners" => n == 2,
        "bind"
        | "findVirtual"
        | "findStatic"
        | "findGetter"
        | "findSetter"
        | "findStaticGetter"
        | "findStaticSetter"
        | "findVarHandle"
        | "findStaticVarHandle"
        | "classData" => n == 3,
        "findSpecial" | "classDataAt" => n == 4,
        "defineHiddenClass" => n >= 2,
        "defineHiddenClassWithClassData" => n >= 3,
        _ => true,
    }
}

// Kotlin exposes zero-argument Java getters as synthetic properties. Construct
// the getter from the selected property and reuse the modeled-name and arity
// tables so aliases cannot drift from their underlying reflection operations.
fn kotlin_java_property_reach(name: &str) -> Option<Reach> {
    let getter = kotlin_java_getter_name(name)?;
    for candidate in [getter.as_str(), name] {
        if (candidate.starts_with("get") || candidate.starts_with("is"))
            && compatible_arity(candidate, 0)
            && !compatible_arity(candidate, 1)
            && let Some(reach) = classify(candidate, None)
        {
            return Some(reach);
        }
    }
    None
}

fn kotlin_java_getter_name(name: &str) -> Option<String> {
    let mut chars = name.chars();
    let first = chars.next()?;
    Some(format!(
        "get{}{}",
        first.to_ascii_uppercase(),
        chars.as_str()
    ))
}

// `isX` remains unchanged; other JavaBean getters use `getX`.
fn kotlin_safe_java_property(root: Root, name: &str) -> bool {
    if name.starts_with("is") && safe_zero_arg_getter(root, name) {
        return true;
    }
    kotlin_java_getter_name(name).is_some_and(|getter| safe_zero_arg_getter(root, &getter))
}

// Property reads and callable references can both select a synthetic getter.
fn classify_kotlin_property(name: &str, root: Option<Root>) -> Option<Reach> {
    if root.is_some_and(|root| kotlin_safe_java_property(root, name)) {
        return None;
    }
    kotlin_java_property_reach(name).or_else(|| classify(name, root))
}

// Only table-backed Class names establish that a leading `java` could
// be the Kotlin KClass property rather than a package qualifier.
fn kotlin_java_head_selects_class_member(
    node: Node<'_>,
    source: &str,
    aliases: &HashMap<String, Vec<Vec<String>>>,
) -> Option<bool> {
    let parent = node
        .parent()
        .filter(|parent| parent.kind() == "navigation_expression")?;
    if brokk_bifrost_jvm::kotlin::syntax::kotlin_navigation_receiver(parent) != Some(node) {
        return None;
    }
    let member = brokk_bifrost_jvm::kotlin::syntax::kotlin_navigation_member(parent)?;
    let name = strip_backtick_quotes(node_text(member, source));
    Some(interpretations(name, aliases).any(|name| {
        safe(Root::Class, name)
            || modeled_on_root(Root::Class, name)
            || kotlin_safe_java_property(Root::Class, name)
            || kotlin_java_getter_name(name).is_some_and(|getter| {
                modeled_on_root(Root::Class, &getter)
                    && compatible_arity(&getter, 0)
                    && !compatible_arity(&getter, 1)
            })
    }))
}

/// Return an argument count only when the AST proves it. References, missing
/// arguments, spreads, named arguments, and unfamiliar shapes remain unknown.
fn proven_arity(node: Node<'_>, language: Language) -> Option<usize> {
    let args = match (language, node.kind()) {
        (Language::Java, "method_invocation") => node.child_by_field_name("arguments")?,
        (Language::Kotlin, "navigation_expression" | "simple_identifier") => {
            let call = brokk_bifrost_jvm::kotlin::syntax::kotlin_call_with_callee(node)?;
            // Trailing lambdas and omitted/default argument forms are left unknown.
            let args = brokk_bifrost_jvm::kotlin::syntax::kotlin_value_arguments(call)?;
            if brokk_bifrost_jvm::kotlin::syntax::kotlin_call_arity(call)
                != named_children(args)
                    .into_iter()
                    .filter(|n| !n.is_extra())
                    .count()
            {
                return None;
            }
            args
        }
        (Language::Scala, "field_expression" | "identifier" | "operator_identifier") => {
            let call = node.parent().filter(|p| {
                p.kind() == "call_expression" && p.child_by_field_name("function") == Some(node)
            })?;
            let args = call.child_by_field_name("arguments")?;
            if args.kind() != "arguments" {
                return None;
            }
            args
        }
        _ => return None,
    };
    if args.has_error() {
        return None;
    }
    let arguments: Vec<_> = named_children(args)
        .into_iter()
        .filter(|n| !n.is_extra())
        .collect();
    for argument in &arguments {
        if language == Language::Kotlin {
            if argument.kind() != "value_argument" {
                return None;
            }
            let mut cursor = argument.walk();
            if argument.children(&mut cursor).any(|child| {
                child.kind() == "=" || child.kind() == "spread_expression" || child.kind() == "*"
            }) {
                return None;
            }
        }
        if language == Language::Scala
            && !matches!(
                argument.kind(),
                "identifier" | "integer_literal" | "string" | "string_literal" | "field_expression"
            )
        {
            return None;
        }
    }
    Some(arguments.len())
}

fn syntactic_root(
    node: Node<'_>,
    source: &str,
    prefixes: &HashMap<usize, Vec<&str>>,
) -> Option<Root> {
    syntactic_root_bounded(node, source, prefixes, 0)
}

fn syntactic_root_bounded(
    node: Node<'_>,
    source: &str,
    prefixes: &HashMap<usize, Vec<&str>>,
    depth: u8,
) -> Option<Root> {
    if depth == 32 {
        // Malformed or extremely nested receiver chains cannot prove absence.
        return Some(Root::Unknown);
    }
    if matches!(node.kind(), "class_literal" | "class_literal_expression") {
        return Some(Root::Class);
    }
    if brokk_bifrost_jvm::kotlin::syntax::kotlin_class_literal_type(node).is_some() {
        return Some(Root::Kotlin);
    }
    if matches!(
        node.kind(),
        "field_access" | "field_expression" | "navigation_expression" | "scoped_identifier"
    ) {
        let parts = prefixes
            .get(&node.id())
            .map(Vec::as_slice)
            .unwrap_or_default();
        if parts.starts_with(&["scala", "reflect", "runtime"])
            || parts.starts_with(&["scala", "reflect", "api"])
        {
            return Some(Root::Scala);
        }
        if parts.starts_with(&["kotlin", "reflect"]) {
            return Some(Root::Kotlin);
        }
        if parts == ["java", "lang", "Class"] {
            return Some(Root::Class);
        }
        if parts == ["java", "lang", "ClassLoader"] {
            return Some(Root::ClassLoader);
        }
        if parts.starts_with(&["java", "lang", "invoke", "MethodHandles"]) {
            return Some(Root::MethodHandles);
        }
    }
    if node.kind() == "method_invocation" {
        let name = node
            .child_by_field_name("name")
            .map(|n| node_text(n, source));
        if name == Some("getClass") {
            return Some(Root::Class);
        }
        if matches!(name, Some("forName" | "lookup")) {
            let parent = node
                .child_by_field_name("object")
                .and_then(|n| syntactic_root_bounded(n, source, prefixes, depth + 1));
            if parent == Some(Root::Unknown) {
                return parent;
            }
            if name == Some("forName") && parent == Some(Root::Class) {
                return parent;
            }
            if name == Some("lookup") && parent == Some(Root::MethodHandles) {
                return parent;
            }
        }
    }
    if node.kind() == "navigation_expression" {
        let member = brokk_bifrost_jvm::kotlin::syntax::kotlin_navigation_member(node)
            .map(|n| node_text(n, source));
        let receiver = named_children(node).into_iter().next();
        if member == Some("java") {
            let parent =
                receiver.and_then(|n| syntactic_root_bounded(n, source, prefixes, depth + 1));
            if parent == Some(Root::Unknown) {
                return parent;
            }
            if parent == Some(Root::Kotlin) {
                return Some(Root::Class);
            }
        }
    }
    if matches!(node.kind(), "call_expression" | "generic_function")
        && node
            .child_by_field_name("function")
            .is_some_and(|n| node_text(n, source) == "classOf")
    {
        return Some(Root::Class);
    }
    // These root names are recognized by spelling, so a selected source that
    // shadows Class, ClassLoader, MethodHandles, Lookup or KClass can withhold
    // findings. This fails closed; use-site resolution is tracked by #20891.
    if matches!(
        node.kind(),
        "identifier" | "type_identifier" | "simple_identifier"
    ) {
        return match strip_backtick_quotes(node_text(node, source)) {
            "Class" => Some(Root::Class),
            "ClassLoader" => Some(Root::ClassLoader),
            "MethodHandles" | "Lookup" => Some(Root::MethodHandles),
            "KClass" => Some(Root::Kotlin),
            _ => None,
        };
    }
    None
}

/// Extract invocation and selection nodes, retaining uncertainty about the
/// receiver. Grammar shapes use language-owned structural helpers and fields.
fn reflection_package<'a>(parts: impl IntoIterator<Item = &'a str>, scala: bool) -> bool {
    let mut parts = parts.into_iter();
    let first = parts.next();
    let rooted = first == Some("_root_");
    let first = if rooted { parts.next() } else { first };
    let second = parts.next();
    let third = parts.next();
    matches!(
        (first, second, third),
        (Some("scala"), Some("reflect"), Some("runtime" | "api"))
            | (Some("kotlin"), Some("reflect"), Some("full" | "jvm"))
    ) || (scala && !rooted && matches!((first, second), (Some("reflect"), Some("runtime" | "api"))))
}

/// Expand structured aliases as a conservative union, with a file-sized
/// budget. Scala alias cycles and exhausted budgets fail closed; unresolved
/// heads are absolute. Kotlin import targets are absolute after one expansion.
fn path_reaches_reflection<'a>(
    parts: Vec<&'a str>,
    language: Language,
    aliases: &'a HashMap<String, Vec<Vec<String>>>,
    import_count: usize,
    matches_path: impl Fn(&[&str]) -> bool,
) -> bool {
    let mut pending = vec![(parts, Vec::<&str>::new())];
    let mut expansions = 0usize;
    while let Some((path, visited)) = pending.pop() {
        if matches_path(&path) {
            return true;
        }
        // An explicitly rooted Scala path is already absolute and must never
        // be rebound through a same-named local alias.
        if path.first() == Some(&"_root_") {
            continue;
        }
        let Some(&head) = path.first() else {
            continue;
        };
        if let Some(targets) = aliases.get(head) {
            if language == Language::Kotlin {
                for target in targets {
                    let mut next: Vec<&str> = target.iter().map(String::as_str).collect();
                    next.extend_from_slice(&path[1..]);
                    if matches_path(&next) {
                        return true;
                    }
                }
                continue;
            }
            if visited.contains(&head) {
                return true;
            }
            for target in targets {
                expansions += 1;
                if expansions > import_count {
                    return true;
                }
                let mut next_visited = visited.clone();
                next_visited.push(head);
                let mut next: Vec<&str> = target.iter().map(String::as_str).collect();
                next.extend_from_slice(&path[1..]);
                pending.push((next, next_visited));
            }
        }
    }
    false
}

fn import_reaches_reflection<'a>(
    parts: Vec<&'a str>,
    renamed: bool,
    wildcard: bool,
    language: Language,
    aliases: &'a HashMap<String, Vec<Vec<String>>>,
    import_count: usize,
) -> bool {
    if language == Language::Kotlin {
        // Kotlin import paths are absolute, even when an earlier alias has
        // the same first segment. Imports never resolve through local aliases.
        return reflection_package(parts.iter().copied(), false)
            || (renamed
                && matches!(
                    parts.as_slice(),
                    ["scala"] | ["scala", "reflect"] | ["kotlin"] | ["kotlin", "reflect"]
                ));
    }
    path_reaches_reflection(parts, language, aliases, import_count, |path| {
        let rooted = path == ["_root_"];
        let normalized = path.strip_prefix(&["_root_"]).unwrap_or(path);
        reflection_package(path.iter().copied(), language == Language::Scala)
            || (renamed
                && (rooted
                    || matches!(
                        normalized,
                        ["scala"] | ["scala", "reflect"] | ["kotlin"] | ["kotlin", "reflect"]
                    )))
            || (wildcard && rooted)
            || (language == Language::Scala
                && (normalized == ["scala", "reflect"]
                    || (wildcard && (normalized == ["scala"] || normalized == ["reflect"]))))
    })
}

fn interpretations<'a>(
    name: &'a str,
    aliases: &'a HashMap<String, Vec<Vec<String>>>,
) -> impl Iterator<Item = &'a str> {
    std::iter::once(name).chain(
        aliases
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|path| path.last().map(String::as_str)),
    )
}

// Alias targets use the same spelling-based root rule, including its
// fail-closed shadowing limitation; use-site resolution is tracked by #20891.
fn aliased_root(
    node: Node<'_>,
    prefixes: &HashMap<usize, Vec<&str>>,
    aliases: &HashMap<String, Vec<Vec<String>>>,
) -> Vec<Root> {
    let parts = prefixes
        .get(&node.id())
        .map(Vec::as_slice)
        .unwrap_or_default();
    let Some(first) = parts.first() else {
        return Vec::new();
    };
    let mut roots = Vec::new();
    for path in aliases.get(*first).into_iter().flatten() {
        let expanded: Vec<&str> = path
            .iter()
            .map(String::as_str)
            .chain(parts.iter().skip(1).copied())
            .collect();
        let expanded = expanded.strip_prefix(&["_root_"]).unwrap_or(&expanded);
        let root = match expanded {
            ["Class"] | ["java", "lang", "Class"] => Some(Root::Class),
            ["ClassLoader"] | ["java", "lang", "ClassLoader"] => Some(Root::ClassLoader),
            ["MethodHandles"] | ["Lookup"] | ["java", "lang", "invoke", "MethodHandles", ..] => {
                Some(Root::MethodHandles)
            }
            ["KClass"] | ["kotlin", "reflect", "KClass"] => Some(Root::Kotlin),
            ["scala", "reflect", "runtime" | "api", ..] => Some(Root::Scala),
            _ => None,
        };
        if let Some(root) = root {
            roots.push(root);
        }
    }
    roots
}

// Only these package prefixes can match. All other prefixes stay outside the
// maximal package veto no matter how many later segments they contain.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum ScalaPackage {
    #[default]
    Start,
    Rooted,
    Scala,
    Reflect,
    RuntimeOrApi,
    Other,
}

impl ScalaPackage {
    fn extend(self, node: Node<'_>, source: &str) -> Self {
        let Some(name) = node.child_by_field_name("name") else {
            return self;
        };
        brokk_bifrost_jvm::scala::supertypes::scala_type_lookup_segments(name, source)
            .iter()
            .fold(self, |state, part| {
                match (state, strip_backtick_quotes(part)) {
                    (Self::Start, "_root_") => Self::Rooted,
                    (Self::Start | Self::Rooted, "scala") => Self::Scala,
                    (Self::Scala, "reflect") => Self::Reflect,
                    (Self::Reflect, "runtime" | "api") => Self::RuntimeOrApi,
                    _ => Self::Other,
                }
            })
    }

    fn matches(self) -> bool {
        matches!(self, Self::Scala | Self::Reflect | Self::RuntimeOrApi)
    }
}

fn push_scala_package_children<'tree>(
    node: Node<'tree>,
    source: &str,
    inherited: ScalaPackage,
    stack: &mut Vec<(Node<'tree>, ScalaPackage)>,
) {
    let mut current = inherited;
    for child in named_children(node) {
        let scoped = if matches!(child.kind(), "package_clause" | "package_object") {
            let next = current.extend(child, source);
            if child.kind() == "package_clause" && child.child_by_field_name("body").is_none() {
                current = next;
            }
            next
        } else {
            current
        };
        stack.push((child, scoped));
    }
}

pub(super) fn scan(root: Node<'_>, source: &str, language: Language, file: &str) -> Vec<Trigger> {
    // Construct only real qualifier/member paths, retaining at most four
    // segments. A call or other expression is never a path prefix.
    let mut prefixes: HashMap<usize, Vec<&str>> = HashMap::new();
    let mut aliases: HashMap<String, Vec<Vec<String>>> = HashMap::new();
    let mut import_count = 0usize;
    let mut import_nodes = HashSet::new();
    let mut scala_binding_names = HashSet::new();
    let mut pending = vec![(root, false, false)];
    while let Some((node, done, inside_import)) = pending.pop() {
        if !done {
            if language == Language::Scala
                && matches!(
                    node.kind(),
                    "val_declaration" | "var_declaration" | "val_definition" | "var_definition"
                )
            {
                scala_binding_names.extend(
                    brokk_bifrost_jvm::scala::structural::scala_declaration_binding_names(
                        node, source,
                    )
                    .into_iter()
                    .map(|name| name.id()),
                );
            }
            let inside_import =
                inside_import || matches!(node.kind(), "import_header" | "import_declaration");
            if inside_import {
                import_nodes.insert(node.id());
            }
            let imports = match (language, node.kind()) {
                (Language::Kotlin, "import_header") => {
                    brokk_bifrost_jvm::kotlin::imports::kotlin_import_info_from_node(node, source)
                        .into_iter()
                        .collect()
                }
                (Language::Scala, "import_declaration") => {
                    brokk_bifrost_jvm::scala::imports::scala_import_infos_from_node(node, source)
                }
                _ => Vec::new(),
            };
            import_count += imports.len();
            for info in imports {
                if let (Some(alias), Some(path)) = (info.alias, info.path) {
                    let path = path
                        .segments
                        .into_iter()
                        .map(|s| strip_backtick_quotes(&s).to_owned())
                        .collect();
                    aliases
                        .entry(strip_backtick_quotes(&alias).to_owned())
                        .or_default()
                        .push(path);
                }
            }
            pending.push((node, true, inside_import));
            pending.extend(
                named_children(node)
                    .into_iter()
                    .map(|child| (child, false, inside_import)),
            );
            continue;
        }
        let mut prefix = Vec::new();
        if matches!(
            node.kind(),
            "identifier" | "type_identifier" | "simple_identifier" | "operator_identifier"
        ) && node.child_count() == 0
        {
            prefix.push(strip_backtick_quotes(node_text(node, source)));
        } else {
            let link = match node.kind() {
                "field_expression" => node
                    .child_by_field_name("value")
                    .zip(node.child_by_field_name("field")),
                "field_access" => node
                    .child_by_field_name("object")
                    .zip(node.child_by_field_name("field")),
                "scoped_identifier" => node
                    .child_by_field_name("scope")
                    .zip(node.child_by_field_name("name")),
                "navigation_expression" => {
                    brokk_bifrost_jvm::kotlin::syntax::kotlin_navigation_receiver(node).zip(
                        brokk_bifrost_jvm::kotlin::syntax::kotlin_navigation_member(node),
                    )
                }
                _ => None,
            };
            if let Some((receiver, member)) = link
                && let Some(base) = prefixes.get(&receiver.id())
                && !base.is_empty()
                && let Some(tail) = prefixes.get(&member.id())
            {
                prefix.extend(base.iter().copied().take(4));
                prefix.extend(tail.iter().copied().take(4 - prefix.len()));
            } else if language == Language::Scala
                && matches!(
                    node.kind(),
                    "stable_identifier" | "stable_type_identifier" | "scoped_type_identifier"
                )
            {
                for child in named_children(node)
                    .into_iter()
                    .filter(|child| !child.is_extra())
                {
                    if !matches!(
                        child.kind(),
                        "identifier"
                            | "operator_identifier"
                            | "type_identifier"
                            | "stable_identifier"
                            | "stable_type_identifier"
                            | "scoped_type_identifier"
                    ) {
                        prefix.clear();
                        break;
                    }
                    let Some(parts) = prefixes.get(&child.id()).filter(|parts| !parts.is_empty())
                    else {
                        prefix.clear();
                        break;
                    };
                    prefix.extend(parts.iter().copied().take(4 - prefix.len()));
                    if prefix.len() == 4 {
                        break;
                    }
                }
            } else if language == Language::Kotlin && node.kind() == "user_type" {
                for child in brokk_bifrost_jvm::kotlin::syntax::kotlin_user_type_segments(node) {
                    let Some(parts) = prefixes.get(&child.id()).filter(|parts| !parts.is_empty())
                    else {
                        prefix.clear();
                        break;
                    };
                    prefix.extend(parts.iter().copied().take(4 - prefix.len()));
                    if prefix.len() == 4 {
                        break;
                    }
                }
            }
        }
        prefixes.insert(node.id(), prefix);
    }
    let mut out = Vec::new();
    if language == Language::Kotlin {
        let package =
            brokk_bifrost_jvm::kotlin::declarations::kotlin_package_components(root, source);
        if reflection_package(
            package.iter().map(|part| strip_backtick_quotes(part)),
            false,
        ) {
            out.push(Trigger {
                reach: Reach::All,
                location: format!("{file}:1"),
                name: "reflection package".to_owned(),
                member_name: None,
            });
        }
    }
    // Summaries are bounded to four names, so repeated suffixes of a deep
    // chain share one alias expansion rather than rebuilding the path.
    let mut package_cache: HashMap<Vec<&str>, bool> = HashMap::new();
    let mut stack = vec![(root, ScalaPackage::Start)];
    while let Some((node, scala_package)) = stack.pop() {
        if language == Language::Scala && node.kind() == "package_clause" && scala_package.matches()
        {
            out.push(Trigger {
                reach: Reach::All,
                location: format!("{file}:{}", node.start_position().row + 1),
                name: "reflection package".to_owned(),
                member_name: None,
            });
        }
        let imports = match (language, node.kind()) {
            (Language::Kotlin, "import_header") => {
                brokk_bifrost_jvm::kotlin::imports::kotlin_import_info_from_node(node, source)
                    .into_iter()
                    .collect()
            }
            (Language::Scala, "import_declaration") => {
                brokk_bifrost_jvm::scala::imports::scala_import_infos_from_node(node, source)
            }
            _ => Vec::new(),
        };
        for info in imports {
            let Some(path) = info.path.as_ref() else {
                continue;
            };
            let parts = path
                .segments
                .iter()
                .map(|part| strip_backtick_quotes(part))
                .collect();
            if import_reaches_reflection(
                parts,
                info.alias.is_some(),
                info.is_wildcard,
                language,
                &aliases,
                import_count,
            ) {
                out.push(Trigger {
                    reach: Reach::All,
                    location: format!("{file}:{}", node.start_position().row + 1),
                    name: "reflection package".to_owned(),
                    member_name: None,
                });
            }
        }
        if let Some(parts) = prefixes.get(&node.id()).filter(|parts| parts.len() >= 2) {
            let is_package = if language == Language::Kotlin && import_nodes.contains(&node.id()) {
                reflection_package(parts.iter().copied(), false)
            } else {
                *package_cache.entry(parts.clone()).or_insert_with(|| {
                    path_reaches_reflection(
                        parts.clone(),
                        language,
                        &aliases,
                        import_count,
                        |path| {
                            reflection_package(path.iter().copied(), language == Language::Scala)
                        },
                    )
                })
            };
            if is_package {
                out.push(Trigger {
                    reach: Reach::All,
                    location: format!("{file}:{}", node.start_position().row + 1),
                    name: "reflection package".to_owned(),
                    member_name: None,
                });
            }
        }
        // Only the selected member is owned by its navigation. Its receiver
        // and arguments remain independent uses and must still be visited.
        if matches!(
            (language, node.kind()),
            (Language::Kotlin, "simple_identifier")
                | (Language::Scala, "identifier" | "operator_identifier")
        ) && node.child_count() == 0
        {
            let parent = node.parent();
            let owned = parent.is_some_and(|p| match (language, p.kind()) {
                (Language::Kotlin, "navigation_suffix" | "callable_reference") => true,
                (Language::Scala, "field_expression") => {
                    p.child_by_field_name("field") == Some(node)
                }
                _ => false,
            });
            let declaration = match language {
                Language::Kotlin => {
                    brokk_bifrost_jvm::kotlin::syntax::kotlin_is_declaration_name(node)
                        || import_nodes.contains(&node.id())
                }
                Language::Scala => {
                    import_nodes.contains(&node.id())
                        || scala_binding_names.contains(&node.id())
                        || parent.is_some_and(|p| {
                            p.child_by_field_name("name") == Some(node)
                                || matches!(
                                    p.kind(),
                                    "class_definition"
                                        | "type_identifier"
                                        | "parameter"
                                        | "variable_declaration"
                                )
                        })
                }
                _ => false,
            };
            if !owned && !declaration {
                let written = strip_backtick_quotes(node_text(node, source));
                for (interpretation, name) in interpretations(written, &aliases).enumerate() {
                    if language == Language::Kotlin
                        && written == "java"
                        && interpretation == 0
                        && kotlin_java_head_selects_class_member(node, source, &aliases)
                            == Some(false)
                    {
                        continue;
                    }
                    let direct = classify(name, None);
                    let getter = (language == Language::Kotlin && direct.is_none())
                        .then(|| kotlin_java_getter_name(name))
                        .flatten();
                    let modeled = if language == Language::Kotlin {
                        classify_kotlin_property(name, None).map(|reach| {
                            (
                                reach,
                                if direct.is_some() {
                                    name
                                } else {
                                    getter.as_deref().unwrap_or(name)
                                },
                            )
                        })
                    } else {
                        direct.map(|reach| (reach, name))
                    };
                    if let Some((reach, operation)) = modeled
                        && !proven_arity(node, language)
                            .is_some_and(|n| !compatible_arity(operation, n))
                    {
                        out.push(Trigger {
                            reach,
                            location: format!("{file}:{}", node.start_position().row + 1),
                            name: operation.to_owned(),
                            member_name: None,
                        });
                    }
                }
            }
        }
        let parts = match (language, node.kind()) {
            (Language::Java, "method_reference") => {
                brokk_bifrost_jvm::java::graph_support::java_method_reference_parts(node).and_then(
                    |(receiver, member)| {
                        (member.kind() != "new").then_some((Some(member), Some(receiver)))
                    },
                )
            }
            (Language::Kotlin, "callable_reference") => {
                brokk_bifrost_jvm::kotlin::syntax::kotlin_callable_reference_parts(node)
                    .map(|(receiver, member)| (Some(member), receiver))
            }
            (Language::Java, "method_invocation") => node
                .child_by_field_name("name")
                .map(|n| (Some(n), node.child_by_field_name("object"))),
            (Language::Kotlin, "navigation_expression") => {
                brokk_bifrost_jvm::kotlin::syntax::kotlin_navigation_member(node)
                    .map(|n| (Some(n), named_children(node).into_iter().next()))
            }
            (Language::Scala, "field_expression") => node
                .child_by_field_name("field")
                .map(|n| (Some(n), node.child_by_field_name("value"))),
            _ => None,
        };
        if let Some((Some(member), receiver)) = parts {
            let written = strip_backtick_quotes(node_text(member, source));
            let root = receiver.and_then(|receiver| syntactic_root(receiver, source, &prefixes));
            let mut roots = vec![root];
            if let Some(receiver) = receiver {
                roots.extend(
                    aliased_root(receiver, &prefixes, &aliases)
                        .into_iter()
                        .map(Some),
                );
            }
            for name in interpretations(written, &aliases) {
                for &root in &roots {
                    let property = language == Language::Kotlin
                        && (node.kind() == "callable_reference"
                            || brokk_bifrost_jvm::kotlin::syntax::kotlin_property_read_member(
                                node,
                            )
                            .is_some());
                    let reach = if property {
                        classify_kotlin_property(name, root)
                    } else {
                        classify(name, root)
                    };
                    if let Some(reach) = reach {
                        if (root.is_none() || name != written)
                            && proven_arity(node, language)
                                .is_some_and(|n| !compatible_arity(name, n))
                        {
                            continue;
                        }
                        let name_position = match name {
                            "getMethod" | "getDeclaredMethod" | "getField" | "getDeclaredField" => {
                                Some(0)
                            }
                            "bind"
                            | "findVirtual"
                            | "findSpecial"
                            | "findStatic"
                            | "findGetter"
                            | "findSetter"
                            | "findStaticGetter"
                            | "findStaticSetter"
                            | "findVarHandle"
                            | "findStaticVarHandle" => Some(1),
                            _ => None,
                        };
                        let member_name =
                            if language == Language::Java && node.kind() == "method_invocation" {
                                node.child_by_field_name("arguments")
                                    .and_then(|args| {
                                        named_children(args)
                                            .into_iter()
                                            .filter(|n| !n.is_extra())
                                            .nth(name_position?)
                                    })
                                    .and_then(|literal| {
                                        brokk_bifrost_jvm::java::decoded_string_literal_value(
                                            literal, source,
                                        )
                                    })
                            } else {
                                None
                            };
                        out.push(Trigger {
                            reach,
                            location: format!("{file}:{}", node.start_position().row + 1),
                            name: name.to_owned(),
                            member_name,
                        });
                    }
                }
            }
        }
        if language == Language::Scala {
            push_scala_package_children(node, source, scala_package, &mut stack);
        } else {
            stack.extend(
                named_children(node)
                    .into_iter()
                    .map(|child| (child, scala_package)),
            );
        }
    }
    out
}

#[cfg(test)]
mod import_alias_tests {
    use super::*;

    #[test]
    fn kotlin_safe_properties_respect_receiver_root_and_getter_arity() {
        assert!(kotlin_safe_java_property(Root::Class, "name"));
        assert!(kotlin_safe_java_property(Root::Class, "isInterface"));
        assert!(kotlin_safe_java_property(Root::Class, "annotations"));
        assert!(kotlin_safe_java_property(Root::ClassLoader, "parent"));
        assert!(kotlin_safe_java_property(Root::Kotlin, "qualifiedName"));
        assert!(!kotlin_safe_java_property(Root::Kotlin, "annotations"));
        assert!(!kotlin_safe_java_property(Root::Class, "resource"));
        assert!(!kotlin_safe_java_property(
            Root::ClassLoader,
            "definedPackage"
        ));
    }

    #[test]
    fn transitive_import_expansion_is_bounded_and_fails_closed() {
        let mut aliases = HashMap::new();
        for parts in [
            vec!["_root_"],
            vec!["scala"],
            vec!["_root_", "scala"],
            vec!["scala", "reflect"],
            vec!["kotlin"],
            vec!["kotlin", "reflect"],
        ] {
            assert!(import_reaches_reflection(
                parts,
                true,
                false,
                Language::Scala,
                &aliases,
                1
            ));
        }
        assert!(import_reaches_reflection(
            vec!["_root_"],
            false,
            true,
            Language::Scala,
            &aliases,
            1
        ));
        aliases.insert("s".to_owned(), vec![vec!["next".to_owned()]]);
        aliases.insert(
            "next".to_owned(),
            vec![vec!["scala".to_owned(), "reflect".to_owned()]],
        );
        assert!(path_reaches_reflection(
            vec!["s", "runtime", "universe", "Mirror"],
            Language::Scala,
            &aliases,
            2,
            |path| reflection_package(path.iter().copied(), true),
        ));
        assert!(import_reaches_reflection(
            vec!["s", "runtime", "universe"],
            false,
            true,
            Language::Scala,
            &aliases,
            2
        ));
        assert!(import_reaches_reflection(
            vec!["s", "runtime"],
            false,
            true,
            Language::Scala,
            &aliases,
            1
        ));
        aliases.insert("next".to_owned(), vec![vec!["s".to_owned()]]);
        assert!(import_reaches_reflection(
            vec!["s", "runtime"],
            false,
            true,
            Language::Scala,
            &aliases,
            3
        ));
        aliases.insert("next".to_owned(), vec![vec!["unknown".to_owned()]]);
        // An unresolved expanded Scala head is an absolute non-reflection path.
        assert!(!import_reaches_reflection(
            vec!["s", "runtime"],
            false,
            true,
            Language::Scala,
            &aliases,
            3
        ));
        assert!(!reflection_package(["_root_", "reflect", "runtime"], true));
        aliases.insert(
            "com".to_owned(),
            vec![vec!["scala".to_owned(), "reflect".to_owned()]],
        );
        assert!(!import_reaches_reflection(
            vec!["_root_", "com", "runtime"],
            false,
            false,
            Language::Scala,
            &aliases,
            4
        ));
        assert!(reflection_package(["reflect", "runtime"], true));
        aliases.insert("s".to_owned(), vec![vec!["next".to_owned()]]);
        aliases.insert(
            "next".to_owned(),
            vec![vec!["kotlin".to_owned(), "reflect".to_owned()]],
        );
        assert!(!path_reaches_reflection(
            vec!["s", "full"],
            Language::Kotlin,
            &aliases,
            3,
            |path| reflection_package(path.iter().copied(), false)
        ));
        assert!(!import_reaches_reflection(
            vec!["s", "full"],
            false,
            true,
            Language::Kotlin,
            &aliases,
            3
        ));
        aliases.insert(
            "next".to_owned(),
            vec![vec!["scala".to_owned(), "collection".to_owned()]],
        );
        assert!(!import_reaches_reflection(
            vec!["s", "mutable"],
            false,
            true,
            Language::Scala,
            &aliases,
            3
        ));
    }
}
