use super::resolution_prepare::resolution_rows::{parse_endpoint_cells, parse_path_body};

#[test]
fn corrupt_path_and_endpoint_outer_shapes_fail_closed() {
    for body in ["{", "{}", "[]", "[0,0,0,0,0,0,0,0,0,0]"] {
        let error = match parse_path_body(body) {
            Ok(_) => panic!("accepted corrupt path: {body}"),
            Err(error) => error,
        };
        assert!(error.is_corrupt(), "{body}: {error:?}");
    }
    for body in ["{", "{}", "[]", "[0,0,0]"] {
        let error = match parse_endpoint_cells(body) {
            Ok(_) => panic!("accepted corrupt endpoint: {body}"),
            Err(error) => error,
        };
        assert!(error.is_corrupt(), "{body}: {error:?}");
    }
    assert!(parse_path_body("[0,0,0,0,0,0,0,0,0,0,0]").is_ok());
    assert!(parse_endpoint_cells("[0,0,0,0]").is_ok());
}

#[test]
fn corrupt_nested_path_cells_fail_closed() {
    use super::resolution_prepare::resolution_rows::{
        PathBodyContext, decode_path_row, decode_selected_endpoint,
    };
    use crate::analyzer::resolution::BindingFragmentId;
    use brokk_bifrost_core::analyzer::Language;
    let context = PathBodyContext {
        fragment: BindingFragmentId::at_ordinal(0),
    };
    for endpoint in [
        "[{},null,[],null]",
        "[[[0]],null,[],null]",
        "[[4294967296],null,[],null]",
        "[[], -1,[],null]",
        "[[],null,[false],null]",
        "[[-9223372036854775808],null,[],null]",
    ] {
        let parsed = parse_endpoint_cells(endpoint).unwrap();
        let error = decode_selected_endpoint(&context, 0, &parsed).unwrap_err();
        assert!(error.is_corrupt(), "{endpoint}: {error:?}");
    }
    for body in [
        "[[],null,[],null,[],null,[],null,[],[],[[99,0]]]",
        "[[],null,[],null,[],null,[],null,[],[],[[]]]",
        "[[],null,[],null,[],null,[],null,[[0,4294967296,0]],[],[]]",
        "[[],null,[],null,[],null,[],null,[],[[9,0,0]],[]]",
        "[[],null,[],null,[],null,[],null,[],[],[],2]",
    ] {
        let parsed = parse_path_body(body).unwrap();
        let error = decode_path_row(&context, Language::Python, 0, 0, &parsed, None).unwrap_err();
        assert!(error.is_corrupt(), "{body}: {error:?}");
    }
}

#[test]
fn corrupt_typed_bodies_fail_closed() {
    use super::resolution_prepare::typed_rows::{self, TypedRowContext};
    use crate::analyzer::resolution::{BindingFragmentId, SemanticId, test_shared_names};
    use brokk_bifrost_core::analyzer::Language;
    let context = TypedRowContext {
        fragment: BindingFragmentId::at_ordinal(0),
        ordinal: 0,
        language: Language::Python,
        names: test_shared_names(),
    };
    let semantic = SemanticId::local(0, 0);
    for body in [
        "{",
        "{}",
        "[[]]",
        "[[99,0]]",
        "[[0,4294967296]]",
        "[[0,\"x\"]]",
    ] {
        let error = typed_rows::decode_completion(context, Some(body)).unwrap_err();
        assert!(error.is_corrupt(), "{body}: {error:?}");
    }
    for body in [
        "{}",
        "[[0]]",
        "[[2,0,0,0,0]]",
        "[[0,-9223372036854775808,0,0,0]]",
        "[[0,0,4294967296,0,0]]",
        "[[0,0,0,0,2]]",
        "[[0,0,0,0,1]]",
    ] {
        let error = typed_rows::decode_intrinsic_values(context, body).unwrap_err();
        assert!(error.is_corrupt(), "{body}: {error:?}");
    }
    for body in [
        "[]",
        "[0,null,999,0,0]",
        "[false,null,0,0,0]",
        "[4294967296,null,0,0,0]",
    ] {
        let error =
            typed_rows::decode_deferred_owner_body(context, semantic, semantic, body).unwrap_err();
        assert!(error.is_corrupt(), "{body}: {error:?}");
    }
    for body in [
        "[]",
        "[0,[[]],null,[],null,null,null]",
        "[0,[],null,[],999,null,null]",
        "[4294967296,[],null,[],null,null,null]",
        "[0,[[0,0,0],[0,1,0]],null,[],null,null,null]",
    ] {
        let error =
            typed_rows::decode_callable_signature_body(context, semantic, body).unwrap_err();
        assert!(error.is_corrupt(), "{body}: {error:?}");
    }
    for arguments in [
        "[]",
        "[[[0]],[]]",
        "[[[0,0,0,false]],[0]]",
        "[[[0,4294967296,0,null]],[0]]",
        "[[[0,0,0,null]],[]]",
    ] {
        let error = typed_rows::decode_call_obligation_body(
            context,
            Language::Python,
            semantic,
            semantic,
            None,
            semantic,
            0,
            semantic,
            arguments,
            "[[],[],null,null]",
            "[]",
            None,
        )
        .unwrap_err();
        assert!(error.is_corrupt(), "{arguments}: {error:?}");
    }
}

#[test]
fn corrupt_stage_bodies_fail_closed() {
    use super::resolution_stage::codec::{decode_endpoint, decode_path};
    for body in [
        "{}",
        "[[],null,[]]",
        "[[[0]],null,[],null]",
        "[[9223372036854775807],null,[],null]",
        "[[],1152921504606846976,[],null]",
    ] {
        let error = decode_endpoint(0, body).unwrap_err();
        assert!(error.is_corrupt(), "{body}: {error:?}");
    }
    for body in [
        "{}",
        "[]",
        "[[],null,[],null,[],null,[],null,[],[],null,2]",
        "[[],null,[],null,[],null,[],null,[],[[9,0,0]],null]",
        "[[],null,[],null,[],null,[],null,[[0,4294967296,0]],[],null]",
        "[[],null,[],null,[],null,[],null,[],[],null,0,null,[[],null,0]]",
    ] {
        let error = decode_path(0, 0, body).unwrap_err();
        assert!(error.is_corrupt(), "{body}: {error:?}");
    }
}

#[test]
fn invalid_utf8_in_json_column_is_corrupt() {
    use super::stored_json_column;
    let connection = rusqlite::Connection::open_in_memory().unwrap();
    let mut statement = connection.prepare("SELECT CAST(x'80' AS TEXT)").unwrap();
    let mut rows = statement.query([]).unwrap();
    let row = rows.next().unwrap().unwrap();
    let error = stored_json_column::<_, String>(row, 0).unwrap_err();
    assert!(error.is_corrupt(), "{error:?}");
}

#[test]
fn corrupt_path_row_read_from_jsonb_fails_closed() {
    use super::resolution_prepare::resolution_rows::{PathBodyContext, decode_path_row};
    use crate::analyzer::resolution::BindingFragmentId;
    use brokk_bifrost_core::analyzer::Language;
    let mut conn = rusqlite::Connection::open_in_memory().unwrap();
    brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    let valid = "[[],null,[],null,[],null,[],null,[],[],[]]";
    conn.execute("INSERT INTO resolution_paths(blob_id,path,start_node,end_node,start_lead_scoped,end_lead_scoped,body) VALUES(1,0,0,0,0,0,jsonb(?1))", [valid]).unwrap();
    let context = PathBodyContext {
        fragment: BindingFragmentId::at_ordinal(0),
    };
    let read = || {
        let body: String = conn
            .query_row("SELECT json(body) FROM resolution_paths", [], |row| {
                row.get(0)
            })
            .unwrap();
        decode_path_row(
            &context,
            Language::Python,
            0,
            0,
            &parse_path_body(&body).unwrap(),
            None,
        )
    };
    read().unwrap();
    for value in ["[[99,0]]", "[[0]]", "[[0,4294967296]]"] {
        conn.execute(
            "UPDATE resolution_paths SET body=jsonb_set(body,'$[10]',jsonb(?1))",
            [value],
        )
        .unwrap();
        let error = read().unwrap_err();
        assert!(error.is_corrupt(), "{value}: {error:?}");
    }
}

#[test]
fn unknown_member_vocabulary_is_corrupt() {
    use super::resolution_prepare::typed_rows::{
        member_access_from_label, member_kind_from_label, member_qualifier_compatibility_from_label,
    };
    assert!(
        member_kind_from_label("not-a-kind")
            .unwrap_err()
            .is_corrupt()
    );
    assert!(
        member_access_from_label("not-an-access")
            .unwrap_err()
            .is_corrupt()
    );
    assert!(
        member_qualifier_compatibility_from_label("not-a-compatibility")
            .unwrap_err()
            .is_corrupt()
    );
}

#[test]
fn corrupt_supertype_argument_row_fails_closed() {
    use super::resolution_prepare::typed_rows::TypedRowContext;
    use crate::analyzer::resolution::{BindingFragmentId, test_shared_names};
    use brokk_bifrost_core::analyzer::Language;
    let context = TypedRowContext {
        fragment: BindingFragmentId::at_ordinal(0),
        ordinal: 0,
        language: Language::Python,
        names: test_shared_names(),
    };
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    for (json, valid) in [
        ("[3]", true),
        ("[-1]", false),
        ("[4294967296]", false),
        ("[\"x\"]", false),
    ] {
        let mut statement = conn.prepare("SELECT 0,1,2,0,0,?1").unwrap();
        let mut rows = statement.query([json]).unwrap();
        let result =
            super::resolution_typed::decode_supertype(context, rows.next().unwrap().unwrap());
        if valid {
            assert!(result.is_ok(), "{result:?}");
        } else {
            assert!(result.unwrap_err().is_corrupt(), "{json}");
        }
    }
}
