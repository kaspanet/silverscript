use silverscript_lang::ast::{
    AstComment, CommentAnchor, ContractAst, Expr, ExprKind, Span, StatementStep, format_contract_ast,
    format_contract_ast_with_comments, parse_contract_ast, parse_expression_ast,
};
use silverscript_lang::compiler::{CompileOptions, compile_contract, compile_contract_ast, sil_abi_artifact_from_compiled};

fn assert_compiled_formatted_contract_preserves_ast(source: &str, options: CompileOptions) {
    let ast = parse_contract_ast(source).expect("parse succeeds");
    let formatted = format_contract_ast(&ast);
    let compiled = compile_contract(&formatted, &[], options).expect("formatted contract compiles");

    assert_eq!(
        serde_json::to_value(&compiled.ast).expect("serialize compiled ast"),
        serde_json::to_value(&ast).expect("serialize original ast")
    );
}

fn parsed_string(source: &str) -> String {
    match parse_expression_ast(source).expect("string expression parses").kind {
        ExprKind::String(value) => value,
        kind => panic!("expected string expression, got {kind:?}"),
    }
}

#[test]
fn rejects_single_quoted_string_literals() {
    for source in ["'text'", r#"'It\'s working'"#] {
        assert!(parse_expression_ast(source).is_err(), "single-quoted string should fail: {source}");
    }
}

#[test]
fn documented_newline_escape_decodes_to_one_byte() {
    let value = parsed_string(r#""\n""#);
    assert_eq!(value.as_bytes(), &[0x0a]);
}

#[test]
fn string_parser_decodes_complete_json_escape_matrix() {
    let value = parsed_string(r#""\b\f\n\r\t\\\/\"\u0041\u00df\u6771\uD834\uDD1E""#);
    assert_eq!(value, "\u{8}\u{c}\n\r\t\\/\"Aß東𝄞");
    assert_eq!(parsed_string(r#""ends\\""#), "ends\\");
}

#[test]
fn string_parser_rejects_malformed_json_escapes() {
    for source in [r#""\x41""#, r#""\u12""#, r#""\uD800""#] {
        assert!(parse_expression_ast(source).is_err(), "malformed escape should fail: {source}");
    }
}

#[test]
fn string_formatter_round_trips_decoded_escapes() {
    let source = r#"
        contract Escapes() {
            entry main() {
                string value = "line\n\t\"quoted\"\\end\\";
                require(value.length > 0, "message\r\n");
            }
        }
    "#;
    let ast = parse_contract_ast(source).expect("escaped contract parses");
    let formatted = format_contract_ast(&ast);
    let reparsed = parse_contract_ast(&formatted).expect("formatted escaped contract reparses");

    assert!(formatted.contains(r#"\n\t\"quoted\"\\end\\"#));
    assert_eq!(format_contract_ast(&reparsed), formatted);
}

#[test]
fn formatted_string_preserves_a_literal_backslash_before_quote() {
    let source = r#"
        contract Escapes() {
            string constant VALUE = "\\\"";

            entry main() {
                require(VALUE.length == 2);
            }
        }
    "#;
    let ast = parse_contract_ast(source).expect("source parses");
    let formatted = format_contract_ast(&ast);
    let reparsed = parse_contract_ast(&formatted).expect("formatted source parses");

    let ExprKind::String(original) = &ast.constants[0].expr.kind else { panic!("original constant must be a string") };
    let ExprKind::String(round_tripped) = &reparsed.constants[0].expr.kind else { panic!("reparsed constant must be a string") };
    assert_eq!(
        round_tripped, original,
        "formatting must not consume a literal backslash before a quote; formatted source:\n{formatted}"
    );
}

#[test]
fn formats_contract_ast_into_canonical_silverscript() {
    let source = r#"
contract Pretty(sig s, pubkey pk){
int constant LIMIT=3;
byte[2] seed=byte[_](0x1234);
entry main(int x):(int, int){
int total=(x+LIMIT)*2;
int[] values=int[]{1,2,3};
values = values.append(total);
if(x>0&&x<LIMIT){
require(checkSig(s,pk), "ok");
}else{
require(tx.outputs[0].value>=total);
}
return(total, values[0]);
}
}
"#;

    let ast = parse_contract_ast(source).expect("parse succeeds");
    let formatted = format_contract_ast(&ast);

    let expected = r#"contract Pretty(sig s, pubkey pk) {
    int constant LIMIT = 3;

    byte[2] seed = byte[2](0x1234);

    entry main(int x): (int, int) {
        int total = (x + LIMIT) * 2;
        int[] values = int[]{1, 2, 3};
        values = values.append(total);
        if (x > 0 && x < LIMIT) {
            require(checkSig(s, pk), "ok");
        } else {
            require(tx.outputs[0].value >= total);
        }
        return(total, values[0]);
    }
}
"#;

    assert_eq!(formatted, expected);
}

#[test]
fn formats_as_byte_conversion() {
    let source = r#"contract Convert() {
    entry main(int x) {
        byte[_] encoded = (x + 1) as byte[4];
        require(encoded.length == 4);
    }
}
"#;

    let ast = parse_contract_ast(source).expect("parse succeeds");
    let formatted = format_contract_ast(&ast);
    assert!(formatted.contains("byte[_] encoded = (x + 1) as byte[4];"));
    parse_contract_ast(&formatted).expect("formatted conversion parses");
}

#[test]
fn formatted_contracts_parse_back_to_same_canonical_source() {
    let source = r#"
contract Advanced(int limit, pubkey owner) {
    int balance = 10;

    function compute(int x): (int, int) {
        int left = x + balance;
        int right = left * 2;
        return(left, right);
    }

    entry main() {
        (int left, int right) = compute(1 + 2 * 3);
        State {balance: int current} = readState();
        int[] values = int[]{1, 2};
        values = values.append(current);
        byte[] tail = this.activeScriptPubKey.slice(1, this.activeScriptPubKey.length);
        validateOutputState(0, State {balance: current});
        for (i, 0, limit, limit) {
            console.log("loop", i + current);
        }
        balance = current;
        require(this.ageDaa >= 10, "age");
        return(tail.split(1).1);
    }
}
"#;

    let ast = parse_contract_ast(source).expect("parse succeeds");
    let formatted = format_contract_ast(&ast);
    let reparsed = parse_contract_ast(&formatted).expect("formatted output parses");
    let reformatted = format_contract_ast(&reparsed);

    assert_eq!(reformatted, formatted);
    assert!(formatted.contains("State {balance: int current} = readState();"));
    assert!(formatted.contains("byte[] tail = this.activeScriptPubKey.slice(1, this.activeScriptPubKey.length);"));
    assert!(formatted.contains("return(tail.split(1).1);"));
}

#[test]
fn formats_g16_verify_call() {
    let source = r#"contract Groth16(byte[] verifying_key, byte[] proof, byte[32] public_input) {
    entry verify() {
        g16.verify(verifying_key, proof, public_input);
    }
}
"#;

    let ast = parse_contract_ast(source).expect("parse succeeds");
    let formatted = format_contract_ast(&ast);

    assert!(formatted.contains("g16.verify(verifying_key, proof, public_input);"));
}

#[test]
fn compiled_formatted_contract_preserves_exact_ast_for_basic_contract() {
    let source = r#"contract ExactBasic() {
    int constant LIMIT = 3;

    int balance = 10;

    function compute(int x): (int, int) {
        int left = x + balance;
        int right = left * LIMIT;
        return(left, right);
    }

    entry main() {
        int input = 1 + 2;
        (int left, int right) = compute(input);
        require(left < right, "ordered");
        console.log("pair", LIMIT + input);
    }
}
"#;

    assert_compiled_formatted_contract_preserves_ast(source, CompileOptions::default());
}

#[test]
fn compiled_formatted_contract_preserves_exact_ast_with_state_and_return() {
    let source = r#"contract ExactState() {
    int amount = 7;

    entry main(): (byte[]) {
        State {amount: int current} = readInputState(this.activeInputIndex);
        byte[] tail = this.activeScriptPubKey.slice(1, this.activeScriptPubKey.length);
        validateOutputState(0, State {amount: current});
        require(this.ageDaa >= 10, "age");
        return(tail.split(1).1);
    }
}
"#;

    assert_compiled_formatted_contract_preserves_ast(
        source,
        CompileOptions { allow_entrypoint_return: true, ..CompileOptions::default() },
    );
}

#[test]
fn formats_function_attributes_and_preserves_compilation() {
    let source = r#"contract Decls(int max_outs) {
    byte dummy = 0;

    #[covenant(binding = auth, from = 1, to = max_outs, mode = verification)]
    function spend(State prev_state, State[] new_states, int amount) {
        require(amount >= 0);
    }
}
"#;

    let ast = parse_contract_ast(source).expect("parse succeeds");
    let formatted = format_contract_ast(&ast);
    let reparsed = parse_contract_ast(&formatted).expect("formatted attributes parse");

    assert!(formatted.contains("#[covenant(binding = auth, from = 1, to = max_outs, mode = verification)]"));
    assert_eq!(
        serde_json::to_value(&reparsed).expect("serialize reparsed ast"),
        serde_json::to_value(&ast).expect("serialize original ast")
    );

    let args = [Expr::int(3)];
    let from_source = compile_contract(source, &args, CompileOptions::default()).expect("source compiles");
    let direct = compile_contract_ast(&ast, &args, CompileOptions::default()).expect("direct AST compiles");
    let round_tripped =
        compile_contract_ast(&reparsed, &args, CompileOptions::default()).expect("formatted and reparsed AST compiles");
    let from_source_artifact = sil_abi_artifact_from_compiled(&from_source, &args).expect("source artifact builds");
    let direct_artifact = sil_abi_artifact_from_compiled(&direct, &args).expect("direct AST artifact builds");
    let round_tripped_artifact =
        sil_abi_artifact_from_compiled(&round_tripped, &args).expect("formatted and reparsed AST artifact builds");
    assert_eq!(from_source_artifact, direct_artifact);
    assert_eq!(direct_artifact, round_tripped_artifact);
}

#[test]
fn formats_no_arg_and_qualified_function_attributes() {
    let source = r#"contract Attributes() {
    #[covenant.delegate]
    function delegate() {
        require(true);
    }

    #[covenant.allow(rule = manual_entrypoint_in_leader_contract)]
    entry recover() {
        require(true);
    }
}
"#;

    let ast = parse_contract_ast(source).expect("parse succeeds");
    let formatted = format_contract_ast(&ast);
    let reparsed = parse_contract_ast(&formatted).expect("formatted attributes parse");

    assert!(formatted.contains("#[covenant.delegate]\n"));
    assert!(formatted.contains("#[covenant.allow(rule = manual_entrypoint_in_leader_contract)]\n"));
    assert_eq!(
        serde_json::to_value(&reparsed).expect("serialize reparsed ast"),
        serde_json::to_value(&ast).expect("serialize original ast")
    );
}

#[test]
fn synthetic_items_preserve_ast_vector_order_after_formatting() {
    let source = r#"contract Generated() {
    int first = 1;

    entry spend() {
        require(first == 1);
    }
}
"#;

    let mut ast = parse_contract_ast(source).expect("parse succeeds");
    let mut synthetic_field = ast.fields[0].clone();
    synthetic_field.name = "second".to_string();
    synthetic_field.expr = Expr::int(2);
    synthetic_field.span = Span::default();
    synthetic_field.type_span = Span::default();
    synthetic_field.name_span = Span::default();
    ast.fields.push(synthetic_field);

    let formatted = format_contract_ast(&ast);
    let reparsed = parse_contract_ast(&formatted).expect("formatted mixed-source AST parses");
    assert_eq!(reparsed.fields.iter().map(|field| field.name.as_str()).collect::<Vec<_>>(), vec!["first", "second"]);

    let direct = compile_contract_ast(&ast, &[], CompileOptions::default()).expect("direct mixed-source AST compiles");
    let round_tripped =
        compile_contract_ast(&reparsed, &[], CompileOptions::default()).expect("formatted and reparsed mixed-source AST compiles");
    let direct_artifact = sil_abi_artifact_from_compiled(&direct, &[]).expect("direct mixed-source AST artifact builds");
    let round_tripped_artifact =
        sil_abi_artifact_from_compiled(&round_tripped, &[]).expect("formatted and reparsed mixed-source AST artifact builds");
    assert_eq!(direct_artifact, round_tripped_artifact);
}

#[test]
fn formats_consecutive_contract_fields_and_constants_without_blank_lines() {
    let source = r#"contract Compact(int a, int b) {
    struct Meta {
        int id;
    }

    int constant FIRST = 1;

    int constant SECOND = 2;

    int x = a;

    int y = b;

    entry main() {
        require(x + y == FIRST + SECOND);
    }
}
"#;

    let ast = parse_contract_ast(source).expect("parse succeeds");
    let formatted = format_contract_ast(&ast);
    let expected = r#"contract Compact(int a, int b) {
    struct Meta {
        int id;
    }

    int constant FIRST = 1;
    int constant SECOND = 2;

    int x = a;
    int y = b;

    entry main() {
        require(x + y == FIRST + SECOND);
    }
}
"#;
    assert_eq!(formatted, expected);
    assert_eq!(format_contract_ast(&parse_contract_ast(&formatted).expect("reparses")), formatted);
}

#[test]
fn formats_long_params_calls_struct_literals_and_expressions_multiline() {
    let source = r#"contract LongFormatting(byte[32] init_world_id, int init_x, int init_y, byte[32] init_occupant_agent_covid, byte[32] init_occupant_agent_type) {
    struct AgentCapsule {
        byte[32] world_id;
        byte[32] agent_id;
        int x;
        int y;
        int energy;
    }

    byte[32] world_id = init_world_id;
    int x = init_x;
    int y = init_y;
    byte[32] occupant_agent_covid = init_occupant_agent_covid;
    byte[32] occupant_agent_type = init_occupant_agent_type;

    entry advance(int gen__actor_type_prefix_len, int gen__actor_type_suffix_len, byte[32] gen__remote_agent_next_strategy) {
        AgentCapsule remote = readInputStateWithTemplate(0, gen__actor_type_prefix_len, gen__actor_type_suffix_len, occupant_agent_type);
        AgentCapsule next_state = AgentCapsule {world_id: remote.world_id, agent_id: remote.agent_id, x: remote.x + x, y: remote.y + y, energy: remote.energy - 1};
        bool ok = remote.world_id == world_id && remote.x == x && remote.y == y && remote.energy > 0 && gen__actor_type_prefix_len >= 0;
        int score = (remote.x - (remote.y - x)) + (gen__actor_type_prefix_len + gen__actor_type_suffix_len + remote.energy + next_state.energy);
        int chosen = ok ? remote.energy + gen__actor_type_prefix_len + gen__actor_type_suffix_len : next_state.energy + score;
        if (ok && chosen > 0 && remote.world_id == occupant_agent_covid && remote.agent_id == occupant_agent_type) {
            validateOutputStateWithInputTemplate(0, next_state, 0, gen__actor_type_prefix_len, gen__actor_type_suffix_len, occupant_agent_type);
        }
        require(ok && chosen >= 0 && score >= 0 && gen__remote_agent_next_strategy == occupant_agent_type, "valid transition");
    }
}
"#;

    let ast = parse_contract_ast(source).expect("parse succeeds");
    let formatted = format_contract_ast(&ast);
    let reparsed = parse_contract_ast(&formatted).expect("multiline formatted contract reparses");

    assert_eq!(format_contract_ast(&reparsed), formatted, "formatting must be idempotent:\n{formatted}");
    let original_without_spans: silverscript_lang::ast::ContractAst<'static> =
        serde_json::from_value(serde_json::to_value(&ast).expect("serialize original")).expect("deserialize original");
    let reparsed_without_spans: silverscript_lang::ast::ContractAst<'static> =
        serde_json::from_value(serde_json::to_value(&reparsed).expect("serialize reparsed")).expect("deserialize reparsed");
    assert_eq!(reparsed_without_spans, original_without_spans, "multiline formatting must preserve exact AST semantics:\n{formatted}");
    let ctor_args = [vec![1u8; 32].into(), 10.into(), 20.into(), vec![2u8; 32].into(), vec![3u8; 32].into()];
    let direct = compile_contract_ast(&ast, &ctor_args, CompileOptions::default()).expect("original AST compiles");
    let round_tripped =
        compile_contract_ast(&reparsed, &ctor_args, CompileOptions::default()).expect("multiline formatted AST compiles");
    assert_eq!(round_tripped.bytecode, direct.bytecode);
    assert!(formatted.contains("contract LongFormatting(\n    byte[32] init_world_id,\n"));
    assert!(formatted.contains("    entry advance(\n        int gen__actor_type_prefix_len,\n"));
    assert!(formatted.contains("        AgentCapsule remote = readInputStateWithTemplate(\n            0,\n"));
    assert!(formatted.contains("        AgentCapsule next_state = AgentCapsule {\n            world_id: remote.world_id,\n"));
    assert!(formatted.contains("            && remote.x == x\n"));
    assert!(formatted.contains("            ? remote.energy + gen__actor_type_prefix_len + gen__actor_type_suffix_len\n"));
    assert!(formatted.contains("        if (\n            ok\n"));
    assert!(formatted.contains("        require(\n"));
    assert!(formatted.lines().all(|line| line.len() <= 105), "long lines should be wrapped cleanly:\n{formatted}");
}

#[test]
fn formats_contract_ast_with_out_of_band_line_comments() {
    let source = r#"pragma silverscript ^0.1.0;

contract Commented(int init_a, int init_b) {
    struct Meta {
        int id;
    }

    int constant LIMIT = 3;

    int a = init_a;
    int b = init_b;

    entry main(int x) {
        if (x > 0) {
            require(a + x > 0);
        } else {
            for (i, 0, LIMIT, LIMIT) {
                require(b + i >= 0);
            }
        }
    }
}
"#;

    let ast = parse_contract_ast(source).expect("parse succeeds");
    let comments = vec![
        AstComment { anchor: CommentAnchor::Contract, text: "Generated header.\nDo not edit by hand.".to_string() },
        AstComment { anchor: CommentAnchor::Struct(0), text: ":: state layouts".to_string() },
        AstComment { anchor: CommentAnchor::Constant(0), text: ":: constants".to_string() },
        AstComment { anchor: CommentAnchor::Fields, text: ":: fields".to_string() },
        AstComment { anchor: CommentAnchor::Field(1), text: ":: secondary field".to_string() },
        AstComment { anchor: CommentAnchor::Function(0), text: ":: entrypoints".to_string() },
        AstComment { anchor: CommentAnchor::Function(0), text: ":: main entry".to_string() },
        AstComment {
            anchor: CommentAnchor::Statement { function: 0, path: vec![StatementStep::Body(0)] },
            text: ":: branch check".to_string(),
        },
        AstComment {
            anchor: CommentAnchor::Statement {
                function: 0,
                path: vec![StatementStep::Body(0), StatementStep::Then, StatementStep::Body(0)],
            },
            text: ":: positive branch".to_string(),
        },
        AstComment {
            anchor: CommentAnchor::Statement {
                function: 0,
                path: vec![StatementStep::Body(0), StatementStep::Else, StatementStep::Body(0), StatementStep::Body(0)],
            },
            text: ":: loop body".to_string(),
        },
    ];

    let formatted = format_contract_ast_with_comments(&ast, &comments);
    let expected = r#"pragma silverscript ^0.1.0;

// Generated header.
// Do not edit by hand.
contract Commented(int init_a, int init_b) {
    // :: state layouts
    struct Meta {
        int id;
    }

    // :: constants
    int constant LIMIT = 3;

    // :: fields
    int a = init_a;

    // :: secondary field
    int b = init_b;

    // :: entrypoints
    // :: main entry
    entry main(int x) {
        // :: branch check
        if (x > 0) {
            // :: positive branch
            require(a + x > 0);
        } else {
            for (i, 0, LIMIT, LIMIT) {
                // :: loop body
                require(b + i >= 0);
            }
        }
    }
}
"#;
    assert_eq!(formatted, expected);

    let reparsed = parse_contract_ast(&formatted).expect("commented contract reparses");
    let ctor_args = [1.into(), 2.into()];
    let direct = compile_contract_ast(&ast, &ctor_args, CompileOptions::default()).expect("original AST compiles");
    let round_tripped = compile_contract_ast(&reparsed, &ctor_args, CompileOptions::default()).expect("commented AST compiles");
    assert_eq!(round_tripped.bytecode, direct.bytecode);
}

#[test]
fn formats_long_prefixed_append_and_slice_within_line_width() {
    let source = r#"contract PrefixedCalls() {
    entry main(int[] very_long_accumulator_items_name, int first_extra_value, int second_extra_value, byte[] payload_bytes) {
        int[] updated_very_long_accumulator_items_name = very_long_accumulator_items_name.append(first_extra_value, second_extra_value);
        byte[] sliced_payload_segment_value_with_long_name = payload_bytes.slice(first_extra_value, second_extra_value);
        require(updated_very_long_accumulator_items_name.length > 0 && sliced_payload_segment_value_with_long_name.length >= 0);
    }
}
"#;

    let ast = parse_contract_ast(source).expect("parse succeeds");
    let formatted = format_contract_ast(&ast);

    assert!(formatted.contains("very_long_accumulator_items_name.append(\n"), "expected wrapped append:\n{formatted}");
    assert!(formatted.contains("payload_bytes.slice(\n"), "expected wrapped slice:\n{formatted}");
    for line in formatted.lines() {
        assert!(line.len() <= 100, "formatted line exceeded 100 columns ({}): {line}", line.len());
    }
    let reparsed = parse_contract_ast(&formatted).expect("wrapped append/slice reparses");
    assert_eq!(format_contract_ast(&reparsed), formatted);
    let direct = compile_contract_ast(&ast, &[], CompileOptions::default()).expect("original AST compiles");
    let round_tripped = compile_contract_ast(&reparsed, &[], CompileOptions::default()).expect("wrapped AST compiles");
    assert_eq!(round_tripped.bytecode, direct.bytecode);
}

#[test]
fn wraps_long_initializer_after_equals_without_splitting_the_literal() {
    let hash = "0123456789abcdef".repeat(4);
    let source = format!(
        r#"contract LongInitializer() {{
    byte[32] constant linked_actor_template_hash_with_a_long_name = byte[32](0x{hash});
    int constant MIN = 1;

    entry main(int value) {{
        require(value >= MIN);
        require(linked_actor_template_hash_with_a_long_name.length == 32);
    }}
}}
"#
    );

    let ast = parse_contract_ast(&source).expect("parse succeeds");
    let formatted = format_contract_ast(&ast);
    let wrapped = format!("    byte[32] constant linked_actor_template_hash_with_a_long_name =\n        byte[32](0x{hash});\n");
    assert!(formatted.contains(&wrapped), "{formatted}");
    assert!(formatted.contains("    int constant MIN = 1;\n"));
    assert!(formatted.lines().all(|line| line.len() <= 100), "{formatted}");

    let reparsed = parse_contract_ast(&formatted).expect("wrapped initializer reparses");
    assert_eq!(format_contract_ast(&reparsed), formatted);
    let direct = compile_contract_ast(&ast, &[], CompileOptions::default()).expect("original AST compiles");
    let round_tripped = compile_contract_ast(&reparsed, &[], CompileOptions::default()).expect("wrapped AST compiles");
    assert_eq!(round_tripped.bytecode, direct.bytecode);
}

#[test]
fn formats_long_left_associated_arithmetic_on_a_two_mib_stack() {
    for (op, mixed_op) in [("-", "+"), ("/", "*")] {
        let chain = format!(" {op} 1").repeat(400);
        let source =
            format!("contract Chains() {{ entry main(int start) {{ int result = start{chain} {mixed_op} 2 {op} (3 {op} 4); }} }}");
        let ast = parse_contract_ast(&source).expect("chain parses");
        let formatted = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn_scoped(scope, || format_contract_ast(&ast))
                .expect("spawn formatter")
                .join()
                .expect("formatting succeeds")
        });

        assert!(formatted.lines().all(|line| line.len() <= 100), "{formatted}");
        assert_eq!(formatted.split_ascii_whitespace().collect::<String>(), source.split_ascii_whitespace().collect::<String>());
        let reparsed = parse_contract_ast(&formatted).expect("formatted chain reparses");
        assert_eq!(format_contract_ast(&reparsed), formatted);
    }
}

fn assert_wraps_within_width(source: &str, expected: &str) {
    let ast = parse_contract_ast(source).expect("parse succeeds");
    let formatted = format_contract_ast(&ast);
    assert!(formatted.contains(expected), "{formatted}");
    assert!(formatted.lines().all(|line| line.len() <= 100), "{formatted}");
    let reparsed = parse_contract_ast(&formatted).expect("formatted contract reparses");
    assert_eq!(format_contract_ast(&reparsed), formatted);
    let original: ContractAst<'static> = serde_json::from_value(serde_json::to_value(ast).unwrap()).unwrap();
    let reparsed: ContractAst<'static> = serde_json::from_value(serde_json::to_value(reparsed).unwrap()).unwrap();
    assert_eq!(reparsed, original, "{formatted}");
}

#[test]
fn retries_assignment_when_the_wrapped_value_starts_past_the_line_limit() {
    let hex = "ab".repeat(32);
    let source =
        format!("contract Digest() {{ entry main(byte[32] data) {{ bool matches_template_digest = byte[32](0x{hex}) == data; }} }}");
    assert_wraps_within_width(&source, &format!("bool matches_template_digest =\n            byte[32](0x{hex}) == data;"));
}

#[test]
fn wraps_indexes_at_opening_delimiters() {
    let condition = "message_payload_with_signature.split(number_of_bytes_in_message_before_signature).1.length >= 0";
    let indexed = "encoded_signature_bytes_for_the_current_message_payload[number_of_bytes_in_message_before_signature]";
    let output_index = "current_transaction_output_index + number_of_earlier_transactions_in_block * number_of_payouts";
    for (expr, expected) in [
        (condition.to_string(), ".split(\n                number_of_bytes_in_message_before_signature\n            ).1.length"),
        (format!("{indexed} >= 0"), "encoded_signature_bytes_for_the_current_message_payload[\n"),
        (format!("tx.outputs[{output_index}].value >= 0"), "tx.outputs[\n"),
    ] {
        let source = format!("contract Indexes() {{ entry main() {{ require({expr}); }} }}");
        assert_wraps_within_width(&source, expected);
    }
}

#[test]
fn reserves_column_for_call_statement_terminator() {
    let message = "x".repeat(77);
    let source = format!("contract Log() {{ entry main() {{ console.log(\"{message}\"); }} }}");
    assert_wraps_within_width(&source, &format!("console.log(\n            \"{message}\"\n        );"));
}
