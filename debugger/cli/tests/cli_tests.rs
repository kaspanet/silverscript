use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn write_test_fixture() -> (std::path::PathBuf, std::path::PathBuf) {
    write_named_test_fixture("simple.sil", "simple.test.json")
}

fn write_fixture_files(
    script_name: &str,
    test_file_name: &str,
    script_source: &str,
    test_file_source: &str,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_nanos();
    let dir = std::env::temp_dir().join(format!("cli_debugger_test_fixture_{}_{}", std::process::id(), nonce));
    std::fs::create_dir_all(&dir).expect("create temp fixture dir");

    let script_path = dir.join(script_name);
    let test_file_path = dir.join(test_file_name);

    std::fs::write(&script_path, script_source).expect("write fixture contract");
    std::fs::write(&test_file_path, test_file_source).expect("write fixture test file");

    (script_path, test_file_path)
}

fn write_logging_test_fixture() -> (std::path::PathBuf, std::path::PathBuf) {
    write_fixture_files(
        "logging.sil",
        "logging.test.json",
        r#"pragma silverscript ^0.2.0;

contract Logging(int seed) {
    entry check(int a) {
        console.log("seed", seed);
        console.log("sum", seed + a);
        require(seed + a > 0);
    }
}
"#,
        r#"{
  "tests": [
    {
      "name": "log_case",
      "function": "check",
      "constructor_args": [5],
      "args": [4],
      "expect": "pass"
    }
  ]
}
"#,
    )
}

fn write_structured_console_fixture() -> std::path::PathBuf {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_nanos();
    let dir = std::env::temp_dir().join(format!("cli_debugger_console_fixture_{}_{}", std::process::id(), nonce));
    std::fs::create_dir_all(&dir).expect("create temp fixture dir");

    let script_path = dir.join("structured_console.sil");
    std::fs::write(
        &script_path,
        r#"pragma silverscript ^0.2.0;

contract DebugSmallInline() {
    int amount = 1;
    bool active = true;
    byte[1] tag = byte[1](0xaa);

    entry inspect(State[] next_states) {
        console.log("total sum of amounts: ", next_states[0].amount + next_states[1].amount);

        require(next_states[0].active == active);
        require(next_states[0].tag == tag);
        require(next_states[1].tag == byte[1](0xbb));
    }
}
"#,
    )
    .expect("write fixture contract");

    script_path
}

fn write_debug_state_fixture() -> std::path::PathBuf {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_nanos();
    let dir = std::env::temp_dir().join(format!("cli_debugger_state_fixture_{}_{}", std::process::id(), nonce));
    std::fs::create_dir_all(&dir).expect("create temp fixture dir");

    let script_path = dir.join("debug_state.sil");
    std::fs::write(
        &script_path,
        r#"pragma silverscript ^0.2.0;

contract DebugState(int ctor_x) {
    int constant const_y = 5;

    int amount = 1;
    bool active = true;
    byte[1] tag = byte[1](0xaa);
    struct Pair {
        int amount;
        byte[2] code;
    }

    entry inspect_state(State next_state) {
        int bumped = next_state.amount + 1;
        byte[1] next_tag = next_state.tag;

        require(bumped > amount);
        require(next_state.active == active);
        require(next_tag == next_state.tag);
    }

    entry inspect_state_array(State[] next_states) {
        int first_amount = next_states[0].amount;
        byte[1] second_tag = next_states[1].tag;

        require(next_states.length == 2);
        require(first_amount < next_states[1].amount);
        require(next_states[0].active == true);
        require(second_tag == next_states[1].tag);
    }

    entry inspect_pair(Pair next_pair) {
        int pair_amount = next_pair.amount;
        byte[2] pair_tag = next_pair.code;

        require(pair_amount > 0);
        require(pair_tag == next_pair.code);
    }
}
"#,
    )
    .expect("write fixture contract");

    script_path
}

fn write_named_test_fixture(script_name: &str, test_file_name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    write_fixture_files(
        script_name,
        test_file_name,
        r#"pragma silverscript ^0.2.0;

contract Simple(int x) {
    entry check(int a) {
        require(a == x);
    }
}
"#,
        r#"{
  "tests": [
    {
      "name": "pass_case",
      "function": "check",
      "constructor_args": [5],
      "args": [5],
      "expect": "pass"
    },
    {
      "name": "fail_case",
      "function": "check",
      "constructor_args": [5],
      "args": [4],
      "expect": "fail"
    }
  ]
}
"#,
    )
}

fn write_structured_args_fixture() -> (std::path::PathBuf, std::path::PathBuf) {
    write_fixture_files(
        "structured_args.sil",
        "structured_args.test.json",
        r#"pragma silverscript ^0.2.0;

contract StructuredArgs() {
    int amount = 1;
    byte[32] owner = byte[32](0x1111111111111111111111111111111111111111111111111111111111111111);

    entry inspect(State next) {
        int bumped = next.amount + 1;
        require(bumped > amount);
    }

    entry inspect_many(State[] next_states) {
        require(next_states.length == 2);
    }
}
"#,
        r#"{
  "tests": [
    {
      "name": "object_arg_pass",
      "function": "inspect",
      "args": [
        {
          "amount": 7,
          "owner": "0x2222222222222222222222222222222222222222222222222222222222222222"
        }
      ],
      "expect": "pass"
    },
    {
      "name": "object_array_arg_pass",
      "function": "inspect_many",
      "args": [
        [
          {
            "amount": 7,
            "owner": "0x2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "amount": 9,
            "owner": "0x3333333333333333333333333333333333333333333333333333333333333333"
          }
        ]
      ],
      "expect": "pass"
    }
  ]
}
"#,
    )
}

fn write_structured_ctor_fixture() -> (std::path::PathBuf, std::path::PathBuf) {
    write_fixture_files(
        "structured_ctor.sil",
        "structured_ctor.test.json",
        r#"pragma silverscript ^0.2.0;

contract StructuredCtor(Pair seed) {
    struct Pair {
        int amount;
        byte[2] code;
    }

    entry inspect() {
        require(true);
    }
}
"#,
        r#"{
  "tests": [
    {
      "name": "struct_ctor_pass",
      "function": "inspect",
      "constructor_args": [
        {
          "amount": 7,
          "code": "0x1234"
        }
      ],
      "expect": "pass"
    }
  ]
}
"#,
    )
}

fn write_covenant_debug_fixture() -> (std::path::PathBuf, std::path::PathBuf) {
    write_fixture_files(
        "cov_debug_demo.sil",
        "cov_debug_demo.test.json",
        r#"pragma silverscript ^0.2.0;

contract CovDebugDemo(int initial_value) {
    int value = initial_value;

    #[covenant(binding = cov, from = 2, to = 2, mode = verification)]
    function rebalance(State[] prev_states, State[] new_states) {
        require(prev_states.length == 2);
        require(prev_states[0].value == 10);
        require(prev_states[1].value == 20);
        require(new_states.length == 2);
    }
}
"#,
        r#"{
  "tests": [
    {
      "name": "source_leader",
      "function": "rebalance",
      "expect": "pass",
      "tx": {
        "active_input_index": 0,
        "inputs": [
          {
            "utxo_value": 5000,
            "covenant_id": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "constructor_args": [10]
          },
          {
            "utxo_value": 5000,
            "covenant_id": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "constructor_args": [20]
          }
        ],
        "outputs": [
          {
            "value": 5000,
            "covenant_id": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "authorizing_input": 0,
            "constructor_args": [30]
          },
          {
            "value": 5000,
            "covenant_id": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "authorizing_input": 0,
            "constructor_args": [40]
          }
        ]
      }
    },
    {
      "name": "source_delegate",
      "function": "rebalance",
      "expect": "pass",
      "tx": {
        "active_input_index": 1,
        "inputs": [
          {
            "utxo_value": 5000,
            "covenant_id": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "constructor_args": [10]
          },
          {
            "utxo_value": 5000,
            "covenant_id": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "constructor_args": [20]
          }
        ],
        "outputs": [
          {
            "value": 5000,
            "covenant_id": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "authorizing_input": 0,
            "constructor_args": [30]
          },
          {
            "value": 5000,
            "covenant_id": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "authorizing_input": 0,
            "constructor_args": [40]
          }
        ]
      }
    }
  ]
}
"#,
    )
}

fn write_covenant_distinct_delegate_args_fixture() -> (std::path::PathBuf, std::path::PathBuf) {
    write_fixture_files(
        "cov_distinct_delegate_args.sil",
        "cov_distinct_delegate_args.test.json",
        r#"pragma silverscript ^0.2.0;

contract CovDistinctDelegateArgs() {
    byte dummy = 0x00;

    #[covenant(binding = cov, from = 2, to = 2)]
    function transfer(State[] prev_states, State[] new_states, int amount, bool allowed) {
        require(amount >= 0);
        require(allowed);
    }

    #[covenant.delegate]
    function authorizeDelegate(byte[] witness) {
        require(witness.length > 0);
    }
}
"#,
        r#"{
  "tests": [
    {
      "name": "leader_uses_only_leader_args",
      "function": "transfer",
      "args": [1, true],
      "expect": "pass",
      "tx": {
        "active_input_index": 0,
        "inputs": [
          {
            "utxo_value": 5000,
            "covenant_id": "0x1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "utxo_value": 5000,
            "covenant_id": "0x1111111111111111111111111111111111111111111111111111111111111111"
          }
        ],
        "outputs": []
      }
    },
    {
      "name": "delegate_uses_only_delegate_args",
      "function": "transfer",
      "args": ["0x01"],
      "expect": "pass",
      "tx": {
        "active_input_index": 1,
        "inputs": [
          {
            "utxo_value": 5000,
            "covenant_id": "0x1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "utxo_value": 5000,
            "covenant_id": "0x1111111111111111111111111111111111111111111111111111111111111111"
          }
        ],
        "outputs": []
      }
    }
  ]
}
"#,
    )
}

fn write_state_first_auth_transition_fixture() -> (std::path::PathBuf, std::path::PathBuf) {
    write_fixture_files(
        "state_first_transition.sil",
        "state_first_transition.test.json",
        r#"pragma silverscript ^0.2.0;

contract CovDebugDemo(int initial_value) {
    int value = initial_value;

    #[covenant(binding = auth, from = 1, to = 1, mode = transition)]
    function rebalance(State prev_state, int delta) : (State) {
        return(State { value: prev_state.value + delta });
    }
}
"#,
        r#"{
  "tests": [
    {
      "name": "state_first_pass",
      "function": "rebalance",
      "constructor_args": [10],
      "args": [5],
      "expect": "pass",
      "tx": {
        "inputs": [
          {
            "utxo_value": 5000,
            "covenant_id": "0x0000000000000000000000000000000000000000000000000000000000000001",
            "state": { "value": 10 }
          }
        ],
        "outputs": [
          {
            "value": 5000,
            "covenant_id": "0x0000000000000000000000000000000000000000000000000000000000000001",
            "authorizing_input": 0,
            "state": { "value": 15 }
          }
        ]
      }
    },
    {
      "name": "state_first_fail",
      "function": "rebalance",
      "constructor_args": [10],
      "args": [5],
      "expect": "fail",
      "tx": {
        "inputs": [
          {
            "utxo_value": 5000,
            "covenant_id": "0x0000000000000000000000000000000000000000000000000000000000000001",
            "state": { "value": 10 }
          }
        ],
        "outputs": [
          {
            "value": 5000,
            "covenant_id": "0x0000000000000000000000000000000000000000000000000000000000000001",
            "authorizing_input": 0,
            "state": { "value": 16 }
          }
        ]
      }
    }
  ]
}
"#,
    )
}

#[test]
fn cli_debugger_repl_all_commands_smoke() {
    let tmp = std::env::temp_dir().join("cli_test_if_statement.sil");
    std::fs::write(
        &tmp,
        r#"pragma silverscript ^0.2.0;

contract IfStatement(int x, int y) {
    entry hello(int a, int b) {
        int d = a + b;
        d = d - a;
        if (d == x - 2) {
            int c = d + b;
            d = a + c;
            require(c > d);
        } else {
            require(d == a);
        }
        d = d + a;
        require(d == y);
    }
}
"#,
    )
    .expect("write temp contract");
    let contract_path = &tmp;

    let mut child = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(contract_path)
        .arg("--function")
        .arg("hello")
        .arg("--ctor-arg")
        .arg("3")
        .arg("--ctor-arg")
        .arg("10")
        .arg("--arg")
        .arg("5")
        .arg("--arg")
        .arg("5")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn silverscript-cli-debugger");

    let input = b"help\nl\nstack\nb 1\nb 7\nb\nn\nsi\nq\n";
    child.stdin.as_mut().expect("stdin available").write_all(input).expect("write stdin");

    let output = child.wait_with_output().expect("wait for silverscript-cli-debugger");
    assert!(output.status.success(), "silverscript-cli-debugger exited with status {:?}", output.status.code());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(stdout.contains("Stepping through"), "missing startup output");
    assert!(stdout.contains("(sdb)"), "missing prompt output");
    assert!(stdout.contains("Commands:"), "missing help output");
    assert!(stdout.contains("Stack:"), "missing stack output");
    let saw_line1_feedback = stdout.contains("no statement at line 1") || stdout.contains("Breakpoint set at line 1");
    assert!(saw_line1_feedback, "missing breakpoint feedback for line 1");
    assert!(stdout.contains("Breakpoint set at line 7"), "missing line-7 breakpoint success");
    let listing_contains_7 = stdout.lines().any(|line| line.contains("Breakpoints:") && line.contains('7'));
    assert!(listing_contains_7, "missing breakpoint listing containing line 7");
}

#[test]
fn cli_debugger_eval_command_reports_results_and_errors() {
    let (script_path, _test_file_path) = write_test_fixture();

    let mut child = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--function")
        .arg("check")
        .arg("--ctor-arg")
        .arg("5")
        .arg("--arg")
        .arg("5")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn silverscript-cli-debugger");

    let input = b"eval 1 + 2\ne a + 1\ne missing + 1\nq\n";
    child.stdin.as_mut().expect("stdin available").write_all(input).expect("write stdin");

    let output = child.wait_with_output().expect("wait for silverscript-cli-debugger");
    assert!(output.status.success(), "silverscript-cli-debugger exited with status {:?}", output.status.code());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(stdout.contains("1 + 2 = (int) 3"), "missing literal eval output: {stdout}");
    assert!(stdout.contains("a + 1 = (int) 6"), "missing scoped eval output: {stdout}");
    assert!(
        stdout.contains("ERROR: failed to compile debug expression: undefined identifier: missing"),
        "missing eval error output: {stdout}"
    );
}

#[test]
fn cli_debugger_runs_contract_with_temporal_state() {
    let (script_path, _test_file_path) = write_fixture_files(
        "temporal_state.sil",
        "unused.test.json",
        r#"pragma silverscript ^0.2.0;

contract TemporalState(temporal start) {
    temporal saved = start;
    temporal fixed = date("1970-01-01T00:00:02");

    entry check() {
        require(saved == start);
        require(fixed == temporal(2000));
    }
}
"#,
        r#"{"tests": []}"#,
    );

    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--function")
        .arg("check")
        .arg("--ctor-arg")
        .arg("1234")
        .arg("--run")
        .output()
        .expect("run temporal state contract");

    assert!(
        output.status.success(),
        "expected temporal state contract to run, status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("PASS"));
}

#[test]
fn cli_debugger_renders_temporal_local_as_number() {
    let (script_path, _test_file_path) = write_fixture_files(
        "temporal_local.sil",
        "unused.test.json",
        r#"pragma silverscript ^0.2.0;

contract TemporalLocal() {
    entry check() {
        temporal observed = temporal(1234);
        require(observed == temporal(1234));
    }
}
"#,
        r#"{"tests": []}"#,
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--function")
        .arg("check")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start temporal local debug session");

    child.stdin.as_mut().expect("stdin available").write_all(b"n\nvars\nq\n").expect("write debugger commands");
    let output = child.wait_with_output().expect("wait for temporal local debug session");

    assert!(output.status.success(), "silverscript-cli-debugger exited with status {:?}", output.status.code());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(stdout.contains("observed (temporal) = 1234"), "missing numeric temporal value: {stdout}");
    assert!(!stdout.contains("observed (temporal) = 0xd204"), "temporal value was rendered as bytes: {stdout}");
}

#[test]
fn cli_debugger_interactive_defers_console_logs_until_after_stepping_past_log_statement() {
    let (script_path, _test_file_path) = write_logging_test_fixture();

    let mut child = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--function")
        .arg("check")
        .arg("--ctor-arg")
        .arg("5")
        .arg("--arg")
        .arg("4")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn silverscript-cli-debugger");

    child.stdin.as_mut().expect("stdin available").write_all(b"n\nq\n").expect("write stdin");

    let output = child.wait_with_output().expect("wait for silverscript-cli-debugger");
    assert!(output.status.success(), "silverscript-cli-debugger exited with status {:?}", output.status.code());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let second_log_line = "→    6 |         console.log(\"sum\", seed + a);";

    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    let line_index = stdout.find(second_log_line).expect("missing second console.log stop");
    let seed_index = stdout.find("seed 5").expect("missing first console log after stepping");
    assert!(line_index < seed_index, "console output should render after stepping past its source line: {stdout}");
    assert!(!stdout.contains("sum 9"), "second console log should stay deferred until the next stop: {stdout}");
}

#[test]
fn cli_debugger_interactive_does_not_print_console_output_before_stepping() {
    let (script_path, _test_file_path) = write_logging_test_fixture();

    let mut child = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--function")
        .arg("check")
        .arg("--ctor-arg")
        .arg("5")
        .arg("--arg")
        .arg("4")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn silverscript-cli-debugger");

    child.stdin.as_mut().expect("stdin available").write_all(b"q\n").expect("write stdin");

    let output = child.wait_with_output().expect("wait for silverscript-cli-debugger");
    assert!(output.status.success(), "silverscript-cli-debugger exited with status {:?}", output.status.code());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(!stdout.contains("seed 5"), "startup should not print deferred console output: {stdout}");
    assert!(!stdout.contains("Console:"), "console section should not render without output: {stdout}");
}

#[test]
fn cli_debugger_interactive_does_not_duplicate_startup_console_logs_for_structured_arrays() {
    let script_path = write_structured_console_fixture();

    let mut child = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--function")
        .arg("inspect")
        .arg("--arg")
        .arg(r#"[{"amount":5,"active":true,"tag":"0xaa"},{"amount":9,"active":true,"tag":"0xbb"}]"#)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn silverscript-cli-debugger");

    child.stdin.as_mut().expect("stdin available").write_all(b"n\nq\n").expect("write stdin");

    let output = child.wait_with_output().expect("wait for silverscript-cli-debugger");
    assert!(output.status.success(), "silverscript-cli-debugger exited with status {:?}", output.status.code());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let needle = "total sum of amounts:  14";

    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(stdout.matches(needle).count(), 1, "expected exactly one startup console log: {stdout}");
}

#[test]
fn cli_debugger_accepts_state_object_arg_and_renders_source_level_value() {
    let (script_path, _test_file_path) = write_structured_args_fixture();

    let mut child = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--function")
        .arg("inspect")
        .arg("--arg")
        .arg(r#"{"amount":7,"owner":"0x2222222222222222222222222222222222222222222222222222222222222222"}"#)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn silverscript-cli-debugger");

    let input = b"vars\np next\nq\n";
    child.stdin.as_mut().expect("stdin available").write_all(input).expect("write stdin");

    let output = child.wait_with_output().expect("wait for silverscript-cli-debugger");
    assert!(output.status.success(), "silverscript-cli-debugger exited with status {:?}", output.status.code());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let rendered = "{amount: 7, owner: 0x2222222222222222222222222222222222222222222222222222222222222222}";

    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(stdout.contains("Contract State:"), "missing Contract State section: {stdout}");
    assert!(stdout.contains("Call Arguments:"), "missing Call Arguments section: {stdout}");
    assert!(stdout.contains(&format!("next (State) = {rendered}")), "missing rendered State value: {stdout}");
}

#[test]
fn cli_debugger_accepts_state_object_array_arg_and_renders_source_level_value() {
    let (script_path, _test_file_path) = write_structured_args_fixture();

    let mut child = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--function")
        .arg("inspect_many")
        .arg("--arg")
        .arg(
            r#"[{"amount":7,"owner":"0x2222222222222222222222222222222222222222222222222222222222222222"},{"amount":9,"owner":"0x3333333333333333333333333333333333333333333333333333333333333333"}]"#,
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn silverscript-cli-debugger");

    let input = b"vars\np next_states\nq\n";
    child.stdin.as_mut().expect("stdin available").write_all(input).expect("write stdin");

    let output = child.wait_with_output().expect("wait for silverscript-cli-debugger");
    assert!(output.status.success(), "silverscript-cli-debugger exited with status {:?}", output.status.code());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let rendered = "[{amount: 7, owner: 0x2222222222222222222222222222222222222222222222222222222222222222}, {amount: 9, owner: 0x3333333333333333333333333333333333333333333333333333333333333333}]";

    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(stdout.contains(&format!("next_states (State[]) = {rendered}")), "missing rendered State[] value: {stdout}");
}

#[test]
fn cli_debugger_accepts_struct_constructor_arg_and_renders_source_level_value() {
    let (script_path, _test_file_path) = write_structured_ctor_fixture();

    let mut child = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--function")
        .arg("inspect")
        .arg("--ctor-arg")
        .arg(r#"{"amount":7,"code":"0x1234"}"#)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn silverscript-cli-debugger");

    let input = b"vars\np seed\nq\n";
    child.stdin.as_mut().expect("stdin available").write_all(input).expect("write stdin");

    let output = child.wait_with_output().expect("wait for silverscript-cli-debugger");
    assert!(output.status.success(), "silverscript-cli-debugger exited with status {:?}", output.status.code());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(stdout.contains("seed (Pair) = {amount: 7, code: 0x1234}"), "missing rendered constructor struct value: {stdout}");
}

#[test]
fn cli_debugger_evals_structured_state_expressions() {
    let script_path = write_debug_state_fixture();

    let mut child = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--function")
        .arg("inspect_state")
        .arg("--ctor-arg")
        .arg("4")
        .arg("--arg")
        .arg(r#"{"amount":5,"active":true,"tag":"0xaa"}"#)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn silverscript-cli-debugger");

    let input = b"eval next_state\neval next_state.amount\neval next_state.amount + amount\nq\n";
    child.stdin.as_mut().expect("stdin available").write_all(input).expect("write stdin");

    let output = child.wait_with_output().expect("wait for silverscript-cli-debugger");
    assert!(output.status.success(), "silverscript-cli-debugger exited with status {:?}", output.status.code());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(stdout.contains("next_state = (State) {amount: 5, active: true, tag: 0xaa}"), "missing state eval output: {stdout}");
    assert!(stdout.contains("next_state.amount = (int) 5"), "missing state field eval output: {stdout}");
    assert!(stdout.contains("next_state.amount + amount = (int) 6"), "missing state arithmetic eval output: {stdout}");
}

#[test]
fn cli_debugger_vars_split_constructor_args_from_constants() {
    let script_path = write_debug_state_fixture();

    let mut child = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--function")
        .arg("inspect_state")
        .arg("--ctor-arg")
        .arg("4")
        .arg("--arg")
        .arg(r#"{"amount":5,"active":true,"tag":"0xaa"}"#)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn silverscript-cli-debugger");

    let input = b"vars\nq\n";
    child.stdin.as_mut().expect("stdin available").write_all(input).expect("write stdin");

    let output = child.wait_with_output().expect("wait for silverscript-cli-debugger");
    assert!(output.status.success(), "silverscript-cli-debugger exited with status {:?}", output.status.code());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(stdout.contains("Constructor Args:"), "missing constructor args section: {stdout}");
    assert!(stdout.contains("ctor_x (int) = 4"), "missing constructor arg value: {stdout}");
    assert!(stdout.contains("Constants:"), "missing constants section: {stdout}");
    assert!(stdout.contains("const_y (int) = 5"), "missing constant value: {stdout}");
    assert!(stdout.contains("Contract State:"), "missing contract state section: {stdout}");
    assert!(stdout.contains("Call Arguments:"), "missing call arguments section: {stdout}");
    assert!(!stdout.contains("Contract Constants:"), "legacy merged section should not appear: {stdout}");
}

#[test]
fn cli_debugger_run_test_file_pass_case() {
    let (_script_path, test_file_path) = write_test_fixture();

    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg("--run")
        .arg("--test-file")
        .arg(&test_file_path)
        .arg("--test-name")
        .arg("pass_case")
        .output()
        .expect("run silverscript-cli-debugger pass test");

    assert!(
        output.status.success(),
        "expected success, status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("PASS"), "expected PASS in stdout, got: {stdout}");
}

#[test]
fn cli_debugger_run_test_file_expected_fail_case() {
    let (_script_path, test_file_path) = write_test_fixture();

    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg("--run")
        .arg("--test-file")
        .arg(&test_file_path)
        .arg("--test-name")
        .arg("fail_case")
        .output()
        .expect("run silverscript-cli-debugger expected-fail test");

    assert!(
        output.status.success(),
        "expected success for expected-fail test, status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("PASS (expected failure)"), "expected expected-failure PASS marker in stdout, got: {stdout}");
}

#[test]
fn cli_debugger_run_all_uses_test_file_suite() {
    let (_script_path, test_file_path) = write_test_fixture();

    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg("--run-all")
        .arg("--test-file")
        .arg(&test_file_path)
        .output()
        .expect("run silverscript-cli-debugger --run-all");

    assert!(
        output.status.success(),
        "expected success for run-all, status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("RUN   pass_case"), "missing pass_case header: {stdout}");
    assert!(stdout.contains("RUN   fail_case"), "missing fail_case header: {stdout}");
    assert!(stdout.contains("PASS  pass_case"), "missing pass_case status: {stdout}");
    assert!(stdout.contains("PASS  fail_case"), "missing fail_case status: {stdout}");
    assert!(stdout.contains("2 tests: 2 passed, 0 failed"), "missing summary line: {stdout}");
}

#[test]
fn cli_debugger_run_all_supports_structured_args_from_test_file() {
    let (_script_path, test_file_path) = write_structured_args_fixture();

    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg("--run-all")
        .arg("--test-file")
        .arg(&test_file_path)
        .output()
        .expect("run silverscript-cli-debugger --run-all for structured args");

    assert!(
        output.status.success(),
        "expected success for structured run-all, status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("PASS  object_arg_pass"), "missing object_arg_pass line: {stdout}");
    assert!(stdout.contains("PASS  object_array_arg_pass"), "missing object_array_arg_pass line: {stdout}");
    assert!(stdout.contains("2 tests: 2 passed, 0 failed"), "missing summary line: {stdout}");
}

#[test]
fn cli_debugger_run_all_supports_structured_constructor_args_from_test_file() {
    let (_script_path, test_file_path) = write_structured_ctor_fixture();

    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg("--run-all")
        .arg("--test-file")
        .arg(&test_file_path)
        .output()
        .expect("run silverscript-cli-debugger --run-all for structured ctor args");

    assert!(
        output.status.success(),
        "expected success for structured ctor run-all, status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("PASS  struct_ctor_pass"), "missing struct_ctor_pass line: {stdout}");
    assert!(stdout.contains("1 tests: 1 passed, 0 failed"), "missing summary line: {stdout}");
}

#[test]
fn cli_debugger_run_all_infers_test_file_from_script_path() {
    let (script_path, _test_file_path) = write_test_fixture();

    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--run-all")
        .output()
        .expect("run silverscript-cli-debugger --run-all with inferred sidecar");

    assert!(
        output.status.success(),
        "expected success for inferred run-all, status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("RUN   pass_case"), "missing pass_case header: {stdout}");
    assert!(stdout.contains("RUN   fail_case"), "missing fail_case header: {stdout}");
    assert!(stdout.contains("PASS  pass_case"), "missing pass_case status: {stdout}");
    assert!(stdout.contains("PASS  fail_case"), "missing fail_case status: {stdout}");
    assert!(stdout.contains("2 tests: 2 passed, 0 failed"), "missing summary line: {stdout}");
}

#[test]
fn cli_debugger_run_all_uses_script_override_for_mismatched_sidecar_name() {
    let (script_path, test_file_path) = write_named_test_fixture("actual_contract.sil", "suite.test.json");

    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--run-all")
        .arg("--test-file")
        .arg(&test_file_path)
        .output()
        .expect("run silverscript-cli-debugger --run-all with script override");

    assert!(
        output.status.success(),
        "expected success for run-all with script override, status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("RUN   pass_case"), "missing pass_case header: {stdout}");
    assert!(stdout.contains("RUN   fail_case"), "missing fail_case header: {stdout}");
    assert!(stdout.contains("PASS  pass_case"), "missing pass_case status: {stdout}");
    assert!(stdout.contains("PASS  fail_case"), "missing fail_case status: {stdout}");
    assert!(stdout.contains("2 tests: 2 passed, 0 failed"), "missing summary line: {stdout}");
}

#[test]
fn cli_debugger_run_test_name_infers_test_file_from_script_path() {
    let (script_path, _test_file_path) = write_test_fixture();

    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--run")
        .arg("--test-name")
        .arg("pass_case")
        .output()
        .expect("run silverscript-cli-debugger with inferred sidecar");

    assert!(
        output.status.success(),
        "expected success for inferred run test, status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("PASS"), "expected PASS in stdout, got: {stdout}");
}

#[test]
fn cli_debugger_runs_tn14_opcodes_in_contract_and_console() {
    let (_, test_file) = write_fixture_files(
        "tn14.sil",
        "tn14.test.json",
        r#"contract Hash() {
    entry check(byte[] data, byte[32] digest) {
        OpFieldDefine(byte[]{0x13}, byte[]{});
        console.log("first", OpFieldAdd(byte[]{0x10}, byte[]{0x02}) == byte[]{0x12});
        OpFieldDefine(byte[]{0x11}, byte[]{});
        console.log("valid", blake2s(data) == digest);
        console.log("field", OpFieldAdd(byte[]{0x10}, byte[]{0x02}) == byte[]{0x01});
        require(blake2s(data) == digest);
    }
}"#,
        r#"{"tests": [{
            "name": "blake2s",
            "function": "check",
            "args": ["0x616263", "0x508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"],
            "expect": "pass"
        }]}"#,
    );
    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .args(["--run", "--test-file"])
        .arg(test_file)
        .args(["--test-name", "blake2s"])
        .output()
        .expect("run TN14 contract");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("valid true"), "missing TN14 console result: {stdout}");
    assert!(stdout.contains("first true"), "wrong initial field in console: {stdout}");
    assert!(stdout.contains("field true"), "wrong redefined field in console: {stdout}");
}

#[test]
fn cli_debugger_run_prints_console_logs_before_pass() {
    let (_script_path, test_file_path) = write_logging_test_fixture();

    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg("--run")
        .arg("--test-file")
        .arg(&test_file_path)
        .arg("--test-name")
        .arg("log_case")
        .output()
        .expect("run silverscript-cli-debugger logging test");

    assert!(
        output.status.success(),
        "expected success, status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let seed_index = stdout.find("seed 5").expect("missing seed log");
    let sum_index = stdout.find("sum 9").expect("missing sum log");
    let pass_index = stdout.find("PASS").expect("missing PASS output");
    assert!(seed_index < sum_index && sum_index < pass_index, "unexpected stdout order: {stdout}");
}

#[test]
fn cli_debugger_run_test_name_requires_matching_sidecar_or_explicit_test_file() {
    let (script_path, _test_file_path) = write_named_test_fixture("actual_contract.sil", "suite.test.json");

    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--run")
        .arg("--test-name")
        .arg("pass_case")
        .output()
        .expect("run silverscript-cli-debugger without matching inferred script");

    assert!(!output.status.success(), "expected failure when inferred sidecar script is missing");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to canonicalize test file") && stderr.contains("actual_contract.test.json"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn cli_debugger_run_all_requires_test_file() {
    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg("--run-all")
        .output()
        .expect("run silverscript-cli-debugger --run-all without test file");

    assert!(!output.status.success(), "expected failure when both script path and --test-file are missing");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--run-all requires SCRIPT_PATH or --test-file"), "unexpected stderr: {stderr}");
}

#[test]
fn cli_debugger_test_file_requires_test_name_in_run_mode() {
    let (_script_path, test_file_path) = write_test_fixture();

    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg("--run")
        .arg("--test-file")
        .arg(&test_file_path)
        .output()
        .expect("run silverscript-cli-debugger --run --test-file without test-name");

    assert!(!output.status.success(), "expected failure when --test-name is missing");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--test-file requires --test-name"), "unexpected stderr: {stderr}");
}

#[test]
fn cli_debugger_test_name_requires_script_path_or_test_file() {
    let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg("--run")
        .arg("--test-name")
        .arg("pass_case")
        .output()
        .expect("run silverscript-cli-debugger --run --test-name without script path or test file");

    assert!(!output.status.success(), "expected failure when neither script path nor test file is provided");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--test-name requires --test-file or SCRIPT_PATH"), "unexpected stderr: {stderr}");
}

#[test]
fn cli_debugger_runs_source_level_covenant_tests() {
    let (script_path, test_file_path) = write_covenant_debug_fixture();

    for test_name in ["source_leader", "source_delegate"] {
        let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
            .arg(&script_path)
            .arg("--run")
            .arg("--test-file")
            .arg(&test_file_path)
            .arg("--test-name")
            .arg(test_name)
            .output()
            .expect("run covenant debug test");

        assert!(
            output.status.success(),
            "expected success for {test_name}, status={:?}, stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("PASS"), "missing PASS output for {test_name}: {stdout}");
    }
}

#[test]
fn cli_debugger_does_not_reuse_active_args_for_covenant_companions() {
    let (script_path, test_file_path) = write_covenant_distinct_delegate_args_fixture();

    for test_name in ["leader_uses_only_leader_args", "delegate_uses_only_delegate_args"] {
        let output = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
            .arg(&script_path)
            .arg("--run")
            .arg("--test-file")
            .arg(&test_file_path)
            .arg("--test-name")
            .arg(test_name)
            .output()
            .expect("run covenant debug test with distinct leader and delegate args");

        assert!(
            output.status.success(),
            "expected success for {test_name}, status={:?}, stdout={}, stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn cli_debugger_interactive_covenant_session_uses_source_level_prev_states() {
    let (script_path, test_file_path) = write_covenant_debug_fixture();

    let mut child = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--test-file")
        .arg(&test_file_path)
        .arg("--test-name")
        .arg("source_leader")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn silverscript-cli-debugger");

    let input = br#"b 10
c
vars
p prev_states
eval prev_states[0].value
q
"#;
    child.stdin.as_mut().expect("stdin available").write_all(input).expect("write stdin");

    let output = child.wait_with_output().expect("wait for silverscript-cli-debugger");
    assert!(output.status.success(), "silverscript-cli-debugger exited with status {:?}", output.status.code());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(stdout.contains("→    8 |         require(prev_states.length == 2);"), "missing first real source line: {stdout}");
    assert!(stdout.contains("Breakpoint set at line 10"), "missing covenant breakpoint feedback: {stdout}");
    assert!(stdout.contains("→   10 |         require(prev_states[1].value == 20);"), "missing covenant breakpoint stop: {stdout}");
    assert!(stdout.contains("prev_states (State[]) = [{value: 10}, {value: 20}]"), "missing prev_states value: {stdout}");
    assert!(stdout.contains("prev_states[0].value = (int) 10"), "missing prev_states eval output: {stdout}");
    assert!(stdout.contains("new_states (State[]) = [{value: 30}, {value: 40}]"), "missing new_states value: {stdout}");
    assert!(stdout.contains("Constructor Args:"), "missing constructor args section: {stdout}");
    assert!(stdout.contains("Call Arguments:"), "missing call arguments section: {stdout}");
    assert!(stdout.contains("value (int) = 10"), "missing contract field value: {stdout}");
    assert!(!stdout.contains("__cov_id"), "synthetic covenant locals should stay hidden from vars: {stdout}");
}

#[test]
fn cli_debugger_supports_state_first_auth_transition_fixtures() {
    let (script_path, test_file_path) = write_state_first_auth_transition_fixture();

    let pass = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--run")
        .arg("--test-file")
        .arg(&test_file_path)
        .arg("--test-name")
        .arg("state_first_pass")
        .output()
        .expect("run state_first_pass");
    assert!(pass.status.success(), "expected pass fixture to succeed: {}", String::from_utf8_lossy(&pass.stderr));

    let fail = Command::new(env!("CARGO_BIN_EXE_silverscript-cli-debugger"))
        .arg(&script_path)
        .arg("--run")
        .arg("--test-file")
        .arg(&test_file_path)
        .arg("--test-name")
        .arg("state_first_fail")
        .output()
        .expect("run state_first_fail");
    assert!(fail.status.success(), "expected fail fixture to be treated as passing test: {}", String::from_utf8_lossy(&fail.stderr));
    let stdout = String::from_utf8_lossy(&fail.stdout);
    assert!(stdout.contains("PASS (expected failure)"), "missing expected-failure marker: {stdout}");
}
