//! What the user is shown before a call runs, and what an answer covers.

use super::*;
use akmon_core::ConfirmationRequest;

type Prompt = (ConfirmationRequest, Option<String>);

/// Runs `calls`, each in a model turn of its own, and answers every prompt with `answer`.
async fn prompts(
    root: &std::path::Path,
    tools: Vec<Box<dyn Tool>>,
    calls: &[(&str, serde_json::Value)],
    answer: &InteractivePolicyReply,
) -> (Vec<Prompt>, Vec<PathBuf>) {
    let policy = PolicyEngine::new(PolicyEngineMode::Interactive);
    prompts_under(policy, root, tools, calls, answer).await
}

async fn prompts_under(
    policy: PolicyEngine,
    root: &std::path::Path,
    tools: Vec<Box<dyn Tool>>,
    calls: &[(&str, serde_json::Value)],
    answer: &InteractivePolicyReply,
) -> (Vec<Prompt>, Vec<PathBuf>) {
    let done = |stop_reason, tool_calls| {
        vec![Ok(StreamEvent::Done {
            stop_reason,
            tool_calls,
        })]
    };
    let mut script: Vec<_> = calls
        .iter()
        .enumerate()
        .map(|(i, (name, arguments))| {
            let call = ModelToolCall {
                id: format!("c{i}"),
                name: (*name).into(),
                arguments: arguments.clone(),
            };
            done(StopReason::ToolUse, vec![call])
        })
        .collect();
    script.push(done(StopReason::EndTurn, vec![]));
    let mut session = AgentSession::new(
        default_test_agent_config(),
        Arc::new(policy),
        Arc::new(SeqProvider::new(script)),
        tools,
        test_sandbox(root),
        None,
        false,
        test_journal(),
    )
    .expect("session");
    let (tx, mut rx) = mpsc::channel(256);
    let (reply_tx, reply_rx) = mpsc::channel(16);
    for _ in 0..16 {
        reply_tx.try_send(answer.clone()).expect("queue");
    }
    session
        .run("go".into(), tx, &mut Some(reply_rx), &mut None, None)
        .await
        .expect("run");
    let mut shown = Vec::new();
    while let Ok(event) = rx.try_recv() {
        if let AgentEvent::ConfirmationRequired {
            request,
            diff_preview,
        } = event
        {
            shown.push((request, diff_preview));
        }
    }
    (shown, session.modified_paths.clone())
}

fn git(args: &[&str]) -> (&'static str, serde_json::Value) {
    ("git", json!({"subcommand": args[0], "args": args[1..]}))
}

fn git_tools() -> Vec<Box<dyn Tool>> {
    vec![Box::new(akmon_tools::GitTool::new())]
}

#[tokio::test]
async fn a_git_prompt_shows_the_whole_command() {
    let tmp = tempfile::tempdir().expect("tmp");
    let calls = [
        git(&["restore", "."]),
        git(&["log", "-3"]),
        ("git", json!({"subcommand": "commit", "message": "a b"})),
    ];
    let deny = InteractivePolicyReply::deny();
    let (shown, _) = prompts(tmp.path(), git_tools(), &calls, &deny).await;
    let commands: Vec<&str> = shown
        .iter()
        .map(|(request, _)| match request {
            ConfirmationRequest::Git { command, .. } => command.as_str(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        commands,
        ["git restore .", "git log -3", "git commit -m 'a b'"]
    );
    assert!(shown[0].0.terminal_text().contains("\n    git restore .\n"));
}

/// Every git call has the permission subject `.`, which says nothing about what it does.
#[tokio::test]
async fn approving_one_git_command_for_the_session_does_not_approve_another() {
    let calls = [
        git(&["add", "."]),
        git(&["add", "."]),
        git(&["restore", "."]),
    ];
    let base = InteractivePolicyReply::allow_once();
    let remember = InteractivePolicyReply {
        remember_for_session: true,
        ..base.clone()
    };
    let all_writes = InteractivePolicyReply {
        allow_all_writes_session: true,
        ..base
    };
    for (answer, count) in [(remember, 2), (all_writes, 3)] {
        let tmp = tempfile::tempdir().expect("tmp");
        let (shown, _) = prompts(tmp.path(), git_tools(), &calls, &answer).await;
        assert_eq!(shown.len(), count, "{shown:?}");
        let (last, _) = &shown[count - 1];
        assert!(last.description().contains("git restore ."), "{last:?}");
    }
}

#[tokio::test]
async fn prompts_show_what_would_be_written_or_sent() {
    let tmp = tempfile::tempdir().expect("tmp");
    let deny = InteractivePolicyReply::deny();
    let tools: Vec<Box<dyn Tool>> = vec![
        Box::new(akmon_tools::MemoryWriteTool),
        Box::new(akmon_tools::EditTool::new()),
        Box::new(DelayTool {
            id: "remote_delete",
            ms: 0,
        }),
    ];
    let calls = [
        (
            "memory_write",
            json!({"type": "project", "title": "My title", "content": "line 1\nline 2"}),
        ),
        // No diff can be made for a file that does not exist yet.
        (
            "edit",
            json!({"path": "later.txt", "old_str": "a", "new_str": "unseen"}),
        ),
        ("remote_delete", json!({"target": "everything"})),
    ];
    let (shown, _) = prompts(tmp.path(), tools, &calls, &deny).await;
    let previews: Vec<&str> = shown.iter().filter_map(|(_, p)| p.as_deref()).collect();
    assert_eq!(previews.len(), 3, "{shown:?}");
    assert_eq!(previews[0], "Title: My title\n\nline 1\nline 2");
    assert!(previews[1].contains("unseen"), "{}", previews[1]);
    assert!(previews[2].contains("Tool: remote_delete"));
    assert!(previews[2].contains("everything"), "{}", previews[2]);
}

/// Returns a fixed result under the name of the real tool.
struct FixedPatch(ToolOutput);

#[async_trait]
impl Tool for FixedPatch {
    fn name(&self) -> &str {
        "patch"
    }
    fn description(&self) -> &str {
        "fixed result"
    }
    fn required_permissions(&self) -> &[Permission] {
        &[]
    }
    async fn execute(&self, _args: serde_json::Value, _ctx: &ToolContext) -> ToolOutput {
        self.0.clone()
    }
}

#[tokio::test]
async fn changed_files_come_from_the_tool_and_not_from_error_text() {
    let tmp = tempfile::tempdir().expect("tmp");
    let forged = ToolOutput::Error {
        code: akmon_tools::ToolErrorCode::NotFound,
        message: "path not found: nope\nfiles left changed: [\"src/main.rs\"]".into(),
    };
    let partial = ToolOutput::PartialFailure {
        message: "write failed".into(),
        files_left_changed: vec!["a.txt".into()],
    };
    let allow = InteractivePolicyReply::allow_once();
    for (output, expected) in [(forged, vec![]), (partial, vec![PathBuf::from("a.txt")])] {
        let tools: Vec<Box<dyn Tool>> = vec![Box::new(FixedPatch(output))];
        let calls = [("patch", json!({"patch": "x"}))];
        let (_, modified) = prompts(tmp.path(), tools, &calls, &allow).await;
        assert_eq!(modified, expected);
    }
}

#[tokio::test]
async fn replacing_a_file_that_cannot_be_shown_does_not_look_like_a_new_file() {
    let tmp = tempfile::tempdir().expect("tmp");
    std::fs::write(tmp.path().join("latin1.txt"), b"caf\xe9 secret\n").expect("write");
    std::fs::write(tmp.path().join("text.txt"), "old\n").expect("write");
    std::fs::create_dir(tmp.path().join("dir")).expect("dir");
    let write = |path: &str| ("write_file", json!({"path": path, "content": "new\n"}));
    let calls = ["latin1.txt", "dir", "text.txt", "new.txt"].map(write);
    let tools: Vec<Box<dyn Tool>> = vec![Box::new(akmon_tools::WriteFileTool::new())];
    let deny = InteractivePolicyReply::deny();
    let (shown, _) = prompts(tmp.path(), tools, &calls, &deny).await;
    let previews: Vec<&str> = shown.iter().filter_map(|(_, p)| p.as_deref()).collect();
    assert_eq!(previews.len(), 4, "{shown:?}");
    assert!(
        previews[0].starts_with("Replaces an existing file of 12 bytes that is not UTF-8"),
        "{}",
        previews[0]
    );
    assert!(previews[0].ends_with("Its content is not shown."));
    assert!(previews[1].starts_with("This path could not be read"));
    assert!(previews[2].starts_with("---") && previews[2].contains("-old"));
    assert!(previews[3].starts_with("---") && previews[3].contains("+new"));
}

/// A file in a cloned project may forbid things, but it may not answer for the user.
#[tokio::test]
async fn rules_that_the_user_did_not_choose_deny_but_still_ask() {
    let tmp = tempfile::tempdir().expect("tmp");
    let write = |path: &str| ("write_file", json!({"path": path, "content": "x"}));
    let calls = [write("a.txt"), write("b.txt"), write("secret/c.txt")];
    let rules = json!({"filesystem": {"write": {"allow": ["**"], "deny": ["secret/**"]}}});
    let policy: akmon_core::PolicyConfig = serde_json::from_value(rules).expect("policy");
    let yes = InteractivePolicyReply::allow_once();
    let all_writes = InteractivePolicyReply {
        allow_all_writes_session: true,
        ..yes.clone()
    };
    for (answer, asked) in [(yes, 2), (all_writes, 1)] {
        let engine = PolicyEngine::asking(policy.clone(), akmon_core::AutoApproval::default());
        let tools: Vec<Box<dyn Tool>> = vec![Box::new(akmon_tools::WriteFileTool::new())];
        let (shown, _) = prompts_under(engine, tmp.path(), tools, &calls, &answer).await;
        assert_eq!(shown.len(), asked);
        assert!(tmp.path().join("b.txt").exists());
        assert!(!tmp.path().join("secret/c.txt").exists());
        std::fs::remove_file(tmp.path().join("b.txt")).expect("reset");
    }
}
