// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
// 0.5.3 UI fixes: copied text (§1.1), a stop says why (§1.2), session state
// is true (§1.3) and "Ask about this" answers at once (§1.4). Compiled with
// the Foundation-only app files (run_app_tests.sh).
import Foundation

var fails = 0
func check(_ ok: Bool, _ name: String) {
    print(ok ? "  ok   \(name)" : "  FAIL \(name)")
    if !ok { fails += 1 }
}
func ev(_ json: String) -> AuditEvent { try! JSONDecoder().decode(AuditEvent.self, from: Data(json.utf8)) }
func snap(_ json: String) -> [SessionRow] { try! SessionSnapshot.decode(Data(json.utf8)).sessions }

print("== app: 0.5.3 UI fixes ==")
CopyText.version = "0.5.3-test"
let canary = "s3cr3t-canary-" + "value-9137"
let iso = ISO8601DateFormatter()
let now = Date()
let ts = iso.string(from: now.addingTimeInterval(-90))

// MARK: §1.1 copied text
let stop = ev("""
{"ts":"\(ts)","source":"claude","event":"PreToolUse","decision":"block","rule":"/Users/u/.ssh",
 "detail":"Kai stopped reading ~/.ssh: it holds your keys. Don't retry.","h":"evt-7f3a9c",
 "tool":"Read","target":"/Users/u/.ssh/id_ed25519","session":"conv-1","cwd":"/w/acme","decision_id":"kai-d-42"}
""")
let cmdStop = ev("""
{"ts":"\(ts)","source":"claude","event":"PreToolUse","decision":"block","rule":"file_contents",
 "detail":"Kai blocked a command: it would print a private key.","h":"evt-cmd-1",
 "tool":"Bash","target":"echo KAI_CANARY=1 token=\(canary)","session":"conv-1","cwd":"/w/acme"}
""")
let copied = CardText.brief(stop, sessionName: "acme · Terminal tab 1", project: "/w/acme")
check(copied.contains("kai-d-42"), "copied stop holds the event id")
check(copied.contains("Rule: /Users/u/.ssh"), "copied stop holds the rule id")
check(copied.contains("Kai 0.5.3-test"), "copied stop holds Kai's version")
check(copied.contains("Time: " + ts), "copied stop holds the ISO time")
check(copied.contains("(outside project)") && copied.contains("Path: "), "a path outside the project is named and says so")
check(copied.contains("Evidence: Confirmed"), "copied stop holds its evidence label")
check(copied.contains("Reason: private key"), "copied stop holds its reason category")
let copiedCmd = CardText.brief(cmdStop, sessionName: "acme", project: "/w/acme")
check(!copiedCmd.contains(canary) && !copiedCmd.contains("KAI_CANARY"), "copied text never holds the canary value")
check(!copiedCmd.contains("echo "), "copied text never holds a command line")
check(copiedCmd.contains("evt-cmd-1"), "a stop without a decision id copies its record id")
let inProj = ev("""
{"ts":"\(ts)","source":"claude","event":"PreToolUse","decision":"block","rule":".env","detail":"x","h":"evt-2",
 "tool":"Read","target":"/w/acme/config/.env","cwd":"/w/acme"}
""")
check(CardText.brief(inProj, sessionName: nil, project: "/w/acme").contains("Path: config/.env"), "a path in the project is project-relative")
check(CopyText.path("/w/acme/src/a.ts", project: "/w/acme") == "src/a.ts", "path relative to the project")
check(CopyText.path("/etc/hosts", project: "/w/acme") == "/etc/hosts (outside project)" && CopyText.path("/etc/hosts", project: nil) == "/etc/hosts", "outside project, only when the project is known")
let diag = CopyText.diagnostics(macOS: "14.3.0", extensionVersion: "unknown", policyVersion: "sha256:abc",
                                readiness: [("Policy loaded", "yes"), ("Storage protection active", "unknown")],
                                agents: [("Claude Code", "connected, hook answered")])
check(diag.contains("Kai 0.5.3-test") && diag.contains("macOS: 14.3.0") && diag.contains("Storage protection active: unknown")
      && diag.contains("Claude Code: connected"), "diagnostics: versions, readiness rows and agents")
let msg = CopyText.message("Kai's policy has an error", detail: "line 3: unknown key", where: "Kai health")
check(msg.contains("Message: Kai's policy has an error") && msg.contains("Details: line 3"), "an error message copies with its details")

// MARK: §1.2 a stop says why
func reasonFor(_ rule: String, tool: String = "Read", target: String = "", detail: String = "x", source: String = "claude", event: String = "PreToolUse") -> StopReason? {
    StopReason.of(ev("""
    {"ts":"\(ts)","source":"\(source)","event":"\(event)","decision":"block","rule":"\(rule)","detail":"\(detail)","h":"r",
     "tool":"\(tool)","target":"\(target)"}
    """))
}
// 2.0.1: a stopped write is a change, whatever the extension called it.
let mcpWrite = "Codex tried to change your MCP settings. Kai stopped it."
check(StopWords.isStorageChange(op: "write-open", detail: mcpWrite), "storage: write-open is a change")
check(StopWords.isStorageChange(op: "open", detail: mcpWrite), "storage: an older record's open, by its sentence")
check(!StopWords.isStorageChange(op: "open", detail: "Codex tried to read your AWS credentials. Kai stopped it."), "storage: a read stays a read")
check(reasonFor("*.pem", target: "/w/a/server.pem") == .privateKey, "reason: private key file")
check(reasonFor(".env", target: "/w/a/.env") == .envFile, "reason: .env file")
check(reasonFor("~/.aws", target: "/Users/u/.aws/credentials") == .cloudCredential, "reason: cloud credential")
check(reasonFor("auth", target: "/Users/u/.codex/auth.json") == .aiLogin, "reason: AI login")
check(reasonFor(".claude/settings.json", tool: "Edit", target: "/Users/u/.claude/settings.json") == .agentSettings, "reason: agent configuration")
check(reasonFor("~/.kai", tool: "Edit", target: "/Users/u/.kai/policy") == .kaiSettings, "reason: Kai settings")
check(reasonFor("LaunchAgents", tool: "Write", target: "/Users/u/Library/LaunchAgents/x.plist") == .loginItem, "reason: login item")
check(reasonFor(".zshrc", tool: "Edit", target: "/Users/u/.zshrc") == .shellStartup, "reason: shell startup file")
let site = ev("""
{"ts":"\(ts)","source":"network","event":"claude","decision":"block","rule":"paste.example.org","detail":"blocked site paste.example.org","h":"n1","target":"paste.example.org:443"}
""")
check(StopReason.of(site) == .blockedSite, "reason: blocked site")
let prompt = ev("""
{"ts":"\(ts)","source":"claude","event":"UserPromptSubmit","decision":"block","rule":"prompt_secret",
 "detail":"secret:private_key_block x1 (block)","h":"p1"}
""")
check(StopWords.line(prompt) == "Kai stopped Claude Code's prompt · looked like a private key", "prompt stop line says why: \(StopWords.line(prompt))")
check(StopWords.line(stop).hasSuffix("· private key"), "read stop line says why")
check(!StopWords.line(cmdStop).contains(canary), "a stop line never shows the value")

// MARK: §1.3 session state is true
let n = Int(now.timeIntervalSince1970)
let rows = snap("""
{"sessions":[
 {"id":"fresh","agent":"claude","project":"/w/a","started_utc":\(n - 30),"last_active_utc":0,"activity":"idle","kind":"session","state":"active"},
 {"id":"busy","agent":"claude","project":"/w/b","started_utc":\(n - 7200),"last_active_utc":\(n - 60),"activity":"working","kind":"session","state":"active"},
 {"id":"idle","agent":"claude","project":"/w/c","started_utc":\(n - 7200),"last_active_utc":\(n - 45 * 60),"activity":"idle","kind":"session","state":"active"},
 {"id":"exited","agent":"codex","project":"/w/d","started_utc":\(n - 7200),"ended_utc":\(n - 100),"last_active_utc":\(n - 200),"activity":"ended","kind":"session","state":"ended"},
 {"id":"stale","agent":"claude","project":"/w/e","started_utc":\(n - 17 * 86400),"last_active_utc":\(n - 13 * 3600),"activity":"idle","kind":"session","state":"active"},
 {"id":"scan-4938","agent":"claude","project":"/w/kai","tty":"ttys000","started_utc":\(n - 17 * 86400 - 72000),"last_active_utc":\(n - 20),"activity":"working","kind":"session","state":"active","activity_keys":["pid-4938"],
  "agent_session_id":"7890fc6a","agent_session_started_utc":\(n - 3600)}
],"agents":[]}
""")
func row(_ id: String) -> SessionRow { rows.first { $0.id == id }! }
func card(_ id: String, _ a: SessionActivity? = nil) -> NowCard { NowCard(session: row(id), activity: a) }
check(card("fresh").quietLine(now: now) == "Just started", "fresh: Just started")
check(card("fresh").statePill(now: now) == "Idle", "fresh with no event isn't Working")
var acts = SessionActivity(key: "pid-1", agent: "claude")
acts.events = [SessionActivity.Event(ts: Double(n - 60), op: "read", name: "/w/b/x.ts")]
acts.last = Double(n - 60)
check(card("busy", acts).statePill(now: now) == "Working", "long with actions: Working")
check(card("busy").quietLine(now: now).hasPrefix("Last action · "), "long, no recorded line: last action and time, never Just started")
check(card("idle").statePill(now: now) == "Idle 45 min", "idle: 30+ minutes without a hook event")
check(!card("idle").working, "idle isn't working")
check(SessionTruth.ended(row("exited"), activity: nil, now: now), "exited: ended")
check(SessionTruth.ended(row("stale"), activity: nil, now: now), "12 hours without an event: ended")
let secs = NowBuilder.sections(sessions: rows, records: [], events: [], now: now)
let shown = Set(secs.flatMap(\.cards).map(\.session.id))
check(!shown.contains("exited") && !shown.contains("stale"), "ended sessions leave Now")
check(shown.contains("idle") && shown.contains("busy"), "live sessions stay on Now")
let resumed = card("scan-4938")
check(resumed.id == "claude:7890fc6a", "keyed by the agent's own session id")
check(resumed.started(now: now).hasSuffix("· 1 h 0 min"), "a resumed agent process: started with the conversation, not the process (\(resumed.started(now: now)))")
check(resumed.statePill(now: now) == "Working" && resumed.quietLine(now: now) != "Just started",
      "never Working and Just started at once")
check(!(resumed.started(now: now).contains(" d ")), "never 17 days for a conversation of 1 hour")

// MARK: §1.4 Ask about this answers at once
func complete(_ t: String) -> Bool {
    ["What happened:", "Why:", "What Kai did:", "What you can do:", "Evidence:"].allSatisfy { t.contains($0) }
}
let t0 = Date()
let aStop = FirstAnswer.text(AskSubject.of(cmdStop, session: "acme"))
check(complete(aStop), "fixture stop: complete first answer")
check(!aStop.contains(canary) && !aStop.contains("KAI_CANARY"), "fixture stop: no secret value")
check(aStop.contains("Evidence: Confirmed"), "fixture stop: evidence label")
let keySubject = AskSubject.of(stop)
check(FirstAnswer.text(keySubject).contains("Touch ID"), "a private-key stop offers Touch ID break-glass")
check(FirstAnswer.chips(keySubject).contains("How do I allow it?"), "allow chip where an allow exists")
let conn = ev("""
{"ts":"\(ts)","source":"network","event":"claude","decision":"log","rule":"","detail":"observed","h":"c1","target":"api.example.com:443"}
""")
let aConn = FirstAnswer.text(AskSubject.of(conn))
check(complete(aConn), "fixture connection: complete first answer")
check(aConn.contains("What you can do: nothing needed."), "a connection needs nothing")
check(!FirstAnswer.chips(AskSubject.of(conn)).contains("How do I allow it?"), "no allow chip where no allow exists")
let aErr = FirstAnswer.text(AskSubject.error("Kai's policy has an error", detail: "line 3: unknown key"))
check(complete(aErr), "fixture error: complete first answer")
check(aErr.contains("Repair"), "an error points at Repair")
check(Date().timeIntervalSince(t0) < 1.0, "first answers in under 1 second, offline")
check(FirstAnswer.chips(AskSubject.of(conn)) == ["Is this safe?", "Show related activity"], "follow-up chips")

print(fails == 0 ? "  all ok" : "  \(fails) FAILED")
exit(fails == 0 ? 0 : 1)
