// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
// 2.0.0-preview.1 Storage Wall, app side: the readiness header and rows
// (StorageReadiness), storage stop reasons (StopReason), Ask's first answer
// tool-use line (FirstAnswer) and the protected-group list (StorageGroups).
// Compiled with the Foundation-only app files (run_app_tests.sh).
import Foundation

var fails = 0
func check(_ ok: Bool, _ name: String) {
    print(ok ? "  ok   \(name)" : "  FAIL \(name)")
    if !ok { fails += 1 }
}
func ev(_ json: String) -> AuditEvent { try! JSONDecoder().decode(AuditEvent.self, from: Data(json.utf8)) }

print("== app: 2.0 storage wall ==")

// MARK: header: verified only when rows 1-4 and 6 are verified
typealias M = StorageReadiness.Measured
let all = M(extensionApproved: true, fullDiskAccess: true, networkFilter: true, engineRunning: true,
            policyLoaded: true, integrationsChecked: true, storageActive: true, health: "Protected")
check(StorageReadiness.evaluate(all).header == "Your keys, logins and agents' configuration are protected", "all verified: exact header")
let paths: [WritableKeyPath<M, Bool?>] = [\.extensionApproved, \.fullDiskAccess, \.networkFilter, \.engineRunning,
                                          \.policyLoaded, \.storageActive]
for (i, kp) in paths.enumerated() {
    var m = all; m[keyPath: kp] = false
    let h = StorageReadiness.evaluate(m).header
    check(h != StorageReadiness.protectedHeader && h.hasPrefix("Storage protection isn't active: "), "required fact \(i) false: names the gap (\(h))")
    m = all; m[keyPath: kp] = nil
    let u = StorageReadiness.evaluate(m)
    check(u.header != StorageReadiness.protectedHeader && u.header.contains("unknown"), "required fact \(i) unmeasured: says unknown (\(u.header))")
    check(u.rows.contains { $0.check == .unknown } && !u.rows.allSatisfy { $0.ok }, "required fact \(i) unmeasured: a row reads unknown, not verified")
}
var m5 = all; m5.integrationsChecked = nil
var r5 = StorageReadiness.evaluate(m5)
check(r5.header == StorageReadiness.protectedHeader && r5.rows[4].check == .unknown && !r5.rows[4].ok,
      "row 5 unknown: shown as unknown, doesn't gate the header")
m5.integrationsChecked = false
r5 = StorageReadiness.evaluate(m5)
check(r5.rows[4].check == .notVerified, "row 5 false: not verified")
var fda = all; fda.fullDiskAccess = false
check(StorageReadiness.evaluate(fda).header == "Storage protection isn't active: Full Disk Access isn't granted", "FDA gap named exactly")
check(StorageReadiness.evaluate(fda).rows[1].link == StorageReadiness.Link.fullDiskAccess, "FDA row links to Full Disk Access")
var net = all; net.networkFilter = false
check(StorageReadiness.evaluate(net).rows[1].link == StorageReadiness.Link.networkFilter, "network filter row links to its settings")
var ext = all; ext.extensionApproved = false
check(StorageReadiness.evaluate(ext).rows[0].link == StorageReadiness.Link.extensions, "extension row links to extensions")
check(StorageReadiness.evaluate(all).rows.allSatisfy { $0.link == nil }, "verified rows have no link")
check(StorageReadiness.Link.extensions == "x-apple.systempreferences:com.apple.LoginItems-Settings.extension"
      && StorageReadiness.Link.fullDiskAccess == "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles",
      "deep links as specified")
// header is a pure function of the rows
let unknownRows = StorageReadiness.rows(M())
check(unknownRows.allSatisfy { $0.check == .unknown }, "nothing measured: every row unknown")
check(StorageReadiness.header(unknownRows) != StorageReadiness.protectedHeader, "nothing measured: never protected")
check(StorageReadiness.header([]) != StorageReadiness.protectedHeader, "no rows: never protected")
let lines = StorageReadiness.lines(StorageReadiness.evaluate(M()))
check(lines.dropFirst().allSatisfy { $0.hasPrefix("? ") && $0.contains("(unknown)") }, "Repair lines: unknown reads unknown")
// hooks
check(StorageReadiness.hooksOK([]) == nil, "no agent tested: unknown")
check(StorageReadiness.hooksOK([(true, nil), (false, nil)]) == nil, "installed but untested: unknown")
check(StorageReadiness.hooksOK([(true, true), (true, false)]) == false, "one failing hook: not verified")
check(StorageReadiness.hooksOK([(true, true), (false, false)]) == true, "only uninstalled agent failing: verified")

// MARK: stop reasons from storage records
let ts = ISO8601DateFormatter().string(from: Date().addingTimeInterval(-60))
func st(_ word: String, who: String = "Claude Code", op: String = "read", rule: String = "protected_resource",
        detail: String = "x", session: String = "s1") -> AuditEvent {
    ev("""
    {"ts":"\(ts)","source":"storage","event":"\(who)","decision":"block","rule":"\(rule)","detail":"\(detail)","h":"st-\(word)",
     "tool":"\(op)","target":"\(word):3f2a9c0d1e2b","match":"\(word):3f2a9c0d1e2b","session":"\(session)"}
    """)
}
let expect: [(String, StopReason)] = [
    ("browser", .browserSession), ("crypto-wallet", .cryptoWallet), ("token-print", .tokenPrint), ("persistence", .loginItem), ("launch-agents", .loginItem),
    ("tool-config", .toolConfig), ("shell-history", .shellHistory), ("ai-login", .aiLogin), ("ssh-key", .privateKey),
    ("gpg", .gpgKey), ("keychain", .keychain), ("git-host", .gitHostLogin), ("pkg-registry", .packageToken),
    ("deploy", .deployLogin), ("keystore", .keyStore), ("mcp", .mcpConfig), ("editor-ext", .editorExtension),
    ("cloud-credentials", .cloudCredential), ("kube-config", .kubeLogin), ("dotenv", .envFile),
    ("agent-settings", .agentSettings), ("kai-state", .kaiSettings), ("shell-startup", .shellStartup),
]
for (w, r) in expect { check(StopReason.of(st(w)) == r, "storage word \(w) -> \(r.rawValue)") }
check(StopReason.of(st("some-future-word")) == nil, "an unknown new word: no reason, no guess")
check(StopReason.tokenPrint.phrase(content: false) == "printing a login token", "token printing phrase")
let tok = st("token-print", op: "exec")
check(StopWords.line(tok) == "Kai stopped Claude Code's command · printing a login token", "token print line: \(StopWords.line(tok))")
let gh = st("git-host")
check(StopWords.line(gh) == "Kai stopped Claude Code reading a Git host login", "git host line: \(StopWords.line(gh))")
check(!StopWords.line(gh).contains("3f2a9c0d1e2b") && !gh.plainSentence.contains("3f2a9c0d1e2b"), "the fingerprint is never shown")
check(StopWords.line(st("shell-history")).hasSuffix("reading your shell history"), "shell history line")
check(StopWords.line(st("persistence", op: "write")).hasSuffix("changing a login item or startup job"), "persistence line")
// unattributed
let un = st("browser", who: "unattributed process (python3)", rule: "unattributed_process", session: "")
check(un.isUnattributed, "Indeterminate process is unattributed")
let unLine = StopWords.line(un)
check(unLine.contains("unattributed") && !unLine.lowercased().contains("agent"), "unattributed line never says agent: \(unLine)")
check(!un.agentName.lowercased().contains("agent") && un.agentName.lowercased().contains("unattributed"), "unattributed name: \(un.agentName)")
let unAns = FirstAnswer.text(AskSubject.of(un))
check(unAns.contains("Evidence: Incomplete (unattributed") && !unAns.lowercased().contains("blocked agent"), "unattributed evidence is Incomplete")
let verified = st("cloud", who: "terraform (verified non-agent)")
check(!verified.isUnattributed && verified.agentName.hasPrefix("Terraform"), "verified non-agent keeps its name")

// MARK: Ask's first answer: the tool-use exception
let ghAns = FirstAnswer.text(AskSubject.of(gh))
check(ghAns.contains("`git` and `gh` may use your Git host login; other programs may not read it."), "git-host answer names git and gh")
check(ghAns.contains("Why: it touched your Git host login"), "git-host answer says why")
let envAns = FirstAnswer.text(AskSubject.of(st("dotenv")))
check(!envAns.contains("may use") && !envAns.contains("Who may use"), "dotenv answer has no tool-use line")
check(FirstAnswer.text(AskSubject.of(st("cloud-credentials"))).contains("`aws`, `gcloud` and `az` may use your cloud credentials; other programs may not read them."), "cloud owners")
check(FirstAnswer.text(AskSubject.of(st("ssh-key"))).contains("`ssh` and `git` may use your SSH keys"), "ssh owners")
check(FirstAnswer.text(AskSubject.of(st("ai-login"))).contains("Each AI agent may use its own login"), "AI login: the agent itself")
check(StorageGroups.toolUseLine(group: "dotenv") == nil && StorageGroups.toolUseLine(group: "browser") == nil, "no owners for dotenv/browser")
let tokAns = FirstAnswer.text(AskSubject.of(tok))
check(tokAns.contains("it was printing a login token") && tokAns.contains("refused to run the command"), "token print answer")
// 2.0: the record says the command and why; Ask explains "Killed: 9" (exit 137)
let tok2 = st("token-print", op: "exec", detail: "Kai stopped gh auth token: it prints your login token.")
check(StopWords.line(tok2) == "Kai stopped gh auth token: it prints your login token.", "token print line 2.0: \(StopWords.line(tok2))")
let tok2Ans = FirstAnswer.text(AskSubject.of(tok2))
check(tok2Ans.contains("Kai stopped gh auth token: it prints your login token."), "token print answer names the command: \(tok2Ans)")
check(tok2Ans.contains("Killed: 9") && tok2Ans.contains("137") && tok2Ans.contains("never ran"), "token print answer explains Killed: 9")
let tok3 = st("token-print", op: "exec", detail: "Kai stopped gh auth token: it prints your login token. (Kai paused)")
check(StopWords.line(tok3) == "Kai stopped gh auth token: it prints your login token.", "paused suffix dropped")
for a in [ghAns, envAns, unAns, tokAns, tok2Ans] {
    check(!a.contains("3f2a9c0d1e2b") && !a.contains("/Users/"), "answer holds no fingerprint or path")
}

// MARK: kai storage group list
let tsv = """
KEY\tLABEL\tSTATE\tLOCKED
ssh\tSSH and signing keys\ton\tlocked
cloud\tCloud credentials\toff\t-
browser\tBrowser sessions and passwords\ton\t-
ai-login\tAI logins\ton\tlocked
"""
let g1 = StorageGroups.parseList(tsv)
check(g1 != nil && g1!.count == StorageGroups.known.count, "tab list: every known group listed")
func grp(_ g: [StorageGroups.Group]?, _ k: String) -> StorageGroups.Group? { g?.first { $0.key == k } }
check(grp(g1, "ssh")?.locked == true && grp(g1, "ssh")?.state == .on, "ssh locked, on")
check(grp(g1, "cloud")?.state == .off && grp(g1, "cloud")?.locked == false, "cloud off")
check(grp(g1, "browser")?.state == .on, "browser on")
check(grp(g1, "dotenv")?.state == .unknown, "a group the output didn't name: unknown")
check(grp(g1, "kai")?.locked == true && grp(g1, "keystore")?.locked == true && grp(g1, "gpg")?.locked == true, "locked groups stay locked")
let spaced = """
ssh            SSH and signing keys            on   locked
git-host       Git host logins                 off
shell-history  Shell history                   on
"""
let g2 = StorageGroups.parseList(spaced)
check(grp(g2, "git-host")?.state == .off && grp(g2, "git-host")?.label == "Git host logins", "spaced columns parse")
check(grp(g2, "shell-history")?.state == .on, "spaced: shell history on")
let single = "mcp MCP configuration off\nkai Kai's own files on locked\nnew-thing A new group on\n"
let g3 = StorageGroups.parseList(single)
check(grp(g3, "mcp")?.state == .off && grp(g3, "mcp")?.label == "MCP configuration", "single-space line parses")
check(grp(g3, "kai")?.locked == true, "single-space: locked")
check(grp(g3, "new-thing")?.state == .on, "a new group key from the CLI is kept")
let json = #"[{"key":"deploy","label":"Deploy and infrastructure CLIs","on":false,"locked":false},{"key":"gpg","label":"GPG keys","on":true,"locked":true}]"#
let g4 = StorageGroups.parseList(json)
check(grp(g4, "deploy")?.state == .off && grp(g4, "gpg")?.locked == true, "JSON list parses")
check(StorageGroups.parseList("") == nil, "empty output: nil (unknown)")
check(StorageGroups.parseList("kai: unknown command 'storage'\nusage: kai <command>") == nil, "missing command: nil (unknown)")
let unk = StorageGroups.unknownList
check(unk.count == 20 && unk.allSatisfy { $0.state == .unknown }, "failure: all 20 groups (keychain retired) shown, every state unknown")
check(unk.filter(\.locked).map(\.key).sorted() == ["ai-login", "gpg", "kai", "keystore", "ssh"], "the five locked groups")
check(StorageGroups.toggleArgs("git-host", on: false) == ["storage", "group", "git-host", "off"], "toggle runs kai storage group <key> off")
check(StorageGroups.listArgs == ["storage", "group", "list"], "refresh runs kai storage group list")
check(StorageGroups.group(forWord: "kube-config") == "kube" && StorageGroups.group(forWord: "launch-agents") == "persistence", "category words map to groups")

// MARK: L4 Quit sheet and the safety-valve header (ship-live §1)
check(QuitSheetText.title == "Quit Kai and turn off protection?", "quit sheet title")
check(QuitSheetText.body == "Your agents won't be checked until you open Kai again. Kai opens when you log in.", "quit sheet body")
check(QuitSheetText.buttons == ["Pause for 15 minutes", "Quit and Turn Off", "Cancel"], "quit sheet buttons, Pause first (default)")
check(!AppLifecycleText.loginItemsOff.isEmpty && AppLifecycleText.loginItemsOff.contains("Login Items"), "Repair names Login Items")
var deg = all; deg.valve = "degraded"
check(StorageReadiness.evaluate(deg).header == "Files protection is limited while your Mac is busy. Your secrets are still blocked; some other checks only record.",
      "valve degraded: the amber header, exactly")
check(!StorageReadiness.isProtectedHeader(StorageReadiness.evaluate(deg).header), "degraded is never the protected header")
var stuck = all; stuck.valve = "stuck"
check(StorageReadiness.evaluate(stuck).header == StorageReadiness.stuckHeader, "three degrades today: says it lasts until tomorrow")
var gone = all; gone.appMissing = true
check(StorageReadiness.evaluate(gone).header == StorageReadiness.degradedHeader, "app missing: secrets only")
var degGap = deg; degGap.fullDiskAccess = false
check(StorageReadiness.evaluate(degGap).header.hasPrefix("Storage protection isn't active"), "a real gap wins over the valve")
let hb = """
{"ts":\(Int(Date().timeIntervalSince1970)),"es":"connected","policy_loaded":true,"health":"Protected","app_missing":false,
 "valve":{"mode":"degraded","degrades_today":1,"last_reason":"p99","last_p99_ms":7.25,"last_cpu_pct":12.0},
 "auth_p50_ms":0.081,"auth_p99_ms":6.5,"auth_count_60s":1200}
""".data(using: .utf8)
let mv = StorageReadiness.measure(storageHealth: hb, networkLevel: 1, hooksOK: true)
check(mv.valve == "degraded" && mv.authP99 == 6.5 && mv.valveNumbers.contains("p99 7.2"), "heartbeat valve parsed: \(mv.valveNumbers)")
let diag = StorageReadiness.lines(StorageReadiness.evaluate(mv), mv)
check(diag.contains { $0.hasPrefix("Safety valve: degraded") && $0.contains("p99 6.50 ms") && $0.contains("1 today") },
      "Copy diagnostics carries the latency numbers and the degrade: \(diag)")
check(!diag.joined().contains("/Users/"), "diagnostics hold no path")

// preview.2: a stopped Kai component's Why says which kind of file and why
let comp = ev(#"{"ts":"2026-12-23T07:01:10Z","source":"storage","event":"open","decision":"block","rule":"protected_resource","detail":"Kai stopped kai command-line tool run by claude changing Kai's pause setting: an agent may not pause Kai, even through Kai's own tools. Evidence: Confirmed (signed KD446VDTM2 kai). Kai 2.0.0 (storage build 49).","h":"c1","target":"kai-component:ad6a80904fdc"}"#)
let cw = AskSubject.of(comp).why
check(cw == "it touched Kai's pause setting. Kai's rule: an agent may not pause Kai, even through Kai's own tools.", "component Why names the kind and the rule: \(cw)")
check(!cw.contains("Confirmed"), "...never \"Kai's rule: Confirmed\"")
let oldRec = ev(#"{"ts":"2026-12-22T07:01:10Z","source":"storage","event":"create","decision":"block","rule":"protected_resource","detail":"Kai stopped kai command-line tool run by claude changing a file your rules protect. Evidence: Confirmed (signed KD446VDTM2 kai). Kai 2.0.0 (storage build 48).","h":"c2","target":"kai-component:3e95dcd55e94"}"#)
let ow = AskSubject.of(oldRec).why
check(ow.hasPrefix("it touched a file your rules protect. Kai's rule: ") && !ow.contains("Confirmed"), "an older record: kind and rule, not Confirmed: \(ow)")
check(oldRec.isKaiSelfBlock && !comp.isKaiSelfBlock, "Dec 22-23 session-record stops are Kai stopping Kai; a pause write by an agent isn't")
let pauseRead = ev(#"{"ts":"2026-12-23T07:01:11Z","source":"storage","event":"open","decision":"block","rule":"protected_resource","detail":"agent open of a protected file","h":"c3","target":"/Users/user/.kai/registry/pause-storage"}"#)
check(pauseRead.isKaiSelfBlock, "kai-mask's pause-marker reads are Kai stopping Kai")
let keyRec = ev(#"{"ts":"2026-12-23T07:01:11Z","source":"storage","event":"open","decision":"block","rule":"protected_resource","detail":"agent open of a protected file","h":"c4","target":"/Users/user/.ssh/id_rsa"}"#)
check(!keyRec.isKaiSelfBlock, "an agent's stop isn't")
// 6: a closed card or no answer is never "denied by user"
let dismissed = ev(#"{"ts":"2026-12-23T07:01:11Z","source":"grant","event":"dismissed","decision":"note","rule":"read","detail":"grant dismissed id=1 agent=claude card closed; always protected, so it stays blocked","h":"g1","target":"/Users/user/.ssh/id_rsa"}"#)
check(dismissed.plainSentence.contains("was closed") && !dismissed.plainSentence.contains("You kept"), "a closed card: \(dismissed.plainSentence)")
let unanswered = ev(#"{"ts":"2026-12-23T07:01:11Z","source":"grant","event":"unanswered","decision":"note","rule":"connect","detail":"grant unanswered id=2 agent=claude no answer in 10 minutes; it stays blocked","h":"g2","target":"example.com"}"#)
check(unanswered.plainSentence.hasPrefix("Nobody answered") && unanswered.verb == "Not answered", "no answer: \(unanswered.plainSentence)")

print(fails == 0 ? "storage 2.0: all ok" : "storage 2.0: \(fails) failed")
exit(fails == 0 ? 0 : 1)
