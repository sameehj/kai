// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
// The coverage list comes from live checks (the agent rows of `kai snapshot`,
// the extension's verified heartbeat level), never from configuration. Nov 2:
// plain words, colours that mean something, only agents on this Mac.
// Compiled with Sessions.swift and LiveCoverage.swift.
import Foundation

var fails = 0
func check(_ ok: Bool, _ name: String) {
    print(ok ? "  ok   \(name)" : "  FAIL \(name)")
    if !ok { fails += 1 }
}
func agent(_ name: String, _ hooks: String, detected: Bool = true) -> AgentRow {
    var a = AgentRow(name: name); a.hooks = hooks; a.detected = detected; return a
}

print("live coverage list")
let agents = [agent("claude", "installed"), agent("codex", "failing"), agent("cursor", "missing"),
              agent("gemini", "n/a", detected: false), agent("aider", "n/a", detected: false)]
var rows = LiveCoverage.rows(agents: agents, internetLevel: 1, protectAvailable: false)
func row(_ label: String) -> LiveCoverage.Row? { rows.first { $0.label == label } }
check(row("Claude Code")?.state == "Checking" && row("Claude Code")?.tone == .checking,
      "an agent whose hook self-test passes: Checking, green")
check(row("Codex")?.state == "Unhealthy" && row("Codex")?.tone == .problem, "a failing hook: Unhealthy, red (a real problem)")
check(row("Grok Build")?.state == "Not installed" && row("Grok Build")?.tone == .off, "hooks missing on a detected agent: Not installed, grey")
check(row("Gemini") == nil && row("Aider") == nil, "agents not on this Mac aren't listed")
check(LiveCoverage.others(agents: agents) == ["Gemini", "Aider"], "...they're the 'Other supported agents' (Settings only)")
check(row("Internet")?.state == "Watching, not blocking" && row("Internet")?.tone == .watching,
      "Internet level 1: 'Watching, not blocking', neutral (never red)")
check(row("Internet")?.info.contains("recorded, not blocked") == true, "...the longer explanation is behind the info button")
check(row("Encrypted request contents")?.state == "Not inspected" && row("Encrypted request contents")?.tone == .notIncluded,
      "encrypted contents: Not inspected, grey")
check(row("Files")?.state == "Not included" && row("Files")?.tone == .notIncluded, "Files: Not included, grey")
let withFiles = LiveCoverage.rows(agents: agents, internetLevel: 1, protectAvailable: false, filesLevel: 2)
check(withFiles.first { $0.label == "Files" }?.state == "Blocking", "Files: Blocking when the extension blocks (2.0.0)")
let onlyRecords = LiveCoverage.rows(agents: agents, internetLevel: 1, protectAvailable: false, filesLevel: 1)
check(onlyRecords.first { $0.label == "Files" }?.tone == .problem, "Files that only records is a problem, never fine")
check(rows.allSatisfy { $0.state.count <= 22 }, "every state fits on one line at the popover's width (≤ 22 characters)")
rows = LiveCoverage.rows(agents: agents, internetLevel: -1, protectAvailable: false)
check(row("Internet")?.state == "Unknown" && row("Internet")?.tone == .off, "no verified heartbeat: Unknown, never watching by assumption")
rows = LiveCoverage.rows(agents: agents, internetLevel: 2, protectAvailable: false)
check(row("Internet")?.state == "Unhealthy" && row("Internet")?.tone == .problem,
      "a release app seeing a blocking heartbeat: Unhealthy")
rows = LiveCoverage.rows(agents: agents, internetLevel: 2, protectAvailable: true)
check(row("Internet")?.state == "Blocking (dev build)", "a developer build in Protect says so")
rows = LiveCoverage.rows(agents: agents, internetLevel: 0, protectAvailable: false)
check(row("Internet")?.state == "Off", "Internet off: Off")
rows = LiveCoverage.rows(agents: [], internetLevel: 1, protectAvailable: false)
check(row("Agent checks")?.state == "Unknown", "no agent rows: Unknown, not 'none installed'")
check(!rows.contains { $0.state.lowercased().contains("protected") }, "no row says protected")
check(LiveCoverage.headlineTone(agents: [agent("claude", "installed")], internetLevel: 1) == .checking,
      "headline: checking agents and Internet watching is green, never red")
check(LiveCoverage.headlineTone(agents: [agent("claude", "failing")], internetLevel: 1) == .problem,
      "headline: red only for a real problem (a check unhealthy or an agent blocked)")

print("status words (0.3)")
func hl(_ a: [AgentRow]?, missing: Bool = false, paused: Bool = false, sessions: Int = 0, warn: Bool = false) -> LiveCoverage.Headline {
    LiveCoverage.headline(agents: a, programMissing: missing, pausedAll: paused, pausedSessions: sessions, warnOnly: warn)
}
let ok2 = [agent("claude", "installed"), agent("codex", "installed"), agent("gemini", "n/a", detected: false)]
check(hl(ok2).words == "Checking" && hl(ok2).tone == .checking, "every agent found has healthy hooks: Checking, green")
check(hl(ok2).detail == "Claude Code, Codex", "...naming the agents checked")
let part = [agent("claude", "installed"), agent("cursor", "missing")]
check(hl(part).words == "Partly checking" && hl(part).tone == .partial, "an agent without hooks: Partly checking, amber")
check(hl(part).detail == "Not checked: Grok Build", "...naming what isn't checked")
check(hl(ok2, sessions: 1).words == "Partly checking", "a paused session: Partly checking")
check(hl(ok2, warn: true).words == "Partly checking", "a check set to warn: Partly checking")
check(hl([agent("cursor", "missing")]).words == "Not checking" && hl([agent("cursor", "missing")]).tone == .off,
      "nothing installed: Not checking, grey")
check(hl(ok2, paused: true).words == "Not checking", "Kai paused: Not checking")
check(hl(ok2, missing: true).words == "Kai's checks are off; its settings aren't protected" && hl(ok2, missing: true).tone == .problem,
      "Kai's program missing: the broken words, red")
check(hl([agent("claude", "failing")]).status == .broken, "a failing hook: broken")
check(hl(nil).status == .unknown && hl(nil).tone != .problem, "agents unknown: no claim, not red")
let allWords = [hl(ok2), hl(part), hl([]), hl(ok2, missing: true), hl(nil)].map { $0.words + ($0.detail ?? "") }
check(!allWords.contains { $0.contains("Protected") || $0.contains("Always protected") }, "no status says Protected")

print("blocked banner (STEP 2c)")
var broken = AgentRow(name: "claude"); broken.hooks = "failing"; broken.detected = true
broken.detail = "Kai's program is missing (/usr/local/bin/kai): Kai's checks are off and its settings aren't protected; the agent keeps working unchecked"
var fine = AgentRow(name: "codex"); fine.hooks = "installed"
var odd = AgentRow(name: "cursor"); odd.hooks = "failing"; odd.detail = "Kai's hook didn't block a test request (exit 1)"
let banners = LiveCoverage.blocked(agents: [broken, fine, odd])
check(banners.map(\.agent) == ["Claude Code", "Grok Build"], "every agent whose checks can't run gets a banner (\(banners.map(\.agent)))")
check(banners.first?.title == "Kai's checks are off for Claude Code", "the banner names the agent and the cause")
check(banners.first?.actions == ["Repair", "Turn off checks for Claude Code"], "...with Repair and Turn off checks")
check(LiveCoverage.blocked(agents: [fine]).isEmpty, "healthy agents: no banner")

print("session tab names (Nov 2)")
var s = SessionRow(id: "a", agent: "claude"); s.tty = "/dev/ttys000"
check(s.tab == "Terminal tab 1", "tabs count from 1: ttys000 reads 'Terminal tab 1' (\(s.tab))")
s.tty = "/dev/ttys001"
check(s.tab == "Terminal tab 2", "ttys001 reads 'Terminal tab 2' (\(s.tab))")
s.tty = "ttys012"
check(s.tab == "Terminal tab 13", "ttys012 reads 'Terminal tab 13'")
s.tty = ""
check(s.tab == "", "no tty: no tab")

print(fails == 0 ? "coverage list tests: all passed" : "coverage list tests: \(fails) failed")
exit(fails == 0 ? 0 : 1)
