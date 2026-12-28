// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
import AppKit
import Foundation
import LocalAuthentication
import ServiceManagement
import UserNotifications
import KaiCore

enum Agent: String, CaseIterable, Identifiable {
    case claude, cursor, codex, grok
    var id: String { rawValue }
    var title: String {
        switch self {
        case .claude: return "Claude Code"
        case .cursor: return "Grok Build"
        case .codex: return "Codex"
        case .grok: return "Grok Build in Terminal"
        }
    }
}

@MainActor
final class AppModel: ObservableObject {
    @Published private(set) var status: KaiStatus?
    @Published private(set) var policy: PolicyInfo?
    private var migratingChannels = false
    private var correctedMigration = false
    @Published private(set) var events: [AuditEvent] = []
    @Published private(set) var busy = false
    @Published private(set) var lastBlockAt: Date?
    @Published var errorMessage: String?
    /// A short confirmation ("Exception added …"), shown on the Activity page.
    @Published var notice: String?
    /// 0.4.1: "Kai connected Claude Code, Cursor and Codex." Shown once, after
    /// Kai connected agents on its own; dismissible.
    @Published var connectedNote: String?
    static let launchedAt = Date()
    private var autoDetected: Set<String>?
    /// Dogfood: shown in the popover header with a link to System Settings.
    @Published var notificationsOff = false
    @Published var notifyOnBlock: Bool {
        didSet {
            UserDefaults.standard.set(notifyOnBlock, forKey: "notifyOnBlock")
            // Ask for notification permission when it's turned on, not at launch.
            if notifyOnBlock { Notifier.requestPermission() }
        }
    }
    @Published var playSounds: Bool {
        didSet { UserDefaults.standard.set(playSounds, forKey: "playSounds") }
    }

    let cliPath = KaiCLI.executable?.path
    private var tail: AuditTail?
    private var timer: Timer?
    private var ticks = 0

    init() {
        notifyOnBlock = UserDefaults.standard.object(forKey: "notifyOnBlock") as? Bool ?? true
        playSounds = UserDefaults.standard.object(forKey: "playSounds") as? Bool ?? true
        #if DEBUG
        if ScreenshotFixture.active { return }   // make screenshots: no CLI, no timers, no side effects
        #endif
        AppModel.ensureGroupContainer()
        Task { await refresh() }
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            guard let self else { return }
            Task { @MainActor in self.tick() }
        }
    }

    // MARK: derived state

    enum Health { case unknown, protecting, partial, off, problem }

    var health: Health {
        guard let s = status else { return cliPath == nil ? .problem : .unknown }
        if !s.policy.ok || !s.audit.intact { return .problem }
        let infos = Agent.allCases.map(agentInfo)
        if infos.contains(where: \.broken) { return .problem }
        if !infos.contains(where: \.installed) { return .off }
        // Only "partial" if an agent that is actually used here is unprotected.
        let missed = infos.contains { $0.detected && !$0.installed }
        return missed ? .partial : .protecting
    }

    // MARK: observed status (U1, Phase B item 8) — ONE status model for the
    // popover, the Settings sidebar, the menu-bar label and `kai status`:
    // libkai's kai_status_sentence over what the walls REPORT in root-owned,
    // fresh heartbeats (libkai verifies them). A wall the OS hasn't activated
    // is off; Files unverified = not running = off; Internet unverified is
    // never inferred from the policy: it stays out of the headline and shows
    // as "Internet: on (not verified)".
    func levels(storageOn: Bool, networkOn: Bool) -> (files: Int32, internet: Int32, paused: Bool) {
        // Step 6: an edition without the Files extension says so, never "Files off".
        let files: Int32 = !StorageWall.included ? KAI_FILES_NOT_INCLUDED
                         : storageOn ? max(kai_wall_observed_level("storage"), 0) : 0
        let internet: Int32 = networkOn ? kai_wall_observed_level("network") : 0   // -1 = not verified
        let paused = kai_wall_paused("storage", Int64(Date().timeIntervalSince1970)) != 0
        return (files, internet, paused)
    }

    /// "Internet: on (not verified)" while the network extension is on but no
    /// verified heartbeat has arrived; nil otherwise.
    func internetUnverifiedNote(networkOn: Bool) -> String? {
        guard networkOn else { return nil }
        if kai_wall_observed_level("network") < 0 { return "Internet: unknown (Kai can't confirm the wall's mode)" }
        // G5: the wall couldn't load a policy and runs on built-in defaults (Protect).
        var buf = [CChar](repeating: 0, count: 16)
        if kai_heartbeat_field("network", "policy_state", &buf, buf.count) == 1, String(cString: buf) == "builtin" {
            return "Internet: running without a policy (built-in defaults)"
        }
        return nil
    }

    /// 0.3: the status words everywhere (popover header, Settings sidebar,
    /// menu-bar label), from measured state: the agents' hooks as `kai
    /// snapshot` measured them, Kai's program on disk, and pauses.
    func headline(_ agents: AgentsModel) -> LiveCoverage.Headline {
        let warn = (policy?.switches ?? [:]).contains { $0.key.hasPrefix("on_") && $0.value == "warn" }
        return LiveCoverage.headline(agents: displayAgents(agents),
                                     programMissing: cliPath == nil || Lifecycle.programMissing,
                                     pausedAll: GrantManager.shared.pauseState(nil) != Int32(KAI_PAUSE_NONE),
                                     pausedSessions: agents.pausedSessions.count, warnOnly: warn)
    }

    /// The one status sentence ("Protected · 3 agents working", "Watching only",
    /// "Files protection is off"). agents < 0: count unknown here.
    /// Create the user's app-group container (macOS makes it on first access),
    /// so the root network extension has somewhere to put its heartbeat.
    static func ensureGroupContainer() {
        _ = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: KAI_APP_GROUP)
    }

    func statusSentence(storageOn: Bool, networkOn: Bool, agents: Int = -1) -> String {
        let l = levels(storageOn: storageOn, networkOn: networkOn)
        var buf = [CChar](repeating: 0, count: 128)
        return String(cString: kai_status_sentence(l.files, l.internet, Int32(agents), l.paused ? 1 : 0,
                                                   &buf, buf.count))
    }

    var menuBarSymbol: String {
        if kai_any_pause_active(Int64(Date().timeIntervalSince1970)) != 0 { return "pause.circle" }
        if let t = lastBlockAt, Date().timeIntervalSince(t) < 30 { return "xmark.shield.fill" }
        // Needs attention: the storage safety valve paused itself, or a part of
        // Kai disagrees (StorageReadiness names it; Repair fixes it).
        if StorageValveGlance.needsAttention { return "exclamationmark.shield" }
        switch health {
        case .protecting: return "shield"   // 0.4: never a checkmark: Kai doesn't claim "protected"
        case .partial: return "shield.lefthalf.filled"
        case .off: return "shield.slash"
        case .problem: return "exclamationmark.shield"
        case .unknown: return "shield"
        }
    }

    var headline: String {
        switch health {
        case .protecting:
            let names = Agent.allCases.filter { installed($0) }.map(\.title)
            return "Agent checks on for " + (ListFormatter.localizedString(byJoining: names))
        case .partial: return "Agent checks on for some agents"
        case .off: return "No agent checks on"
        case .unknown: return "Checking…"
        case .problem:
            if cliPath == nil { return "kai command-line tool not found" }
            if let s = status, !s.policy.ok { return "Policy error: agents are blocked" }
            if let a = brokenAgents.first { return "\(a.title) isn't being checked right now" }
            return "Audit log was modified"
        }
    }

    var detailLine: String? {
        guard let s = status else { return nil }
        if !s.policy.ok { return s.policy.error }
        if let a = brokenAgents.first { return agentInfo(a).problem }
        if !s.audit.intact { return s.audit.error }
        if health == .partial {
            let missed = Agent.allCases.filter { agentInfo($0).detected && !installed($0) }.map(\.title)
            return missed.joined(separator: ", ") + " is not being checked"
        }
        return nil
    }

    func installed(_ a: Agent) -> Bool { agentInfo(a).installed }

    /// Integrations that are switched on but failed their live check.
    var brokenAgents: [Agent] { Agent.allCases.filter { agentInfo($0).broken } }

    func agentInfo(_ a: Agent) -> KaiStatus.Agent {
        let none = KaiStatus.Agent(installed: false, detected: false, config: "")
        guard let s = status else { return none }
        switch a {
        case .claude: return s.claude
        case .cursor: return s.cursor
        case .codex: return s.codex ?? none // older kai CLIs don't report Codex
        case .grok: return s.grok ?? none
        }
    }

    var todayCounts: (blocked: Int, warned: Int) {
        let cal = Calendar.current
        let today = events.filter { !$0.isNote && !$0.isExempt && ($0.date.map(cal.isDateInToday) ?? false) }
        let blocked = today.filter(\.isBlock).count
        return (blocked, today.count - blocked)
    }

    // MARK: refresh

    func refresh() async {
        #if DEBUG
        if ScreenshotFixture.active { return }
        #endif
        async let s = KaiCLI.decode(KaiStatus.self, ["status", "--json"])
        async let p = KaiCLI.decode(PolicyInfo.self, ["policy", "show", "--json"])
        let (newStatus, newPolicy) = await (s, p)
        if newStatus != status { status = newStatus }
        if newPolicy != policy { policy = newPolicy }
        // 0.5.1: the Internet setting as the words read it (running extension + policy mode).
        InternetMode.current = InternetMode.from(egress: newPolicy?.switches["egress"],
                                                 extensionOn: kai_wall_observed_level("network") >= 0)
        BlockList.shared.refresh(policy: newPolicy)
        if !correctedMigration {
            correctedMigration = true
            let fixed = GrantManager().correctEarlierMigration()
            if !fixed.isEmpty { notice = "Kai tidied up an old setting. Review it in Agent Control." }
        }
        if let ch = newPolicy?.channels, !ch.isEmpty, !migratingChannels {
            migratingChannels = true
            let r = GrantManager().migrateChannels(ch)
            for line in r.done { _ = Self.applyPolicy(["remove", "channel", line]) }   // the app writes in-process
            if !r.report.isEmpty {
                notice = "Kai tidied up an old setting. Review it in Agent Control."
            }
            migratingChannels = false
        }
        if let p = newPolicy, !recordingDefaultChecked, Snapshot.requestedDir == nil {
            recordingDefaultChecked = true
            noteRecordingDefault(p)
        }
        if let path = newStatus?.audit.path, tail == nil {
            tail = AuditTail(path: path)
            pollAudit()
        }
        if let s = newStatus { await reapplyIntegrationsIfUpdated(s) }
        if let s = status { await autoConnect(s) }
    }

    /// 0.4.1: activity recording is on by default (a policy without the line
    /// records; an explicit `record_activity off` is kept). Say so once; a
    /// marker under ~/.kai makes sure this never repeats.
    private var recordingDefaultChecked = false
    private func noteRecordingDefault(_ p: PolicyInfo) {
        let marker = String(cString: kai_home()) + "/record-activity-default-0.4.1"
        guard !FileManager.default.fileExists(atPath: marker) else { return }
        FileManager.default.createFile(atPath: marker, contents: Data("shown\n".utf8),
                                       attributes: [.posixPermissions: 0o600])
        if p.switches["record_activity"] == "on" {
            notice = "Kai now keeps a list of what agents read, edit and run, on this Mac only (no file contents). "
                + "Turn it off in Settings → General."
        }
    }

    // MARK: 0.4.1 auto-connect

    var agentStates: [AutoConnect.AgentState] {
        Agent.allCases.map { a in
            let i = agentInfo(a)
            return AutoConnect.AgentState(key: a.rawValue, detected: i.detected, installed: i.installed, lastHook: i.lastHook)
        }
    }

    var userDisabledAgents: [String] {
        get { UserDefaults.standard.stringArray(forKey: AutoConnect.disabledKey) ?? [] }
        set { UserDefaults.standard.set(newValue, forKey: AutoConnect.disabledKey) }
    }

    /// Connect every detected agent the user hasn't turned off: on the first
    /// refresh of each launch, then whenever an agent is newly detected.
    private func autoConnect(_ s: KaiStatus) async {
        guard !busy, Snapshot.requestedDir == nil else { return }   // snapshots are read-only
        let states = agentStates
        let todo = AutoConnect.plan(states, disabled: Set(userDisabledAgents), previouslyDetected: autoDetected)
        autoDetected = Set(states.filter { $0.detected }.map { $0.key })
        guard !todo.isEmpty else { return }
        busy = true
        var connected: [String] = []
        for agentKey in todo {
            let title = Agent(rawValue: agentKey)?.title ?? agentKey
            let r = await KaiCLI.run(["install", agentKey])
            if r.ok { connected.append(title) }
            else { errorMessage = "Kai couldn't connect \(title): \(r.message)" }
        }
        busy = false
        if let updated = await KaiCLI.decode(KaiStatus.self, ["status", "--json"]) { status = updated }
        await AgentsModel.shared.refresh()
        if let line = AutoConnect.connectedLine(connected) { connectedNote = line }
    }

    /// Agents as the UI shows them: `kai snapshot`'s rows once they land, or
    /// `kai status`'s after 5 seconds (so "Looking for agents…" never stays).
    /// Codex with Kai's hooks but no record of calling them is "untrusted":
    /// never shown as checked. nil: neither source is known yet.
    func displayAgents(_ agents: AgentsModel) -> [AgentRow]? {
        var rows: [AgentRow]?
        if agents.loaded && agents.sourceError == nil { rows = agents.agents }
        else if Date().timeIntervalSince(Self.launchedAt) >= 5, status != nil { rows = statusAgentRows }
        guard var r = rows else { return nil }
        if codexNeedsTrust {
            for i in r.indices where r[i].name == "codex" && r[i].hooks == "installed" { r[i].hooks = "untrusted" }
        }
        return r
    }

    var statusAgentRows: [AgentRow] {
        Agent.allCases.map { a in
            let i = agentInfo(a)
            var row = AgentRow(name: a.rawValue)
            row.detected = i.detected
            row.hooks = i.broken ? "failing" : i.installed ? "installed" : i.detected ? "missing" : "not found"
            row.detail = i.problem
            return row
        }
    }

    var codexNeedsTrust: Bool { AutoConnect.codexNeedsTrust(agentStates.first { $0.key == "codex" }) }

    /// Codex "Done": check again whether Codex has called Kai's hook.
    @Published var codexAnswer: String?
    func recheckCodex() async {
        if let updated = await KaiCLI.decode(KaiStatus.self, ["status", "--json"]) { status = updated }
        codexAnswer = AutoConnect.codexDone(trust: status?.codex?.trust, lastHook: status?.codex?.lastHook)
    }

    /// After Kai is updated, re-run setup for every agent that's turned on, so
    /// new protections (hook matchers) take effect
    /// without the user flipping switches. Setup is idempotent.
    private var reappliedThisLaunch = false
    private func reapplyIntegrationsIfUpdated(_ s: KaiStatus) async {
        // A toggle also changes hook settings. Never let an update refresh
        // reinstall hooks while the user is turning that agent off.
        guard !reappliedThisLaunch && !busy, Snapshot.requestedDir == nil else { return }   // snapshots are read-only
        reappliedThisLaunch = true
        let build = (Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "") + "/" + s.version
        let key = "integrationsAppliedFor"
        guard UserDefaults.standard.string(forKey: key) != build else { return }
        busy = true
        defer { busy = false }
        var applied = true
        // Chrome support was removed: no browser manifest may keep pointing at a
        // helper that no longer answers (an earlier Kai registered one).
        _ = await KaiCLI.run(["uninstall", "chrome"])
        for agent in Agent.allCases where agentInfo(agent).installed {
            let result = await KaiCLI.run(["install", agent.rawValue])
            if !result.ok {
                applied = false
                errorMessage = "Couldn't refresh \(agent.title): \(result.message)"
            }
        }
        if applied { UserDefaults.standard.set(build, forKey: key) }
        if let updated = await KaiCLI.decode(KaiStatus.self, ["status", "--json"]) {
            status = updated
        }
    }

    private func tick() {
        AuditEvent.filesEnforcing = kai_wall_observed_level("storage") == 2 && kai_wall_truth("storage") == Int32(KAI_WALL_TRUE_OK)   // verified block, not the policy
        pollAudit()
        ticks += 1
        // The CLI is cheap but not free: check full status every 10 seconds.
        if ticks % 5 == 0 { Task { await refresh() } }
        // Let the menu-bar icon fall back after a block.
        if let t = lastBlockAt, Date().timeIntervalSince(t) > 30 { lastBlockAt = nil }
    }

    private func pollAudit() {
        guard let tail else { return }
        Notifier.checkOff { off in DispatchQueue.main.async { if self.notificationsOff != off { self.notificationsOff = off } } }
        let fresh = tail.poll()
        if tail.recent != events { events = tail.recent }
        // `kai uninstall <agent>` from the Terminal while Kai runs: the user
        // turned it off; don't connect it again on our own.
        for e in fresh where e.rule == "uninstall" {
            let which = e.detail == "all" ? Agent.allCases.map { $0.rawValue } : [e.detail]
            for k in which where Agent(rawValue: k) != nil && !userDisabledAgents.contains(k) {
                userDisabledAgents = AutoConnect.disabled(userDisabledAgents, agent: k, enabled: false)
            }
        }
        let blocks = fresh.filter { $0.interrupts }
        if !blocks.isEmpty {
            lastBlockAt = Date()
            if notifyOnBlock { notify(blocks) }
            if !blocks.isEmpty { KaiSounds.blocked() }   // off unless switched on in Advanced -> App
        }
    }

    /// C4, preview.4: one notification at most per distinct stop (agent,
    /// reason, target) a day. Repeats only count, in the menu and Activity.
    private var incidents = IncidentPlan(window: 24 * 3600)
    private func notify(_ blocks: [AuditEvent]) {
        var groups: [String: [AuditEvent]] = [:]
        var order: [String] = []
        // A network block raises a card, and the card notifies (with buttons).
        for e in blocks where !e.isNetwork {
            let key = NotifyPlan.blockKey(agent: e.agentName, rule: e.rule, target: e.target ?? "")
            if groups[key] == nil { order.append(key) }
            groups[key, default: []].append(e)
        }
        for key in order {
            let g = groups[key]!
            let p = incidents.add(key: key, n: g.count)
            guard p.isNew else { continue }
            Notifier.post(g.last!, count: p.count, id: p.id, sound: KaiSounds.blockedEnabled ? .blocked : nil)
        }
    }

    // MARK: activity

    /// The "After the block, the agent ..." note for a block: the next
    /// record from the same session, if that is a note about the same rule.
    func followUp(for e: AuditEvent) -> AuditEvent? {
        guard e.isBlock, let s = e.session, !s.isEmpty, let i = events.firstIndex(of: e) else { return nil }
        // events are newest first, so what came after e is at lower indices
        for k in stride(from: i - 1, through: 0, by: -1) where events[k].session == s {
            let n = events[k]
            return n.isNote && n.rule == e.rule ? n : nil
        }
        return nil
    }

    /// "Not a threat": an exception for exactly this command and rule.
    func exempt(_ e: AuditEvent) {
        guard e.canExemptCommand, let pattern = e.exemptPattern else { return }
        if e.exemptIsTimed {
            // Driving a terminal app: owner authentication every time, and an
            // allow for this exact command that ends in 15 minutes (not a
            // permanent policy exception).
            Task {
                guard await OwnerAuth.shared.confirm("allow \(e.agentName) to run this exact command in another app for "
                                                     + "15 minutes. Commands it runs there aren't checked by Kai",
                                                     everyTime: true) else { return }
                let until = Int64(Date().timeIntervalSince1970) + Int64(KAI_TERMINAL_ALLOW_MAX)
                if kai_cli_grant_add(1, "exact", e.agentKey, pattern, "terminal_control", until, nil, nil, 0) == 0 {
                    kai_audit("app", "allow-exact", "note", "terminal_control",
                              "allowed \(e.agentKey) this exact command in another app for 15 minutes (Kai app, owner authenticated)")
                    notice = "Allowed this exact command for 15 minutes."
                } else {
                    errorMessage = "Couldn't save the allow."
                }
            }
            return
        }
        Task {
            errorMessage = nil
            await perform(["policy", "add", "exempt", e.rule, pattern])
            if errorMessage == nil { notice = "Exception added: \(e.rule) won't block this command again." }
        }
    }

    /// "Not a threat": always let agents read this file.
    func allowFile(_ e: AuditEvent) {
        guard let path = e.allowablePath else { return }
        // A protected path is lifted with "allow"; a file stopped for what it
        // holds gets an exception for that check only, on its full path.
        let contents = e.rule == "file_contents"
        let args = contents
            ? ["policy", "add", "exempt", "file_contents", (path as NSString).expandingTildeInPath]
            : ["policy", "add", "allow", path]
        Task {
            errorMessage = nil
            await perform(args)
            if errorMessage == nil {
                notice = contents ? "Agents may now read \(path), whatever it holds." : "\(path) is now allowed."
            }
        }
    }

    func removeExempt(_ x: PolicyInfo.Exempt) {
        Task { await perform(["policy", "remove", "exempt", x.rule, x.pattern]) }
    }

    /// Write a false-positive report (nothing is sent). Returns where it is
    /// and a prefilled GitHub issue link the user can open and review.
    func report(_ e: AuditEvent) async -> ReportInfo? {
        let r = await KaiCLI.run(["report", e.id, "--json"])
        guard r.ok else { errorMessage = r.message; return nil }
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return try? d.decode(ReportInfo.self, from: Data(r.out.utf8))
    }

    func copyDetails(_ e: AuditEvent) {
        var lines = ["\(e.verb) \(e.agentName)\(e.actionLabel.map { " · \($0)" } ?? "")", "Reason: \(e.detail)"]
        if !e.rule.isEmpty { lines.append("Rule: \(e.rule)") }
        if let t = e.excerpt { lines.append("What: \(t)") }
        if let n = followUp(for: e) { lines.append("Then: \(n.detail)") }
        lines.append("When: \(e.ts) · id \(e.id.prefix(10))")
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
    }

    // MARK: actions

    private func perform(_ args: [String]) async {
        busy = true
        defer { busy = false }
        if args.first == "policy" {
            // v1: this app is the ONLY writer of policy, in-process (libkai's
            // dispatcher - the storage wall lets only the installed app write
            // the policy store). Loosening changes are still held for Touch ID.
            let rc = Self.applyPolicy(Array(args.dropFirst()))
            if rc != 0 { errorMessage = "Kai couldn't apply that change (code \(rc))." }
        } else {
            let r = await KaiCLI.run(args)
            if !r.ok { errorMessage = r.message }
        }
        await refresh()
    }

    static func applyPolicy(_ args: [String]) -> Int32 {
        var cargs: [UnsafeMutablePointer<CChar>?] = args.map { strdup($0) }
        defer { cargs.forEach { free($0) } }
        return cargs.withUnsafeMutableBufferPointer { kai_policy_dispatch(Int32(args.count), $0.baseAddress, 0) }
    }

    func setAgent(_ a: Agent, enabled: Bool) {
        userDisabledAgents = AutoConnect.disabled(userDisabledAgents, agent: a.rawValue, enabled: enabled)
        Task {
            errorMessage = nil
            await perform([enabled ? "install" : "uninstall", a.rawValue])
            if errorMessage == nil && installed(a) != enabled {
                errorMessage = "\(a.title) did not turn \(enabled ? "on" : "off"). Check its settings or retry."
            }
        }
    }

    func setSwitch(_ key: String, _ value: String) {
        guard policy?.switches[key] != value else { return }
        Task { await performPolicyChange(["policy", "set", key, value]) }
    }

    /// Set a switch and read it back (`kai policy show --json`). nil: the
    /// value changed; else why not, shown where the user asked.
    func setSwitchVerified(_ key: String, _ value: String) async -> String? {
        if policy?.switches[key] == value { return nil }
        errorMessage = nil
        await performPolicyChange(["policy", "set", key, value])
        await refresh()
        let why = SettingCheck.failure(expected: value, after: policy?.switches[key], error: errorMessage)
        if why == nil { errorMessage = nil }
        return why
    }

    func add(_ kind: String, _ value: String) {
        let v = value.trimmingCharacters(in: .whitespaces)
        guard !v.isEmpty else { return }
        Task { await performPolicyChange(["policy", "add", kind, v]) }
    }

    func remove(_ kind: String, _ value: String) {
        Task { await performPolicyChange(["policy", "remove", kind, value]) }
    }

    /// Phase A item 4: a change the user makes here that LOOSENS protection is
    /// held by the engine (it can't tell this click from an agent). Instead of
    /// leaving it in a pending card they may never see, confirm it right away
    /// with Touch ID / the login password and apply it; cancelling rejects it,
    /// so the control snaps back. The engine still decides what loosens.
    /// 2.0.1: a model server the owner says isn't an agent (asks for Touch ID).
    /// True when the policy has it.
    func markNotAgent(_ exe: String) async -> Bool {
        await performPolicyChange(["policy", "add", "not_agent", exe])
        guard let p = kai_policy_load(nil, nil, 0) else { return false }
        defer { kai_policy_free(p) }
        return kai_policy_not_agent(p, exe) == 1
    }

    private func performPolicyChange(_ args: [String]) async {
        let before = Set(PendingPolicyStore.load().map(\.id))
        await perform(args)
        let held = PendingPolicyStore.load().filter { !before.contains($0.id) }
        for c in held {
            if await confirmWithOwner("turn protection down: \(c.summary)") {
                if !PendingPolicyStore.apply(c) { errorMessage = "Kai couldn't apply “\(c.summary)”. Try again." }
            } else {
                PendingPolicyStore.reject(c)
            }
        }
        guard !held.isEmpty else { return }
        await refresh()
        // The status comes from what the walls report (their health), which
        // follows a policy reload by a second or two.
        try? await Task.sleep(nanoseconds: 3_000_000_000)
        await refresh()
    }

    private func confirmWithOwner(_ reason: String) async -> Bool {
        await OwnerAuth.shared.confirm(reason)   // B2: one authentication covers 30 minutes
    }

    func addTerm(text: String, action: String, replacement: String) {
        let t = text.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty else { return }
        let act = action == "replace" ? "replace:\"\(replacement)\"" : action
        Task { await perform(["policy", "add", "term", act, t]) }
    }

    func openPolicyFile() {
        Task {
            if status?.policy.fileExists != true { _ = await KaiCLI.run(["init"]) }
            await refresh()
            guard let file = status?.policy.file else { return }
            NSWorkspace.shared.open(URL(fileURLWithPath: file))
        }
    }

    func revealAuditLog() {
        guard let path = status?.audit.path else { return }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    func verifyAuditLog() async -> String {
        let r = await KaiCLI.run(["log", "verify"])
        await refresh()
        return r.out.isEmpty ? r.message : r.out.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    // MARK: launch at login

    /// L4: Kai's LaunchAgent (opens at login, reopens after a crash), not the
    /// old main-app login item.
    var launchAtLogin: Bool {
        get { AppLifecycle.openAtLogin }
        set {
            do {
                try AppLifecycle.setOpenAtLogin(newValue)
            } catch {
                errorMessage = "Launch at login: \(error.localizedDescription)"
            }
            objectWillChange.send()
        }
    }
}

enum Notifier {
    /// Notifications need a real app bundle; running the bare binary skips them.
    private static var available: Bool { Bundle.main.bundleIdentifier != nil }
    static let cardCategory = "KAI_CARD"

    /// The card notification's buttons, registered once at launch.
    static func registerCategories() {
        guard available else { return }
        let allow = UNNotificationAction(identifier: "ALLOW", title: "Allow for this task", options: [])
        let keep = UNNotificationAction(identifier: "KEEP", title: "Keep blocked", options: [])
        UNUserNotificationCenter.current().setNotificationCategories(
            [UNNotificationCategory(identifier: cardCategory, actions: [allow, keep], intentIdentifiers: [], options: []),
             // Always protected (Kai's own settings): no allow, ever.
             UNNotificationCategory(identifier: neverCategory, actions: [], intentIdentifiers: [], options: [])])
    }
    static let neverCategory = "KAI_CARD_NEVER"

    /// Dogfood: one notification per waiting card per agent and host.
    static func card(_ r: PendingRequest) {
        guard available else { return }
        let c = UNMutableNotificationContent()
        c.title = "\(r.agentTitle) wants to \(r.verb) \(r.thing)"
        let never = (r.tier ?? 1) >= 4
        c.body = never ? "Kai stopped it. This is always protected; no agent can be allowed here."
            : r.op == "connect" && !r.unknownHost
            ? HostCatalog.line(r.resource) + " If it is still waiting, it continues when you choose."
            : "Kai stopped it until you choose."
        c.categoryIdentifier = never ? neverCategory : cardCategory
        c.userInfo = ["pending": r.id]
        let req = UNNotificationRequest(identifier: NotifyPlan.cardID(agent: r.agent, host: r.resource), content: c, trigger: nil)
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { granted, _ in
            if granted { UNUserNotificationCenter.current().add(req) }
        }
    }

    /// Answered or gone: take its notification down.
    static func withdraw(_ ids: [String]) {
        guard available, !ids.isEmpty else { return }
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ids)
    }

    /// System Settings → Notifications (Kai's page where macOS supports it).
    static func openSettings() {
        let id = Bundle.main.bundleIdentifier ?? "io.github.sameehj.kai"
        let urls = ["x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=\(id)",
                    "x-apple.systempreferences:com.apple.preference.notifications"]
        for s in urls { if let u = URL(string: s), NSWorkspace.shared.open(u) { return } }
    }

    /// Off: not authorized, or alerts disabled for Kai.
    static func checkOff(_ done: @escaping (Bool) -> Void) {
        guard available else { done(false); return }
        UNUserNotificationCenter.current().getNotificationSettings { s in
            done(s.authorizationStatus == .denied || s.alertSetting == .disabled)
        }
    }

    static func requestPermission() {
        guard available else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    /// B2: every pause and approval is announced, so one an agent caused by
    /// driving the screen (Accessibility) doesn't go unseen.
    static func say(_ title: String, _ body: String = "") {
        guard available else { return }
        let c = UNMutableNotificationContent()
        c.title = title
        c.body = body
        let req = UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil)
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { granted, _ in
            if granted { UNUserNotificationCenter.current().add(req) }
        }
    }

    /// count > 1: several blocks of the same rule arrived together.
    /// `id`: the incident's notification; posting it again replaces it.
    static func post(_ e: AuditEvent, count: Int = 1, id: String? = nil, sound: KaiSound.Cue? = nil) {
        guard available else { return }
        let c = UNMutableNotificationContent()
        c.title = (e.stopSentence ?? StopWords.line(e)) + (count > 1 ? " · \(count) times" : "")
        var body = e.stopSentence != nil ? "See it in Kai, under Activity." : e.detail.isEmpty ? e.rule : e.detail
        if e.stopSentence == nil, let t = e.excerpt { body += "\n" + (t.split(separator: "\n").first.map(String.init) ?? t) }
        c.body = body
        if let sound { c.sound = UNNotificationSound(named: UNNotificationSoundName(rawValue: sound.fileName)) }
        let req = UNNotificationRequest(identifier: id ?? e.id, content: c, trigger: nil)
        // Asking is a no-op once the user has answered; the first block asks.
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { granted, _ in
            if granted { UNUserNotificationCenter.current().add(req) }
        }
    }
}

#if DEBUG
extension AppModel {
    /// make screenshots only: the fixture's status, policy and records.
    func loadFixture(status: KaiStatus?, policy: PolicyInfo?, events: [AuditEvent]) {
        self.status = status
        self.policy = policy
        self.events = events
    }
}
#endif
