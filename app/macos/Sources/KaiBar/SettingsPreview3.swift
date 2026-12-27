// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// preview.3 Settings, three pages:
//   Protection: Files on or off · Internet recording on or off · Blocked
//               websites · Files you added (· Custom settings: N)
//   Agents:     found agents and their connection (SettingsPages.swift) ·
//               Add agent · Programs you answered for
//   General:    Open at login · Notifications · Updates · Diagnostics · Uninstall
// The six secret switches, sounds, the model settings and the company page
// are no longer in the interface; their policy keys and the CLI stay. A
// hidden setting the user changed is never touched: it is counted on one
// row with Review and Reset. Turning protection down still asks for Touch ID
// (OwnerAuth, and AppModel.performPolicyChange for policy changes).
import AppKit
import SwiftUI
import KaiCore

// MARK: - Protection

struct ProtectionSettingsPage: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(icon: "lock.shield", title: "Protection", subtitle: KaiWordsMain.headline)
            FilesProtectionCard()
            InternetRecordingCard()
            BlockedSitesCard()
            CapsLabel("Files you added")
            FilesPage()
            CustomSettingsRow()
            if let p = model.policy, !p.ok {
                Text(p.error).font(.system(size: 12)).foregroundStyle(Theme.coral)
            }
        }
    }
}

/// Files on or off, from the extension as measured.
struct FilesProtectionCard: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var wall: NetworkWall
    @EnvironmentObject var storage: StorageWall
    @ObservedObject private var agents = AgentsModel.shared

    var body: some View {
        let reading = ProtectionLive.inputs(model: model, wall: wall, storage: storage, agents: agents).files
        let row = ProtectionSummary.filesRow(reading)
        Card(padding: 14, stroke: row.attention ? Theme.amber.opacity(0.5) : Theme.border) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Files").font(.system(size: 14, weight: .semibold))
                        Text("Agents can't open your keys and passwords, even from a script they wrote.")
                            .font(.system(size: 12)).foregroundStyle(Theme.muted).fixedSize(horizontal: false, vertical: true)
                        Text(row.value).font(.system(size: 12, weight: .medium))
                            .foregroundStyle(row.attention ? Theme.amber : Theme.teal)
                    }
                    Spacer()
                    if reading != .notIncluded {
                        Toggle("Files", isOn: Binding(get: { isOn(reading) }, set: { on in
                            if on { StorageProtection.turnOn(model: model, storage: storage); return }
                            Task { if await OwnerAuth.shared.confirm("turn off Files protection") { storage.turnOff() } }
                        }))
                        .toggleStyle(KaiToggleStyle()).labelsHidden()
                        .disabled(storage.state == .activating || storage.state == .checking)
                    }
                }
                if let fix = row.fix, fix != .setup {
                    Button(fix == .fullDiskAccess ? "Open Full Disk Access" : "Open System Settings") {
                        if fix == .fullDiskAccess { storage.openFullDiskAccessSettings() } else { storage.openExtensionApprovalSettings() }
                    }
                    .buttonStyle(LimeButtonStyle(subtle: true))
                }
            }
        }
        .onAppear { storage.refreshRuntime() }
    }

    private func isOn(_ r: WallReading) -> Bool {
        switch r {
        case .running(let l): return l >= 1
        case .starting, .needsFullDiskAccess, .updating, .restartToUpdate, .oldBuild, .limited: return true
        default: return storage.isOn
        }
    }
}

/// Internet recording on or off. The mode the user picked (Watch, or Watch +
/// block my list) is never changed here.
struct InternetRecordingCard: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var wall: NetworkWall
    @EnvironmentObject var storage: StorageWall
    @ObservedObject private var agents = AgentsModel.shared
    @State private var turningOn = false

    var body: some View {
        let row = ProtectionSummary.internetRow(ProtectionLive.inputs(model: model, wall: wall, storage: storage, agents: agents).internet)
        Card(padding: 14, stroke: row.attention && wall.state != .off ? Theme.amber.opacity(0.5) : Theme.border) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Internet recording").font(.system(size: 14, weight: .semibold))
                        Text("Kai records where agents connect. It doesn't read traffic, and it doesn't block connections "
                             + "except to the sites on your block list.")
                            .font(.system(size: 12)).foregroundStyle(Theme.muted).fixedSize(horizontal: false, vertical: true)
                        Text(row.value).font(.system(size: 12, weight: .medium))
                            .foregroundStyle(row.attention ? Theme.amber : Theme.teal)
                    }
                    Spacer()
                    Toggle("Internet recording", isOn: Binding(get: { wall.isOn || wall.state == .activating || turningOn },
                                                               set: { $0 ? turnOn() : turnOff() }))
                        .toggleStyle(KaiToggleStyle()).labelsHidden()
                        .disabled(model.busy || model.policy == nil || wall.state == .checking)
                }
                if wall.state == .needsApproval || wall.state == .allowFilter || (turningOn && !wall.isOn) {
                    InternetSetupStep()
                }
            }
        }
        .onAppear { wall.refresh() }
        .onChange(of: wall.state) { st in
            // On once macOS approved: a policy with Internet off records again.
            if st == .on, turningOn {
                turningOn = false
                if (model.policy?.switches["egress"] ?? "log") == "off" { model.setSwitch("egress", "log") }
            }
        }
    }

    private func turnOn() {
        if wall.isOn {
            if (model.policy?.switches["egress"] ?? "log") == "off" { model.setSwitch("egress", "log") }
        } else {
            turningOn = true
            wall.turnOn()
        }
    }

    private func turnOff() {
        turningOn = false
        Task { if await OwnerAuth.shared.confirm("turn off Internet recording") { wall.turnOff() } }
    }
}

/// "Blocked websites": add, remove, search; the starter set once.
struct BlockedSitesCard: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var wall: NetworkWall
    @ObservedObject private var blockList = BlockList.shared
    @State private var newSite = ""
    @State private var search = ""

    private var mode: InternetMode {
        InternetMode.from(egress: model.policy?.switches["egress"], extensionOn: wall.isOn || wall.state == .activating)
    }

    var body: some View {
        Card(padding: 14) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Blocked websites").font(.system(size: 14, weight: .semibold))
                        Text(mode == .blocklist
                             ? "Kai stops agents' commands and fetches that name these sites, and refuses their connections to them."
                             : "Kai stops agents' commands and fetches that name these sites.")
                            .font(.system(size: 12)).foregroundStyle(Theme.muted).fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                    if blockList.entries.count > 6 {
                        TextField("Search", text: $search).textFieldStyle(.roundedBorder).frame(width: 140)
                    }
                }
                let shown = blockList.entries.filter { search.isEmpty || $0.value.localizedCaseInsensitiveContains(search) }
                if blockList.entries.isEmpty {
                    Text("No sites yet.").font(.system(size: 12)).foregroundStyle(Theme.muted)
                }
                ForEach(shown) { e in
                    HStack(spacing: 8) {
                        Text(e.value).font(Theme.mono)
                        if e.agent != "*" { Text(e.agentWords).font(.system(size: 11)).foregroundStyle(Theme.muted) }
                        if e.fromPolicy { Text("policy file").font(.system(size: 11)).foregroundStyle(Theme.muted) }
                        Spacer()
                        Button { blockList.remove(e, model: model) } label: { Image(systemName: "xmark.circle.fill") }
                            .buttonStyle(.plain).foregroundStyle(Theme.muted)
                            .accessibilityLabel("Unblock \(e.value)")
                    }
                    .padding(.horizontal, 10).frame(height: 30)
                    .background(Theme.ink, in: RoundedRectangle(cornerRadius: 8))
                }
                HStack(spacing: 8) {
                    KaiField(placeholder: "paste.example.org, 203.0.113.0/24 or host:port", text: $newSite, onSubmit: add)
                    Button("Block", action: add).buttonStyle(LimeButtonStyle())
                        .disabled(newSite.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                if let err = blockList.lastError {
                    Text(err).font(.system(size: 12)).foregroundStyle(Theme.amber)
                }
                if !blockList.starterOffered { StarterSites(model: model) }
                if mode == .blocklist {
                    Text(InternetMode.limitLine).font(.system(size: 12)).foregroundStyle(Theme.soft)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .disabled(model.busy || model.policy == nil)
        .onAppear { blockList.refresh(policy: model.policy) }
        .onChange(of: model.policy) { blockList.refresh(policy: $0) }
    }

    private func add() { if blockList.add(newSite, model: model) { newSite = "" } }
}

/// "Custom settings: 2" with Review and Reset, only when a setting that is no
/// longer shown differs from the default. A company-managed policy shows as
/// managed instead (nothing to reset here).
struct CustomSettingsRow: View {
    @EnvironmentObject var model: AppModel
    @State private var review = false

    var body: some View {
        let diffs = CustomSettings.differences(model.policy?.switches ?? [:])
        let managed = CustomSettings.isManaged(source: model.status?.policy.source ?? "")
        if managed {
            Card(padding: 14) {
                HStack {
                    Image(systemName: "building.2").foregroundStyle(Theme.muted)
                    Text("Managed by your organization").font(.system(size: 13, weight: .medium))
                    Spacer()
                    Text("Changes come from your company's policy.").font(.system(size: 12)).foregroundStyle(Theme.muted)
                }
            }
        } else if let text = CustomSettings.rowText(diffs.count) {
            Card(padding: 14) {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text(text).font(.system(size: 13, weight: .medium))
                        Spacer()
                        Button(review ? "Hide" : "Review") { withAnimation { review.toggle() } }.buttonStyle(GhostButtonStyle())
                        Button("Reset") { for d in diffs { model.setSwitch(d.key, d.defaultValue) } }
                            .buttonStyle(GhostButtonStyle())
                            .help("Puts these back to Kai's defaults. A change that lowers protection asks for Touch ID.")
                    }
                    if review {
                        ForEach(diffs) { d in
                            HStack {
                                Text(d.title).font(.system(size: 12))
                                Spacer()
                                Text("\(d.value) (default: \(d.defaultValue))").font(Theme.mono).foregroundStyle(Theme.muted)
                            }
                        }
                        Text("Set in your policy file or with kai policy set. Kai never changes them for you.")
                            .font(.system(size: 11.5)).foregroundStyle(Theme.muted)
                    }
                }
            }
        }
    }
}

// MARK: - Agents: Add agent, Programs you answered for

struct AddAgentCard: View {
    @State private var open = false
    var body: some View {
        Card(padding: 14) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Add agent").font(.system(size: 14, weight: .semibold))
                    Spacer()
                    Button(open ? "Hide" : "Add agent…") { withAnimation { open.toggle() } }.buttonStyle(GhostButtonStyle())
                }
                if open {
                    Text("Kai connects Claude Code, Grok Build and Codex by itself when it finds them. Other agents "
                         + "need no setup: Kai protects your files from the ones it recognizes. To also hide .env values "
                         + "from one that runs in a terminal, run it with:")
                        .font(.system(size: 12)).foregroundStyle(Theme.muted).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Text("kai run -- <your agent>").font(Theme.mono).textSelection(.enabled)
                        CopyButton(text: "kai run -- ", label: "Copy command")
                    }
                    .padding(8).background(Theme.ink, in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }
}

/// Programs the user answered "Is it an AI agent?" for, from
/// <kai home>/registry/answered-programs.json. Nothing when absent.
struct AnsweredProgramsSection: View {
    #if DEBUG
    static var fixture: [AnsweredProgram]?
    #endif
    @State private var list: [AnsweredProgram] = AnsweredProgramsSection.load()

    var body: some View {
        Group {
            if !list.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    CapsLabel("Programs you answered for")
                    RecordList {
                        ForEach(Array(list.enumerated()), id: \.element.id) { i, p in
                            if i > 0 { Divider() }
                            HStack(spacing: 10) {
                                Image(systemName: p.isAgent ? "checkmark.shield" : "minus.circle")
                                    .foregroundStyle(p.isAgent ? Theme.teal : Theme.muted)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(p.name).font(.system(size: 13, weight: .medium))
                                    Text(p.path).font(.system(size: 11)).foregroundStyle(Theme.muted)
                                        .lineLimit(1).truncationMode(.middle)
                                }
                                Spacer()
                                Text(p.answerWords).font(.system(size: 12)).foregroundStyle(Theme.muted)
                            }
                            .padding(.horizontal, 14).padding(.vertical, 9)
                        }
                    }
                }
            }
        }
        .onAppear { list = Self.load() }
    }

    static func load() -> [AnsweredProgram] {
        #if DEBUG
        if let f = fixture { return f }
        if ScreenshotFixture.active { return [] }
        #endif
        let path = String(cString: kai_home()) + "/registry/answered-programs.json"
        return AnsweredPrograms.parse(FileManager.default.contents(atPath: path))
    }
}

// MARK: - General

struct GeneralSettingsPage: View {
    @EnvironmentObject var model: AppModel
    @State private var diagCopied = false
    @State private var logCheck: String?
    @State private var showUninstall = false

    static let releases = "https://github.com/sameehj/kai/releases"

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(icon: "gearshape", title: "General", subtitle: "The app itself: login, notifications, updates and help.")
            Card(padding: 14) {
                VStack(spacing: 12) {
                    row("Open Kai at login", isOn: Binding(get: { model.launchAtLogin }, set: { model.launchAtLogin = $0 }))
                    Divider()
                    row("Notify me when Kai stops something", isOn: $model.notifyOnBlock)
                    if model.notificationsOff {
                        HStack {
                            Text("Notifications for Kai are off in System Settings.").font(.system(size: 12)).foregroundStyle(Theme.amber)
                            Spacer()
                            Button("Turn on") { Notifier.openSettings() }.buttonStyle(GhostButtonStyle())
                        }
                    }
                }
            }
            Card(padding: 14) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Updates").font(.system(size: 14, weight: .semibold))
                        Text(Diagnostics.buildLine()).font(.system(size: 12)).foregroundStyle(Theme.muted).textSelection(.enabled)
                    }
                    Spacer()
                    Button("See releases") { if let u = URL(string: Self.releases) { NSWorkspace.shared.open(u) } }
                        .buttonStyle(GhostButtonStyle())
                }
            }
            Card(padding: 14) {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Diagnostics").font(.system(size: 14, weight: .semibold))
                            Text("Versions, readiness and each agent's connection, as plain text. No secrets, paths or commands.")
                                .font(.system(size: 12)).foregroundStyle(Theme.muted).fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer()
                        Button(diagCopied ? "Copied" : "Copy diagnostics") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(Diagnostics.text(model), forType: .string)
                            diagCopied = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { diagCopied = false }
                        }.buttonStyle(GhostButtonStyle())
                    }
                    HStack(spacing: 8) {
                        Button("Check activity log for edits") { checkLog() }.buttonStyle(GhostButtonStyle())
                        Button("Show in Finder") { model.revealAuditLog() }.buttonStyle(GhostButtonStyle())
                        Button("Edit Policy File…") { model.openPolicyFile() }.buttonStyle(GhostButtonStyle())
                    }
                    if let c = logCheck {
                        Text(c).font(.system(size: 12)).foregroundStyle(Theme.muted).fixedSize(horizontal: false, vertical: true)
                    }
                    Text(AgentTrademarks.line).font(.system(size: 11)).foregroundStyle(Theme.muted)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Card(padding: 14) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Uninstall").font(.system(size: 14, weight: .semibold))
                        Text("Removes Kai from your agents and from this Mac.").font(.system(size: 12)).foregroundStyle(Theme.muted)
                    }
                    Spacer()
                    Button(showUninstall ? "Hide" : "Uninstall Kai…") { withAnimation { showUninstall.toggle() } }
                        .buttonStyle(GhostButtonStyle())
                }
            }
            if showUninstall { UninstallPage() }
        }
    }

    private func row(_ title: String, isOn: Binding<Bool>) -> some View {
        HStack {
            Text(title).font(.system(size: 13))
            Spacer()
            Toggle(title, isOn: isOn).toggleStyle(KaiToggleStyle()).labelsHidden()
        }
    }

    private func checkLog() {
        Task {
            let r = await KaiCLI.run(["log", "verify"])
            let out = r.out.trimmingCharacters(in: .whitespacesAndNewlines)
            if out.hasPrefix("OK:"), let n = out.split(separator: " ").dropFirst().first {
                logCheck = "No edits found in \(n) records. (A program with your permissions could still rewrite the whole log.)"
            } else {
                logCheck = "Kai found an edit: " + (out.isEmpty ? r.message : String(out.dropFirst(out.hasPrefix("FAIL: ") ? 6 : 0)))
            }
        }
    }
}
