// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 2.0 Storage Wall (preview), on existing screens only:
//   - Settings → Files: the readiness rows (StorageReadiness) with a link to
//     the System Settings page that fixes each one, and the protected groups
//     (StorageGroups) with a toggle each; locked groups are always on.
//   - Now: "Turn on Storage protection (preview)" while it is off.
// Every state shown comes from a measurement or from `kai storage group list`;
// what wasn't measured says "unknown".
import AppKit
import SwiftUI
import KaiCore

/// One place that turns Storage protection on, so the Now offer and the
/// Settings toggle run the same thing: activate the storage extension, and
/// set the policy's `storage` switch to block when it is off.
@MainActor
enum StorageProtection {
    static func turnOn(model: AppModel, storage: StorageWall) {
        if !storage.isOn { storage.turnOn() }
        let mode = model.policy?.switches["storage"] ?? "off"
        if mode == "off" { model.setSwitch("storage", "block") }
    }

    /// Off by the policy (the default). nil while the policy hasn't been read.
    static func isOff(_ model: AppModel) -> Bool? {
        guard let p = model.policy else { return nil }
        return (p.switches["storage"] ?? "off") == "off"
    }

    /// The readiness rows, measured now.
    static func measure(_ model: AppModel) -> StorageReadiness.Measured {
        let hb = FileManager.default.contents(atPath: "/tmp/kai-storage-health.json")
        var agents: [(installed: Bool, working: Bool?)] = []
        if let s = model.status {
            agents = [s.claude, s.cursor].map { ($0.installed, $0.working) }
            if let c = s.codex { agents.append((c.installed, c.working)) }
        }
        return StorageReadiness.measure(storageHealth: hb, networkLevel: Int(kai_wall_observed_level("network")),
                                        hooksOK: StorageReadiness.hooksOK(agents),
                                        bundledBuild: Int(kai_bundled_extension_build(Bundle.main.bundlePath, KAI_FILES_EXTENSION_ID)))
    }

    static func open(_ link: String) {
        if let u = URL(string: link) { NSWorkspace.shared.open(u) }
    }
}

// MARK: - Readiness rows

struct StorageReadinessCard: View {
    @EnvironmentObject var model: AppModel
    @State private var measured = StorageReadiness.Measured()

    var body: some View {
        let r = StorageReadiness.evaluate(measured)
        Card(padding: 14, stroke: StorageReadiness.isProtectedHeader(r.header) ? Theme.border : Theme.amber.opacity(0.5)) {
            VStack(alignment: .leading, spacing: 10) {
                Text(r.header).font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(StorageReadiness.isProtectedHeader(r.header) ? Theme.text : Theme.amber)
                    .fixedSize(horizontal: false, vertical: true)
                ForEach(Array(r.rows.enumerated()), id: \.offset) { i, row in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Image(systemName: icon(row.check)).foregroundStyle(color(row.check))
                            .accessibilityLabel(row.check.rawValue)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(i + 1). \(row.title)").font(.system(size: 12.5, weight: .medium))
                            Text(row.check == .verified ? "Verified" : row.check == .unknown ? "Unknown: " + row.detail : row.detail)
                                .font(.system(size: 11.5)).foregroundStyle(Theme.muted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer()
                        if let link = row.link {
                            Button("Open settings") { StorageProtection.open(link) }
                                .buttonStyle(LimeButtonStyle(subtle: true))
                        }
                    }
                }
            }
        }
        .onAppear { measured = StorageProtection.measure(model) }
        .onReceive(Timer.publish(every: 5, on: .main, in: .common).autoconnect()) { _ in
            measured = StorageProtection.measure(model)
        }
    }

    private func icon(_ c: StorageReadiness.Check) -> String {
        switch c {
        case .verified: return "checkmark.circle.fill"
        case .notVerified: return "xmark.circle"
        case .unknown: return "questionmark.circle"
        }
    }

    private func color(_ c: StorageReadiness.Check) -> Color {
        switch c {
        case .verified: return Theme.teal
        case .notVerified: return Theme.amber
        case .unknown: return Theme.muted
        }
    }
}

// MARK: - Protected groups

@MainActor
final class StorageGroupsModel: ObservableObject {
    static let shared = StorageGroupsModel()
    @Published private(set) var groups: [StorageGroups.Group] = StorageGroups.unknownList
    /// false: `kai storage group list` is missing or failed; the list is
    /// read-only and every state is unknown.
    @Published private(set) var listed = false
    @Published private(set) var busy = false
    @Published var error: String?

    func refresh() async {
        let r = await KaiCLI.run(StorageGroups.listArgs)
        if r.ok, let g = StorageGroups.parseList(r.out) {
            groups = g; listed = true
        } else {
            groups = StorageGroups.unknownList; listed = false
        }
    }

    func set(_ key: String, on: Bool) async {
        guard listed, !StorageGroups.isLocked(key) else { return }
        // Switching a group off loosens protection: the owner confirms.
        if !on, !(await OwnerAuth.shared.confirm("stop protecting \(StorageGroups.label(key) ?? key)")) { return }
        busy = true
        defer { busy = false }
        // The app is the policy's one writer: run libkai's dispatcher in-process
        // (the kai command refuses changes: "Change this in Kai"). Switching off
        // loosens, so the engine holds it as a pending change; the owner just
        // confirmed above, so apply what it held.
        let before = Set(PendingPolicyStore.load().map(\.id))
        let args = Array(StorageGroups.toggleArgs(key, on: on).dropFirst())   // drop "storage"
        var cargs: [UnsafeMutablePointer<CChar>?] = args.map { strdup($0) }
        let rc = cargs.withUnsafeMutableBufferPointer { kai_storage_dispatch(Int32(args.count), $0.baseAddress, 0) }
        cargs.forEach { free($0) }
        var failed = rc != 0
        for c in PendingPolicyStore.load() where !before.contains(c.id) {
            if !PendingPolicyStore.apply(c) { failed = true }
        }
        error = failed ? "Kai couldn't change \(StorageGroups.label(key) ?? key) (code \(rc))." : nil
        await refresh()
    }
}

struct StorageGroupsCard: View {
    @ObservedObject private var groups = StorageGroupsModel.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Protected groups").font(.system(size: 13)).foregroundStyle(Theme.muted)
            if !groups.listed {
                Text("Kai couldn't read which groups are on (kai storage group list), so each state below is unknown.")
                    .font(.system(size: 12)).foregroundStyle(Theme.amber).fixedSize(horizontal: false, vertical: true)
            }
            if let e = groups.error {
                Text("That change didn't apply: \(e)").font(.system(size: 12)).foregroundStyle(Theme.amber)
            }
            Card(padding: 12) {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(groups.groups.enumerated()), id: \.element.id) { i, g in
                        if i > 0 { Divider().padding(.vertical, 6) }
                        row(g)
                    }
                }
            }
        }
        .task { await groups.refresh() }
    }

    @ViewBuilder private func row(_ g: StorageGroups.Group) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(g.label).font(.system(size: 13))
                if g.locked {
                    Text(StorageGroups.lockedNote).font(.system(size: 11.5)).foregroundStyle(Theme.muted)
                }
            }
            Spacer()
            if g.locked {
                Text(groups.listed && g.state == .on ? "Always on" : "Always on · state unknown")
                    .font(.system(size: 12)).foregroundStyle(Theme.muted)
            } else if !groups.listed || g.state == .unknown {
                Text("Unknown").font(.system(size: 12)).foregroundStyle(Theme.muted)
            } else {
                Toggle(g.label, isOn: Binding(get: { g.state == .on },
                                              set: { on in Task { await groups.set(g.key, on: on) } }))
                    .toggleStyle(KaiToggleStyle()).labelsHidden()
                    .disabled(groups.busy)
            }
        }
    }
}

// MARK: - Now: the one-button offer

struct StorageTurnOnBar: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var storage: StorageWall

    var body: some View {
        if StorageWall.included, StorageProtection.isOff(model) == true {
            HStack(spacing: 10) {
                Image(systemName: "folder.badge.questionmark").foregroundStyle(Theme.muted)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Storage protection is off.").font(.system(size: 12.5))
                    Text("When it's on, Kai stops agents opening your keys, logins and agents' configuration, even from a script they wrote.")
                        .font(.system(size: 11.5)).foregroundStyle(Theme.muted).fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button("Turn on Storage protection (preview)") { StorageProtection.turnOn(model: model, storage: storage) }
                    .buttonStyle(LimeButtonStyle(subtle: true))
                    .disabled(model.busy || storage.state == .activating)
            }
            .padding(.horizontal, 14).padding(.vertical, 8)
            .background(Theme.surface, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).stroke(Theme.border))
        }
    }
}
