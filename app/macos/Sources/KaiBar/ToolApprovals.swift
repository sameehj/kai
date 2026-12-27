// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 2.0.1: approving a login tool or a project's keys with Touch ID. Like every
// approval, it is signed here and only after the owner's own click: there is
// no command or file that does it. The app computes the fingerprint itself,
// before and after Touch ID, and signs only what the card showed.
import Foundation
import KaiCore
import SwiftUI

final class ToolApprovals: ObservableObject {
    static let shared = ToolApprovals()

    struct Rule: Decodable, Identifiable {
        let id: String, identity: String, agent: String, dest: String, op: Int, kind: String
        var isTool: Bool { op == Int(KAI_OP_TOOL.rawValue) }
        var isKeys: Bool { op == Int(KAI_OP_KEYS.rawValue) }
        var fingerprint: String { String(identity.dropFirst(KAI_TOOL_IDENTITY.count)) }
    }

    @Published private(set) var copies: [ToolCopy] = []
    @Published private(set) var sessions: [ToolRequest] = []
    @Published private(set) var projects: [ToolRequest] = []
    @Published private(set) var rules: [Rule] = []
    @Published private(set) var note = ""
    var isEmpty: Bool { copies.isEmpty && sessions.isEmpty && projects.isEmpty }

    private let home = ProcessInfo.processInfo.environment["HOME"] ?? NSHomeDirectory()
    private var kai: String { home + "/.kai" }
    private let work = DispatchQueue(label: "kai.tools", qos: .utility)
    private let network = DispatchQueue(label: "kai.publickeys", qos: .utility)
    private var timer: Timer?
    // work queue only
    private var later = Set<String>()                     // "Not now", until the copy changes again
    private var checked: [String: (mark: String, result: PublicKeyCheck.Result?)] = [:]
    private var told = Set<String>()

    private init() {
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.refresh() }
        refresh()
    }

    private func files(_ dir: String) -> [(String, Data)] {
        ((try? FileManager.default.contentsOfDirectory(atPath: kai + "/" + dir)) ?? []).filter { $0.hasSuffix(".json") }
            .compactMap { n in FileManager.default.contents(atPath: kai + "/" + dir + "/" + n).map { (kai + "/" + dir + "/" + n, $0) } }
    }

    private static func fingerprint(_ exe: String) -> String? {
        guard let real = realpath(exe, nil) else { return nil }
        defer { free(real) }
        var out = [CChar](repeating: 0, count: 65)
        return kai_tool_fingerprint(real, 0, 0, 0, &out, nil) == 1 ? String(cString: out) : nil
    }

    func refresh() {
        #if DEBUG
        if ScreenshotFixture.active { return }
        #endif
        work.async { [self] in
            let now = Int(Date().timeIntervalSince1970)
            let rs = files("rules").compactMap { try? JSONDecoder().decode(Rule.self, from: $0.1) }
                .filter { ($0.isTool || $0.isKeys) && $0.kind == "allow" }.sorted { $0.dest < $1.dest }
            var reqs: [ToolRequest] = []
            for (path, d) in files("pending-tools") {
                guard let r = try? JSONDecoder().decode(ToolRequest.self, from: d), now - r.ts <= 600 else {
                    try? FileManager.default.removeItem(atPath: path); continue
                }
                reqs.append(r)
            }
            // An approved tool whose file changed (an update): the hashes are
            // remembered by file version, so this reads only what changed.
            let approved = Set(rs.filter(\.isTool).map { $0.agent + "|" + $0.fingerprint })
            var changed: [ToolCopy] = []
            for r in rs where r.isTool {
                guard let fp = Self.fingerprint(r.dest), !approved.contains(r.agent + "|" + fp),
                      !changed.contains(where: { $0.name == r.agent && $0.command == r.dest }) else { continue }
                let c = ToolCopy(name: r.agent, command: r.dest, exe: r.dest, fingerprint: fp, changed: true)
                if !later.contains(c.id + fp) { changed.append(c) }
            }
            let list = ToolList.copies(requests: reqs, changed: changed, approved: approved)
            let ses = reqs.filter { $0.kind == "tool-session" }.sorted { $0.ts < $1.ts }
            checkActiveProjects()
            let keys = reqs.filter { $0.kind == "project-keys" }.filter { r in
                guard let p = r.project, !rs.contains(where: { $0.isKeys && $0.dest == p }) else { drop(r); return false }
                guard let res = startCheck(p) else { return false }      // still asking the host: no card yet
                if case .publicIDs(let ids) = res, let b = r.blob, ids.contains(b) { drop(r); return false }
                return true
            }
            let waiting = list.map { $0.id + $0.fingerprint } + (ses + keys).map(\.id)
            let fresh = waiting.filter { !told.contains($0) }
            told.formUnion(waiting)
            DispatchQueue.main.async {
                if self.copies != list { self.copies = list }
                if self.sessions != ses { self.sessions = ses }
                if self.projects != keys { self.projects = keys }
                if self.rules.map(\.id) != rs.map(\.id) { self.rules = rs }
                if !fresh.isEmpty {
                    KaiSounds.approvalNeeded()
                    let t = !list.isEmpty ? ToolText.copiesTitle(list) : (ses.first.map(ToolText.sessionTitle) ?? keys.first.map(ToolText.keysTitle) ?? "")
                    Notifier.say(t, "Open Kai to choose.")
                }
            }
        }
    }

    private func drop(_ r: ToolRequest) { try? FileManager.default.removeItem(atPath: kai + "/pending-tools/" + r.id + ".json") }

    // MARK: keys anyone can download

    /// Ask before the first read: the projects of the sessions running now.
    private func checkActiveProjects() {
        var seen = Set<String>()
        for (_, d) in files("sessions") {
            guard let o = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any], let p = o["project"] as? String,
                  !p.isEmpty, seen.insert(p).inserted else { continue }
            var root = [CChar](repeating: 0, count: 1024)
            if kai_project_root(home, p + "/x", &root, root.count) == 1 { _ = startCheck(String(cString: root)) }
        }
    }

    /// The answer for the project as it is now, or nil while the host is asked.
    private func startCheck(_ root: String) -> PublicKeyCheck.Result? {
        func m(_ f: String) -> String {
            var st = stat()
            return lstat(root + "/.git" + f, &st) == 0 ? "\(st.st_mtimespec.tv_sec).\(st.st_mtimespec.tv_nsec)" : "-"
        }
        let mark = m("/HEAD") + m("/logs/HEAD") + m("")
        if let c = checked[root], c.mark == mark || c.result == nil { return c.result }
        checked[root] = (mark, nil)
        network.async { [self] in
            let res = PublicKeyCheck.check(project: root)
            if case .publicIDs(let ids) = res { savePublic(root, ids) }
            work.async { self.checked[root] = (mark, res) }
        }
        return nil
    }

    private func savePublic(_ root: String, _ ids: [String]) {
        guard let key = KaiApprovalKey.ensure() else { return }
        let text: String? = key.withUnsafeBytes { raw in
            guard let b = raw.bindMemory(to: UInt8.self).baseAddress,
                  let c = kai_public_keys_build(ids.map { $0 + "\n" }.joined(), b, key.count) else { return nil }
            defer { free(c) }
            return String(cString: c)
        }
        var id = [CChar](repeating: 0, count: 41)
        kai_git_blob_id(root, root.utf8.count, &id)
        if let text { write("public-keys", String(cString: id) + ".keys", text) }
    }

    @discardableResult
    private func write(_ dir: String, _ name: String, _ text: String) -> Bool {
        let d = kai + "/" + dir
        try? FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // a new file each time, so the Files check sees the folder change
        let tmp = d + "/." + name + ".new"
        guard FileManager.default.createFile(atPath: tmp, contents: Data(text.utf8), attributes: [.posixPermissions: 0o600]) else { return false }
        return rename(tmp, d + "/" + name) == 0
    }

    // MARK: the owner's choices

    private func signRule(identity: String, name: String, dest: String, op: Int32) -> Bool {
        guard let key = KaiApprovalKey.ensure() else { return false }
        let rid = UUID().uuidString
        let json: String? = key.withUnsafeBytes { raw in
            guard let b = raw.bindMemory(to: UInt8.self).baseAddress,
                  let c = kai_rule_build_json_until(rid, Int32(KAI_RULE_ALLOW), identity, name, dest, op,
                                                    Int64(Date().timeIntervalSince1970), 0, 1, b, key.count) else { return nil }
            defer { free(c) }
            return String(cString: c)
        }
        guard let json, write("rules", rid + ".json", json) else { return false }
        kai_grant_audit("approved", rid, name, dest, op, "sign", "approved by the owner with Touch ID or password")
        return true
    }

    /// One Touch ID for the whole list. Each copy must still be what the card showed.
    func allowCopies(_ list: [ToolCopy]) {
        Task {
            func same(_ c: ToolCopy) async -> Bool {
                await withCheckedContinuation { k in work.async { k.resume(returning: Self.fingerprint(c.exe) == c.fingerprint) } }
            }
            guard await OwnerAuth.shared.confirm(ToolText.copiesReason(list), everyTime: true) else { return }
            var moved: [String] = []
            for c in list {
                guard await same(c), signRule(identity: KAI_TOOL_IDENTITY + c.fingerprint, name: c.name, dest: c.command,
                                              op: Int32(KAI_OP_TOOL.rawValue)) else { moved.append(c.name); continue }
                for r in rules where r.isTool && r.agent == c.name && r.dest == c.command && r.fingerprint != c.fingerprint {
                    remove(r, why: "replaced by the updated copy")
                }
            }
            work.async { for r in self.pending(where: { q in list.contains { $0.name == q.tool && $0.fingerprint == q.fingerprint } }) { self.drop(r) } }
            let left = moved
            await MainActor.run {
                self.note = left.isEmpty ? "" : "\(ToolText.list(left)) changed while you were deciding, so it wasn't allowed."
                if left.count < list.count { KaiSounds.permissionGranted() }
            }
            refresh()
        }
    }

    private func pending(where f: (ToolRequest) -> Bool) -> [ToolRequest] {
        files("pending-tools").compactMap { try? JSONDecoder().decode(ToolRequest.self, from: $0.1) }.filter(f)
    }

    func allowSession(_ r: ToolRequest) {
        guard let tool = r.tool, let sid = r.session, !sid.isEmpty else { return }
        Task {
            guard await OwnerAuth.shared.confirm("let \(ToolText.agent(r.agent)) use \(tool) in this session", everyTime: true),
                  let key = KaiApprovalKey.ensure() else { return }
            let id = UUID().uuidString, now = Int64(Date().timeIntervalSince1970), res = KAI_TOOL_RESOURCE + tool
            let op = Int32(KAI_OP_TOOL.rawValue)
            let json: String? = key.withUnsafeBytes { raw in
                guard let b = raw.bindMemory(to: UInt8.self).baseAddress,
                      let c = kai_grant_build_json3(id, now, now + 604_800, 0, 0, r.agent, 1, res, op, 0, "console-user", sid, "",
                                                    0, 1, 1, b, key.count) else { return nil }
                defer { free(c) }
                return String(cString: c)
            }
            if let json, write("grants", id + ".json", json) {
                kai_grant_audit("approved", id, r.agent, res, op, "sign", "allowed for this session with Touch ID or password")
                await MainActor.run { KaiSounds.permissionGranted() }
            }
            work.async { self.drop(r) }
            refresh()
        }
    }

    func allowKeys(_ r: ToolRequest) {
        guard let p = r.project, !p.isEmpty else { return }
        Task {
            let name = (p as NSString).lastPathComponent
            guard await OwnerAuth.shared.confirm("let AI agents read the private keys in \(name)", everyTime: true) else { return }
            _ = signRule(identity: KAI_KEYS_IDENTITY, name: r.agent, dest: p, op: Int32(KAI_OP_KEYS.rawValue))
            work.async { self.drop(r) }
            await MainActor.run { KaiSounds.permissionGranted() }
            refresh()
        }
    }

    func notNow(_ list: [ToolCopy]) {
        work.async {
            for c in list { self.later.insert(c.id + c.fingerprint) }
            for r in self.pending(where: { q in list.contains { $0.name == q.tool && $0.fingerprint == q.fingerprint } }) { self.drop(r) }
        }
        refresh()
    }
    func notNow(_ r: ToolRequest) {
        kai_grant_audit("denied", r.id, r.agent, r.tool ?? r.project ?? "", Int32((r.kind == "project-keys" ? KAI_OP_KEYS : KAI_OP_TOOL).rawValue),
                        "deny", "kept blocked by the owner")
        work.async { self.drop(r) }
        refresh()
    }
    func remove(_ r: Rule, why: String = "removed by the owner") {
        kai_grant_audit("revoked", r.id, r.agent, r.dest, Int32(r.op), "revoke", why)
        try? FileManager.default.removeItem(atPath: kai + "/rules/" + r.id + ".json")
        refresh()
    }
}

/// The waiting questions, in the menu and in the main window.
struct ToolCards: View {
    @ObservedObject private var tools = ToolApprovals.shared

    private func box<V: View>(@ViewBuilder _ v: () -> V) -> some View {
        VStack(alignment: .leading, spacing: 8, content: v).padding(10).frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 8).fill(Color.secondary.opacity(0.08)))
    }
    private func words(_ title: String, _ body: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.system(size: 13, weight: .semibold)).fixedSize(horizontal: false, vertical: true)
            Text(body).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }

    var body: some View {
        if !tools.copies.isEmpty {
            box {
                words(ToolText.copiesTitle(tools.copies), ToolText.copiesBody(tools.copies))
                ForEach(tools.copies) { c in
                    VStack(alignment: .leading, spacing: 1) {
                        Text(c.name + (c.changed ? " · updated" : " · new")).font(.system(size: 12, weight: .medium))
                        Text(c.command).font(.system(size: 11, design: .monospaced)).foregroundStyle(Theme.muted)
                            .lineLimit(2).textSelection(.enabled)
                    }
                }
                CardActions(actions: [CardAction(title: "Not now") { tools.notNow(tools.copies) },
                                      CardAction(title: tools.copies.count == 1 ? "Allow with Touch ID" : "Allow all with Touch ID") {
                                          tools.allowCopies(tools.copies)
                                      }])
            }
        }
        if !tools.note.isEmpty { Text(tools.note).font(.system(size: 12)).foregroundStyle(Theme.amber) }
        ForEach(tools.sessions) { r in
            box {
                words(ToolText.sessionTitle(r), ToolText.sessionBody(r))
                if let s = r.script, !s.isEmpty {
                    Text(s).font(.system(size: 11, design: .monospaced)).foregroundStyle(Theme.muted).lineLimit(2).textSelection(.enabled)
                }
                CardActions(actions: [CardAction(title: "Keep blocked", primary: true) { tools.notNow(r) },
                                      CardAction(title: "Allow with Touch ID") { tools.allowSession(r) }])
            }
        }
        ForEach(tools.projects) { r in
            box {
                words(ToolText.keysTitle(r), ToolText.keysBody(r))
                Text(r.project ?? "").font(.system(size: 11, design: .monospaced)).foregroundStyle(Theme.muted).lineLimit(2).textSelection(.enabled)
                CardActions(actions: [CardAction(title: "Keep blocked", primary: true) { tools.notNow(r) },
                                      CardAction(title: "Allow with Touch ID") { tools.allowKeys(r) }])
            }
        }
    }
}

/// Settings → Permissions: what was approved, each with Remove.
struct ToolRulesSection: View {
    @ObservedObject private var tools = ToolApprovals.shared
    var body: some View {
        if !tools.rules.isEmpty {
            CapsLabel("Tools and project keys").padding(.top, 4)
            ForEach(tools.rules) { r in
                Card(padding: 12) {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(r.isTool ? "AI agents may use \(r.agent) with your saved login"
                                          : "AI agents may read the private keys in \((r.dest as NSString).lastPathComponent)")
                                .font(.system(size: 13)).fixedSize(horizontal: false, vertical: true)
                            Text(r.dest).font(.system(size: 11, design: .monospaced)).foregroundStyle(Theme.muted)
                                .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                        }
                        Spacer()
                        Button("Remove") { tools.remove(r) }.buttonStyle(GhostButtonStyle())
                    }
                }
            }
        }
    }
}
