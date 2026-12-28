// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 2.0.1: approving a login tool or a project's test keys with Touch ID. Like
// every approval, it is signed here and only after the owner's own click: there
// is no command or file that does it. The app computes every fingerprint itself,
// before and after Touch ID, and signs only what the card showed.
import Foundation
import KaiCore
import SwiftUI

final class ToolApprovals: ObservableObject {
    static let shared = ToolApprovals()

    struct Rule: Decodable, Identifiable, Equatable {
        let id: String, identity: String, agent: String, dest: String, op: Int, kind: String
        var expires_utc: String? = nil
        var migrated: Int? = nil
        var isTool: Bool { op == Int(KAI_OP_TOOL.rawValue) }
        var isDaily: Bool { identity.hasPrefix(KAI_TOOL_DAY_IDENTITY) }
        var fingerprint: String { String(identity.dropFirst(isDaily ? KAI_TOOL_DAY_IDENTITY.count : KAI_TOOL_IDENTITY.count)) }
        var expires: Int { Int(expires_utc ?? "") ?? 0 }
        /// Works only until the owner answers the first list.
        var isGrace: Bool { migrated == 1 }
    }
    /// The test keys the owner allowed in one project.
    struct Project: Identifiable, Equatable { let root: String; let ids: Set<String>; let file: String; var id: String { root } }

    /// What the owner was shown and chose, in Kai's own folder.
    private struct State: Codable {
        var listed = 0                       // when the first list was made; 0 = not yet
        var first: [ToolCopy] = []           // of it, not answered yet
        var blocked: [ToolCopy] = []         // "Keep blocked"
        var keptKeys: [String: [String]] = [:]   // project -> "Keep protected", by content
    }

    @Published private(set) var first: [ToolCopy] = []        // the one list after the update
    @Published private(set) var firstDays = 7
    @Published private(set) var copies: [ToolCopy] = []
    @Published private(set) var asker = ""
    @Published private(set) var agentMade: [ToolRequest] = []
    @Published private(set) var sessions: [ToolRequest] = []
    @Published private(set) var projects: [ProjectKeys] = []
    @Published private(set) var rules: [Rule] = []
    @Published private(set) var blocked: [ToolCopy] = []
    @Published private(set) var allowedProjects: [Project] = []
    @Published private(set) var keptProjects: [String] = []
    @Published private(set) var note = ""
    var isEmpty: Bool { first.isEmpty && copies.isEmpty && agentMade.isEmpty && sessions.isEmpty && projects.isEmpty }

    /// Settings: may Kai ask a project's own host whether its commit is public?
    static let hostKey = "checkProjectHost"
    static var asksHost: Bool { UserDefaults.standard.object(forKey: hostKey) as? Bool ?? true }

    static let graceDays = 7
    private let home = ProcessInfo.processInfo.environment["HOME"] ?? NSHomeDirectory()
    private var kai: String { home + "/.kai" }
    private let work = DispatchQueue(label: "kai.tools", qos: .utility)
    private let network = DispatchQueue(label: "kai.publickeys", qos: .utility)
    private var timer: Timer?
    // work queue only
    private var checked: [String: (mark: String, keys: [String]?, result: PublicKeyCheck.Result?)] = [:]
    private var keyLists: [String: ProjectKeys] = [:]     // by request
    private var told = Set<String>()
    private var busy = false

    private init() {
        ToolText.title = { String(cString: kai_tool_title($0)) }
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.refresh() }
        refresh()
    }

    private func files(_ dir: String) -> [(String, Data)] {
        ((try? FileManager.default.contentsOfDirectory(atPath: kai + "/" + dir)) ?? []).filter { $0.hasSuffix(".json") }
            .compactMap { n in FileManager.default.contents(atPath: kai + "/" + dir + "/" + n).map { (kai + "/" + dir + "/" + n, $0) } }
    }

    // MARK: fingerprints

    private static func copyFingerprint(_ exe: String) -> String? {
        guard let real = realpath(exe, nil) else { return nil }
        defer { free(real) }
        var out = [CChar](repeating: 0, count: 65)
        return kai_tool_fingerprint(real, 0, 0, 0, &out, nil) == 1 ? String(cString: out) : nil
    }
    private static func dayID(_ name: String, _ exe: String, _ script: String) -> String? {
        var out = [CChar](repeating: 0, count: 65)
        return kai_tool_day_id(name, exe, script, &out) == 1 ? String(cString: out) : nil
    }
    /// The tool as it is now.
    private static func fingerprint(_ c: ToolCopy) -> String? {
        c.daily ? dayID(c.name, c.exe, c.script) : copyFingerprint(c.exe)
    }
    static func changedDate(_ c: ToolCopy) -> Date? {
        var st = stat()
        return stat(c.file, &st) == 0 ? Date(timeIntervalSince1970: TimeInterval(st.st_ctimespec.tv_sec)) : nil
    }

    // MARK: what the owner chose before

    private var stateFile: String { "tools-listed.json" }
    /// nil = the file is there but unreadable: then nothing is listed again.
    private func loadState() -> State? {
        guard let d = FileManager.default.contents(atPath: kai + "/" + stateFile) else {
            return FileManager.default.fileExists(atPath: kai + "/" + stateFile) ? nil : State()
        }
        return try? JSONDecoder().decode(State.self, from: d)
    }
    private func change(_ f: (inout State) -> Void) {
        guard var s = loadState() else { return }
        f(&s)
        if let d = try? JSONEncoder().encode(s) { write("", stateFile, String(decoding: d, as: UTF8.self)) }
    }
    private func dayTools() -> [ToolCopy] {
        FileManager.default.contents(atPath: kai + "/day-tools.json").flatMap { try? JSONDecoder().decode([ToolCopy].self, from: $0) } ?? []
    }

    private var paused: Bool {
        guard let t = try? String(contentsOfFile: kai + "/registry/pause-storage", encoding: .utf8),
              let v = Double(t.trimmingCharacters(in: .whitespacesAndNewlines)) else { return false }
        return v > Date().timeIntervalSince1970
    }

    func refresh() {
        #if DEBUG
        if ScreenshotFixture.active { return }
        #endif
        work.async { [self] in
            guard !busy else { return }
            busy = true
            defer { busy = false }
            update()
        }
    }

    /// Everything the cards and Settings show, worked out off the main thread.
    private struct Shown {
        var first: [ToolCopy] = [], days = 7, copies: [ToolCopy] = [], asker = ""
        var agentMade: [ToolRequest] = [], sessions: [ToolRequest] = [], projects: [ProjectKeys] = []
        var rules: [Rule] = [], blocked: [ToolCopy] = [], allowed: [Project] = [], kept: [String] = []

        var ids: [String] {
            var out: [String] = first.isEmpty ? [] : ["first"]
            out += copies.map { $0.id + $0.fingerprint }
            out += sessions.map(\.id)
            out += agentMade.map(\.id)
            out += projects.map { "keys" + $0.root + String($0.keys.count) }
            return out
        }
        var headline: String {
            if !copies.isEmpty { return ToolText.toolsTitle(copies, agent: asker, first: false) }
            if let s = sessions.first { return ToolText.sessionTitle(s) }
            if let p = projects.first { return ToolText.keysTitle(p) }
            if let a = agentMade.first { return ToolText.agentMadeTitle(a) }
            return ToolText.toolsTitle(first, agent: nil, first: true)
        }
    }

    private func liveRules(_ now: Int) -> [Rule] {
        let all = files("rules").compactMap { try? JSONDecoder().decode(Rule.self, from: $0.1) }
        let live = all.filter { r in r.isTool && r.kind == "allow" && (r.expires == 0 || r.expires > now) }
        return live.sorted { a, b in a.agent == b.agent ? a.dest < b.dest : a.agent < b.agent }
    }

    private func requests(_ now: Int, off: Bool) -> [ToolRequest] {
        var out: [ToolRequest] = []
        for (path, d) in files("pending-tools") {
            // paused means paused: a question from before it doesn't wait
            guard !off, let r = try? JSONDecoder().decode(ToolRequest.self, from: d), now - r.ts <= 600 else {
                try? FileManager.default.removeItem(atPath: path); continue
            }
            out.append(r)
        }
        return out
    }

    /// The newest request of each kind of thing.
    private func newest(_ rs: [ToolRequest], by key: (ToolRequest) -> String) -> [ToolRequest] {
        var by: [String: ToolRequest] = [:]
        for r in rs where (by[key(r)]?.ts ?? -1) < r.ts { by[key(r)] = r }
        return by.values.sorted { $0.id < $1.id }
    }

    private func renewed(_ c: ToolCopy, _ fp: String, changed: Bool) -> ToolCopy {
        ToolCopy(name: c.name, command: c.command, exe: c.exe, fingerprint: fp, changed: changed, daily: c.daily, script: c.script)
    }

    /// Approved tools whose file changed (an update): the hashes are
    /// remembered by file version, so this reads only what changed.
    private func updated(_ rs: [Rule], approved: Set<String>) -> [ToolCopy] {
        var out: [ToolCopy] = []
        for r in rs where !r.isDaily && !r.isGrace {
            guard let fp = Self.copyFingerprint(r.dest), !approved.contains(r.agent + "|" + fp),
                  !out.contains(where: { $0.name == r.agent && $0.command == r.dest }) else { continue }
            out.append(ToolCopy(name: r.agent, command: r.dest, exe: r.dest, fingerprint: fp, changed: true))
        }
        return out
    }

    private func update() {
        let now = Int(Date().timeIntervalSince1970), off = paused
        listOnce(now)
        let state = loadState() ?? State()
        var v = Shown()
        v.rules = liveRules(now)
        v.blocked = state.blocked
        v.allowed = loadProjects()
        v.kept = state.keptKeys.keys.sorted()
        let reqs = requests(now, off: off)
        if !off {
            // the first list, as its tools are now
            let left = state.listed + Self.graceDays * 86_400 - now
            v.days = max(1, (left + 86_399) / 86_400)
            if left > 0 {
                v.first = state.first.compactMap { c in
                    guard let fp = Self.fingerprint(c) else { return nil }
                    return fp == c.fingerprint ? c : renewed(c, fp, changed: true)
                }
            }
            func mark(_ c: ToolCopy) -> String { c.name + "|" + c.fingerprint }
            let approved = Set(v.rules.map { $0.agent + "|" + $0.fingerprint })
            let settled = approved.union(state.blocked.map(mark)).union(v.first.map(mark))
            let day = dayTools().compactMap { c in Self.fingerprint(c).map { renewed(c, $0, changed: false) } }
            v.copies = ToolList.tools(requests: reqs, changed: updated(v.rules, approved: approved), daily: day, settled: settled)
            let names = Set(v.copies.map(\.name))
            v.asker = reqs.filter { names.contains($0.tool ?? "") }.max { $0.ts < $1.ts }?.agent ?? ""
            v.agentMade = newest(reqs.filter { $0.agent_made == true }) { $0.tool ?? "" }
            v.sessions = newest(reqs.filter { $0.kind == "tool-session" && $0.agent_made != true }) { ($0.tool ?? "") + "|" + ($0.session ?? "") }
            checkActiveProjects()
            for r in reqs where r.kind == "project-keys" && !v.projects.contains(where: { $0.root == r.project }) {
                if let k = ask(r, allowed: v.allowed, kept: state.keptKeys) { v.projects.append(k) }
            }
        }
        keyLists = keyLists.filter { k, _ in reqs.contains { $0.id == k } }
        let waiting = v.ids
        let fresh = waiting.contains { !told.contains($0) }
        told.formUnion(waiting)
        let shown = v
        DispatchQueue.main.async { self.show(shown, fresh: fresh) }
    }

    private func set<T: Equatable>(_ k: ReferenceWritableKeyPath<ToolApprovals, T>, _ v: T) { if self[keyPath: k] != v { self[keyPath: k] = v } }
    private func show(_ v: Shown, fresh: Bool) {
        set(\.first, v.first); set(\.firstDays, v.days); set(\.copies, v.copies); set(\.asker, v.asker)
        set(\.agentMade, v.agentMade); set(\.sessions, v.sessions); set(\.projects, v.projects)
        set(\.rules, v.rules); set(\.blocked, v.blocked); set(\.allowedProjects, v.allowed); set(\.keptProjects, v.kept)
        guard fresh else { return }
        KaiSounds.approvalNeeded()
        Notifier.say(v.headline, "Open Kai to choose.")
    }

    private func drop(_ r: ToolRequest) { try? FileManager.default.removeItem(atPath: kai + "/pending-tools/" + r.id + ".json") }
    private func pending(where f: (ToolRequest) -> Bool) -> [ToolRequest] {
        files("pending-tools").compactMap { try? JSONDecoder().decode(ToolRequest.self, from: $0.1) }.filter(f)
    }

    // MARK: the one list after the update

    /// The login tools on this Mac that Kai can't verify, found once. They keep
    /// working until the owner answers, for a week at most: a rule that ends.
    private func listOnce(_ now: Int) {
        guard let s = loadState(), s.listed == 0, KaiApprovalKey.ensure() != nil else { return }
        let found = ToolScan(home: home).tools()
        for c in found { _ = signRule(c, graceUntil: Int64(now + Self.graceDays * 86_400), created: Int64(now)) }
        change { $0.listed = now; $0.first = found }
    }

    // MARK: keys anyone can download

    /// Ask before the first read: the projects of the sessions running now.
    private func checkActiveProjects() {
        guard Self.asksHost else { return }
        var seen = Set<String>()
        for (_, d) in files("sessions") {
            guard let o = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any], let p = o["project"] as? String,
                  !p.isEmpty, seen.insert(p).inserted else { continue }
            var root = [CChar](repeating: 0, count: 1024)
            if kai_project_root(home, p + "/x", &root, root.count) == 1 { _ = startCheck(String(cString: root)) }
        }
    }

    /// The answer for the project as it is now, or nil while the host is asked.
    /// The host is asked again only when the committed key files changed.
    private func startCheck(_ root: String) -> PublicKeyCheck.Result? {
        guard Self.asksHost else { return .notPublic }
        func m(_ f: String) -> String {
            var st = stat()
            return lstat(root + "/.git" + f, &st) == 0 ? "\(st.st_mtimespec.tv_sec).\(st.st_mtimespec.tv_nsec)" : "-"
        }
        let mark = m("/HEAD") + m("/logs/HEAD") + m("")
        let old = checked[root]
        if let c = old, c.mark == mark || c.result == nil { return c.result }
        checked[root] = (mark, old?.keys, nil)
        let known = publicIDs()
        network.async { [self] in
            let keys = PublicKeyCheck.committedKeys(project: root)
            let res: PublicKeyCheck.Result
            if let keys, !keys.isEmpty, known.isSuperset(of: keys) { res = .publicIDs(keys) }
            else if let keys, let old, old.keys == keys, let r = old.result { res = r }
            else {
                res = PublicKeyCheck.check(project: root)
                if case .publicIDs(let ids) = res { savePublic(root, ids) }
            }
            work.async { self.checked[root] = (mark, keys, res) }
        }
        return nil
    }

    private func publicIDs() -> Set<String> {
        guard let key = KaiApprovalKey.ensure() else { return [] }
        var k = kai_public_keys()
        key.withUnsafeBytes { raw in _ = kai_public_keys_load(kai + "/public-keys", raw.bindMemory(to: UInt8.self).baseAddress, key.count, &k) }
        defer { kai_public_keys_free(&k) }
        return Self.ids(k)
    }
    private static func ids(_ k: kai_public_keys) -> Set<String> {
        guard let p = k.id else { return [] }
        return Set((0..<Int(k.n)).map { i in withUnsafeBytes(of: p[i]) { String(decoding: $0.prefix(40), as: UTF8.self) } })
    }

    private static func blobName(_ root: String) -> String {
        var id = [CChar](repeating: 0, count: 41)
        kai_git_blob_id(root, root.utf8.count, &id)
        return String(cString: id) + ".keys"
    }

    private func savePublic(_ root: String, _ ids: [String]) {
        guard let key = KaiApprovalKey.ensure() else { return }
        let text: String? = key.withUnsafeBytes { raw in
            guard let b = raw.bindMemory(to: UInt8.self).baseAddress,
                  let c = kai_public_keys_build(ids.map { $0 + "\n" }.joined(), b, key.count) else { return nil }
            defer { free(c) }
            return String(cString: c)
        }
        if let text { write("public-keys", Self.blobName(root), text) }
    }

    @discardableResult
    private func write(_ dir: String, _ name: String, _ text: String) -> Bool {
        let d = dir.isEmpty ? kai : kai + "/" + dir
        try? FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // a new file each time, so the Files check sees the folder change
        let tmp = d + "/." + name + ".new"
        guard FileManager.default.createFile(atPath: tmp, contents: Data(text.utf8), attributes: [.posixPermissions: 0o600]) else { return false }
        return rename(tmp, d + "/" + name) == 0
    }

    // MARK: a project's own keys

    private func loadProjects() -> [Project] {
        guard let key = KaiApprovalKey.ensure() else { return [] }
        var a: UnsafeMutablePointer<kai_project_keys>?
        let n = key.withUnsafeBytes { raw in
            kai_project_keys_load(kai + "/project-keys", raw.bindMemory(to: UInt8.self).baseAddress, key.count, &a)
        }
        defer { kai_project_keys_free(a, n) }
        guard let a else { return [] }
        return (0..<Int(n)).map { i in
            let root = withUnsafeBytes(of: a[i].root) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            return Project(root: root, ids: Self.ids(a[i].keys), file: Self.blobName(root))
        }.sorted { $0.root < $1.root }
    }

    /// Folders that are never "a project with test keys".
    private func mayAsk(_ root: String) -> Bool {
        guard root.hasPrefix("/"), root != "/", root != home, !home.hasPrefix(root + "/") else { return false }
        return ![".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".config", ".kai", "Library"].contains {
            root == home + "/" + $0 || root.hasPrefix(home + "/" + $0 + "/")
        }
    }

    /// The question for one project, or nil: nothing to ask, or the host hasn't
    /// answered yet.
    private func ask(_ r: ToolRequest, allowed: [Project], kept: [String: [String]]) -> ProjectKeys? {
        guard let p = r.project, mayAsk(p) else { drop(r); return nil }
        guard startCheck(p) != nil else { return nil }
        let open = publicIDs().union(allowed.first { $0.root == p }?.ids ?? []), no = Set(kept[p] ?? [])
        if let b = r.blob, open.contains(b) || no.contains(b) { drop(r); return nil }
        if let k = keyLists[r.id] { return k }
        let keys = ProjectKeyList.files(root: p) { PublicKeyCheck.inProject(p, $0) }.compactMap { f, g -> ProjectKey? in
            guard let id = KeyFile.privateID(p + "/" + f), !open.contains(id), !no.contains(id) else { return nil }
            return ProjectKey(file: f, blob: id, git: g)
        }
        guard !keys.isEmpty else { drop(r); return nil }
        let k = ProjectKeys(root: p, agent: r.agent, keys: keys)
        keyLists[r.id] = k
        return k
    }

    // MARK: the owner's choices

    /// graceUntil 0: the owner said yes. A copy lasts until it changes, a daily tool a day.
    private func signRule(_ t: ToolCopy, graceUntil: Int64 = 0, created: Int64) -> Bool {
        guard let key = KaiApprovalKey.ensure() else { return false }
        let rid = UUID().uuidString, op = Int32(KAI_OP_TOOL.rawValue)
        let identity = (t.daily ? KAI_TOOL_DAY_IDENTITY : KAI_TOOL_IDENTITY) + t.fingerprint
        let json: String? = key.withUnsafeBytes { raw in
            guard let b = raw.bindMemory(to: UInt8.self).baseAddress,
                  let c = graceUntil > 0
                    ? kai_rule_build_json_migrated(rid, identity, t.name, t.command, op, created, graceUntil, b, key.count)
                    : kai_rule_build_json_until(rid, Int32(KAI_RULE_ALLOW), identity, t.name, t.command, op,
                                                created, t.daily ? created + 86_400 : 0, 1, b, key.count) else { return nil }
            defer { free(c) }
            return String(cString: c)
        }
        guard let json, write("rules", rid + ".json", json) else { return false }
        kai_grant_audit("approved", rid, t.name, t.command, op, "sign",
                        graceUntil > 0 ? "worked before the update: keeps working until the owner answers, at most 7 days"
                                       : "approved by the owner with Touch ID or password")
        return true
    }

    private func same(_ list: [ToolCopy], _ q: ToolRequest) -> Bool {
        list.contains { $0.name == q.tool && $0.fingerprint == q.fingerprint }
    }

    /// One Touch ID for the whole list. Each tool must still be what the card showed.
    func allow(_ list: [ToolCopy]) {
        Task {
            guard await OwnerAuth.shared.confirm(ToolText.toolsReason(list), everyTime: true) else { return }
            work.async { [self] in
                var moved: [String] = [], done: [ToolCopy] = []
                let now = Int64(Date().timeIntervalSince1970)
                let old = files("rules").compactMap { try? JSONDecoder().decode(Rule.self, from: $0.1) }.filter { $0.isTool && $0.kind == "allow" }
                for c in list {
                    guard Self.fingerprint(c) == c.fingerprint, signRule(c, created: now) else { moved.append(ToolText.title(c.name)); continue }
                    done.append(c)
                    for r in old where r.agent == c.name && r.dest == c.command {
                        end(r, why: r.isGrace ? "the owner allowed it" : "replaced by the new approval")
                    }
                }
                let daily = done.filter(\.daily)
                if !daily.isEmpty {
                    let all = dayTools().filter { c in !daily.contains { $0.id == c.id } } + daily
                    if let d = try? JSONEncoder().encode(all) { write("", "day-tools.json", String(decoding: d, as: UTF8.self)) }
                }
                change { s in s.first.removeAll { c in done.contains { $0.id == c.id } }; s.blocked.removeAll { c in done.contains { $0.id == c.id } } }
                for r in pending(where: { same(done, $0) }) { drop(r) }
                DispatchQueue.main.async {
                    self.note = moved.isEmpty ? "" : "\(ToolText.list(moved)) changed while you were deciding, so it wasn't allowed."
                    if !done.isEmpty { KaiSounds.permissionGranted() }
                }
            }
            refresh()
        }
    }

    /// Until the tool changes, or "Ask again" in Settings.
    func keepBlocked(_ list: [ToolCopy]) {
        work.async { [self] in
            for r in files("rules").compactMap({ try? JSONDecoder().decode(Rule.self, from: $0.1) }) where r.isTool && r.isGrace
                && list.contains(where: { $0.name == r.agent && $0.command == r.dest }) { end(r, why: "kept blocked by the owner") }
            for c in list { kai_grant_audit("denied", c.fingerprint, c.name, c.command, Int32(KAI_OP_TOOL.rawValue), "deny", "kept blocked by the owner") }
            change { s in
                s.first.removeAll { c in list.contains { $0.id == c.id } }
                s.blocked.removeAll { c in list.contains { $0.id == c.id } }
                s.blocked += list
            }
            let day = dayTools().filter { c in !list.contains { $0.id == c.id } }
            if let d = try? JSONEncoder().encode(day) { write("", "day-tools.json", String(decoding: d, as: UTF8.self)) }
            for r in pending(where: { same(list, $0) }) { drop(r) }
        }
        refresh()
    }
    func askAgain(_ c: ToolCopy) { work.async { self.change { $0.blocked.removeAll { $0.id == c.id } } }; refresh() }
    func askAgain(project root: String) { work.async { self.change { $0.keptKeys[root] = nil } }; refresh() }

    func allowSession(_ r: ToolRequest) {
        guard let tool = r.tool, let sid = r.session, !sid.isEmpty else { return }
        Task {
            guard await OwnerAuth.shared.confirm("let \(ToolText.agent(r.agent)) use \(ToolText.title(tool)) with your wallet in this session", everyTime: true),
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
            work.async { for q in self.pending(where: { $0.kind == r.kind && $0.tool == tool && $0.session == sid }) { self.drop(q) } }
            refresh()
        }
    }

    /// Exactly the keys that were ticked, by content, inside this project. The
    /// others stay protected and aren't asked about again until they change.
    func allowKeys(_ p: ProjectKeys, files picked: Set<String>) {
        let yes = p.keys.filter { picked.contains($0.file) }
        guard !yes.isEmpty else { return }
        Task {
            guard await OwnerAuth.shared.confirm(ToolText.keysReason(p.name, yes.count), everyTime: true) else { return }
            work.async { [self] in
                guard let key = KaiApprovalKey.ensure() else { return }
                let still = yes.filter { KeyFile.privateID(p.root + "/" + $0.file) == $0.blob }
                let ids = Set(still.map(\.blob)).union(loadProjects().first { $0.root == p.root }?.ids ?? [])
                let text: String? = key.withUnsafeBytes { raw in
                    guard !still.isEmpty, let b = raw.bindMemory(to: UInt8.self).baseAddress,
                          let c = kai_project_keys_build(p.root, ids.sorted().map { $0 + "\n" }.joined(), b, key.count) else { return nil }
                    defer { free(c) }
                    return String(cString: c)
                }
                let ok = text.map { write("project-keys", Self.blobName(p.root), $0) } ?? false
                if ok {
                    kai_grant_audit("approved", Self.blobName(p.root), p.agent, p.root, Int32(KAI_OP_KEYS.rawValue), "sign",
                                    "\(still.count) test keys allowed by the owner with Touch ID or password")
                    keep(p.root, p.keys.filter { !picked.contains($0.file) }.map(\.blob).filter { !ids.contains($0) })
                    for q in pending(where: { $0.kind == "project-keys" && $0.project == p.root }) { drop(q) }
                }
                DispatchQueue.main.async {
                    self.note = ok && still.count == yes.count ? "" : "Some keys changed while you were deciding, so they stay protected."
                    if ok { KaiSounds.permissionGranted() }
                }
            }
            refresh()
        }
    }
    private func keep(_ root: String, _ ids: [String]) {
        guard !ids.isEmpty else { return }
        change { $0.keptKeys[root] = Array(Set($0.keptKeys[root] ?? []).union(ids)).sorted() }
    }
    func keepProtected(_ p: ProjectKeys) {
        kai_grant_audit("denied", Self.blobName(p.root), p.agent, p.root, Int32(KAI_OP_KEYS.rawValue), "deny", "kept protected by the owner")
        work.async { [self] in
            keep(p.root, p.keys.map(\.blob))
            for q in pending(where: { $0.kind == "project-keys" && $0.project == p.root }) { drop(q) }
        }
        refresh()
    }
    func removeProject(_ p: Project) {
        kai_grant_audit("revoked", p.file, "", p.root, Int32(KAI_OP_KEYS.rawValue), "revoke", "removed by the owner")
        try? FileManager.default.removeItem(atPath: kai + "/project-keys/" + p.file)
        refresh()
    }

    /// A wallet tool, or a program an agent made: only this question goes away.
    func dismiss(_ r: ToolRequest) {
        kai_grant_audit("denied", r.id, r.agent, r.tool ?? "", Int32(KAI_OP_TOOL.rawValue), "deny", "kept blocked by the owner")
        work.async { for q in self.pending(where: { $0.tool == r.tool && $0.kind == r.kind && $0.agent_made == r.agent_made }) { self.drop(q) } }
        refresh()
    }

    private func end(_ r: Rule, why: String) {
        kai_grant_audit("revoked", r.id, r.agent, r.dest, Int32(r.op), "revoke", why)
        try? FileManager.default.removeItem(atPath: kai + "/rules/" + r.id + ".json")
    }
    func remove(_ r: Rule) {
        work.async { [self] in
            end(r, why: "removed by the owner")
            change { $0.first.removeAll { $0.name == r.agent && $0.command == r.dest } }
            let day = dayTools().filter { !($0.name == r.agent && $0.command == r.dest) }
            if let d = try? JSONEncoder().encode(day) { write("", "day-tools.json", String(decoding: d, as: UTF8.self)) }
        }
        refresh()
    }
}

/// The waiting questions, in the menu and in the main window.
struct ToolCards: View {
    @ObservedObject private var tools = ToolApprovals.shared

    var body: some View {
        if !tools.first.isEmpty { ToolListCard(list: tools.first, agent: nil, days: tools.firstDays) }
        if !tools.copies.isEmpty { ToolListCard(list: tools.copies, agent: tools.asker, days: nil) }
        if !tools.note.isEmpty { Text(tools.note).font(.system(size: 12)).foregroundStyle(Theme.amber) }
        ForEach(tools.agentMade) { r in
            ToolBox {
                ToolWords(title: ToolText.agentMadeTitle(r), text: ToolText.agentMadeBody(r))
                ToolPath(r.command ?? r.exe ?? "")
                CardActions(actions: [CardAction(title: "OK", primary: true) { tools.dismiss(r) }])
            }
        }
        ForEach(tools.sessions) { r in
            ToolBox {
                ToolWords(title: ToolText.sessionTitle(r), text: ToolText.sessionBody(r))
                ToolPath((r.script ?? "").isEmpty ? r.exe ?? "" : r.script ?? "")
                CardActions(actions: [CardAction(title: "Allow with Touch ID") { tools.allowSession(r) },
                                      CardAction(title: "Keep blocked", primary: true) { tools.dismiss(r) }])
            }
        }
        ForEach(tools.projects) { p in ProjectKeysCard(project: p).id(p.root + "\(p.keys.count)") }
    }
}

private struct ToolBox<V: View>: View {
    @ViewBuilder var content: V
    var body: some View {
        VStack(alignment: .leading, spacing: 8) { content }.padding(10).frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 8).fill(Color.secondary.opacity(0.08)))
    }
}
private struct ToolWords: View {
    let title: String, text: String
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.system(size: 13, weight: .semibold)).fixedSize(horizontal: false, vertical: true)
            Text(text).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}
private struct ToolPath: View {
    let path: String
    init(_ p: String) { path = p }
    var body: some View {
        Text(path).font(.system(size: 11, design: .monospaced)).foregroundStyle(Theme.muted)
            .lineLimit(2).truncationMode(.middle).textSelection(.enabled).help(path)
    }
}
/// A long list scrolls, so the buttons stay on the screen.
private struct ToolRows<V: View>: View {
    let count: Int
    @ViewBuilder var content: V
    var body: some View {
        if count > 4 { ScrollView { VStack(alignment: .leading, spacing: 6) { content }.frame(maxWidth: .infinity, alignment: .leading) }.frame(height: 170) }
        else { VStack(alignment: .leading, spacing: 6) { content } }
    }
}

private struct ToolListCard: View {
    @ObservedObject private var tools = ToolApprovals.shared
    let list: [ToolCopy]
    let agent: String?
    let days: Int?           // the first list: how long they keep working

    var body: some View {
        ToolBox {
            ToolWords(title: ToolText.toolsTitle(list, agent: agent, first: days != nil),
                      text: ToolText.toolsBody(list, first: days != nil, days: days ?? 7))
            ToolRows(count: list.count) {
                ForEach(list) { c in
                    let d = ToolApprovals.changedDate(c)
                    VStack(alignment: .leading, spacing: 1) {
                        HStack(spacing: 4) {
                            Text(ToolText.title(c.name)).font(.system(size: 12, weight: .medium))
                            Text([ToolText.changedAt(d), c.daily ? "daily" : ""].filter { !$0.isEmpty }.joined(separator: " · "))
                                .font(.system(size: 11)).foregroundStyle(ToolText.isRecent(d) ? Theme.amber : Theme.muted)
                        }
                        ToolPath(c.file)
                    }
                }
            }
            CardActions(actions: [CardAction(title: "Allow with Touch ID") { tools.allow(list) },
                                  CardAction(title: "Keep blocked") { tools.keepBlocked(list) }])
        }
    }
}

private struct ProjectKeysCard: View {
    @ObservedObject private var tools = ToolApprovals.shared
    let project: ProjectKeys
    @State private var picked: Set<String>
    init(project: ProjectKeys) { self.project = project; _picked = State(initialValue: project.preselected) }

    private func row(_ k: ProjectKey) -> some View {
        Toggle(isOn: Binding(get: { picked.contains(k.file) },
                             set: { if $0 { picked.insert(k.file) } else { picked.remove(k.file) } })) {
            Text(k.file).font(.system(size: 11, design: .monospaced)).lineLimit(1).truncationMode(.middle).help(k.file)
        }.toggleStyle(.checkbox)
    }
    var body: some View {
        let known = project.keys.filter { $0.git == .tracked }, other = project.keys.filter { $0.git != .tracked }
        ToolBox {
            ToolWords(title: ToolText.keysTitle(project), text: ToolText.keysBody(project))
            ToolPath(project.root)
            ToolRows(count: project.keys.count + (other.isEmpty ? 0 : 1)) {
                ForEach(known) { row($0) }
                if !other.isEmpty {
                    Text("Not in Git, so more likely to be real:").font(.system(size: 11)).foregroundStyle(Theme.amber)
                    ForEach(other) { row($0) }
                }
            }
            CardActions(actions: [CardAction(title: "They're test keys", enabled: !picked.isEmpty) { tools.allowKeys(project, files: picked) },
                                  CardAction(title: "Keep protected") { tools.keepProtected(project) }])
        }
    }
}

/// Settings → Permissions: what was approved or kept blocked, each with its way back.
struct ToolRulesSection: View {
    @ObservedObject private var tools = ToolApprovals.shared
    @AppStorage(ToolApprovals.hostKey) private var asksHost = true

    private func row(_ title: String, _ path: String, _ state: String, _ button: String, _ act: @escaping () -> Void) -> some View {
        Card(padding: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.system(size: 13)).fixedSize(horizontal: false, vertical: true)
                    Text(path).font(.system(size: 11, design: .monospaced)).foregroundStyle(Theme.muted)
                        .lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(path)
                    Text(state).font(.system(size: 11)).foregroundStyle(Theme.muted)
                }
                Spacer()
                Button(button, action: act).buttonStyle(GhostButtonStyle())
            }
        }
    }
    private func until(_ r: ToolApprovals.Rule) -> String {
        guard r.expires > 0 else { return "Until it changes" }
        let d = Date(timeIntervalSince1970: TimeInterval(r.expires))
        return r.isGrace ? "Works until you choose, at most until " + d.formatted(date: .abbreviated, time: .omitted)
                         : "Until " + d.formatted(date: .abbreviated, time: .shortened)
    }

    var body: some View {
        CapsLabel("Login tools and test keys").padding(.top, 4)
        ForEach(tools.rules) { r in
            row("AI agents may use \(ToolText.title(r.agent)) with \(ToolText.login(r.agent))", r.dest, until(r), "Remove") { tools.remove(r) }
        }
        ForEach(tools.blocked) { c in
            row("\(ToolText.title(c.name)) is kept blocked", c.file, "Until it changes", "Ask again") { tools.askAgain(c) }
        }
        ForEach(tools.allowedProjects) { p in
            row("AI agents may read \(p.ids.count == 1 ? "1 test key" : "\(p.ids.count) test keys") in \((p.root as NSString).lastPathComponent)",
                p.root, "Only these keys, until they change", "Remove") { tools.removeProject(p) }
        }
        ForEach(tools.keptProjects, id: \.self) { p in
            row("Keys in \((p as NSString).lastPathComponent) are kept protected", p, "Kai asks again for new or changed keys", "Ask again") { tools.askAgain(project: p) }
        }
        Card(padding: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Check whether a project's keys are public").font(.system(size: 13))
                    Text("Kai asks the project's own Git host if anyone can download them. It sends no login and no file. Off: Kai asks you instead.")
                        .font(.system(size: 11)).foregroundStyle(Theme.muted).fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Toggle("Check whether a project's keys are public", isOn: $asksHost).toggleStyle(KaiToggleStyle()).labelsHidden()
            }
        }
    }
}
