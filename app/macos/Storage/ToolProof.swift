// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 2.0.1: is this running program an exact copy the owner approved? And: did
// this agent session write this key itself? The rules and the fingerprint are
// in libkai (src/tool_identity.c, src/storage_wall.c); this keeps what only the
// kernel's events know: when a program started, with which file, and whether
// anything was put into it.
import EndpointSecurity
import Foundation
import KaiCore

final class ToolProof {
    /// One run of a program, from its exec event.
    private struct Run { let pidv: UInt32; let started: Int64; let dev: UInt64; let ino: UInt64; var injected: Bool }
    private var runs: [pid_t: Run] = [:]
    private var agentKeys: [String: Set<String>] = [:]   // session -> Git blob ids of keys its programs wrote
    private var asked: [String: Date] = [:]
    private let lock = NSLock()

    static func ns(_ t: timespec) -> Int64 { Int64(t.tv_sec) * 1_000_000_000 + Int64(t.tv_nsec) }

    /// At exec: note a program with a login tool's name. Anything else is forgotten.
    func noteExec(_ msg: UnsafePointer<es_message_t>, pid p: pid_t, exe: String) {
        guard kai_sw_tool_name(exe) == 1 else {
            lock.lock(); runs[p] = nil; lock.unlock()
            return
        }
        var exec = msg.pointee.event.exec
        var injected = false
        for i in 0..<es_exec_env_count(&exec) where !injected {
            let t = es_exec_env(&exec, i)
            guard let d = t.data, t.length > 5 else { continue }
            let head = UnsafeRawBufferPointer(start: d, count: min(t.length, 64))
            let name = String(decoding: head.prefix(while: { $0 != UInt8(ascii: "=") }), as: UTF8.self)
            injected = kai_env_injects(name) == 1
        }
        let st = exec.target.pointee.executable.pointee.stat
        let r = Run(pidv: UInt32(exec.target.pointee.audit_token.val.7), started: Self.ns(msg.pointee.time),
                    dev: UInt64(UInt32(bitPattern: st.st_dev)), ino: UInt64(st.st_ino), injected: injected)
        lock.lock()
        if runs.count > 8192 { runs.removeAll() }
        runs[p] = r
        lock.unlock()
    }

    /// A fork runs the same program, started when its parent was.
    func noteFork(parent: pid_t, child: pid_t, childPidv: UInt32) {
        lock.lock()
        runs[child] = runs[parent].map { Run(pidv: childPidv, started: $0.started, dev: $0.dev, ino: $0.ino, injected: $0.injected) }
        lock.unlock()
    }
    func noteExit(_ p: pid_t) { lock.lock(); runs[p] = nil; lock.unlock() }

    /// Another program took hold of this one (a debugger): it can no longer be
    /// known by its file.
    func noteTouched(_ p: pid_t) { lock.lock(); runs[p]?.injected = true; lock.unlock() }

    /// The fingerprint of the copy that is running, or nil when it can't be
    /// proved: Kai didn't see it start, something was put into it, or a file of
    /// it changed since. Checked at the moment it opens the login, so a library
    /// swapped after the start is noticed; the hashes are remembered by libkai.
    func fingerprint(_ proc: UnsafeMutablePointer<es_process_t>, pid p: pid_t, exe: String) -> String? {
        lock.lock(); let r = runs[p]; lock.unlock()
        guard let r, r.pidv == UInt32(proc.pointee.audit_token.val.7), !r.injected else { return nil }
        if proc.pointee.codesigning_flags & 0x1000_0000 != 0 { return nil }   // CS_DEBUGGED
        var out = [CChar](repeating: 0, count: 65)
        guard kai_tool_fingerprint(exe, r.started, r.dev, r.ino, &out, nil) == 1 else { return nil }
        return String(cString: out)
    }

    // MARK: keys an agent's own work made

    func noteAgentKey(session: String, id: String) {
        guard !session.isEmpty else { return }
        lock.lock()
        if agentKeys.count > 256 { agentKeys.removeAll() }
        if (agentKeys[session]?.count ?? 0) < 20_000 { agentKeys[session, default: []].insert(id) }
        lock.unlock()
    }
    func madeByAgent(session: String, id: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return !session.isEmpty && agentKeys[session]?.contains(id) == true
    }
    func endSession(_ sid: String) { lock.lock(); agentKeys[sid] = nil; lock.unlock() }

    /// The Git blob id of a regular file up to 1 MB, never through a symlink.
    static func blobID(_ path: String) -> String? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size > 0, st.st_size <= 1 << 20 else { return nil }
        var buf = [UInt8](repeating: 0, count: Int(st.st_size) + 1)
        var n = 0
        while n < buf.count {
            let r = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress! + n, $0.count - n) }
            if r < 0 { return nil }
            if r == 0 { break }
            n += r
        }
        guard n == Int(st.st_size) else { return nil }
        var id = [CChar](repeating: 0, count: 41)
        kai_git_blob_id(buf, n, &id)
        return String(cString: id)
    }

    static func isKeyName(_ path: String) -> Bool {
        let l = path.lowercased()
        return l.hasSuffix(".pem") || l.hasSuffix(".key")
    }

    /// Ask once in ten minutes for the same thing.
    func shouldAsk(_ key: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        if let t = asked[key], Date().timeIntervalSince(t) < 600 { return false }
        if asked.count > 1024 { asked.removeAll() }
        asked[key] = Date()
        return true
    }
}
