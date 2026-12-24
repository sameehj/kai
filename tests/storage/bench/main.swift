// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// What one file event costs the Files extension: made-up Endpoint Security
// messages through its real handler (StorageClient.handle), CPU time only.
// No ES client, no root. sh tests/storage/bench/run.sh
//   agent  this process (run it under an agent): opens for writing, the same
//          few files again and again, as live row 20's load does
//   other  a program no agent started: reads of many different files
import EndpointSecurity
import Foundation

func token(_ s: String) -> es_string_token_t { es_string_token_t(length: strlen(s), data: UnsafePointer(strdup(s))) }

func process(pid: pid_t, ppid: pid_t, exe: String, sid: String) -> UnsafeMutablePointer<es_process_t> {
    let raw = UnsafeMutableRawPointer.allocate(byteCount: MemoryLayout<es_process_t>.size, alignment: 16)
    memset(raw, 0, MemoryLayout<es_process_t>.size)
    let p = raw.bindMemory(to: es_process_t.self, capacity: 1)
    p.pointee.audit_token.val.5 = UInt32(pid); p.pointee.audit_token.val.7 = 7
    p.pointee.responsible_audit_token.val.5 = UInt32(pid)
    p.pointee.ppid = ppid; p.pointee.original_ppid = ppid
    p.pointee.codesigning_flags = 1
    p.pointee.is_platform_binary = true
    p.pointee.signing_id = token(sid); p.pointee.team_id = token("")
    p.pointee.executable = file(exe)
    return p
}
func file(_ path: String) -> UnsafeMutablePointer<es_file_t> {
    let raw = UnsafeMutableRawPointer.allocate(byteCount: MemoryLayout<es_file_t>.size, alignment: 16)
    memset(raw, 0, MemoryLayout<es_file_t>.size)
    let f = raw.bindMemory(to: es_file_t.self, capacity: 1)
    f.pointee.path = token(path)
    lstat(path, &f.pointee.stat)
    return f
}
func open(_ proc: UnsafeMutablePointer<es_process_t>, _ path: String, flags: Int32) -> UnsafeMutablePointer<es_message_t> {
    let raw = UnsafeMutableRawPointer.allocate(byteCount: MemoryLayout<es_message_t>.size, alignment: 16)
    memset(raw, 0, MemoryLayout<es_message_t>.size)
    let m = raw.bindMemory(to: es_message_t.self, capacity: 1)
    m.pointee.version = 3
    m.pointee.deadline = UInt64.max
    m.pointee.process = proc
    m.pointee.action_type = ES_ACTION_TYPE_AUTH
    m.pointee.event_type = ES_EVENT_TYPE_AUTH_OPEN
    m.pointee.event.open.fflag = flags
    m.pointee.event.open.file = file(path)
    return m
}
func cpu() -> Double {
    var r = rusage(); getrusage(RUSAGE_SELF, &r)
    return Double(r.ru_utime.tv_sec + r.ru_stime.tv_sec) + Double(r.ru_utime.tv_usec + r.ru_stime.tv_usec) / 1e6
}

setvbuf(stdout, nil, _IOLBF, 0)
let home = String(cString: getenv("HOME"))
let secs = Double(CommandLine.arguments.dropFirst().first ?? "4") ?? 4
let only = CommandLine.arguments.dropFirst(2).first
let c = StorageClient()
c.benchStart()
let me = process(pid: getpid(), ppid: getppid(), exe: "/usr/bin/python3", sid: "com.apple.python3")
var daemon: pid_t = 0
for q in 2..<2000 where daemon == 0 { var b = proc_bsdshortinfo()
    if proc_pidinfo(pid_t(q), PROC_PIDT_SHORTBSDINFO, 0, &b, Int32(MemoryLayout<proc_bsdshortinfo>.size)) > 0, b.pbsi_ppid == 1 { daemon = pid_t(q) } }
let other = process(pid: daemon, ppid: 1, exe: "/usr/libexec/logd", sid: "com.apple.logd")

let dir = home + "/kai-live-test/load/1"
try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
var agentOpens: [UnsafeMutablePointer<es_message_t>] = []
for i in 0..<150 { let f = dir + "/f\(i)"; FileManager.default.createFile(atPath: f, contents: nil); agentOpens.append(open(me, f, flags: 3)) }
var reads: [UnsafeMutablePointer<es_message_t>] = []
for i in 0..<20000 {
    let p = i % 3 == 0 ? home + "/Library/Application Support/App\(i % 97)/cache/item-\(i).db"
          : i % 3 == 1 ? "/System/Library/Frameworks/F\(i % 211).framework/Versions/A/Resources/r\(i).plist"
          : home + "/code/project\(i % 13)/src/module\(i % 101)/file\(i).swift"
    reads.append(open(other, p, flags: 1))
}
func run(_ name: String, _ msgs: [UnsafeMutablePointer<es_message_t>]) {
    if let o = only, o != name { return }
    for m in msgs.prefix(200) { c.benchHandle(m) }
    var n = 0; let t0 = cpu(), w0 = Date()
    while Date().timeIntervalSince(w0) < secs { for m in msgs.prefix(1000) { m.pointee.mach_time = mach_absolute_time(); c.benchHandle(m); n += 1 } 
        if msgs.count > 1000 { for m in msgs.dropFirst(1000) { m.pointee.mach_time = mach_absolute_time(); c.benchHandle(m); n += 1 } } }
    print(String(format: "%@: %.1f us CPU per event (%d events)", name, (cpu() - t0) / Double(n) * 1e6, n))
}
/// An agent's command starting and ending: fork, then exit (no exec: ES's
/// argument list can't be made up).
func forkExit() {
    if let o = only, o != "fork" { return }
    var msgs: [(UnsafeMutablePointer<es_message_t>, UnsafeMutablePointer<es_message_t>)] = []
    for i in 0..<200 {
        let child = process(pid: pid_t(200_000 + i), ppid: getpid(), exe: "/bin/sh", sid: "com.apple.sh")
        let f = open(me, "/bin/sh", flags: 1), x = open(child, "/bin/sh", flags: 1)
        f.pointee.action_type = ES_ACTION_TYPE_NOTIFY; x.pointee.action_type = ES_ACTION_TYPE_NOTIFY
        f.pointee.event_type = ES_EVENT_TYPE_NOTIFY_FORK; f.pointee.event.fork.child = child
        x.pointee.event_type = ES_EVENT_TYPE_NOTIFY_EXIT
        msgs.append((f, x))
    }
    c.benchHandle(agentOpens[0])                       // the agent has a session
    var n = 0; let t0 = cpu(), w0 = Date()
    while Date().timeIntervalSince(w0) < secs { for (f, x) in msgs { c.benchHandle(f); c.benchHandle(x); n += 1 } }
    print(String(format: "fork: %.1f us CPU per process started and ended (%d)", (cpu() - t0) / Double(n) * 1e6, n))
}
print("pid \(getpid())")
forkExit()
run("agent", agentOpens)
run("other", reads)
if only == nil {
    let t0 = cpu(); for _ in 0..<20 { c.benchHealth() }
    print(String(format: "health tick: %.2f ms CPU", (cpu() - t0) / 20 * 1000))
}
exit(0)
