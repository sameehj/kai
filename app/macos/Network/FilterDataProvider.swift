// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// Kai's network wall. NetworkExtension hands us every new outbound flow on
// the machine; we answer as cheaply as possible:
//
//   1. Not from an agent process tree  -> allow, never look at it again.
//   2. From an agent: find the hostname (flow metadata, else the TLS SNI or
//      HTTP Host header in the first outbound bytes).
//   3. 0.5.1 "Watch + block my list" (`egress blocklist`): a site on the
//      block list (kai block hosts, `egress_block` entries) -> drop at once,
//      no card. The block list wins over the allowlist.
//   4. Hostname on the egress allowlist -> allow. Otherwise log it, or drop
//      it when the policy says `egress block` (developer builds only).
//
// All decisions come from libkai (the same engine as the hooks), so one
// policy file drives everything. This process runs as root; it reads the
// user's policy and writes to the user's audit log, whose paths the app
// passes in the filter's vendor configuration.
import Foundation
import KaiCore
import NetworkExtension
import os.log

private let log = Logger(subsystem: "io.github.sameehj.kai.network", category: "filter")

final class FilterDataProvider: NEFilterDataProvider {
    private let engine = Engine()
    private var healthTimer: DispatchSourceTimer?

    // NEVER-RERUN fix 4: agent TCP connections waiting for a card, held with a
    // pause verdict and resumed (allow) or dropped from this timer.
    private struct Held { let flow: NEFilterFlow; let id: String; let agent: String; let target: String
                          let pid: pid_t; let pidv: UInt32; let since: Date; let newFlow: Bool }
    private var held: [UUID: Held] = [:]
    private let heldLock = NSLock()
    private var heldTimer: DispatchSourceTimer?

    private func hold(_ flow: NEFilterFlow, id: String, agent: String, target: String,
                      pid: pid_t, pidv: UInt32, newFlow: Bool) {
        heldLock.lock(); defer { heldLock.unlock() }
        held[flow.identifier] = Held(flow: flow, id: id, agent: agent, target: target, pid: pid, pidv: pidv,
                                     since: Date(), newFlow: newFlow)
        if heldTimer == nil {
            let t = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "kai.held"))
            t.schedule(deadline: .now() + 0.5, repeating: 0.5)
            t.setEventHandler { [weak self] in self?.checkHeld() }
            heldTimer = t
            t.resume()
        }
    }

    private func checkHeld() {
        heldLock.lock()
        let snapshot = held
        heldLock.unlock()
        for (key, h) in snapshot {
            let waited = Date().timeIntervalSince(h.since)
            let st = engine.heldState(pending: h.id, pid: h.pid, pidv: h.pidv, agent: h.agent, target: h.target)
            let v = kai_pause_verdict(st.grant ? 1 : 0, st.kept ? 1 : 0, st.pending ? 1 : 0, waited, KAI_PAUSE_TIMEOUT)
            if v < 0 { continue }
            heldLock.lock(); held[key] = nil; heldLock.unlock()
            let allow = v == 1
            if h.newFlow {
                resumeFlow(h.flow, with: allow ? NEFilterNewFlowVerdict.allow() : NEFilterNewFlowVerdict.drop())
            } else {
                resumeFlow(h.flow, with: allow ? NEFilterDataVerdict.allow() : NEFilterDataVerdict.drop())
            }
            engine.noteHeldOutcome(agent: h.agent, target: h.target, allowed: allow, waited: waited)
        }
    }
    /// Fix 3: the extension is sandboxed and can't write /tmp, so the heartbeat
    /// goes in the console user's app-group container (libkai's path; HOME is
    /// set to the console user's home at start). Readers verify it is
    /// root-owned, not group/world-writable and fresh, so a user-level agent
    /// can't forge one.
    private var healthPath: String { String(cString: kai_network_heartbeat_path()) }

    // Observed-state snapshot (U1/M0.4): a fresh file proves the network wall is
    // actually running, so `kai status`, the menu headline and session
    // enforcement labels can say "Network wall only" truthfully instead of
    // guessing. Holds no flow data.
    private func writeHealth() {
        let m = engine.mode
        // the effective mode, as this extension applies it (Watch only in release)
        let mode = m == KAI_EGRESS_BLOCK && !Engine.watchOnly ? "block"
            : m == KAI_EGRESS_BLOCKLIST ? "blocklist" : (m == KAI_EGRESS_OFF ? "off" : "log")
        // What the wall actually did, not just its mode: outbound flows seen,
        // how many were an agent's, blocked; paused; can it write the audit log.
        // ("Enforcing" with zero agent flows is a claim, not a measurement.)
        let st = engine.stats()
        // B4: which policy this wall runs, so status can tell current from stale.
        var fp = [CChar](repeating: 0, count: 16)
        kai_policy_fingerprint(&fp, fp.count)
        let build = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? ""
        let json = "{\"wall\":\"network\",\"build\":\"\(build)\",\"mode\":\"\(mode)\",\"enforcing\":\(mode == "block" || mode == "blocklist"),"
                 + "\"watch_only\":\(Engine.watchOnly),"
                 + "\"policy\":\"\(String(cString: fp))\",\"policy_state\":\"\(engine.policyState)\","
                 + "\"flows\":\(st.flows),\"agent_flows\":\(st.agentFlows),\"blocked\":\(st.blocked),"
                 + "\"paused\":\(st.paused),\"audit_writable\":\(st.auditWritable),\"policy_agents\":\(st.policyAgents),"
                 + "\"running\":true,\"ts\":\(Int(Date().timeIntervalSince1970))}"
        // Atomic (temp + rename), so a reader never sees a torn file; the new
        // file is root-owned 0644, which is what readers verify.
        do {
            try Data(json.utf8).write(to: URL(fileURLWithPath: healthPath), options: .atomic)
            healthFailLogged = false
        } catch {
            if !healthFailLogged {   // once per failure streak, not every 5 s
                log.error("heartbeat write failed at \(self.healthPath, privacy: .public): \(error.localizedDescription, privacy: .public)")
                healthFailLogged = true
            }
        }
    }
    private var healthFailLogged = false

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        engine.configure(filterConfiguration.vendorConfiguration ?? [:])
        // Every flow comes to handleNewFlow; we decide there.
        let settings = NEFilterSettings(rules: [], defaultAction: .filterData)
        apply(settings) { error in
            if let error { log.error("apply settings failed: \(error.localizedDescription, privacy: .public)") }
            completionHandler(error)
        }
        writeHealth()
        // A GCD timer, not Timer.scheduledTimer: an NE provider has no run loop
        // driving a scheduled Timer, so a scheduled Timer fires once and the
        // snapshot goes stale (it then reads as "not running" and sessions were
        // mislabelled "storage only"). A dispatch timer fires on its own queue.
        let t = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        t.schedule(deadline: .now() + 5, repeating: 5)
        t.setEventHandler { [weak self] in self?.writeHealth() }
        t.resume()
        healthTimer = t
        log.info("Kai network wall started")
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        healthTimer?.cancel(); healthTimer = nil
        try? FileManager.default.removeItem(atPath: healthPath)   // goes stale -> not running
        log.info("Kai network wall stopped: \(reason.rawValue)")
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let sf = flow as? NEFilterSocketFlow, sf.direction == .outbound,
              let token = flow.sourceAppAuditToken else { return .allow() }
        let pid = Engine.pid(fromAuditToken: token)
        guard pid > 0 else { return .allow() }
        let agentName = engine.agent(pid: pid, token: token)
        engine.countFlow(agent: agentName != nil)
        guard let agent = agentName else {
            // The network wall is agent-only: a process Kai doesn't recognize as
            // an agent is never gated here. preview.3: one check only, never
            // blocking or delaying: a program that talks to an AI service or a
            // local model port is recorded once (its name and path, nothing
            // about its traffic), so Kai can ask whether it's an agent.
            let (ip, port) = Engine.endpoint(sf)
            if kai_ai_service_endpoint(sf.remoteHostname, ip, Int32(port) ?? 0) == 1 {
                engine.noteAIProgram(pid: pid)
            }
            return .allow()
        }
        let pidv = Engine.pidVersion(fromAuditToken: token)
        engine.noteActivity(pid: pid, pidv: pidv)   // a network event is agent activity

        let mode = engine.mode
        if mode == KAI_EGRESS_OFF { return .allow() }

        let (ip, port) = Engine.endpoint(sf)
        let proto = sf.socketProtocol
        // This Mac (loopback) and allowed addresses or ranges need no name.
        if engine.isAllowed(host: nil, ip: ip, port: port, agent: agent) { return .allow() }
        // The flow's own name can be a CDN alias (api3.cursor.sh.cdn.cloudflare.net
        // for api3.cursor.sh). Use it to allow quickly; otherwise read the name
        // the client actually asked for (TLS SNI / HTTP Host) before deciding.
        var hint: String? = nil
        if let host = sf.remoteHostname, !host.isEmpty, !Engine.isIPLiteral(host) {
            // 0.5.1: in "Watch + block my list" the name the client asks for
            // (SNI / Host) decides, so a listed site can't pass on a CDN alias.
            if mode != KAI_EGRESS_BLOCKLIST, engine.isAllowed(host: host, ip: ip, port: port, agent: agent) { return .allow() }
            hint = host
        }
        if proto == IPPROTO_UDP && port == "443" {
            // QUIC hides the site name in an encrypted Initial. Drop it for
            // agents (Watch and Protect) without a card: the client falls back
            // to HTTPS over TCP, where Kai reads the name and decides there.
            return engine.dropQUIC(agent: agent, ip: ip) ? .drop() : .allow()
        }
        if proto == IPPROTO_TCP && (port == "443" || port == "80") {
            engine.remember(flow, agent: agent, ip: ip, port: port, hint: hint, pid: pid, pidv: pidv)
            return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0,
                                      filterOutbound: true, peekOutboundBytes: 4096)
        }
        if port == "53" { return .allow() } // DNS answers are not exfiltration by themselves
        if let hint { // not web traffic, but the flow named its host
            let d = engine.decideHold(host: hint, agent: agent, ip: ip, port: port, pid: pid, pidv: pidv)
            if d.allow { return .allow() }
            if proto == IPPROTO_TCP, let id = d.pending {
                hold(flow, id: id, agent: agent, target: d.target, pid: pid, pidv: pidv, newFlow: true)
                return .pause()
            }
            return .drop()   // UDP can't stay paused past 10 s: dropped
        }
        // Other ports (ssh, databases, ...) with no name: only the address can
        // decide. Allow it with `egress_allow <ip>[:port]` or a range.
        let d = engine.decideHold(host: nil, agent: agent, ip: ip, port: port,
                                  what: "Port \(port) connection", pid: pid, pidv: pidv)
        if d.allow { return .allow() }
        if proto == IPPROTO_TCP, let id = d.pending {
            hold(flow, id: id, agent: agent, target: d.target, pid: pid, pidv: pidv, newFlow: true)
            return .pause()
        }
        return .drop()
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int,
                                     readBytes: Data) -> NEFilterDataVerdict {
        guard let ctx = engine.context(for: flow) else { return .allow() }
        let found = ctx.port == "443" ? Engine.sni(readBytes) : Engine.httpHost(readBytes)
        switch found {
        case .host(let host):
            engine.forget(flow)
            // allowed if either the requested name or the flow's name is listed
            if let h = ctx.hint, engine.isAllowed(host: h, ip: ctx.ip, port: ctx.port, agent: ctx.agent),
               !engine.isBlocked(host: host, ip: ctx.ip, port: ctx.port, agent: ctx.agent) { return .allow() }
            let d = engine.decideHold(host: host, agent: ctx.agent, ip: ctx.ip, port: ctx.port,
                                      pid: ctx.pid, pidv: ctx.pidv)
            if d.allow { return .allow() }
            if let id = d.pending {   // web flows here are TCP
                hold(flow, id: id, agent: ctx.agent, target: d.target, pid: ctx.pid, pidv: ctx.pidv, newFlow: false)
                return .pause()
            }
            return .drop()
        case .needMore where offset + readBytes.count < 16384:
            return NEFilterDataVerdict(passBytes: 0, peekBytes: offset + readBytes.count + 4096)
        default:
            engine.forget(flow)
            let what = ctx.port == "443" ? "an encrypted connection without a site name"
                                         : "a web connection without a site name"
            if let h = ctx.hint { // fall back to the flow's own name
                return engine.decide(host: h, agent: ctx.agent, ip: ctx.ip, port: ctx.port,
                                     pid: ctx.pid, pidv: ctx.pidv) ? .allow() : .drop()
            }
            return engine.decide(host: nil, agent: ctx.agent, ip: ctx.ip, port: ctx.port, what: what,
                                 pid: ctx.pid, pidv: ctx.pidv)
                ? .allow() : .drop()
        }
    }
}

/// Policy, caches and audit logging, shared by the provider callbacks.
final class Engine {
    enum Found { case host(String), needMore, none }

    // Heartbeat counters (see writeHealth).
    private var nFlows = 0, nAgentFlows = 0, nBlocked = 0
    func countFlow(agent: Bool) {
        lock.lock(); nFlows += 1; if agent { nAgentFlows += 1 }; lock.unlock()
    }
    func stats() -> (flows: Int, agentFlows: Int, blocked: Int, paused: Bool, auditWritable: Bool, policyAgents: Int) {
        lock.lock(); defer { lock.unlock() }
        let writable = !auditPath.isEmpty && access(auditPath, W_OK) == 0
        let agents = policy.map { Int(kai_policy_agent_count($0)) } ?? -1
        return (nFlows, nAgentFlows, nBlocked, paused, writable, agents)
    }
    struct FlowContext { let agent: String; let ip: String; let port: String; let hint: String?
                         let pid: pid_t; let pidv: UInt32 }

    private let lock = NSLock()
    private var policy: OpaquePointer?
    private var policyMTime: Date?
    private var policyPath = ""
    private var lastCheck = Date.distantPast
    private var agentCache: [String: String?] = [:]
    private var flows: [UUID: FlowContext] = [:]
    private var recentLogs: [String: Date] = [:]
    private var auditPath = ""
    private var owner: (uid: uid_t, gid: gid_t)?
    // M1.4: endpoint (network) grants. A denied flow to a legitimate host can be
    // approved instead of dropped; honored only with a valid HMAC-signed grant.
    private var grantStore: OpaquePointer?     // kai_approval_store*
    private var approvalKeyInstalled = false
    private var pendingSeen: [String: Date] = [:]
    private var pendingIds: [String: String] = [:]
    private var paused = false                 // refreshed on the reload cadence
    private var stateOff = false               // L3: the app's signed Off marker, same cadence

    // MARK: configuration

    /// The app passes the user's home and ids; this process runs as root.
    func configure(_ vendor: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        let home = vendor["home"] as? String ?? NSHomeDirectory()
        setenv("HOME", home, 1)
        setenv("KAI_HOME", home + "/.kai", 1)
        policyPath = vendor["policy"] as? String ?? home + "/.kai/policy"
        setenv("KAI_POLICY", policyPath, 1)
        if let uid = vendor["uid"] as? Int, let gid = vendor["gid"] as? Int {
            owner = (uid_t(uid), gid_t(gid))
        }
        auditPath = String(cString: kai_audit_path())
        reloadLocked(force: true)
        // Open the endpoint-grant store (policy-only if no approval key; grants
        // then can't be honored). Lives under the user's Kai home.
        let gdir = home + "/.kai/grants"
        let key = FileManager.default.contents(atPath: home + "/.kai/approval.key") ?? Data()
        if key.count != 32 {
            grantStore = kai_approval_store_open_ro(nil, gdir, nil, 0, 2)   // the app alone writes grants
        } else {
            key.withUnsafeBytes { raw in
                if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                    grantStore = kai_approval_store_open_ro(nil, gdir, base, key.count, 2)
                }
            }
            approvalKeyInstalled = grantStore != nil
        }
    }

    /// G5: "loaded", or "builtin" when running without a loadable policy.
    var policyState: String {
        lock.lock(); defer { lock.unlock() }
        return policy.map { kai_policy_is_failsafe($0) != 0 ? "builtin" : "loaded" } ?? "none"
    }

    var mode: kai_egress_mode {
        lock.lock(); defer { lock.unlock() }
        reloadLocked(force: false)
        if stateOff { return KAI_EGRESS_OFF }   // L3: Kai is Off: allow, record nothing
        return policy.map { kai_policy_egress_mode($0) } ?? KAI_EGRESS_OFF
    }

    /// Re-read the policy when the file changes (checked at most every 2 s).
    private func reloadLocked(force: Bool) {
        if !force && Date().timeIntervalSince(lastCheck) < 2 { return }
        lastCheck = Date()
        // The first approval can create the key after this filter starts.
        // Install it on the existing store so the next flow can use the grant.
        if let gs = grantStore, !approvalKeyInstalled {
            let home = ProcessInfo.processInfo.environment["HOME"] ?? NSHomeDirectory()
            if let key = FileManager.default.contents(atPath: home + "/.kai/approval.key"), key.count == 32 {
                approvalKeyInstalled = key.withUnsafeBytes { raw -> Bool in
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return false }
                    return kai_approval_store_install_key(gs, base, key.count) == 1
                }
            }
        }
        paused = kai_wall_paused("network", Int64(Date().timeIntervalSince1970)) != 0
        stateOff = kai_state_off() != 0
        let mtime = (try? FileManager.default.attributesOfItem(atPath: policyPath))?[.modificationDate] as? Date
        if !force && mtime == policyMTime && policy != nil { return }
        var err = [CChar](repeating: 0, count: 256)
        guard let p = kai_policy_load(nil, &err, err.count) else {
            // Keep the last good policy; a typo must not switch the wall off.
            log.error("policy error: \(String(cString: err), privacy: .public)")
            // G5: no good policy at all: never allow agent flows silently. Run
            // the built-in defaults in Protect and say so in the heartbeat.
            if policy == nil, let fs = kai_policy_builtin_failsafe() {
                policy = fs
                agentCache.removeAll()
                log.error("no loadable policy: running on built-in defaults (Protect)")
            }
            return
        }
        if let old = policy { kai_policy_free(old) }
        policy = p
        policyMTime = mtime
        agentCache.removeAll()
        log.info("policy loaded from \(self.policyPath, privacy: .public)")
    }

    // MARK: who is this

    static func pid(fromAuditToken data: Data) -> pid_t {
        guard data.count == MemoryLayout<audit_token_t>.size else { return 0 }
        let token = data.withUnsafeBytes { $0.load(as: audit_token_t.self) }
        return pid_t(bitPattern: token.val.5) // audit_token_to_pid()
    }

    static func pidVersion(fromAuditToken data: Data) -> UInt32 {
        guard data.count == MemoryLayout<audit_token_t>.size else { return 0 }
        return data.withUnsafeBytes { $0.load(as: audit_token_t.self) }.val.7
    }

    /// Agent name if pid is an agent or runs under one. Cached per process
    /// instance (pid + pidversion), so pid reuse can't confuse it.
    func agent(pid: pid_t, token: Data) -> String? {
        let key = "\(pid):\(Engine.pidVersion(fromAuditToken: token))"
        lock.lock(); defer { lock.unlock() }
        reloadLocked(force: false)
        if let cached = agentCache[key] { return cached }
        guard let p = policy else { return nil }
        var name = [CChar](repeating: 0, count: 64)
        var apid: Int32 = 0
        let hit = kai_process_agent(p, pid, &name, name.count, &apid) == 1
        let result: String? = hit ? String(cString: name) : nil
        if agentCache.count > 8192 { agentCache.removeAll() }
        agentCache[key] = result
        return result
    }

    // MARK: flows waiting for their first bytes

    func remember(_ flow: NEFilterFlow, agent: String, ip: String, port: String, hint: String?,
                  pid: pid_t, pidv: UInt32) {
        lock.lock(); defer { lock.unlock() }
        if flows.count > 4096 { flows.removeAll() }
        flows[flow.identifier] = FlowContext(agent: agent, ip: ip, port: port, hint: hint,
                                             pid: pid, pidv: pidv)
    }

    /// Is this connection on the allowlist? (No logging: used for fast paths.)
    /// 0.5.1: never for a destination on the block list in "Watch + block my
    /// list" (the block list wins); decideCore then refuses and records it.
    func isAllowed(host: String?, ip: String, port: String, agent: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        reloadLocked(force: false)
        guard let p = policy else { return true }
        var why = [CChar](repeating: 0, count: 256)
        if kai_egress_blocklist_drop(p, agent, host, ip, Int32(port) ?? 0, &why, why.count) == 1 { return false }
        return kai_egress_endpoint_allowed(p, host, ip, Int32(port) ?? 0, &why, why.count) == 1
    }

    /// On the block list, in "Watch + block my list"? (No logging.)
    func isBlocked(host: String?, ip: String, port: String, agent: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let p = policy, !paused else { return false }
        var why = [CChar](repeating: 0, count: 256)
        return kai_egress_blocklist_drop(p, agent, host, ip, Int32(port) ?? 0, &why, why.count) == 1
    }

    func context(for flow: NEFilterFlow) -> FlowContext? {
        lock.lock(); defer { lock.unlock() }
        return flows[flow.identifier]
    }

    func forget(_ flow: NEFilterFlow) {
        lock.lock(); defer { lock.unlock() }
        flows[flow.identifier] = nil
    }

    // MARK: the decision

    /// Nov 1 corrective change: release builds watch only (libkai's release flag).
    static let watchOnly = kai_internet_protect_available() == 0

    /// true = allow. host nil means we could not learn a hostname.
    func decide(host: String?, agent: String, ip: String, port: String, what: String? = nil,
                pid: pid_t = 0, pidv: UInt32 = 0) -> Bool {
        decideHold(host: host, agent: agent, ip: ip, port: port, what: what, pid: pid, pidv: pidv).allow
    }

    /// The decision plus the card it raised (its pending id), so an agent's TCP
    /// connection can be held while the card waits (NEVER-RERUN fix 4).
    func decideHold(host: String?, agent: String, ip: String, port: String, what: String? = nil,
                    pid: pid_t = 0, pidv: UInt32 = 0) -> (allow: Bool, pending: String?, target: String) {
        lock.lock(); defer { lock.unlock() }   // one critical section: decision and its card id
        lastPending = nil
        let allow = decideCore(host: host, agent: agent, ip: ip, port: port, what: what, pid: pid, pidv: pidv)
        let id = allow ? nil : lastPending
        lastPending = nil
        return (allow, id, host ?? "\(ip):\(port)")
    }
    private var lastPending: String?   // set by decideCore, read under the same lock

    /// Caller holds `lock`.
    private func decideCore(host: String?, agent: String, ip: String, port: String, what: String? = nil,
                            pid: pid_t = 0, pidv: UInt32 = 0) -> Bool {
        guard let p = policy else { return true }
        let mode = kai_policy_egress_mode(p)
        if mode == KAI_EGRESS_OFF { return true }
        // Nov 1 corrective change: a release build never blocks or pauses a flow
        // by policy, whatever the policy object says (libkai clamps it too).
        if paused { return true }   // wall paused (time-boxed, auto-resume): allow
        var why = [CChar](repeating: 0, count: 256)
        // 0.5.1 "Watch + block my list": a listed site (or address) is refused
        // at once, no card, before the allowlist (the block list wins).
        if mode == KAI_EGRESS_BLOCKLIST,
           kai_egress_blocklist_drop(p, agent, host, ip, Int32(port) ?? 0, &why, why.count) == 1 {
            nBlocked += 1
            let site = host ?? ip
            auditLocked(agent: agent, decision: "block", target: host ?? "\(ip):\(port)",
                        detail: "blocked site \(site)", session: sessionFor(pid: pid, pidv: pidv).sid,
                        reason: KAI_REASON_BLOCKED_SITE)
            return false
        }
        if kai_egress_endpoint_allowed(p, host, ip, Int32(port) ?? 0, &why, why.count) == 1 { return true }
        if let h = host, kai_agent_profile_allows(agent, h) == 1 { return true }   // e.g. Cursor's sign-in
        // git/gh -> GitHub, npm -> its registry, pip -> PyPI: the tool opening the socket, by name
        if let h = host, pid > 0, kai_pid_tool_allows(Int32(pid), h) == 1 { return true }
        let target = host ?? "\(ip):\(port)"
        let block = mode == KAI_EGRESS_BLOCK && !Engine.watchOnly
        // B2: telemetry and crash reports are an optional channel: denied
        // without a card, audited, and one passive hint per agent in the app.
        if let h = host, kai_host_is_telemetry(h) == 1 {
            if block { nBlocked += 1 }
            auditLocked(agent: agent, decision: block ? "block" : "log", target: target,
                        detail: "telemetry to \(h) (\(ip):\(port)); not asked about")
            if block { noteTelemetryHint(agent: agent, host: h) }
            return !block
        }
        // B2: the user's own decisions, bound to the agent's verified signing
        // identity and this exact host (never to an IP with no known name).
        let ident = host == nil ? "" : identityLocked(pid: pid)
        if !ident.isEmpty, let gs = grantStore {
            var rid = [CChar](repeating: 0, count: 40)
            switch kai_approval_store_rule_session(gs, ident, target, Int32(KAI_OP_CONNECT.rawValue),
                                                   sessionFor(pid: pid, pidv: pidv).sid, &rid, rid.count) {
            case Int32(KAI_RULE_ALLOW):
                kai_grant_audit("used", String(cString: rid), agent, target, Int32(KAI_OP_CONNECT.rawValue),
                                "allow", "your rule for \(ident)")
                return true
            case Int32(KAI_RULE_KEEP_BLOCKED):
                if block { nBlocked += 1 }
                auditLocked(agent: agent, decision: block ? "block" : "log", target: target,
                            detail: "kept blocked: you chose Keep blocked for this agent and host")
                return !block
            default: break
            }
        }
        // M1.4: a valid human-approved endpoint grant allows this destination.
        if endpointGrantAllows(pid: pid, pidv: pidv, agent: agent, dest: target) {
            kai_grant_audit("used", "(granted)", agent, target, Int32(KAI_OP_CONNECT.rawValue),
                            "allow", "scoped egress grant")
            return true
        }
        if block { nBlocked += 1 }
        let detail = host == nil
            ? "\(what ?? "connection") to \(ip):\(port), host unknown"
            : "connection to \(host!) (\(ip):\(port)) is not on the allowlist"
        auditLocked(agent: agent, decision: block ? "block" : "log", target: target, detail: detail,
                    session: sessionFor(pid: pid, pidv: pidv).sid, identity: ident)
        if block { lastPending = requestEgressApproval(pid: pid, pidv: pidv, agent: agent, dest: target,
                                                       identity: ident, hostKnown: host != nil) }
        return !block
    }

    /// B2: the verified signing identity of the agent this process belongs to
    /// ("com.anthropic.claude-code (Q6L2SF6YDW)"), "" when unknown or unsigned.
    /// The agent's own process, not the child (curl) that opened the socket.
    /// Cached briefly per agent pid; only reached for a flow that isn't allowed.
    private var identityCache: [pid_t: (String, Date)] = [:]
    private func identityLocked(pid: pid_t) -> String {
        guard let pol = policy, pid > 0 else { return "" }
        var name = [CChar](repeating: 0, count: 64)
        var apid: Int32 = 0
        guard kai_process_agent(pol, pid, &name, name.count, &apid) == 1, apid > 0 else { return "" }
        if let (v, t) = identityCache[apid], Date().timeIntervalSince(t) < 60 { return v }
        var out = [CChar](repeating: 0, count: 200)
        let v = kai_pid_code_identity(apid, &out, out.count) == 1 ? String(cString: out) : ""
        if identityCache.count > 1024 { identityCache.removeAll() }
        identityCache[apid] = (v, Date())
        return v
    }

    /// B2: one passive hint per agent ("Claude Code telemetry is blocked ...").
    /// The app reads <kai home>/hints/telemetry-<agent>.
    private var telemetryHinted = Set<String>()
    private func noteTelemetryHint(agent: String, host: String) {
        guard !telemetryHinted.contains(agent) else { return }
        telemetryHinted.insert(agent)
        let home = ProcessInfo.processInfo.environment["HOME"] ?? NSHomeDirectory()
        let dir = home + "/.kai/hints"
        mkdir(dir, 0o700)
        let fp = dir + "/telemetry-" + agent.filter { $0.isLetter || $0.isNumber || $0 == "-" }
        FileManager.default.createFile(atPath: fp, contents: Data("\(host)\n".utf8),
                                       attributes: [.posixPermissions: 0o600])
        if let o = owner { chown(dir, o.uid, o.gid); chown(fp, o.uid, o.gid) }
    }

    /// QUIC from an agent: dropped (so it falls back to HTTPS) unless Internet
    /// is off or Kai is paused. Noted in the log once per agent every 10
    /// minutes, as "log": it is a fallback, not a decision about a site.
    func dropQUIC(agent: String, ip: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        // Watch only: QUIC isn't dropped either (dropping is blocking); those
        // flows' hosts go unrecorded, which status calls unverified.
        // 0.5.1: in "Watch + block my list" with a non-empty list, QUIC is
        // dropped so the agent falls back to HTTPS, where Kai reads the site
        // name and can refuse a listed one (QUIC hides the name).
        guard let p = policy, !paused else { return false }
        let m = kai_policy_egress_mode(p)
        let listMode = m == KAI_EGRESS_BLOCKLIST && kai_blocked_sites_count(p) > 0
        guard listMode || (!Engine.watchOnly && m != KAI_EGRESS_OFF) else { return false }
        auditLocked(agent: agent, decision: "log", target: "QUIC",
                    detail: "QUIC (UDP 443) dropped so the agent uses HTTPS, where Kai can see the site")
        return true
    }

    /// Does a valid endpoint grant authorize this agent process to reach `dest`?
    private func endpointGrantAllows(pid: pid_t, pidv: UInt32, agent: String, dest: String) -> Bool {
        guard let gs = grantStore, pid > 0 else { return false }
        _ = kai_approval_store_reload(gs, 0)      // debounced; picks up new/revoked grants
        // Resolve the session the storage extension minted for this process tree
        // (shared via ~/.kai/sessions/<pid>.json), so a session-scoped grant made
        // for the agent covers the child (ssh/node) that opens the connection.
        let s = sessionFor(pid: pid, pidv: pidv)
        var ok = false
        agent.withCString { ap in s.sid.withCString { sp in s.project.withCString { pp in
            var subj = kai_grant_subject(pid: Int32(pid), pidversion: UInt64(pidv),
                                         agent: ap, strength: 1 /* medium */,
                                         session_id: sp, project: pp)
            var why = [CChar](repeating: 0, count: 256)
            // Endpoint decision only: a signed CONNECT grant for this exact
            // destination. (The file decision allowed every hostname.)
            ok = kai_approval_store_decide_endpoint(gs, dest, &subj,
                                                    Int64(Date().timeIntervalSince1970), &why, why.count) == 1
        }}}
        return ok
    }

    /// Agent Control "working": record a network event against the session the
    /// storage wall named for this process (at most every 30 s per session),
    /// or, if it named none, the agent root's "pid-<root>" key.
    private var activitySeen: [String: Date] = [:]
    func noteActivity(pid: pid_t, pidv: UInt32) {
        var sid = sessionFor(pid: pid, pidv: pidv).sid
        if sid.isEmpty {
            lock.lock(); let pol = policy; lock.unlock()
            var name = [CChar](repeating: 0, count: 64)
            var apid: Int32 = 0
            guard kai_process_agent(pol, pid, &name, name.count, &apid) == 1 else { return }
            let root = kai_agent_root_pid(pol, apid, name)
            sid = "pid-\(root > 0 ? root : apid)"
        }
        lock.lock()
        if let t = activitySeen[sid], Date().timeIntervalSince(t) < 30 { lock.unlock(); return }
        if activitySeen.count > 4096 { activitySeen.removeAll() }
        activitySeen[sid] = Date()
        let o = owner
        lock.unlock()
        DispatchQueue.global(qos: .utility).async {
            _ = kai_session_activity_touch(sid, nil, Int64(Date().timeIntervalSince1970))
            guard let o else { return }
            let dir = String(cString: kai_session_activity_dir())
            chown(dir, o.uid, o.gid)
            chown(dir + "/" + sid + ".json", o.uid, o.gid)
        }
    }

    /// The session (and project) the storage extension recorded for this process
    /// instance, or empty if none / pidversion mismatch (reused pid).
    private func sessionFor(pid: pid_t, pidv: UInt32) -> (sid: String, project: String) {
        let home = ProcessInfo.processInfo.environment["HOME"] ?? NSHomeDirectory()
        guard let data = FileManager.default.contents(atPath: home + "/.kai/sessions/\(pid).json"),
              let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let fv = (o["pidversion"] as? NSNumber)?.uint32Value, fv == pidv
        else { return ("", "") }
        return (o["session"] as? String ?? "", o["project"] as? String ?? "")
    }

    /// Stage an async approval request for a blocked destination (deduped), so
    /// the user can approve it instead of the agent only seeing a dead socket.
    @discardableResult
    private func requestEgressApproval(pid: pid_t, pidv: UInt32, agent: String, dest: String,
                                       identity: String, hostKnown: Bool) -> String? {
        let key = "\(pid):\(dest)"
        if let last = pendingSeen[key], Date().timeIntervalSince(last) < 600 { return pendingIds[key] }
        if pendingSeen.count > 4096 { pendingSeen.removeAll(); pendingIds.removeAll() }
        pendingSeen[key] = Date()
        let home = ProcessInfo.processInfo.environment["HOME"] ?? NSHomeDirectory()
        let dir = home + "/.kai/pending"
        mkdir(dir, 0o700)
        let id = "net-\(pid)-\(pidv)-\(Int(Date().timeIntervalSince1970))"
        func esc(_ s: String) -> String {
            s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        }
        // The session (and its project, for the card's "session \"kai\"") the
        // storage wall recorded for this process, so the card can name it and a
        // "this session" approval binds to it.
        let sess = sessionFor(pid: pid, pidv: pidv)
        let sessFields = (sess.sid.isEmpty ? "" : "\"session\":\"\(esc(sess.sid))\",") +
                         (sess.project.isEmpty ? "" : "\"project\":\"\(esc(sess.project))\",")
        // Dogfood: the blocked process's command line (redacted), so the agent's
        // hook can say which MCP server failed to start.
        var cl = [CChar](repeating: 0, count: 600)
        let cmdField = kai_pid_cmdline(policy, Int32(pid), &cl, cl.count) == 1
            ? "\"cmd\":\"\(esc(String(cString: cl)))\"," : ""
        let json = "{\"id\":\"\(id)\",\"agent\":\"\(esc(agent))\",\"pid\":\(pid)," +
                   "\"pidversion\":\(pidv),\"strength\":1,\"resource\":\"\(esc(dest))\"," +
                   sessFields + cmdField + (identity.isEmpty ? "" : "\"identity\":\"\(esc(identity))\",") +
                   "\"hostKnown\":\(hostKnown),\"op\":\"connect\",\"ts\":\(Int(Date().timeIntervalSince1970))}"
        let fp = dir + "/" + id + ".json"
        let fd = open(fp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o600)   // holds a command line: the user's only
        if fd >= 0 { fchmod(fd, 0o600); let b = Array(json.utf8)
                     b.withUnsafeBytes { if let base = $0.baseAddress { _ = write(fd, base, b.count) } }
                     close(fd) }
        if let o = owner { chown(fp, o.uid, o.gid); chown(dir, o.uid, o.gid) }
        kai_grant_audit("requested", id, agent, dest, Int32(KAI_OP_CONNECT.rawValue),
                        "request", "egress awaiting approval")
        pendingIds[key] = id
        return id
    }

    /// A held connection's state: granted (a rule or an endpoint grant), kept
    /// blocked, and whether its card is still pending.
    func heldState(pending id: String, pid: pid_t, pidv: UInt32, agent: String, target: String)
        -> (grant: Bool, kept: Bool, pending: Bool) {
        lock.lock(); defer { lock.unlock() }
        let home = ProcessInfo.processInfo.environment["HOME"] ?? NSHomeDirectory()
        let pending = FileManager.default.fileExists(atPath: home + "/.kai/pending/" + id + ".json")
        var grant = false, kept = false
        let ident = identityLocked(pid: pid)
        if !ident.isEmpty, let gs = grantStore {
            var rid = [CChar](repeating: 0, count: 40)
            switch kai_approval_store_rule_session(gs, ident, target, Int32(KAI_OP_CONNECT.rawValue),
                                                   sessionFor(pid: pid, pidv: pidv).sid, &rid, rid.count) {
            case Int32(KAI_RULE_ALLOW): grant = true
            case Int32(KAI_RULE_KEEP_BLOCKED): kept = true
            default: break
            }
        }
        if !grant && !kept { grant = endpointGrantAllows(pid: pid, pidv: pidv, agent: agent, dest: target) }
        return (grant, kept, pending)
    }

    /// preview.3: a program Kai doesn't know talked to an AI service: one
    /// record per program (name and path only), off the flow's path.
    private var aiProgramsSeen = Set<String>()
    func noteAIProgram(pid: pid_t) {
        var exeBuf = [CChar](repeating: 0, count: 4096)
        kai_pid_exe(pid, &exeBuf, exeBuf.count)
        let exe = String(cString: exeBuf)
        lock.lock()
        let seen = exe.isEmpty || aiProgramsSeen.contains(exe)
        if !seen { if aiProgramsSeen.count > 2048 { aiProgramsSeen.removeAll() }; aiProgramsSeen.insert(exe) }
        lock.unlock()
        if seen { return }
        DispatchQueue.global(qos: .utility).async { [weak self] in
            var ident = [CChar](repeating: 0, count: 200)
            _ = kai_pid_code_identity(Int32(pid), &ident, ident.count)
            guard kai_ai_question_skip(exe, ident) == 0 else { return }
            var name = (exe as NSString).lastPathComponent
            if let r = exe.range(of: ".app/") { name = ((String(exe[..<r.lowerBound])) as NSString).lastPathComponent }
            var e = kai_audit_entry()
            "network".withCString { src in "ai-service".withCString { ev in "note".withCString { dec in
              "ai_service_program".withCString { rule in "\(name) talks to an AI service".withCString { det in
                exe.withCString { tgt in
                    e.source = src; e.event = ev; e.decision = dec; e.rule = rule; e.detail = det; e.target = tgt
                    _ = kai_audit_write(&e)
                }}}}}}
            guard let self else { return }
            self.lock.lock(); defer { self.lock.unlock() }
            if let o = self.owner, !self.auditPath.isEmpty {
                chown(self.auditPath, o.uid, o.gid)
                chown((self.auditPath as NSString).deletingLastPathComponent, o.uid, o.gid)
            }
        }
    }

    /// The outcome of a held connection, with how long it waited.
    func noteHeldOutcome(agent: String, target: String, allowed: Bool, waited: TimeInterval) {
        lock.lock(); defer { lock.unlock() }
        auditLocked(agent: agent, decision: allowed ? "allow" : "block", target: target,
                    detail: allowed ? String(format: "held %.1f s, then continued after your approval", waited)
                                    : String(format: "held %.1f s with no approval, then dropped", waited))
    }

    /// One audit record per agent+target+decision every 10 minutes, so a
    /// chatty tool can't flood the log.
    private func auditLocked(agent: String, decision: String, target: String, detail: String,
                             session: String = "", identity: String = "",
                             reason: String = KAI_REASON_NOT_ALLOWLISTED) {
        let key = "\(agent)|\(decision)|\(target)"
        if let last = recentLogs[key], Date().timeIntervalSince(last) < 600 { return }
        if recentLogs.count > 4096 { recentLogs.removeAll() }
        recentLogs[key] = Date()
        // Structured denial: reason code "not_on_allowlist" goes in `rule`, the
        // destination in `target`. Fixes the record that read "rule: <host>" as
        // if a rule matched -- no rule matched; the host was absent from the list.
        kai_denial_audit_ex("network", agent, decision, target, "connect",
                            reason, nil, detail,
                            session.isEmpty ? nil : session, identity.isEmpty ? nil : identity)
        // We run as root: keep the user's audit log owned by the user.
        if let o = owner, !auditPath.isEmpty {
            chown(auditPath, o.uid, o.gid)
            chown((auditPath as NSString).deletingLastPathComponent, o.uid, o.gid)
        }
        log.info("\(decision, privacy: .public) \(agent, privacy: .public) -> \(target, privacy: .public)")
    }

    // MARK: parsing helpers

    /// (address, port). IPv6 addresses come back in brackets so that
    /// "\(ip):\(port)" reads as [2606:4700::1]:443, not 2606:4700::1:443.
    static func endpoint(_ f: NEFilterSocketFlow) -> (String, String) {
        guard let e = f.remoteEndpoint as? NWHostEndpoint else { return ("?", "?") }
        return (e.hostname.contains(":") ? "[\(e.hostname)]" : e.hostname, e.port)
    }

    static func isIPLiteral(_ s: String) -> Bool {
        var v4 = in_addr(), v6 = in6_addr()
        return inet_pton(AF_INET, s, &v4) == 1 || inet_pton(AF_INET6, s, &v6) == 1
    }

    static func sni(_ data: Data) -> Found {
        var host = [CChar](repeating: 0, count: 256)
        let rc = data.withUnsafeBytes { raw -> Int32 in
            kai_tls_sni(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, &host, host.count)
        }
        switch rc {
        case 1: return .host(String(cString: host))
        case -1: return .needMore
        default: return .none
        }
    }

    static func httpHost(_ data: Data) -> Found {
        let text = String(decoding: data.prefix(4096), as: UTF8.self)
        guard let headEnd = text.range(of: "\r\n\r\n") else { return data.count < 4096 ? .needMore : .none }
        for line in text[..<headEnd.lowerBound].split(separator: "\r\n").dropFirst() {
            let parts = line.split(separator: ":", maxSplits: 1)
            if parts.count == 2, parts[0].lowercased() == "host" {
                var h = parts[1].trimmingCharacters(in: .whitespaces)
                if let colon = h.lastIndex(of: ":"), !h.contains("]") { h = String(h[..<colon]) }
                return h.isEmpty ? .none : .host(h.lowercased())
            }
        }
        return .none
    }
}
