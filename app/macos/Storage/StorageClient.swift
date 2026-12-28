// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// Kai's Endpoint Security client: the OS half of the storage wall.
//
// It authorizes the file operations an agent could use to read a secret or
// tamper with Kai, and hands the path(s) to the tested C engine
// (kai_path_protected). It holds no policy logic of its own.
//
// Overhead-reduction prototypes, selected by the KAI_STORAGE_FILTER env var
// (dev/benchmark only — NOT a user-facing mode):
//   none    (default) authorize every agent-attributable op; no muting.
//   process suppress filesystem auth events for processes POSITIVELY
//           classified as non-agent (es_mute_process_events), keeping their
//           lifecycle events so identity changes are still seen. Unknown and
//           unattributed processes are NEVER muted.
//   path    inverted target-path muting: only deliver events whose target is
//           under a concrete protected directory prefix. (Cannot express
//           glob protects like .env / *.pem anywhere — measured, not shipped.)
//
// Safety invariants held in every mode: lifecycle (EXEC/FORK/EXIT) is always
// delivered; every auth event is always answered; an unresolved path is
// allowed (a bug can't wedge I/O); only Kai's own code-signed processes are
// exempt; when storage protection is off we unsubscribe entirely.
//
// 2.0 Storage Wall slice (decisions in src/storage_wall.c, unit-tested):
// every non-Kai process is attributed Agent / Verified non-agent /
// Indeterminate; Agent and Indeterminate are denied the built-in protected
// set (an unknown process is no longer allowed by default). Until a policy
// loads the wall is up and denying (G5), health says "Starting", and a failed
// reload never turns it off. ES sequence gaps, restarts and missed deadlines
// are recorded. Records carry a fingerprint, never the path.
import EndpointSecurity
import Foundation
import KaiCore
import SystemConfiguration

final class StorageClient {
    enum Filter { case none, process, path }

    private var client: OpaquePointer?
    private var policy: OpaquePointer?            // kai_policy*
    private var mode = KAI_STORAGE_LOG
    private let lock = NSLock()
    // pid -> agent name, or "" meaning "checked, not an agent" (negative cache).
    private var agentCache: [pid_t: String] = [:]
    private var policyLoadedAt = Date.distantPast
    private var userUID: uid_t = 0
    private var userGID: gid_t = 0
    private var filter: Filter = .none
    private var fsSubscribed = false              // are the file auth events live?
    private var profiling = false                 // ES-handler timing profiler on?

    // MARK: 2.0 Storage Wall slice state (decisions live in src/storage_wall.c)
    // G5: no policy yet -> the built-in set is enforced (deny Agent and
    // Indeterminate) and health says "Starting", never "Protected".
    private var policyLoaded = false
    private var storageGroupsOff: UInt32 = 0      // §3 groups the person switched off (policy storage_off)
    private var esState = "starting"              // "connected" | "not_permitted" | "starting"
    private var seqState = kai_seq_state()        // global_seq_num gap tracking
    private var incompleteSessions = Set<String>()
    private var deadlineMisses: UInt64 = 0
    private var lastDeadlineAudit = Date.distantPast
    // pid -> (pidversion, attribution, anchor, system service): lineage verdicts
    private var attrCache: [pid_t: (pidv: UInt32, attr: Int32, system: Bool)] = [:]
    private var identityAllowList = ""            // ~/.kai/storage-allow, refreshed off the hot path
    private var sliceRecordSeen: [String: Date] = [:]   // dedupe allow+record events
    /// This extension's own build, so Kai can tell an update really arrived.
    private static let build = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? ""
    private static let runMarker = "/var/run/kai-storage.run"   // cleared by a reboot
    // 2.0 §2 taint window: an agent's osascript/open/automator/shortcuts/launchctl
    // makes the target app's new children Agent for 5 s (kai_taint_*).
    private var taint: kai_taint_table = { var t = kai_taint_table(); kai_taint_init(&t); return t }()
    private var taintedPids: [pid_t: String] = [:]   // pid -> agent, inherited at fork, kept across exec
    /// preview.3 (recognise every agent): processes an agent's name tag
    /// (AI_AGENT, CLAUDECODE, CURSOR_AGENT, ... read at exec) marked Agent,
    /// with their children and the untagged parent that started them (never
    /// a shell, terminal, editor, launchd or login). Adds protection only:
    /// never a login's owner (that's signature or install path).
    private var tagAgents: [pid_t: String] = [:]
    /// 2.0 ".env: use, not see": processes running under a verified kai-mask
    /// (Team ID + exact signing id) -> that kai-mask's pid (the root), inherited
    /// at fork, kept across exec. The root itself maps to itself.
    private var maskedPids: [pid_t: pid_t] = [:]
    /// preview.2: per kai-mask root, each .env it opened -> (mtime ns, size) of
    /// the version it read. Its commands may read only those, unchanged.
    private var maskFiles: [pid_t: [String: (mtime: Int64, size: Int64)]] = [:]
    /// preview.3: running kai-mask copies (the root and the copies it forks to
    /// keep filtering a background app's output) -> their root. A root's
    /// .env permission lasts while any of its copies runs; when the last one
    /// ends (kai-mask died or finished), the permission ends.
    private var maskImages: [pid_t: pid_t] = [:]
    /// preview.3: a verified kai-mask `--env-add <file>` run -> that file.
    private var envAddTarget: [pid_t: String] = [:]
    private var pidSid: [pid_t: String] = [:]        // pid -> signing id (parents of new processes)

    // Mirror of enum kai_prof_stage (kai.h), as Int32 so we don't depend on how
    // the C enum imports. Stage timings feed the lock-free C aggregator.
    private enum ProfStage: Int32 { case total = 0, classify, path, policy, respond, deadline }
    private static let timebase: mach_timebase_info_data_t = {
        var t = mach_timebase_info_data_t(); mach_timebase_info(&t); return t
    }()
    @inline(__always) private func nowTicks() -> UInt64 { mach_absolute_time() }
    @inline(__always) private func ticksToNs(_ d: UInt64) -> UInt64 {
        d &* UInt64(StorageClient.timebase.numer) / UInt64(StorageClient.timebase.denom)
    }
    @inline(__always) private func prof(_ s: ProfStage, _ t0: UInt64, _ t1: UInt64) {
        kai_prof_record(s.rawValue, ticksToNs(t1 &- t0))
    }

    /// Does this open() carry write intent? Read-only opens of an agent's own
    /// hook config are allowed; writes to it are blocked (anti-tamper).
    @inline(__always) private func openIsWrite(_ fflag: Int32) -> Bool {
        // ES open.fflag is in the kernel FREAD/FWRITE convention, where a
        // read-only open (O_RDONLY) has the FWRITE bit clear. Classifying it
        // with O_ACCMODE flags every read as a write — the S0 incident, which
        // blocked Kai's own policy read. One source of truth in libkai.
        kai_open_is_write(fflag) != 0
    }

    // Filesystem auth events the wall authorizes. ES_EVENT_TYPE_AUTH_READDIR
    // exists (verified in the SDK), so directory enumeration is authorized in
    // its own right, not only via AUTH_OPEN of the directory.
    private let fileEvents: [es_event_type_t] = [
        ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_CREATE, ES_EVENT_TYPE_AUTH_RENAME,
        ES_EVENT_TYPE_AUTH_UNLINK, ES_EVENT_TYPE_AUTH_TRUNCATE, ES_EVENT_TYPE_AUTH_LINK,
        ES_EVENT_TYPE_AUTH_CLONE, ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
        ES_EVENT_TYPE_AUTH_COPYFILE,   // copying a secret out
        ES_EVENT_TYPE_AUTH_READDIR,    // enumerating a protected directory
        ES_EVENT_TYPE_AUTH_EXEC,       // 2.0: token-printing commands, taint triggers (authorizeExec)
        ES_EVENT_TYPE_NOTIFY_CLOSE,    // 2.0.1: a key file an agent's program finished writing
    ]
    private let lifecycleEvents: [es_event_type_t] = [
        ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXIT,
        ES_EVENT_TYPE_NOTIFY_TRACE, ES_EVENT_TYPE_NOTIFY_GET_TASK,   // 2.0.1: something took hold of a tool (ToolProof)
    ]
    private let tools = ToolProof()

    var modeName: String { mode == KAI_STORAGE_BLOCK ? "block" : "log" }

    /// The console user's home. getenv, not ProcessInfo.environment: that copies
    /// the whole environment into a dictionary on every call.
    private func homeDir() -> String { getenv("HOME").map { String(cString: $0) } ?? NSHomeDirectory() }

    // MARK: diagnostics (dev build only; root has no readable logs here)
    private func dlog(_ s: String) {
        let line = ISO8601DateFormatter().string(from: Date()) + " " + s + "\n"
        writeFileNoFollow("/tmp/kai-storage.log", Array(line.utf8), append: true)
    }

    /// Write bytes to a fixed path owned by this root process in a world-
    /// writable directory, refusing to follow a symlink an attacker may have
    /// planted there (O_NOFOLLOW on the final component) and setting the mode
    /// through the descriptor, never a path that could be redirected between
    /// calls. Used for both the diagnostic log and the timing snapshot.
    private func writeFileNoFollow(_ path: String, _ bytes: [UInt8], append: Bool) {
        var flags = O_WRONLY | O_CREAT | O_NOFOLLOW
        flags |= append ? O_APPEND : O_TRUNC
        let fd = open(path, flags, 0o644)
        if fd < 0 { return }                       // ELOOP if a symlink is there
        fchmod(fd, 0o644)
        bytes.withUnsafeBytes { raw in
            if let base = raw.baseAddress, raw.count > 0 { _ = write(fd, base, raw.count) }
        }
        close(fd)
    }

    // MARK: lifecycle

    func start() {
        // 2.0 early boot (NSEndpointSecurityEarlyBoot): macOS holds third-party
        // launches until this client subscribes, under ES deadlines. So connect
        // and subscribe FIRST, before any slow framework (SystemConfiguration,
        // file I/O, date formatting). G5: with no policy yet the wall is up and
        // denying the built-in set to Agent and Indeterminate ("Starting").
        // The one thing before it: someone already logged in is adopted first,
        // or the first file event would be checked with root's home.
        adoptConsoleUser()
        connect()
        recordStart()
        // A launchd system extension inherits no shell env, so the dev/benchmark
        // selector is read from a file the user controls: ~/.kai/storage_filter
        // containing one word (none | process | path). Default: none.
        let home = homeDir()
        let sel = (try? String(contentsOfFile: home + "/.kai/storage_filter", encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        switch sel {
        case "process": filter = .process
        case "path": filter = .path
        default: filter = .none
        }
        // Dev/benchmark ES-handler profiler: on only when ~/.kai/storage_timing
        // exists (a file, since a launchd sysext inherits no env). Default OFF,
        // separate from the filter selector above, never auto-enabled.
        profiling = FileManager.default.fileExists(atPath: home + "/.kai/storage_timing")
        kai_prof_reset(); kai_prof_set_enabled(profiling ? 1 : 0)
        // G5 fail-safe: connect (and subscribe) BEFORE the policy loads, so
        // there is no window where the wall is up but allowing everything.
        // Until a policy loads, the built-in set is denied to Agent and
        // Indeterminate processes and health says "Starting".
        if filter == .path, let c = client { setupPathMuting(c) }
        reloadPolicy(force: true)
        dlog("start: euid=\(geteuid()) adoptedUID=\(userUID) mode=\(modeName) filter=\(filter) profiling=\(profiling) policyLoaded=\(policyLoaded)")
        scheduleTimingExport()
        #if KAI_STORAGE_ENFORCE
        openGrantStore()
        _ = kai_sessions_prune_delegated()   // older builds gave delegated processes sessions
        giveRegistryToUser()   // records an older build left root-owned
        #endif
        scheduleHealth()
        schedulePause()
    }

    /// Write a measured-health snapshot every 5s, OFF the hot path, so `kai
    /// status` can show OBSERVED state (is the extension actually running, in
    /// which mode, enforcing, which grant generation) distinct from configured
    /// state. World-readable timing-only JSON; no paths or secrets.
    private func scheduleHealth() {
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 5) { [weak self] in
            guard let self else { return }
            self.writeHealth()
            self.scheduleHealth()
        }
    }
    /// 2.0.1: a pause starts, and ends, within a second (one small file read).
    private func schedulePause() {
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 1) { [weak self] in
            guard let self else { return }
            self.pausedStorage = kai_wall_paused("storage", Int64(Date().timeIntervalSince1970)) != 0
            self.schedulePause()
        }
    }

    private var pausedStorage = false   // refreshed off the hot path (health timer)
    private var pausedSessions = Set<String>()   // S6: per-session pause, refreshed off the hot path

    // MARK: lifecycle (L3/L4) and safety valve (ship-live §1), refreshed off the hot path
    private var stateOff = false           // the app's signed Off marker: allow all, record nothing
    private var appMissing = false         // no app heartbeat for 30 s while a user is logged in
    private var appMissingSince: Int64 = 0
    private var valve: kai_valve = { var v = kai_valve(); kai_valve_init(&v); return v }()
    private var lastCPU: (wall: Double, cpu: Double)? = nil
    private var lastP50 = 0.0, lastP99 = 0.0, lastCPUPct = 0.0

    /// Lifecycle and valve state, once per health tick. Records a change with
    /// its numbers (never a path or a process).
    private func refreshLifecycle(now: Int64, deadlineMissesTotal: UInt64) {
        let off = kai_state_off() != 0
        if off != stateOff {
            stateOff = off
            dlog("state: \(off ? "Off (allow all, record nothing)" : "On")")
        }
        // The app's heartbeat. "Logged in" = the console user this extension adopted.
        let missing = userUID != 0 && kai_app_missing(now) != 0
        if missing != appMissing {
            appMissing = missing
            if missing {
                appMissingSince = now
                _ = kai_audit("storage", "lifecycle", "note", "app_missing",
                              "Kai's app isn't running. Files protection stays on.")
            } else {
                _ = kai_audit("storage", "lifecycle", "note", "app_back",
                              "Kai's app is back after \(max(0, now - appMissingSince)) s.")
            }
            giveAuditToUser()
        }
        // Self-measurement: rolling p99 response time, CPU, deadline misses.
        var ru = rusage()
        getrusage(RUSAGE_SELF, &ru)
        let cpu = Double(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) +
                  Double(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1e6
        let wall = Date().timeIntervalSince1970
        var cpuPct = 0.0
        if let l = lastCPU, wall > l.wall { cpuPct = (cpu - l.cpu) / (wall - l.wall) * 100.0 }
        lastCPU = (wall, cpu)
        let p99 = kai_lat_p99_ms(now), p50 = kai_lat_p50_ms(now)
        let day = (now + Int64(TimeZone.current.secondsFromGMT())) / 86400
        lock.lock()
        let changed = kai_valve_tick(&valve, now, day, p99, cpuPct, deadlineMissesTotal) == 1
        let v = valve
        lastP50 = p50; lastP99 = p99; lastCPUPct = cpuPct
        lock.unlock()
        if changed {
            let reason = withUnsafeBytes(of: v.last_reason) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
            let nums = String(format: "p99 %.1f ms, CPU %.0f%%, deadline misses %llu", v.last_p99_ms, v.last_cpu_pct, deadlineMissesTotal)
            switch v.mode {
            case Int32(KAI_VALVE_PROTECT):
                _ = kai_audit("storage", "lifecycle", "note", "valve_protect", "Kai's file checks were slow before; watching their speed again. Protection stayed on.")
            case Int32(KAI_VALVE_STUCK):
                _ = kai_audit("storage", "lifecycle", "note", "valve_stuck",
                              "Kai's file checks were slow a third time today (\(reason): \(nums)). Protection stayed on.")
            default:
                _ = kai_audit("storage", "lifecycle", "note", "valve_degraded",
                              "Kai's file checks were slow (\(reason): \(nums)). Protection stayed on.")
            }
            giveAuditToUser()
        }
    }

    /// The valve's part of the health JSON and Copy diagnostics: numbers only.
    private func valveJSON(now: Int64) -> String {
        lock.lock(); let v = valve, missing = appMissing, off = stateOff
        let p50 = lastP50, p99 = lastP99, cpu = lastCPUPct; lock.unlock()
        let reason = withUnsafeBytes(of: v.last_reason) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
        let mode = v.mode == Int32(KAI_VALVE_STUCK) ? "stuck" : v.mode == Int32(KAI_VALVE_DEGRADED) ? "degraded" : "protect"
        let state = off ? "Off" : String(cString: kai_state_word(kai_state_current(now)))
        return "\"state\":\"\(state)\",\"app_missing\":\(missing)," +
               "\"valve\":{\"mode\":\"\(mode)\",\"degrades_today\":\(v.degrades_today)," +
               "\"degraded_until\":\(v.degraded_until),\"last_at\":\(v.last_at),\"last_reason\":\"\(reason)\"," +
               String(format: "\"last_p99_ms\":%.2f,\"last_cpu_pct\":%.1f},", v.last_p99_ms, v.last_cpu_pct) +
               String(format: "\"auth_p50_ms\":%.3f,\"auth_p99_ms\":%.3f,\"cpu_pct\":%.1f,", p50, p99, cpu) +
               "\"auth_count_60s\":\(kai_lat_count(now)),"
    }

    private func writeHealth() {
        let now = Int64(Date().timeIntervalSince1970)
        // Started before anyone logged in (a restart): take over that person's
        // policy, grants and records as soon as someone does.
        if userUID == 0 {
            adoptConsoleUser()
            if userUID != 0 {
                reloadPolicy(force: true)
                #if KAI_STORAGE_ENFORCE
                openGrantStore()
                giveRegistryToUser()
                #endif
                dlog("login: adoptedUID=\(userUID) mode=\(modeName) policyLoaded=\(policyLoaded)")
            }
        }
        pausedStorage = kai_wall_paused("storage", now) != 0
        lock.lock(); let dm = deadlineMisses; lock.unlock()
        refreshLifecycle(now: now, deadlineMissesTotal: dm)
        flushRepeats(now: now)
        #if KAI_STORAGE_ENFORCE
        // Refresh the paused-session set from the current sessions (bounded file
        // reads, off the hot path — authorize() only consults the cached set).
        lock.lock(); let sids = Set(sessions.values.map { $0.sid }); lock.unlock()
        var paused = Set<String>()
        for sid in sids where !sid.isEmpty {
            if sid.withCString({ kai_session_paused($0, now) }) != 0 { paused.insert(sid) }
        }
        lock.lock(); pausedSessions = paused; lock.unlock()
        #endif
        var enforcing = false
        var gen: UInt = 0
        var pausedList = ""
        #if KAI_STORAGE_ENFORCE
        // What this wall has APPLIED: the UI shows a pause as active only once
        // it is listed here (until then, "Pausing…"). Session ids are UUIDs.
        lock.lock(); pausedList = pausedSessions.sorted().map { "\"\($0)\"" }.joined(separator: ","); lock.unlock()
        enforcing = (mode == KAI_STORAGE_BLOCK)
        if let gs = grantStore { gen = kai_approval_store_generation(gs) }
        #endif
        // B4: which policy this wall runs, so status can tell current from stale.
        var fp = [CChar](repeating: 0, count: 16)
        kai_policy_fingerprint(&fp, fp.count)
        // 2.0 slice: retry a policy that hasn't loaded (fail-safe until then),
        // refresh the identity allows, and clear a sequence gap the person
        // acknowledged (touch ~/.kai/storage-gap-ack; Repair will do it).
        if !policyLoaded { reloadPolicy(force: true) }
        let home = homeDir()
        let allow = (try? String(contentsOfFile: home + "/.kai/storage-allow", encoding: .utf8)) ?? ""
        lock.lock(); identityAllowList = allow; lock.unlock()
        if let at = (try? FileManager.default.attributesOfItem(atPath: home + "/.kai/storage-gap-ack"))?[.modificationDate] as? Date {
            lock.lock()
            if seqState.gap_open != 0 && Int64(at.timeIntervalSince1970) >= seqState.gap_since {
                kai_seq_clear(&seqState); incompleteSessions.removeAll()
                lock.unlock()
                _ = kai_audit("storage", "lifecycle", "note", "seq_gap_cleared", "missed file events acknowledged")
            } else { lock.unlock() }
        }
        lock.lock()
        var hin = kai_sw_health_in(es_connected: esState == "connected" ? 1 : 0,
                                   not_permitted: esState == "not_permitted" ? 1 : 0,
                                   policy_loaded: policyLoaded ? 1 : 0, mode: Int32(mode.rawValue),
                                   gap_open: seqState.gap_open, paused: pausedStorage ? 1 : 0, limited: 0)
        let gaps = seqState.gaps, missed = seqState.missed_total, gapOpen = seqState.gap_open != 0
        let incomplete = incompleteSessions.sorted().map { "\"\($0)\"" }.joined(separator: ",")
        let dmiss = deadlineMisses
        let selfB = routineSelfBlocks
        lock.unlock()
        var tone: Int32 = 0
        let healthWord = String(cString: kai_sw_health_text(&hin, &tone))
        let json = "{\"wall\":\"storage\",\"build\":\"\(Self.build)\",\"mode\":\"\(modeName)\",\"enforcing\":\(enforcing)," +
                   "\"health\":\"\(healthWord)\",\"tone\":\(tone),\"policy_loaded\":\(policyLoaded)," +
                   "\"es\":\"\(esState)\",\"seq_gaps\":\(gaps),\"missed_events\":\(missed)," +
                   "\"gap_open\":\(gapOpen),\"incomplete_sessions\":[\(incomplete)]," +
                   "\"deadline_misses\":\(dmiss),\"routine_self_blocks\":\(selfB),\"default_on\":\(kai_sw_default_on() != 0)," +
                   "\"test_home\":\(kai_sw_test_home() != nil)," +
                   "\"policy\":\"\(String(cString: fp))\"," +
                   "\"filter\":\"\(filter)\",\"grant_generation\":\(gen)," +
                   "\"paused\":\(pausedStorage),\"paused_sessions\":[\(pausedList)]," +
                   valveJSON(now: now) +
                   "\"ts\":\(Int(Date().timeIntervalSince1970))}"
        writeFileNoFollow("/tmp/kai-storage-health.json", Array(json.utf8), append: false)
    }

    #if KAI_STORAGE_ENFORCE
    // MARK: Scoped Approvals (M4) — grants can allow a SOFT-protected op when a
    // valid, human-approved grant matches. Active only when an approval key
    // exists (otherwise nil => no behaviour change: protected still denies).
    private var grantStore: OpaquePointer?            // kai_approval_store*
    private var approvalKeyInstalled = false
    private var pendingSeen = Set<String>()           // dedup approval requests

    private func openGrantStore() {
        let first = grantStore == nil   // opened again at login; the reload timer runs once
        // Open the authorization snapshot ALWAYS (even with no key): it is the
        // single coherent (policy + grants) snapshot, reloaded atomically, that
        // both the protect gate and the grant decision read -- so there is no
        // self.policy/grant-policy divergence, and a protect rule added after
        // start IS enforced. Without a key, grants simply can't be honored
        // (HMAC can't verify), so the store is policy-only.
        let home = homeDir()
        let gdir = home + "/.kai/grants"
        let key = FileManager.default.contents(atPath: home + "/.kai/approval.key") ?? Data()
        if key.count != 32 {
            grantStore = kai_approval_store_open_ro(nil, gdir, nil, 0, 2)   // the app alone writes grants
            dlog("grants: store opened policy-only (no approval key; grants not honored)")
        } else {
            key.withUnsafeBytes { raw in
                if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                    grantStore = kai_approval_store_open_ro(nil, gdir, base, key.count, 2)
                }
            }
            approvalKeyInstalled = grantStore != nil
            dlog("grants: store opened with approval key")
        }
        if first && grantStore != nil { scheduleGrantReload() }
    }

    /// Re-read policy+grants on a timer (the store debounces the re-stat), so a
    /// new/revoked grant reaches the running wall without a restart. Off the ES
    /// hot path; the store itself is thread-safe.
    private func scheduleGrantReload() {
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 2) { [weak self] in
            guard let self, let gs = self.grantStore else { return }
            // The app creates the key on the first approval click. The store
            // may have started policy-only; install that key off the AUTH path
            // so the first approved retry works without restarting the wall.
            if !self.approvalKeyInstalled {
                let home = homeDir()
                if let key = FileManager.default.contents(atPath: home + "/.kai/approval.key"), key.count == 32 {
                    let installed = key.withUnsafeBytes { raw -> Bool in
                        guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return false }
                        return kai_approval_store_install_key(gs, base, key.count) == 1
                    }
                    if installed { self.approvalKeyInstalled = true; self.dlog("grants: first approval key installed") }
                }
            }
            _ = kai_approval_store_reload(gs, 0)
            self.scheduleGrantReload()
        }
    }

    private func opCode(_ op: String) -> Int32 {
        switch op { case "open", "readdir": return 0 /* read */ default: return 1 /* write */ }
    }

    /// Does a valid, human-approved grant allow this exact op? The store refuses
    /// to honor a grant for an un-exemptable control path, verifies the HMAC,
    /// checks expiry, binds identity to pid+pidversion, and consumes one-shots.
    private func grantAllows(_ proc: UnsafeMutablePointer<es_process_t>,
                             path p: String, agent: String, opStr: String) -> Bool {
        guard let gs = grantStore else { return false }
        let flags = proc.pointee.codesigning_flags
        let strong = (flags & 0x1) != 0 && (flags & 0x2) == 0  // valid, non-adhoc
        let subjStrength: Int32 = strong ? 2 : 1               // strong : medium
        let token = proc.pointee.audit_token
        let sess = sessionFor(pid(proc), UInt32(token.val.7))
        var ok = false
        var why = [CChar](repeating: 0, count: 256)
        agent.withCString { ap in sess.sid.withCString { sp in sess.project.withCString { pp in
            var subj = kai_grant_subject(pid: pid(proc), pidversion: UInt64(token.val.7),
                                         agent: ap, strength: subjStrength,
                                         session_id: sp, project: pp)
            let now = Int64(Date().timeIntervalSince1970)
            ok = kai_approval_store_decide(gs, p, nil, opCode(opStr), &subj, now, &why, why.count) == 1
        }}}
        return ok
    }

    /// Stage an approval request for the app to surface (async; the ES callback
    /// is never held). Deduped per (pid, op, path). Only KAI-verified fields are
    /// recorded — the agent name is Kai's classification, not agent-supplied.
    private func requestApproval(_ proc: UnsafeMutablePointer<es_process_t>,
                                 path p: String, agent: String, opStr: String, rule: String) {
        let dkey = "\(pid(proc)):\(opStr):\(p)"
        lock.lock()
        let seen = pendingSeen.contains(dkey)
        if !seen { if pendingSeen.count > 4096 { pendingSeen.removeAll() }; pendingSeen.insert(dkey) }
        lock.unlock()
        if seen { return }
        let home = homeDir()
        let dir = home + "/.kai/pending"
        mkdir(dir, 0o700)
        let token = proc.pointee.audit_token
        let id = "\(pid(proc))-\(UInt64(token.val.7))-\(Int(Date().timeIntervalSince1970))"
        let flags = proc.pointee.codesigning_flags
        let strength = ((flags & 0x1) != 0 && (flags & 0x2) == 0) ? 2 : 1   // strong : medium
        func esc(_ s: String) -> String {
            s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        }
        // Override tier + a plain explanation of the resource class (e.g. the
        // trust store) so the decision card can state what the write changes.
        let tierEnum = rule.withCString { kai_override_tier($0) }
        let tier: Int
        switch tierEnum {
        case KAI_TIER_NEVER: tier = 4
        case KAI_TIER_BREAKGLASS: tier = 3
        case KAI_TIER_OVERRIDE: tier = 2
        default: tier = 1
        }
        let noteC = rule.withCString { kai_rule_explanation($0) }
        let note = noteC != nil ? String(cString: noteC!) : ""
        let noteField = note.isEmpty ? "" : "\"note\":\"\(esc(note))\","
        // The ES session this request belongs to, so "this session" grants bind
        // to it (and cover its whole tree).
        var sessionField = ""
        #if KAI_STORAGE_ENFORCE
        let sess = sessionFor(pid(proc), UInt32(token.val.7))
        if !sess.sid.isEmpty { sessionField = "\"session\":\"\(esc(sess.sid))\"," }
        if !sess.project.isEmpty { sessionField += "\"project\":\"\(esc(sess.project))\"," }
        #endif
        // The program itself, by name and verified signing identity (never a path).
        let procName = (path(proc.pointee.executable) as NSString).lastPathComponent
        let signed = strength == 2 && !esString(proc.pointee.team_id).isEmpty
            ? "\(esString(proc.pointee.signing_id)) (\(esString(proc.pointee.team_id)))"
            : (strength == 2 && proc.pointee.is_platform_binary ? "\(esString(proc.pointee.signing_id)) (Apple)" : "")
        let procField = "\"process\":\"\(esc(procName))\",\"processSigned\":\"\(esc(signed))\","
        let json = "{\"id\":\"\(id)\",\"agent\":\"\(esc(agent))\",\"pid\":\(pid(proc))," +
                   "\"pidversion\":\(UInt64(token.val.7)),\"strength\":\(strength)," +
                   "\"resource\":\"\(esc(p))\",\"op\":\"\(esc(opStr))\",\"tier\":\(tier)," +
                   noteField + sessionField + procField +
                   "\"ts\":\(Int(Date().timeIntervalSince1970))}"
        let fp = dir + "/" + id + ".json"
        writeFileNoFollow(fp, Array(json.utf8), append: false)
        if userUID >= 501 { chown(fp, userUID, userGID); chown(dir, userUID, userGID) }
        kai_grant_audit("requested", id, agent, p, opCode(opStr), "request",
                        tier == 4 ? "always protected (card shown)" : "awaiting approval")
    }

    // MARK: M1.2 session identity
    // A session id is minted at a recognized agent's ROOT exec (keyed on its
    // audit token), inherited by children, and written to a shared file the
    // network extension can read -- so "Allow for this session" covers the
    // child processes (ssh, node) that actually open files/connections.
    // pidv binds the cache entry to the exact process generation: a reused pid
    // must not inherit the prior process's session (Item 6 - grant isolation).
    private var sessions: [pid_t: (sid: String, project: String, pidv: UInt32)] = [:]
    private var sessionRoots: [pid_t: String] = [:]   // root pid -> sid, for root-exit end (S1)

    private func cwdOf(_ p: pid_t) -> String {
        var info = proc_vnodepathinfo()
        let sz = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        guard proc_pidinfo(p, PROC_PIDVNODEPATHINFO, 0, &info, sz) > 0 else { return "" }
        return withUnsafeBytes(of: &info.pvi_cdir.vip_path) { raw in
            guard let base = raw.bindMemory(to: CChar.self).baseAddress else { return "" }
            return String(cString: base)
        }
    }

    private func sessionPath(_ p: pid_t) -> String {
        let home = homeDir()
        return home + "/.kai/sessions/\(p).json"
    }

    private func writeSessionFile(pid p: pid_t, pidv: UInt32, sid: String, project: String) {
        let home = homeDir()
        let dir = home + "/.kai/sessions"
        mkdir(dir, 0o700)
        func esc(_ s: String) -> String {
            s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        }
        let json = "{\"pid\":\(p),\"pidversion\":\(pidv),\"session\":\"\(esc(sid))\"," +
                   "\"project\":\"\(esc(project))\"}"
        writeFileNoFollow(sessionPath(p), Array(json.utf8), append: false)
        if userUID >= 501 { chown(sessionPath(p), userUID, userGID); chown(dir, userUID, userGID) }
    }

    /// Mint (root) or inherit (child) a session for an agent process `proc`.
    /// A ROOT exec (no session inherited from the parent) also creates the
    /// registry record (S1); descendants only inherit it.
    private func mintSession(_ proc: UnsafeMutablePointer<es_process_t>, agent: String) {
        let p = pid(proc)
        let ppid = proc.pointee.ppid
        let pidv = UInt32(proc.pointee.audit_token.val.7)
        // A "(delegated)" process (its RESPONSIBLE process is an agent, e.g. a
        // helper launchd started for it) never owns a session: it joins the
        // responsible agent's session, or has none if that can't be found.
        if agent.hasSuffix(" (delegated)") {
            let rp = pidOf(proc.pointee.responsible_audit_token)
            lock.lock()
            let s = sessions[rp]
            if let s { sessions[p] = (s.sid, s.project, pidv) }
            lock.unlock()
            if let s { writeSessionFile(pid: p, pidv: pidv, sid: s.sid, project: s.project) }
            return
        }
        lock.lock()
        var inherited = sessions[ppid]
        let pol = policy
        lock.unlock()
        // Phase A item 5: no session from the parent means the agent started
        // before the wall (its root exec was never seen). Key the session to
        // the agent's ROOT - the topmost same-agent ancestor, the pid the
        // session scan reports - not to this child, so the registry matches
        // Agent Control (and Pause reaches it) instead of a session per shell.
        var rootPid = p, rootPidv = pidv
        if inherited == nil {
            let r = agent.withCString { kai_agent_root_pid(pol, Int32(p), $0) }
            if r > 0 && r != p { rootPid = pid_t(r); rootPidv = 0 }  // generation pinned on its first event
        }
        lock.lock()
        if inherited == nil && rootPid != p { inherited = sessions[rootPid] }
        let entry: (sid: String, project: String) =
            inherited.map { ($0.sid, $0.project) } ?? (UUID().uuidString, cwdOf(rootPid))
        if sessions.count > 8192 { sessions.removeAll() }
        sessions[p] = (entry.sid, entry.project, pidv)
        let isRoot = inherited == nil
        if isRoot {
            sessionRoots[rootPid] = entry.sid
            if rootPid != p { sessions[rootPid] = (entry.sid, entry.project, rootPidv) }
        }
        lock.unlock()
        writeSessionFile(pid: p, pidv: pidv, sid: entry.sid, project: entry.project)
        if isRoot {
            let now = Int64(Date().timeIntervalSince1970)
            _ = entry.sid.withCString { sidC in agent.withCString { agentC in
                entry.project.withCString { projC in
                    kai_session_record(sidC, agentC, "", Int32(rootPid), UInt64(rootPidv), projC, "", now)
                }
            }}
            giveRegistryToUser(sid: entry.sid)
        }
    }

    /// libkai writes registry records as this (root) process, 0600 in a 0700
    /// dir, so the user's `kai sessions` and the app couldn't read any of them:
    /// every session fell back to its scan- id and Pause was never available,
    /// and the app couldn't write its pause markers there either. Hand the dir
    /// and the record to the console user, like the per-pid session files.
    /// (The storage wall still bars agent-tree writes to the control store.)
    private func giveRegistryToUser(sid: String? = nil) {
        guard userUID >= 501 else { return }
        let dir = String(cString: kai_session_dir())
        chown(dir, userUID, userGID)
        if let sid { chown(dir + "/" + sid + ".json", userUID, userGID); return }
        for f in (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? [] {
            chown(dir + "/" + f, userUID, userGID)
        }
    }

    /// Agent Control "working": record that a session ran a command (a hook is
    /// an exec of `kai hook`, so it counts too) in the folder it ran in. At
    /// most once per 30 s per session+folder, written off the ES handler.
    private var activitySeen: [String: Date] = [:]
    /// Any agent event counts (a command, a hook = prompt or tool call, a file
    /// event), credited by SESSION. With no Kai session for the process (the
    /// wall restarted under a running agent, e.g. a Cursor hook forked from a
    /// helper the wall never saw), credit the agent root's "pid-<root>" key
    /// instead of creating a session. `withFolder` also records the working
    /// folder (exec only; file events are hot).
    private func noteActivity(_ proc: UnsafeMutablePointer<es_process_t>, withFolder: Bool = true) {
        let p = pid(proc)
        var sid = sessionFor(p, UInt32(proc.pointee.audit_token.val.7)).sid
        let quick = sid + "|q"                     // cheap throttle before any proc lookups
        lock.lock()
        if !sid.isEmpty, let t = activitySeen[quick], Date().timeIntervalSince(t) < 30 { lock.unlock(); return }
        let pol = policy
        lock.unlock()
        if sid.isEmpty {
            var name = [CChar](repeating: 0, count: 64)
            var apid: Int32 = 0
            guard kai_process_agent(pol, p, &name, name.count, &apid) == 1 else { return }
            let root = kai_agent_root_pid(pol, apid, name)
            let r = root > 0 ? root : apid
            lock.lock(); let rs = sessions[pid_t(r)]?.sid; lock.unlock()
            sid = rs ?? "pid-\(r)"
        }
        let cwd = withFolder ? cwdOf(p) : ""
        let key = sid + "|" + cwd
        lock.lock()
        if let t = activitySeen[key], Date().timeIntervalSince(t) < 30 { lock.unlock(); return }
        if activitySeen.count > 4096 { activitySeen.removeAll() }
        activitySeen[key] = Date()
        activitySeen[sid + "|q"] = Date()
        lock.unlock()
        let uid = userUID, gid = userGID
        DispatchQueue.global(qos: .utility).async {
            let now = Int64(Date().timeIntervalSince1970)
            _ = kai_session_activity_touch(sid, cwd.isEmpty ? nil : cwd, now)
            guard uid >= 501 else { return }
            let dir = String(cString: kai_session_activity_dir())
            chown(dir, uid, gid)
            chown(dir + "/" + sid + ".json", uid, gid)
        }
    }

    /// Phase A item 5: an agent process with no session yet (it, or its agent,
    /// predates the wall and never exec'd under it) gets one on its first event.
    private func ensureSession(_ proc: UnsafeMutablePointer<es_process_t>, agent: String) {
        lock.lock(); let has = sessions[pid(proc)] != nil; lock.unlock()
        if !has { mintSession(proc, agent: agent) }
    }

    private func sessionFor(_ p: pid_t, _ livePidv: UInt32 = 0) -> (sid: String, project: String) {
        lock.lock(); defer { lock.unlock() }
        guard let e = sessions[p] else { return ("", "") }
        // An agent root keyed before Kai saw it run has no generation yet: pin
        // it to the first live one (a later reuse of the pid then mismatches).
        if e.pidv == 0 && livePidv != 0 {
            sessions[p] = (e.sid, e.project, livePidv)
            return (e.sid, e.project)
        }
        // A reused pid whose live generation differs from the cached one is a
        // different process: it gets NO session (so no cross-session grant).
        if livePidv != 0 && e.pidv != livePidv { return ("", "") }
        return (e.sid, e.project)
    }

    private func dropSession(_ p: pid_t) {
        lock.lock()
        sessions[p] = nil
        let rootSid = sessionRoots[p]      // non-nil only when the ROOT exits
        if rootSid != nil { sessionRoots[p] = nil }
        lock.unlock()
        unlink(sessionPath(p))
        if let sid = rootSid {             // end the session at root exit (S1)
            let now = Int64(Date().timeIntervalSince1970)
            _ = sid.withCString { kai_session_end($0, now) }
            tools.endSession(sid)
            giveRegistryToUser(sid: sid)   // the end rewrites the record (root-owned again)
        }
    }
    #endif

    /// Snapshot the aggregate timing to a world-readable JSON file every few
    /// seconds, OFF the ES hot path (utility queue) — the authorization
    /// callback itself never does disk I/O for profiling. The file holds only
    /// timing numbers (no paths, no process names), so exporting it touches no
    /// protected user data.
    private func scheduleTimingExport() {
        guard profiling else { return }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 5) { [weak self] in
            guard let self else { return }
            self.exportTiming()
            self.scheduleTimingExport()
        }
    }

    private func exportTiming() {
        var buf = [CChar](repeating: 0, count: 4096)
        let need = kai_prof_export_json(&buf, buf.count)
        let len = min(need, buf.count - 1)
        let bytes = buf.prefix(len).map { UInt8(bitPattern: $0) }
        writeFileNoFollow("/tmp/kai-storage-timing.json", Array(bytes), append: false)
    }

    private func connect() {
        var c: OpaquePointer?
        let res = es_new_client(&c) { [weak self] _, msg in self?.handle(msg) }
        guard res == ES_NEW_CLIENT_RESULT_SUCCESS, let c else {
            if res == ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED {
                esState = "not_permitted"
                dlog("NOT_PERMITTED — grant Kai Full Disk Access. Retrying in 5s.")
                DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in self?.connect() }
            }
            return
        }
        client = c
        esState = "connected"
        // Mute this process: the client reads files itself (key-material check
        // for *.pem / *.key), and its own AUTH events must never queue behind
        // the message it is answering.
        var selfToken = audit_token_t()
        var size = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &selfToken) { tp in
            tp.withMemoryRebound(to: integer_t.self, capacity: Int(size)) {
                task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &size)
            }
        }
        if kr == KERN_SUCCESS { _ = es_mute_process(c, &selfToken) }
        // Lifecycle is always on, in every mode, so classification and identity
        // transitions are never missed.
        _ = es_subscribe(c, lifecycleEvents, UInt32(lifecycleEvents.count))
        syncSubscription()
        dlog("es_new_client: connected and subscribed")   // logged after the first subscription (early boot)
    }

    /// Subscribe the file auth events when protection is on; unsubscribe them
    /// when it's off, so "off" truly costs nothing. Called on policy reloads.
    private func syncSubscription() {
        guard let c = client else { return }
        // G5: until a policy loads, the wall is on (fail-safe), whatever the
        // last mode was; a loaded policy then decides.
        let wantOn = kai_sw_effective_mode(policyLoaded ? 1 : 0, Int32(mode.rawValue)) != Int32(KAI_STORAGE_OFF.rawValue)
        #if !KAI_STORAGE_ENFORCE
        // A non-enforcing build only observes opens; never subscribe auth events.
        if wantOn && !fsSubscribed { _ = es_subscribe(c, [ES_EVENT_TYPE_NOTIFY_OPEN], 1); fsSubscribed = true }
        return
        #else
        if wantOn && !fsSubscribed {
            _ = es_subscribe(c, fileEvents, UInt32(fileEvents.count))
            fsSubscribed = true
            dlog("subscribed \(fileEvents.count) file auth events (mode=\(modeName) filter=\(filter))")
        } else if !wantOn && fsSubscribed {
            for e in fileEvents { _ = es_unsubscribe(c, [e], 1) }
            fsSubscribed = false
            dlog("storage off: unsubscribed file auth events (zero overhead)")
        }
        #endif
    }

    /// Inverted target-path muting: deliver events only for targets under a
    /// concrete protected directory. Glob protects (.env / *.pem anywhere)
    /// have no fixed prefix and are therefore NOT covered in this mode.
    private func setupPathMuting(_ c: OpaquePointer) {
        let home = homeDir()
        let prefixes = ["/.ssh", "/.aws", "/.kai", "/.config/gcloud", "/.claude", "/.cursor", "/.codex",
                        "/.kube", "/.azure", "/.gemini", "/Library/LaunchAgents", "/.zshrc", "/.zprofile",
                        "/.bashrc", "/.bash_profile", "/.profile"]
            .map { home + $0 } + ["/etc/codex", "/private/etc/codex", "/Library/Application Support/Kai"]
        es_invert_muting(c, ES_MUTE_INVERSION_TYPE_TARGET_PATH)
        for p in prefixes { _ = es_mute_path(c, p, ES_MUTE_PATH_TYPE_TARGET_PREFIX) }
        dlog("path filter: inverted target-path muting to \(prefixes.count) prefixes")
    }

    private func reloadPolicy(force: Bool) {
        lock.lock()
        if !force && Date().timeIntervalSince(policyLoadedAt) < 2 { lock.unlock(); return }
        // G5: a policy that fails to load never replaces the one in force and
        // never turns the wall off (it used to: a NULL policy read as "off" and
        // unsubscribed every file event - fail-open). With no policy at all yet,
        // the wall stays in its fail-safe "Starting" state.
        var err = [CChar](repeating: 0, count: 256)
        guard let np = kai_policy_load(nil, &err, err.count) else {
            policyLoadedAt = Date()
            let had = policy != nil
            lock.unlock()
            dlog("policy load failed (\(String(cString: err))); " + (had ? "keeping the previous policy" : "fail-safe: Starting, built-in set denied"))
            if !had { syncSubscription() }
            return
        }
        policy = np   // replaced at most once, at login; a check may still be reading the old one, so it isn't freed
        let newMode = kai_policy_storage_mode(policy)
        storageGroupsOff = kai_policy_storage_groups_off(policy)
        let changed = newMode != mode || !policyLoaded
        mode = newMode
        policyLoaded = true
        policyLoadedAt = Date()
        lock.unlock()
        if changed { syncSubscription() }
    }

    // MARK: identity helpers

    private func pidOf(_ token: audit_token_t) -> pid_t { pid_t(bitPattern: token.val.5) }
    private func pid(_ proc: UnsafeMutablePointer<es_process_t>) -> pid_t { pidOf(proc.pointee.audit_token) }

    private func esString(_ t: es_string_token_t) -> String {
        guard let d = t.data, t.length > 0 else { return "" }
        return String(decoding: UnsafeRawBufferPointer(start: d, count: t.length), as: UTF8.self)
    }
    private func path(_ f: UnsafeMutablePointer<es_file_t>) -> String { esString(f.pointee.path) }
    private func joined(_ dir: UnsafeMutablePointer<es_file_t>, _ name: es_string_token_t) -> String {
        path(dir) + "/" + esString(name)
    }

    /// Kai's own components by signing identity only (Team ID + exact signing
    /// id, valid signature; kai_component_of): never a name, path or pid.
    private func kaiComponent(_ proc: UnsafeMutablePointer<es_process_t>) -> Int32 {
        let flags = proc.pointee.codesigning_flags
        let valid: Int32 = ((flags & 0x1) != 0 && (flags & 0x2) == 0) ? 1 : 0
        return kai_component_of(esString(proc.pointee.signing_id), esString(proc.pointee.team_id), valid)
    }
    private func isKaiOwnProcess(_ proc: UnsafeMutablePointer<es_process_t>) -> Bool {
        kaiComponent(proc) != Int32(KAI_COMP_NONE)
    }

    /// Returns the agent name, "" for a positively-classified non-agent, or nil
    /// if we cannot read the process at all (treated as unknown — never muted).
    private func classify(_ proc: UnsafeMutablePointer<es_process_t>) -> String? {
        let p = pid(proc)
        lock.lock()
        if let t = taintedPids[p] { lock.unlock(); return t }   // 2.0: taint window
        let tag = tagAgents[p]
        if let cached = agentCache[p], !(cached.isEmpty && tag != nil) { lock.unlock(); return cached }
        let pol = policy
        lock.unlock()
        var name = [CChar](repeating: 0, count: 64)
        var result: String? = ""
        if kai_process_agent(pol, p, &name, name.count, nil) == 1 {
            result = String(cString: name)
        } else {
            let rp = pidOf(proc.pointee.responsible_audit_token)
            if rp != p, rp > 1, kai_process_agent(pol, rp, &name, name.count, nil) == 1 {
                result = String(cString: name) + " (delegated)"
            }
        }
        // preview.3: no rule or list entry, but a name tag: Agent.
        if result == "", let t = tag { result = t }
        lock.lock()
        if agentCache.count > 8192 { agentCache.removeAll() }
        agentCache[p] = result
        lock.unlock()
        return result
    }

    /// preview.3: name tags at exec. Only the variables' NAMES are read (and
    /// AI_AGENT's value, which names the agent); never another value.
    private func noteTagExec(_ msg: UnsafePointer<es_message_t>) {
        let target = msg.pointee.event.exec.target
        if isKaiOwnProcess(target) { return }
        var exec = msg.pointee.event.exec
        let n = Int(es_exec_env_count(&exec))
        var names: [String] = []
        var aiAgent: String? = nil
        for i in 0..<min(n, 512) {
            let tok = es_exec_env(&exec, UInt32(i))
            guard let d = tok.data, tok.length > 0 else { continue }
            // the name: bytes up to '=' (the value is never copied, except AI_AGENT's)
            var len = 0
            while len < tok.length && len < 64 && d[len] != 0x3D { len += 1 }
            guard len < tok.length, d[len] == 0x3D else { continue }
            let name = String(decoding: UnsafeRawBufferPointer(start: UnsafeRawPointer(d), count: len), as: UTF8.self)
            names.append(name)
            if name == "AI_AGENT" {
                let vlen = min(tok.length - len - 1, 32)
                aiAgent = String(decoding: UnsafeRawBufferPointer(start: UnsafeRawPointer(d + len + 1), count: vlen), as: UTF8.self)
            }
        }
        var tagAgent = [CChar](repeating: 0, count: 64)
        let tagged: Int32 = withCArgs(names) { argv, c in
            (aiAgent ?? "").withCString { av in
                kai_agent_tag_of(argv, c, aiAgent == nil ? nil : av, &tagAgent, tagAgent.count)
            }
        }
        let p = pid(target)
        guard tagged == 1 else { return }
        // Name it by signature, path and the bundled list first (some agents
        // set another agent's tag); the tag names it only when nothing else does.
        lock.lock(); agentCache[p] = nil; lock.unlock()
        let byRule = classify(target) ?? ""
        let tagName = String(cString: tagAgent)
        let name = !byRule.isEmpty ? byRule : (tagName.isEmpty ? "agent" : tagName)
        let ppid = target.pointee.ppid
        var parentExe = [CChar](repeating: 0, count: 4096)
        if ppid > 1 { kai_pid_exe(ppid, &parentExe, parentExe.count) }
        let pexe = String(cString: parentExe)
        lock.lock()
        if tagAgents.count > 8192 { tagAgents.removeAll() }
        tagAgents[p] = name
        agentCache[p] = name
        // The agent itself usually has no tag, its children do: mark the
        // parent too, unless it's a shell, terminal, editor, launchd or login.
        if ppid > 1, tagAgents[ppid] == nil, !pexe.isEmpty, kai_never_agent_parent(pexe) == 0 {
            tagAgents[ppid] = name
            if agentCache[ppid] == "" { agentCache[ppid] = nil }
        }
        lock.unlock()
    }

    /// An agent running /usr/bin/open on a Kai.app. LaunchServices then starts
    /// the app with launchd as parent and the app as its own responsible
    /// process, so the launch itself can't be traced to the agent: remember the
    /// request for a few seconds instead (live check 3 found this).
    private var agentOpens: [(at: Date, agent: String)] = []
    private func noteAgentOpen(_ msg: UnsafePointer<es_message_t>, agent: String) {
        guard path(msg.pointee.event.exec.target.pointee.executable) == "/usr/bin/open" else { return }
        var exec = msg.pointee.event.exec
        let n = es_exec_arg_count(&exec)
        var mentionsKai = false
        for i in 0..<n where esString(es_exec_arg(&exec, i)).contains("Kai.app") { mentionsKai = true }
        guard mentionsKai else { return }
        lock.lock()
        agentOpens = agentOpens.filter { Date().timeIntervalSince($0.at) < 10 } + [(Date(), agent)]
        lock.unlock()
    }

    /// One Kai: a Kai.app started by an agent - directly, as its responsible
    /// process, or through `open` (noteAgentOpen) - is logged to Activity.
    private func noteKaiAppLaunch(_ proc: UnsafeMutablePointer<es_process_t>) {
        let exe = path(proc.pointee.executable)
        guard exe.hasSuffix(".app/Contents/MacOS/Kai") else { return }
        lock.lock()
        let pol = policy
        let viaOpen = agentOpens.last(where: { Date().timeIntervalSince($0.at) < 10 })?.agent
        if viaOpen != nil { agentOpens.removeAll() }
        lock.unlock()
        var name = [CChar](repeating: 0, count: 64)
        let rp = pidOf(proc.pointee.responsible_audit_token)
        var agent = viaOpen ?? ""
        if agent.isEmpty,
           kai_process_agent(pol, rp, &name, name.count, nil) == 1 ||
           kai_process_agent(pol, proc.pointee.ppid, &name, name.count, nil) == 1 {
            agent = String(cString: name)
        }
        guard !agent.isEmpty else { return }
        kai_audit("app", "launch", "note", "kai_launched_by_agent",
                  "\(agent) launched a Kai app: \(exe)" +
                  (exe == "/Applications/Kai.app/Contents/MacOS/Kai" ? "" : " (not the installed one; it won't host the control service)"))
    }

    private func muteFS(_ proc: UnsafeMutablePointer<es_process_t>, _ on: Bool) {
        guard filter == .process, let c = client else { return }
        var token = proc.pointee.audit_token
        withUnsafePointer(to: &token) { tp in
            if on { _ = es_mute_process_events(c, tp, fileEvents, fileEvents.count) }
            else { _ = es_unmute_process_events(c, tp, fileEvents, fileEvents.count) }
        }
    }

    // MARK: event handling

    private func handle(_ msg: UnsafePointer<es_message_t>) {
        // G5: a gap in ES's global sequence number means the kernel dropped
        // events for this client: what happened then is unknown.
        if msg.pointee.version >= 4 { observeSeq(msg.pointee.global_seq_num) }
        // L3: Kai is Off (the person quit Kai and turned protection off). Allow
        // every check and record nothing; process tracking (NOTIFY) continues so
        // attribution is right the moment Kai is On again.
        if stateOff {
            if msg.pointee.action_type == ES_ACTION_TYPE_AUTH, let c = client {
                if msg.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN { es_respond_flags_result(c, msg, .max, false) }
                else { es_respond_auth_result(c, msg, ES_AUTH_RESULT_ALLOW, false) }
                checkDeadline(msg)
                return
            }
            if msg.pointee.event_type == ES_EVENT_TYPE_NOTIFY_OPEN { return }
        }
        switch msg.pointee.event_type {
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            let target = msg.pointee.event.exec.target
            let p = pid(target)
            lock.lock(); agentCache[p] = nil; attrCache[p] = nil; lock.unlock()   // re-exec: drop stale verdicts
            tools.noteExec(msg, pid: p, exe: path(target.pointee.executable))
            noteTaintExec(target)
            noteMaskExec(msg)
            noteTagExec(msg)
            if !isKaiOwnProcess(target) {
                let v = classify(target)                      // agent name, "" non-agent, nil unknown
                // Mute only a VERIFIED non-agent: an Indeterminate process
                // (launchd-detached, broken lineage) must stay visible.
                if filter == .process, let v {
                    muteFS(target, v.isEmpty && attribution(target, agentName: v).attr == Int32(KAI_ATTR_VERIFIED.rawValue))
                }
                #if KAI_STORAGE_ENFORCE
                if let v, !v.isEmpty {
                    mintSession(target, agent: v)                  // agents get/inherit a session
                    noteActivity(target)                           // a command ran: working
                    noteAgentOpen(msg, agent: v)                   // `open …Kai.app` (see noteKaiAppLaunch)
                }
                #endif
            } else {
                #if KAI_STORAGE_ENFORCE
                noteActivity(target)   // `kai hook …` (Kai-signed) inherits the agent's session at fork: a hook event
                #endif
                noteKaiAppLaunch(target)
            }
        case ES_EVENT_TYPE_NOTIFY_FORK:
            let parent = pid(msg.pointee.process)
            let child = pid(msg.pointee.event.fork.child)
            noteTaintFork(msg, parent: parent, child: child)
            tools.noteFork(parent: parent, child: child,
                           childPidv: UInt32(msg.pointee.event.fork.child.pointee.audit_token.val.7))
            lock.lock()
            if let v = agentCache[parent] { agentCache[child] = v }
            if let t = tagAgents[parent] { tagAgents[child] = t }   // preview.3: a name tag's mark
            #if KAI_STORAGE_ENFORCE
            let parentSession = sessions[parent]
            if let s = parentSession {
                sessions[child] = (s.sid, s.project, UInt32(msg.pointee.event.fork.child.pointee.audit_token.val.7))
            }
            #endif
            lock.unlock()
            #if KAI_STORAGE_ENFORCE
            if let s = parentSession {                        // child shares the session before it execs
                writeSessionFile(pid: child, pidv: UInt32(msg.pointee.event.fork.child.pointee.audit_token.val.7),
                                 sid: s.sid, project: s.project)
            }
            #endif
            // Do NOT mute the child here: a fresh pid is unknown until it execs.
        case ES_EVENT_TYPE_NOTIFY_EXIT:
            let p = pid(msg.pointee.process)
            tools.noteExit(p)
            lock.lock(); agentCache[p] = nil; attrCache[p] = nil; taintedPids[p] = nil; pidSid[p] = nil; tagAgents[p] = nil
            maskedPids[p] = nil; envAddTarget[p] = nil
            if let r = maskImages.removeValue(forKey: p) { endMaskIfDone(r) }
            lock.unlock()
            #if KAI_STORAGE_ENFORCE
            dropSession(p)
            #endif
        case ES_EVENT_TYPE_NOTIFY_TRACE:
            tools.noteTouched(pid(msg.pointee.event.trace.target))
        case ES_EVENT_TYPE_NOTIFY_GET_TASK:
            // macOS's own services (root) do this routinely; a person's program doesn't.
            let from = msg.pointee.process, to = pid(msg.pointee.event.get_task.target)
            if from.pointee.audit_token.val.1 != 0 && pid(from) != to { tools.noteTouched(to) }
        case ES_EVENT_TYPE_NOTIFY_CLOSE:
            #if KAI_STORAGE_ENFORCE
            if msg.pointee.event.close.modified {
                let t = path(msg.pointee.event.close.target)
                noteAgentWrote(msg.pointee.process, t)
                noteAgentProgram(msg.pointee.process, t, st: msg.pointee.event.close.target.pointee.stat)
            }
            #endif
        case ES_EVENT_TYPE_AUTH_EXEC:
            let allow = authorizeExec(msg)
            if let c = client { es_respond_auth_result(c, msg, allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false) }
            checkDeadline(msg)
        case ES_EVENT_TYPE_NOTIFY_OPEN:
            _ = authorize(msg, paths: [path(msg.pointee.event.open.file)], op: "open", enforce: false, write: false)
        case ES_EVENT_TYPE_AUTH_OPEN:
            let t0 = profiling ? nowTicks() : 0
            let p = path(msg.pointee.event.open.file)
            let tPaths = profiling ? nowTicks() : 0
            let w = openIsWrite(msg.pointee.event.open.fflag)
            let creating = (msg.pointee.event.open.fflag & O_CREAT) != 0
            let allow = authorize(msg, paths: [p], op: "open", enforce: true, write: w,
                                  creating: creating, timed: profiling, t0: t0, tPaths: tPaths)
            let tResp = profiling ? nowTicks() : 0
            if let c = client { es_respond_flags_result(c, msg, allow ? .max : 0, false) }
            checkDeadline(msg)
            finishTiming(msg, t0: t0, tResp: tResp)
        default:
            let t0 = profiling ? nowTicks() : 0
            let (paths, op) = extractPaths(msg)
            let tPaths = profiling ? nowTicks() : 0
            // readdir is a read; every other gated event mutates the target. A
            // "create" is a new file (Item 3): mark it creating so a new
            // key-named file outside a protected folder is allowed+logged (the
            // helper's existence check keeps an overwrite of an existing one
            // protected).
            let allow = authorize(msg, paths: paths, op: op, enforce: true, write: op != "readdir",
                                  creating: op == "create", timed: profiling, t0: t0, tPaths: tPaths)
            let tResp = profiling ? nowTicks() : 0
            if let c = client { es_respond_auth_result(c, msg, allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false) }
            checkDeadline(msg)
            finishTiming(msg, t0: t0, tResp: tResp)
        }
    }

    /// Record RESPOND / TOTAL and the ES deadline margin once the auth result
    /// is sent. Runs only when profiling; adds nothing otherwise.
    private func finishTiming(_ msg: UnsafePointer<es_message_t>, t0: UInt64, tResp: UInt64) {
        guard profiling else { return }
        let end = nowTicks()
        prof(.respond, tResp, end)
        prof(.total, t0, end)
        let deadline = msg.pointee.deadline            // mach-time absolute
        if deadline > end { kai_prof_record(ProfStage.deadline.rawValue, ticksToNs(deadline &- end)) }
    }

    /// Pull the target path(s) and a label out of a file auth event. Returns an
    /// empty list for event types the wall doesn't gate (authorize then allows).
    private func extractPaths(_ msg: UnsafePointer<es_message_t>) -> ([String], String) {
        let e = msg.pointee.event
        switch msg.pointee.event_type {
        case ES_EVENT_TYPE_AUTH_CREATE:
            let c = e.create
            let p = c.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE
                ? path(c.destination.existing_file) : joined(c.destination.new_path.dir, c.destination.new_path.filename)
            return ([p], "create")
        case ES_EVENT_TYPE_AUTH_RENAME:
            let r = e.rename
            var paths = [path(r.source)]
            paths.append(r.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE
                ? path(r.destination.existing_file) : joined(r.destination.new_path.dir, r.destination.new_path.filename))
            return (paths, "rename")
        case ES_EVENT_TYPE_AUTH_UNLINK:
            return ([path(e.unlink.target)], "unlink")
        case ES_EVENT_TYPE_AUTH_TRUNCATE:
            return ([path(e.truncate.target)], "truncate")
        case ES_EVENT_TYPE_AUTH_LINK:
            return ([path(e.link.source), joined(e.link.target_dir, e.link.target_filename)], "link")
        case ES_EVENT_TYPE_AUTH_CLONE:
            return ([path(e.clone.source), joined(e.clone.target_dir, e.clone.target_name)], "clone")
        case ES_EVENT_TYPE_AUTH_EXCHANGEDATA:
            return ([path(e.exchangedata.file1), path(e.exchangedata.file2)], "exchangedata")
        case ES_EVENT_TYPE_AUTH_READDIR:
            return ([path(e.readdir.target)], "readdir")
        case ES_EVENT_TYPE_AUTH_COPYFILE:
            var paths = [path(e.copyfile.source)]
            if let tf = e.copyfile.target_file { paths.append(path(tf)) }
            else { paths.append(joined(e.copyfile.target_dir, e.copyfile.target_name)) }
            return (paths, "copyfile")
        default:
            return ([], "other")
        }
    }

    /// An open of an existing file or folder, not a symlink: ES's path is the
    /// kernel's own resolved name, so there is nothing for realpath to find.
    private func opensResolvedFile(_ msg: UnsafePointer<es_message_t>) -> Bool {
        guard msg.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN else { return false }
        let f = msg.pointee.event.open.file.pointee
        let kind = f.stat.st_mode & S_IFMT
        return !f.path_truncated && (kind == S_IFREG || kind == S_IFDIR)
    }

    private func authorize(_ msg: UnsafePointer<es_message_t>, paths: [String], op: String,
                           enforce: Bool, write: Bool = true, creating: Bool = false,
                           timed: Bool = false, t0: UInt64 = 0, tPaths: UInt64 = 0) -> Bool {
        if timed { prof(.path, t0, tPaths) }
        let proc = msg.pointee.process
        let tClassify = timed ? nowTicks() : 0
        if isKaiOwnProcess(proc) {
            if timed { prof(.classify, tClassify, nowTicks()) }
            // Kai's signature exempts a process from the wall for its own work,
            // but the POLICY STORE (policy, grants, pending) has exactly one
            // writer in v1: the signed app process. Every other Kai component -
            // the CLI, the extensions - must go through the app's control
            // service, never write these files itself (Step 3 / M1.3). This
            // replaces the old "block only when under an agent tree" carve-out:
            // now a kai-signed CLI run straight from a human terminal is blocked
            // from writing policy too, so there is a single authenticated path.
            // The wider control store (e.g. the session registry, which the
            // extension writes) still just bars agent-tree writers. Reads stay
            // exempt so an agent-run `kai denials`/`kai status` still works.
            // The policy-store writer is the INSTALLED app: an older copy in a
            // build/ folder carries the same signing id but must not write.
            let isApp = esString(proc.pointee.signing_id) == "io.github.sameehj.kai" &&
                        path(proc.pointee.executable) == "/Applications/Kai.app/Contents/MacOS/Kai"
            // The approval key (grant HMAC secret): the app reads and writes it;
            // the NETWORK EXTENSION may read it (it verifies endpoint grants -
            // without it no network approval could ever be honored, and it
            // retried every few seconds, flooding Activity with "Kai non-app"
            // blocks). Every other process - including a Kai-signed CLI an agent
            // could drive - is blocked, so an agent tree can never obtain it.
            let signer = esString(proc.pointee.signing_id)
            let exe = path(proc.pointee.executable)
            let team = esString(proc.pointee.team_id)
            if kai_approval_key_access(signer, team, exe, write ? 1 : 0) == 0 {   // unit-tested in libkai
                for p in paths where kai_path_is_approval_key(p) == 1 {
                    dlog("BLOCK \(op) approval-key \(signer) pid \(pid(proc)) \(p)")
                    auditKaiComponent(signer: signer, exe: exe, pid: pid(proc), op: op, path: p,
                                      why: "approval-key-app-only")
                    return false
                }
            }
            // B1: a Kai component gets its own state only. A path protected by
            // the user's rules (~/.ssh, .env, *.key, login items, ...) is denied
            // to the app, the extensions and a kai CLI an agent runs; only the
            // kai CLI the user runs keeps access (kai_component_may_touch).
            let underAgent = !(classify(proc) ?? "").isEmpty
            lock.lock(); let cpol = policy; lock.unlock()
            for p in paths where !p.isEmpty {
                var cwhy = [CChar](repeating: 0, count: 256)
                if kai_path_protected(cpol, p, nil, &cwhy, cwhy.count) == 1,
                   // 2.0.1: the hook reads a *.pem / *.key to see whether it holds a key
                   kai_key_name_cleared(cpol, p, nil, cwhy) == 0,
                   // and the app names a project's keys (by fingerprint) in its question
                   !(isApp && !write && kai_key_names_only(cpol, p, nil) == 1),
                   kai_component_access(kaiComponent(proc), underAgent ? 1 : 0, cwhy, write ? 1 : 0) == 0 {
                    dlog("BLOCK \(op) component \(signer) pid \(pid(proc)) \(p)")
                    auditKaiComponent(signer: signer, exe: exe, pid: pid(proc), op: op, path: p,
                                      why: "kai-component-own-state-only: " + String(cString: cwhy))
                    return false
                }
            }
            if write {
                let under = classify(proc)   // agent in ancestry? nil/"" = none
                for p in paths {
                    if kai_path_is_policy_store(p) == 1 {
                        if !isApp {
                            dlog("BLOCK \(op) policy-store \(signer) pid \(pid(proc)) \(p)")
                            auditKaiComponent(signer: signer, exe: exe, pid: pid(proc), op: op, path: p,
                                              why: "policy-store-app-only")
                            return false
                        }
                    } else if let under, !under.isEmpty, kai_component_write_allowed(kaiComponent(proc), 1, p) == 0 {
                        // preview.2: the signed kai CLI may write only its session
                        // activity records under an agent (resolved path).
                        dlog("BLOCK \(op) kai-signed-under-agent \(under) pid \(pid(proc)) \(p)")
                        auditKaiComponent(signer: signer, exe: exe, pid: pid(proc), op: op, path: p,
                                          why: "kai-control-store", under: under)
                        return false
                    }
                }
            }
            return true
        }
        let agentName = classify(proc)
        if timed { prof(.classify, tClassify, nowTicks()) }
        // 2.0 Storage Wall slice: the built-in protected set, for EVERY
        // non-Kai process, with three-state attribution. Agent and
        // Indeterminate are denied; a Verified non-agent is allowed (recorded,
        // notified) except for another agent's login.
        var sliceCleared = Set<String>()
        if !sliceAuthorize(msg, proc: proc, paths: paths, op: op, write: write, enforce: enforce,
                           agentName: agentName, cleared: &sliceCleared) { return false }
        guard let agent = agentName, !agent.isEmpty else { return true }
        #if KAI_STORAGE_ENFORCE
        ensureSession(proc, agent: agent)
        noteActivity(proc, withFolder: false)   // a file event is agent activity too
        #endif
        lock.lock(); let pol = policy; lock.unlock()
        var why = [CChar](repeating: 0, count: 256)
        let tPolicy = timed ? nowTicks() : 0
        let eventOp = (op == "open" && write) ? "write-open" : op
        #if KAI_STORAGE_ENFORCE
        if op == "rename", paths.count == 2, ToolProof.isKeyName(paths[1]), !ToolProof.isKeyName(paths[0]),
           let gs = grantStore, kai_approval_store_protected(gs, paths[0], nil, &why, why.count) == 0 {
            // a tool that writes a temporary file and renames it
            let sid = sessionFor(pid(proc), UInt32(proc.pointee.audit_token.val.7)).sid
            if let id = ToolProof.blobID(paths[0]) { tools.noteAgentKey(session: sid, id: id) }
        }
        #endif
        #if KAI_STORAGE_ENFORCE
        if ["rename", "clone", "copyfile", "link"].contains(op), paths.count == 2 {
            var st = stat()   // a program moved or copied to a login tool's name
            if ToolProof.mayBeTool(paths[1]), lstat(paths[0], &st) == 0 {
                noteAgentProgram(proc, paths[1], st: st)
            }
        }
        #endif
        for p in paths where !p.isEmpty && !sliceCleared.contains(p) {
            // Protect check over the ONE coherent snapshot: the grant store's
            // reloaded policy when it is open (enforce builds), else self.policy.
            var hit = false
            let resolved = opensResolvedFile(msg)
            #if KAI_STORAGE_ENFORCE
            if let gs = grantStore {
                hit = (resolved ? kai_approval_store_protected_open(gs, p, &why, why.count)
                                : kai_approval_store_protected(gs, p, nil, &why, why.count)) == 1
            } else { hit = kai_path_protected(pol, p, nil, &why, why.count) == 1 }
            #else
            hit = kai_path_protected(pol, p, nil, &why, why.count) == 1
            #endif
            if hit {
                if timed { prof(.policy, tPolicy, nowTicks()) }
                let reason = String(cString: why)
                // Phase A item 1: an agent may always use its own working files.
                // A blanket name rule (*.key, .env, …) does not apply inside the
                // requesting agent's own state dir (Claude Code's
                // ~/.claude/daemon/control.key). Folder rules, the hook settings
                // and Kai's home are never exempt; another agent stays blocked.
                // Only when every matching rule is a name rule (a rule naming
                // this file or folder still protects it), over the same policy
                // snapshot the protect check used.
                var ownState = false
                #if KAI_STORAGE_ENFORCE
                if let gs = grantStore { ownState = kai_approval_store_own_state_exempt(gs, agent, p, nil, why) == 1 }
                else { ownState = kai_own_state_exempt(pol, agent, p, nil, why) == 1 }
                #else
                ownState = kai_own_state_exempt(pol, agent, p, nil, why) == 1
                #endif
                if ownState { return true }
                // 2.0.1: *.pem / *.key are judged by what the file holds: a
                // certificate, or a file this write creates, is not a secret.
                #if KAI_STORAGE_ENFORCE
                let cleared = grantStore.map { kai_approval_store_key_cleared($0, p, why, write ? 1 : 0) == 1 }
                    ?? (kai_key_name_cleared(pol, p, nil, why) == 1 || (write && kai_new_key_file(pol, p, nil) == 1))
                #else
                let cleared = kai_key_name_cleared(pol, p, nil, why) == 1 || (write && kai_new_key_file(pol, p, nil) == 1)
                #endif
                var keysAsked = false
                if cleared || keyIsOpen(proc, p, agent: agent, asked: &keysAsked) { continue }
                // 2.0.1: deleting a key in a temp folder harms nobody
                if op == "unlink" && kai_temp_key_file(pol, p, nil) == 1 { continue }
                // An agent READING its own hook config (not Kai's home, not a
                // secret) is allowed: it must to start, and Kai's hooks live
                // there, so blocking the read is self-defeating. WRITES to it are
                // still blocked below (anti-tamper); Kai's home stays read-blocked.
                if !write && kai_control_read_allowed(why) == 1 { return true }
                // Public ssh files (known_hosts, config, *.pub) are readable by
                // agents: ssh needs them to verify a host, then authenticates via
                // ssh-agent without ever opening the private key (which stays
                // blocked). Writes stay protected.
                if !write && p.withCString({ kai_ssh_public_file($0) }) == 1 { return true }
                // Item 3: creating a brand-new file whose name matches a secret
                // pattern (*.key, *.pem, …), outside any protected folder, is not
                // a secret access. Allow it and log it; reading or overwriting an
                // existing one, or anything inside a protected folder, stays blocked.
                if write && creating && p.withCString({ kai_new_secret_file(pol, $0, 1) }) == 1 {
                    audit(decision: "allow", agent: agent, op: eventOp, path: p, why: "new-file")
                    return true
                }
                // Wall paused ("Pause Kai for 15 minutes", time-boxed,
                // auto-resume): soft blocks go through, logged. Never-tier
                // (Kai's home, the hook settings) still blocks, as the hooks
                // and a session pause do.
                if pausedStorage && kai_rule_is_builtin(why) == 0 {
                    audit(decision: "would-block", agent: agent, op: eventOp, path: p,
                          why: reason + " (Kai paused)")
                    return true
                }
                if enforce && mode == KAI_STORAGE_BLOCK {
                    #if KAI_STORAGE_ENFORCE
                    // S6: a paused session skips enforcement for SOFT-protected
                    // resources; never-tier (builtin control store) still blocks.
                    if kai_rule_is_builtin(why) == 0 {
                        let sid = sessionFor(pid(proc), UInt32(proc.pointee.audit_token.val.7)).sid
                        if !sid.isEmpty {
                            lock.lock(); let isPaused = pausedSessions.contains(sid); lock.unlock()
                            if isPaused {
                                audit(decision: "would-block", agent: agent, op: eventOp, path: p,
                                      why: reason + " (session paused)")
                                return true
                            }
                        }
                    }
                    // A valid, human-approved grant can allow a soft-protected
                    // op. The store refuses control paths, so this never widens
                    // an un-exemptable denial.
                    let grantOp = (op == "open" && write) ? "write" : op
                    if kai_rule_is_builtin(why) == 0 && grantAllows(proc, path: p, agent: agent, opStr: grantOp) {
                        dlog("ALLOW-GRANT \(op) \(agent) pid \(pid(proc)) \(p)")
                        audit(decision: "allow-grant", agent: agent, op: eventOp, path: p, why: reason)
                        kai_grant_audit("used", "(granted)", agent, p, opCode(grantOp), "allow", "scoped grant")
                        return true
                    }
                    // Phase A item 3: every block gets a card, never a dead end.
                    // Built-in control paths cannot be granted, so theirs is a
                    // never-tier (4) "Always protected" card with no allow button.
                    // preview.4: no card when nobody is waiting (an agent's updater).
                    if !keysAsked, !isBackgroundStop(proc, sid: stopSession(proc)) {   // the app asks once for the project
                        requestApproval(proc, path: p, agent: agent, opStr: grantOp, rule: reason)
                    }
                    #endif
                    dlog("BLOCK \(eventOp) \(agent) pid \(pid(proc)) \(p) (\(reason))")
                    audit(decision: "block", agent: agent, op: eventOp, path: p, why: reason, proc: proc)
                    return false
                }
                dlog("would-block \(eventOp) \(agent) pid \(pid(proc)) \(p) (\(reason)) [mode=\(modeName)]")
                audit(decision: "would-block", agent: agent, op: eventOp, path: p, why: reason)
                return true
            }
        }
        if timed { prof(.policy, tPolicy, nowTicks()) }
        return true
    }

    // MARK: 2.0 Storage Wall slice

    /// Agent / Verified non-agent / Indeterminate for this process. An agent
    /// by the existing classifier (incl. "(delegated)") is Agent; otherwise the
    /// lineage decides (kai_attribute): only a chain from a user-facing app
    /// with no agent is Verified. A process Kai can't read is Indeterminate.
    private func attribution(_ proc: UnsafeMutablePointer<es_process_t>, agentName: String?) -> (attr: Int32, system: Bool) {
        if let a = agentName, !a.isEmpty { return (Int32(KAI_ATTR_AGENT.rawValue), false) }
        if agentName == nil { return (Int32(KAI_ATTR_INDETERMINATE.rawValue), false) }
        let p = pid(proc)
        let pidv = UInt32(proc.pointee.audit_token.val.7)
        lock.lock()
        if let c = attrCache[p], c.pidv == pidv { lock.unlock(); return (c.attr, c.system) }
        let pol = policy
        lock.unlock()
        var nodes = [kai_lineage_node](repeating: kai_lineage_node(), count: 32)
        var complete: Int32 = 0
        let n = Int(kai_lineage_collect(pol, p, &nodes, 32, &complete))
        if n > 0 {
            // The subject's facts from ES itself (not a racy re-read).
            nodes[0].ppid = proc.pointee.ppid
            nodes[0].original_ppid = proc.pointee.original_ppid
            let flags = proc.pointee.codesigning_flags
            nodes[0].cs_valid = ((flags & 0x1) != 0 && (flags & 0x2) == 0) ? 1 : 0
            nodes[0].platform = proc.pointee.is_platform_binary ? 1 : 0
            setC(&nodes[0].signing_id, esString(proc.pointee.signing_id))
            setC(&nodes[0].team, esString(proc.pointee.team_id))
            setC(&nodes[0].exe, path(proc.pointee.executable))
        }
        if n > 0 {
            // 2.0 §2: the top of the chain (launchd's child) for kai_sw_launch_verified.
            // Notarized ~ Developer ID (team) + valid signature (+ hardened runtime
            // when ES gave us the flags): Gatekeeper enforced notarization when the
            // app was first opened. Checked from facts already in hand; no Security
            // framework call on the auth path.
            let top = n - 1
            var notarized = nodes[top].cs_valid != 0 && cString(nodes[top].team) != ""
            if top == 0 { notarized = notarized && (proc.pointee.codesigning_flags & 0x10000) != 0 }
            nodes[top].notarized = notarized ? 1 : 0
            lock.lock()
            for i in 0..<n where taintedPids[pid_t(nodes[i].pid)] != nil { nodes[i].tainted = 1 }
            lock.unlock()
        }
        var r = kai_attr_result()
        let a = kai_attribute(&nodes, Int32(n), complete, &r)
        let out = (a, r.system_service != 0)
        lock.lock()
        if attrCache.count > 8192 { attrCache.removeAll() }
        attrCache[p] = (pidv, a, out.1)
        lock.unlock()
        return out
    }

    // MARK: 2.0 exec checks and the taint window

    private func nowMs() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    /// Run body with argv as a C string array.
    private func withCArgs<R>(_ args: [String], _ body: (UnsafeMutablePointer<UnsafePointer<CChar>?>, Int32) -> R) -> R {
        let dup = args.map { strdup($0) }
        defer { dup.forEach { free($0) } }
        var ptrs: [UnsafePointer<CChar>?] = dup.map { UnsafePointer($0) }
        return ptrs.withUnsafeMutableBufferPointer { body($0.baseAddress!, Int32(args.count)) }
    }

    /// A new process forked: inherit a taint, or match the window (its parent is
    /// a target app, or launchd for apps LaunchServices starts).
    /// kai-mask started (verified by signature only): its pid and everything it
    /// runs carry the mark. Any other exec keeps the mark it inherited.
    private func noteMaskExec(_ msg: UnsafePointer<es_message_t>) {
        let target = msg.pointee.event.exec.target
        let flags = target.pointee.codesigning_flags
        let valid: Int32 = ((flags & 0x1) != 0 && (flags & 0x2) == 0) ? 1 : 0
        let p = pid(target)
        guard kai_is_mask_identity(esString(target.pointee.signing_id), esString(target.pointee.team_id), valid) == 1
        else {
            // A kai-mask copy that execs something else no longer filters:
            // preview.2 its pass-through (the root itself) loses the mark;
            // preview.3 the copy leaves the running set.
            lock.lock()
            if maskedPids[p] == p { maskedPids[p] = nil }
            envAddTarget[p] = nil
            if let r = maskImages.removeValue(forKey: p) { endMaskIfDone(r) }
            lock.unlock()
            return
        }
        // preview.3: `kai-mask --env-add <file> NAME=value` (kai env add): its
        // one file. The argument is read to know the file, never logged.
        var exec = msg.pointee.event.exec
        var addTarget: String? = nil
        if es_exec_arg_count(&exec) >= 4, esString(es_exec_arg(&exec, 1)) == "--env-add" {
            addTarget = esString(es_exec_arg(&exec, 2))
        }
        lock.lock()
        maskedPids[p] = p; maskFiles[p] = [:]; maskImages[p] = p
        envAddTarget[p] = addTarget
        lock.unlock()
    }

    /// Call with lock held: the root's last kai-mask copy is gone: its .env
    /// permission ends (its commands are denied from now on).
    private func endMaskIfDone(_ root: pid_t) {
        if !maskImages.values.contains(root) { maskFiles[root] = nil }
    }

    private func noteTaintFork(_ msg: UnsafePointer<es_message_t>, parent: pid_t, child: pid_t) {
        lock.lock()
        if let r = maskedPids[parent] { maskedPids[child] = r }   // 2.0: the kai-mask mark (its root)
        if let r = maskImages[parent] { maskImages[child] = r }   // preview.3: a kai-mask copy (not exec'd yet)
        if let t = taintedPids[parent] { taintedPids[child] = t; lock.unlock(); return }
        let active = taint.n > 0
        lock.unlock()
        guard active else { return }
        let psid = esString(msg.pointee.process.pointee.signing_id)
        matchTaint(child: child, parentSid: psid, parentIsLaunchd: parent == 1, sid: "")
    }

    /// A process exec'd: remember its signing id; a launchd child (or a child of a
    /// target app whose fork we missed) is matched against the window.
    private func noteTaintExec(_ target: UnsafeMutablePointer<es_process_t>) {
        let p = pid(target)
        let sid = esString(target.pointee.signing_id)
        let ppid = target.pointee.ppid
        lock.lock()
        if pidSid.count > 16384 { pidSid.removeAll() }
        pidSid[p] = sid
        let already = taintedPids[p] != nil
        let active = taint.n > 0
        let psid = pidSid[ppid] ?? ""
        lock.unlock()
        guard active, !already else { return }
        matchTaint(child: p, parentSid: psid, parentIsLaunchd: ppid == 1, sid: sid)
    }

    private func matchTaint(child: pid_t, parentSid: String, parentIsLaunchd: Bool, sid: String) {
        var agent = [CChar](repeating: 0, count: 64), why = [CChar](repeating: 0, count: 160)
        lock.lock()
        let hit = kai_taint_match(&taint, parentSid, parentIsLaunchd ? 1 : 0, sid, nowMs(), &agent, agent.count, &why, why.count)
        let name = String(cString: agent)
        if hit == 1 { taintedPids[child] = (name.isEmpty ? "agent" : name) + " (taint)"; agentCache[child] = nil; attrCache[child] = nil }
        lock.unlock()
        if hit == 1 {
            _ = kai_audit("storage", "taint", "note", "taint_applied",
                          "a process started by \(parentIsLaunchd ? "launchd" : (parentSid.isEmpty ? "an app" : parentSid)) is treated as \(name)'s: \(String(cString: why))")
            giveAuditToUser()
        }
    }

    /// AUTH_EXEC: token-printing commands (§3), the Keychain login rule (§3C),
    /// and opening the taint window (§2). Only a few executables need a look;
    /// everything else is allowed at once.
    private static let execOfInterest: Set<String> = ["gh", "aws", "gcloud", "az", "op", "security",
        "osascript", "open", "automator", "shortcuts", "launchctl"]
    private func authorizeExec(_ msg: UnsafePointer<es_message_t>) -> Bool {
        let proc = msg.pointee.process
        if isKaiOwnProcess(proc) { return true }
        var exec = msg.pointee.event.exec
        let exe = path(exec.target.pointee.executable)
        let base = (exe as NSString).lastPathComponent.lowercased()
        guard Self.execOfInterest.contains(base) else { return true }
        lock.lock()
        let eff = kai_sw_effective_mode(policyLoaded ? 1 : 0, Int32(mode.rawValue))
        lock.unlock()
        if eff == Int32(KAI_STORAGE_OFF.rawValue) { return true }
        let n = Int(es_exec_arg_count(&exec))
        var argv: [String] = []
        for i in 0..<min(n, 64) { argv.append(esString(es_exec_arg(&exec, UInt32(i)))) }
        let agentName = classify(proc)
        let attr = attribution(proc, agentName: agentName).attr
        let agent = (agentName ?? "").replacingOccurrences(of: " (delegated)", with: "")
            .replacingOccurrences(of: " (taint)", with: "")
        let procName = (path(proc.pointee.executable) as NSString).lastPathComponent
        let isAgent = attr == Int32(KAI_ATTR_AGENT.rawValue)
        let verified = attr == Int32(KAI_ATTR_VERIFIED.rawValue)
        var identity = [CChar](repeating: 0, count: 160)
        let flags = proc.pointee.codesigning_flags
        kai_sw_identity_key(esString(proc.pointee.signing_id), esString(proc.pointee.team_id),
                            ((flags & 0x1) != 0 && (flags & 0x2) == 0) ? 1 : 0, path(proc.pointee.executable),
                            &identity, identity.count)
        let who = isAgent ? (agent.isEmpty ? "agent" : agent)
            : verified ? "\(procName) (verified non-agent)" : "unattributed process (\(procName))"
        return withCArgs(argv) { cargv, argc -> Bool in
            if isAgent {
                lock.lock()
                let k = kai_taint_on_agent_exec(&taint, exe, cargv, argc, agent, nowMs())
                lock.unlock()
                if k > 0 {
                    _ = kai_audit("storage", "taint", "note", "taint_opened",
                                  "\(agent) ran \(base): new processes of the apps it can drive count as \(agent)'s for 5 s")
                }
                if base == "osascript" && kai_osascript_runs_shell(cargv, argc) == 1 {
                    _ = kai_audit("storage", "taint", "note", "agent_osascript_shell",
                                  "\(agent) ran osascript with a shell command (agent work)")
                }
                giveAuditToUser()
            }
            var label = [CChar](repeating: 0, count: 64)
            var deny = false, text = "", fpKind = "token-print"
            let service = Self.keychainService(argv)
            // gh reads its own login (service "gh:<host>") through /usr/bin/security;
            // the caller is the image doing the exec, so it must be gh itself.
            let ghItem = base == "security" && (service?.lowercased().hasPrefix("gh:") ?? false)
            let toolOwnsItem = ghItem && callerIsGitHostTool(proc, agent: agent, attr: attr)
            // L1/L2: an AI agent's own Keychain login, one table (kai_keychain_exec_decide).
            var kc = Int32(KAI_KC_NOT_AI)
            var kcWhy = [CChar](repeating: 0, count: 96)
            if base == "security" {
                let cexe = path(proc.pointee.executable)
                let cflags = proc.pointee.codesigning_flags
                let cValid: Int32 = ((cflags & 0x1) != 0 && (cflags & 0x2) == 0) ? 1 : 0
                let home = homeDir()
                let callerAgent = kai_sw_login_owner(home, cexe, esString(proc.pointee.signing_id),
                                                     esString(proc.pointee.team_id), cValid,
                                                     scriptOf(proc, exe: cexe))
                let bySig = kai_ai_agent_by_signature(esString(proc.pointee.signing_id), esString(proc.pointee.team_id), cValid)
                let cbase = (cexe as NSString).lastPathComponent
                lock.lock(); let allowList = identityAllowList; lock.unlock()
                var call = kai_kc_call()
                call.argv = UnsafePointer(cargv); call.argc = argc
                call.caller_agent = callerAgent != 0 ? callerAgent : bySig
                call.caller_name_agent = kai_ai_agent_by_name(cexe)
                call.caller_is_shell = ["sh", "zsh", "bash", "dash", "fish", "ksh", "tcsh", "csh"].contains(cbase) ? 1 : 0
                call.under_agent = isAgent ? 1 : 0
                call.attribution = attr
                call.identity_allowed = kai_sw_identity_listed(allowList, String(cString: identity))
                kc = kai_keychain_exec_decide(&call, &kcWhy, kcWhy.count)
                let owner = String(cString: kai_ai_agent_name(kai_ai_keychain_item_owner(service ?? "")))
                if kc == Int32(KAI_KC_ALLOW_RECORD) {
                    // L2: unclear caller: allowed, recorded (never the item's value or the command line)
                    var fp = [CChar](repeating: 0, count: 64)
                    kai_sw_fingerprint(0, "security " + (service ?? "-i"), &fp, fp.count)
                    let fps = "keychain-item:" + (String(cString: fp).split(separator: ":").last.map(String.init) ?? "")
                    let item = owner.isEmpty ? "a Keychain item" : "\(owner)'s login"
                    sliceRecord(proc, who: who, identity: String(cString: identity), op: "exec", fingerprint: fps,
                                text: "\(procName) let security use \(item) (\(String(cString: kcWhy))). Recorded, not stopped.",
                                notify: false, decision: "log")
                    return true
                }
                if kc == Int32(KAI_KC_ALLOW) { return true }
                if kc == Int32(KAI_KC_DENY) {
                    deny = true; fpKind = "keychain-item"
                    text = "Kai stopped \(cbase) using \(owner.isEmpty ? "an AI login" : owner + "'s login") (\(String(cString: kcWhy)))."
                }
            }
            if !deny, kai_sw_token_print(exe, cargv, argc, &label, label.count) == 1 && !verified && !toolOwnsItem
                && !(String(cString: label) == "Git login" && gitAsks(proc)) {
                deny = true
                // "Kai stopped gh auth token: it prints your login token." (rule words, never arguments).
                // macOS kills a denied exec (SIGKILL, "Killed: 9", exit 137); Ask explains that.
                var cmd = [CChar](repeating: 0, count: 96), why = [CChar](repeating: 0, count: 96)
                _ = kai_sw_token_print_words(exe, cargv, argc, &cmd, cmd.count, &why, why.count)
                text = "Kai stopped \(String(cString: cmd)): \(String(cString: why))."   // who is in the record
            }
            guard deny else { return true }
            lock.lock(); let paused = pausedStorage; lock.unlock()
            // The record holds "token-print:<SHA-256 prefix of the command name and verb>",
            // never the command line.
            var fp = [CChar](repeating: 0, count: 64)
            kai_sw_fingerprint(0, base + " " + (argv.dropFirst().first ?? ""), &fp, fp.count)
            let fpStr = fpKind + ":" + (String(cString: fp).split(separator: ":").last.map(String.init) ?? "")
            let id = String(cString: identity)
            if eff != Int32(KAI_STORAGE_BLOCK.rawValue) || paused {
                sliceRecord(proc, who: who, identity: id, op: "exec", fingerprint: fpStr,
                            text: text + (paused ? " (Kai paused)" : ""), notify: false, decision: "would-block")
                return true
            }
            sliceRecord(proc, who: who, identity: id, op: "exec", fingerprint: fpStr, text: text, notify: true, decision: "block")
            return false
        }
    }

    /// The process is gh, an owning tool of GitHub logins (kai_sw_tool_owner).
    /// 2.0.1: proved by its signature or as a copy the owner approved.
    private func callerIsGitHostTool(_ proc: UnsafeMutablePointer<es_process_t>, agent: String, attr: Int32) -> Bool {
        let exe = path(proc.pointee.executable)
        let home = homeDir()
        let flags = proc.pointee.codesigning_flags
        let csValid: Int32 = ((flags & 0x1) != 0 && (flags & 0x2) == 0) ? 1 : 0
        var name = [CChar](repeating: 0, count: 64)
        let claim = kai_sw_tool_claim(Int32(KAI_SW_GIT_HOST), home, home + "/.config/gh/hosts.yml", exe,
                                      esString(proc.pointee.signing_id), esString(proc.pointee.team_id),
                                      csValid, proc.pointee.is_platform_binary ? 1 : 0, nil, 1, &name, name.count)
        if claim == Int32(KAI_TOOL_NONE) { return false }
        if claim == Int32(KAI_TOOL_SIGNED) || attr == Int32(KAI_ATTR_VERIFIED.rawValue) { return true }
        let ok = toolApproved(proc, exe: exe, claim: claim, name: String(cString: name), agent: agent)
        if !ok { requestTool(proc, exe: exe, claim: claim, name: String(cString: name), agent: agent) }
        return ok
    }

    // MARK: 2.0.1 tools and keys the owner approved

    /// Has the owner approved this copy (or this tool for this session)?
    private func toolApproved(_ proc: UnsafeMutablePointer<es_process_t>, exe: String, claim: Int32,
                              name: String, agent: String) -> Bool {
        #if KAI_STORAGE_ENFORCE
        guard let gs = grantStore else { return false }
        if claim == Int32(KAI_TOOL_COPY) {
            guard let fp = tools.fingerprint(proc, pid: pid(proc), exe: exe) else { return false }
            return kai_approval_store_tool_copy(gs, name, fp) == 1
        }
        if claim == Int32(KAI_TOOL_DAILY) {
            guard tools.clean(proc, pid: pid(proc)) else { return false }
            var id = [CChar](repeating: 0, count: 65)
            return kai_tool_day_id(name, exe, scriptOf(proc, exe: exe), &id) == 1 && kai_approval_store_tool_day(gs, name, id) == 1
        }
        if claim == Int32(KAI_TOOL_SESSION) && !agent.isEmpty {
            guard tools.clean(proc, pid: pid(proc)) else { return false }
            ensureSession(proc, agent: agent)
            let sid = sessionFor(pid(proc), UInt32(proc.pointee.audit_token.val.7)).sid
            return !sid.isEmpty && kai_approval_store_tool_session(gs, name, sid) == 1
        }
        #endif
        return false
    }

    /// Ask the owner, in the app, about this copy or this tool in this session.
    private func requestTool(_ proc: UnsafeMutablePointer<es_process_t>, exe: String, claim: Int32,
                             name: String, agent: String) {
        #if KAI_STORAGE_ENFORCE
        let sess = sessionFor(pid(proc), UInt32(proc.pointee.audit_token.val.7))
        var f: [String: Any] = ["tool": name, "exe": exe, "agent": agent, "session": sess.sid, "project": sess.project]
        if claim == Int32(KAI_TOOL_COPY) {
            guard let fp = tools.fingerprint(proc, pid: pid(proc), exe: exe) else {
                dlog("tool \(name): this run can't be proved (changed since it started, or something was put into it)")
                return
            }
            var cmd = [CChar](repeating: 0, count: 1024)
            kai_tool_command_path(exe, &cmd, cmd.count)
            f["kind"] = "tool-copy"; f["fingerprint"] = fp; f["command"] = String(cString: cmd)
            if tools.madeByAnAgent(exe) { f["agent_made"] = true }
        } else if claim == Int32(KAI_TOOL_DAILY) {
            let script = scriptOf(proc, exe: exe)
            var id = [CChar](repeating: 0, count: 65)
            guard tools.clean(proc, pid: pid(proc)), kai_tool_day_id(name, exe, script, &id) == 1 else { return }
            f["kind"] = "tool-day"; f["fingerprint"] = String(cString: id); f["script"] = script
            if tools.madeByAnAgent(script.contains("/") ? script : exe) { f["agent_made"] = true }
        } else {
            guard tools.clean(proc, pid: pid(proc)) else { return }
            guard !sess.sid.isEmpty else { return }
            f["kind"] = "tool-session"
            f["script"] = scriptOf(proc, exe: exe)
        }
        ask(f, key: "\(name)|\(f["fingerprint"] as? String ?? sess.sid)")
        #endif
    }

    #if KAI_STORAGE_ENFORCE
    /// A request for the app's own list (~/.kai/pending-tools): only what Kai
    /// itself saw. The app checks it again before it signs anything.
    private func ask(_ fields: [String: Any], key: String) {
        guard tools.shouldAsk(key) else { return }
        var f = fields
        let id = UUID().uuidString
        f["id"] = id; f["ts"] = Int(Date().timeIntervalSince1970)
        guard let d = try? JSONSerialization.data(withJSONObject: f) else { return }
        let dir = homeDir() + "/.kai/pending-tools"
        mkdir(dir, 0o700)
        let fp = dir + "/" + id + ".json"
        writeFileNoFollow(fp, Array(d), append: false)
        if userUID >= 501 { chown(fp, userUID, userGID); chown(dir, userUID, userGID) }
    }

    /// An agent's program wrote a file with a login tool's name.
    private func noteAgentProgram(_ proc: UnsafeMutablePointer<es_process_t>, _ p: String, st: stat) {
        guard ToolProof.mayBeTool(p), let a = classify(proc), !a.isEmpty else { return }
        tools.loadMade(homeDir() + "/.kai/agent-programs.json")
        guard let new = tools.noteMade(p, dev: UInt64(UInt32(bitPattern: st.st_dev)), ino: UInt64(st.st_ino)) else { return }
        let uid = userUID, gid = userGID
        DispatchQueue.global(qos: .utility).async { [weak self] in
            self?.writeFileNoFollow(new.file, Array(new.data), append: false)
            if uid >= 501 { chown(new.file, uid, gid) }
        }
    }

    /// Git runs its login helper itself (gh auth git-credential, the Keychain
    /// helper): the answer goes to Git, not to the AI. Through a shell too
    /// ("!gh auth git-credential"). It must really be Git: Apple's, or a copy
    /// the owner approved.
    private func startedByGit(_ proc: UnsafeMutablePointer<es_process_t>) -> Bool {
        lock.lock(); let pol = policy; lock.unlock()
        var nodes = [kai_lineage_node](repeating: kai_lineage_node(), count: 8)
        var complete: Int32 = 0
        let n = Int(kai_lineage_collect(pol, pid(proc), &nodes, 8, &complete))
        for i in 0..<min(n, 3) {
            let exe = cString(nodes[i].exe), b = (exe as NSString).lastPathComponent
            if ["sh", "bash", "zsh", "dash"].contains(b) { continue }
            guard b == "git" || b.hasPrefix("git-remote-") || b.hasPrefix("git-credential") else { return false }
            var name = [CChar](repeating: 0, count: 64)
            let home = homeDir()
            let claim = kai_sw_tool_claim(Int32(KAI_SW_GIT_HOST), home, home + "/.git-credentials", exe, cString(nodes[i].signing_id),
                                          cString(nodes[i].team), nodes[i].cs_valid, exe.hasPrefix("/usr/") && !exe.hasPrefix("/usr/local/") ? 1 : 0,
                                          nil, 1, &name, name.count)
            if claim == Int32(KAI_TOOL_SIGNED) { return true }
            guard claim == Int32(KAI_TOOL_COPY), let gs = grantStore, let fp = tools.fingerprint(pid: nodes[i].pid, exe: exe) else { return false }
            if kai_approval_store_tool_copy(gs, String(cString: name), fp) == 1 { return true }
            var cmd = [CChar](repeating: 0, count: 1024)
            kai_tool_command_path(exe, &cmd, cmd.count)
            var f: [String: Any] = ["kind": "tool-copy", "tool": String(cString: name), "exe": exe, "agent": classify(proc) ?? "",
                                    "fingerprint": fp, "command": String(cString: cmd)]
            if tools.madeByAnAgent(exe) { f["agent_made"] = true }
            ask(f, key: "git|" + fp)
            return false
        }
        return false
    }

    /// An agent's program finished writing a *.pem / *.key: what is in it now
    /// came from the agent's own work, so this session may read it back.
    private func noteAgentWrote(_ proc: UnsafeMutablePointer<es_process_t>, _ p: String) {
        guard ToolProof.isKeyName(p), let a = classify(proc), !a.isEmpty else { return }
        ensureSession(proc, agent: a)
        let sid = sessionFor(pid(proc), UInt32(proc.pointee.audit_token.val.7)).sid
        if !sid.isEmpty, let id = ToolProof.blobID(p) { tools.noteAgentKey(session: sid, id: id) }
    }
    #endif

    /// 2.0.1: a private key that is open to this process: anyone can download
    /// it, the owner allowed this project's keys, or this session made it. If
    /// not, the app is told, and asks once for the project if the key isn't
    /// public. Only where nothing but the *.pem / *.key names protects the file.
    private func keyIsOpen(_ proc: UnsafeMutablePointer<es_process_t>, _ p: String, agent: String, asked: inout Bool) -> Bool {
        #if KAI_STORAGE_ENFORCE
        guard let gs = grantStore, ToolProof.isKeyName(p), kai_approval_store_key_names_only(gs, p) == 1,
              let id = ToolProof.blobID(p) else { return false }
        if kai_approval_store_key_open(gs, p, id) != 0 { return true }
        guard !agent.isEmpty else { return false }
        ensureSession(proc, agent: agent)
        let sess = sessionFor(pid(proc), UInt32(proc.pointee.audit_token.val.7))
        if tools.madeByAgent(session: sess.sid, id: id) { return true }
        var root = [CChar](repeating: 0, count: 1024)
        if kai_project_root(homeDir(), p, &root, root.count) == 1 {
            let r = String(cString: root)
            asked = true
            ask(["kind": "project-keys", "project": r, "agent": agent, "session": sess.sid, "blob": id,
                 "file": String(p.dropFirst(r.count + 1))], key: "keys|\(r)")
        }
        #endif
        return false
    }

    /// Git started this program (enforce builds know which Git).
    private func gitAsks(_ proc: UnsafeMutablePointer<es_process_t>) -> Bool {
        #if KAI_STORAGE_ENFORCE
        return startedByGit(proc)
        #else
        return false
        #endif
    }

    /// A small settings file Kai read and found no login in (kai_login_in_text).
    private var loginCache: [String: (mtime: Int64, size: Int64, none: Bool)] = [:]
    private func hasNoLogin(_ p: String, msg: UnsafePointer<es_message_t>) -> Bool {
        guard let v = fileVersion(p, msg: msg), v.size <= 1 << 20 else { return false }
        lock.lock()
        if let c = loginCache[p], c.mtime == v.mtime, c.size == v.size { lock.unlock(); return c.none }
        lock.unlock()
        guard let d = FileManager.default.contents(atPath: p), Int64(d.count) == v.size else { return false }
        let none = kai_login_in_text(p, String(decoding: d, as: UTF8.self)) == 0
        lock.lock()
        if loginCache.count > 512 { loginCache.removeAll() }
        loginCache[p] = (v.mtime, v.size, none)
        lock.unlock()
        return none
    }

    /// 2.0.1: an AI app's settings file with a live MCP key in it. The app
    /// itself reads it; a script it runs doesn't need to.
    private var mcpCache: [String: (mtime: Int64, size: Int64, key: Bool)] = [:]
    private func mcpKeyRead(_ msg: UnsafePointer<es_message_t>, _ proc: UnsafeMutablePointer<es_process_t>, _ p: String,
                            home: String, exe: String, sid: String, team: String, csValid: Int32) -> Bool {
        let kind = kai_mcp_agent_settings(home, p)
        guard kind != 0, let v = fileVersion(p, msg: msg), v.size > 0, v.size <= 32 << 20 else { return false }
        if kai_ai_agent_by_signature(sid, team, csValid) != 0 ||
           kai_sw_login_owner_pid(home, pid(proc), exe, sid, team, csValid) != 0 { return false }
        let base = (exe as NSString).lastPathComponent.lowercased()
        // git reads a project's own file to compare it (and can print it: said in the release notes)
        if kind == 2 && base == "git" { return false }
        if sameMakerAsParent(proc, team: team, csValid: csValid, base: base) { return false }
        lock.lock()
        if let c = mcpCache[p], c.mtime == v.mtime, c.size == v.size { lock.unlock(); return c.key }
        lock.unlock()
        guard let d = FileManager.default.contents(atPath: p) else { return false }
        let holds = kai_mcp_settings_hold_key(p, String(decoding: d, as: UTF8.self)) == 1
        lock.lock()
        if mcpCache.count > 512 { mcpCache.removeAll() }
        mcpCache[p] = (v.mtime, v.size, holds)
        lock.unlock()
        return holds
    }

    /// A helper of the AI app: signed by the same maker as a program above it.
    /// Never an interpreter (node under node is somebody's script).
    private func sameMakerAsParent(_ proc: UnsafeMutablePointer<es_process_t>, team: String, csValid: Int32, base: String) -> Bool {
        guard csValid == 1, !team.isEmpty, !["node", "python", "python3", "ruby", "perl", "bun", "deno"].contains(base),
              !base.hasPrefix("python") else { return false }
        lock.lock(); let pol = policy; lock.unlock()
        var nodes = [kai_lineage_node](repeating: kai_lineage_node(), count: 32)
        var complete: Int32 = 0
        let n = Int(kai_lineage_collect(pol, pid(proc), &nodes, 32, &complete))
        guard n > 1 else { return false }
        return (1..<n).contains { nodes[$0].cs_valid != 0 && cString(nodes[$0].team) == team }
    }

    /// The -s <service> (or -l <label>) of a `security find-/add-/delete-*-password` call.
    private static func keychainService(_ argv: [String]) -> String? {
        guard argv.contains(where: { $0.hasSuffix("-generic-password") || $0.hasSuffix("-internet-password") }) else { return nil }
        for (i, a) in argv.enumerated() where (a == "-s" || a == "-l") && i + 1 < argv.count { return argv[i + 1] }
        return nil
    }

    /// The script an interpreter runs (kai_sw_tool_owner), cached per pid version.
    private var scriptCache: [pid_t: (pidv: UInt32, script: String)] = [:]
    private func scriptOf(_ proc: UnsafeMutablePointer<es_process_t>, exe: String) -> String {
        let p = pid(proc), pidv = UInt32(proc.pointee.audit_token.val.7)
        lock.lock()
        if let c = scriptCache[p], c.pidv == pidv { lock.unlock(); return c.script }
        lock.unlock()
        var buf = [CChar](repeating: 0, count: 1024)
        let s = kai_proc_script_path(p, exe, &buf, buf.count) == 1 ? String(cString: buf) : ""
        lock.lock()
        if scriptCache.count > 4096 { scriptCache.removeAll() }
        scriptCache[p] = (pidv, s)
        lock.unlock()
        return s
    }

    /// 1 when a *.pem / *.key file holds a private key, 0 when it doesn't, -1 when
    /// it can't be read (protected). Reads at most 64 KB; this process is muted,
    /// so its own read raises no event. Cached by path + size + mtime.
    private var keyCache: [String: (size: off_t, mtime: Int64, ctime: Int64, ino: UInt64, key: Int32)] = [:]
    /// 2.0.1: 0 for a write that creates the file: there is no key in it yet.
    private func keyMaterialOf(_ path: String, write: Bool) -> Int32 {
        var st = stat()
        guard lstat(path, &st) == 0 else { return write && errno == ENOENT ? 0 : -1 }
        guard (st.st_mode & S_IFMT) == S_IFREG else { return -1 }
        lock.lock()
        let mt = ToolProof.ns(st.st_mtimespec), ct = ToolProof.ns(st.st_ctimespec)
        if let c = keyCache[path], c.size == st.st_size, c.mtime == mt, c.ctime == ct, c.ino == UInt64(st.st_ino) { lock.unlock(); return c.key }
        lock.unlock()
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return -1 }
        defer { close(fd) }
        var buf = [CChar](repeating: 0, count: 65536)
        let n = read(fd, &buf, buf.count)
        guard n >= 0 else { return -1 }
        let k: Int32 = kai_pem_private_key_present(buf, n) != 0 ? 1 : 0
        lock.lock()
        if keyCache.count > 4096 { keyCache.removeAll() }
        keyCache[path] = (st.st_size, mt, ct, UInt64(st.st_ino), k)
        lock.unlock()
        return k
    }

    /// Copy a Swift string into a fixed C char array (NUL-terminated, truncated).
    private func setC<T>(_ field: inout T, _ s: String) {
        withUnsafeMutableBytes(of: &field) { raw in
            let n = min(raw.count - 1, s.utf8.count)
            for (i, b) in s.utf8.prefix(n).enumerated() { raw[i] = b }
            raw[n] = 0
        }
    }

    private func cString<T>(_ field: T) -> String {
        var f = field
        return withUnsafeBytes(of: &f) { raw in
            String(decoding: raw.prefix(while: { $0 != 0 }), as: UTF8.self)
        }
    }

    /// preview.2: the file's version (mtime ns, size): from the open event's
    /// own stat when it is an open, else stat(2) (never following a symlink).
    private func fileVersion(_ path: String, msg: UnsafePointer<es_message_t>) -> (mtime: Int64, size: Int64)? {
        if msg.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN, path == self.path(msg.pointee.event.open.file) {
            let st = msg.pointee.event.open.file.pointee.stat
            return (Int64(st.st_mtimespec.tv_sec) * 1_000_000_000 + Int64(st.st_mtimespec.tv_nsec), Int64(st.st_size))
        }
        var st = stat()
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        return (Int64(st.st_mtimespec.tv_sec) * 1_000_000_000 + Int64(st.st_mtimespec.tv_nsec), Int64(st.st_size))
    }

    /// kai-mask (the root) opened this .env: remember the version it read.
    private func rememberMaskFile(root: pid_t, path: String, msg: UnsafePointer<es_message_t>) {
        guard let v = fileVersion(path, msg: msg) else { return }
        lock.lock()
        if maskFiles[root] != nil, (maskFiles[root]?.count ?? 0) < 512 { maskFiles[root]?[path] = v }
        lock.unlock()
    }

    /// 1 when this exact file, unchanged, is one the process's kai-mask opened.
    private func maskFileMatches(root: pid_t, path: String, msg: UnsafePointer<es_message_t>) -> Int32 {
        lock.lock(); let known = maskFiles[root]?[path]; lock.unlock()
        guard let k = known, let v = fileVersion(path, msg: msg) else { return 0 }
        return k.mtime == v.mtime && k.size == v.size ? 1 : 0
    }

    /// 2.0.1: an AI app's MCP settings, read by kai-mask (remembered) or by a
    /// command whose output it hides the keys of.
    private func maskShowsMcp(root: pid_t, isRoot: Bool, path: String, msg: UnsafePointer<es_message_t>) -> Bool {
        guard kai_mcp_agent_settings(homeDir(), path) != 0 || kai_mcp_settings_file(path) == 1 else { return false }
        if isRoot { rememberMaskFile(root: root, path: path, msg: msg); return true }
        return maskFileMatches(root: root, path: path, msg: msg) == 1
    }

    /// 2.0.1: an MCP server reads the .env in its own folder (kept per process).
    private var mcpServerCache: [String: Bool] = [:]
    private func mcpServerOwns(_ proc: UnsafeMutablePointer<es_process_t>, _ p: String, home: String) -> Bool {
        let k = "\(pid(proc)).\(proc.pointee.audit_token.val.7)|\(p)"
        lock.lock(); let known = mcpServerCache[k], pol = policy; lock.unlock()
        if let known { return known }
        let own = kai_mcp_server_pid_owns_env(pol, home, pid(proc), p) == 1
        lock.lock()
        if mcpServerCache.count > 1024 { mcpServerCache.removeAll() }
        mcpServerCache[k] = own
        lock.unlock()
        return own
    }

    /// The right word in a stop; nil: read, change or move, from the operation.
    private static func verb(_ op: String) -> UnsafePointer<CChar>? {
        let s: StaticString
        switch op {
        case "unlink": s = "delete"
        case "clone", "copyfile": s = "copy"
        case "link": s = "link to"
        default: return nil
        }
        return UnsafeRawPointer(s.utf8Start).assumingMemoryBound(to: CChar.self)
    }

    /// The slice's decision for each path (kai_sw_decide). Returns false to
    /// deny. Paths the slice explicitly cleared (an agent's own login, Apple's
    /// ssh tools) are added to `cleared` so the older rules don't re-deny them.
    private func sliceAuthorize(_ msg: UnsafePointer<es_message_t>, proc: UnsafeMutablePointer<es_process_t>,
                                paths: [String], op: String, write: Bool, enforce: Bool,
                                agentName: String?, cleared: inout Set<String>) -> Bool {
        lock.lock()
        let eff = kai_sw_effective_mode(policyLoaded ? 1 : 0, Int32(mode.rawValue))
        let allowList = identityAllowList
        lock.unlock()
        if eff == Int32(KAI_STORAGE_OFF.rawValue) { return true }
        // The console user's home, plus (dev builds only, for the live gates)
        // a test home whose synthetic login files are protected the same way.
        let realHome = homeDir()
        let homes = [realHome] + (kai_sw_test_home().map { [String(cString: $0)] } ?? [])
        let exe = path(proc.pointee.executable)
        let procName = (exe as NSString).lastPathComponent
        let sid = esString(proc.pointee.signing_id), team = esString(proc.pointee.team_id)
        let flags = proc.pointee.codesigning_flags
        let csValid: Int32 = ((flags & 0x1) != 0 && (flags & 0x2) == 0) ? 1 : 0
        let platform: Int32 = proc.pointee.is_platform_binary ? 1 : 0
        var agentLabel = agentName ?? ""
        if agentLabel.utf8.last == UInt8(ascii: ")") { agentLabel = agentLabel.replacingOccurrences(of: " (delegated)", with: "") }
        var attr: Int32 = -1, system = false          // lineage only when a path is protected
        // 2.0.1: what the record says was tried ("open" alone reads as a read)
        let recOp = op == "open" && write ? "write-open" : op
        var identity = ""
        var owner: Int32 = -1                         // only a login or ~/.codex path needs it
        var script: String? = nil                     // node/python/java script (tool owners), read once
        lock.lock(); let groupsOff = storageGroupsOff
        let maskRoot = maskedPids[pid(proc)]
        let viaMask: Int32 = maskRoot != nil ? 1 : 0
        let isMaskRoot = maskRoot != nil && maskRoot == pid(proc)
        let addTarget = envAddTarget[pid(proc)]
        lock.unlock()
        for (i, p) in paths.enumerated() where !p.isEmpty {
            // 2.0.1: a script an agent runs doesn't read (or copy away) the MCP keys in an AI app's settings
            if !agentLabel.isEmpty, i == 0, !write || ["clone", "copyfile", "link", "rename"].contains(op),
               !(op == "open" && viaMask == 1 && maskShowsMcp(root: maskRoot ?? 0, isRoot: isMaskRoot, path: p, msg: msg)),
               mcpKeyRead(msg, proc, p, home: realHome, exe: exe, sid: sid, team: team, csValid: csValid) {
                var key = [CChar](repeating: 0, count: 160), fpb = [CChar](repeating: 0, count: 64)
                kai_sw_identity_key(sid, team, csValid, exe, &key, key.count)
                kai_sw_fingerprint(Int32(KAI_SW_MCP), p, &fpb, fpb.count)
                var who = [CChar](repeating: 0, count: 96)
                kai_agent_display_name(agentLabel, &who, who.count)
                let stop = enforce && eff == Int32(KAI_STORAGE_BLOCK.rawValue) && !pausedStorage
                sliceRecord(proc, who: agentLabel, identity: String(cString: key), op: recOp, fingerprint: String(cString: fpb),
                            text: "\(String(cString: who)) ran \(procName), which tried to read an AI app's settings. " +
                                  "They hold an API key or token for an MCP server.",
                            notify: stop, decision: stop ? "block" : "would-block", path: p)
                if stop { return false }
            }
            // rename: the source is checked as a rename (G14), the destination as a write
            let isRename = op == "rename" && i == 0
            let swOp: Int32 = isRename ? Int32(KAI_SW_OP_RENAME) : (write ? Int32(KAI_SW_OP_WRITE) : Int32(KAI_SW_OP_READ))
            var cls = kai_sw_class()
            var hit: Int32 = 0
            var home = realHome
            for h in homes where hit == 0 {
                home = h
                hit = isRename ? kai_sw_rename_source_protected(h, p, 0, &cls)
                               : kai_sw_classify(h, p, swOp == Int32(KAI_SW_OP_WRITE) ? 1 : 0, &cls)
            }
            var dotenv: Int32 = 0
            if hit == 0 && isRename {
                // a folder with a .env directly inside it
                var isDir: ObjCBool = false
                if FileManager.default.fileExists(atPath: p, isDirectory: &isDir), isDir.boolValue,
                   access(p + "/.env", F_OK) == 0 { dotenv = 1; hit = 1 }
            }
            // preview.2: under kai-mask, every .env read is decided (the /tmp
            // and cache exceptions don't apply), classified or not.
            let maskEnv = viaMask == 1 && swOp == Int32(KAI_SW_OP_READ) && kai_sw_is_dotenv_path(p) == 1
            // preview.3: kai env add's one write (verified kai-mask --env-add, its file only)
            let envWrite = isMaskRoot && swOp != Int32(KAI_SW_OP_READ) && addTarget != nil &&
                           kai_mask_env_add_target(addTarget, p, pid(proc)) == 1
            if hit == 0 && !maskEnv && !envWrite { continue }
            if attr < 0 {
                (attr, system) = attribution(proc, agentName: agentName)
                var key = [CChar](repeating: 0, count: 160)
                kai_sw_identity_key(sid, team, csValid, exe, &key, key.count)
                identity = String(cString: key)
            }
            if owner < 0 && (cls.category == Int32(KAI_SW_AI_LOGIN) || cls.category == Int32(KAI_SW_AGENT_SETTINGS)) {
                owner = kai_sw_login_owner_pid(home, pid(proc), exe, sid, team, csValid)
            }
            // preview.4: Codex's updater runs sh, mkdir, ... in ~/.codex/packages
            var chain: Int32 = 0, direct: Int32 = 0
            if cls.helpers != 0 && swOp != Int32(KAI_SW_OP_READ) {
                lock.lock(); let pol = policy; lock.unlock()
                chain = kai_sw_chain_agent_pid(pol, pid(proc))
                if cls.helpers == 2 { direct = kai_sw_chain_direct_pid(pol, pid(proc)) }   // its plugin installer
            }
            let subjAttr = attr, subjSystem = system, subjOwner = max(owner, 0)
            let allowed = kai_sw_identity_listed(allowList, identity)
            let pssh = kai_sw_platform_ssh(sid, platform, exe)
            if script == nil { script = scriptOf(proc, exe: exe) }
            // *.pem / *.key: protected only if the file holds a private key (-1 unknown = protected)
            var keyMaterial: Int32 = cls.needs_content != 0 ? keyMaterialOf(p, write: write && !isRename) : -1
            // 2.0.1: a key that is no secret from this process counts as none
            var openKey = false, keysAsked = false
            if keyMaterial == 1 || (cls.category == Int32(KAI_SW_KEYSTORE) && cls.needs_content == 0),
               attr != Int32(KAI_ATTR_VERIFIED.rawValue), keyIsOpen(proc, p, agent: agentLabel, asked: &keysAsked) {
                keyMaterial = 0; openKey = true
            }
            // 2.0.1: a login tool is itself by proof, not by its name
            var claim = Int32(KAI_TOOL_NONE), toolName = "", approved = false
            if attr != Int32(KAI_ATTR_VERIFIED.rawValue) {
                var tn = [CChar](repeating: 0, count: 64)
                claim = kai_sw_tool_claim(cls.category, home, p, exe, sid, team, csValid, platform, script,
                                          agentLabel.isEmpty ? 0 : 1, &tn, tn.count)
                toolName = String(cString: tn)
                if claim == Int32(KAI_TOOL_COPY) || claim == Int32(KAI_TOOL_DAILY) || claim == Int32(KAI_TOOL_SESSION) {
                    approved = toolApproved(proc, exe: exe, claim: claim, name: toolName, agent: agentLabel)
                }
            }
            // 2.0.1: a settings file with no login in it needs no question
            var noLogin: Int32 = 0
            if swOp == Int32(KAI_SW_OP_READ), attr != Int32(KAI_ATTR_VERIFIED.rawValue), !approved,
               claim != Int32(KAI_TOOL_SIGNED), [Int32(KAI_SW_PKG_REGISTRY), Int32(KAI_SW_GIT_HOST)].contains(cls.category) {
                noLogin = hasNoLogin(p, msg: msg) ? 1 : 0
            }
            let mcpServer: Int32 = swOp == Int32(KAI_SW_OP_READ) && kai_sw_is_dotenv_path(p) == 1 && !isMaskRoot &&
                                   attr != Int32(KAI_ATTR_VERIFIED.rawValue) && mcpServerOwns(proc, p, home: realHome) ? 1 : 0
            let scr = script ?? ""
            let decision: kai_sw_decision = procName.withCString { pn in agentLabel.withCString { an in
              exe.withCString { ex in sid.withCString { sg in team.withCString { tm in scr.withCString { sc in
                var subj = kai_sw_subject()
                subj.attribution = subjAttr; subj.process = pn; subj.agent = an; subj.owner_agent = subjOwner
                subj.platform_ssh = pssh; subj.identity_allowed = allowed; subj.system_service = subjSystem ? 1 : 0
                subj.exe = ex; subj.signing_id = sg; subj.team = tm; subj.script = scr.isEmpty ? nil : sc
                subj.cs_valid = csValid; subj.platform = platform; subj.groups_off = groupsOff
                subj.file_key_material = keyMaterial
                subj.chain_agent = chain
                subj.chain_direct = direct
                subj.tool_approved = approved ? 1 : 0
                subj.no_login = noLogin
                subj.key_open = openKey ? 1 : 0
                subj.key_asked = keysAsked ? 1 : 0
                subj.via_mask = viaMask
                subj.mcp_server = mcpServer
                subj.mask_root = isMaskRoot ? 1 : 0
                subj.mask_file_ok = maskEnv && !isMaskRoot ? maskFileMatches(root: maskRoot ?? 0, path: p, msg: msg) : 0
                subj.mask_env_write_ok = envWrite ? 1 : 0
                subj.verb = Self.verb(op)
                var d = kai_sw_decision()
                _ = kai_sw_decide(&subj, home, p, swOp, dotenv, &d)
                return d
            }}}}}}
            let reason = cString(decision.reason)
            let text = cString(decision.text)
            let fp = cString(decision.fingerprint)
            let who: String
            switch attr {
            case Int32(KAI_ATTR_AGENT.rawValue): who = agentLabel.isEmpty ? "agent" : agentLabel
            case Int32(KAI_ATTR_VERIFIED.rawValue): who = "\(procName) (verified non-agent)"
            default: who = "unattributed process (\(procName))"
            }
            if decision.verdict == Int32(KAI_SW_ALLOW) {
                // 2.0.1: one quiet line, however many files its plugin update changes
                if cls.helpers == 2 && write && reason == "owner" && !agentLabel.isEmpty {
                    var label = [CChar](repeating: 0, count: 96)
                    kai_agent_display_name(agentLabel, &label, label.count)
                    sliceRecord(proc, who: agentLabel, identity: agentLabel, op: recOp, fingerprint: "own-plugins",
                                text: "\(String(cString: label)) updated its plugins.", notify: true, decision: "log", path: p)
                }
                if reason == "kai-mask reads it", let r = maskRoot { rememberMaskFile(root: r, path: p, msg: msg) }
                if openKey || mcpServer == 1 || reason == "owner" || reason == "no login in it" || reason == "platform ssh" || reason == "read through kai-mask" ||
                   reason == "kai-mask reads it" || reason == "kai-mask adds a setting" { cleared.insert(p) }
                continue
            }
            if decision.verdict == Int32(KAI_SW_ALLOW_RECORD) {
                sliceRecord(proc, who: who, identity: identity, op: recOp, fingerprint: fp, text: text,
                            notify: decision.notify != 0, decision: "log", path: p)
                continue
            }
            if decision.needs_tool != 0 { requestTool(proc, exe: exe, claim: decision.needs_tool, name: toolName, agent: agentLabel) }
            // DENY. Kai's own state and agent settings stay denied while paused.
            let neverTier = decision.category == Int32(KAI_SW_KAI_STATE) || decision.category == Int32(KAI_SW_AGENT_SETTINGS)
            // Being slow never turns a check off: the answer is already worked
            // out here, so letting it through would save nothing.
            if !enforce || eff != Int32(KAI_STORAGE_BLOCK.rawValue) || (pausedStorage && !neverTier) {
                let why = pausedStorage ? " (Kai paused)" : ""
                sliceRecord(proc, who: who, identity: identity, op: recOp, fingerprint: fp,
                            text: text + why, notify: false, decision: "would-block", path: p)
                continue
            }
            dlog("SLICE-BLOCK \(op) \(who) pid \(pid(proc)) \(fp)")
            sliceRecord(proc, who: who, identity: identity, op: recOp, fingerprint: fp, text: text,
                        notify: decision.notify != 0, decision: "block", path: p)
            return false
        }
        return true
    }

    /// One structured record per slice decision: the fingerprint (category +
    /// SHA-256 prefix) and the file's path, never its contents. Allowed-and-
    /// recorded events are deduped per identity + fingerprint for 10 minutes;
    /// a repeated stop is counted (recordStop).
    private func sliceRecord(_ proc: UnsafeMutablePointer<es_process_t>, who: String, identity: String, op: String,
                             fingerprint: String, text: String, notify: Bool, decision: String, path: String = "") {
        let target = path.isEmpty ? fingerprint : path   // the real name; the kind stays in the rule
        let reasonCode = who.hasPrefix("unattributed") ? KAI_REASON_UNATTRIBUTED : KAI_REASON_PROTECTED
        if decision == "block" {
            recordStop(proc, who: who, op: op, target: target, rule: fingerprint, reason: reasonCode,
                       text: notify ? text : text + " (recorded)", identity: identity)
            return
        }
        let k = decision + "|" + identity + "|" + fingerprint
        lock.lock()
        if let t = sliceRecordSeen[k], Date().timeIntervalSince(t) < 600 { lock.unlock(); return }
        if sliceRecordSeen.count > 4096 { sliceRecordSeen.removeAll() }
        sliceRecordSeen[k] = Date()
        lock.unlock()
        kai_denial_audit_ex("storage", who, decision, target, op, reasonCode, fingerprint,
                            notify ? text : text + " (recorded)", nil, identity)
        giveAuditToUser()
    }

    /// preview.4: one record per distinct stop (agent, session, file, op), then
    /// a count after a minute and every 10 minutes (kai_repeat_note).
    private var repeats = kai_repeats()
    private var repeatWriters: [String: (Int32) -> Void] = [:]   // id -> writes its count
    private func recordStop(_ proc: UnsafeMutablePointer<es_process_t>, who: String, op: String, target: String,
                            rule: String, reason: String, text: String, identity: String) {
        let sid = stopSession(proc)
        let key = [who, sid, op, target].joined(separator: "|")
        var more: Int32 = 0
        lock.lock()
        let turn = kai_repeat_note(&repeats, key, Int64(Date().timeIntervalSince1970), &more)
        lock.unlock()
        guard turn != 0 else { return }
        let background = isBackgroundStop(proc, sid: sid)
        let write: (Int32) -> Void = { [weak self] n in
            kai_denial_audit_repeat("storage", who, "block", target, op, reason, rule, text,
                                    sid.isEmpty ? nil : sid, identity.isEmpty ? nil : identity, n, background ? 1 : 0)
            self?.giveAuditToUser()
        }
        var id = [CChar](repeating: 0, count: 40)
        kai_repeat_id(key, &id, id.count)
        lock.lock()
        if repeatWriters.count > 1024 { repeatWriters.removeAll() }
        repeatWriters[String(cString: id)] = write
        lock.unlock()
        write(more)
    }

    /// Counted repeats whose turn has come (once per health tick).
    private func flushRepeats(now: Int64) {
        var id = [CChar](repeating: 0, count: 40)
        var more: Int32 = 0
        while true {
            lock.lock()
            let due = kai_repeat_due(&repeats, now, &id, id.count, &more) == 1
            let write = due ? repeatWriters[String(cString: id)] : nil
            lock.unlock()
            guard due else { return }
            write?(more)
        }
    }

    private func stopSession(_ proc: UnsafeMutablePointer<es_process_t>) -> String {
        #if KAI_STORAGE_ENFORCE
        return sessionFor(pid(proc), UInt32(proc.pointee.audit_token.val.7)).sid
        #else
        return ""
        #endif
    }

    /// An agent's background process, with no tool call waiting for it.
    private func isBackgroundStop(_ proc: UnsafeMutablePointer<es_process_t>, sid: String) -> Bool {
        if !sid.isEmpty && kai_session_busy(sid, Int64(Date().timeIntervalSince1970)) != 0 { return false }
        lock.lock(); let pol = policy; lock.unlock()
        return kai_pid_in_background(pol, pid(proc)) == 1
    }

    /// Root writes the audit log; hand it back to the console user (as audit() does).
    private func giveAuditToUser() {
        guard userUID >= 501 else { return }
        let log = String(cString: kai_audit_path())
        chown(log, userUID, userGID)
        chown((log as NSString).deletingLastPathComponent, userUID, userGID)
    }

    /// G5: record the extension's start, and a restart after it stopped
    /// without a clean exit (crash, ES killing it for a missed deadline). The
    /// marker lives in /var/run, so a reboot isn't a crash.
    private func recordStart() {
        let now = Int(Date().timeIntervalSince1970)
        let prior = (try? String(contentsOfFile: Self.runMarker, encoding: .utf8)) ?? ""
        let starts = prior.split(separator: "\n").compactMap { Int($0) }
        let recent = starts.filter { now - $0 < 60 }.count
        let event = String(cString: kai_sw_start_event(prior.isEmpty ? 0 : 1, Int32(recent)))
        let text = (starts.suffix(4) + [now]).map(String.init).joined(separator: "\n")
        writeFileNoFollow(Self.runMarker, Array(text.utf8), append: false)
        _ = kai_audit("storage", "lifecycle", "note", prior.isEmpty ? "storage_started" : "storage_restarted", event)
        giveAuditToUser()
        dlog("lifecycle: \(event)")
    }

    /// A clean stop (SIGTERM on deactivation): the next start isn't a crash.
    func stopCleanly() { unlink(Self.runMarker) }

    private func observeSeq(_ seq: UInt64) {
        lock.lock()
        let missed = kai_seq_observe(&seqState, seq, Int64(Date().timeIntervalSince1970))
        var marked = 0
        if missed > 0 {
            #if KAI_STORAGE_ENFORCE
            // every live session may have done something Kai never saw
            for s in Set(sessions.values.map { $0.sid }) where !s.isEmpty { incompleteSessions.insert(s); marked += 1 }
            #endif
        }
        lock.unlock()
        guard missed > 0 else { return }
        DispatchQueue.global(qos: .utility).async {
            _ = kai_audit("storage", "lifecycle", "note", "seq_gap",
                          "Kai missed \(missed) file events; \(marked) session(s) marked incomplete")
            self.giveAuditToUser()
        }
    }

    /// The answer went out after ES's deadline: ES may kill the client for
    /// this. Counted, and recorded at most once a minute.
    private func checkDeadline(_ msg: UnsafePointer<es_message_t>) {
        // Safety valve: every AUTH answer's response time (event creation to
        // now, queue wait included) goes into the rolling 60 s window.
        let nowT = mach_absolute_time()
        kai_lat_record(ticksToNs(nowT &- msg.pointee.mach_time), Int64(time(nil)))
        guard nowT > msg.pointee.deadline else { return }
        lock.lock()
        deadlineMisses += 1
        let record = Date().timeIntervalSince(lastDeadlineAudit) > 60
        if record { lastDeadlineAudit = Date() }
        let total = deadlineMisses
        lock.unlock()
        if record {
            DispatchQueue.global(qos: .utility).async {
                _ = kai_audit("storage", "lifecycle", "note", "es_deadline_missed",
                              "Kai answered a file check after the system's deadline (\(total) so far)")
                self.giveAuditToUser()
            }
        }
    }

    /// A Kai component the wall blocked, NAMED (not "Kai non-app"), at most
    /// once per component + file every 10 minutes so a retry loop can't flood
    /// Activity.
    private var componentBlocksSeen: [String: Date] = [:]
    private var routineSelfBlocks: UInt64 = 0   // preview.2: diagnostics only
    private func auditKaiComponent(signer: String, exe: String, pid: pid_t, op: String, path rawPath: String,
                                   why: String, under: String = "") {
        // preview.2: an atomic write's temp file is its file: "x.json.tmp.<pid>"
        // records (and combines) as "x.json", so one stop, not one per process.
        var sp = [CChar](repeating: 0, count: 1100)
        kai_path_strip_tmp(rawPath, &sp, sp.count)
        let p = String(cString: sp)
        var kindC = [CChar](repeating: 0, count: 96), ruleC = [CChar](repeating: 0, count: 320)
        let routine = kai_component_block_words(p, why, &kindC, kindC.count, &ruleC, ruleC.count) == 1
        let kind = String(cString: kindC), rule = String(cString: ruleC)
        let comp = kai_component_of(signer, "KD446VDTM2", 1)
        var name = String(cString: kai_component_name(comp))
        if comp == Int32(KAI_COMP_APP) && exe != "/Applications/Kai.app/Contents/MacOS/Kai" { name = "Kai app copy" }
        if name.isEmpty { name = "Kai component" }
        let verb = op == "open" || op == "readdir" ? "reading" : "changing"
        // Routine (a Kai tool and Kai's own session records): diagnostics only,
        // never Activity or a notification (Copy diagnostics shows the count).
        if routine {
            lock.lock(); routineSelfBlocks += 1; lock.unlock()
            dlog("SELF-BLOCK (diagnostics) \(name) \(verb) \(kind) pid \(pid)")
            return
        }
        let key = signer + "|" + exe + "|" + p + "|" + why + "|" + under
        lock.lock()
        if let t = componentBlocksSeen[key], Date().timeIntervalSince(t) < 600 { lock.unlock(); return }
        if componentBlocksSeen.count > 1024 { componentBlocksSeen.removeAll() }
        componentBlocksSeen[key] = Date()
        lock.unlock()
        // One record shape (Dec 22, B): who by signing identity, what kind of
        // file and why (never its contents or path), the evidence, Kai's version.
        var fp = [CChar](repeating: 0, count: 64)
        kai_sw_fingerprint(0, p, &fp, fp.count)
        let fps = "kai-component:" + (String(cString: fp).split(separator: ":").last.map(String.init) ?? "")
        let info = Bundle.main.infoDictionary ?? [:]
        let version = "\(info["CFBundleShortVersionString"] as? String ?? "?") (storage build \(info["CFBundleVersion"] as? String ?? "?"))"
        let text = "Kai stopped \(name)\(under.isEmpty ? "" : " run by \(under)") \(verb) \(kind): \(rule). " +
                   "Evidence: Confirmed (signed KD446VDTM2 \(signer)). Kai \(version)."
        kai_denial_audit_ex("storage", name, "block", fps, op, KAI_REASON_PROTECTED, fps,
                            text, nil, "sig:KD446VDTM2:\(signer)")
        giveAuditToUser()
    }

    // MARK: console user + audit

    /// Asks SystemConfiguration only when a person owns the console: at early
    /// boot nobody does, and nothing slow may run before connect().
    private func adoptConsoleUser() {
        var st = stat()
        guard stat("/dev/console", &st) == 0, st.st_uid >= 501 else { return }
        var uid: uid_t = 0, gid: gid_t = 0
        let name = SCDynamicStoreCopyConsoleUser(nil, &uid, &gid)
        guard name != nil, uid >= 501 else { return }
        userUID = uid; userGID = gid
        if let pwent = getpwuid(uid), let home = pwent.pointee.pw_dir { setenv("HOME", home, 1) }
        kai_home_changed()
    }

    private func audit(decision: String, agent: String, op: String, path: String, why: String,
                       proc: UnsafeMutablePointer<es_process_t>? = nil) {
        if decision == "block", let proc {
            recordStop(proc, who: agent, op: op, target: path, rule: why, reason: KAI_REASON_PROTECTED,
                       text: "agent \(op) of a protected file", identity: "")
            return
        }
        // Structured denial record: reason code "protected_resource" in `rule`,
        // the matched protect rule in `match`, and the actual path in `target` --
        // so the Activity view and `kai why` show WHICH file and WHY, and the
        // record never mislabels the path as a rule. A path is an identifier, not
        // file contents; the audit layer caps target length.
        let detail = "agent \(op) of a protected file"
        kai_denial_audit("storage", agent, decision, path, op,
                         KAI_REASON_PROTECTED, why, detail)
        if userUID >= 501 {
            let log = String(cString: kai_audit_path())
            chown(log, userUID, userGID)
            chown((log as NSString).deletingLastPathComponent, userUID, userGID)
        }
    }

    deinit {
        if let c = client { es_unsubscribe_all(c); es_delete_client(c) }
        if let p = policy { kai_policy_free(p) }
        #if KAI_STORAGE_ENFORCE
        if let gs = grantStore { kai_approval_store_close(gs) }
        #endif
    }

    #if KAI_BENCH
    /// tests/storage/bench: made-up events through the real handler, with no
    /// Endpoint Security client. Never compiled into the extension.
    func benchStart() { reloadPolicy(force: true); mode = KAI_STORAGE_BLOCK; openGrantStore() }
    func benchHandle(_ msg: UnsafePointer<es_message_t>) { handle(msg) }
    func benchHealth() { writeHealth() }
    #endif
}
