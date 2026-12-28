// 2.0.1: which address is asked, whose ids count, and the one list of tools.
import Foundation
var fails = 0
func check(_ ok: Bool, _ n: String) { print((ok ? "  ok   " : "  FAIL ") + n); if !ok { fails += 1 } }

let a = PublicKeyCheck.address
check(a("git@code.example.org:team/app.git") == "https://code.example.org/team/app.git", "ssh short form")
check(a("ssh://git@code.example.org:2222/team/app") == "https://code.example.org/team/app", "ssh address")
check(a("https://user:pw@code.example.org/team/app.git") == "https://code.example.org/team/app.git", "a login in the address isn't sent")
for bad in ["https://10.0.0.1/x/y", "https://localhost/x", "https://server/x", "https://box.local/x", "/srv/git/app.git", "../app",
            "file:///x/y", "https://code.example.org:8443/x/y", "https://code.example.org/x?token=1", "ext::sh -c x", "https://code.example.org/../x"] {
    check(a(bad) == nil, "not asked: \(bad)")
}
let i1 = String(repeating: "a", count: 40), i2 = String(repeating: "b", count: 40), i3 = String(repeating: "c", count: 40)
let tree = "100644 blob \(i1)\tcerts/a.pem\0100644 blob \(i2)\tREADME\0120000 blob \(i3)\tlink.key\0100755 blob \(i1)\tb.KEY\0"
check(PublicKeyCheck.keyIDs(tree: tree) == [i1], "key-named regular files, once each")
check(PublicKeyCheck.present(batch: "\(i1) blob 12\n\(i2) missing\n") == [i1], "only what the host sent")

func req(_ n: String, _ f: String, _ ts: Int, kind: String = "tool-copy", script: String? = nil, made: Bool? = nil) -> ToolRequest {
    ToolRequest(id: n + f, kind: kind, ts: ts, agent: "codex", tool: n, exe: "/c/\(n)", command: "/b/\(n)", fingerprint: f, script: script, agent_made: made)
}
func copy(_ n: String, _ f: String, daily: Bool = false) -> ToolCopy {
    ToolCopy(name: n, command: "/b/\(n)", exe: "/b/\(n)", fingerprint: f, changed: !daily, daily: daily, script: daily ? "/b/\(n)" : "")
}
var l = ToolList.tools(requests: [req("gh", "1", 1), req("gh", "2", 2)], changed: [], settled: [])
check(l.count == 1 && l[0].fingerprint == "2" && !l[0].changed, "one row for a tool: its newest copy")
l = ToolList.tools(requests: (0..<30).map { req("gh", "2", $0) }, changed: [], settled: [])
check(l.count == 1, "30 quick attempts: one request")
l = ToolList.tools(requests: [req("gh", "2", 1)], changed: [copy("gh", "2"), copy("git", "3"), copy("vault", "4")], settled: [])
check(l.map(\.name) == ["gh", "git", "vault"] && l.allSatisfy(\.changed), "an update: every changed tool in one list")
check(ToolList.tools(requests: [req("gh", "2", 1)], changed: [], settled: ["gh|2"]).isEmpty, "an approved or kept-blocked copy isn't asked about")
check(ToolList.tools(requests: [req("gh", "3", 1)], changed: [], settled: ["gh|2"]).count == 1, "...but a changed one is")
check(ToolList.tools(requests: [req("gh", "2", 1, made: true)], changed: [], settled: []).isEmpty, "a program an agent made is never offered")
let old = [copy("npm", "8", daily: true), copy("gcloud", "9", daily: true)]
l = ToolList.tools(requests: [req("aws", "7", 1, kind: "tool-day", script: "/s/aws")], changed: [], daily: old, settled: [])
check(l.map(\.name) == ["aws", "npm", "gcloud"] && l.allSatisfy(\.daily), "once a day: one question for all daily tools")
check(l[0].command == "/s/aws" && l[0].file == "/s/aws", "...shown by its script")
check(ToolList.tools(requests: [], changed: [], daily: old, settled: []).isEmpty, "yesterday's tools alone ask nothing")
check(ToolList.tools(requests: [req("aws", "7", 1, kind: "tool-day", script: "/s/aws")], changed: [], daily: old, settled: ["npm|8"]).map(\.name) == ["aws", "gcloud"], "one already allowed today isn't in it")

// words
ToolText.title = { $0 == "gh" ? "GitHub CLI" : $0 }
let gh = ToolList.tools(requests: [req("gh", "2", 1)], changed: [], settled: [])
check(ToolText.toolsTitle(gh, agent: "codex", first: false) == "Codex wants to use GitHub CLI with your GitHub login.", "the question")
check(ToolText.toolsBody(gh, first: false).hasPrefix("Kai can't verify this copy."), "...and why")
check(ToolText.toolsBody(gh, first: true, days: 1).contains("for 1 more day."), "the first list says how long tools keep working")
check(ToolText.toolsBody(old, first: false).contains("once a day"), "daily tools say so")
let t0 = Date(timeIntervalSince1970: 1_798_000_000)
check(ToolText.changedAt(t0, now: t0) == "changed today" && ToolText.isRecent(t0, now: t0), "changed today, marked")
check(!ToolText.isRecent(t0, now: t0.addingTimeInterval(8 * 86_400)), "a week later it isn't marked")

// a project's keys
let ks = ProjectKeys(root: "/p/shop", agent: "claude", keys: [
    ProjectKey(file: "t/a.pem", blob: i1, git: .tracked), ProjectKey(file: "b.key", blob: i2, git: .untracked), ProjectKey(file: "c.key", blob: i3, git: .ignored)])
check(ks.preselected == ["t/a.pem"], "keys Git ignores or doesn't know start unselected")
check(ToolText.keysTitle(ks) == "shop has 3 key files. Are they test keys?" && ToolText.keysBody(ks) == "Agents will be able to read them.", "the question for a project")

// Git's own lists, in a real repository; and an archive without Git
let fm = FileManager.default
let dir = fm.temporaryDirectory.appendingPathComponent("kai-tools-" + UUID().uuidString)
defer { try? fm.removeItem(at: dir) }
func put(_ p: String, _ t: String = "x") {
    let u = dir.appendingPathComponent(p)
    try? fm.createDirectory(at: u.deletingLastPathComponent(), withIntermediateDirectories: true)
    try? Data(t.utf8).write(to: u)
}
put("a/certs/one.pem"); put("a/two.KEY"); put("a/note.txt"); put("a/.gitignore", "real.key\n"); put("a/real.key"); put("a/new.pem")
put("b/x.pem"); put("b/s/y.p12"); put("b/z.c")
let ra = dir.path + "/a", rb = dir.path + "/b"
if let g = PublicKeyCheck.git {
    _ = PublicKeyCheck.run(g, ["init", "-q", ra], home: dir.path, seconds: 20)
    _ = PublicKeyCheck.inProject(ra, ["add", "certs/one.pem", "two.KEY", "note.txt", ".gitignore"])
    let f = ProjectKeyList.files(root: ra) { PublicKeyCheck.inProject(ra, $0) }
    check(f.filter { $0.1 == .tracked }.map(\.0).sorted() == ["certs/one.pem", "two.KEY"], "tracked key files")
    check(f.filter { $0.1 == .untracked }.map(\.0) == ["new.pem"] && f.filter { $0.1 == .ignored }.map(\.0) == ["real.key"], "untracked and ignored ones apart")
} else { print("  skip Git lists (no git)") }
check(ProjectKeyList.files(root: rb) { _ in nil }.map(\.0).sorted() == ["s/y.p12", "x.pem"], "an archive: its key files, without Git")
print(fails == 0 ? "tools: all passed" : "tools: \(fails) failed")
try? fm.removeItem(at: dir)
exit(fails == 0 ? 0 : 1)
