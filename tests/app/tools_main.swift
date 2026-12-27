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

func req(_ n: String, _ f: String, _ ts: Int) -> ToolRequest {
    ToolRequest(id: n + f, kind: "tool-copy", ts: ts, agent: "claude", tool: n, exe: "/c/\(n)", command: "/b/\(n)", fingerprint: f)
}
func copy(_ n: String, _ f: String) -> ToolCopy { ToolCopy(name: n, command: "/b/\(n)", exe: "/b/\(n)", fingerprint: f, changed: true) }
var l = ToolList.copies(requests: [req("gh", "1", 1), req("gh", "2", 2)], changed: [], approved: [])
check(l.count == 1 && l[0].fingerprint == "2" && !l[0].changed, "one row for a tool: its newest copy")
l = ToolList.copies(requests: [req("gh", "2", 1)], changed: [copy("gh", "2"), copy("git", "3"), copy("vault", "4")], approved: [])
check(l.map(\.name) == ["gh", "git", "vault"] && l.allSatisfy(\.changed), "an update: every changed tool in one list")
check(ToolText.copiesTitle(l) == "3 tools were updated", "...and says so")
check(ToolList.copies(requests: [req("gh", "2", 1)], changed: [], approved: ["gh|2"]).isEmpty, "an approved copy isn't asked about")
exit(fails == 0 ? 0 : 1)
