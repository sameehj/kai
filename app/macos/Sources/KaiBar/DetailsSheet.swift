// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 2.0.1: the one details window (a record, a timeline event, a stop, the
// menu's stop). Title, Copy and close stay at the top, Done at the bottom; only
// the part between them scrolls, so no button ever leaves the screen. Return,
// Esc, the close button and Done all close it.
import AppKit
import SwiftUI

struct DetailsSheet<Content: View, Buttons: View>: View {
    let title: String
    let width: CGFloat
    /// What Copy puts on the clipboard: everything the window shows.
    let copy: String
    /// The whole window's tallest size; nil = what fits the window it is on.
    var maxHeight: CGFloat? = nil
    let close: () -> Void
    @ViewBuilder var content: Content
    @ViewBuilder var buttons: Buttons
    @State private var copied = false

    /// The smallest main window is 600 points tall; a sheet hangs below its bar.
    @MainActor static var fits: CGFloat {
        let w = NSApp?.windows.first { $0.isVisible && $0.title == "Kai" }
        let h = w?.contentLayoutRect.height ?? NSScreen.main?.visibleFrame.height ?? 640
        return min(max(h - 40, 320), 720)
    }

    var body: some View {
        FitStack(max: maxHeight ?? Self.fits) {
            HStack(alignment: .top, spacing: 10) {
                Text(title).font(.system(size: width < 400 ? 13 : 19, weight: .semibold))
                    .lineLimit(4).truncationMode(.middle).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Button(copied ? "Copied" : "Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(copy, forType: .string)
                    copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
                }
                .help("Copy everything in this window")
                Button(action: close) { Image(systemName: "xmark").font(.system(size: 12, weight: .semibold)) }
                    .buttonStyle(.plain).foregroundStyle(Theme.muted).padding(.top, 4)
                    .help("Close").accessibilityLabel("Close")
            }
            .padding(.bottom, 14)
            ScrollView(.vertical) { content.frame(maxWidth: .infinity, alignment: .leading) }
            HStack {
                buttons
                Spacer(minLength: 0)
                Button("Done", action: close).keyboardShortcut(.defaultAction)
            }
            .padding(.top, 16)
        }
        .padding(width < 400 ? 14 : 24)
        .frame(width: width)
        // A button has one shortcut, so Esc gets its own, unseen.
        .background(Button("", action: close).keyboardShortcut(.cancelAction).opacity(0).accessibilityHidden(true))
    }
}

/// Top, middle, bottom: the middle is as tall as its content until the whole
/// would pass `max`; then only the middle gets shorter. (On its own, a scroll
/// view takes all the height it's offered.)
private struct FitStack: Layout {
    let max: CGFloat

    private func heights(_ width: CGFloat?, _ s: Subviews) -> [CGFloat] {
        var h = s.map { $0.sizeThatFits(ProposedViewSize(width: width, height: nil)).height }
        guard h.count == 3 else { return h }
        h[1] = min(h[1], Swift.max(max - 48 - h[0] - h[2], 60))
        return h
    }
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        CGSize(width: proposal.width ?? 0, height: heights(proposal.width, subviews).reduce(0, +))
    }
    func placeSubviews(in b: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var y = b.minY
        for (v, h) in zip(subviews, heights(b.width, subviews)) {
            v.place(at: CGPoint(x: b.minX, y: y), proposal: ProposedViewSize(width: b.width, height: h))
            y += h
        }
    }
}
