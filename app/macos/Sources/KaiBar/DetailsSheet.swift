// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 2.0.1: the frame of the three details windows (a record, a timeline event, a
// stop). The details scroll when they're long; the buttons sit below them, so
// Done never leaves the screen. Return and Esc both close the window.
import SwiftUI

struct DetailsSheet<Content: View, Buttons: View>: View {
    /// The tallest the details get before they scroll: with the buttons, it
    /// fits a 13-inch screen.
    static var maxContent: CGFloat { 460 }
    let width: CGFloat
    let close: () -> Void
    @ViewBuilder var content: Content
    @ViewBuilder var buttons: Buttons

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            CappedScroll(max: Self.maxContent) {
                ScrollView(.vertical) { content }
            }
            HStack {
                buttons
                Button("Done", action: close).keyboardShortcut(.defaultAction)
            }
        }
        .padding(26)
        .frame(width: width)
        // A button has one shortcut, so Esc gets its own, unseen.
        .background(Button("", action: close).keyboardShortcut(.cancelAction).opacity(0).accessibilityHidden(true))
    }
}

/// A scroll view as tall as its content, up to `max`. (On its own, a scroll view
/// takes all the height it's offered.)
private struct CappedScroll: Layout {
    let max: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let s = subviews[0].sizeThatFits(ProposedViewSize(width: proposal.width, height: nil))
        return CGSize(width: proposal.width ?? s.width, height: min(s.height, max))
    }

    func placeSubviews(in b: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        subviews[0].place(at: b.origin, proposal: ProposedViewSize(b.size))
    }
}
