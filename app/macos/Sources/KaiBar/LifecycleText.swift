// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// L4 words: the Quit sheet and the lifecycle lines in Repair. Foundation only,
// so tests/app/storage2_main.swift compiles it on its own.
import Foundation

enum QuitSheetText {
    static let title = "Quit Kai and turn off protection?"
    static let body = "Your agents won't be checked until you open Kai again. Kai opens when you log in."
    static let pause = "Pause for 15 minutes"     // the default button
    static let quit = "Quit and Turn Off"         // needs owner authentication
    static let cancel = "Cancel"
    static let authReason = "turn off Kai's protection"
    static let offFailed = "Kai couldn't turn protection off, so it kept running. Try again, or pause Kai for 15 minutes."
    /// The buttons, in order; the first is the default.
    static let buttons = [pause, quit, cancel]
}

enum AppLifecycleText {
    static let loginItemsOff = "Kai is switched off in System Settings → General → Login Items, so it won't open at login or reopen after a crash. Turn Kai on there to fix this."
}
