// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// Entry point of Kai's storage system extension (Endpoint Security). macOS
// starts this process as root, once the user approves the extension and it is
// built with the ES entitlement. It creates the ES client and parks on the
// run loop; all the work is in StorageClient.
//
// NOT load-tested on device yet. It defaults to notify mode (observe, never
// block). Real blocking (auth mode) is compiled only with KAI_STORAGE_ENFORCE
// and should first be exercised on a throwaway VM: a slow or wrong auth
// handler can stall file I/O for the whole machine.
import Foundation

let client = StorageClient()
client.start()   // self-retries if Full Disk Access isn't granted yet
// 2.0 slice (G5): a clean stop (deactivation sends SIGTERM) clears the run
// marker, so only a crash or an ES kill is recorded as a restart.
signal(SIGTERM, SIG_IGN)
let termSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
termSource.setEventHandler { client.stopCleanly(); exit(0) }
termSource.resume()
dispatchMain()
