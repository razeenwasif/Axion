import AppKit
import Foundation
import LocalAuthentication

// Tiny native macOS Touch ID / Apple Watch confirmation helper invoked by axiond
// before signing an SSH challenge via ~/.axion/agent.sock.
// Exit codes: 0 = approved, 1 = denied/cancelled, 2 = biometrics/GUI unavailable.

var reason = "Authenticate to approve SSH signing request in Axion"
var checkOnly = false

var i = 1
while i < CommandLine.arguments.count {
    let arg = CommandLine.arguments[i]
    if arg == "--reason", i + 1 < CommandLine.arguments.count {
        reason = CommandLine.arguments[i + 1]
        i += 2
    } else if arg == "--check" {
        checkOnly = true
        i += 1
    } else {
        i += 1
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)

let context = LAContext()
context.localizedFallbackTitle = "Use Mac Password"
var authError: NSError?

let canEval = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError)
if checkOnly {
    exit(canEval ? 0 : 2)
}
guard canEval else {
    exit(2)
}

let sem = DispatchSemaphore(value: 0)
var approved = false

context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
    approved = success
    sem.signal()
}

let waited = sem.wait(timeout: .now() + .seconds(45))
if waited == .timedOut {
    context.invalidate()
    exit(1)
}
exit(approved ? 0 : 1)
