// Throwaway file for the AI review bot smoke test.
// NOT part of the workspace (not compiled). This PR will be closed.

use std::process::Command;

/// Deliberately unsafe: passes untrusted input straight to `sh -c`
/// (command injection) and uses `unwrap()` (panic on failure).
pub fn run_user_command(input: &str) {
    Command::new("sh")
        .arg("-c")
        .arg(input)
        .status()
        .unwrap();
}
