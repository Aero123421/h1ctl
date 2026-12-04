//go:build windows

package tty

import "os"

// foreground always reports true on Windows, where it cannot be checked:
// consoles have no foreground process groups, and every process attached to
// a console shares its input buffer. A background process on the same
// console could therefore read keys typed for the prompt; on Windows,
// Interactive relies only on its other checks (CI and H1CTL_NO_PROMPT, a
// terminal on stdin or stderr, and CONIN$ opening).
func foreground(*os.File) bool { return true }
