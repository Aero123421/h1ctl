# demo.tape records demo.gif with VHS (https://github.com/charmbracelet/vhs).
#
# The recording shows a policy change in "h1ctl config" (stage, review, save)
# and then the error an AI agent gets when a tool needs approval.
#
# Record it with:  vhs demo.tape
#
# Record in a throwaway VM or user account that has finished the h1ctl
# first-run wizard with the recommended preset "Drafts allowed (ask)" and has
# not changed any permission since. The tape saves a real change to that
# config.

Output demo.gif

Require h1ctl

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 720
Set Padding 20
Set Theme "Catppuccin Mocha"
Set TypingSpeed 60ms

Hide
Type "clear"
Enter
Show

Type "h1ctl config"
Sleep 500ms
Enter
Sleep 2s

# The cursor starts on the Mode row. Mode and Programs come first, then the
# six PUBLIC READ tools, so seven rows down is hacktivity.search.
Down@400ms 7
Sleep 1s

# Values run loose to strict, left to right. Right moves hacktivity.search
# from allow to ask, and the row shows "* changed".
Right
Sleep 2s

# s opens the review screen. The change is stricter only, so Enter saves it.
Type "s"
Sleep 2500ms
Enter
Sleep 1500ms

# Quit. h1ctl prints a one-line summary of the saved change.
Type "q"
Sleep 2s

# H1CTL_NO_PROMPT=1 makes h1ctl behave as it does for an agent without a
# terminal: reports.get is "ask", so the call returns approval_required.
Type "H1CTL_NO_PROMPT=1 h1ctl reports get --id 123"
Sleep 500ms
Enter
Sleep 4s
