# Rendered by .github/workflows/demo.yml. Expects the vulnerable app on :4000
# and the hardened one on :4001.

Output docs/demo.gif

Require pentry

Set Shell bash
Set FontSize 20
Set Width 1280
Set Height 1000
Set Theme "Dracula"
Set Padding 24
Set TypingSpeed 32ms

Hide
Type "cd examples/vulnerable-app && clear" Enter
Show

Sleep 600ms
Type "pentry scan --brief"
Sleep 400ms
Enter
Sleep 6s

Hide
Type "clear" Enter
Show

Type "# same app, issues fixed"
Sleep 300ms
Enter
Type "pentry scan http://localhost:4001 --brief"
Sleep 400ms
Enter
Sleep 4s
