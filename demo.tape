# Rendered by .github/workflows/demo.yml. Expects the vulnerable app on :4000
# and the hardened one on :4001.

Output docs/demo.gif

Require pentry

Set Shell bash
Set FontSize 18
Set Width 1240
Set Height 820
Set Theme "Dracula"
Set Padding 36
Set TypingSpeed 40ms

Hide
Type "cd examples/vulnerable-app && clear" Enter
Show

Sleep 600ms
Type "pentry scan --config pentry.config.json --quiet"
Sleep 400ms
Enter
Sleep 4s

Type "# same app with the fixes applied"
Sleep 300ms
Enter
Type "pentry scan http://localhost:4001 --config pentry.config.json --quiet"
Sleep 400ms
Enter
Sleep 4s
