# Re-records docs/demo.gif, the README's quickstart recording.
# Needs vhs (brew install vhs) and `uv sync --locked`. From the repository root: vhs docs/demo.tape
Output docs/demo.gif
Set Shell bash
Set FontSize 15
Set Width 1100
Set Height 400
Set Padding 16
Set Framerate 8
Set TypingSpeed 25ms
Set Theme "Dracula"

Hide
Type "source .venv/bin/activate && export PS1='$ ' && clear"
Enter
Show

Type "pqc run engagements/lab/engagement.yaml --only code --no-model"
Enter
Wait+Screen@60s /findings written/
Sleep 3s

Type "pqc drift engagements/lab/engagement.yaml"
Enter
Wait+Screen@60s /PASS/
Sleep 3s

Type "clear && grep -A7 '^## Ranked backlog' engagements/lab/out/report.md | cut -d'|' -f2-7"
Enter
Sleep 6s
