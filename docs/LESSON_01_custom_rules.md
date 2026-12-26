# Lesson 1: your first change (add a signature rule)

Goal: change how the system detects attacks using only a text file, then see the effect.
No compiler needed. Windows: use `run_windows.bat` where this says `python3 main.py`.

## Learn first (5 minutes)
- A **signature rule** is "if this text appears in a packet, raise an alert".
- Format of one line in `rules/custom.rules`:  `ID|Name|severity|pattern`
  severity is `low`, `medium` or `high`. Matching ignores upper/lower case, and `%27`-style URL encoding is decoded first.
- Lines starting with `#` are comments. Edit with Notepad and save with **Ctrl+S** (not "Save As", which can add `.txt`).

## Task A: a rule that should fire
1. Add this line to `rules/custom.rules`:  `CUS-001|Cookie theft attempt|high|document.cookie`
2. Run: `run_windows.bat replay data\demo.pcap --plain`
3. Expected: a new `high` alert `CUS-001` from `10.66.4.5 -> 10.2.0.20:80`; "Alerts (merged rows)" goes from 17 to 18.
   (The clock times differ on your PC: they come from the capture file.)

## Task B: a rule that is too broad
1. Add: `CUS-002|Any use of the word select|low|select`
2. Run the same command.
3. Expected: two more alerts from `CUS-002` (total 20). One is the real attack from `10.66.4.5`. The other is from
   `10.1.0.12`: a **harmless** request (`/search?q=select+a+blue+shirt`). That is a false positive you created.
4. Delete the `CUS-002` line again.

## Questions (answer in your own words, in writing)
1. Why did `CUS-001` match even though the packet says `document.cookie` inside `<script>` tags?
2. Why does `select` match `select+a+blue+shirt`? (hint: what does the engine do with `+`?)
3. Why does a broad rule produce false positives, and what is the trade-off in making rules narrower?
4. Name one way an attacker could avoid your `document.cookie` rule.
5. Would these rules work on HTTPS traffic? Why or why not?

## Notebook entry to write
Topic: signature rule. Definition. Why used. How I tested it (my commands and what I saw). One false positive I caused. Limits.
