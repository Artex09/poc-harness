# Recording the demo GIF

The money shot for the README is the live TUI driving a full run. It's one command
and needs no live target, no API key, and no model (the scripted brain drives it):

```bash
python selftest/run_agent_selftest.py --tui
```

That renders the pipeline `[ Plan ] → [ ScopeCheck ] → [ Act ] → [ Verdict ]`, the
step table, and the running findings count, then writes `selftest/agent_evidence/report.md`.

## Capture it (Windows)
- **ScreenToGif** (free): record the Windows Terminal window running the command, trim, export GIF.
- Or **Windows Terminal** + any screen recorder → convert MP4 to GIF.

## Capture it (cross-platform, crisp)
- **asciinema** + **agg**:
  ```bash
  asciinema rec demo.cast -c "python selftest/run_agent_selftest.py --tui"
  agg demo.cast docs/demo.gif
  ```
- Or **terminalizer**:
  ```bash
  terminalizer record demo && terminalizer render demo -o docs/demo.gif
  ```

Save the result to `docs/demo.gif` and the README's top image will show it.

## A real-brain variant (slower, local Ollama)
```bash
python selftest/run_agent_selftest.py --real --tui
```
Same safe mock, but your local Ollama model picks every action. Great for showing
the agent actually *reasoning*, if your hardware keeps it snappy.
