# Demo film audit (v1, 2026-11-30)

## Files
- `trait-firewall-demo.mp4`: 2:51.6, 1920x1080 H.264, AAC 48 kHz.
- `trait-firewall-demo_voice_only.mp4`: same picture, narration only (no music or effects).
- `trait-firewall-demo.srt`: 48 sentence-level cues.
- Sources: `take.mjs` (the take), `edl.json` (the edit), `narration.json` (the script), `card.json` (end card).

## How it was made
- One recorded take, 5:49 long, on a real Mac screen (Cap 0.6.3). Every scene passed on the first recorded take, after three dry runs without recording.
- Real apps: self-hosted Flagsmith 2.295.2 (official images) in a fresh Chrome profile, a new Terminal window, the firewall's live view and our HTML reports.
- Claude Code drove the mouse and keyboard with macOS input events (`hid`), so the cursor and keystrokes on screen are real input. It did not use browser automation to click.
- The 120 users are simulated (Faker, `demo/users.jsonl`). The "app" is `demo/simulate-app.sh`.

## Numbers
| Check | Result |
|---|---|
| Length | 171.6 s (limit 180) |
| Loudness | -17.0 LUFS integrated, -1.4 dBFS true peak |
| Silences over 1.5 s | 0 |
| Black frames | 0 |
| Script | 310 words, 48 sentences, average 6.5 words, longest 16, none over 20 |
| Voice | ElevenLabs `eleven_v3`, "Kabir - Warm Baritone Narrator", one continuous take, split per line, 2.83 words/s |

## Speeds (each part is tagged on screen)
Typing and command waits are sped up 2 to 3x. The Flagsmith toggle and the Health tab play in real time. The identity page, report and live view run at 1.2 to 2x. Two short gaps are cut, not sped up: the time while the report page loads after the scan, and the time while the identities list loads in scene 8.

## What the numbers on screen are
All from this take: scan 526 values, 81 people, 193 hidden; 4 features Unhealthy then healthy; verify 70/120 identical and 120/120 apart from the `new_reel_editor` percentage split (50 users moved bucket); after scan 0 values; erase removed 1 identity and 1 experiment event row.

## What I did NOT verify
- **I cannot listen.** I have not heard the voice, its pronunciation ("Flagsmith", "A P I", "A I") or the mix. Please play it once with sound. The voice-only version exists in case the music is wrong.
- In scene 8 the Flagsmith features page reopened the elder_mode panel (its URL still had `?feature=2&tab=health`), so it shows "No unhealthy events" before the list. That is real, but unplanned.
- In monitor mode the live view lists the identifier the firewall *would* store (hashed). Flagsmith itself stored the raw identifier during those seconds; migrate cleaned it later.
- The terminal prompt shows the Mac's user and host name (`saurabh@MacBook--42`).
- ElevenLabs licence terms for your plan are not checked.
