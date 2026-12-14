# fprintd from a system user

Question: can a daemon with no login session ask fprintd to verify a user?
Answer: yes, with a polkit rule. Measured on 2026-12-14 (fprintd 1.94.5).
A real finger match with `./run.sh` was confirmed the same day.

    ./run.sh --no-rule $USER 5   # refused: ...fprint.device.setusername
    ./run.sh $USER               # touch the reader; exit 0 = match
    ./fpprobe $USER              # baseline, run from your own session

`run.sh` installs `50-fidofp-probe.rules` and the binary, runs it as a
systemd `DynamicUser`, and removes both on exit.

## Consequences for the daemon

- It needs `...device.verify` and `...device.setusername` granted by polkit.
  `setusername` is not limited to one user, so the daemon can name any user.
- polkit no longer checks that the user's session is active. The daemon must
  check this itself (`sd-login`) before starting a scan.
- Release the reader (`VerifyStop`, `Release`) before `sd_event_exit()`, which
  closes the attached bus.
- Abort works: stop and release take about 2 ms.
- Claim took 0.26-0.44 s here, so send CTAPHID keepalives before and during it.
