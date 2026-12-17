# Verification — 0.4.7 public preview

- Windows 11 x64, Python 3.14.4: 53 tests passed with unittest discover.
- Built the Windows executable from this source using PyInstaller 6.22.0.
- Native smoke test ran as a non-administrator: the standalone window monitored a synthetic folder, made a local receipt, and reported the expected 262,149-byte net change.
- Public preview rejects the live-writer flag and ships no elevated companion. Synthetic parser tests do not imply supported live attribution.
- Not measured here: whole-machine monitoring, indefinite background operation, or external adoption. The suite printed some Tk teardown callback warnings; no test failed.
